package update

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/blang/semver"
	flags_pkg "github.com/nuomiiiii/lite-agent/cmd/flags"
	"github.com/nuomiiiii/lite-agent/dnsresolver"
	"github.com/nuomiiiii/lite-agent/remotecontrol"
)

var (
	CurrentVersion string = "0.2.5.0"
	// Repo is the Plus agent GitHub release channel. Do not point at Lite-agent.
	Repo string = "nuomiiiii/Lite-Plus-agent"
)

const (
	snapshotVersionPrefix   = "Snapshot-"
	containerMarkerPath     = "/.lite-plus-agent-container"
	liteContainerMarkerPath = "/.lite-agent-container"
	releaseAssetPrefix      = "Lite-Plus-agent"
	githubAPIBaseURL        = "https://api.github.com"
	regularCheckInterval    = 6 * time.Hour
	retryCheckInterval      = 15 * time.Minute
)

type buildTrack int

const (
	stableTrack buildTrack = iota
	snapshotTrack
)

type githubRelease struct {
	TagName     string               `json:"tag_name"`
	Name        string               `json:"name"`
	Body        string               `json:"body"`
	Draft       bool                 `json:"draft"`
	Prerelease  bool                 `json:"prerelease"`
	HTMLURL     string               `json:"html_url"`
	PublishedAt time.Time            `json:"published_at"`
	Assets      []githubReleaseAsset `json:"assets"`
}

type githubReleaseAsset struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	Size               int    `json:"size"`
	Digest             string `json:"digest"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type snapshotReleaseCandidate struct {
	TagName     string
	Name        string
	Body        string
	HTMLURL     string
	PublishedAt time.Time
	Asset       githubReleaseAsset
	ChecksumURL string
}

type stableReleaseCandidate struct {
	Version     comparableVersion
	TagName     string
	Name        string
	Body        string
	HTMLURL     string
	PublishedAt time.Time
	Asset       githubReleaseAsset
	ChecksumURL string
	HasAsset    bool
}

type comparableVersion struct {
	base             semver.Version
	revision         uint64
	explicitRevision bool
}

func (version comparableVersion) String() string {
	value := version.base.String()
	if !version.explicitRevision {
		return value
	}
	core := fmt.Sprintf("%d.%d.%d", version.base.Major, version.base.Minor, version.base.Patch)
	return strings.Replace(value, core, fmt.Sprintf("%s.%d", core, version.revision), 1)
}

// parseVersion accepts standard semver and Lite's four-part Agent versions.
// Three-part versions are treated as revision zero during comparison.
func parseVersion(ver string) (comparableVersion, error) {
	ver = strings.TrimSpace(ver)
	ver = strings.TrimPrefix(ver, "v")
	ver = strings.TrimPrefix(ver, "V")

	coreEnd := len(ver)
	if index := strings.IndexAny(ver, "-+"); index >= 0 {
		coreEnd = index
	}
	core := ver[:coreEnd]
	parts := strings.Split(core, ".")
	if len(parts) != 4 {
		base, err := semver.ParseTolerant(ver)
		if err != nil {
			return comparableVersion{}, err
		}
		return comparableVersion{base: base}, nil
	}

	revision, err := strconv.ParseUint(parts[3], 10, 64)
	if err != nil {
		return comparableVersion{}, fmt.Errorf("invalid fourth version segment %q: %w", parts[3], err)
	}
	normalized := strings.Join(parts[:3], ".") + ver[coreEnd:]
	base, err := semver.ParseTolerant(normalized)
	if err != nil {
		return comparableVersion{}, err
	}
	return comparableVersion{base: base, revision: revision, explicitRevision: true}, nil
}

// compareVersions keeps the historical 2.1.x same-release suffix ordering.
// For example, 2.1.62 is the second refresh of 2.1.6, while 2.1.7 is the
// next feature release. Other version lines retain standard semver ordering.
func compareVersions(left, right comparableVersion) int {
	leftBasePatch, leftRevision := versionPatchOrder(left)
	rightBasePatch, rightRevision := versionPatchOrder(right)

	leftBase := left.base
	leftBase.Patch = leftBasePatch
	rightBase := right.base
	rightBase.Patch = rightBasePatch

	if leftBase.Major != rightBase.Major {
		if leftBase.Major < rightBase.Major {
			return -1
		}
		return 1
	}
	if leftBase.Minor != rightBase.Minor {
		if leftBase.Minor < rightBase.Minor {
			return -1
		}
		return 1
	}
	if leftBase.Patch != rightBase.Patch {
		if leftBase.Patch < rightBase.Patch {
			return -1
		}
		return 1
	}
	if leftRevision < rightRevision {
		return -1
	}
	if leftRevision > rightRevision {
		return 1
	}

	// The numeric portions are equal. Compare prerelease identifiers using the
	// existing semver implementation; build metadata remains non-ordering.
	leftBase.Major, leftBase.Minor, leftBase.Patch = 0, 0, 0
	rightBase.Major, rightBase.Minor, rightBase.Patch = 0, 0, 0
	return leftBase.Compare(rightBase)
}

func versionPatchOrder(version comparableVersion) (basePatch, revision uint64) {
	// This compatibility rule starts with the existing 2.1.61 release and is
	// deliberately limited to legacy three-part tags. Explicit four-part tags
	// always use their real patch and revision fields.
	if !version.explicitRevision && version.base.Major == 2 && version.base.Minor == 1 && version.base.Patch >= 61 && version.base.Patch <= 99 {
		return version.base.Patch / 10, version.base.Patch % 10
	}
	return version.base.Patch, version.revision
}

// BumpPatch adds one to the fourth Plus-agent segment (0.0.0.1 -> 0.0.0.2).
func BumpPatch(version string) (string, error) {
	parsed, err := parseVersion(version)
	if err != nil {
		return "", err
	}
	if !parsed.explicitRevision {
		return "", fmt.Errorf("plus-agent version %q must have four numeric segments", version)
	}
	parsed.revision++
	parsed.base.Pre = nil
	parsed.base.Build = nil
	return parsed.String(), nil
}

// needUpdate reports whether latest is newer than current.
func needUpdate(current, latest comparableVersion) bool {
	return compareVersions(latest, current) > 0
}

func detectBuildTrack(version string) buildTrack {
	if strings.HasPrefix(version, snapshotVersionPrefix) {
		return snapshotTrack
	}
	return stableTrack
}

func expectedAssetName(goos, goarch string) string {
	name := fmt.Sprintf("%s-%s-%s", releaseAssetPrefix, goos, goarch)
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

func findReleaseAsset(release githubRelease, assetName string) (githubReleaseAsset, bool) {
	for _, asset := range release.Assets {
		if asset.Name == assetName {
			return asset, true
		}
	}
	return githubReleaseAsset{}, false
}

func findChecksumAssetURL(release githubRelease) string {
	for _, asset := range release.Assets {
		if strings.EqualFold(asset.Name, "SHA256SUMS") || strings.EqualFold(asset.Name, "SHA256SUMS.txt") {
			return asset.BrowserDownloadURL
		}
	}
	return ""
}

func selectLatestSnapshotRelease(releases []githubRelease, assetName string) (snapshotReleaseCandidate, bool) {
	var latest snapshotReleaseCandidate
	found := false

	for _, release := range releases {
		if release.Draft || !release.Prerelease || !strings.HasPrefix(release.TagName, snapshotVersionPrefix) {
			continue
		}

		asset, ok := findReleaseAsset(release, assetName)
		if !ok {
			continue
		}

		candidate := snapshotReleaseCandidate{
			TagName:     release.TagName,
			Name:        release.Name,
			Body:        release.Body,
			HTMLURL:     release.HTMLURL,
			PublishedAt: release.PublishedAt,
			Asset:       asset,
			ChecksumURL: findChecksumAssetURL(release),
		}

		if !found ||
			candidate.PublishedAt.After(latest.PublishedAt) ||
			(candidate.PublishedAt.Equal(latest.PublishedAt) && candidate.TagName > latest.TagName) {
			latest = candidate
			found = true
		}
	}

	return latest, found
}

func selectLatestStableRelease(releases []githubRelease, assetName string) (stableReleaseCandidate, bool) {
	var latest stableReleaseCandidate
	found := false

	for _, release := range releases {
		if release.Draft || release.Prerelease {
			continue
		}

		version, err := parseVersion(strings.TrimSpace(release.TagName))
		if err != nil {
			continue
		}
		if found && compareVersions(version, latest.Version) <= 0 {
			continue
		}

		asset, hasAsset := findReleaseAsset(release, assetName)
		latest = stableReleaseCandidate{
			Version:     version,
			TagName:     release.TagName,
			Name:        release.Name,
			Body:        release.Body,
			HTMLURL:     release.HTMLURL,
			PublishedAt: release.PublishedAt,
			Asset:       asset,
			ChecksumURL: findChecksumAssetURL(release),
			HasAsset:    hasAsset,
		}
		found = true
	}

	return latest, found
}

func snapshotNeedsUpdate(currentVersion string, latest snapshotReleaseCandidate) bool {
	return currentVersion != latest.TagName
}

var isContainerAgent = defaultIsContainerAgent

func defaultIsContainerAgent() bool {
	for _, marker := range []string{containerMarkerPath, liteContainerMarkerPath} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	return false
}

func listUpdateReleases() (owner, repo string, releases []githubRelease, err error) {
	owner, repo, err = splitRepoSlug(Repo)
	if err != nil {
		return "", "", nil, err
	}
	releases, err = listGitHubReleases(owner, repo)
	if err != nil {
		return "", "", nil, err
	}
	return owner, repo, releases, nil
}

func splitRepoSlug(slug string) (string, string, error) {
	parts := strings.Split(slug, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("invalid repo slug %q, expected owner/name", slug)
	}
	return parts[0], parts[1], nil
}

const (
	maxGitHubReleasePages = 10
	maxGitHubAPIBodyBytes = 16 << 20
	maxChecksumFileBytes  = 1 << 20
)

func newGitHubGetRequest(rawURL, accept string) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Lite-Plus-agent")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if token := os.Getenv("GITHUB_TOKEN"); token != "" && isGitHubTokenHost(req.URL.Hostname()) {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func listGitHubReleases(owner, repo string) ([]githubRelease, error) {
	var releases []githubRelease

	for page := 1; page <= maxGitHubReleasePages; page++ {
		endpoint := fmt.Sprintf(
			"%s/repos/%s/%s/releases?per_page=100&page=%d",
			githubAPIBaseURL,
			url.PathEscape(owner),
			url.PathEscape(repo),
			page,
		)
		req, err := newGitHubGetRequest(endpoint, "application/vnd.github+json")
		if err != nil {
			return nil, fmt.Errorf("failed to create GitHub releases request: %w", err)
		}

		client := newUpdateClient(60 * time.Second)
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("failed to list GitHub releases: %w", err)
		}

		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			return nil, fmt.Errorf("GitHub releases API returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}

		var pageReleases []githubRelease
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxGitHubAPIBodyBytes)).Decode(&pageReleases); err != nil {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("failed to decode GitHub releases response: %w", err)
		}
		_ = resp.Body.Close()

		releases = append(releases, pageReleases...)
		if len(pageReleases) < 100 {
			return releases, nil
		}
	}
	return releases, nil
}

func currentExecutablePath() (string, error) {
	cmdPath, err := os.Executable()
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" && !strings.EqualFold(filepath.Ext(cmdPath), ".exe") {
		cmdPath += ".exe"
	}

	stat, err := os.Lstat(cmdPath)
	if err != nil {
		return "", fmt.Errorf("failed to stat %q: %w", cmdPath, err)
	}
	if stat.Mode()&os.ModeSymlink != 0 {
		resolved, err := filepath.EvalSymlinks(cmdPath)
		if err != nil {
			return "", fmt.Errorf("failed to resolve symlink %q for executable: %w", cmdPath, err)
		}
		cmdPath = resolved
	}

	return cmdPath, nil
}

type releaseDownloadTarget struct {
	TagName        string
	AssetName      string
	AssetURL       string
	AssetByteSize  int
	ExpectedSHA256 string
	ChecksumURL    string
}

const (
	maxAgentBinaryBytes        = 128 << 20
	maxUpdateRedirects         = 10
	agentBinaryDownloadTimeout = 10 * time.Minute
)

var (
	newUpdateClient               = newUpdateHTTPClient
	allowInsecureUpdateURLForTest = false
)

func isGitHubTokenHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "api.github.com" || h == "github.com"
}

func isAllowedReleaseAssetHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	switch h {
	case "github.com",
		"api.github.com",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
		"github-releases.githubusercontent.com":
		return true
	default:
		return false
	}
}

func validateReleaseAssetURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid release asset URL: %w", err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("release asset URL missing host")
	}
	if !allowInsecureUpdateURLForTest {
		if !strings.EqualFold(u.Scheme, "https") {
			return nil, fmt.Errorf("refusing non-HTTPS release asset URL scheme %q", u.Scheme)
		}
		if !isAllowedReleaseAssetHost(u.Hostname()) {
			return nil, fmt.Errorf("refusing release asset download from untrusted host %q", u.Hostname())
		}
		if strings.EqualFold(u.Hostname(), "github.com") {
			if err := validateGitHubReleasePath(u.Path); err != nil {
				return nil, err
			}
		}
	}
	return u, nil
}

func validateGitHubReleasePath(rawPath string) error {
	if strings.Contains(rawPath, "..") || strings.Contains(strings.ToLower(rawPath), "%2e") {
		return fmt.Errorf("refusing GitHub URL containing path traversal: %q", rawPath)
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(rawPath, "/"))
	if owner, repo, slugErr := splitRepoSlug(Repo); slugErr == nil {
		expectedPrefix := strings.ToLower(fmt.Sprintf("/%s/%s/releases/download/", owner, repo))
		if !strings.HasPrefix(strings.ToLower(cleaned), expectedPrefix) {
			return fmt.Errorf("refusing GitHub URL outside %s/%s releases: %q", owner, repo, rawPath)
		}
	}
	return nil
}

func parseSHA256Digest(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	return s
}

func parseSHA256SumsForAsset(body []byte, assetName string) (string, error) {
	assetName = strings.TrimSpace(assetName)
	if assetName == "" {
		return "", errors.New("missing asset name for checksum lookup")
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = strings.TrimPrefix(name, "./")
		if name == assetName {
			if digest := parseSHA256Digest(fields[0]); digest != "" {
				return digest, nil
			}
		}
	}
	return "", fmt.Errorf("SHA256SUMS does not contain a valid digest for %q", assetName)
}

func fetchExpectedSHA256FromSums(checksumURL, assetName string) (string, error) {
	parsedURL, err := validateReleaseAssetURL(checksumURL)
	if err != nil {
		return "", err
	}
	req, err := newGitHubGetRequest(parsedURL.String(), "")
	if err != nil {
		return "", fmt.Errorf("create SHA256SUMS request: %w", err)
	}
	client := newUpdateClient(60 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download SHA256SUMS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("SHA256SUMS returned status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("read SHA256SUMS: %w", err)
	}
	if len(data) > maxChecksumFileBytes {
		return "", errors.New("SHA256SUMS exceeds size limit")
	}
	return parseSHA256SumsForAsset(data, assetName)
}

func hasValidExecutableMagic(header []byte, goos string) bool {
	switch goos {
	case "linux", "freebsd":
		return len(header) >= 4 && bytes.Equal(header[:4], []byte{0x7f, 'E', 'L', 'F'})
	case "windows":
		return len(header) >= 2 && header[0] == 'M' && header[1] == 'Z'
	case "darwin":
		if len(header) < 4 {
			return false
		}
		magics := [][]byte{
			{0xfe, 0xed, 0xfa, 0xce},
			{0xfe, 0xed, 0xfa, 0xcf},
			{0xce, 0xfa, 0xed, 0xfe},
			{0xcf, 0xfa, 0xed, 0xfe},
			{0xca, 0xfe, 0xba, 0xbe},
			{0xbe, 0xba, 0xfe, 0xca},
		}
		for _, m := range magics {
			if bytes.Equal(header[:4], m) {
				return true
			}
		}
		return false
	default:
		return len(header) > 0
	}
}

func newUpdateHTTPClient(timeout time.Duration) *http.Client {
	// Always use strict TLS verification for GitHub self-update even if the
	// agent uses --ignore-unsafe-cert to talk to a self-signed Lite panel.
	base := dnsresolver.GetStrictHTTPClient(timeout)
	cloned := *base
	cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxUpdateRedirects {
			return fmt.Errorf("stopped after %d redirects", maxUpdateRedirects)
		}
		if _, err := validateReleaseAssetURL(req.URL.String()); err != nil {
			return fmt.Errorf("redirect blocked: %w", err)
		}
		if !isGitHubTokenHost(req.URL.Hostname()) {
			req.Header.Del("Authorization")
		}
		return nil
	}
	return &cloned
}

func newReleaseDownloadTarget(tagName string, asset githubReleaseAsset, checksumURL string) *releaseDownloadTarget {
	return &releaseDownloadTarget{
		TagName:        tagName,
		AssetName:      asset.Name,
		AssetURL:       asset.BrowserDownloadURL,
		AssetByteSize:  asset.Size,
		ExpectedSHA256: parseSHA256Digest(asset.Digest),
		ChecksumURL:    checksumURL,
	}
}

func releaseDownloadFromSnapshot(candidate snapshotReleaseCandidate) *releaseDownloadTarget {
	return newReleaseDownloadTarget(candidate.TagName, candidate.Asset, candidate.ChecksumURL)
}

func releaseDownloadFromStable(candidate stableReleaseCandidate) *releaseDownloadTarget {
	return newReleaseDownloadTarget(candidate.TagName, candidate.Asset, candidate.ChecksumURL)
}

func resolveExpectedSHA256(rel *releaseDownloadTarget) (string, error) {
	if digest := parseSHA256Digest(rel.ExpectedSHA256); digest != "" {
		return digest, nil
	}
	if strings.TrimSpace(rel.ChecksumURL) != "" {
		return fetchExpectedSHA256FromSums(rel.ChecksumURL, rel.AssetName)
	}
	return "", errors.New("release asset is missing SHA-256 digest and SHA256SUMS")
}

type prefixCaptureWriter struct {
	max int
	buf []byte
}

func (w *prefixCaptureWriter) Write(p []byte) (int, error) {
	if remain := w.max - len(w.buf); remain > 0 {
		if len(p) < remain {
			remain = len(p)
		}
		w.buf = append(w.buf, p[:remain]...)
	}
	return len(p), nil
}

func downloadAndReplaceBinary(rel *releaseDownloadTarget, cmdPath string) error {
	if rel == nil || strings.TrimSpace(rel.AssetURL) == "" {
		return fmt.Errorf("empty release asset URL")
	}
	if rel.AssetByteSize > maxAgentBinaryBytes {
		return fmt.Errorf("release asset size %d exceeds maximum allowed %d bytes", rel.AssetByteSize, maxAgentBinaryBytes)
	}
	parsedURL, err := validateReleaseAssetURL(rel.AssetURL)
	if err != nil {
		return err
	}
	expectedSHA256, shaErr := resolveExpectedSHA256(rel)
	if shaErr != nil {
		return fmt.Errorf("cannot verify release asset integrity: %w", shaErr)
	}

	req, err := newGitHubGetRequest(parsedURL.String(), "application/octet-stream")
	if err != nil {
		return fmt.Errorf("create download request: %w", err)
	}

	client := newUpdateClient(agentBinaryDownloadTimeout)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download release asset: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("download returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	dir := filepath.Dir(cmdPath)
	mode := os.FileMode(0o755)
	if info, statErr := os.Stat(cmdPath); statErr == nil && info.Mode().Perm() != 0 {
		mode = info.Mode().Perm()
	}

	tmpFile, err := os.CreateTemp(dir, ".lite-plus-agent-update-*")
	if err != nil {
		return fmt.Errorf("create temp binary: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	headerCap := &prefixCaptureWriter{max: 4}
	written, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher, headerCap), io.LimitReader(resp.Body, maxAgentBinaryBytes+1))
	if copyErr != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp binary: %w", copyErr)
	}
	headerBuf := headerCap.buf
	headerLen := len(headerBuf)

	if runtime.GOOS != "windows" {
		if err := tmpFile.Chmod(mode); err != nil {
			_ = tmpFile.Close()
			return fmt.Errorf("chmod temp binary: %w", err)
		}
	}
	syncErr := tmpFile.Sync()
	closeErr := tmpFile.Close()
	if syncErr != nil {
		return fmt.Errorf("sync temp binary: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close temp binary: %w", closeErr)
	}
	if written == 0 {
		return fmt.Errorf("downloaded asset is empty")
	}
	if written > maxAgentBinaryBytes {
		return fmt.Errorf("downloaded asset exceeds maximum allowed size")
	}
	if rel.AssetByteSize > 0 && written != int64(rel.AssetByteSize) {
		return fmt.Errorf("downloaded asset size mismatch: got %d, want %d", written, rel.AssetByteSize)
	}
	if !hasValidExecutableMagic(headerBuf[:headerLen], runtime.GOOS) {
		return fmt.Errorf("downloaded asset does not have a valid %s executable header", runtime.GOOS)
	}
	actualSHA256 := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualSHA256), []byte(expectedSHA256)) != 1 {
		return fmt.Errorf("downloaded asset sha256 mismatch: got %s, want %s", actualSHA256, expectedSHA256)
	}

	if err := atomicSwapExecutable(tmpPath, cmdPath); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

func cleanupStaleOldExecutables(cmdPath string) {
	dir := filepath.Dir(cmdPath)
	prefix := "." + filepath.Base(cmdPath) + ".old"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() && (name == prefix || strings.HasPrefix(name, prefix+".")) {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

func randomHexSuffix(numBytes int) string {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func atomicSwapExecutable(tmpPath, cmdPath string) error {
	if runtime.GOOS != "windows" {
		if err := os.Rename(tmpPath, cmdPath); err != nil {
			return fmt.Errorf("replace executable: %w", err)
		}
		return nil
	}
	// On Windows, a running executable cannot be overwritten directly,
	// but it can be renamed out of the way in the same directory.
	// Use a unique .old.<pid>.<rand> suffix so a locked old binary from an
	// earlier run does not block subsequent self-updates.
	cleanupStaleOldExecutables(cmdPath)
	oldPath := filepath.Join(filepath.Dir(cmdPath), fmt.Sprintf(".%s.old.%d.%s", filepath.Base(cmdPath), os.Getpid(), randomHexSuffix(4)))
	if err := os.Rename(cmdPath, oldPath); err != nil {
		return fmt.Errorf("move running executable aside: %w", err)
	}
	if err := os.Rename(tmpPath, cmdPath); err != nil {
		if restoreErr := os.Rename(oldPath, cmdPath); restoreErr != nil {
			return fmt.Errorf("install new executable: %w", errors.Join(err, fmt.Errorf("rollback original executable: %w", restoreErr)))
		}
		return fmt.Errorf("install new executable: %w", err)
	}
	_ = os.Remove(oldPath)
	return nil
}

func nextCheckDelay(lastCheckFailed bool) time.Duration {
	if lastCheckFailed {
		return retryCheckInterval
	}
	return regularCheckInterval
}

func DoUpdateWorks(initialCheckFailed bool) {
	lastCheckFailed := initialCheckFailed
	for {
		timer := time.NewTimer(nextCheckDelay(lastCheckFailed))
		<-timer.C

		if err := CheckAndUpdate(); err != nil {
			log.Println("[ERROR]", err)
			lastCheckFailed = true
			continue
		}
		lastCheckFailed = false
	}
}

func checkAndUpdateStable(currentVersion comparableVersion) error {
	if isContainerAgent() {
		log.Println("Agent is running in a container; skip binary self-update. Pull and recreate the container image instead.")
		return nil
	}

	_, _, releases, err := listUpdateReleases()
	if err != nil {
		return err
	}

	assetName := expectedAssetName(runtime.GOOS, runtime.GOARCH)
	latest, found := selectLatestStableRelease(releases, assetName)
	if !found || !needUpdate(currentVersion, latest.Version) {
		log.Println("Current version is the latest:", CurrentVersion)
		return nil
	}
	if !latest.HasAsset {
		return fmt.Errorf("release %s is available, but asset %s is not ready; retry in %s", latest.TagName, assetName, retryCheckInterval)
	}

	cmdPath, err := currentExecutablePath()
	if err != nil {
		return fmt.Errorf("failed to resolve current executable path: %w", err)
	}

	log.Printf("Will update %s from %s to %s\n", cmdPath, CurrentVersion, latest.TagName)
	if err := replaceAgentBinary(releaseDownloadFromStable(latest), cmdPath); err != nil {
		return fmt.Errorf("failed to update to stable release %s: %w", latest.TagName, err)
	}
	log.Printf("Successfully updated to version %s\n", latest.Version)
	os.Exit(42)
	return nil
}

func checkAndUpdateSnapshot() error {
	if isContainerAgent() {
		log.Println("Snapshot agent is running in a container; skip binary self-update. Refresh the ghcr.io image tagged 'snapshot' instead.")
		return nil
	}

	_, _, releases, err := listUpdateReleases()
	if err != nil {
		return err
	}

	assetName := expectedAssetName(runtime.GOOS, runtime.GOARCH)
	latest, found := selectLatestSnapshotRelease(releases, assetName)
	if !found {
		log.Printf("No suitable snapshot release asset was found for %s. Current snapshot is considered up-to-date.", assetName)
		return nil
	}

	if !snapshotNeedsUpdate(CurrentVersion, latest) {
		log.Println("Current snapshot version is the latest:", CurrentVersion)
		return nil
	}

	cmdPath, err := currentExecutablePath()
	if err != nil {
		return fmt.Errorf("failed to resolve current executable path: %w", err)
	}

	log.Printf("Will update %s from snapshot %s to %s\n", cmdPath, CurrentVersion, latest.TagName)
	if err := replaceAgentBinary(releaseDownloadFromSnapshot(latest), cmdPath); err != nil {
		return fmt.Errorf("failed to update to snapshot %s: %w", latest.TagName, err)
	}

	log.Printf("Successfully updated to snapshot version %s\n", latest.TagName)
	os.Exit(42)
	return nil
}

func updateChannelConfigured() bool {
	repo := strings.TrimSpace(Repo)
	if repo == "" {
		return false
	}
	switch strings.ToLower(repo) {
	case "nuomiiiii/lite-agent", "nuomiiiii/komari-agent":
		return false
	default:
		return true
	}
}

// CheckAndUpdate checks GitHub for a newer agent and applies it.
func CheckAndUpdate() error {
	if !updateChannelConfigured() {
		log.Println("Automatic updates are disabled: Plus update channel is not configured.")
		return nil
	}
	if runtime.GOOS == "windows" {
		if exe, err := currentExecutablePath(); err == nil {
			cleanupStaleOldExecutables(exe)
		}
	}
	if isContainerAgent() {
		if detectBuildTrack(CurrentVersion) == snapshotTrack {
			log.Println("Snapshot agent is running in a container; skip binary self-update. Refresh the ghcr.io image tagged 'snapshot' instead.")
		} else {
			log.Println("Agent is running in a container; skip binary self-update. Pull and recreate the container image instead.")
		}
		return nil
	}
	log.Println("Checking update...")

	if detectBuildTrack(CurrentVersion) == snapshotTrack {
		return checkAndUpdateSnapshot()
	}

	currentVersion, err := parseVersion(CurrentVersion)
	if err != nil {
		return fmt.Errorf("failed to parse current version: %v", err)
	}

	return checkAndUpdateStable(currentVersion)
}

func persistRemoteControlBeforeReplace(cmdPath string) error {
	return remotecontrol.WriteAtomic(remotecontrol.PathForExecutable(cmdPath), flags_pkg.RemoteControlEnabled())
}

var (
	persistRemoteControlState = persistRemoteControlBeforeReplace
	updateBinaryTo            = downloadAndReplaceBinary
)

func replaceAgentBinary(rel *releaseDownloadTarget, cmdPath string) error {
	if err := persistRemoteControlState(cmdPath); err != nil {
		return fmt.Errorf("persist remote-control state before replacing binary: %w", err)
	}
	return updateBinaryTo(rel, cmdPath)
}
