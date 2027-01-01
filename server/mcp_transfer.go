package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	pkg_flags "github.com/nuomiiiii/lite-agent/cmd/flags"
	"github.com/nuomiiiii/lite-agent/dnsresolver"
	v2 "github.com/nuomiiiii/lite-agent/protocol/v2"
	"github.com/nuomiiiii/lite-agent/terminal"
	"github.com/nuomiiiii/lite-agent/utils"
)

const (
	mcpTransferDirectionUpload   = "upload"
	mcpTransferDirectionDownload = "download"

	mcpTransferDefaultChunkBytes int64 = 5 << 20
	mcpTransferMaxChunkBytes     int64 = 5 << 20
	mcpTransferCopyBufBytes            = 64 << 10
	mcpTransferMaxConcurrent           = 4

	mcpTransferChunkHTTPTimeout   = 2 * time.Minute
	mcpTransferControlHTTPTimeout = 30 * time.Second
	mcpTransferConfirmHTTPTimeout = 10 * time.Second
	mcpTransferFailReportTimeout  = 10 * time.Second
	mcpTransferDefaultRunTimeout  = 30 * time.Minute
	mcpTransferLeaseExtendWindow  = 15 * time.Second

	mcpTransferMaxChunkRetries   = 3
	mcpTransferMaxConfirmRetries = 2
	mcpTransferMaxTotalRetries   = 16
	mcpTransferDoneMemoryTTL     = 30 * time.Minute
	mcpTransferDoneMemoryMax     = 1024
	mcpTransferMaxErrBodyBytes   = 16 << 10
)

var (
	mcpTransferMu        sync.Mutex
	mcpActiveTransfers   = map[string]struct{}{}
	mcpFinishedTransfers = map[string]time.Time{}

	mcpTransferSlots          = make(chan struct{}, mcpTransferMaxConcurrent)
	mcpTransferRetryBaseDelay = 500 * time.Millisecond
	mcpTransferHTTPClientFn   = defaultMCPTransferHTTPClient

	// Test-only hooks for deterministic concurrency testing around upload commit.
	beforeUploadCommitHook func(transferID string)
	afterUploadStageHook   func(transferID string)
)

type mcpTransferCompleteOutcome int

const (
	completeOutcomeConfirmed mcpTransferCompleteOutcome = iota
	completeOutcomeRejectedTerminal
	completeOutcomeRejectedClient
	completeOutcomeIndeterminate
)

type mcpTransferTerminalHTTPError struct {
	StatusCode int
	State      string
	Message    string
}

func (e *mcpTransferTerminalHTTPError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return fmt.Sprintf("transfer rejected by server (%d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("transfer rejected by server (%d)", e.StatusCode)
}

type mcpTransferNonRetryableError struct {
	Message string
}

func (e *mcpTransferNonRetryableError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// mcpTransferCommitUncertainError indicates that /complete was sent after local
// staging (or for a download), yet neither confirmation nor an authoritative
// rejection could be obtained. Callers must preserve any backup and must not
// report /fail to the server.
type mcpTransferCommitUncertainError struct {
	Target     string
	BackupPath string
	Cause      error
}

func (e *mcpTransferCommitUncertainError) Error() string {
	if e == nil {
		return ""
	}
	if e.Target != "" {
		return fmt.Sprintf("transfer completion outcome uncertain (%v); preserved target=%q backup=%q", e.Cause, e.Target, e.BackupPath)
	}
	return fmt.Sprintf("transfer completion outcome uncertain (%v)", e.Cause)
}

func (e *mcpTransferCommitUncertainError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func defaultMCPTransferHTTPClient(timeout time.Duration) *http.Client {
	base := dnsresolver.GetHTTPClientWithPreference(timeout, flags.PreferIPVersion)
	return &http.Client{
		Transport: base.Transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func validMCPTransferID(id string) bool {
	if !strings.HasPrefix(id, "tr_") || len(id) < 12 || len(id) > 64 {
		return false
	}
	for _, r := range id[3:] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func validMCPTransferSHA256Hex(raw string) bool {
	if len(raw) != 64 {
		return false
	}
	for _, r := range raw {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func claimMCPTransfer(transferID string) bool {
	now := time.Now().UTC()
	mcpTransferMu.Lock()
	defer mcpTransferMu.Unlock()
	pruneFinishedMCPTransfersLocked(now)
	if _, active := mcpActiveTransfers[transferID]; active {
		return false
	}
	if until, done := mcpFinishedTransfers[transferID]; done && until.After(now) {
		return false
	}
	mcpActiveTransfers[transferID] = struct{}{}
	return true
}

func finishMCPTransferClaim(transferID string) {
	now := time.Now().UTC()
	mcpTransferMu.Lock()
	defer mcpTransferMu.Unlock()
	delete(mcpActiveTransfers, transferID)
	pruneFinishedMCPTransfersLocked(now)
	mcpFinishedTransfers[transferID] = now.Add(mcpTransferDoneMemoryTTL)
	for len(mcpFinishedTransfers) > mcpTransferDoneMemoryMax {
		var oldestID string
		var oldest time.Time
		for id, until := range mcpFinishedTransfers {
			if oldestID == "" || until.Before(oldest) {
				oldestID = id
				oldest = until
			}
		}
		delete(mcpFinishedTransfers, oldestID)
	}
}

func pruneFinishedMCPTransfersLocked(now time.Time) {
	for id, until := range mcpFinishedTransfers {
		if !until.After(now) {
			delete(mcpFinishedTransfers, id)
		}
	}
}

func mcpTransferCancelledOrExpired(ctx context.Context, taskID, leaseID string) bool {
	if ctx != nil && ctx.Err() != nil {
		return true
	}
	mcpRunMu.Lock()
	defer mcpRunMu.Unlock()
	if leaseRevokedLocked(leaseID) || operationCancelledLocked(taskID) {
		return true
	}
	run := mcpRuns[strings.TrimSpace(taskID)]
	return run == nil || run.expired
}

func acceptMCPTransfer(params v2.MCPTransferParams) (run bool, ack bool) {
	transferID := strings.TrimSpace(params.TransferID)
	ticket := strings.TrimSpace(params.AgentTicket)
	if !validMCPTransferID(transferID) || ticket == "" {
		return false, false
	}
	taskID := firstNonEmpty(params.TaskID, params.OperationID, transferID)
	if !pkg_flags.RemoteControlEnabled() {
		go reportMCPTransferFail(params, "remote control is disabled.")
		return false, true
	}
	direction := strings.TrimSpace(params.Direction)
	remotePath := strings.TrimSpace(params.Path)
	if direction != mcpTransferDirectionUpload && direction != mcpTransferDirectionDownload {
		go reportMCPTransferFail(params, "unsupported transfer direction")
		return false, true
	}
	if remotePath == "" {
		go reportMCPTransferFail(params, "path is required")
		return false, true
	}
	if direction == mcpTransferDirectionUpload {
		if params.Size < 0 || params.Size > terminal.MaxMCPTransferFileSize {
			go reportMCPTransferFail(params, "file exceeds the 2 GiB transfer limit")
			return false, true
		}
		expectedSHA := strings.ToLower(strings.TrimSpace(params.ExpectedSHA256))
		if expectedSHA != "" && !validMCPTransferSHA256Hex(expectedSHA) {
			go reportMCPTransferFail(params, "invalid expected_sha256")
			return false, true
		}
	}
	startBy := parseMCPDeadline(params.ExecutionLeaseDeadline, params.OperationDeadline, params.ExpiresAt)
	if !startBy.IsZero() && !time.Now().UTC().Before(startBy) {
		return false, true
	}
	if mcpLeaseRevoked(params.LeaseID) || mcpOperationCancelled(taskID) {
		return false, true
	}
	if !claimMCPTransfer(transferID) {
		return false, true
	}
	return true, true
}

func executeMCPTransfer(params v2.MCPTransferParams) {
	transferID := strings.TrimSpace(params.TransferID)
	taskID := firstNonEmpty(params.TaskID, params.OperationID, transferID)
	defer finishMCPTransferClaim(transferID)

	if !pkg_flags.RemoteControlEnabled() {
		reportMCPTransferFail(params, "remote control is disabled.")
		return
	}
	if mcpLeaseRevoked(params.LeaseID) || mcpOperationCancelled(taskID) {
		return
	}

	// OperationDeadline from Lite marks the initial activation window (3 min);
	// once active, Lite extends the transfer until lease expiry as long as
	// chunks continue flowing. Therefore bound the overall transfer run context
	// by ExpiresAt (lease expiry), while registerMCPRun still enforces
	// ExecutionLeaseDeadline and reacts to agent.mcp.renew / cancel / revoke.
	runDeadline := parseMCPDeadline(params.ExpiresAt)
	if runDeadline.IsZero() {
		runDeadline = parseMCPDeadline(params.OperationDeadline)
	}
	timeout := mcpTransferDefaultRunTimeout
	if !runDeadline.IsZero() {
		remain := time.Until(runDeadline)
		if remain <= 0 {
			return
		}
		timeout = remain
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	leaseHoldDeadline := parseMCPDeadline(params.ExecutionLeaseDeadline, params.ExpiresAt)
	registerMCPRun(taskID, params.LeaseID, cancel, leaseHoldDeadline)
	defer func() {
		cancel()
		unregisterMCPRun(taskID)
	}()

	if ctx.Err() != nil {
		return
	}

	select {
	case mcpTransferSlots <- struct{}{}:
		defer func() { <-mcpTransferSlots }()
	case <-ctx.Done():
		return
	}

	var err error
	switch strings.TrimSpace(params.Direction) {
	case mcpTransferDirectionUpload:
		err = runMCPTransferUpload(ctx, taskID, params, runDeadline)
	case mcpTransferDirectionDownload:
		err = runMCPTransferDownload(ctx, params, runDeadline)
	default:
		err = &mcpTransferNonRetryableError{Message: "unsupported transfer direction"}
	}
	if err == nil {
		return
	}

	// Never send /fail when local rollback failed, when /complete outcome is
	// uncertain (server may already have finalized), when terminated due to
	// cancel/revoke/lease-expiry, or when the server already replied with a
	// terminal HTTP status (401/403/404/410).
	var rbFailed *terminal.UploadRollbackError
	if errors.As(err, &rbFailed) {
		log.Printf("MCP transfer %s rollback failed (preserving backup): %v", transferID, rbFailed)
		return
	}
	var uncertain *mcpTransferCommitUncertainError
	if errors.As(err, &uncertain) {
		log.Printf("MCP transfer %s completion uncertain (preserving backup): %v", transferID, uncertain)
		return
	}
	if ctx.Err() != nil || mcpRunExpired(taskID) {
		log.Printf("MCP transfer %s stopped: %v", transferID, err)
		return
	}
	var termErr *mcpTransferTerminalHTTPError
	if errors.As(err, &termErr) {
		log.Printf("MCP transfer %s ended by server: %v", transferID, termErr)
		return
	}
	log.Printf("MCP transfer %s failed: %v", transferID, err)
	reportMCPTransferFail(params, err.Error())
}

func mcpTransferChunkSize(requested int64) int64 {
	if requested <= 0 || requested > mcpTransferMaxChunkBytes {
		return mcpTransferDefaultChunkBytes
	}
	return requested
}

func mcpTransferEndpoint(transferID, suffix string) string {
	base := strings.TrimSuffix(strings.TrimSpace(flags.Endpoint), "/")
	raw := base + "/api/clients/transfers/" + transferID + suffix
	if converted, err := utils.ConvertIDNToASCII(raw); err == nil {
		return converted
	}
	return raw
}

func extendMCPTransferLease(leaseID string, leaseExpires time.Time) {
	leaseID = strings.TrimSpace(leaseID)
	if leaseID == "" {
		return
	}
	next := time.Now().UTC().Add(mcpTransferLeaseExtendWindow)
	if !leaseExpires.IsZero() && leaseExpires.Before(next) {
		next = leaseExpires
	}
	renewMCPLease(leaseID, next)
}

func runMCPTransferUpload(ctx context.Context, taskID string, params v2.MCPTransferParams, leaseExpires time.Time) error {
	transferID := strings.TrimSpace(params.TransferID)
	target, err := terminal.NormalizeMCPTransferPath(params.Path)
	if err != nil {
		return &mcpTransferNonRetryableError{Message: err.Error()}
	}
	existingMode, hasExisting, err := terminal.ValidateMCPTransferUploadTarget(target, params.Overwrite)
	if err != nil {
		return &mcpTransferNonRetryableError{Message: err.Error()}
	}
	expectedSHA := strings.ToLower(strings.TrimSpace(params.ExpectedSHA256))
	if expectedSHA != "" && !validMCPTransferSHA256Hex(expectedSHA) {
		return &mcpTransferNonRetryableError{Message: "invalid expected_sha256"}
	}

	tempFile, err := os.CreateTemp(filepath.Dir(target), ".lite-mcp-upload-*")
	if err != nil {
		return err
	}
	tempPath := tempFile.Name()
	_ = tempFile.Chmod(0o600)
	cleanup := true
	fileClosed := false
	defer func() {
		if !fileClosed {
			_ = tempFile.Close()
		}
		if cleanup {
			if err := os.Remove(tempPath); err != nil && !errors.Is(err, os.ErrNotExist) && runtime.GOOS == "windows" {
				_ = os.Chmod(tempPath, 0o600)
				_ = os.Remove(tempPath)
			}
		}
	}()

	hasher := sha256.New()
	if params.Size > 0 {
		if err := fetchMCPTransferUploadChunks(ctx, params, leaseExpires, tempFile, hasher); err != nil {
			return err
		}
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA != "" && !strings.EqualFold(actualSHA, expectedSHA) {
		return &mcpTransferNonRetryableError{Message: "uploaded file sha256 mismatch"}
	}
	if err := tempFile.Sync(); err != nil {
		return err
	}
	deferReadOnlyPerm := hasExisting && runtime.GOOS == "windows" && existingMode&0o200 == 0
	if hasExisting && !deferReadOnlyPerm {
		_ = tempFile.Chmod(existingMode)
	}
	if err := tempFile.Close(); err != nil {
		return err
	}
	fileClosed = true

	if beforeUploadCommitHook != nil {
		beforeUploadCommitHook(transferID)
	}

	// Commit gate 1: abort before touching the destination if cancelled/revoked/expired.
	if mcpTransferCancelledOrExpired(ctx, taskID, params.LeaseID) {
		return context.Canceled
	}

	staged, err := terminal.StageMCPTransferUploadFile(tempPath, target, params.Overwrite)
	if err != nil {
		// Preserve *terminal.UploadRollbackError verbatim so executeMCPTransfer
		// knows the backup could not be restored and must not report /fail.
		var rbErr *terminal.UploadRollbackError
		if errors.As(err, &rbErr) {
			return err
		}
		return &mcpTransferNonRetryableError{Message: err.Error()}
	}
	cleanup = false
	if deferReadOnlyPerm {
		_ = os.Chmod(target, existingMode)
	}

	if afterUploadStageHook != nil {
		afterUploadStageHook(transferID)
	}

	// Commit gate 2: no /complete request has been sent yet, so if cancellation
	// or expiry raced with staging, we can safely roll back locally.
	if mcpTransferCancelledOrExpired(ctx, taskID, params.LeaseID) {
		if rbErr := staged.Rollback(); rbErr != nil {
			return &terminal.UploadRollbackError{
				Target:      staged.Target(),
				BackupPath:  staged.BackupPath(),
				Cause:       context.Canceled,
				RollbackErr: rbErr,
			}
		}
		return context.Canceled
	}

	outcome, completeErr := postMCPTransferComplete(ctx, params, params.Size, actualSHA)
	switch outcome {
	case completeOutcomeConfirmed:
		if commitErr := staged.Commit(); commitErr != nil {
			log.Printf("MCP transfer %s backup cleanup warning: %v", transferID, commitErr)
		}
		return nil

	case completeOutcomeRejectedTerminal, completeOutcomeRejectedClient:
		// Server authoritatively confirmed the upload is NOT completed; safe to roll back.
		if rbErr := staged.Rollback(); rbErr != nil {
			return &terminal.UploadRollbackError{
				Target:      staged.Target(),
				BackupPath:  staged.BackupPath(),
				Cause:       completeErr,
				RollbackErr: rbErr,
			}
		}
		return completeErr

	default:
		// Outcome remains indeterminate even after independent idempotent
		// confirmation (e.g. persistent 5xx or network outage): server may
		// already be completed, so preserve both target and backup and do NOT
		// roll back or report /fail.
		staged.Preserve()
		return &mcpTransferCommitUncertainError{
			Target:     staged.Target(),
			BackupPath: staged.BackupPath(),
			Cause:      completeErr,
		}
	}
}

func fetchMCPTransferUploadChunks(ctx context.Context, params v2.MCPTransferParams, leaseExpires time.Time, dst io.Writer, hasher hash.Hash) error {
	transferID := strings.TrimSpace(params.TransferID)
	ticket := strings.TrimSpace(params.AgentTicket)
	chunkSize := mcpTransferChunkSize(params.ChunkBytes)
	baseURL := mcpTransferEndpoint(transferID, "/chunks")
	client := mcpTransferHTTPClientFn(mcpTransferChunkHTTPTimeout)
	copyBuf := make([]byte, mcpTransferCopyBufBytes)

	var offset int64
	stalledRetries := 0
	totalRetries := 0

	for offset < params.Size {
		if err := ctx.Err(); err != nil {
			return err
		}
		want := chunkSize
		if remain := params.Size - offset; remain < want {
			want = remain
		}

		written, retryable, err := fetchSingleUploadChunk(ctx, client, baseURL, ticket, offset, want, params.Size, dst, hasher, copyBuf)
		if written > 0 {
			offset += written
			stalledRetries = 0
			extendMCPTransferLease(params.LeaseID, leaseExpires)
		}
		if err == nil {
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !retryable {
			return err
		}
		if written == 0 {
			stalledRetries++
		}
		totalRetries++
		if stalledRetries > mcpTransferMaxChunkRetries || totalRetries > mcpTransferMaxTotalRetries {
			return err
		}
		attempt := stalledRetries
		if attempt == 0 {
			attempt = 1
		}
		if !sleepMCPTransferBackoff(ctx, attempt-1) {
			return ctx.Err()
		}
	}
	return nil
}

// uploadChunkSink writes bytes to the temporary file first and hashes only the
// exact bytes accepted by the file, while capturing local disk errors so they
// are never misclassified as retryable network stream errors.
type uploadChunkSink struct {
	dst     io.Writer
	hasher  hash.Hash
	diskErr error
}

func (s *uploadChunkSink) Write(p []byte) (int, error) {
	n, err := s.dst.Write(p)
	if n > 0 {
		_, _ = s.hasher.Write(p[:n])
	}
	if err != nil {
		s.diskErr = err
		return n, err
	}
	return n, nil
}

func fetchSingleUploadChunk(
	ctx context.Context,
	client *http.Client,
	baseURL, ticket string,
	offset, want, totalSize int64,
	dst io.Writer,
	hasher hash.Hash,
	copyBuf []byte,
) (written int64, retryable bool, err error) {
	reqCtx, cancel := context.WithTimeout(ctx, mcpTransferChunkHTTPTimeout)
	defer cancel()

	reqURL := fmt.Sprintf("%s?offset=%d&length=%d", baseURL, offset, want)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, reqURL, nil)
	if err != nil {
		return 0, false, err
	}
	authorizeAgentRequest(req, flags.Token)
	req.Header.Set("X-Lite-Transfer-Ticket", ticket)
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, false, ctx.Err()
		}
		return 0, true, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errMsg := extractMCPTransferServerError(resp.Body)
		retryable, classified := classifyMCPTransferHTTPStatus(resp.StatusCode, errMsg)
		return 0, retryable, classified
	}

	if hdrSize := strings.TrimSpace(resp.Header.Get("X-Lite-Transfer-Size")); hdrSize != "" {
		parsed, parseErr := strconv.ParseInt(hdrSize, 10, 64)
		if parseErr != nil || parsed != totalSize {
			return 0, false, &mcpTransferNonRetryableError{Message: "server returned mismatched transfer size"}
		}
	}
	if hdrOff := strings.TrimSpace(resp.Header.Get("X-Lite-Transfer-Offset")); hdrOff != "" {
		parsed, parseErr := strconv.ParseInt(hdrOff, 10, 64)
		if parseErr != nil || parsed != offset {
			return 0, false, &mcpTransferNonRetryableError{Message: "server returned mismatched chunk offset"}
		}
	}

	expected := want
	if resp.ContentLength >= 0 {
		if resp.ContentLength > want {
			return 0, false, &mcpTransferNonRetryableError{Message: "server returned chunk exceeding requested length"}
		}
		if resp.ContentLength == 0 {
			return 0, true, errors.New("server returned empty chunk before EOF")
		}
		expected = resp.ContentLength
	}

	sink := &uploadChunkSink{dst: dst, hasher: hasher}
	limited := io.LimitReader(resp.Body, expected+1)
	n, copyErr := io.CopyBuffer(sink, limited, copyBuf)
	if sink.diskErr != nil {
		return n, false, &mcpTransferNonRetryableError{Message: sink.diskErr.Error()}
	}
	if n > expected {
		return 0, false, &mcpTransferNonRetryableError{Message: "server returned more bytes than declared chunk length"}
	}
	if copyErr != nil {
		if ctx.Err() != nil {
			return n, false, ctx.Err()
		}
		return n, true, copyErr
	}
	if n == 0 {
		return 0, true, errors.New("server closed chunk stream without data")
	}
	if n < expected {
		return n, true, io.ErrUnexpectedEOF
	}
	return n, false, nil
}

func runMCPTransferDownload(ctx context.Context, params v2.MCPTransferParams, leaseExpires time.Time) error {
	src, err := terminal.OpenMCPTransferDownloadFile(params.Path)
	if err != nil {
		return &mcpTransferNonRetryableError{Message: err.Error()}
	}
	defer src.Close()

	baseHasher := sha256.New()
	marshaler, ok := baseHasher.(encoding.BinaryMarshaler)
	if !ok {
		return errors.New("sha256 hasher does not support state snapshotting")
	}
	hashState, err := marshaler.MarshalBinary()
	if err != nil {
		return err
	}

	if src.Size > 0 {
		hashState, err = pushMCPTransferDownloadChunks(ctx, params, leaseExpires, src.File, src.Size, hashState)
		if err != nil {
			return err
		}
	}

	// Re-verify file identity, size, and mtime before finalization to catch
	// in-place overwrites, growth, or path replacement during chunk reads.
	if err := src.VerifyUnchanged(); err != nil {
		return &mcpTransferNonRetryableError{Message: err.Error()}
	}

	finalHasher := sha256.New()
	unmarshaler, ok := finalHasher.(encoding.BinaryUnmarshaler)
	if !ok {
		return errors.New("sha256 hasher does not support state restoration")
	}
	if err := unmarshaler.UnmarshalBinary(hashState); err != nil {
		return err
	}
	actualSHA := hex.EncodeToString(finalHasher.Sum(nil))
	outcome, completeErr := postMCPTransferComplete(ctx, params, src.Size, actualSHA)
	if outcome == completeOutcomeConfirmed {
		return nil
	}
	if outcome == completeOutcomeIndeterminate {
		return &mcpTransferCommitUncertainError{Cause: completeErr}
	}
	return completeErr
}

// attemptChunkBodyReader owns a per-attempt SHA-256 hasher and synchronizes all
// mutable fields under mu so asynchronous net/http body reads after an early
// error response can never race with retry state or pollute the committed hash.
type attemptChunkBodyReader struct {
	ctx      context.Context
	section  *io.SectionReader
	expected int64

	mu        sync.Mutex
	hasher    hash.Hash
	readBytes int64
	shortRead bool
	readErr   error
	aborted   bool
	closed    bool
	closeOnce sync.Once
	closedCh  chan struct{}
}

func newAttemptChunkBodyReader(ctx context.Context, file *os.File, offset, chunkLen int64, baseHashState []byte) (*attemptChunkBodyReader, error) {
	h := sha256.New()
	unmarshaler, ok := h.(encoding.BinaryUnmarshaler)
	if !ok {
		return nil, errors.New("sha256 hasher does not support state restoration")
	}
	if err := unmarshaler.UnmarshalBinary(baseHashState); err != nil {
		return nil, err
	}
	return &attemptChunkBodyReader{
		ctx:      ctx,
		section:  io.NewSectionReader(file, offset, chunkLen),
		expected: chunkLen,
		hasher:   h,
		closedCh: make(chan struct{}),
	}, nil
}

func (r *attemptChunkBodyReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.aborted || r.closed {
		return 0, io.ErrClosedPipe
	}
	if r.ctx != nil {
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
	}
	n, err := r.section.Read(p)
	if n > 0 {
		r.readBytes += int64(n)
		_, _ = r.hasher.Write(p[:n])
	}
	if err == io.EOF {
		if r.readBytes < r.expected {
			r.shortRead = true
		}
		return n, io.EOF
	}
	if err != nil {
		r.readErr = err
		return n, err
	}
	return n, nil
}

func (r *attemptChunkBodyReader) Close() error {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	r.closeOnce.Do(func() { close(r.closedCh) })
	return nil
}

func (r *attemptChunkBodyReader) abort() {
	r.mu.Lock()
	r.aborted = true
	r.mu.Unlock()
}

func (r *attemptChunkBodyReader) snapshot(wantHash bool) (readBytes int64, shortRead bool, readErr error, nextHash []byte, hashErr error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	readBytes = r.readBytes
	shortRead = r.shortRead
	readErr = r.readErr
	if wantHash && !shortRead && readErr == nil && readBytes == r.expected {
		if m, ok := r.hasher.(encoding.BinaryMarshaler); ok {
			nextHash, hashErr = m.MarshalBinary()
		} else {
			hashErr = errors.New("sha256 hasher does not support state snapshotting")
		}
	}
	return readBytes, shortRead, readErr, nextHash, hashErr
}

func pushMCPTransferDownloadChunks(
	ctx context.Context,
	params v2.MCPTransferParams,
	leaseExpires time.Time,
	file *os.File,
	totalSize int64,
	initialHashState []byte,
) ([]byte, error) {
	transferID := strings.TrimSpace(params.TransferID)
	ticket := strings.TrimSpace(params.AgentTicket)
	chunkSize := mcpTransferChunkSize(params.ChunkBytes)
	chunksURL := mcpTransferEndpoint(transferID, "/chunks")
	client := mcpTransferHTTPClientFn(mcpTransferChunkHTTPTimeout)

	currentHashState := initialHashState
	var offset int64
	totalRetries := 0
	for offset < totalSize {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		chunkLen := chunkSize
		if remain := totalSize - offset; remain < chunkLen {
			chunkLen = remain
		}

		chunkRetries := 0
		for {
			nextHashState, retryable, pushErr := pushSingleDownloadChunk(ctx, client, chunksURL, ticket, file, offset, chunkLen, totalSize, currentHashState)
			if pushErr == nil {
				currentHashState = nextHashState
				offset += chunkLen
				extendMCPTransferLease(params.LeaseID, leaseExpires)
				break
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !retryable {
				return nil, pushErr
			}
			chunkRetries++
			totalRetries++
			if chunkRetries > mcpTransferMaxChunkRetries || totalRetries > mcpTransferMaxTotalRetries {
				return nil, pushErr
			}
			if !sleepMCPTransferBackoff(ctx, chunkRetries-1) {
				return nil, ctx.Err()
			}
		}
	}
	return currentHashState, nil
}

func pushSingleDownloadChunk(
	ctx context.Context,
	client *http.Client,
	chunksURL, ticket string,
	file *os.File,
	offset, chunkLen, totalSize int64,
	baseHashState []byte,
) (nextHashState []byte, retryable bool, err error) {
	reqCtx, cancel := context.WithTimeout(ctx, mcpTransferChunkHTTPTimeout)
	defer cancel()

	bodyReader, err := newAttemptChunkBodyReader(reqCtx, file, offset, chunkLen, baseHashState)
	if err != nil {
		return nil, false, err
	}

	// Intentionally leave req.GetBody nil so net/http never silently re-reads
	// bodyReader without our outer loop creating a fresh per-attempt hasher.
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, chunksURL, bodyReader)
	if err != nil {
		bodyReader.abort()
		return nil, false, err
	}
	req.ContentLength = chunkLen
	authorizeAgentRequest(req, flags.Token)
	req.Header.Set("X-Lite-Transfer-Ticket", ticket)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, offset+chunkLen-1, totalSize))
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := client.Do(req)
	if err != nil {
		bodyReader.abort()
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		_, shortRead, readErr, _, _ := bodyReader.snapshot(false)
		if shortRead {
			return nil, false, &mcpTransferNonRetryableError{Message: "source file changed during download"}
		}
		if readErr != nil {
			return nil, false, &mcpTransferNonRetryableError{Message: readErr.Error()}
		}
		return nil, true, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		bodyReader.abort()
		errMsg := extractMCPTransferServerError(resp.Body)
		_, shortRead, _, _, _ := bodyReader.snapshot(false)
		if shortRead {
			return nil, false, &mcpTransferNonRetryableError{Message: "source file changed during download"}
		}
		retryable, classified := classifyMCPTransferHTTPStatus(resp.StatusCode, errMsg)
		return nil, retryable, classified
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, mcpTransferMaxErrBodyBytes))

	bodyReader.abort()
	readBytes, shortRead, readErr, nextHash, hashErr := bodyReader.snapshot(true)
	if readErr != nil {
		return nil, false, &mcpTransferNonRetryableError{Message: readErr.Error()}
	}
	if shortRead || readBytes != chunkLen {
		return nil, false, &mcpTransferNonRetryableError{Message: "source file changed during download"}
	}
	if hashErr != nil {
		return nil, false, hashErr
	}
	if hdrOffset := strings.TrimSpace(resp.Header.Get("Upload-Offset")); hdrOffset != "" {
		parsed, parseErr := strconv.ParseInt(hdrOffset, 10, 64)
		if parseErr != nil || parsed != offset+chunkLen {
			return nil, false, &mcpTransferNonRetryableError{Message: "server acknowledged unexpected upload offset"}
		}
	}
	return nextHash, false, nil
}

func expectedMCPCompleteState(direction, state string) bool {
	if direction == mcpTransferDirectionUpload {
		return state == "completed"
	}
	if direction == mcpTransferDirectionDownload {
		return state == "ready" || state == "completed"
	}
	return false
}

func isAuthoritativeIncompleteState(state string) bool {
	switch state {
	case "cancelled", "revoked", "expired", "failed":
		return true
	default:
		return false
	}
}

func sendSingleMCPTransferComplete(
	reqCtx context.Context,
	client *http.Client,
	completeURL, ticket, direction string,
	payload []byte,
	isRetryOrConfirm bool,
) (mcpTransferCompleteOutcome, bool, error) {
	req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodPost, completeURL, bytes.NewReader(payload))
	if reqErr != nil {
		return completeOutcomeRejectedClient, false, reqErr
	}
	authorizeAgentRequest(req, flags.Token)
	req.Header.Set("X-Lite-Transfer-Ticket", ticket)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "identity")

	resp, doErr := client.Do(req)
	if doErr != nil {
		return completeOutcomeIndeterminate, true, doErr
	}
	statusCode := resp.StatusCode
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, mcpTransferMaxErrBodyBytes))
	_ = resp.Body.Close()

	var parsed struct {
		State string `json:"state"`
		Error string `json:"error"`
	}
	trimmed := bytes.TrimSpace(rawBody)
	var unmarshalErr error
	if len(trimmed) > 0 {
		unmarshalErr = json.Unmarshal(trimmed, &parsed)
	}
	state := strings.ToLower(strings.TrimSpace(parsed.State))
	errMsg := strings.TrimSpace(parsed.Error)
	if errMsg == "" && len(trimmed) > 0 && statusCode != http.StatusOK {
		errMsg = string(trimmed)
		if len(errMsg) > 256 {
			errMsg = errMsg[:256]
		}
	}

	if statusCode == http.StatusOK {
		if len(trimmed) == 0 || unmarshalErr != nil {
			return completeOutcomeIndeterminate, true, errors.New("server returned empty or non-JSON 200 response on /complete")
		}
		if expectedMCPCompleteState(direction, state) {
			return completeOutcomeConfirmed, false, nil
		}
		if isAuthoritativeIncompleteState(state) {
			return completeOutcomeRejectedTerminal, false, &mcpTransferTerminalHTTPError{
				StatusCode: http.StatusGone,
				State:      state,
				Message:    fmt.Sprintf("server reported non-completed state %q on /complete", state),
			}
		}
		return completeOutcomeIndeterminate, true, fmt.Errorf("server returned non-authoritative state %q on /complete", state)
	}
	if statusCode == http.StatusGone && direction == mcpTransferDirectionUpload && state == "completed" {
		return completeOutcomeConfirmed, false, nil
	}

	retryable, classified := classifyMCPTransferHTTPStatus(statusCode, errMsg)
	if retryable {
		return completeOutcomeIndeterminate, true, classified
	}
	// A proxy or a disabled service may reject a retry even after the first
	// request committed. Only an explicit terminal state resolves that ambiguity.
	if isRetryOrConfirm && !isAuthoritativeIncompleteState(state) {
		return completeOutcomeIndeterminate, false, classified
	}
	var termErr *mcpTransferTerminalHTTPError
	if errors.As(classified, &termErr) {
		termErr.State = state
		return completeOutcomeRejectedTerminal, false, termErr
	}
	return completeOutcomeRejectedClient, false, classified
}

func postMCPTransferComplete(ctx context.Context, params v2.MCPTransferParams, size int64, sha256Hex string) (mcpTransferCompleteOutcome, error) {
	transferID := strings.TrimSpace(params.TransferID)
	ticket := strings.TrimSpace(params.AgentTicket)
	direction := strings.TrimSpace(params.Direction)
	completeURL := mcpTransferEndpoint(transferID, "/complete")
	client := mcpTransferHTTPClientFn(mcpTransferControlHTTPTimeout)

	payload, err := json.Marshal(struct {
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256,omitempty"`
	}{
		Size:   size,
		SHA256: sha256Hex,
	})
	if err != nil {
		return completeOutcomeRejectedClient, err
	}

	sentAtLeastOnce := false
	var lastErr error
	for attempt := 0; attempt <= mcpTransferMaxChunkRetries; attempt++ {
		if ctx.Err() != nil {
			if !sentAtLeastOnce {
				return completeOutcomeRejectedTerminal, ctx.Err()
			}
			lastErr = ctx.Err()
			break
		}
		isRetry := sentAtLeastOnce
		sentAtLeastOnce = true
		reqCtx, cancel := context.WithTimeout(ctx, mcpTransferControlHTTPTimeout)
		outcome, retryable, sendErr := sendSingleMCPTransferComplete(reqCtx, client, completeURL, ticket, direction, payload, isRetry)
		cancel()

		if outcome != completeOutcomeIndeterminate {
			return outcome, sendErr
		}
		lastErr = sendErr
		if !retryable || ctx.Err() != nil {
			break
		}
		if attempt < mcpTransferMaxChunkRetries && !sleepMCPTransferBackoff(ctx, attempt) {
			lastErr = ctx.Err()
			break
		}
	}

	// Because at least one /complete request was sent and its outcome is
	// indeterminate (e.g. lost response, 5xx, or cancellation mid-flight), run
	// a short independent idempotent confirmation probe before deciding whether
	// to commit, roll back, or preserve the backup in an uncertain state.
	confirmClient := mcpTransferHTTPClientFn(mcpTransferConfirmHTTPTimeout)
	for attempt := 0; attempt < mcpTransferMaxConfirmRetries; attempt++ {
		if attempt > 0 {
			time.Sleep(mcpTransferRetryBaseDelay)
		}
		confirmCtx, cancel := context.WithTimeout(context.Background(), mcpTransferConfirmHTTPTimeout)
		outcome, retryable, confirmErr := sendSingleMCPTransferComplete(confirmCtx, confirmClient, completeURL, ticket, direction, payload, true)
		cancel()
		if outcome != completeOutcomeIndeterminate {
			return outcome, confirmErr
		}
		if confirmErr != nil {
			lastErr = confirmErr
		}
		if !retryable {
			break
		}
	}
	return completeOutcomeIndeterminate, lastErr
}

func reportMCPTransferFail(params v2.MCPTransferParams, reason string) {
	transferID := strings.TrimSpace(params.TransferID)
	ticket := strings.TrimSpace(params.AgentTicket)
	if !validMCPTransferID(transferID) || ticket == "" {
		return
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "agent transfer failed"
	}
	if len(reason) > 512 {
		reason = reason[:512]
	}
	payload, err := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: reason})
	if err != nil {
		return
	}

	failURL := mcpTransferEndpoint(transferID, "/fail")
	client := mcpTransferHTTPClientFn(mcpTransferFailReportTimeout)
	for attempt := 0; attempt < 2; attempt++ {
		reqCtx, cancel := context.WithTimeout(context.Background(), mcpTransferFailReportTimeout)
		req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodPost, failURL, bytes.NewReader(payload))
		if reqErr != nil {
			cancel()
			return
		}
		authorizeAgentRequest(req, flags.Token)
		req.Header.Set("X-Lite-Transfer-Ticket", ticket)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept-Encoding", "identity")

		resp, doErr := client.Do(req)
		if doErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, mcpTransferMaxErrBodyBytes))
			status := resp.StatusCode
			_ = resp.Body.Close()
			cancel()
			if status == http.StatusOK || status == http.StatusGone || status == http.StatusNotFound || status == http.StatusUnauthorized || status == http.StatusForbidden {
				return
			}
			if status < 500 && status != http.StatusTooManyRequests && status != http.StatusRequestTimeout {
				return
			}
		} else {
			cancel()
		}
		if attempt == 0 {
			time.Sleep(mcpTransferRetryBaseDelay)
		}
	}
}

func classifyMCPTransferHTTPStatus(statusCode int, message string) (retryable bool, err error) {
	switch statusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone:
		return false, &mcpTransferTerminalHTTPError{StatusCode: statusCode, Message: message}
	case http.StatusRequestTimeout, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if message == "" {
			message = fmt.Sprintf("server returned HTTP %d", statusCode)
		}
		return true, errors.New(message)
	default:
		if statusCode >= 300 && statusCode < 400 {
			return false, &mcpTransferNonRetryableError{Message: fmt.Sprintf("unexpected HTTP redirect (%d)", statusCode)}
		}
		if message == "" {
			message = fmt.Sprintf("server returned HTTP %d", statusCode)
		}
		return false, &mcpTransferNonRetryableError{Message: message}
	}
}

func extractMCPTransferServerError(body io.Reader) string {
	if body == nil {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(body, mcpTransferMaxErrBodyBytes))
	if err != nil {
		return ""
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	var parsed struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(trimmed, &parsed); err == nil && strings.TrimSpace(parsed.Error) != "" {
		return strings.TrimSpace(parsed.Error)
	}
	text := string(trimmed)
	if len(text) > 256 {
		text = text[:256]
	}
	return text
}

func sleepMCPTransferBackoff(ctx context.Context, attempt int) bool {
	delay := mcpTransferRetryBaseDelay
	if delay <= 0 {
		delay = 10 * time.Millisecond
	}
	for i := 0; i < attempt; i++ {
		delay *= 2
		if delay > 5*time.Second {
			delay = 5 * time.Second
			break
		}
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
