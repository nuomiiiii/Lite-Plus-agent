package terminal

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// MaxMCPTransferFileSize matches the per-file size cap enforced by Lite's HTTP
// MCP file transfer data plane (2 GiB).
const MaxMCPTransferFileSize = maxFileTransferSize

var stageUploadRenameFn = os.Rename

// A pending rollback owns the destination until the server decision is settled.
var stagedUploadTargets sync.Map

// SetStageUploadRenameHookForTest overrides os.Rename used during upload
// staging/rollback and returns a restore function. For tests only.
func SetStageUploadRenameHookForTest(fn func(oldpath, newpath string) error) func() {
	old := stageUploadRenameFn
	if fn != nil {
		stageUploadRenameFn = fn
	} else {
		stageUploadRenameFn = os.Rename
	}
	return func() {
		stageUploadRenameFn = old
	}
}

// UploadRollbackError reports that an upload replacement could not be restored
// cleanly after a failure, leaving the host destination/backup in an uncertain
// state. Callers must preserve the backup path and must not report a clean
// transfer failure to the server.
type UploadRollbackError struct {
	Target      string
	BackupPath  string
	Cause       error
	RollbackErr error
}

func (e *UploadRollbackError) Error() string {
	if e == nil {
		return ""
	}
	if e.Cause != nil {
		return fmt.Sprintf("upload staging/finalization failed (%v) and rollback failed (%v); target=%q backup=%q", e.Cause, e.RollbackErr, e.Target, e.BackupPath)
	}
	return fmt.Sprintf("upload rollback failed (%v); target=%q backup=%q", e.RollbackErr, e.Target, e.BackupPath)
}

func (e *UploadRollbackError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.RollbackErr
}

// StagedMCPTransferUpload tracks a locally staged upload replacement so the
// caller can either finalize (drop backup) once the server acknowledges
// /complete, or roll back to the previous filesystem state on confirmed
// cancel/rejection.
type StagedMCPTransferUpload struct {
	target     string
	key        string
	backupPath string
	existed    bool
	stagedInfo os.FileInfo
	done       bool
}

// Target returns the normalized destination path of the staged upload.
func (s *StagedMCPTransferUpload) Target() string {
	if s == nil {
		return ""
	}
	return s.target
}

// BackupPath returns the preserved same-directory backup path, if any.
func (s *StagedMCPTransferUpload) BackupPath() string {
	if s == nil {
		return ""
	}
	return s.backupPath
}

// Preserve releases the destination without changing either file when the
// server could not confirm whether the upload completed.
func (s *StagedMCPTransferUpload) Preserve() {
	if s == nil || s.done {
		return
	}
	s.done = true
	stagedUploadTargets.Delete(s.key)
}

// Commit finalizes the staged replacement by removing any preserved backup.
func (s *StagedMCPTransferUpload) Commit() error {
	if s == nil || s.done {
		return nil
	}
	defer s.Preserve()
	if s.backupPath == "" {
		return nil
	}
	if err := removeFileAllowReadOnly(s.backupPath); err != nil {
		return err
	}
	return nil
}

// Rollback restores the pre-staging target file (when overwriting) or removes
// the newly created target file. On failure it returns *UploadRollbackError
// and preserves any backup file on disk.
func (s *StagedMCPTransferUpload) Rollback() error {
	if s == nil || s.done {
		return nil
	}
	defer s.Preserve()
	if !s.existed {
		if s.stagedInfo != nil {
			if curInfo, statErr := os.Lstat(s.target); statErr == nil && !os.SameFile(s.stagedInfo, curInfo) {
				// Another process replaced target after we staged it; do not delete their file.
				return nil
			}
		}
		if err := removeFileAllowReadOnly(s.target); err != nil {
			return &UploadRollbackError{
				Target:      s.target,
				BackupPath:  s.backupPath,
				RollbackErr: err,
			}
		}
		return nil
	}
	if s.backupPath == "" {
		return &UploadRollbackError{
			Target:      s.target,
			RollbackErr: errors.New("missing backup file"),
		}
	}
	if s.stagedInfo != nil {
		if curInfo, statErr := os.Lstat(s.target); statErr == nil && !os.SameFile(s.stagedInfo, curInfo) {
			return &UploadRollbackError{
				Target:      s.target,
				BackupPath:  s.backupPath,
				RollbackErr: errors.New("destination was modified by another process after staging"),
			}
		}
	}
	if runtime.GOOS != "windows" {
		if err := stageUploadRenameFn(s.backupPath, s.target); err != nil {
			return &UploadRollbackError{
				Target:      s.target,
				BackupPath:  s.backupPath,
				RollbackErr: err,
			}
		}
		return nil
	}
	discardID, err := newTransferID()
	if err != nil {
		return &UploadRollbackError{
			Target:      s.target,
			BackupPath:  s.backupPath,
			RollbackErr: err,
		}
	}
	discardPath := filepath.Join(filepath.Dir(s.target), ".lite-mcp-discard-"+discardID)
	movedTarget := false
	if err := stageUploadRenameFn(s.target, discardPath); err == nil {
		movedTarget = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return &UploadRollbackError{
			Target:      s.target,
			BackupPath:  s.backupPath,
			RollbackErr: err,
		}
	}
	if err := stageUploadRenameFn(s.backupPath, s.target); err != nil {
		var restoreErr error
		if movedTarget {
			restoreErr = stageUploadRenameFn(discardPath, s.target)
		}
		return &UploadRollbackError{
			Target:      s.target,
			BackupPath:  s.backupPath,
			RollbackErr: errors.Join(err, restoreErr),
		}
	}
	if movedTarget {
		_ = removeFileAllowReadOnly(discardPath)
	}
	return nil
}

// MCPTransferDownloadFile holds an opened regular file together with its
// initial identity and metadata snapshot so the caller can detect mid-transfer
// modifications (in-place overwrite, growth, truncation, or path replacement).
type MCPTransferDownloadFile struct {
	File        *os.File
	Path        string
	Size        int64
	initialInfo os.FileInfo
}

// Close closes the underlying file descriptor.
func (d *MCPTransferDownloadFile) Close() error {
	if d == nil || d.File == nil {
		return nil
	}
	return d.File.Close()
}

// VerifyUnchanged re-checks the open file descriptor and path identity/metadata
// against the snapshot recorded when the download started.
func (d *MCPTransferDownloadFile) VerifyUnchanged() error {
	if d == nil || d.File == nil || d.initialInfo == nil {
		return errors.New("source file changed during download")
	}
	finfo, err := d.File.Stat()
	if err != nil {
		return errors.New("source file changed during download")
	}
	if !finfo.Mode().IsRegular() || finfo.Size() != d.Size || !finfo.ModTime().Equal(d.initialInfo.ModTime()) {
		return errors.New("source file changed during download")
	}
	linfo, err := os.Lstat(d.Path)
	if err != nil {
		return errors.New("source file changed during download")
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() || !os.SameFile(d.initialInfo, linfo) {
		return errors.New("source file changed during download")
	}
	if linfo.Size() != d.Size || !linfo.ModTime().Equal(d.initialInfo.ModTime()) {
		return errors.New("source file changed during download")
	}
	return nil
}

// NormalizeMCPTransferPath normalizes a remote transfer path using the same
// rules as the interactive file manager and rejects filesystem roots.
func NormalizeMCPTransferPath(raw string) (string, error) {
	cleaned, err := normalizeFilePath(raw)
	if err != nil {
		return "", err
	}
	if isFilesystemRoot(cleaned) {
		return "", errors.New("filesystem roots cannot be transferred")
	}
	return cleaned, nil
}

// ValidateMCPTransferUploadTarget verifies that target is a safe destination
// for an HTTP upload (not a root, symlink, directory, or special file, and
// obeying overwrite). When an existing regular file will be replaced, its
// permission bits are returned so the caller can preserve them.
func ValidateMCPTransferUploadTarget(target string, overwrite bool) (fs.FileMode, bool, error) {
	if isFilesystemRoot(target) {
		return 0, false, errors.New("filesystem roots cannot be overwritten")
	}
	if err := validateUploadTarget(target, overwrite); err != nil {
		return 0, false, err
	}
	info, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return 0o600, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return info.Mode().Perm(), true, nil
}

func canonicalStageTargetKey(target string) string {
	clean := filepath.Clean(target)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil && resolvedDir != "" {
		clean = filepath.Join(resolvedDir, base)
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		clean = strings.ToLower(clean)
	}
	return clean
}

// StageMCPTransferUploadFile re-validates target and places tempPath at target
// while keeping a same-directory backup of any replaced file until Commit or
// Rollback is called. If moving tempPath into place fails and restoring the
// backup also fails, *UploadRollbackError is returned with Target and BackupPath.
func StageMCPTransferUploadFile(tempPath, target string, overwrite bool) (staged *StagedMCPTransferUpload, err error) {
	key := canonicalStageTargetKey(target)
	if _, busy := stagedUploadTargets.LoadOrStore(key, struct{}{}); busy {
		return nil, errors.New("another upload is committing to this destination")
	}
	defer func() {
		if err != nil {
			stagedUploadTargets.Delete(key)
		}
	}()

	if isFilesystemRoot(target) {
		return nil, errors.New("filesystem roots cannot be overwritten")
	}
	if err := validateUploadTarget(target, overwrite); err != nil {
		return nil, err
	}
	_, statErr := os.Lstat(target)
	if errors.Is(statErr, os.ErrNotExist) {
		if !overwrite {
			if err := linkOrRenameNewFile(tempPath, target); err != nil {
				return nil, err
			}
			stagedInfo, _ := os.Lstat(target)
			return &StagedMCPTransferUpload{target: target, key: key, stagedInfo: stagedInfo}, nil
		}
		// Prefer non-clobbering link first even when overwrite=true so a file
		// created concurrently after Lstat is backed up rather than silently
		// overwritten without rollback protection.
		if linkErr := linkAndUnlinkTemp(tempPath, target); linkErr == nil {
			stagedInfo, _ := os.Lstat(target)
			return &StagedMCPTransferUpload{target: target, key: key, stagedInfo: stagedInfo}, nil
		} else if !errors.Is(linkErr, os.ErrExist) {
			// On filesystems without hard links (e.g. FAT/9p), re-check whether
			// target appeared concurrently before falling back to rename.
			if _, reStatErr := os.Lstat(target); errors.Is(reStatErr, os.ErrNotExist) {
				if err := stageUploadRenameFn(tempPath, target); err != nil {
					return nil, err
				}
				stagedInfo, _ := os.Lstat(target)
				return &StagedMCPTransferUpload{target: target, key: key, stagedInfo: stagedInfo}, nil
			} else if reStatErr != nil {
				return nil, reStatErr
			}
		}
		// Target appeared concurrently: re-validate and proceed with backup-based overwrite.
		if err := validateUploadTarget(target, true); err != nil {
			return nil, err
		}
	} else if statErr != nil {
		return nil, statErr
	}
	if !overwrite {
		return nil, errors.New("destination already exists")
	}
	backupID, err := newTransferID()
	if err != nil {
		return nil, err
	}
	backupPath := filepath.Join(filepath.Dir(target), ".lite-mcp-backup-"+backupID)
	// On Unix, prefer linking target -> backupPath followed by atomic rename(tempPath, target)
	// so target never transiently disappears (no ENOENT window). Fall back to two-step rename
	// on Windows or filesystems that reject hard links.
	linkedBackup := false
	if runtime.GOOS != "windows" {
		if linkErr := os.Link(target, backupPath); linkErr == nil {
			linkedBackup = true
		}
	}
	if !linkedBackup {
		if err := stageUploadRenameFn(target, backupPath); err != nil {
			return nil, err
		}
	}
	if err := stageUploadRenameFn(tempPath, target); err != nil {
		if linkedBackup {
			_ = os.Remove(backupPath)
			return nil, err
		}
		if restoreErr := stageUploadRenameFn(backupPath, target); restoreErr != nil {
			return nil, &UploadRollbackError{
				Target:      target,
				BackupPath:  backupPath,
				Cause:       err,
				RollbackErr: restoreErr,
			}
		}
		return nil, err
	}
	stagedInfo, _ := os.Lstat(target)
	return &StagedMCPTransferUpload{
		target:     target,
		key:        key,
		backupPath: backupPath,
		existed:    true,
		stagedInfo: stagedInfo,
	}, nil
}

func linkAndUnlinkTemp(tempPath, target string) error {
	var restorePerm fs.FileMode
	if runtime.GOOS == "windows" {
		if info, err := os.Lstat(tempPath); err == nil && info.Mode().Perm()&0o200 == 0 {
			restorePerm = info.Mode().Perm()
			_ = os.Chmod(tempPath, 0o600)
		}
	}
	if err := os.Link(tempPath, target); err != nil {
		if restorePerm != 0 {
			_ = os.Chmod(tempPath, restorePerm)
		}
		return err
	}
	var unlinkErr error
	for attempt := 0; attempt < 3; attempt++ {
		unlinkErr = removeFileAllowReadOnly(tempPath)
		if unlinkErr == nil {
			break
		}
		time.Sleep(time.Duration(attempt+1) * 15 * time.Millisecond)
	}
	if unlinkErr != nil {
		log.Printf("terminal: failed to unlink temp upload file %q after linking to %q: %v", tempPath, target, unlinkErr)
	}
	if restorePerm != 0 {
		_ = os.Chmod(target, restorePerm)
	}
	return nil
}

func linkOrRenameNewFile(tempPath, target string) error {
	if err := linkAndUnlinkTemp(tempPath, target); err == nil {
		return nil
	} else if errors.Is(err, os.ErrExist) {
		return errors.New("destination already exists")
	}
	// Fallback for filesystems that do not support hard links (e.g. FAT/9p).
	if _, err := os.Lstat(target); err == nil {
		return errors.New("destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return stageUploadRenameFn(tempPath, target)
}

// OpenMCPTransferDownloadFile validates and opens a regular file for HTTP
// chunked download, guarding against symlinks, directories, special files,
// Lstat->Open TOCTOU swaps, and files exceeding MaxMCPTransferFileSize.
func OpenMCPTransferDownloadFile(rawPath string) (*MCPTransferDownloadFile, error) {
	cleaned, err := NormalizeMCPTransferPath(rawPath)
	if err != nil {
		return nil, err
	}
	linfo, err := os.Lstat(cleaned)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, errors.New("only regular files can be downloaded")
	}
	if linfo.Size() < 0 || linfo.Size() > MaxMCPTransferFileSize {
		return nil, fmt.Errorf("file exceeds the %d byte transfer limit", MaxMCPTransferFileSize)
	}
	file, err := openRegularFileNoFollow(cleaned)
	if err != nil {
		return nil, err
	}
	finfo, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !finfo.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("only regular files can be downloaded")
	}
	if !os.SameFile(linfo, finfo) {
		_ = file.Close()
		return nil, errors.New("file changed while opening")
	}
	if finfo.Size() < 0 || finfo.Size() > MaxMCPTransferFileSize {
		_ = file.Close()
		return nil, fmt.Errorf("file exceeds the %d byte transfer limit", MaxMCPTransferFileSize)
	}
	return &MCPTransferDownloadFile{
		File:        file,
		Path:        cleaned,
		Size:        finfo.Size(),
		initialInfo: finfo,
	}, nil
}
