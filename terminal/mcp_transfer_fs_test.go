package terminal

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestNormalizeMCPTransferPathRejectsRootAndNull(t *testing.T) {
	if _, err := NormalizeMCPTransferPath("a\x00b"); err == nil {
		t.Fatal("expected null byte path to fail")
	}
	if _, err := NormalizeMCPTransferPath(filesystemRoots()[0]); err == nil {
		t.Fatal("expected filesystem root to be rejected")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "sample.bin")
	got, err := NormalizeMCPTransferPath(target)
	if err != nil {
		t.Fatalf("normalize valid path: %v", err)
	}
	if got != filepath.Clean(target) {
		t.Fatalf("got %q, want %q", got, filepath.Clean(target))
	}
}

func TestStageCommitAndRollbackMCPTransferUploadTarget(t *testing.T) {
	dir := t.TempDir()

	// Reject directory destination.
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ValidateMCPTransferUploadTarget(subDir, true); err == nil {
		t.Fatal("expected directory upload target to fail")
	}

	// New file destination: stage then rollback removes newly created file.
	target := filepath.Join(dir, "upload.bin")
	mode, existed, err := ValidateMCPTransferUploadTarget(target, false)
	if err != nil {
		t.Fatalf("validate new file: %v", err)
	}
	if existed || mode != 0o600 {
		t.Fatalf("new file existed=%v mode=%o, want false 0600", existed, mode)
	}

	tmp0 := filepath.Join(dir, ".tmp-0")
	if err := os.WriteFile(tmp0, []byte("rolled-back-new"), 0o600); err != nil {
		t.Fatal(err)
	}
	stagedNew, err := StageMCPTransferUploadFile(tmp0, target, false)
	if err != nil {
		t.Fatalf("stage new file: %v", err)
	}
	if err := stagedNew.Rollback(); err != nil {
		t.Fatalf("rollback new file: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("expected newly created file to be removed on rollback")
	}

	// Stage and commit new file.
	tmp1 := filepath.Join(dir, ".tmp-1")
	if err := os.WriteFile(tmp1, []byte("first-version"), 0o640); err != nil {
		t.Fatal(err)
	}
	staged1, err := StageMCPTransferUploadFile(tmp1, target, false)
	if err != nil {
		t.Fatalf("stage new file for commit: %v", err)
	}
	if err := staged1.Commit(); err != nil {
		t.Fatalf("commit new file: %v", err)
	}

	// Existing file rejected when overwrite=false.
	if _, _, err := ValidateMCPTransferUploadTarget(target, false); err == nil {
		t.Fatal("expected existing file without overwrite to fail")
	}

	// Existing file accepted when overwrite=true and preserves permission bits;
	// rollback must restore original contents and remove backup.
	mode, existed, err = ValidateMCPTransferUploadTarget(target, true)
	if err != nil {
		t.Fatalf("validate existing file with overwrite: %v", err)
	}
	if !existed {
		t.Fatal("expected existed=true for existing regular file")
	}
	if runtime.GOOS != "windows" && mode != 0o640 {
		t.Fatalf("preserved mode = %o, want 0640", mode)
	}

	tmp2 := filepath.Join(dir, ".tmp-2")
	if err := os.WriteFile(tmp2, []byte("second-version-rolled-back"), mode); err != nil {
		t.Fatal(err)
	}
	stagedRollback, err := StageMCPTransferUploadFile(tmp2, target, true)
	if err != nil {
		t.Fatalf("stage overwrite for rollback: %v", err)
	}
	if err := stagedRollback.Rollback(); err != nil {
		t.Fatalf("rollback overwrite: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "first-version" {
		t.Fatalf("target content after rollback = %q, want first-version", string(got))
	}

	// Stage overwrite and commit removes backup and keeps new contents.
	tmp3 := filepath.Join(dir, ".tmp-3")
	if err := os.WriteFile(tmp3, []byte("third-version"), mode); err != nil {
		t.Fatal(err)
	}
	stagedCommit, err := StageMCPTransferUploadFile(tmp3, target, true)
	if err != nil {
		t.Fatalf("stage overwrite for commit: %v", err)
	}
	if err := stagedCommit.Commit(); err != nil {
		t.Fatalf("commit overwrite: %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "third-version" {
		t.Fatalf("target content after commit = %q, want third-version", string(got))
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 { // subdir + upload.bin
		t.Fatalf("expected no leftover backup files, found %d entries", len(entries))
	}

	// Symlink destination rejected even with overwrite=true.
	linkPath := filepath.Join(dir, "link.bin")
	if err := os.Symlink(target, linkPath); err == nil {
		if _, _, err := ValidateMCPTransferUploadTarget(linkPath, true); err == nil {
			t.Fatal("expected symlink upload target to be rejected")
		}
	}
}

func TestOpenMCPTransferDownloadFileAndVerifyUnchanged(t *testing.T) {
	dir := t.TempDir()

	// Regular non-empty file.
	regular := filepath.Join(dir, "data.bin")
	if err := os.WriteFile(regular, []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}
	df, err := OpenMCPTransferDownloadFile(regular)
	if err != nil {
		t.Fatalf("open regular file: %v", err)
	}
	if df.Path != filepath.Clean(regular) || df.Size != 11 {
		_ = df.Close()
		t.Fatalf("got cleaned=%q size=%d, want %q 11", df.Path, df.Size, filepath.Clean(regular))
	}
	if err := df.VerifyUnchanged(); err != nil {
		_ = df.Close()
		t.Fatalf("unchanged file failed verify: %v", err)
	}

	// Same-length in-place overwrite with updated mtime is detected.
	if err := os.WriteFile(regular, []byte("HELLO WORLD"), 0o644); err != nil {
		_ = df.Close()
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(regular, future, future)
	if err := df.VerifyUnchanged(); err == nil {
		_ = df.Close()
		t.Fatal("expected same-length overwrite to fail VerifyUnchanged")
	}
	_ = df.Close()

	// Path replacement via rename is detected via SameFile.
	df2, err := OpenMCPTransferDownloadFile(regular)
	if err != nil {
		t.Fatalf("reopen regular file: %v", err)
	}
	replacement := filepath.Join(dir, "replacement.bin")
	if err := os.WriteFile(replacement, []byte("HELLO WORLD"), 0o644); err != nil {
		_ = df2.Close()
		t.Fatal(err)
	}
	_ = os.Chtimes(replacement, future, future)
	if err := os.Rename(replacement, regular); err != nil {
		if runtime.GOOS != "windows" || !os.IsPermission(err) {
			_ = df2.Close()
			t.Fatal(err)
		}
		// Windows may deny replacing an open file. Compare the same open
		// handle against the replacement path to exercise the identity check.
		df2.Path = replacement
	}
	if err := df2.VerifyUnchanged(); err == nil {
		_ = df2.Close()
		t.Fatal("expected path replacement to fail VerifyUnchanged")
	}
	_ = df2.Close()

	// Zero-byte regular file.
	empty := filepath.Join(dir, "empty.bin")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	ef, err := OpenMCPTransferDownloadFile(empty)
	if err != nil {
		t.Fatalf("open empty file: %v", err)
	}
	if ef.Size != 0 || ef.VerifyUnchanged() != nil {
		_ = ef.Close()
		t.Fatalf("empty file size=%d", ef.Size)
	}
	_ = ef.Close()

	// Directory rejected.
	if d, err := OpenMCPTransferDownloadFile(dir); err == nil {
		_ = d.Close()
		t.Fatal("expected directory download to be rejected")
	}

	// Symlink rejected.
	linkPath := filepath.Join(dir, "symlink.bin")
	if err := os.Symlink(regular, linkPath); err == nil {
		if lf, err := OpenMCPTransferDownloadFile(linkPath); err == nil {
			_ = lf.Close()
			t.Fatal("expected symlink download to be rejected")
		}
	}
}

func TestStageUploadRestoreFailureReturnsUploadRollbackError(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.bin")
	tmp := filepath.Join(dir, ".tmp-upload")
	if err := os.WriteFile(target, []byte("precious-original"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp, []byte("new-upload"), 0o600); err != nil {
		t.Fatal(err)
	}

	calls := 0
	restore := SetStageUploadRenameHookForTest(func(oldpath, newpath string) error {
		calls++
		if calls == 1 {
			// Move target -> backup succeeds.
			return os.Rename(oldpath, newpath)
		}
		// Both temp -> target and backup -> target fail.
		return os.ErrPermission
	})
	defer restore()

	staged, err := StageMCPTransferUploadFile(tmp, target, true)
	if staged != nil {
		t.Fatalf("expected nil staged handle on failure, got %+v", staged)
	}
	var rbErr *UploadRollbackError
	if err == nil || !errors.As(err, &rbErr) {
		t.Fatalf("expected *UploadRollbackError, got %T: %v", err, err)
	}
	if rbErr.Target != target || rbErr.BackupPath == "" {
		t.Fatalf("unexpected rollback error fields: target=%q backup=%q", rbErr.Target, rbErr.BackupPath)
	}
	backupData, readErr := os.ReadFile(rbErr.BackupPath)
	if readErr != nil || string(backupData) != "precious-original" {
		t.Fatalf("backup file must be preserved intact, err=%v data=%q", readErr, string(backupData))
	}
}

func TestStagedMCPTransferUploadReservesOnlyItsDestination(t *testing.T) {
	dir := t.TempDir()
	stage := func(name, dest string) (*StagedMCPTransferUpload, error) {
		t.Helper()
		tmp := filepath.Join(dir, name)
		if err := os.WriteFile(tmp, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		return StageMCPTransferUploadFile(tmp, filepath.Join(dir, dest), true)
	}
	first, err := stage("first", "target")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Preserve()
	if _, err := stage("overlap", "target"); err == nil {
		t.Fatal("overlapping upload replaced an unconfirmed file")
	}
	other, err := stage("other", "second-target")
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Commit(); err != nil {
		t.Fatal(err)
	}
	first.Preserve()
	next, err := stage("next", "target")
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Rollback(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(first.Target()); err != nil || string(data) != "first" {
		t.Fatalf("preserved file = %q, err = %v", data, err)
	}
}

func TestStageMCPTransferUploadReadOnlyTempLinkCleansTempAndPreservesMode(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, ".tmp-ro")
	target := filepath.Join(dir, "dest-ro.bin")
	if err := os.WriteFile(tmp, []byte("read-only-payload"), 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(tmp, 0o600)
		_ = os.Chmod(target, 0o600)
	})

	staged, err := StageMCPTransferUploadFile(tmp, target, true)
	if err != nil {
		t.Fatalf("StageMCPTransferUploadFile: %v", err)
	}
	if err := staged.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %q to be unlinked, stat err=%v", tmp, err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "read-only-payload" {
		t.Fatalf("target = %q, err=%v", got, err)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm()&0o200 != 0 {
		t.Fatalf("expected read-only mode preserved on target, mode=%o err=%v", info.Mode().Perm(), err)
	}
}
