package terminal

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nuomiiiii/lite-agent/internal/winpath"
)

func TestValidateWindowsFilePathRejectsUNCAndDevicePaths(t *testing.T) {
	bad := []string{
		`\\attacker.example\share\file.txt`,
		`//attacker.example/share/file.txt`,
		`/\attacker.example\share\file.txt`,
		`\/attacker.example/share/file.txt`,
		`\\.\pipe\lsass`,
		`\\?\C:\Windows\System32\config\SAM`,
		`\Windows\System32`,
		`/Windows/System32`,
		`C:relative.txt`,
		`1:\bad`,
		`C:\tmp\CON`,
		`C:\tmp\nul.txt`,
		`C:\tmp\COM1 `,
		`C:\tmp\file.txt:hidden`,
		`C:\dir::$INDEX_ALLOCATION`,
		`C:\tmp\j.`,
		`C:\tmp\j.\file.txt`,
		`C:\tmp\j \file.txt`,
	}
	for _, p := range append(append([]string(nil), bad...), `C:\tmp\j `) {
		if err := winpath.ValidatePath(p, false); err == nil {
			t.Fatalf("winpath.ValidatePath(%q, false) = nil, want error", p)
		}
	}
	good := []string{
		`C:\Users\Admin\file.txt`,
		`D:/Projects/data.bin`,
		`relative\file.txt`,
		`C:\Users\.\Admin\..\file.txt`,
	}
	for _, p := range good {
		if err := winpath.ValidatePath(p, false); err != nil {
			t.Fatalf("winpath.ValidatePath(%q, false) unexpected error: %v", p, err)
		}
	}
	if runtime.GOOS == "windows" {
		for _, p := range bad {
			if _, err := NormalizeMCPTransferPath(p); err == nil {
				t.Fatalf("NormalizeMCPTransferPath(%q) = nil on Windows, want error", p)
			}
		}
	}
}

func TestOpenRegularFileNoFollowOpensNormalFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := openRegularFileNoFollow(path)
	if err != nil {
		t.Fatalf("openRegularFileNoFollow(normal): %v", err)
	}
	_ = f.Close()

	// Opening a directory must fail on Windows/Unix regular-file guard.
	if fDir, err := openRegularFileNoFollow(dir); err == nil {
		_ = fDir.Close()
		if runtime.GOOS == "windows" {
			t.Fatal("openRegularFileNoFollow(directory) succeeded on Windows, want error")
		}
	}
}

func TestValidateUploadTargetRejectsFinalReparsePointWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows reparse point test")
	}
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real-target")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(dir, "final-junction")
	out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", junction, realDir).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(junction) })

	if err := validateUploadTarget(junction, true); err == nil {
		t.Fatalf("validateUploadTarget(%q, true) = nil, want reparse point error", junction)
	}
	// Non-existent target under normal directory remains valid.
	newFile := filepath.Join(dir, "brand-new.txt")
	if err := validateUploadTarget(newFile, false); err != nil {
		t.Fatalf("validateUploadTarget(new file) unexpected error: %v", err)
	}
}

func TestOpenRegularFileNoFollowLongPathWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows long path test")
	}
	base := t.TempDir()
	targetDir := filepath.Join(base, "real-target")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "secret.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	deep := base
	seg := strings.Repeat("d", 40)
	for len(deep) < 255 {
		deep = filepath.Join(deep, seg)
	}
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}

	longFile := filepath.Join(deep, "regular-long-file.txt")
	if len(longFile) < 260 {
		t.Fatalf("expected longFile len >= 260, got %d (%q)", len(longFile), longFile)
	}
	if err := os.WriteFile(`\\?\`+longFile, []byte("long-path-content"), 0o600); err != nil {
		t.Fatalf("write long file: %v", err)
	}

	f, err := openRegularFileNoFollow(longFile)
	if err != nil {
		t.Fatalf("openRegularFileNoFollow(long regular file) failed: %v", err)
	}
	data, readErr := io.ReadAll(f)
	_ = f.Close()
	if readErr != nil || string(data) != "long-path-content" {
		t.Fatalf("read long regular file = %q, err=%v", string(data), readErr)
	}

	longJunction := filepath.Join(deep, "junction-leaf")
	if len(longJunction) < 260 {
		t.Fatalf("expected longJunction len >= 260, got %d (%q)", len(longJunction), longJunction)
	}
	out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", `\\?\`+longJunction, targetDir).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J on long path failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(`\\?\` + longJunction) })

	if jf, err := openRegularFileNoFollow(longJunction); err == nil {
		_ = jf.Close()
		t.Fatalf("openRegularFileNoFollow(%q) succeeded on junction, want error", longJunction)
	}
	fileViaJunction := filepath.Join(longJunction, "secret.txt")
	if jf, err := openRegularFileNoFollow(fileViaJunction); err == nil {
		_ = jf.Close()
		t.Fatalf("openRegularFileNoFollow(%q) succeeded through long junction, want error", fileViaJunction)
	}
}

func TestCopyDirectoryRejectsNestedJunctionWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows junction copy test")
	}
	base := t.TempDir()
	secretDir := filepath.Join(base, "secret-outside")
	if err := os.MkdirAll(secretDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretDir, "secret.txt"), []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	srcDir := filepath.Join(base, "src")
	nestedParent := filepath.Join(srcDir, "sub")
	if err := os.MkdirAll(nestedParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "normal.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	nestedJunction := filepath.Join(nestedParent, "escape-junction")
	out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", nestedJunction, secretDir).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(nestedJunction) })

	dst1 := filepath.Join(base, "dst-via-copyPathCtx")
	if err := copyPathCtx(context.Background(), srcDir, dst1); err == nil {
		t.Fatal("copyPathCtx accepted directory containing nested NTFS junction")
	}
	if _, err := os.Stat(dst1); !os.IsNotExist(err) {
		t.Fatalf("rejected copy left destination %q behind (stat err=%v)", dst1, err)
	}

	dst2 := filepath.Join(base, "dst-via-copyDirectory")
	if err := copyDirectory(context.Background(), srcDir, dst2); err == nil {
		t.Fatal("copyDirectory accepted directory containing nested NTFS junction")
	}
	if _, err := os.Stat(dst2); !os.IsNotExist(err) {
		t.Fatalf("rejected copyDirectory left destination %q behind (stat err=%v)", dst2, err)
	}
}

func TestResolveTerminalWorkingDirectoryRejectsJunctionWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows junction working dir test")
	}
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(base, "junc")
	out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", junction, realDir).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(junction) })

	if got := resolveTerminalWorkingDirectory(junction); got != terminalWorkingDirectory() {
		t.Fatalf("resolveTerminalWorkingDirectory(junction) = %q, want fallback %q", got, terminalWorkingDirectory())
	}
}

func TestRemoveFileAllowReadOnlyRestoresModeOnFailureWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows read-only remove restore test")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked-readonly.txt")
	if err := os.WriteFile(locked, []byte("locked"), 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })

	// Holding an open handle prevents os.Remove on Windows (sharing violation).
	f, err := os.Open(locked)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if err := removeFileAllowReadOnly(locked); err == nil {
		t.Fatal("expected removeFileAllowReadOnly to fail on open locked file")
	}
	info, err := os.Lstat(locked)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o200 != 0 {
		t.Fatalf("expected original read-only mode to be restored after failed remove, got mode=%o", info.Mode().Perm())
	}
}
