package terminal

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveTerminalWorkingDirectory(t *testing.T) {
	validDir := t.TempDir()
	if got := resolveTerminalWorkingDirectory(validDir); got != validDir {
		t.Fatalf("valid startDir = %q, want %q", got, validDir)
	}

	missingDir := filepath.Join(validDir, "does-not-exist")
	if got := resolveTerminalWorkingDirectory(missingDir); got != terminalWorkingDirectory() {
		t.Fatalf("missing startDir = %q, want fallback %q", got, terminalWorkingDirectory())
	}

	filePath := filepath.Join(validDir, "not-a-dir.txt")
	if err := os.WriteFile(filePath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := resolveTerminalWorkingDirectory(filePath); got != terminalWorkingDirectory() {
		t.Fatalf("file startDir = %q, want fallback %q", got, terminalWorkingDirectory())
	}

	fallback := terminalWorkingDirectory()
	for _, unsafe := range []string{
		`\\127.0.0.1\c$`,
		`//127.0.0.1/c$`,
		"relative/dir",
		"..",
		validDir + "\n",
		validDir + "\x00",
	} {
		if got := resolveTerminalWorkingDirectory(unsafe); got != fallback {
			t.Fatalf("unsafe startDir %q = %q, want fallback %q", unsafe, got, fallback)
		}
	}
}
