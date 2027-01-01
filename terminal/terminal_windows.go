//go:build windows

package terminal

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/UserExistsError/conpty"
	"golang.org/x/sys/windows"
)

func lookupSystemWindowsShell(name string) (string, error) {
	if sysDir, err := windows.GetSystemDirectory(); err == nil && sysDir != "" {
		var candidate string
		if strings.EqualFold(name, "powershell.exe") {
			candidate = filepath.Join(sysDir, "WindowsPowerShell", "v1.0", "powershell.exe")
		} else if strings.EqualFold(name, "cmd.exe") {
			candidate = filepath.Join(sysDir, "cmd.exe")
		}
		if candidate != "" {
			if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
				return candidate, nil
			}
		}
	}
	return exec.LookPath(name)
}

func newTerminalImplWithDir(startDir string) (*terminalImpl, error) {
	shell := windowsTerminalCommandLine(lookupSystemWindowsShell)

	// 远程 Shell 优先使用请求的起始目录，不存在或非目录时回退到账户主目录。
	workingDir := resolveTerminalWorkingDirectory(startDir)

	// 启动 ConPTY
	tty, err := conpty.Start(shell, conpty.ConPtyWorkDir(workingDir))
	if err != nil {
		return nil, fmt.Errorf("failed to start conpty: %v", err)
	}

	// 设置初始终端大小
	tty.Resize(80, 24)

	return &terminalImpl{
		term: &windowsTerminal{
			tty: tty,
		},
		shellFamily: windowsShellFamily(shell),
	}, nil
}

func resolveTerminalWorkingDirectory(startDir string) string {
	if cleaned, err := ValidateCommandWorkingDir(startDir); err == nil && cleaned != "" {
		if info, statErr := os.Lstat(cleaned); statErr == nil && info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 && info.IsDir() {
			return cleaned
		}
	}
	return terminalWorkingDirectory()
}

func terminalWorkingDirectory() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if info, statErr := os.Stat(home); statErr == nil && info.IsDir() {
			return home
		}
	}
	if executable, err := os.Executable(); err == nil {
		return filepath.Dir(executable)
	}
	return "."
}

type windowsTerminal struct {
	tty    *conpty.ConPty
	closed bool
}

func (t *windowsTerminal) Close() error {
	if t.closed {
		return nil
	}
	if err := t.tty.Close(); err != nil {
		return err
	}
	t.closed = true
	return nil
}

func (t *windowsTerminal) Read(p []byte) (int, error) {
	return t.tty.Read(p)
}

func (t *windowsTerminal) Write(p []byte) (int, error) {
	return t.tty.Write(p)
}

func (t *windowsTerminal) Resize(cols, rows int) error {
	return t.tty.Resize(cols, rows)
}

func (t *windowsTerminal) Wait() error {
	_, err := t.tty.Wait(context.Background())
	return err
}
