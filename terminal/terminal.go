package terminal

import (
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	pkg_flags "github.com/nuomiiiii/lite-agent/cmd/flags"
	"github.com/nuomiiiii/lite-agent/internal/winpath"
)

// Terminal 接口定义平台特定的终端操作
type Terminal interface {
	Close() error
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Resize(cols, rows int) error
	Wait() error
}

// terminalImpl 封装终端和平台特定逻辑
type terminalImpl struct {
	term        Terminal
	shellFamily string
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

// ValidateCommandWorkingDir validates an explicit working directory requested
// for command execution (such as MCP exec cwd) before assigning cmd.Dir.
func ValidateCommandWorkingDir(raw string) (string, error) {
	if hasControlRune(raw) {
		return "", errors.New("working directory contains control characters")
	}
	dir := strings.TrimSpace(raw)
	if dir == "" {
		return "", nil
	}
	if len(dir) > 1024 {
		return "", errors.New("working directory path is too long")
	}
	if runtime.GOOS == "windows" {
		if err := winpath.ValidatePath(dir, true); err != nil {
			return "", err
		}
		cleaned := filepath.Clean(dir)
		if err := winpath.ValidatePath(cleaned, true); err != nil {
			return "", err
		}
		if err := winpath.RejectReparsePoints(cleaned, true); err != nil {
			return "", err
		}
		return cleaned, nil
	}
	if !filepath.IsAbs(dir) || strings.HasPrefix(dir, "//") {
		return "", errors.New("working directory must be an absolute path")
	}
	return filepath.Clean(dir), nil
}

func remoteControlEnabled() bool {
	return pkg_flags.RemoteControlEnabled()
}

// gracefulShutdown 尝试优雅地关闭终端
func gracefulShutdown(term Terminal) {
	//  Ctrl+C
	for i := 0; i < 3; i++ {
		if _, err := term.Write([]byte{3}); err != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}

	time.Sleep(200 * time.Millisecond)

	//  Ctrl+D (EOF)
	term.Write([]byte{4})
	time.Sleep(100 * time.Millisecond)

	term.Write([]byte("exit\n"))
	time.Sleep(100 * time.Millisecond)
}
