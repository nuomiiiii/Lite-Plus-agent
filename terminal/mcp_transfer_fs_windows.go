//go:build windows

package terminal

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/nuomiiiii/lite-agent/internal/winpath"
	"golang.org/x/sys/windows"
)

const (
	// SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS prevents a SYSTEM-privileged
	// CreateFile call from exposing an impersonation token if a local user
	// races a named-pipe or RPC Control junction.
	winSecuritySQOSAnonymous = 0x00100000
)

func openRegularFileNoFollow(path string) (*os.File, error) {
	if err := winpath.RejectReparsePoints(path, false); err != nil {
		return nil, err
	}
	openPath := filepath.Clean(path)
	if len(openPath) >= 248 && !strings.HasPrefix(openPath, `\\?\`) {
		openPath = `\\?\` + openPath
	}
	pathPtr, err := windows.UTF16PtrFromString(openPath)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_ATTRIBUTE_NORMAL|winSecuritySQOSAnonymous,
		0,
	)
	if err != nil {
		return nil, err
	}
	fileType, err := windows.GetFileType(handle)
	if err != nil || fileType != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("only regular files can be downloaded")
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, err
	}
	const disallowedAttrs = windows.FILE_ATTRIBUTE_REPARSE_POINT | windows.FILE_ATTRIBUTE_DIRECTORY | windows.FILE_ATTRIBUTE_DEVICE
	if info.FileAttributes&disallowedAttrs != 0 {
		_ = windows.CloseHandle(handle)
		return nil, errors.New("only regular files can be downloaded")
	}
	return os.NewFile(uintptr(handle), path), nil
}
