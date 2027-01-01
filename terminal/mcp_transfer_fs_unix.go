//go:build unix

package terminal

import (
	"errors"
	"os"
	"syscall"
)

// openRegularFileNoFollow opens path without following symlinks and without
// blocking on FIFOs or special device nodes, then restores blocking I/O once
// the descriptor is verified to be a regular file.
func openRegularFileNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, errors.New("only regular files can be downloaded")
		}
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("failed to open regular file")
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("only regular files can be downloaded")
	}
	if err := syscall.SetNonblock(fd, false); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
