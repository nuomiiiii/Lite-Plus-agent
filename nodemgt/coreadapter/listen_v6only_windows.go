//go:build windows

package coreadapter

import (
	"errors"

	"golang.org/x/sys/windows"
)

func setIPv6Only(fd uintptr) error {
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_V6ONLY, 1)
}

func isPlatformAddrInUse(err error) bool {
	return errors.Is(err, windows.WSAEADDRINUSE)
}
