//go:build windows

package monitoring

import (
	"path/filepath"
	"strings"

	"github.com/nuomiiiii/lite-agent/internal/winpath"
)

// ValidateWindowsMountpoint strictly validates custom mountpoints on Windows so
// a pushed runtime config cannot coerce a SYSTEM-privileged agent into probing
// UNC shares, device namespaces, alternate data streams, or NTFS junctions.
func ValidateWindowsMountpoint(raw string) error {
	mp := strings.TrimSpace(raw)
	if mp == "" {
		return nil
	}
	if err := winpath.ValidatePath(mp, true); err != nil {
		return err
	}
	cleaned := filepath.Clean(mp)
	if err := winpath.ValidatePath(cleaned, true); err != nil {
		return err
	}
	return winpath.RejectReparsePoints(cleaned, true)
}
