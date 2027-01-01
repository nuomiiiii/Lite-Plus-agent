//go:build windows

package winpath

import (
	"errors"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// RejectReparsePoints checks path components for Windows reparse points or
// NTFS junctions. When includeFinal is false only ancestor components are
// checked; when true the final component is checked as well.
func RejectReparsePoints(cleanPath string, includeFinal bool) error {
	cleanPath = filepath.Clean(cleanPath)
	vol := filepath.VolumeName(cleanPath)
	if vol == "" || len(cleanPath) <= len(vol)+1 {
		return nil
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(cleanPath[len(vol):], `\`), `/`)
	if rest == "" {
		return nil
	}
	parts := strings.Split(rest, string(filepath.Separator))
	limit := len(parts) - 1
	if includeFinal {
		limit = len(parts)
	}
	cur := vol + `\`
	for i := 0; i < limit; i++ {
		if parts[i] == "" {
			continue
		}
		cur = filepath.Join(cur, parts[i])
		queryPath := cur
		if len(queryPath) >= 248 && !strings.HasPrefix(queryPath, `\\?\`) {
			queryPath = `\\?\` + queryPath
		}
		ptr, err := windows.UTF16PtrFromString(queryPath)
		if err != nil {
			return err
		}
		attrs, err := windows.GetFileAttributes(ptr)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return nil
			}
			return err
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("paths traversing Windows reparse points or junctions are not allowed")
		}
	}
	return nil
}
