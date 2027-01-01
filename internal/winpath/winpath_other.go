//go:build !windows

package winpath

// RejectReparsePoints is a no-op on non-Windows platforms.
func RejectReparsePoints(string, bool) error {
	return nil
}
