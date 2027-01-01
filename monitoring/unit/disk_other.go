//go:build !windows

package monitoring

// ValidateWindowsMountpoint is a no-op on non-Windows platforms.
func ValidateWindowsMountpoint(string) error {
	return nil
}
