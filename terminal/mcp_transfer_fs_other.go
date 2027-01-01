//go:build !unix && !windows

package terminal

import "os"

func openRegularFileNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}
