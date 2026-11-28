//go:build !darwin && !linux

package osview

import (
	"errors"
	"io/fs"
)

// On other systems owners, link counts and change times are not read. The
// gateway refuses to run there (R-P2), so these values are never trusted.
func fillSys(fs.FileInfo, *FileInfo) {}

func getxattr(string, string) ([]byte, error) {
	return nil, errors.New("extended attributes are not read on this system")
}
