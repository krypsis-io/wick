//go:build !unix

package agentproxy

import (
	"errors"
	"io/fs"
	"os"
)

// OpenPrivateFile opens path with flag and perm, as os.OpenFile does. It
// returns an error when path is a symbolic link or the open file is not a
// regular file. This system has no Unix owner or mode bits to check, and the
// symbolic link check is a separate step before the open. A missing file
// gives an error that matches fs.ErrNotExist.
func OpenPrivateFile(path string, flag int, perm fs.FileMode) (*os.File, error) {
	info, err := os.Lstat(path)
	switch {
	case err == nil && info.Mode()&fs.ModeSymlink != 0:
		return nil, errFileSymlink
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	f, err := os.OpenFile(path, flag, perm)
	if err != nil {
		return nil, err
	}
	info, err = f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errFileNotRegular
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
