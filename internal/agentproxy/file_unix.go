//go:build unix

package agentproxy

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

// currentUID returns the user that a private file must belong to. A test
// can replace it.
var currentUID = os.Geteuid

// OpenPrivateFile opens path with flag and perm, as os.OpenFile does, but
// does not follow a symbolic link at the last element of path. It checks the
// file on the open descriptor: the file must be a regular file, belong to
// the current user or to root, and give no write permission to the group or
// to other users. A missing file gives an error that matches fs.ErrNotExist.
func OpenPrivateFile(path string, flag int, perm fs.FileMode) (*os.File, error) {
	// O_NONBLOCK stops the open from waiting on a FIFO, which then fails
	// the regular file check. O_TRUNC waits until the checks pass, so a
	// rejected file keeps its contents.
	openFlag := flag&^unix.O_TRUNC | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	fd, err := unix.Open(path, openFlag, uint32(perm.Perm()))
	for errors.Is(err, unix.EINTR) {
		fd, err = unix.Open(path, openFlag, uint32(perm.Perm()))
	}
	if err != nil {
		// With O_NOFOLLOW, FreeBSD gives EMLINK for a symbolic link and
		// other systems give ELOOP.
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK) {
			return nil, errFileSymlink
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	if err := checkPrivateFile(fd); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if flag&unix.O_TRUNC != 0 && flag&unix.O_ACCMODE != unix.O_RDONLY {
		if err := unix.Ftruncate(fd, 0); err != nil {
			_ = unix.Close(fd)
			return nil, &fs.PathError{Op: "truncate", Path: path, Err: err}
		}
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		_ = unix.Close(fd)
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func checkPrivateFile(fd int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return errFileNotRegular
	}
	if uid := st.Uid; uid != uint32(currentUID()) && uid != 0 {
		return errFileOwner(uid)
	}
	if mode := fs.FileMode(st.Mode & 0o777); mode&0o022 != 0 {
		return errFileWritable(mode)
	}
	return nil
}

func errFileWritable(mode fs.FileMode) error {
	return fmt.Errorf("the file can be written by other users (mode %v)", mode.Perm())
}

func errFileOwner(uid uint32) error {
	return fmt.Errorf("the file belongs to another user (uid %d)", uid)
}
