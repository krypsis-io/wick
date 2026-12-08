package agentproxy

import "errors"

// The checks of OpenPrivateFile. The errors do not name the path, so the
// caller adds it.
var (
	errFileSymlink    = errors.New("the file is a symbolic link")
	errFileNotRegular = errors.New("the file is not a regular file")
)
