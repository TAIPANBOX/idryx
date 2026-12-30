//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd)

package events

import "os"

// lockNow does nothing where flock(2) does not exist, which among the release
// targets is Windows: there, one process a journal is for the operator to keep.
func lockNow(*os.File) error { return nil }
