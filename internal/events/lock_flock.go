//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package events

import (
	"errors"
	"os"
	"syscall"
)

// lockNow takes flock(2) on f or says ErrHeld, and does not wait. The lock belongs
// to the open file, so it ends with it, however the process ends.
func lockNow(f *os.File) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) {
		for {
			ferr = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB) // #nosec G115 -- a descriptor is a small number
			if !errors.Is(ferr, syscall.EINTR) {
				return
			}
		}
	}); err != nil {
		return err
	}
	if errors.Is(ferr, syscall.EWOULDBLOCK) {
		return ErrHeld
	}
	return ferr
}
