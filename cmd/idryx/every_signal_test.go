//go:build !windows

package main

import (
	"syscall"
	"testing"
	"time"
)

type signalClock struct {
	*fakeClock
	sig   syscall.Signal
	t     *testing.T
	waits int
}

// After sends the process the signal instead of letting the wait end.
func (c *signalClock) After(time.Duration) <-chan time.Time {
	c.waits++
	if err := syscall.Kill(syscall.Getpid(), c.sig); err != nil {
		c.t.Error(err)
	}
	return nil
}

func TestEveryASignalBetweenPassesEndsTheRunWithoutAnError(t *testing.T) {
	path := agentsAt(t, botAdmin)
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(sig.String(), func(t *testing.T) {
			c := &signalClock{fakeClock: &fakeClock{}, sig: sig, t: t}
			old := detectClock
			detectClock = c
			t.Cleanup(func() { detectClock = old })
			stdout, stderr, err := detectEvery(t, "1h", path)
			if err != nil {
				t.Fatalf("after %v: %v\n%s", sig, err, stderr)
			}
			if c.waits != 1 || passes(stdout) != 1 {
				t.Errorf("%d wait(s), %d pass(es); want the signal to end the first wait", c.waits, passes(stdout))
			}
		})
	}
}
