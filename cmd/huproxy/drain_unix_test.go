//go:build unix

package main

import (
	"sync"
	"syscall"
	"testing"
)

// The handler lasts as long as the process, so it is set up only once,
// also when the test runs several times (-count).
var drainSignal sync.Once

func TestDrainOnSignal(t *testing.T) {
	_, pings, echo := echoSession(t)
	drainSignal.Do(drainOnSignal)
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	wantDrainPing(t, pings)
	echo("after the signal")
}
