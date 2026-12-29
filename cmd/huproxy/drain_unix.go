//go:build unix

package main

import (
	"os"
	"os/signal"
	"syscall"

	log "github.com/sirupsen/logrus"
)

// drainOnSignal asks the clients of the open sessions to leave every time
// the process receives SIGUSR1.
func drainOnSignal() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)
	go func() {
		for range ch {
			n := open.drain()
			log.Infof("SIGUSR1: asked the clients of %d sessions to leave", n)
		}
	}()
}
