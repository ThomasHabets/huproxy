//go:build !unix

package main

// drainOnSignal does nothing on a system without SIGUSR1.
func drainOnSignal() {}
