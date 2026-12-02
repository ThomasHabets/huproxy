package main

import (
	"runtime"
	"testing"
)

func TestCommandToken(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test commands use sh syntax")
	}
	for _, test := range []struct {
		command string
		want    string
		wantErr bool
	}{
		{"echo ' token '", "token", false},
		{"echo diagnostics >&2; echo token", "token", false},
		{"echo token; exit 3", "", true},
		{"printf '\\n'", "", true},
		{"cat", "", true},
	} {
		got, err := commandToken(test.command)
		if (err != nil) != test.wantErr || got != test.want {
			t.Errorf("commandToken(%q) = %q, %v; want %q, error %v", test.command, got, err, test.want, test.wantErr)
		}
	}
}
