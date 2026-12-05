package main

import (
	"net/http/httptest"
	"testing"
)

func TestCheckOrigin(t *testing.T) {
	r := httptest.NewRequest("GET", "http://proxy.example.com/proxy/shell.example.com/22", nil)
	if !checkOrigin(r) {
		t.Errorf("request without Origin refused")
	}
	for _, o := range []string{"https://evil.example", "http://proxy.example.com", "null", ""} {
		r.Header.Set("Origin", o)
		if checkOrigin(r) {
			t.Errorf("request with Origin %q accepted", o)
		}
	}
}
