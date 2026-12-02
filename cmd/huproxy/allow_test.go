package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/gorilla/websocket"
)

func TestDestinationsSet(t *testing.T) {
	for _, s := range []string{"host", "host:", ":22", "::1:22", "[::1]"} {
		if err := (destinations{}).Set(s); err == nil {
			t.Errorf("Set(%q) succeeded, want error", s)
		}
	}
}

func TestDestinationsAllows(t *testing.T) {
	if !(destinations{}).allows("anything", "1") {
		t.Errorf("empty list refuses, want allow")
	}
	d := destinations{}
	for _, s := range []string{"Shell.example.com:22", "[::1]:22", "192.0.2.1:2222"} {
		if err := d.Set(s); err != nil {
			t.Fatalf("Set(%q): %v", s, err)
		}
	}
	for _, test := range []struct {
		host, port string
		want       bool
	}{
		{"shell.example.com", "22", true},
		{"SHELL.EXAMPLE.COM", "22", true},
		{"::1", "22", true},
		{"192.0.2.1", "2222", true},
		{"shell.example.com", "23", false},
		{"shell.example.com", "022", false},
		{"shell.example.com", "ssh", false},
		{"shell.example.com.", "22", false},
		{"[::1]", "22", false},
		{"0:0:0:0:0:0:0:1", "22", false},
		{"192.0.2.1", "22", false},
		{"other.example.com", "22", false},
	} {
		if got := d.allows(test.host, test.port); got != test.want {
			t.Errorf("allows(%q, %q) = %v, want %v", test.host, test.port, got, test.want)
		}
	}
}

func TestHandleProxyAllow(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	m := mux.NewRouter()
	m.HandleFunc("/proxy/{host}/{port}", handleProxy)
	srv := httptest.NewServer(m)
	defer srv.Close()
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/proxy/127.0.0.1/" + port

	old := allowed
	defer func() { allowed = old }()
	for _, test := range []struct {
		allow      string
		wantStatus int
		wantDial   bool
	}{
		{"127.0.0.1:1", http.StatusForbidden, false},
		{"127.0.0.1:" + port, http.StatusSwitchingProtocols, true},
	} {
		allowed = destinations{}
		if err := allowed.Set(test.allow); err != nil {
			t.Fatal(err)
		}
		conn, resp, err := websocket.DefaultDialer.Dial(url, nil)
		if err == nil {
			defer conn.Close()
		}
		if resp == nil || resp.StatusCode != test.wantStatus {
			t.Errorf("-allow %s: got response %v, err %v, want status %d", test.allow, resp, err, test.wantStatus)
		}
		ln.(*net.TCPListener).SetDeadline(time.Now().Add(500 * time.Millisecond))
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
		if dialed := err == nil; dialed != test.wantDial {
			t.Errorf("-allow %s: destination connected = %v, want %v", test.allow, dialed, test.wantDial)
		}
	}
}
