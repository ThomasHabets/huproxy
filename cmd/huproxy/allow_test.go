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
	for _, s := range []string{
		"host", "host:", ":22", "::1:22", "[::1]",
		"host:0", "host:65536", "host:-1", "host:2z", "host:ssh", "host:**",
		"192.0.2.0/24", "192.0.2.0/33:22", "host/24:22", "[2001:db8::/129]:22",
		"192.0.2.77/24:22", "[2001:db8::1/32]:22", "[::ffff:192.0.2.0/120]:22",
		"*:22", "*.example.com:22",
	} {
		if err := (destinations{}).Set(s); err == nil {
			t.Errorf("Set(%q) succeeded, want error", s)
		}
	}
}

func TestDestinationsString(t *testing.T) {
	d := destinations{}
	for _, s := range []string{
		"Shell.example.com:22", "[::1]:022", "[::ffff:192.0.2.1]:22",
		"198.51.100.0/24:*", "[2001:DB8::/32]:22",
	} {
		if err := d.Set(s); err != nil {
			t.Fatalf("Set(%q): %v", s, err)
		}
	}
	want := "192.0.2.1:22,198.51.100.0/24:*,[2001:db8::/32]:22,[::1]:22,shell.example.com:22"
	if got := d.String(); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestDestinationsAllows(t *testing.T) {
	if !(destinations{}).allows("anything", "ssh") {
		t.Errorf("empty list refuses, want allow")
	}
	d := destinations{}
	for _, s := range []string{
		"Shell.example.com:22", "any.example.com:*", "[::1]:22", "192.0.2.1:2222",
		"198.51.100.0/24:22", "203.0.113.0/24:*", "[2001:db8::/32]:22",
	} {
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
		{"shell.example.com", "022", true},
		{"any.example.com", "65535", true},
		{"::1", "22", true},
		{"0:0:0:0:0:0:0:1", "22", true},
		{"192.0.2.1", "2222", true},
		{"::ffff:192.0.2.1", "2222", true},
		{"198.51.100.0", "22", true},
		{"198.51.100.255", "22", true},
		{"::ffff:198.51.100.7", "22", true},
		{"203.0.113.9", "1", true},
		{"2001:DB8:ffff::1", "22", true},
		{"shell.example.com", "23", false},
		{"shell.example.com", "ssh", false},
		{"shell.example.com.", "22", false},
		{"other.example.com", "22", false},
		{"any.example.com", "0", false},
		{"any.example.com", "65536", false},
		{"[::1]", "22", false},
		{"::1", "23", false},
		{"::2", "22", false},
		{"192.0.2.1", "22", false},
		{"192.0.2.2", "2222", false},
		{"198.51.99.255", "22", false},
		{"198.51.101.0", "22", false},
		{"198.51.100.7", "23", false},
		{"198.51.100.007", "22", false},
		{"198.51.100", "22", false},
		{"3325256711", "22", false},
		{"198.51.100.0/24", "22", false},
		{"203.0.113.9", "22 ", false},
		{"2001:db9::1", "22", false},
		{"2001:db8::1%eth0", "22", false},
	} {
		if got := d.allows(test.host, test.port); got != test.want {
			t.Errorf("allows(%q, %q) = %v, want %v", test.host, test.port, got, test.want)
		}
	}
}

func TestDestinationsMappedIPv4(t *testing.T) {
	d := destinations{}
	if err := d.Set("[::/0]:22"); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"2001:db8::1":      true,
		"192.0.2.1":        false,
		"::ffff:192.0.2.1": false,
		"::ffff:c000:201":  false,
	} {
		if got := d.allows(host, "22"); got != want {
			t.Errorf("allows(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestHandleProxyAllow(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	m := mux.NewRouter()
	m.HandleFunc("/proxy/{host}/{port}", handleProxy)
	srv := httptest.NewServer(m)
	defer srv.Close()
	base := "ws" + strings.TrimPrefix(srv.URL, "http") + "/proxy/"

	old := allowed
	defer func() { allowed = old }()
	for _, test := range []struct {
		allow, host string
		wantStatus  int
	}{
		{"127.0.0.1:1", "127.0.0.1", http.StatusForbidden},
		{"127.0.0.1:" + port, "127.0.0.1", http.StatusSwitchingProtocols},
		{"192.0.2.0/24:*", "127.0.0.1", http.StatusForbidden},
		{"127.0.0.0/8:1", "127.0.0.1", http.StatusForbidden},
		{"127.0.0.0/8:" + port, "127.0.0.1", http.StatusSwitchingProtocols},
		{"127.0.0.1:*", "127.0.0.1", http.StatusSwitchingProtocols},
		{"127.0.0.1:*", "::ffff:127.0.0.1", http.StatusSwitchingProtocols},
		{"[::/0]:*", "::ffff:127.0.0.1", http.StatusForbidden},
	} {
		allowed = destinations{}
		if err := allowed.Set(test.allow); err != nil {
			t.Fatal(err)
		}
		wantDial := test.wantStatus == http.StatusSwitchingProtocols
		conn, resp, err := websocket.DefaultDialer.Dial(base+test.host+"/"+port, nil)
		if err == nil {
			defer conn.Close()
		}
		if resp == nil || resp.StatusCode != test.wantStatus {
			t.Errorf("-allow %s, host %s: got response %v, err %v, want status %d", test.allow, test.host, resp, err, test.wantStatus)
		}
		wait := 20 * time.Millisecond
		if wantDial {
			wait = 5 * time.Second
		}
		ln.(*net.TCPListener).SetDeadline(time.Now().Add(wait))
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
		if dialed := err == nil; dialed != wantDial {
			t.Errorf("-allow %s, host %s: destination connected = %v, want %v", test.allow, test.host, dialed, wantDial)
		}
	}
}
