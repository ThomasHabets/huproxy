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
		"192.0.2.256:22", "010.0.0.1:22", "0177.0.0.1:22", "2130706433:22", "0x7f000001:22",
		"0x7f.0.0.1:22", "192.0.2:22", "example.123:22", "example.0x1f.:22",
		"ho st:22", "foo%bar:22", "host..example.com:22", ".example.com:22",
		"h\xffst:22", "\u212aernel.example.com:22", "[fe80::1%eth0]:22",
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
		"fqdn.example.com.:22", "_srv.x-1.example:65535",
	} {
		if err := d.Set(s); err != nil {
			t.Fatalf("Set(%q): %v", s, err)
		}
	}
	want := "192.0.2.1:22,198.51.100.0/24:*,[2001:db8::/32]:22,[::1]:22," +
		"_srv.x-1.example:65535,fqdn.example.com.:22,shell.example.com:22"
	if got := d.String(); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestDestinationsCheck(t *testing.T) {
	if host, port, ok := (destinations{}).check("Anything", "ssh"); !ok || host != "Anything" || port != "ssh" {
		t.Errorf("empty list: got %q, %q, %v, want the request unchanged", host, port, ok)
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
		want       string
	}{
		{"shell.example.com", "22", "shell.example.com:22"},
		{"SHELL.EXAMPLE.COM", "22", "shell.example.com:22"},
		{"shell.example.com", "022", "shell.example.com:22"},
		{"any.example.com", "65535", "any.example.com:65535"},
		{"::1", "22", "[::1]:22"},
		{"0:0:0:0:0:0:0:1", "22", "[::1]:22"},
		{"192.0.2.1", "2222", "192.0.2.1:2222"},
		{"::ffff:192.0.2.1", "2222", "192.0.2.1:2222"},
		{"198.51.100.0", "22", "198.51.100.0:22"},
		{"198.51.100.255", "22", "198.51.100.255:22"},
		{"::ffff:198.51.100.7", "22", "198.51.100.7:22"},
		{"203.0.113.9", "1", "203.0.113.9:1"},
		{"2001:DB8:ffff::1", "22", "[2001:db8:ffff::1]:22"},
		{"shell.example.com", "23", ""},
		{"shell.example.com", "ssh", ""},
		{"shell.example.com.", "22", ""},
		{"other.example.com", "22", ""},
		{"\u212aernel.example.com", "22", ""},
		{"any.example.com", "0", ""},
		{"any.example.com", "65536", ""},
		{"[::1]", "22", ""},
		{"::1", "23", ""},
		{"::2", "22", ""},
		{"192.0.2.1", "22", ""},
		{"192.0.2.2", "2222", ""},
		{"198.51.99.255", "22", ""},
		{"198.51.101.0", "22", ""},
		{"198.51.100.7", "23", ""},
		{"198.51.100.007", "22", ""},
		{"198.51.100", "22", ""},
		{"3325256711", "22", ""},
		{"198.51.100.0/24", "22", ""},
		{"203.0.113.9", "22 ", ""},
		{"2001:db9::1", "22", ""},
		{"2001:db8::1%eth0", "22", ""},
	} {
		host, port, ok := d.check(test.host, test.port)
		got := ""
		if ok {
			got = net.JoinHostPort(host, port)
		}
		if got != test.want {
			t.Errorf("check(%q, %q) = %q, want %q", test.host, test.port, got, test.want)
		}
	}
}

func TestDestinationsNameIsNotFolded(t *testing.T) {
	d := destinations{}
	if err := d.Set("kernel.example.com:22"); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"\u212aernel.example.com", "kernel.example.com\x00", "kern\xffl.example.com"} {
		if _, _, ok := d.check(host, "22"); ok {
			t.Errorf("check(%q) allowed, want refusal", host)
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
		if _, _, got := d.check(host, "22"); got != want {
			t.Errorf("check(%q) = %v, want %v", host, got, want)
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
		{"", "127.0.0.1", http.StatusSwitchingProtocols},
		{"127.0.0.1:1", "127.0.0.1", http.StatusForbidden},
		{"127.0.0.1:" + port, "127.0.0.1", http.StatusSwitchingProtocols},
		{"192.0.2.0/24:*", "127.0.0.1", http.StatusForbidden},
		{"127.0.0.0/8:1", "127.0.0.1", http.StatusForbidden},
		{"127.0.0.0/8:" + port, "127.0.0.1", http.StatusSwitchingProtocols},
		{"127.0.0.1:*", "127.0.0.1", http.StatusSwitchingProtocols},
		{"127.0.0.1:*", "::ffff:127.0.0.1", http.StatusSwitchingProtocols},
		{"[::/0]:*", "::ffff:127.0.0.1", http.StatusForbidden},
		{"127.0.0.1:*", "%31%32%37.0.0.1", http.StatusSwitchingProtocols},
		{"127.0.0.1:*", "127.0.0.01", http.StatusForbidden},
		{"kernel.example.com:*", "%E2%84%AAernel.example.com", http.StatusForbidden},
	} {
		allowed = destinations{}
		if test.allow != "" {
			if err := allowed.Set(test.allow); err != nil {
				t.Fatal(err)
			}
		}
		wantDial := test.wantStatus == http.StatusSwitchingProtocols
		conn, resp, err := websocket.DefaultDialer.Dial(base+test.host+"/"+port, nil)
		if err == nil {
			defer conn.Close()
		}
		if resp == nil || resp.StatusCode != test.wantStatus {
			t.Errorf("-allow %q, host %s: got response %v, err %v, want status %d", test.allow, test.host, resp, err, test.wantStatus)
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
			t.Errorf("-allow %q, host %s: destination connected = %v, want %v", test.allow, test.host, dialed, wantDial)
		}
	}
}

func TestHandleProxyAllowIPv6(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	m := mux.NewRouter()
	m.HandleFunc("/proxy/{host}/{port}", handleProxy)
	srv := httptest.NewServer(m)
	defer srv.Close()

	old := allowed
	defer func() { allowed = old }()
	allowed = destinations{}
	if err := allowed.Set("[::1]:" + port); err != nil {
		t.Fatal(err)
	}
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/proxy/0:0:0:0:0:0:0:1/" + port
	conn, resp, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		t.Fatalf("got response %v, err %v", resp, err)
	}
	defer conn.Close()
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	c, err := ln.Accept()
	if err != nil {
		t.Fatalf("destination did not connect: %v", err)
	}
	c.Close()
}
