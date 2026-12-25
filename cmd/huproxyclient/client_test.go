package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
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

func TestInDomainOf(t *testing.T) {
	for _, test := range []struct {
		host string
		from string
		want bool
	}{
		{"node1.example.com", "proxy.example.com", true},
		{"NODE1.Example.COM.", "proxy.example.com", true},
		{"a.b.example.com", "proxy.example.com", true},
		{"example.com", "proxy.example.com", false},
		{"proxy.example.com", "proxy.example.com", true},
		{"192.0.2.1", "192.0.2.1", true},
		{"2001:db8::1", "2001:DB8::1", true},
		{"localhost", "localhost", true},
		{"evilexample.com", "proxy.example.com", false},
		{"node1.example.com.evil.net", "proxy.example.com", false},
		{"node1.example.net", "proxy.example.com", false},
		{"node1.example.com", "a.b.example.com", true},
		{"node1.example.com", "example.com", true},
		// s3.amazonaws.com is a public suffix below a registered domain.
		{"evil.s3.amazonaws.com", "proxy.amazonaws.com", false},
		{"node1.example.co.uk", "proxy.example.co.uk", true},
		{"other.co.uk", "proxy.co.uk", false},
		{"co.uk", "proxy.co.uk", false},
		{"other.github.io", "proxy.github.io", false},
		{"node1.proxy.github.io", "front.proxy.github.io", true},
		{"evil.com", "example.com", false},
		{"com", "example.com", false},
		{"other", "localhost", false},
		{"192.0.2.2", "192.0.2.1", false},
		{"2.0.192.1", "192.0.2.1", false},
		{"node1.example.com", "192.0.2.1", false},
		{"192.0.2.1", "proxy.example.com", false},
		{"127.0.1", "10.0.1", false},
		{"0177.0.0.1", "010.0.0.1", false},
		{"127.0.0x01", "10.0.0x01", false},
		{"127.0.0X01", "10.0.0X01", false},
		{"127.0.0x", "10.0.0x", false},
		{"node1.a.0xg", "proxy.a.0xg", true},
		{"node1.123.example.com", "proxy.123.example.com", true},
		{".example.com", "proxy.example.com", false},
		{"a..example.com", "proxy.example.com", false},
		{"evil.net:443.example.com", "proxy.example.com", false},
		{"node 1.example.com", "proxy.example.com", false},
		{"node_1.example.com", "proxy.example.com", true},
		{"node1.example.com", ".example.com", false},
		{"node1.example.com", "proxy..example.com", false},
		// U+0130 and U+212A are not "i" and "k", but strings.ToLower turns
		// them into those.
		{"node1.l\u0130nk.example", "proxy.link.example", false},
		{"node1.lin\u212a.example", "proxy.link.example", false},
		{"node1.LINK.example", "proxy.link.example", true},
		{"b\u00fccher.example.com", "proxy.example.com", true},
		{"xn--bcher-kva.example.com", "proxy.b\u00fccher.example.com", true},
		{"node1.xn--bcher-kva.example.com", "proxy.b\u00fccher.example.com", true},
		// U+3002 and U+FF0E look like "." but do not separate labels here.
		{"node1.example.com\u3002evil.net", "proxy.example.com", false},
		{"evil.net\uff0eexample.com", "proxy.example.com", false},
		{"", "proxy.example.com", false},
		{"node1.example.com", "", false},
	} {
		if got := inDomainOf(test.host, test.from); got != test.want {
			t.Errorf("inDomainOf(%q, %q) = %v; want %v", test.host, test.from, got, test.want)
		}
	}
}

func TestRedirectTarget(t *testing.T) {
	const from = "wss://proxy.example.com/proxy/h/22"
	for _, test := range []struct {
		from     string
		location string
		want     string
		wantErr  bool
	}{
		{from, "https://node1.example.com/proxy/h/22", "wss://node1.example.com/proxy/h/22", false},
		{from, "wss://NODE1.example.com:8443/proxy/h/22", "wss://NODE1.example.com:8443/proxy/h/22", false},
		{from, "//node1.example.com/other", "wss://node1.example.com/other", false},
		{from, "/other", "wss://proxy.example.com/other", false},
		{"ws://proxy.example.com/proxy/h/22", "http://node1.example.com/proxy/h/22", "ws://node1.example.com/proxy/h/22", false},
		{"ws://proxy.example.com/proxy/h/22", "https://node1.example.com/proxy/h/22", "", true},
		{"ws://proxy.example.com/proxy/h/22", "wss://proxy.example.com/proxy/h/22", "", true},
		{from, "https://other.example.com:443.example.com:443/proxy/h/22", "", true},
		{"wss://[2001:db8::1]/proxy/h/22", "https://[2001:db8::1]:8443/proxy/h/22", "wss://[2001:db8::1]:8443/proxy/h/22", false},
		{from, "", "", true},
		{from, "http://node1.example.com/proxy/h/22", "", true},
		{from, "ws://node1.example.com/proxy/h/22", "", true},
		{from, "https://node1.example.net/proxy/h/22", "", true},
		{from, "https://evilexample.com/proxy/h/22", "", true},
		{from, "https://node1.example.com.evil.net/proxy/h/22", "", true},
		{from, "https://192.0.2.1/proxy/h/22", "", true},
		{from, "https://user:secret@node1.example.com/proxy/h/22", "", true},
		{from, "https://node1.example.com@evil.net/proxy/h/22", "", true},
		{from, "ftp://node1.example.com/proxy/h/22", "", true},
		{from, "https://node1.example.com:port/proxy/h/22", "", true},
	} {
		got, err := redirectTarget(test.from, test.location)
		if (err != nil) != test.wantErr || got != test.want {
			t.Errorf("redirectTarget(%q, %q) = %q, %v; want %q, error %v", test.from, test.location, got, err, test.want, test.wantErr)
		}
	}
	for _, test := range []struct {
		from     string
		location string
		shown    string
	}{
		{from, "https://alice:sesame@node1.example.com/proxy/h/22", "https://xxxxx:xxxxx@node1.example.com/proxy/h/22"},
		{from, "https://alice@node1.example.com/proxy/h/22", "https://xxxxx@node1.example.com/proxy/h/22"},
		{from, "//alice:sesame@node1.example.com/proxy/h/22", "wss://xxxxx:xxxxx@node1.example.com/proxy/h/22"},
		{from, "http://alice:sesame@node1.example.com/proxy/h/22", "http://xxxxx:xxxxx@node1.example.com/proxy/h/22"},
		{from, "ftp://alice:sesame@node1.example.com/proxy/h/22", "ftp://xxxxx:xxxxx@node1.example.com/proxy/h/22"},
		{"ws://proxy.example.com/proxy/h/22", "https://alice:sesame@node1.example.com/proxy/h/22", "https://xxxxx:xxxxx@node1.example.com/proxy/h/22"},
		{from, "https://alice:sesame@node1.example.com:port/proxy/h/22", ""},
		{from, "https://alice:sesame@node1 .example.com/proxy/h/22", ""},
		{from, "https://alice:sesame%zz@node1.example.com/proxy/h/22", ""},
	} {
		_, err := redirectTarget(test.from, test.location)
		if err == nil {
			t.Errorf("redirectTarget(%q, %q) gave no error", test.from, test.location)
			continue
		}
		msg := err.Error()
		if strings.Contains(msg, "alice") || strings.Contains(msg, "sesame") || !strings.Contains(msg, test.shown) {
			t.Errorf("redirectTarget(%q, %q) = %v; want an error that shows %q and no credentials", test.from, test.location, err, test.shown)
		}
	}
}

func TestDialRedirect(t *testing.T) {
	const auth = "Bearer token"
	upgrader := websocket.Upgrader{}
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != auth {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		conn.WriteMessage(websocket.BinaryMessage, []byte(r.URL.Path))
	}))
	defer node.Close()
	server := func(location func(r *http.Request) string) string {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, location(r), http.StatusTemporaryRedirect)
		}))
		t.Cleanup(s.Close)
		return "ws" + strings.TrimPrefix(s.URL, "http") + "/proxy/h/22"
	}
	head := http.Header{"Authorization": {auth}}

	front := server(func(r *http.Request) string { return node.URL + r.URL.Path })
	conn, _, err := dial(&websocket.Dialer{}, front, head)
	if err != nil {
		t.Fatalf("dial through a redirect to the same host: %v", err)
	}
	defer conn.Close()
	if _, b, err := conn.ReadMessage(); err != nil || string(b) != "/proxy/h/22" {
		t.Errorf("read %q, %v through the redirect; want the path", b, err)
	}

	elsewhere := server(func(r *http.Request) string { return "http://node1.example.com" + r.URL.Path })
	if _, _, err := dial(&websocket.Dialer{}, elsewhere, head); err == nil || !strings.Contains(err.Error(), "refusing the redirect") {
		t.Errorf("dial through a redirect to another host: %v; want a refused redirect", err)
	}

	loop := server(func(r *http.Request) string { return r.URL.Path })
	_, resp, err := dial(&websocket.Dialer{}, loop, head)
	if !errors.Is(err, websocket.ErrBadHandshake) || resp == nil || resp.StatusCode != http.StatusTemporaryRedirect {
		t.Errorf("dial to a server that redirects twice: %v, %v; want the second redirect as the error", resp, err)
	}
	if err == nil || !strings.Contains(err.Error(), strings.TrimPrefix(loop, "ws://")) {
		t.Errorf("dial to a server that redirects twice: %v; want the URL of the redirect in the error", err)
	}

	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	closed := server(func(r *http.Request) string { return goneURL + r.URL.Path })
	_, resp, err = dial(&websocket.Dialer{}, closed, head)
	if err == nil || resp != nil || !strings.Contains(err.Error(), strings.TrimPrefix(goneURL, "http://")) {
		t.Errorf("dial through a redirect to a closed port: %v, %v; want an error that names where the redirect led", resp, err)
	}

	bare := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer bare.Close()
	_, resp, err = dial(&websocket.Dialer{}, "ws"+strings.TrimPrefix(bare.URL, "http")+"/proxy/h/22", head)
	if err != websocket.ErrBadHandshake || resp == nil || resp.StatusCode != http.StatusTemporaryRedirect {
		t.Errorf("dial to a redirect without a Location: %v, %v; want the server's answer", resp, err)
	}

	_, resp, err = dial(&websocket.Dialer{}, "ws"+strings.TrimPrefix(node.URL, "http")+"/proxy/h/22", http.Header{})
	if err != websocket.ErrBadHandshake || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("dial without a redirect: %v, %v; want the server's answer", resp, err)
	}
}
