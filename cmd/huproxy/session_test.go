package main

import (
	"io/ioutil"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSessionName(t *testing.T) {
	r := httptest.NewRequest("GET", "/proxy/shell.example.com/22", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	if got, want := sessionName(r, "shell.example.com", "22"), `from 192.0.2.1:1234 to "shell.example.com":"22"`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}

	old := *userHeader
	defer func() { *userHeader = old }()
	*userHeader = "X-Remote-User"
	r.Header.Set("X-Forwarded-For", "198.51.100.1")
	r.Header.Set("X-Remote-User", "thomas\nfake log line")
	want := `from 192.0.2.1:1234 (X-Forwarded-For "198.51.100.1") user "thomas\nfake log line" to "shell.example.com":"22"`
	if got := sessionName(r, "shell.example.com", "22"); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestCountingReader(t *testing.T) {
	c := &countingReader{r: strings.NewReader("hello, world")}
	if _, err := ioutil.ReadAll(c); err != nil {
		t.Fatal(err)
	}
	if c.n != 12 {
		t.Errorf("counted %d bytes, want 12", c.n)
	}
}
