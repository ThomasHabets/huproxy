package main

import (
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/gorilla/websocket"
)

func TestClientGoneClosesDestination(t *testing.T) {
	dst, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	closed := make(chan error, 1)
	go func() {
		c, err := dst.Accept()
		if err != nil {
			closed <- err
			return
		}
		defer c.Close()
		_, err = c.Read(make([]byte, 1))
		closed <- err
	}()

	m := mux.NewRouter()
	m.HandleFunc("/proxy/{host}/{port}", handleProxy)
	srv := httptest.NewServer(m)
	defer srv.Close()

	_, port, err := net.SplitHostPort(dst.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/proxy/127.0.0.1/"+port, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()

	select {
	case err := <-closed:
		if err != io.EOF {
			t.Errorf("destination read: got %v, want EOF", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("destination connection still open after the client went away")
	}
}
