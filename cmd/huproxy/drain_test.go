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

	huproxy "github.com/ThomasHabets/huproxy/lib"
)

// echoSession opens a session through handleProxy to a destination that
// echoes. It returns the client's end, the payloads of the pings that arrive
// there, and a function that sends a string and waits for its echo.
func echoSession(t *testing.T) (*websocket.Conn, <-chan string, func(string)) {
	t.Helper()
	dst, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dst.Close() })
	go func() {
		c, err := dst.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()

	m := mux.NewRouter()
	m.HandleFunc("/proxy/{host}/{port}", handleProxy)
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)

	_, port, err := net.SplitHostPort(dst.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/proxy/127.0.0.1/"+port, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	pings := make(chan string, 8)
	conn.SetPingHandler(func(data string) error {
		pings <- data
		return conn.WriteControl(websocket.PongMessage, []byte(data), time.Now().Add(time.Second))
	})
	echoed := make(chan []byte, 8)
	go func() {
		defer close(echoed)
		for {
			_, b, err := conn.ReadMessage()
			if err != nil {
				return
			}
			echoed <- b
		}
	}()
	echo := func(want string) {
		t.Helper()
		if err := conn.WriteMessage(websocket.BinaryMessage, []byte(want)); err != nil {
			t.Fatal(err)
		}
		var got []byte
		for len(got) < len(want) {
			select {
			case b, ok := <-echoed:
				if !ok {
					t.Fatalf("session ended after %q, want %q", got, want)
				}
				got = append(got, b...)
			case <-time.After(5 * time.Second):
				t.Fatalf("echo: got %q after 5 s, want %q", got, want)
			}
		}
		if string(got) != want {
			t.Errorf("echo: got %q, want %q", got, want)
		}
	}
	// The echo shows that the session is set up, so it is in the set.
	echo("before the drain")
	return conn, pings, echo
}

func wantDrainPing(t *testing.T, pings <-chan string) {
	t.Helper()
	select {
	case got := <-pings:
		if got != huproxy.NotifyDrain {
			t.Errorf("ping payload: got %q, want %q", got, huproxy.NotifyDrain)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ping within 5 s")
	}
}

func TestDrainPingsOpenSessions(t *testing.T) {
	_, pings, echo := echoSession(t)
	_, otherPings, _ := echoSession(t)

	// Sessions of other tests may still be on their way out, hence no exact count.
	for i := 0; i < 2; i++ {
		if asked := open.drain(); asked < 2 {
			t.Fatalf("drain asked %d sessions, want at least 2", asked)
		}
		wantDrainPing(t, pings)
		wantDrainPing(t, otherPings)
		echo("after the drain")
	}
}

// inSet reports whether the session of the client connection `conn` is in
// the set of open sessions.
func inSet(conn *websocket.Conn) bool {
	open.mu.Lock()
	defer open.mu.Unlock()
	for c := range open.conns {
		if c.RemoteAddr().String() == conn.LocalAddr().String() {
			return true
		}
	}
	return false
}

func TestClientGoneRemovesSession(t *testing.T) {
	conn, _, _ := echoSession(t)
	if !inSet(conn) {
		t.Fatal("session not in the set while it is open")
	}
	conn.Close()
	for deadline := time.Now().Add(5 * time.Second); inSet(conn); {
		if time.Now().After(deadline) {
			t.Fatal("session still in the set 5 s after the client went away")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
