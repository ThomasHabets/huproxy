package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	huproxy "github.com/ThomasHabets/huproxy/lib"
)

// markCommand is a drain command for the tests. It adds one line to the
// file that the environment variable MARK names.
const markCommand = `echo ran >> "$MARK"`

// setMark points `markCommand` at a file that does not exist yet, and
// returns the name of that file.
func setMark(t *testing.T) string {
	t.Helper()
	mark := filepath.Join(t.TempDir(), "ran")
	t.Setenv("MARK", mark)
	return mark
}

// gateCommand is `markCommand` followed by a wait at the gate, so that a
// test decides when a run ends.
const gateCommand = markCommand + `; read line < "$GATE"`

// setGate makes the named pipe that `gateCommand` waits at, and returns a
// function that lets one run of the command through.
func setGate(t *testing.T) func() {
	t.Helper()
	gate := filepath.Join(t.TempDir(), "gate")
	if out, err := exec.Command("mkfifo", gate).CombinedOutput(); err != nil {
		t.Fatalf("mkfifo: %v: %s", err, out)
	}
	// Opened for reading too, so that neither end waits for the other.
	f, err := os.OpenFile(gate, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	t.Setenv("GATE", gate)
	return func() {
		t.Helper()
		if _, err := f.WriteString("\n"); err != nil {
			t.Fatal(err)
		}
	}
}

// runs returns how many times `markCommand` has run.
func runs(mark string) int {
	b, _ := os.ReadFile(mark)
	return bytes.Count(b, []byte("\n"))
}

// pingSession connects to a test server, with `pingHandler(conn, command)`
// as the handler of the pings.
//
// It returns a function that sends a ping from the server, and waits until
// the pong with the same payload has come back.
func pingSession(t *testing.T, command string) func(payload string) {
	t.Helper()
	server := make(chan *websocket.Conn, 1)
	pongs := make(chan string, 1)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		c.SetPongHandler(func(data string) error {
			pongs <- data
			return nil
		})
		server <- c
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetPingHandler(pingHandler(conn, command))
	// The pings are handled while the connection is read.
	go conn.ReadMessage()

	c := <-server
	return func(payload string) {
		t.Helper()
		if err := c.WriteControl(websocket.PingMessage, []byte(payload), time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-pongs:
			if got != payload {
				t.Fatalf("pong: got %q, want %q", got, payload)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no pong for the ping %q within 5 s", payload)
		}
	}
}

func TestPingHandlerRunsTheCommandAgain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test commands use sh syntax")
	}
	mark, release := setMark(t), setGate(t)
	ping := pingSession(t, gateCommand)

	for want := 1; want <= 2; want++ {
		// A ping that arrives while the run before it is still ending starts
		// nothing, so ask until the run shows.
		for deadline := time.Now().Add(5 * time.Second); runs(mark) < want; {
			if time.Now().After(deadline) {
				t.Fatalf("the drain command ran %d times in 5 s of drain pings, want %d", runs(mark), want)
			}
			ping(huproxy.NotifyDrain)
			time.Sleep(10 * time.Millisecond)
		}
		release()
	}
}

func TestPingHandlerRunsOneCommandAtATime(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test commands use sh syntax")
	}
	mark, release := setMark(t), setGate(t)
	ping := pingSession(t, gateCommand)

	ping(huproxy.NotifyDrain)
	for deadline := time.Now().Add(5 * time.Second); runs(mark) < 1; {
		if time.Now().After(deadline) {
			t.Fatal("the drain command did not run within 5 s of the drain ping")
		}
		time.Sleep(10 * time.Millisecond)
	}
	ping(huproxy.NotifyDrain)
	ping(huproxy.NotifyDrain)
	// Time for a second run to show, if there were one.
	time.Sleep(200 * time.Millisecond)
	if n := runs(mark); n != 1 {
		t.Errorf("the drain command ran %d times while its first run had not ended, want 1", n)
	}
	release()
}

func TestPingHandlerIgnoresOtherPings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test commands use sh syntax")
	}
	mark := setMark(t)
	ping := pingSession(t, markCommand)

	for _, payload := range []string{
		"",
		"other",
		"notify:",
		"notify:other",
		// Would write the mark if text from a ping reached the shell.
		huproxy.NotifyDrain + "; " + markCommand,
	} {
		ping(payload)
	}
	// Time for a run to show, if there were one.
	time.Sleep(200 * time.Millisecond)
	if n := runs(mark); n != 0 {
		t.Errorf("the drain command ran %d times for pings that do not ask to leave, want 0", n)
	}
}

func TestPingHandlerWithoutCommand(t *testing.T) {
	ping := pingSession(t, "")
	ping(huproxy.NotifyDrain)
}

func TestDrainCommandLeavesTheTunnelAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test commands use sh syntax")
	}
	cmd := drainCommand("echo output; cat")
	if cmd.Stdin != nil {
		t.Fatal("the drain command reads the stdin of the tunnel")
	}
	if cmd.Stdout != os.Stderr || cmd.Stderr != os.Stderr {
		t.Error("the output of the drain command does not go to stderr")
	}

	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	// cat ends at once only if stdin is empty.
	if err := cmd.Run(); err != nil || output.String() != "output\n" {
		t.Errorf("drain command: got %q, %v; want its output and no error", output.String(), err)
	}
}
