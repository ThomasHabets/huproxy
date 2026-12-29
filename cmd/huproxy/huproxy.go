// Copyright 2017-2021 Google Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/mux"
	"github.com/gorilla/websocket"
	log "github.com/sirupsen/logrus"

	huproxy "github.com/ThomasHabets/huproxy/lib"
)

var (
	listen           = flag.String("listen", "127.0.0.1:8086", "Address to listen to.")
	dialTimeout      = flag.Duration("dial_timeout", 10*time.Second, "Dial timeout.")
	handshakeTimeout = flag.Duration("handshake_timeout", 10*time.Second, "Handshake timeout.")
	writeTimeout     = flag.Duration("write_timeout", 10*time.Second, "Write timeout.")
	url              = flag.String("url", "proxy", "Path to listen to.")
	maxSession       = flag.Duration("max_session", 0, "Maximum session length. 0 for no limit.")
	userHeader       = flag.String("user_header", "", "HTTP header with the user name to log, set by an authenticating proxy in front.")

	allowed  = destinations{}
	upgrader websocket.Upgrader
	open     = &sessions{conns: map[*websocket.Conn]bool{}}
)

// sessions is the set of open websocket connections.
type sessions struct {
	mu    sync.Mutex
	conns map[*websocket.Conn]bool
}

func (s *sessions) add(c *websocket.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns[c] = true
}

func (s *sessions) remove(c *websocket.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, c)
}

// drain asks the client of every open session to leave, and returns the
// number of sessions that were asked.
//
// Each client is sent a ping with the payload `huproxy.NotifyDrain`. Nothing
// is closed and nothing is remembered: a client that stays is served as
// before, and a session that starts later is not asked.
func (s *sessions) drain() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		go func() {
			// In the background and without a deadline: a slow client must not hold up
			// the others, and a write that times out leaves the connection unusable.
			if err := c.WriteControl(websocket.PingMessage, []byte(huproxy.NotifyDrain), time.Time{}); err != nil {
				log.Warningf("Error sending drain ping to %s: %v", c.RemoteAddr(), err)
			}
		}()
	}
	return len(s.conns)
}

type destination struct {
	host   string
	prefix netip.Prefix
	port   uint16
}

// destinations is the set of destinations given with -allow.
//
// A host name is compared without regard to the case of ASCII letters, and
// never resolved. An address or a prefix is compared with the address a
// request names, however that is written. A port is a number, or 0 for any
// port.
type destinations map[destination]bool

func (d destinations) String() string {
	var s []string
	for k := range d {
		host, port := k.host, "*"
		if k.prefix.IsSingleIP() {
			host = k.prefix.Addr().String()
		} else if k.prefix.IsValid() {
			host = k.prefix.String()
		}
		if k.port != 0 {
			port = strconv.Itoa(int(k.port))
		}
		s = append(s, net.JoinHostPort(host, port))
	}
	sort.Strings(s)
	return strings.Join(s, ",")
}

// parseAddr returns the address that host is to the dialer: an IPv4-mapped
// IPv6 address is the IPv4 address. An address with a zone is not an address
// here. Set refuses one, so a request for one matches nothing.
func parseAddr(host string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// checkName refuses what is not a host name, and what a resolver may take
// for an address written in another form, such as 010.0.0.1 or 2130706433.
func checkName(name string) error {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	for _, l := range labels {
		if l == "" {
			return fmt.Errorf("empty label in host name %q", name)
		}
		for _, c := range []byte(l) {
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
				return fmt.Errorf("invalid character %q in host name %q", c, name)
			}
		}
	}
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" ||
		strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "" {
		return fmt.Errorf("%q is neither a host name nor an address", name)
	}
	return nil
}

func parsePort(s string) (uint16, bool) {
	n, err := strconv.ParseUint(s, 10, 16)
	return uint16(n), err == nil && n != 0
}

func (d destinations) Set(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return err
	}
	if host == "" {
		return fmt.Errorf("want host:port, got %q", s)
	}
	var k destination
	if port != "*" {
		var ok bool
		if k.port, ok = parsePort(port); !ok {
			return fmt.Errorf("want a port from 1 to 65535 or *, got %q", port)
		}
	}
	if a, ok := parseAddr(host); ok {
		k.prefix = netip.PrefixFrom(a, a.BitLen())
	} else if strings.Contains(host, "/") {
		p, err := netip.ParsePrefix(host)
		if err != nil {
			return err
		}
		if p != p.Masked() {
			return fmt.Errorf("prefix %s has host bits set, did you mean %s?", p, p.Masked())
		}
		if p.Addr().Is4In6() {
			return fmt.Errorf("write the IPv4-mapped prefix %s as an IPv4 prefix", p)
		}
		k.prefix = p
	} else if strings.Contains(host, "*") {
		return fmt.Errorf("only the port can be *, got %q", s)
	} else {
		k.host = asciiLower(host)
		if err := checkName(k.host); err != nil {
			return err
		}
	}
	d[k] = true
	return nil
}

// check returns the host and port to dial, and true if the destination is
// allowed. With no -allow given everything is allowed and returned unchanged.
// Otherwise what is returned is the value that was compared with the list,
// not the request's spelling of it.
func (d destinations) check(host, port string) (string, string, bool) {
	if len(d) == 0 {
		return host, port, true
	}
	p, ok := parsePort(port)
	if !ok {
		return "", "", false
	}
	port = strconv.Itoa(int(p))
	a, ok := parseAddr(host)
	if !ok {
		host = asciiLower(host)
		return host, port, d[destination{host: host, port: p}] || d[destination{host: host}]
	}
	for k := range d {
		if k.prefix.IsValid() && k.prefix.Contains(a) && (k.port == p || k.port == 0) {
			return a.String(), port, true
		}
	}
	return "", "", false
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// sessionName describes a session for logging. Header values are quoted,
// since they come from the client unless a proxy in front replaces them.
func sessionName(r *http.Request, host, port string) string {
	s := "from " + r.RemoteAddr
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		s += fmt.Sprintf(" (X-Forwarded-For %q)", xff)
	}
	if *userHeader != "" {
		s += fmt.Sprintf(" user %q", r.Header.Get(*userHeader))
	}
	return s + fmt.Sprintf(" to %q:%q", host, port)
}

// checkOrigin refuses every request that has an Origin header. Browsers
// send one with every websocket handshake, and huproxyclient sends none.
// Comparing Origin with Host instead would admit a DNS rebinding page.
func checkOrigin(r *http.Request) bool {
	_, ok := r.Header["Origin"]
	return !ok
}

func handleProxy(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	vars := mux.Vars(r)
	host, port, ok := allowed.check(vars["host"], vars["port"])
	if !ok {
		log.Warningf("Refusing destination %q:%q from %s", vars["host"], vars["port"], r.RemoteAddr)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Warningf("Failed to upgrade to websockets: %v", err)
		return
	}
	defer conn.Close()

	s, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), *dialTimeout)
	if err != nil {
		log.Warningf("Failed to connect to %q:%q: %v", host, port, err)
		return
	}
	defer s.Close()

	open.add(conn)
	defer open.remove(conn)

	session := sessionName(r, host, port)
	log.Infof("Session %s started", session)
	start := time.Now()
	var toDest int64
	fromDest := &countingReader{r: s}
	defer func() {
		log.Infof("Session %s ended after %v, %d bytes to destination, %d bytes from destination",
			session, time.Since(start).Round(time.Millisecond), atomic.LoadInt64(&toDest), fromDest.n)
	}()

	if *maxSession > 0 {
		t := time.AfterFunc(*maxSession, func() {
			log.Infof("Closing session to %q:%q after %v", host, port, *maxSession)
			if err := conn.WriteControl(websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "maximum session length reached"),
				time.Now().Add(*writeTimeout)); err != nil && err != websocket.ErrCloseSent {
				log.Warningf("Error sending close message: %v", err)
			}
			s.Close()
		})
		defer t.Stop()
	}

	// websocket -> server
	go func() {
		// Unblocks the read from the server below.
		defer s.Close()
		for {
			mt, r, err := conn.NextReader()
			if websocket.IsCloseError(err,
				websocket.CloseNormalClosure,   // Normal.
				websocket.CloseAbnormalClosure, // OpenSSH killed proxy client.
			) {
				return
			}
			if err != nil {
				log.Errorf("nextreader: %q", err)
				return
			}
			if mt != websocket.BinaryMessage {
				log.Errorf("received non-binary websocket message")
				return
			}
			n, err := io.Copy(s, r)
			atomic.AddInt64(&toDest, n)
			if err != nil {
				log.Warningf("Reading from websocket: %v", err)
				cancel()
				return
			}
		}
	}()

	// server -> websocket
	// TODO: NextWriter() seems to be broken.
	if err := huproxy.File2WS(ctx, cancel, fromDest, conn); err == io.EOF {
		if err := conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(*writeTimeout)); err == websocket.ErrCloseSent {
		} else if err != nil {
			log.Warningf("Error sending close message: %v", err)
		}
	} else if err != nil && !errors.Is(err, net.ErrClosed) {
		log.Warningf("Reading from file: %v", err)
	}
}

func main() {
	version := flag.Bool("version", false, "Print the version and exit.")
	flag.Var(allowed, "allow", "Allowed destination: host:port, address:port or prefix:port, where port may be * for any port. May be repeated. Default is to allow any destination.")
	flag.Parse()
	if *version {
		fmt.Println(huproxy.Version)
		return
	}

	upgrader = websocket.Upgrader{
		ReadBufferSize:   1024,
		WriteBufferSize:  1024,
		HandshakeTimeout: *handshakeTimeout,
		CheckOrigin:      checkOrigin,
	}

	log.Infof("huproxy %s", huproxy.Version)
	if len(allowed) == 0 {
		log.Infof("No -allow given, any destination is allowed")
	} else {
		log.Infof("Allowed destinations: %s", allowed)
	}
	drainOnSignal()
	m := mux.NewRouter()
	m.HandleFunc(fmt.Sprintf("/%s/{host}/{port}", *url), handleProxy)
	s := &http.Server{
		Addr:           *listen,
		Handler:        m,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}
	log.Fatal(s.ListenAndServe())
}
