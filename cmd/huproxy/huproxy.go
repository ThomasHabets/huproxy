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
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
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

	allowed  = destinations{}
	upgrader websocket.Upgrader
)

type destination struct {
	host   string
	prefix netip.Prefix
	port   uint16
}

// destinations is the set of destinations given with -allow.
//
// A host name is compared case-insensitively and never resolved. An address
// or a prefix is compared with the address a request names, however that is
// written. A port is a number, or 0 for any port.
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
// IPv6 address is the IPv4 address. An address with a zone is not handled
// here, and is compared as a name.
func parseAddr(host string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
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
		k.host = strings.ToLower(host)
	}
	d[k] = true
	return nil
}

// allows returns true if no -allow was given, or if one of them covers
// host:port.
func (d destinations) allows(host, port string) bool {
	if len(d) == 0 {
		return true
	}
	p, ok := parsePort(port)
	if !ok {
		return false
	}
	a, ok := parseAddr(host)
	if !ok {
		host = strings.ToLower(host)
		return d[destination{host: host, port: p}] || d[destination{host: host}]
	}
	for k := range d {
		if k.prefix.IsValid() && k.prefix.Contains(a) && (k.port == p || k.port == 0) {
			return true
		}
	}
	return false
}

func handleProxy(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	vars := mux.Vars(r)
	host := vars["host"]
	port := vars["port"]

	if !allowed.allows(host, port) {
		log.Warningf("Refusing destination %q:%q from %s", host, port, r.RemoteAddr)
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

	// websocket -> server
	go func() {
		for {
			mt, r, err := conn.NextReader()
			if websocket.IsCloseError(err,
				websocket.CloseNormalClosure,   // Normal.
				websocket.CloseAbnormalClosure, // OpenSSH killed proxy client.
			) {
				return
			}
			if err != nil {
				log.Errorf("nextreader: %v", err)
				return
			}
			if mt != websocket.BinaryMessage {
				log.Errorf("received non-binary websocket message")
				return
			}
			if _, err := io.Copy(s, r); err != nil {
				log.Warningf("Reading from websocket: %v", err)
				cancel()
			}
		}
	}()

	// server -> websocket
	// TODO: NextWriter() seems to be broken.
	if err := huproxy.File2WS(ctx, cancel, s, conn); err == io.EOF {
		if err := conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(*writeTimeout)); err == websocket.ErrCloseSent {
		} else if err != nil {
			log.Warningf("Error sending close message: %v", err)
		}
	} else if err != nil {
		log.Warningf("Reading from file: %v", err)
	}
}

func main() {
	flag.Var(allowed, "allow", "Allowed destination: host:port, address:port or prefix:port, where port may be * for any port. May be repeated. Default is to allow any destination.")
	flag.Parse()

	upgrader = websocket.Upgrader{
		ReadBufferSize:   1024,
		WriteBufferSize:  1024,
		HandshakeTimeout: *handshakeTimeout,
		CheckOrigin: func(r *http.Request) bool {
			return true
		},
	}

	log.Infof("huproxy %s", huproxy.Version)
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
