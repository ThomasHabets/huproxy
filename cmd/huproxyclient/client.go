// Copyright 2017-2022 Google Inc.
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
	"crypto/tls"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"io/ioutil"
	"net/http"
	"net/netip"
	neturl "net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aus/proxyplease"
	"github.com/gorilla/websocket"
	log "github.com/sirupsen/logrus"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	huproxy "github.com/ThomasHabets/huproxy/lib"
)

var (
	writeTimeout = flag.Duration("write_timeout", 10*time.Second, "Write timeout")
	basicAuth    = flag.String("auth", "", "HTTP Basic Auth in @<filename> or <username>:<password> format.")
	oauthToken   = flag.String("token", "", "OAuth2 authentication token in @<filename> or JSON web token format.")
	tokenCmd     = flag.String("token_cmd", "", "Command that prints the OAuth2 authentication token. Run through the shell.")
	drainCmd     = flag.String("drain_cmd", "", "Command to run when the server asks its clients to leave, such as before a restart. Run through the shell.")
	certFile     = flag.String("cert", "", "Certificate Auth File")
	keyFile      = flag.String("key", "", "Certificate Key File")
	verbose      = flag.Bool("verbose", false, "Verbose.")
	insecure     = flag.Bool("insecure_conn", false, "Skip certificate validation")
)

func secretString(s string) (string, error) {
	if strings.HasPrefix(s, "@") {
		fn := s[1:]
		st, err := os.Stat(fn)
		if err != nil {
			return "", err
		}
		p := st.Mode() & os.ModePerm
		if p&0177 > 0 {
			return "", fmt.Errorf("valid permissions for %q is %0o, was %0o", fn, 0600, p)
		}
		b, err := ioutil.ReadFile(fn)
		return strings.TrimSpace(string(b)), err
	}
	return s, nil
}

// shell returns the command that runs `command` through the shell, which
// is `cmd /C` on Windows.
func shell(command string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.Command("cmd", "/C", command)
	}
	return exec.Command("sh", "-c", command)
}

// commandToken runs command through the shell and returns its trimmed
// output. The command's stderr is passed through.
func commandToken(command string) (string, error) {
	cmd := shell(command)
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("empty output")
	}
	return t, nil
}

// lowerASCII takes a hostname and returns the lower case IDNA-encoded
// representation, with success status as the second return value.
func lowerASCII(host string) (string, bool) {
	ascii, err := idna.ToASCII(host)
	if err != nil {
		return "", false
	}
	return strings.ToLower(ascii), true
}

// isName reports whether `host` looks like a hostname.
//
// Labels separated by ".", where a label is letters, digits, "-" and "_"
// (though technically underscore is not valid).
//
// A raw IP address is not considered a name. Neither is a host whose last
// label is a number, because a resolver may read it as an IPv4 address:
// `127.1`, `0177.0.0.1` and `127.0x1` are all 127.0.0.1 to the C library.
func isName(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" {
			return false
		}
		for _, c := range []byte(label) {
			switch {
			case 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return !isNumber(labels[len(labels)-1])
}

// isNumber reports whether `label` could be one part of an IPv4 address:
// all digits, or `0x` followed by zero or more hex digits.
func isNumber(label string) bool {
	if strings.HasPrefix(label, "0x") {
		return strings.Trim(label[2:], "0123456789abcdef") == ""
	}
	return strings.Trim(label, "0123456789") == ""
}

// inDomainOf reports whether `host` is part of the domain from host name
// `from`.
//
// * foo.example.com is part of example.com
// * foo.example.com is also part of the domain for bar.example.com.
// * example.com is NOT part of bar.example.com
//
// The domain is the registered one, see `registeredDomain`. `host` and `from`
// must share it, and `host` must not be the domain itself.
//
// If `host` equals `from` the answer is always yes, also for IP addresses.
func inDomainOf(host, from string) bool {
	host, hostOK := lowerASCII(host)
	from, fromOK := lowerASCII(from)
	if !hostOK || !fromOK {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	from = strings.TrimSuffix(from, ".")
	if host == "" || from == "" {
		return false
	}
	if host == from {
		return true
	}
	hostDomain, hostOK := registeredDomain(host)
	fromDomain, fromOK := registeredDomain(from)
	return hostOK && fromOK && hostDomain == fromDomain && host != hostDomain
}

// registeredDomain returns the registered domain of `host`, with success
// status as the second return value.
//
// The registered domain is the public suffix (e.g. co.uk) and one more
// label. A `host` that is not a name has none. A public suffix on its own,
// such as co.uk, has none either.
//
// `host` must be lower case, IDNA-encoded and without a trailing dot.
// Anything else is not a name.
func registeredDomain(host string) (string, bool) {
	if !isName(host) {
		return "", false
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	return domain, err == nil
}

// printable returns the URL `u` as a string for log and error messages,
// with any username and password replaced by "xxxxx".
func printable(u *neturl.URL) string {
	if u.User == nil {
		return u.String()
	}
	masked := *u
	if _, ok := u.User.Password(); ok {
		masked.User = neturl.UserPassword("xxxxx", "xxxxx")
	} else {
		masked.User = neturl.User("xxxxx")
	}
	return masked.String()
}

// redirectTarget returns the websocket URL to connect to when the server at
// URL `from` redirects to `location`, or an error if the redirect must not
// be followed.
//
// The credentials are sent to the new URL too, so its host must be the same
// as that of `from`, or in the same domain. See `inDomainOf`.
//
// A redirect between TLS and no TLS is refused in both directions. Following
// one from ws to wss would hide that the credentials were already sent in
// clear text.
//
// A `location` with a username or password is refused.
func redirectTarget(from, location string) (string, error) {
	base, err := neturl.Parse(from)
	if err != nil {
		return "", err
	}
	if location == "" {
		return "", fmt.Errorf("no Location header")
	}
	u, err := base.Parse(location)
	if err != nil {
		// Don't return the parser's error: it quotes `location`, credentials included.
		return "", fmt.Errorf("the Location header is not a URL")
	}
	shown := printable(u)
	switch u.Scheme {
	case "ws", "wss":
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	default:
		return "", fmt.Errorf("%q is not a websocket URL", shown)
	}
	if base.Scheme != u.Scheme {
		return "", fmt.Errorf("redirect scheme mismatch: from %q to %q for %q", base.Scheme, u.Scheme, shown)
	}
	if u.User != nil {
		return "", fmt.Errorf("%q holds credentials", shown)
	}
	if !inDomainOf(u.Hostname(), base.Hostname()) {
		return "", fmt.Errorf("host %q is not in the domain of %q", u.Hostname(), base.Hostname())
	}
	return u.String(), nil
}

// dial opens the websocket at `url`, sending the headers `head`.
//
// If the server answers with a redirect that `redirectTarget` accepts, dial
// follows it once, with the same headers. An error from that second attempt
// names the URL of the redirect.
func dial(dialer *websocket.Dialer, url string, head http.Header) (*websocket.Conn, *http.Response, error) {
	conn, resp, err := dialer.Dial(url, head)
	if err == nil || resp == nil {
		return conn, resp, err
	}
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return conn, resp, err
	}
	location := resp.Header.Get("Location")
	if location == "" {
		return conn, resp, err
	}
	next, rerr := redirectTarget(url, location)
	if rerr != nil {
		return nil, nil, fmt.Errorf("refusing the redirect (HTTP %d): %v", resp.StatusCode, rerr)
	}
	if *verbose {
		log.Infof("Redirected to %s", next)
	}
	conn, resp, err = dialer.Dial(next, head)
	if err != nil {
		err = fmt.Errorf("after the redirect to %q: %w", next, err)
	}
	return conn, resp, err
}

// drainCommand returns the command that runs `command` through the shell
// when the server asks the client to leave.
//
// The command gets no input, and its output goes to stderr, because stdin
// and stdout carry the tunnel.
func drainCommand(command string) *exec.Cmd {
	cmd := shell(command)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return cmd
}

// pingHandler returns the handler for the pings that the server sends on
// `conn`.
//
// The handler answers every ping with a pong. If the ping is the one that
// asks the clients to leave, see `huproxy.NotifyDrain`, it also starts
// `command`, unless `command` is empty or is still running from an earlier
// ping.
//
// The payload of a ping is only compared. It is never passed to the command.
func pingHandler(conn *websocket.Conn, command string) func(string) error {
	var running atomic.Bool
	return func(data string) error {
		if data == huproxy.NotifyDrain && command != "" && running.CompareAndSwap(false, true) {
			go func() {
				defer running.Store(false)
				// Logged only with -verbose, because a write to a closed stderr
				// ends the client, and whoever read stderr may be gone by now.
				if err := drainCommand(command).Run(); err != nil && *verbose {
					log.Warningf("Drain command %q: %v", command, err)
				}
			}()
		}
		// In the background and without a deadline: a slow connection must not hold
		// up the reading, and a write that times out leaves the connection unusable.
		go conn.WriteControl(websocket.PongMessage, []byte(data), time.Time{})
		return nil
	}
}

func dialError(url string, resp *http.Response, err error) {
	if resp != nil {
		extra := ""
		if *verbose {
			b, err := ioutil.ReadAll(resp.Body)
			if err != nil {
				log.Warningf("Failed to read HTTP body: %v", err)
			}
			extra = "Body:\n" + string(b)
		}
		log.Fatalf("%s: HTTP error: %d %s\n%s", err, resp.StatusCode, resp.Status, extra)

	}
	log.Fatalf("Dial to %q fail: %v", url, err)
}

func main() {
	version := flag.Bool("version", false, "Print the version and exit.")
	flag.Parse()
	if *version {
		fmt.Println(huproxy.Version)
		return
	}

	if flag.NArg() != 1 {
		log.Fatalf("Want exactly one arg")
	}
	url := flag.Arg(0)

	if *oauthToken != "" && *tokenCmd != "" {
		log.Fatalf("-token and -token_cmd are mutually exclusive")
	}

	if *verbose {
		log.Infof("huproxyclient %s", huproxy.Version)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// proxyplease logs to stdout by default, and stdout carries the tunnel.
	proxyplease.SetDebugf(func(format string, a ...interface{}) {
		if *verbose {
			log.Infof("proxyplease."+format, a...)
		}
	})
	dialContext := proxyplease.NewDialContext(proxyplease.Proxy{})

	dialer := websocket.Dialer{
		// It's not documented if handshake timeout defaults.
		HandshakeTimeout: websocket.DefaultDialer.HandshakeTimeout,
		NetDialContext:   dialContext,
	}

	dialer.TLSClientConfig = &tls.Config{
		InsecureSkipVerify: *insecure,
	}
	head := map[string][]string{}

	// Add basic auth.
	if *basicAuth != "" {
		ss, err := secretString(*basicAuth)
		if err != nil {
			log.Fatalf("Error reading secret string %q: %v", *basicAuth, err)
		}
		a := base64.StdEncoding.EncodeToString([]byte(ss))
		head["Authorization"] = []string{
			"Basic " + a,
		}
	}

	if *oauthToken != "" {
		ss, err := secretString(*oauthToken)
		if err != nil {
			log.Fatalf("Error reading token %q: %v", *oauthToken, err)
		}
		head["Authorization"] = []string{"Bearer " + ss}
	}

	if *tokenCmd != "" {
		t, err := commandToken(*tokenCmd)
		if err != nil {
			log.Fatalf("Error getting token from %q: %v", *tokenCmd, err)
		}
		head["Authorization"] = []string{"Bearer " + t}
	}

	// Load client cert
	if *certFile != "" {
		cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			log.Fatal(err)
		}

		dialer.TLSClientConfig.Certificates = []tls.Certificate{cert}
	}

	conn, resp, err := dial(&dialer, url, head)
	if err != nil {
		dialError(url, resp, err)
	}
	defer conn.Close()
	conn.SetPingHandler(pingHandler(conn, *drainCmd))

	var failed atomic.Bool

	// websocket -> stdout
	go func() {
		for {
			mt, r, err := conn.NextReader()
			if websocket.IsCloseError(err, websocket.CloseNormalClosure) {
				if failed.Load() {
					os.Exit(1)
				}
				os.Exit(0)
			}
			if err != nil {
				log.Fatal(err)
			}
			if mt != websocket.BinaryMessage {
				log.Fatal("non-binary websocket message received")
			}
			if _, err := io.Copy(os.Stdout, r); err != nil {
				log.Errorf("Reading from websocket: %v", err)
				failed.Store(true)
				cancel()
			}
		}
	}()

	// stdin -> websocket
	// TODO: NextWriter() seems to be broken.
	if err := huproxy.File2WS(ctx, cancel, os.Stdin, conn); err == io.EOF {
		if err := conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(*writeTimeout)); err == websocket.ErrCloseSent {
		} else if err != nil {
			log.Errorf("Error sending 'close' message: %v", err)
		}
	} else if err != nil {
		log.Errorf("reading from stdin: %v", err)
		failed.Store(true)
	}

	if failed.Load() {
		os.Exit(1)
	}
}
