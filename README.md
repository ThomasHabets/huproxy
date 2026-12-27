# HUProxy

* Copyright 2017 Google Inc.
* Copyright 2026 Thomas Habets <thomas@habets.se>

HTTP(S)-Upgrade Proxy — Tunnel anything (but primarily SSH) over HTTP
websockets.

## Why

The reason for not simply using a SOCKS proxy or similar is that they tend to
take up an entire port, while huproxy only takes up a single URL subdirectory.

There's also
[SSL/SSH multiplexers](http://www.rutschle.net/tech/sslh.shtml)
but they:

1. Take over the port and front both the web server and SSH, instead of letting
   the web server be the primary owner of port 443.
2. For SSH don't look like SSL for packet inspectors, because they're not.
3. Hide the original client address from the web server (without some
   [interesting iptables magic](https://github.com/yrutschle/sslh#transparent-proxy-support)).
4. Only allow connecting to the server itself, not treat it as a proxy jumpgate.

## Setup

### nginx

#### Create user

```bash
sudo htpasswd -c /etc/nginx/users.proxy thomas
```

#### Add config to nginx

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
         '' close;
}

server {
    # ... other config
    location /proxy {
        auth_basic "Proxy";
        auth_basic_user_file /etc/nginx/users.proxy;
        proxy_pass http://127.0.0.1:8086;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        # proxy_set_header Connection "upgrade";
        proxy_set_header Connection $connection_upgrade;
    }
    # ... other config
}

```

huproxy logs when a session starts and ends, with client address,
destination, duration and bytes each way. The `X-Forwarded-For` header is
logged if present. To also log the user that nginx authenticated, have nginx
set a header and name it with `-user_header`:

```nginx
        proxy_set_header X-Remote-User $remote_user;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

```bash
./huproxy -user_header X-Remote-User
```

Headers are only as trustworthy as the proxy setting them; a client that can
reach huproxy directly can send anything.

Start proxy:

```bash
./huproxy
```

Start proxy with specific <IP:port>:

```bash
./huproxy -listen 10.1.2.3:8086
```

Only allow some destinations (default is to allow any). `-allow` may be
repeated. A destination is a host name, an address or a prefix, followed by a
port number, or by `*` for any port. Write IPv6 addresses and prefixes in
brackets:

```bash
./huproxy -allow shell.example.com:22 -allow '[2001:db8::1]:22'
./huproxy -allow '192.0.2.0/24:22' -allow '[2001:db8::/32]:*'
```

How a request is compared with the list:

* Host names are compared case-insensitively and are not resolved. The client
  must use the same name, and a name never matches an address or a prefix. A
  name in `-allow` is made of letters, digits, `-`, `_` and `.`, and cannot
  end in a number: `010.0.0.1` is neither a name nor an address. So
  a prefix only applies when the client sends an address. With the `%h` of
  the client examples below, that is when ssh was given an address.
* Addresses are compared as addresses, however they are written. An
  IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) is the IPv4 address.
  Addresses with a zone (`fe80::1%eth0`) are not supported.
* What the proxy connects to is the name, address and port that matched,
  not the client's spelling of them.
* Ports are compared as numbers. With a list in place a request must name the
  port by number, not by service name.
* A prefix allows every address in it, including the loopback and link-local
  addresses of the proxy host itself if they are inside it. All of IPv4 and
  all of IPv6 are two destinations, `0.0.0.0/0` and `[::/0]`.

## Running

These commands assume that HTTPS is used. If not, then change "wss://"
to "ws://".

```bash
echo thomas:secretpassword > ~/.huproxy.pw
chmod 600 ~/.huproxy.pw
cat >> ~/.ssh/config << EOF
Host shell.example.com
    ProxyCommand /path/to/huproxyclient -auth=@$HOME/.huproxy.pw wss://proxy.example.com/proxy/%h/%p
EOF

ssh shell.example.com
```

Or manually with these commands:

```bash
ssh -o 'ProxyCommand=./huproxyclient -auth=thomas:secretpassword wss://proxy.example.com/proxy/%h/%p' shell.example.com
ssh -o 'ProxyCommand=./huproxyclient -auth=@<(echo thomas:secretpassword) wss://proxy.example.com/proxy/%h/%p' shell.example.com
ssh -o 'ProxyCommand=./huproxyclient -auth=@$HOME/.huproxy.pw wss://proxy.example.com/proxy/%h/%p' shell.example.com
```

An OAuth2 token can be given with `-token`, read from a file with
`-token=@<filename>`, or printed by a command with `-token_cmd`. The command
is run through the shell (`cmd /C` on Windows) for every connection, so it
can refresh the token. If it fails or prints nothing, huproxyclient exits.

```bash
ssh -o 'ProxyCommand=./huproxyclient -token=@$HOME/.huproxy.token wss://proxy.example.com/proxy/%h/%p' shell.example.com
ssh -o 'ProxyCommand=./huproxyclient -token_cmd="get-token --audience huproxy" wss://proxy.example.com/proxy/%h/%p' shell.example.com
```

The proxy can redirect the client to another host. This is useful when
several proxy hosts share one address: each host redirects new connections
to its own name, so that a long session stays on that host even if the
shared address moves to another one.

huproxyclient follows one redirect, and sends the credentials to the new
host too. It refuses a redirect that:

* Goes to another host that is not in the same registered domain. The
  registered domain is the public suffix plus one label, so
  `proxy.example.com` may redirect to `node1.example.com`, but not to
  `node1.example.net`, and not to `example.com` itself.
* Changes between TLS and no TLS.
* Has a username or password in its URL.

Example for nginx, in the `server` block of the shared name:

```nginx
    location /proxy/ {
        return 307 https://node1.example.com$request_uri;
    }
```

If remote server uses self-signed or invalid certificate then use `-insecure_conn`, for example:

```bash
ssh -o 'ProxyCommand=./huproxyclient -insecure_conn wss://proxy.example.com/proxy/%h/%p' shell.example.com
```

To close sessions after a maximum length, start huproxy with `-max_session`,
for example `-max_session 12h`.

To ask the clients to leave before a restart, send huproxy the signal
`SIGUSR1`. huproxy then sends a ping with the payload `notify:drain` on every
open session, and does nothing more. The sessions stay open and new ones are
accepted, so with several proxy hosts, take this one out of the load balancer
first. There is no such signal on Windows.

```bash
pkill -USR1 -x huproxy
```

A huproxyclient that was started with `-drain_cmd` runs that command through
the shell every time the ping arrives, unless the command is still running
from an earlier ping. The command gets no input, and its output goes to
stderr. A client started without `-drain_cmd`, or an older client, answers
the ping and does nothing more.

With ssh connection sharing, the command can close a connection that nobody
uses and leave one that is in use alone. `ssh -O stop` makes an idle master
exit, and makes a master with open sessions stop taking new ones, so that
the next ssh opens a connection of its own. It stops whichever master
listens on the `ControlPath` at that moment, which need not be the one whose
huproxyclient got the ping: after an earlier drain it can be a newer master,
also one that goes through another proxy host.

```bash
cat >> ~/.ssh/config << EOF
Host shell.example.com
    ControlMaster auto
    ControlPath ~/.ssh/cm-%r@%h:%p
    ControlPersist 1h
    ProxyCommand /path/to/huproxyclient -drain_cmd "ssh -S ~/.ssh/cm-%r@%h:%p -O stop %h > /dev/null 2>&1" wss://proxy.example.com/proxy/%h/%p
EOF
```
