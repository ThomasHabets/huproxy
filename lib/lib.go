// Copyright 2017 Google Inc.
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
package lib

import (
	"context"
	"io"
	"runtime/debug"
	"strings"

	log "github.com/sirupsen/logrus"
	"github.com/gorilla/websocket"
)

const releaseVersion = "v0.1.1"

// The release workflow sets this for tags outside the module's major version.
var releaseCommit string

// Version identifies the release and, for development builds, the source tree.
var Version = buildVersion()

func buildVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return releaseVersion
	}

	var revision string
	var dirty bool
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value
		case "vcs.modified":
			dirty = setting.Value == "true"
		}
	}

	suffix := revision
	if revision == releaseCommit || strings.TrimSuffix(info.Main.Version, "+dirty") == releaseVersion {
		suffix = ""
	}
	if dirty {
		if suffix != "" {
			suffix += "."
		}
		suffix += "dirty"
	}
	if suffix == "" {
		return releaseVersion
	}
	return releaseVersion + "+" + suffix
}

// NotifyDrain is the payload of the ping that huproxy sends to ask its
// clients to leave, for example before a restart.
//
// A ping whose payload starts with "notify:" is a notification from the
// server. A client answers one that it does not know with a pong, like any
// other ping, and does nothing more.
const NotifyDrain = "notify:drain"

// File2WS copies everything from the reader into the websocket,
// stopping on error or context cancellation.
func File2WS(ctx context.Context, cancel func(), src io.Reader, dst *websocket.Conn) error {
	defer cancel()
	for {
		if ctx.Err() != nil {
			return nil
		}
		b := make([]byte, 32*1024)
		if n, err := src.Read(b); err != nil {
			return err
		} else {
			b = b[:n]
		}
		//log.Printf("->ws %d bytes: %q", len(b), string(b))
		if err := dst.WriteMessage(websocket.BinaryMessage, b); err != nil {
			log.Warningf("Writing websockt message: %v", err)
			return err
		}
	}
}
