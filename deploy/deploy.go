// Package deploy holds the files that install sneechbot on a server.
package deploy

import _ "embed"

// Unit is the systemd service.
//
//go:embed systemd/sneechbot.service
var Unit string
