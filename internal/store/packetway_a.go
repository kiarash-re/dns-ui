package store

import "github.com/Sir-MmD/dns-ui/internal/abuse"

var packetWayA = migration{version: 17, stmts: []string{abuse.Schema}}
