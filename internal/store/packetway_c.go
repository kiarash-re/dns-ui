package store

// Versions 17 and 18 are reserved for the independent A and B branches.
var packetWayC = migration{
	version: 19,
	stmts: []string{`ALTER TABLE groups
 ADD COLUMN standby_node_id BIGINT NOT NULL DEFAULT 0,
 ADD COLUMN standby_pool_ip TEXT NOT NULL DEFAULT '',
 ADD COLUMN standby_ports JSONB NOT NULL DEFAULT '[]'::jsonb`},
}
