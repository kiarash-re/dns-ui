package store

// Versions 17 and 19 belong to the independently developed A and C phases.
var packetwayBMigration = migration{version: 18, stmts: []string{packetwayPublicSQL}}
