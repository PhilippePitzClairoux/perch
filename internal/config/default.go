package config

import _ "embed"

// Default is the file perch creates when it has none.
//
//go:embed default.yml
var Default []byte
