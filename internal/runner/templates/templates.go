// Package templates holds the embedded config files for the throwaway
// database containers and renders them.
package templates

import (
	"bytes"
	"embed"
	"fmt"
	"regexp"
	"text/template"
)

//go:embed clickhouse/*.tmpl
var files embed.FS

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func render(name string, data any) ([]byte, error) {
	t, err := template.ParseFS(files, "clickhouse/"+name)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, data); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// RenderClickHouseConfig renders config.d/olympos.xml. The server's memory
// limit is 90% of memoryBytes.
func RenderClickHouseConfig(memoryBytes int64) ([]byte, error) {
	if memoryBytes <= 0 {
		return nil, fmt.Errorf("memory must be positive")
	}
	return render("config.xml.tmpl", struct{ MaxServerMemoryUsage int64 }{memoryBytes / 10 * 9})
}

// RenderClickHouseUsers renders users.d/olympos.xml with the admin's
// password as a lowercase SHA-256 hex digest (never the password itself).
func RenderClickHouseUsers(passwordSHA256Hex string) ([]byte, error) {
	if !sha256Hex.MatchString(passwordSHA256Hex) {
		return nil, fmt.Errorf("password digest must be 64 lowercase hex characters")
	}
	return render("users.xml.tmpl", struct{ PasswordSHA256Hex string }{passwordSHA256Hex})
}

// safePath is an absolute path without characters that XML would escape.
var safePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// RenderClickHouseIngest renders config.d/olympos-ingest.xml for a native
// test: the server's outgoing TLS (to the ingest endpoint) trusts only the
// CA in caPath, and checks the name strictly.
func RenderClickHouseIngest(caPath string) ([]byte, error) {
	if !safePath.MatchString(caPath) {
		return nil, fmt.Errorf("ingest CA path must be absolute and plain")
	}
	return render("ingest.xml.tmpl", struct{ CAPath string }{caPath})
}
