// Package runner is olympos-runner: a restore runner. It dials the Olympos
// gateway (RunnerGateway), keeps one stream open and does what the server
// asks over it. This file reads runner.yaml; identity.go holds the
// enrollment and the certificate, client.go the connection.
package runner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"gopkg.in/yaml.v3"
)

// Version is set at build time (-X ...internal/runner.Version=...).
var Version = "dev"

// Defaults of Config.
const (
	DefaultConfigPath   = "/etc/olympos-runner/runner.yaml"
	DefaultCAFile       = "/etc/olympos-runner/ca.crt"
	DefaultDataDir      = "/var/lib/olympos-runner/runs"
	DefaultIdentityDir  = "/var/lib/olympos-runner/identity"
	DefaultDockerSocket = "/var/run/docker.sock"
	DefaultShare        = 0.75
	// DefaultRootfsBytes bounds what a database container writes outside
	// its volume (its writable layer): 2 GiB.
	DefaultRootfsBytes = 2 << 30
)

// IngestTarget is where a restored ClickHouse's server reaches the ingest
// endpoint.
type IngestTarget struct {
	Host string
	Port int
}

// Config is runner.yaml.
type Config struct {
	// Server is host:port of the Olympos gateway (agentGatewayURL).
	Server string
	// ServerName is the TLS server name; the host of Server by default.
	ServerName string
	// CAFile is the internal CA that signed the gateway's certificate.
	CAFile string
	// DataDir holds the runs' volumes and secrets.
	DataDir string
	// IdentityDir holds identity.pem (key and certificate).
	IdentityDir string
	// DockerSocket is the Docker Engine API socket.
	DockerSocket string
	// Share is the part of the VM's memory and CPUs the runs may use.
	Share float64
	// RootfsBytes bounds each database container's writable layer.
	RootfsBytes int64
	Ingest      *IngestTarget
}

// yamlConfig is the file's layout. Unknown keys are an error.
type yamlConfig struct {
	Server       string `yaml:"server"`
	ServerName   string `yaml:"serverName"`
	CAFile       string `yaml:"caFile"`
	DataDir      string `yaml:"dataDir"`
	IdentityDir  string `yaml:"identityDir"`
	DockerSocket string `yaml:"dockerSocket"`
	Limits       struct {
		Share       *float64 `yaml:"share"`
		RootfsBytes *int64   `yaml:"rootfsBytes"`
	} `yaml:"limits"`
	Ingest struct {
		Host string `yaml:"host"`
		Port int    `yaml:"port"`
	} `yaml:"ingest"`
}

// DefaultConfig returns the defaults.
func DefaultConfig() Config {
	return Config{
		CAFile: DefaultCAFile, DataDir: DefaultDataDir, IdentityDir: DefaultIdentityDir,
		DockerSocket: DefaultDockerSocket, Share: DefaultShare, RootfsBytes: DefaultRootfsBytes,
	}
}

// LoadConfig reads runner.yaml. A missing file gives the defaults (a runner
// that was just installed has none until it enrolls); an unknown key or an
// invalid value is an error.
func LoadConfig(path string) (Config, error) {
	c := DefaultConfig()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	var y yamlConfig
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&y); err != nil && !errors.Is(err, io.EOF) {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	set := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	set(&c.Server, y.Server)
	set(&c.ServerName, y.ServerName)
	set(&c.CAFile, y.CAFile)
	set(&c.DataDir, y.DataDir)
	set(&c.IdentityDir, y.IdentityDir)
	set(&c.DockerSocket, y.DockerSocket)
	if y.Limits.Share != nil {
		c.Share = *y.Limits.Share
	}
	if c.Share <= 0 || c.Share > 1 {
		return c, fmt.Errorf("%s: limits.share must be above 0 and at most 1", path)
	}
	if y.Limits.RootfsBytes != nil {
		c.RootfsBytes = *y.Limits.RootfsBytes
	}
	if c.RootfsBytes <= 0 {
		return c, fmt.Errorf("%s: limits.rootfsBytes must be above 0", path)
	}
	if y.Ingest.Host != "" || y.Ingest.Port != 0 {
		if y.Ingest.Host == "" || y.Ingest.Port < 1 || y.Ingest.Port > 65535 {
			return c, fmt.Errorf("%s: ingest needs a host and a port between 1 and 65535", path)
		}
		c.Ingest = &IngestTarget{Host: y.Ingest.Host, Port: y.Ingest.Port}
	}
	return c, nil
}

// serverName is the name the gateway's certificate is checked against.
func (c Config) serverName() string {
	if c.ServerName != "" {
		return c.ServerName
	}
	if h, _, err := net.SplitHostPort(c.Server); err == nil {
		return h
	}
	return c.Server
}

// SaveServer writes server to the config file at path when the file has no
// server yet. A top-level server key with an empty value (the packaged
// runner.yaml ships `server: ""`) is filled in on its own line; without the
// key, one is appended. A file that has a server is left as it is. Other
// keys, comments and the file's mode stay.
func SaveServer(path, server string) error {
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	line := "server: " + strconv.Quote(server)
	if len(b) > 0 {
		var y yamlConfig
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&y); err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("%s: %w", path, err)
		}
		if y.Server != "" {
			return nil
		}
		at, comment, err := emptyServerLine(b)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if !bytes.HasSuffix(b, []byte("\n")) {
			b = append(b, '\n')
		}
		if at >= 0 {
			// Replace that one line (a top-level key with an empty scalar
			// value spans one line), keeping its comment.
			if comment != "" {
				line += " " + comment
			}
			lines := bytes.SplitAfter(b, []byte("\n"))
			lines[at] = []byte(line + "\n")
			b = bytes.Join(lines, nil)
		} else {
			b = append(b, []byte(line+"\n")...)
		}
	} else {
		b = []byte(line + "\n")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// Keep the mode of an existing file (0640 from the package); a new one
	// is group-readable only.
	mode := os.FileMode(0o640)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	return writeFileAtomic(path, b, mode)
}

// emptyServerLine finds the top-level server key of a config whose server is
// empty: its 0-based line and the comment on that line. -1 when the document
// has no such key.
func emptyServerLine(b []byte) (int, string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return 0, "", err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return -1, "", nil
	}
	m := doc.Content[0]
	if m.Kind != yaml.MappingNode {
		return -1, "", nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if k.Value != "server" {
			continue
		}
		if m.Style&yaml.FlowStyle != 0 || k.Column != 1 || v.Kind != yaml.ScalarNode || v.Line != k.Line {
			return 0, "", errors.New("server: expected `server: \"host:port\"` on a line of its own")
		}
		comment := v.LineComment
		if comment == "" {
			comment = k.LineComment
		}
		return k.Line - 1, comment, nil
	}
	return -1, "", nil
}
