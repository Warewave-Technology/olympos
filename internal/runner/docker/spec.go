// Package docker is a minimal Docker Engine API client over the Unix socket
// and the pure builders for the restore runner's container specs.
package docker

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Warewave-Technology/olympos/internal/runnerwire"
)

// Fixed paths inside the containers.
const (
	SecretsMount     = "/run/olympos-secrets"
	SocketMount      = "/run/olympos"
	RelayPath        = "/olympos-relay"
	clickhouseConfig = "/etc/clickhouse-server/config.d"
	clickhouseUsers  = "/etc/clickhouse-server/users.d"
	adminUser        = "olympos_admin"
)

var digestRef = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// Mount is one container mount. Type is "volume" or "bind".
type Mount struct {
	Type     string
	Source   string
	Target   string
	ReadOnly bool
}

// ContainerSpec is everything Create needs; it never holds a password.
type ContainerSpec struct {
	Image       string
	Entrypoint  []string
	Cmd         []string
	User        string
	Env         []string
	Labels      map[string]string
	NetworkMode string
	CapDrop     []string
	CapAdd      []string
	SecurityOpt []string
	PidsLimit   int64
	Tmpfs       map[string]string
	Memory      int64
	NanoCPUs    int64
	Mounts      []Mount
	ReadOnlyFS  bool
	// ExtraHosts are "<name>:<ip>" lines of the container's /etc/hosts.
	ExtraHosts []string
	// StorageOpt bounds the container's writable layer ({"size": bytes});
	// overlay2 needs its backing filesystem on XFS with pquota for it.
	StorageOpt map[string]string
	// LogConfig is the container's log driver; nil is the daemon's default.
	LogConfig *LogConfig
}

// LogConfig is HostConfig.LogConfig.
type LogConfig struct {
	Type   string
	Config map[string]string
}

// boundedLogs keeps at most 3 files of 10 MB of a container's output: the
// local driver, which Docker rotates.
func boundedLogs() *LogConfig {
	return &LogConfig{Type: "local", Config: map[string]string{"max-size": "10m", "max-file": "3"}}
}

// RunPaths are the host paths of one run. Dir holds config.d and users.d
// (ClickHouse); SecretsDir holds the password file; SocketDir receives the
// relay's socket; RelayBinary is the olympos-relay executable.
type RunPaths struct {
	Dir, SecretsDir, SocketDir, RelayBinary string
}

// StartRequest describes one throwaway server.
type StartRequest struct {
	RunID, RunnerID, Engine, Image   string
	MemoryBytes, NanoCPUs, DiskBytes int64
	// RootfsBytes bounds the database container's writable layer (what it
	// writes outside its volume): runner.yaml's limits.rootfsBytes.
	RootfsBytes int64
	// IngestHost and IngestPort are set for a native ClickHouse run: the
	// server reaches the ingest host by name at 127.0.0.1, where the relay
	// listens on IngestPort.
	IngestHost string
	IngestPort int
	// Volume is the start's volume (NewVolumeName), which the runner made.
	Volume string
}

// volumePrefix starts the name of every run's volume.
const volumePrefix = "olympos-test-"

// volumeSuffixBytes is the random part of a start's volume name.
const volumeSuffixBytes = 8

// NewVolumeName is a new volume name for one start of a run:
// olympos-test-<run id>-<16 hex digits from crypto/rand>. The runner picks
// it, never the server: Docker silently drops the size quota of a volume
// name it had before, and a test that goes back to the queue starts again
// under the same run id, maybe on a new stream whose seqs started again.
func NewVolumeName(runID string) (string, error) {
	b := make([]byte, volumeSuffixBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return volumePrefix + runID + "-" + hex.EncodeToString(b), nil
}

// IsStartVolume reports whether name is the volume of a start of the run
// runID, as NewVolumeName makes one: only such a volume is mounted.
func IsStartVolume(name, runID string) bool {
	suffix, ok := strings.CutPrefix(name, volumePrefix+runID+"-")
	return ok && len(suffix) == 2*volumeSuffixBytes && strings.Trim(suffix, "0123456789abcdef") == ""
}

// IsRunVolume reports whether name is a volume of the run runID, to
// remove or sweep: a start's (IsStartVolume), or the one name of a run
// from before volumes were named per start (olympos-test-<run id>).
func IsRunVolume(name, runID string) bool {
	return name == volumePrefix+runID || IsStartVolume(name, runID)
}

// ForeignVolumes are the volumes an image declares (its VOLUME lines)
// other than exactly the engine's data path, where the run's volume is
// mounted, sorted. Docker skips an image's VOLUME only for a mount at that
// very path, and gives every other one, one under the data path too, an
// anonymous volume, which has no quota.
func ForeignVolumes(engine string, declared []string) []string {
	data := runnerwire.DataPath(engine)
	var out []string
	for _, v := range declared {
		v = path.Clean("/" + v)
		if data != "" && v == data {
			continue
		}
		out = append(out, v)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func labels(r StartRequest) map[string]string {
	return map[string]string{"olympos.run": r.RunID, "olympos.runner": r.RunnerID}
}

// DatabaseSpec builds the isolated database container: no network, no
// capabilities beyond what the images' entrypoints need, bounded memory, CPU
// and pids, a bounded writable layer and bounded logs, the run's volume and
// the read-only secrets as the only mounts.
func DatabaseSpec(r StartRequest, p RunPaths) (ContainerSpec, error) {
	if r.RunID == "" || r.RunnerID == "" {
		return ContainerSpec{}, errors.New("run id and runner id are required")
	}
	if !digestRef.MatchString(r.Image) {
		return ContainerSpec{}, fmt.Errorf("image %q is not pinned by digest", r.Image)
	}
	if r.MemoryBytes <= 0 || r.NanoCPUs <= 0 {
		return ContainerSpec{}, errors.New("memory and cpu must be positive")
	}
	if r.RootfsBytes <= 0 {
		return ContainerSpec{}, errors.New("the writable layer's bound must be positive")
	}
	if !IsStartVolume(r.Volume, r.RunID) {
		return ContainerSpec{}, fmt.Errorf("volume %q is not the run's", r.Volume)
	}
	s := ContainerSpec{
		Image:       r.Image,
		Labels:      labels(r),
		NetworkMode: "none",
		CapDrop:     []string{"ALL"},
		CapAdd:      []string{"CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER"},
		SecurityOpt: []string{"no-new-privileges"},
		PidsLimit:   512,
		Tmpfs:       map[string]string{"/tmp": "rw,noexec,nosuid,size=256m"},
		Memory:      r.MemoryBytes,
		NanoCPUs:    r.NanoCPUs,
		StorageOpt:  map[string]string{"size": strconv.FormatInt(r.RootfsBytes, 10)},
		LogConfig:   boundedLogs(),
	}
	vol := Mount{Type: "volume", Source: r.Volume, Target: runnerwire.DataPath(r.Engine)}
	secrets := Mount{Type: "bind", Source: p.SecretsDir, Target: SecretsMount, ReadOnly: true}
	switch r.Engine {
	case "postgres", "postgresql":
		// The relay connects from 127.0.0.1, which the image's initdb
		// trusts by default: every line of pg_hba.conf asks for the
		// password instead. PGDATA is the run's volume whatever the
		// image's own (PostgreSQL 18's official image moved it): a cluster
		// anywhere else would have no quota.
		s.Env = []string{"POSTGRES_USER=" + adminUser, "POSTGRES_PASSWORD_FILE=" + SecretsMount + "/password",
			"POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=scram-sha-256",
			"POSTGRES_HOST_AUTH_METHOD=scram-sha-256", "PGDATA=" + vol.Target}
		s.Mounts = []Mount{vol, secrets}
	case "clickhouse":
		// ClickHouse starts about 700 threads with its own pool sizes,
		// which a restore test keeps (ruling T9d).
		s.PidsLimit = 4096
		s.Mounts = []Mount{vol, secrets,
			{Type: "bind", Source: p.Dir + "/config.d", Target: clickhouseConfig, ReadOnly: true},
			{Type: "bind", Source: p.Dir + "/users.d", Target: clickhouseUsers, ReadOnly: true},
		}
		if r.IngestHost != "" && r.IngestPort > 0 {
			s.ExtraHosts = []string{r.IngestHost + ":127.0.0.1"}
		}
	default:
		return ContainerSpec{}, fmt.Errorf("unknown engine %q", r.Engine)
	}
	return s, nil
}

// RelaySpec builds the relay container. It joins the database's network
// namespace, so it reaches the server on 127.0.0.1, and exposes the database
// port as db.sock in SocketDir. With IngestPort > 0 (native tests) it also
// listens on 127.0.0.1:<IngestPort> and hands those connections to
// ingest.sock. It runs as container root, which under userns-remap is the
// remapped base uid that the run directory's ACL grants.
func RelaySpec(r StartRequest, p RunPaths, dbID string) (ContainerSpec, error) {
	if dbID == "" {
		return ContainerSpec{}, errors.New("database container id is required")
	}
	var dbPort string
	switch r.Engine {
	case "postgres", "postgresql":
		dbPort = "5432"
	case "clickhouse":
		dbPort = "9000"
	default:
		return ContainerSpec{}, fmt.Errorf("unknown engine %q", r.Engine)
	}
	cmd := []string{"--socket-dir", SocketMount, "--db-port", dbPort}
	if r.IngestPort > 0 {
		cmd = append(cmd, "--ingest-port", strconv.Itoa(r.IngestPort))
	}
	return ContainerSpec{
		Image:       r.Image,
		Entrypoint:  []string{RelayPath},
		Cmd:         cmd,
		User:        "0:0",
		Labels:      labels(r),
		NetworkMode: "container:" + dbID,
		CapDrop:     []string{"ALL"},
		SecurityOpt: []string{"no-new-privileges"},
		PidsLimit:   64,
		Memory:      128 << 20,
		ReadOnlyFS:  true,
		LogConfig:   boundedLogs(),
		Mounts: []Mount{
			{Type: "bind", Source: p.RelayBinary, Target: RelayPath, ReadOnly: true},
			{Type: "bind", Source: p.SocketDir, Target: SocketMount},
		},
	}, nil
}
