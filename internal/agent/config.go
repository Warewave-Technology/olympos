// Package agent is the in-cluster olympos-agent: discovery, inventory, a
// tunnel endpoint restricted to discovered targets, a read-only API proxy and
// the opt-in kube-bench runner. It holds no credentials other than its own
// client certificate and never listens on a non-localhost port.
package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Version is set at build time.
var Version = "dev"

// Config is read from the environment (rendered by the Helm chart).
type Config struct {
	Server           string // host:port of the agent gateway
	ServerCAFile     string // PEM of the Olympos internal CA (pinned)
	ServerName       string // TLS server name override
	Namespace        string // own namespace (identity Secret lives here)
	IdentitySecret   string
	ProviderOverride string
	BenchEnabled     bool
	BenchMaxParallel int
	BenchNamespace   string
	// BenchImageRepository pulls the pinned kube-bench digest from a mirror
	// ("" = Docker Hub); see BenchImage.
	BenchImageRepository string
	MaxTunnels           int
	HealthAddr           string
	// SensitiveData scans ConfigMaps for credentials (F2); Exclude are
	// namespace globs not scanned.
	SensitiveData        bool
	SensitiveDataExclude []string
	// SecretsInventory: opt-in, metadata-only Secret inventory (F3).
	SecretsInventory bool
	// ProbeEnabled makes the agent enroll and renew the identity of
	// olympos-probe (synthetic monitoring) and write it to ProbeIdentitySecret.
	ProbeEnabled        bool
	ProbeIdentitySecret string
	// Runtime detection (docs/design/runtime-security.md): the agent follows
	// the logs of the Falco pods in RuntimeNamespace.
	RuntimeEnabled      bool
	RuntimeNamespace    string
	RuntimeHostEvents   bool
	RuntimeMaxPerMinute int
	// RuntimeControlPlane: Falco runs on control-plane nodes too
	// (runtime.controlPlane). Off, the sensor report leaves them out.
	RuntimeControlPlane bool
	// The process baseline (runtime.baseline.*): the agent sends new
	// (program, parent) pairs; the server learns for LearnDays.
	RuntimeBaseline          bool
	RuntimeBaselineLearnDays int
}

// ConfigFromEnv reads OLYMPOS_* variables.
func ConfigFromEnv() (Config, error) {
	c := Config{
		Server:               os.Getenv("OLYMPOS_SERVER"),
		ServerCAFile:         envOr("OLYMPOS_SERVER_CA_FILE", "/etc/olympos/ca.crt"),
		ServerName:           os.Getenv("OLYMPOS_SERVER_NAME"),
		Namespace:            envOr("POD_NAMESPACE", "olympos-system"),
		IdentitySecret:       envOr("OLYMPOS_IDENTITY_SECRET", "olympos-agent-identity"),
		ProviderOverride:     os.Getenv("OLYMPOS_PROVIDER_OVERRIDE"),
		BenchEnabled:         os.Getenv("OLYMPOS_BENCH_ENABLED") == "true",
		BenchNamespace:       envOr("OLYMPOS_BENCH_NAMESPACE", "olympos-bench"),
		BenchImageRepository: os.Getenv("OLYMPOS_BENCH_IMAGE_REPOSITORY"),
		HealthAddr:           envOr("OLYMPOS_HEALTH_ADDR", "127.0.0.1:8081"),
		SensitiveData:        os.Getenv("OLYMPOS_SENSITIVE_DATA") != "false",
		SecretsInventory:     os.Getenv("OLYMPOS_SECRETS_INVENTORY") == "true",
		ProbeEnabled:         os.Getenv("OLYMPOS_PROBE_ENABLED") == "true",
		ProbeIdentitySecret:  envOr("OLYMPOS_PROBE_IDENTITY_SECRET", "olympos-probe-identity"),
		RuntimeEnabled:       os.Getenv("OLYMPOS_RUNTIME_ENABLED") == "true",
		RuntimeNamespace:     envOr("OLYMPOS_RUNTIME_NAMESPACE", "olympos-runtime"),
		RuntimeHostEvents:    os.Getenv("OLYMPOS_RUNTIME_HOST_EVENTS") == "true",
		RuntimeControlPlane:  os.Getenv("OLYMPOS_RUNTIME_CONTROL_PLANE") == "true",
		RuntimeBaseline:      os.Getenv("OLYMPOS_RUNTIME_BASELINE") == "true",
	}
	if v, ok := os.LookupEnv("OLYMPOS_SENSITIVE_DATA_EXCLUDE"); ok {
		c.SensitiveDataExclude = []string{}
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				c.SensitiveDataExclude = append(c.SensitiveDataExclude, p)
			}
		}
	}
	var err error
	if c.BenchMaxParallel, err = envInt("OLYMPOS_BENCH_MAX_PARALLEL", 3); err != nil {
		return c, err
	}
	if c.MaxTunnels, err = envInt("OLYMPOS_MAX_TUNNELS", 16); err != nil {
		return c, err
	}
	if c.RuntimeMaxPerMinute, err = envInt("OLYMPOS_RUNTIME_MAX_EVENTS_PER_MINUTE", DefaultRuntimeMaxPerMinute); err != nil {
		return c, err
	}
	if c.RuntimeBaselineLearnDays, err = envInt("OLYMPOS_RUNTIME_BASELINE_LEARN_DAYS", 7); err != nil {
		return c, err
	}
	if c.RuntimeBaselineLearnDays < 1 || c.RuntimeBaselineLearnDays > 90 {
		return c, fmt.Errorf("OLYMPOS_RUNTIME_BASELINE_LEARN_DAYS must be between 1 and 90")
	}
	if c.RuntimeMaxPerMinute < 1 {
		return c, fmt.Errorf("OLYMPOS_RUNTIME_MAX_EVENTS_PER_MINUTE must be at least 1")
	}
	if !validBenchRepository(c.BenchImageRepository) {
		return c, fmt.Errorf("OLYMPOS_BENCH_IMAGE_REPOSITORY %q: want a repository without tag or digest, e.g. ghcr.io/warewave-technology/kube-bench", c.BenchImageRepository)
	}
	if c.Server == "" {
		return c, fmt.Errorf("OLYMPOS_SERVER is required")
	}
	if c.ServerName == "" {
		c.ServerName = c.Server
		if i := strings.LastIndexByte(c.ServerName, ':'); i > 0 {
			c.ServerName = c.ServerName[:i]
		}
	}
	if !strings.HasPrefix(c.HealthAddr, "127.0.0.1:") && !strings.HasPrefix(c.HealthAddr, "localhost:") {
		return c, fmt.Errorf("OLYMPOS_HEALTH_ADDR must be localhost-only")
	}
	return c, nil
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) (int, error) {
	v := os.Getenv(k)
	if v == "" {
		return d, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", k, err)
	}
	return n, nil
}
