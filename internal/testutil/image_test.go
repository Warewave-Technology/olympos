package testutil

import (
	"strings"
	"testing"
)

func TestImage(t *testing.T) {
	const m = "ghcr.io/warewave-technology/mirror"
	digest := "sha256:" + strings.Repeat("ab", 32)
	for _, tc := range []struct{ mirror, ref, want string }{
		// Without a mirror, every reference is unchanged.
		{"", "postgres:16-alpine", "postgres:16-alpine"},
		{"", "clickhouse/clickhouse-server@" + digest, "clickhouse/clickhouse-server@" + digest},
		{"", "docker.io/library/postgres:16", "docker.io/library/postgres:16"},

		// Docker Hub: an official image gets library/.
		{m, "postgres:16-alpine", m + "/library/postgres:16-alpine"},
		{m, "postgres", m + "/library/postgres"},
		{m, "postgres@" + digest, m + "/library/postgres@" + digest},
		{m, "postgres:16@" + digest, m + "/library/postgres:16@" + digest},
		{m, "clickhouse/clickhouse-server:24.8", m + "/clickhouse/clickhouse-server:24.8"},
		{m, "clickhouse/clickhouse-server@" + digest, m + "/clickhouse/clickhouse-server@" + digest},
		{m, "openbao/openbao:latest", m + "/openbao/openbao:latest"},
		{m, "docker.io/postgres:16", m + "/library/postgres:16"},
		{m, "docker.io/library/postgres:16", m + "/library/postgres:16"},
		{m, "docker.io/hashicorp/vault:1.20", m + "/hashicorp/vault:1.20"},
		{m, "index.docker.io/library/postgres@" + digest, m + "/library/postgres@" + digest},
		// A trailing slash of the mirror does not double.
		{m + "/", "postgres:17-alpine", m + "/library/postgres:17-alpine"},

		// Other registries are left alone.
		{m, "mcr.microsoft.com/azure-storage/azurite", "mcr.microsoft.com/azure-storage/azurite"},
		{m, "cgr.dev/chainguard/minio:latest", "cgr.dev/chainguard/minio:latest"},
		{m, "gcr.io/distroless/static-debian12:nonroot", "gcr.io/distroless/static-debian12:nonroot"},
		{m, "ghcr.io/warewave-technology/olympos-server@" + digest, "ghcr.io/warewave-technology/olympos-server@" + digest},
		{m, "localhost:5000/x", "localhost:5000/x"},
		{m, "localhost:5000/x:1@" + digest, "localhost:5000/x:1@" + digest},
		{m, "localhost/x:1", "localhost/x:1"},
	} {
		t.Setenv(ImageMirrorEnv, tc.mirror)
		if got := Image(tc.ref); got != tc.want {
			t.Errorf("mirror %q: Image(%q) = %q, want %q", tc.mirror, tc.ref, got, tc.want)
		}
	}
}
