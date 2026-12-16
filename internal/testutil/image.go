package testutil

import (
	"os"
	"strings"
)

// ImageMirrorEnv names the registry path that mirrors Docker Hub for the
// Docker-backed tests. CI sets it to ghcr.io/warewave-technology/mirror
// (docs/development.md › The CI image mirror).
const ImageMirrorEnv = "OLYMPOS_TEST_IMAGE_MIRROR"

// Image returns the reference a test pulls or runs for ref. When
// OLYMPOS_TEST_IMAGE_MIRROR is set and ref is a Docker Hub image (no
// registry host, or docker.io or index.docker.io), it is the mirror's copy:
// <mirror>/<path>, with library/ for an official image, the tag and digest
// unchanged. Otherwise it is ref.
//
//	postgres:16-alpine → <mirror>/library/postgres:16-alpine
//	clickhouse/clickhouse-server@sha256:… → <mirror>/clickhouse/clickhouse-server@sha256:…
func Image(ref string) string {
	mirror := strings.TrimSuffix(os.Getenv(ImageMirrorEnv), "/")
	if mirror == "" {
		return ref
	}
	path := ref
	if host, rest, ok := strings.Cut(ref, "/"); ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		if host != "docker.io" && host != "index.docker.io" {
			return ref
		}
		path = rest
	}
	// A single name is an official image. Neither a tag nor a digest has a
	// slash.
	if name, _, _ := strings.Cut(path, "@"); !strings.Contains(name, "/") {
		path = "library/" + path
	}
	return mirror + "/" + path
}
