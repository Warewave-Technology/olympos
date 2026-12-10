package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// apiVersion is the Engine API the client speaks: 1.44 is Docker 25, and
// the oldest version Docker 29 still accepts.
const apiVersion = "v1.44"

// Client talks to the Docker Engine API over a Unix socket. Every call is
// bounded by the caller's context.
type Client struct{ hc *http.Client }

// New returns a client for the Docker socket at path.
func New(socket string) *Client {
	return &Client{hc: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		DisableKeepAlives: true,
	}}}
}

// Info is the part of /info the runner needs.
type Info struct {
	ServerVersion string
	UsernsRemap   bool
	MemTotal      int64
	NCPU          int
	BackingFS     string
	// RootDir is the daemon's data root. Under userns-remap it ends in
	// "<uid>.<gid>" of the remapped root.
	RootDir string
}

// State is the part of a container's state the runner polls.
type State struct {
	Running   bool
	ExitCode  int
	OOMKilled bool
}

// Listed is one entry of ListByLabel.
type Listed struct {
	ID, Name string
	Labels   map[string]string
}

func (c *Client) do(ctx context.Context, method, path string, q url.Values, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	u := "http://docker/" + apiVersion + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker %s %s: %w", method, path, err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var e struct{ Message string }
		msg := strings.TrimSpace(string(b))
		if json.Unmarshal(b, &e) == nil && e.Message != "" {
			msg = e.Message
		}
		return nil, &apiError{method, path, resp.StatusCode, msg}
	}
	return resp, nil
}

type apiError struct {
	method, path string
	status       int
	msg          string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("docker %s %s: %d: %s", e.method, e.path, e.status, e.msg)
}

// IsNotFound reports whether err is the daemon's 404 (no such container,
// volume or image).
func IsNotFound(err error) bool { return notFound(err) }

func notFound(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.status == http.StatusNotFound
}

// call runs a request, decodes the JSON answer into out (if non-nil) and
// closes the body.
func (c *Client) call(ctx context.Context, method, path string, q url.Values, body, out any) error {
	resp, err := c.do(ctx, method, path, q, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Info reports the daemon's version, whether user-namespace remapping is on,
// its resources and the data root's backing filesystem.
func (c *Client) Info(ctx context.Context) (Info, error) {
	var raw struct {
		ServerVersion   string
		MemTotal        int64
		NCPU            int
		DockerRootDir   string
		SecurityOptions []string
		DriverStatus    [][]string
	}
	if err := c.call(ctx, "GET", "/info", nil, nil, &raw); err != nil {
		return Info{}, err
	}
	i := Info{ServerVersion: raw.ServerVersion, MemTotal: raw.MemTotal, NCPU: raw.NCPU, RootDir: raw.DockerRootDir}
	for _, o := range raw.SecurityOptions {
		for _, part := range strings.Split(o, ",") {
			if part == "name=userns" {
				i.UsernsRemap = true
			}
		}
	}
	for _, kv := range raw.DriverStatus {
		if len(kv) == 2 && kv[0] == "Backing Filesystem" {
			i.BackingFS = kv[1]
		}
	}
	return i, nil
}

// Pull pulls an image that is pinned by digest and waits for the stream to
// end. An error message anywhere in the progress stream fails the pull.
func (c *Client) Pull(ctx context.Context, image string) error {
	if !strings.Contains(image, "@sha256:") {
		return fmt.Errorf("image %q is not pinned by digest", image)
	}
	resp, err := c.do(ctx, "POST", "/images/create", url.Values{"fromImage": {image}}, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(resp.Body)
	for {
		var m struct {
			Error       string
			ErrorDetail struct{ Message string }
		}
		if err := dec.Decode(&m); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("docker pull %s: %w", image, err)
		}
		if m.Error != "" || m.ErrorDetail.Message != "" {
			msg := m.Error
			if msg == "" {
				msg = m.ErrorDetail.Message
			}
			return fmt.Errorf("docker pull %s: %s", image, msg)
		}
	}
}

// imageName is what ImageExists puts in a path: an image reference, which
// keeps its slashes.
var imageName = regexp.MustCompile(`^[a-z0-9./:_@-]+$`)

func imagePath(image string) (string, error) {
	if !imageName.MatchString(image) || strings.Contains(image, "..") {
		return "", fmt.Errorf("image %q is not a plain reference", image)
	}
	return "/images/" + image + "/json", nil
}

// ImageExists reports whether the daemon has the image.
func (c *Client) ImageExists(ctx context.Context, image string) (bool, error) {
	p, err := imagePath(image)
	if err != nil {
		return false, err
	}
	err = c.call(ctx, "GET", p, nil, nil, nil)
	if notFound(err) {
		return false, nil
	}
	return err == nil, err
}

// ImageVolumes are the volumes the image declares (its VOLUME lines),
// sorted. A missing image is an error.
func (c *Client) ImageVolumes(ctx context.Context, image string) ([]string, error) {
	p, err := imagePath(image)
	if err != nil {
		return nil, err
	}
	var out struct {
		Config struct{ Volumes map[string]struct{} }
	}
	if err := c.call(ctx, "GET", p, nil, nil, &out); err != nil {
		return nil, err
	}
	vols := make([]string, 0, len(out.Config.Volumes))
	for v := range out.Config.Volumes {
		vols = append(vols, v)
	}
	slices.Sort(vols)
	return vols, nil
}

// ContainerMounts are a container's mounts as Docker made them: a volume
// by its name (an anonymous one included), a bind by its host path.
func (c *Client) ContainerMounts(ctx context.Context, id string) ([]Mount, error) {
	var out struct {
		Mounts []struct {
			Type, Name, Source, Destination string
			RW                              bool
		}
	}
	if err := c.call(ctx, "GET", "/containers/"+url.PathEscape(id)+"/json", nil, nil, &out); err != nil {
		return nil, err
	}
	mounts := make([]Mount, 0, len(out.Mounts))
	for _, m := range out.Mounts {
		src := m.Source
		if m.Type == "volume" {
			src = m.Name
		}
		mounts = append(mounts, Mount{Type: m.Type, Source: src, Target: m.Destination, ReadOnly: !m.RW})
	}
	return mounts, nil
}

// VolumeExists reports whether the daemon has a volume of that name.
func (c *Client) VolumeExists(ctx context.Context, name string) (bool, error) {
	if name == "" {
		return false, errors.New("volume name is required")
	}
	err := c.call(ctx, "GET", "/volumes/"+url.PathEscape(name), nil, nil, nil)
	if notFound(err) {
		return false, nil
	}
	return err == nil, err
}

// VolumeCreate creates a local-driver volume capped at sizeBytes, with
// labels. The size option needs the Docker data root on XFS with project
// quotas, and takes effect only for a name that never existed before.
func (c *Client) VolumeCreate(ctx context.Context, name string, sizeBytes int64, labels map[string]string) error {
	if name == "" || sizeBytes <= 0 {
		return errors.New("volume name and size are required")
	}
	body := map[string]any{
		"Name": name, "Driver": "local",
		"DriverOpts": map[string]string{"size": strconv.FormatInt(sizeBytes, 10)},
	}
	if len(labels) > 0 {
		body["Labels"] = labels
	}
	return c.call(ctx, "POST", "/volumes/create", nil, body, nil)
}

// Volume is one entry of ListVolumesByLabel.
type Volume struct {
	Name   string
	Labels map[string]string
}

// ListVolumesByLabel lists the volumes that carry the label key.
func (c *Client) ListVolumesByLabel(ctx context.Context, key string) ([]Volume, error) {
	f, _ := json.Marshal(map[string][]string{"label": {key}})
	var raw struct{ Volumes []Volume }
	if err := c.call(ctx, "GET", "/volumes", url.Values{"filters": {string(f)}}, nil, &raw); err != nil {
		return nil, err
	}
	return raw.Volumes, nil
}

// VolumeRemove removes a volume; a missing volume is not an error.
func (c *Client) VolumeRemove(ctx context.Context, name string) error {
	err := c.call(ctx, "DELETE", "/volumes/"+url.PathEscape(name), nil, nil, nil)
	if notFound(err) {
		return nil
	}
	return err
}

// noCoreDumps is every container's core limit: 0, so a process that
// crashes writes no memory (restored rows, a password) to the VM's disk.
// The host's core_pattern applies in containers too; systemd-coredump
// honours the limit.
var noCoreDumps = []map[string]any{{"Name": "core", "Soft": 0, "Hard": 0}}

// Create creates (does not start) a container and returns its id. Every
// container gets a core limit of 0 (noCoreDumps), whatever s says.
func (c *Client) Create(ctx context.Context, name string, s ContainerSpec) (string, error) {
	mounts := make([]map[string]any, 0, len(s.Mounts))
	for _, m := range s.Mounts {
		mounts = append(mounts, map[string]any{"Type": m.Type, "Source": m.Source, "Target": m.Target, "ReadOnly": m.ReadOnly})
	}
	hc := map[string]any{
		"NetworkMode": s.NetworkMode, "CapDrop": s.CapDrop, "CapAdd": s.CapAdd,
		"SecurityOpt": s.SecurityOpt, "PidsLimit": s.PidsLimit, "Tmpfs": s.Tmpfs,
		"Memory": s.Memory, "NanoCpus": s.NanoCPUs, "Mounts": mounts,
		"ReadonlyRootfs": s.ReadOnlyFS, "Ulimits": noCoreDumps,
	}
	if s.Memory > 0 {
		hc["MemorySwap"] = s.Memory // no swap beyond the memory limit
	}
	if len(s.ExtraHosts) > 0 {
		hc["ExtraHosts"] = s.ExtraHosts
	}
	if len(s.StorageOpt) > 0 {
		hc["StorageOpt"] = s.StorageOpt
	}
	if s.LogConfig != nil {
		hc["LogConfig"] = map[string]any{"Type": s.LogConfig.Type, "Config": s.LogConfig.Config}
	}
	body := map[string]any{"Image": s.Image, "Labels": s.Labels, "Env": s.Env, "HostConfig": hc}
	if len(s.Entrypoint) > 0 {
		body["Entrypoint"] = s.Entrypoint
	}
	if len(s.Cmd) > 0 {
		body["Cmd"] = s.Cmd
	}
	if s.User != "" {
		body["User"] = s.User
	}
	var out struct{ Id string }
	if err := c.call(ctx, "POST", "/containers/create", url.Values{"name": {name}}, body, &out); err != nil {
		return "", err
	}
	if out.Id == "" {
		return "", errors.New("docker create: empty container id")
	}
	return out.Id, nil
}

// Start starts a container; an already-started one is not an error.
func (c *Client) Start(ctx context.Context, id string) error {
	return c.call(ctx, "POST", "/containers/"+url.PathEscape(id)+"/start", nil, nil, nil)
}

// Inspect returns the container's state.
func (c *Client) Inspect(ctx context.Context, id string) (State, error) {
	var out struct {
		State struct {
			Running   bool
			ExitCode  int
			OOMKilled bool
		}
	}
	if err := c.call(ctx, "GET", "/containers/"+url.PathEscape(id)+"/json", nil, nil, &out); err != nil {
		return State{}, err
	}
	return State(out.State), nil
}

// Remove force-removes a container and its anonymous volumes; a missing
// container is not an error.
func (c *Client) Remove(ctx context.Context, id string) error {
	err := c.call(ctx, "DELETE", "/containers/"+url.PathEscape(id), url.Values{"force": {"true"}, "v": {"true"}}, nil, nil)
	if notFound(err) {
		return nil
	}
	return err
}

// ListByLabel lists all containers (running or not) that carry the label key.
func (c *Client) ListByLabel(ctx context.Context, key string) ([]Listed, error) {
	f, _ := json.Marshal(map[string][]string{"label": {key}})
	var raw []struct {
		ID     string `json:"Id"`
		Names  []string
		Labels map[string]string
	}
	if err := c.call(ctx, "GET", "/containers/json", url.Values{"all": {"true"}, "filters": {string(f)}}, nil, &raw); err != nil {
		return nil, err
	}
	out := make([]Listed, 0, len(raw))
	for _, r := range raw {
		l := Listed{ID: r.ID, Labels: r.Labels}
		if len(r.Names) > 0 {
			l.Name = strings.TrimPrefix(r.Names[0], "/")
		}
		out = append(out, l)
	}
	return out, nil
}
