package runner

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/runner/docker"
	"github.com/Warewave-Technology/olympos/internal/runner/templates"
)

// The quota self-test (docs/design/restore-tests.md): a volume of
// quotaProbeSize must refuse a write of twice that. The image is
// RUNNER_IMAGE_POSTGRESQL_16 of deploy/runner-images.env
// (TestQuotaProbeImageIsPinned); any image with sh, dd and stat would do.
const (
	quotaProbeImage = "postgres@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a"
	quotaProbeSize  = 64 << 20
	quotaTimeout    = 2 * time.Minute
	// quotaRetryEvery spaces the attempts of a self-test that could not
	// finish (no image and no registry, no Docker).
	quotaRetryEvery = 15 * time.Minute
	labelProbe      = "olympos.quota-probe"
	// Exit codes of quotaScript.
	quotaHeld   = 42
	quotaMissed = 43
	// clickhouseUID is the clickhouse user of the ClickHouse images.
	clickhouseUID = 101
)

// quotaScript writes 128 MiB into a 64 MiB volume: a write that fails
// with at most 64 MiB on disk means the quota holds.
const quotaScript = `dd if=/dev/zero of=/q/fill bs=1M count=128 2>/dev/null && exit 43
s=$(stat -c %s /q/fill 2>/dev/null || echo 0)
[ "$s" -gt 0 ] && [ "$s" -le 67108864 ] && exit 42
exit 44`

// imageRef is the only image form a runner runs: <repo>@sha256:<64 hex>.
var imageRef = regexp.MustCompile(`^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$`)

// validRunID: run ids are UUIDs in their canonical form, so that one is
// always safe as a path element and a container name.
func validRunID(id string) bool {
	u, err := uuid.Parse(id)
	return err == nil && u.String() == id
}

func hasCertificate(b []byte) bool {
	n := 0
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return n > 0
		}
		if blk.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			return false
		}
		n++
	}
}

// StartQuotaTest starts the quota self-test in the background, once per
// process: olympos-runner calls it at start, and Hello, Capacity and a
// start call it again. It does nothing while an attempt runs, once the
// result is known, and for quotaRetryEvery after an attempt that could not
// finish (no image and no registry, no Docker). It returns the running
// attempt's done channel, or nil.
func (r *Runs) StartQuotaTest() <-chan struct{} {
	r.quotaMu.Lock()
	defer r.quotaMu.Unlock()
	return r.startQuotaLocked()
}

// startQuotaLocked is StartQuotaTest; r.quotaMu is held.
func (r *Runs) startQuotaLocked() chan struct{} {
	switch {
	case r.quotaKnown || r.ctx.Err() != nil:
		return nil
	case r.quotaRun != nil:
		return r.quotaRun
	case !r.quotaFailedAt.IsZero() && time.Since(r.quotaFailedAt) < r.quotaRetry:
		return nil
	}
	test := r.quotaTest
	if test == nil {
		test = r.quotaSelfTest
	}
	done := make(chan struct{})
	r.quotaRun = done
	r.wg.Go(func() {
		ok, err := test(r.ctx)
		r.quotaMu.Lock()
		if err != nil {
			r.quotaFailedAt = time.Now()
			if r.ctx.Err() == nil {
				r.log.Warn("the disk quota self-test did not finish; restore servers are refused until it does; it is tried again in 15 minutes",
					"err", err)
			}
		} else {
			r.quotaKnown, r.quotaOK = true, ok
			if !ok {
				r.log.Error("Docker does not enforce volume size limits: put the data root on XFS mounted with pquota (docs/install-runner.md)")
			}
		}
		r.quotaRun = nil
		r.quotaMu.Unlock()
		close(done)
		if err == nil {
			// The server learns the result now, not at the next tick.
			select {
			case r.capacityDue <- struct{}{}:
			default:
			}
		}
	})
	return done
}

// quotaNow is the self-test's result so far: false until it passed.
func (r *Runs) quotaNow() bool {
	r.quotaMu.Lock()
	defer r.quotaMu.Unlock()
	return r.quotaKnown && r.quotaOK
}

// ensureQuota is the self-test's result for a start: it waits for an
// attempt that runs, or starts one that is due, within ctx.
func (r *Runs) ensureQuota(ctx context.Context) bool {
	if done := r.StartQuotaTest(); done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return false
		}
	}
	return r.quotaNow()
}

// quotaSelfTest writes past the size of a fresh volume. The volume's name
// is new: Docker applies the quota only to a name it never had. The image
// is pulled only when it is not on the VM (an air-gapped VM has it there).
func (r *Runs) quotaSelfTest(ctx context.Context) (bool, error) {
	ictx, cancel := r.dockerCtx(ctx)
	local, err := r.docker.ImageExists(ictx, quotaProbeImage)
	cancel()
	if err != nil {
		return false, err
	}
	if !local {
		pctx, cancel := context.WithTimeout(ctx, r.pullTimeout)
		err := r.docker.Pull(pctx, quotaProbeImage)
		cancel()
		if err != nil {
			return false, err
		}
	}
	name := "olympos-quota-" + uuid.NewString()
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), removeTimeout)
		defer cancel()
		if err := errors.Join(r.docker.Remove(cctx, name), r.docker.VolumeRemove(cctx, name)); err != nil {
			r.log.Warn("cannot remove the quota self-test", "name", name, "err", err)
		}
	}()
	if err := r.docker.VolumeCreate(ctx, name, quotaProbeSize, nil); err != nil {
		return false, err
	}
	id, err := r.docker.Create(ctx, name, docker.ContainerSpec{
		Image: quotaProbeImage, Entrypoint: []string{"/bin/sh", "-c", quotaScript}, User: "0:0",
		Labels: map[string]string{labelProbe: r.runnerID}, NetworkMode: "none",
		CapDrop: []string{"ALL"}, SecurityOpt: []string{"no-new-privileges"}, PidsLimit: 64, Memory: 256 << 20,
		Mounts: []docker.Mount{{Type: "volume", Source: name, Target: "/q"}},
	})
	if err == nil {
		err = r.docker.Start(ctx, id)
	}
	if err != nil {
		return false, err
	}
	wctx, cancel := context.WithTimeout(ctx, quotaTimeout)
	defer cancel()
	for {
		st, err := r.docker.Inspect(wctx, id)
		if err != nil {
			return false, err
		}
		if !st.Running {
			switch st.ExitCode {
			case quotaHeld:
				return true, nil
			case quotaMissed:
				return false, nil
			}
			return false, fmt.Errorf("quota self-test exited with %d", st.ExitCode)
		}
		select {
		case <-wctx.Done():
			return false, wctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Exit codes of volumeScript.
const (
	volumeAtQuota    = 42
	volumeBelowQuota = 43
	// A run's volume is full, its server said to have run out of disk,
	// when what is left of its quota is under volumeFullPercent of it or
	// volumeFullBytes, whichever is more. PostgreSQL panics when it cannot
	// write a 16 MiB WAL segment and removes the part it wrote, which
	// leaves a 1 GiB volume it filled about 98 % used: the bytes cover a
	// few segments; the percent, a large quota.
	volumeFullPercent = 1
	volumeFullBytes   = 64 << 20
)

// volumeScript reads the volume's quota as statfs reports an XFS project
// quota inside a container that mounts it: the blocks are the quota, the
// free blocks what is left of it, in blocks of the fundamental size.
var volumeScript = fmt.Sprintf(`set -- $(stat -f -c '%%b %%f %%S' /q) || exit 1
[ "$1" -gt 0 ] && [ "$3" -gt 0 ] || exit 1
m=$(( $1 * $3 * %d / 100 ))
[ "$m" -ge %d ] || m=%d
[ $(( $2 * $3 )) -lt "$m" ] && exit %d
exit %d`, volumeFullPercent, volumeFullBytes, volumeFullBytes, volumeAtQuota, volumeBelowQuota)

// diskCheckName is the container of volumeAtQuotaCheck for a run.
func diskCheckName(runID string) string { return "olympos-quota-disk-" + runID }

// volumeAtQuotaCheck reports whether a volume of the run is at its quota
// (less than volumeFullPercent of it, or volumeFullBytes, left), as the
// quota self-test reads a volume: a short-lived container of its image
// that mounts the volume, read-only here, and answers with its exit code.
// The runner's own user cannot read the Docker data root. The image is not
// pulled: the self-test put it on the VM before any run started.
func (r *Runs) volumeAtQuotaCheck(ctx context.Context, runID, volume string) (bool, error) {
	if !docker.IsStartVolume(volume, runID) {
		return false, fmt.Errorf("volume %q is not the run's", volume)
	}
	ictx, cancel := r.dockerCtx(ctx)
	local, err := r.docker.ImageExists(ictx, quotaProbeImage)
	cancel()
	if err != nil {
		return false, err
	}
	if !local {
		return false, errors.New("the quota self-test's image is not on the VM")
	}
	name := diskCheckName(runID)
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), removeTimeout)
		defer cancel()
		if err := r.docker.Remove(cctx, name); err != nil && !docker.IsNotFound(err) {
			r.log.Warn("cannot remove the disk check of a run", "run_id", runID, "err", err)
		}
	}()
	id, err := r.docker.Create(ctx, name, docker.ContainerSpec{
		Image: quotaProbeImage, Entrypoint: []string{"/bin/sh", "-c", volumeScript}, User: "0:0",
		// The run's labels too: it mounts the run's volume, so a check left
		// behind (a killed runner) is the run's, for the sweep and the wipe.
		Labels:      map[string]string{labelProbe: r.runnerID, labelRun: runID, labelRunner: r.runnerID},
		NetworkMode: "none",
		CapDrop:     []string{"ALL"}, SecurityOpt: []string{"no-new-privileges"}, PidsLimit: 64, Memory: 64 << 20,
		Mounts: []docker.Mount{{Type: "volume", Source: volume, Target: "/q", ReadOnly: true}},
	})
	if err == nil {
		err = r.docker.Start(ctx, id)
	}
	if err != nil {
		return false, err
	}
	wctx, cancel := context.WithTimeout(ctx, quotaTimeout)
	defer cancel()
	for {
		st, err := r.docker.Inspect(wctx, id)
		if err != nil {
			return false, err
		}
		if !st.Running {
			switch st.ExitCode {
			case volumeAtQuota:
				return true, nil
			case volumeBelowQuota:
				return false, nil
			}
			return false, fmt.Errorf("the disk check exited with %d", st.ExitCode)
		}
		select {
		case <-wctx.Done():
			return false, wctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// exitCode names why a run's container stopped (name, and st its last
// state): disk_full when the run's volume is at its quota, else oom_killed
// when Docker says the kernel killed the database for memory, else
// container_exited. A database that fills its disk often dies of it
// (PostgreSQL panics when it cannot write its WAL), and only the runner
// can still see the volume. The relay is Olympos's own: its memory says
// nothing about the database's.
func (r *Runs) exitCode(ctx context.Context, rn *run, name string, st docker.State) string {
	check := r.volumeFull
	if check == nil {
		check = r.volumeAtQuotaCheck
	}
	full, err := false, error(nil)
	vol := rn.volume
	if vol == "" {
		vol, err = r.latestVolume(ctx, rn.id)
	}
	if err == nil {
		full, err = check(ctx, rn.id, vol)
	}
	switch {
	case err != nil:
		r.log.Warn("cannot check the disk of a stopped restore server", "run_id", rn.id, "err", err)
	case full:
		return "disk_full"
	}
	if st.OOMKilled && name == dbName(rn.id) {
		return "oom_killed"
	}
	return "container_exited"
}

// latestVolume is the volume of a run whose dir records none (an earlier
// build started it): its only volume on the daemon.
func (r *Runs) latestVolume(ctx context.Context, runID string) (string, error) {
	lctx, cancel := r.dockerCtx(ctx)
	defer cancel()
	vols, err := r.runVolumes(lctx, runID)
	switch {
	case err != nil:
		return "", err
	case len(vols) != 1:
		return "", fmt.Errorf("the run has %d volumes and records none", len(vols))
	}
	return vols[0], nil
}

// free is the free space for the runs' data: the Docker data root's, where
// the volumes live. 0 when it is not known (Docker does not answer). The
// data dir, usually on the root filesystem, holds only small files
// (dataDirReserve), so its free space does not bound a run's disk.
func (r *Runs) free(info docker.Info) int64 {
	if info.RootDir == "" {
		return 0
	}
	return r.freeAt(info.RootDir)
}

// freeSettled is free once it stood still for settleQuiet readings in a
// row: a filesystem gives the space of what was removed back a moment later
// (XFS does so in the background: at once for a few large files, over a
// second for a volume of very many extents). After settleTimeout it is the
// last reading. 0 when it is not known.
func (r *Runs) freeSettled() int64 {
	ctx, cancel := r.dockerCtx(r.ctx)
	info, err := r.docker.Info(ctx)
	cancel()
	if err != nil {
		r.log.Warn("cannot read the free disk after a removal", "err", err)
		return 0
	}
	until := time.Now().Add(r.settleTimeout)
	last := r.free(info)
	// base is the reading that the quiet ones are compared with, so that a
	// slow growth counts as one too.
	base, quiet := last, 0
	for quiet < settleQuiet && time.Now().Before(until) {
		select {
		case <-r.ctx.Done():
			return last
		case <-time.After(r.settleEvery):
		}
		last = r.free(info)
		if last > base+settleGrowth {
			base, quiet = last, 0
		} else {
			quiet++
		}
	}
	return last
}

// freeAt is the free space of the filesystem of p, or of its nearest
// parent the runner can see; 0 when it cannot be read.
func (r *Runs) freeAt(p string) int64 {
	for !exists(p) && filepath.Dir(p) != p {
		p = filepath.Dir(p)
	}
	n, err := r.freeDisk(p)
	if err != nil {
		return 0
	}
	return max(n, 0)
}

func statfsFree(path string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil //nolint:gosec,unconvert // the field types differ by OS
}

// remapBase is the host uid of the containers' root: from the daemon's
// data root ("/var/lib/docker/100000.100000"), or dockremap's range in
// /etc/subuid.
func remapBase(info docker.Info) (int, error) {
	if uid, _, ok := strings.Cut(filepath.Base(info.RootDir), "."); ok {
		if n, err := strconv.Atoi(uid); err == nil && n > 0 {
			return n, nil
		}
	}
	f, err := os.Open("/etc/subuid")
	if err != nil {
		return 0, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		parts := strings.Split(strings.TrimSpace(s.Text()), ":")
		if len(parts) == 3 && parts[0] == "dockremap" {
			if n, err := strconv.Atoi(parts[1]); err == nil && n > 0 {
				return n, nil
			}
		}
	}
	return 0, errors.New("no remapped root uid: neither the Docker data root nor /etc/subuid name it")
}

// setfacl grants uids perm on path with an ACL entry each.
func setfacl(ctx context.Context, path string, uids []int, perm string) error {
	entries := make([]string, len(uids))
	for i, u := range uids {
		entries[i] = fmt.Sprintf("u:%d:%s", u, perm)
	}
	out, err := exec.CommandContext(ctx, "setfacl", "-m", strings.Join(entries, ","), path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("setfacl %s: %w: %s", path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// prepare makes the run dir, which the runner owns (never dockerd): the
// relay's socket dir, the secrets and, for ClickHouse, its config. The
// remapped container users get ACL grants on what they read; nobody else
// on the host can enter the dir.
func (r *Runs) prepare(ctx context.Context, rn *run, st *pb.StartServer, pw []byte, base int) error {
	p := rn.paths
	if err := os.MkdirAll(r.cfg.DataDir, 0o750); err != nil {
		return err
	}
	for _, d := range []string{p.Dir, p.SecretsDir, p.SocketDir} {
		if err := mkdir0750(d); err != nil {
			return err
		}
	}
	if err := r.grant(ctx, p.SocketDir, []int{base}, "rwx"); err != nil {
		return err
	}
	if st.Engine == "postgresql" {
		// The image's entrypoint reads the file as the container's root.
		f := filepath.Join(p.SecretsDir, "password")
		if err := writeExclusive(f, pw, 0o400); err != nil {
			return err
		}
		return errors.Join(r.grant(ctx, p.SecretsDir, []int{base}, "rx"), r.grant(ctx, f, []int{base}, "r"))
	}
	// ClickHouse: the entrypoint reads its config as root, the server as
	// the clickhouse user.
	readers := []int{base, base + clickhouseUID}
	cfgXML, err := templates.RenderClickHouseConfig(st.Limits.MemoryBytes)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(pw)
	usersXML, err := templates.RenderClickHouseUsers(hex.EncodeToString(sum[:]))
	if err != nil {
		return err
	}
	files := map[string][]byte{
		filepath.Join(p.Dir, "config.d", "olympos.xml"): cfgXML,
		filepath.Join(p.Dir, "users.d", "olympos.xml"):  usersXML,
	}
	if len(st.IngestCaPem) > 0 {
		files[filepath.Join(p.SecretsDir, "ingest-ca.pem")] = st.IngestCaPem
		ingestXML, err := templates.RenderClickHouseIngest(docker.SecretsMount + "/ingest-ca.pem")
		if err != nil {
			return err
		}
		files[filepath.Join(p.Dir, "config.d", "olympos-ingest.xml")] = ingestXML
	}
	dirs := []string{p.SecretsDir, filepath.Join(p.Dir, "config.d"), filepath.Join(p.Dir, "users.d")}
	for _, d := range dirs[1:] {
		if err := mkdir0750(d); err != nil {
			return err
		}
	}
	for _, d := range dirs {
		if err := r.grant(ctx, d, readers, "rx"); err != nil {
			return err
		}
	}
	for f, b := range files {
		if err := writeExclusive(f, b, 0o600); err != nil {
			return err
		}
		if err := r.grant(ctx, f, readers, "r"); err != nil {
			return err
		}
	}
	if len(st.IngestCaPem) > 0 {
		// ctx is the run's: the listener and its connections end with it.
		return r.serveIngest(ctx, rn)
	}
	return nil
}

func mkdir0750(d string) error {
	if err := os.Mkdir(d, 0o750); err != nil {
		return err
	}
	return os.Chmod(d, 0o750) // whatever the umask
}

// writeExclusive writes a new file with mode perm.
func writeExclusive(path string, b []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}

// probeEngine connects to db.sock and checks that the engine answers: a
// PostgreSQL startup gets an authentication request, a ClickHouse hello a
// hello or an exception.
func probeEngine(ctx context.Context, engine, sock string) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if engine == "clickhouse" {
		return probeClickHouse(c)
	}
	return probePostgres(c)
}

func probePostgres(c net.Conn) error {
	// SSLRequest: the server answers one byte, S or N.
	if _, err := c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
		return err
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if b[0] == 'S' {
		return nil
	}
	if b[0] != 'N' {
		return fmt.Errorf("postgresql: unexpected answer %q to SSLRequest", b[0])
	}
	// A server that has finished starting asks to authenticate (R); one
	// that is still starting says so (E).
	body := binary.BigEndian.AppendUint32(nil, 196608)
	body = append(body, "user\x00olympos_admin\x00database\x00postgres\x00\x00"...)
	msg := binary.BigEndian.AppendUint32(nil, uint32(4+len(body)))
	if _, err := c.Write(append(msg, body...)); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if b[0] != 'R' {
		return fmt.Errorf("postgresql: not ready (answer %q)", b[0])
	}
	return nil
}

func probeClickHouse(c net.Conn) error {
	str := func(b []byte, s string) []byte { return append(binary.AppendUvarint(b, uint64(len(s))), s...) }
	m := binary.AppendUvarint(nil, 0) // ClientHello
	m = str(m, "olympos-runner")
	m = binary.AppendUvarint(m, 24)
	m = binary.AppendUvarint(m, 8)
	m = binary.AppendUvarint(m, 54460)
	m = str(m, "")
	m = str(m, "olympos_admin")
	m = str(m, "")
	if _, err := c.Write(m); err != nil {
		return err
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if b[0] != 0 && b[0] != 2 { // Hello or Exception
		return fmt.Errorf("clickhouse: unexpected packet %d", b[0])
	}
	return nil
}

// validate checks a StartServer without Docker; it returns why it is
// refused, or "".
func (r *Runs) validate(st *pb.StartServer) string {
	switch {
	case !validRunID(st.RunId):
		return "run id is not a UUID"
	case st.Engine != "postgresql" && st.Engine != "clickhouse":
		return "unknown engine"
	case !imageRef.MatchString(st.Image):
		return "image is not pinned by digest"
	case st.Limits == nil || st.Limits.MemoryBytes <= 0 || st.Limits.NanoCpus <= 0 || st.Limits.DiskBytes <= 0:
		return "limits must be positive"
	case st.Credentials == nil || len(st.Credentials.Enc) == 0 || len(st.Credentials.Ciphertext) == 0:
		return "no credentials"
	}
	if len(st.IngestCaPem) == 0 {
		return ""
	}
	switch in := r.cfg.Ingest; {
	case st.Engine != "clickhouse":
		return "an ingest CA for an engine without native tests"
	case in == nil:
		return "a native test, but runner.yaml has no ingest"
	case net.ParseIP(in.Host) != nil:
		return "ingest.host must be a name: the server reaches it through /etc/hosts"
	case slices.Contains(clickhousePorts, in.Port):
		return "ingest.port is a port of the ClickHouse server"
	case !hasCertificate(st.IngestCaPem):
		return "ingest CA is not a PEM certificate"
	}
	return ""
}

// clickhousePorts are what the ClickHouse server listens on in its
// loopback, where the relay's ingest port must not collide.
var clickhousePorts = []int{8123, 9000, 9004, 9005, 9009, 9181, 9234}
