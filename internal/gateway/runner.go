package gateway

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/Warewave-Technology/olympos/internal/gen/olympos/v1"
	"github.com/Warewave-Technology/olympos/internal/pki"
	"github.com/Warewave-Technology/olympos/internal/runnerwire"
	"github.com/Warewave-Technology/olympos/internal/schedule"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// ReconcileInterval is how often a runner stream gets a fresh
// ReconcileList, besides the one right after its hello.
const ReconcileInterval = 15 * time.Minute

// CapacityEvery is the least time between two Capacity messages the
// gateway handles on one runner stream; it drops those that come sooner.
// The runner reports every minute, and once when its quota self-test ends.
const CapacityEvery = 30 * time.Second

// What a runner sends about runs is bounded per stream, so that it cannot
// make the server query its database, and log, without limit. Two limits
// apply to the run messages (Ready, Failed, Removed, TunnelRejected), each
// within UnknownRunWindow; past either the stream is dropped, and the
// runner connects again and starts afresh.
const (
	// UnknownRunLimit is how many unexpected run messages one stream may
	// send: about runs or tunnels the server does not hold for the runner
	// (unknown, another runner's, or finished), or repeating what the
	// runner already reported (the hooks decide). A runner in normal
	// operation sends a few, about runs that ended while their message was
	// on its way, and one or two repeats per run.
	UnknownRunLimit  = 30
	UnknownRunWindow = time.Minute
	// RunMessageCeiling is how many run messages one stream may send,
	// expected or not.
	RunMessageCeiling = 300
	// RunnerRecordEvery throttles the activity rows of what a runner, or a
	// copy of its identity, may do over and over: a refused use of its
	// identity (per kind of refusal, restorerunner.Service's Duplicate hook
	// too) and a stream dropped for its messages. The server log has every
	// one.
	RunnerRecordEvery = 30 * time.Minute
)

// ErrRunnerOffline is returned when the runner has no ready stream on this
// replica.
var ErrRunnerOffline = errors.New("runner_offline")

// ErrRunnerAlreadyConnected is what the Connected hook returns (or wraps)
// when the runner already has a stream on another replica: the new stream
// is then refused with AlreadyExists and the Duplicate hook is called, as
// for a second stream on this replica. The one-stream rule holds across
// replicas only through it.
var ErrRunnerAlreadyConnected = errors.New("runner already connected")

// RunnerRefusal says why the Duplicate hook is called: the runner's
// identity was used where only the runner itself may use it.
type RunnerRefusal string

const (
	// RefusedSecondStream is a Connect while the runner has a stream.
	RefusedSecondStream RunnerRefusal = "second_stream"
	// RefusedRenewal is a RenewCert while a stream of the runner holds it
	// (the Renewing hook), from whatever host.
	RefusedRenewal RunnerRefusal = "renewal"
	// RefusedSuperseded is a certificate of a runner that is not revoked,
	// but that is neither the runner's current certificate nor the one
	// it replaced and may still renew: it was replaced by a renewal that
	// its holder did not make, or by one it made before a copy was taken.
	RefusedSuperseded RunnerRefusal = "superseded_certificate"
)

// RunnerHooks connect RunnerGateway to the restore runner module. Any hook
// may be nil. Every hook must honour ctx and return promptly: while a hook
// blocks, the stream stays registered, and the runner cannot connect again
// (its next Connect is refused as a duplicate).
type RunnerHooks struct {
	// Connected is called for each new runner stream, after its hello and
	// the second identity check, with the stream's peer address, and
	// before StartRunnerServer or DialRunner may use the stream. An error
	// refuses the stream: ErrRunnerAlreadyConnected (the runner is
	// connected on another replica) with AlreadyExists and a call of
	// Duplicate, any other with Unavailable.
	Connected func(ctx context.Context, runnerID uuid.UUID, h *pb.RunnerHello, peer string) error
	// Seen is called (throttled) whenever traffic arrives from a runner,
	// with the serial of the certificate its stream connected with.
	Seen func(ctx context.Context, runnerID uuid.UUID, certSerial string)
	// Capacity, Ready, Failed and Removed receive what a runner reports.
	// The run id comes from the runner, so the hook checks that the run
	// belongs to runnerID. Ready, Failed and Removed return false for a
	// message the server did not expect: about a run it does not hold for
	// the runner (unknown, another runner's, or finished), or a repeat of
	// what the runner already reported. The gateway counts those
	// (UnknownRunLimit). A lookup that failed returns true: only what the
	// server knows counts against the runner.
	Capacity func(ctx context.Context, runnerID uuid.UUID, c *pb.RunnerCapacity)
	Ready    func(ctx context.Context, runnerID uuid.UUID, m *pb.ServerReady) bool
	Failed   func(ctx context.Context, runnerID uuid.UUID, m *pb.ServerFailed) bool
	Removed  func(ctx context.Context, runnerID uuid.UUID, m *pb.ServerRemoved) bool
	// Renewing is called for each RenewCert after the identity check,
	// before a certificate is signed. While a stream of the runner (on any
	// replica) holds the runner, nobody renews: the runner closes its
	// stream first, so a renewal then can only be a copy of its identity
	// file, which would make its own certificate the current one and push
	// the runner out. It returns ErrRunnerAlreadyConnected (or wraps it)
	// to refuse the renewal with PermissionDenied
	// (runnerwire.RenewRefusedStreamOpen) and a call of Duplicate
	// (RefusedRenewal); any other error refuses it with Unavailable.
	Renewing func(ctx context.Context, runnerID uuid.UUID) error
	// Disconnected is called when a stream whose Connected hook succeeded
	// ends, for whatever reason, with the stream's peer address, before
	// the stream is unregistered and before the runner sees the end: the
	// hook releases the stream's hold on the runner, so that the runner
	// may renew at once. ctx is not the stream's (which has ended) and is
	// bounded.
	Disconnected func(ctx context.Context, runnerID uuid.UUID, peer string)
	// Duplicate is called for every use of a runner's identity refused
	// because the runner does not make it in normal operation (why): a
	// second Connect while the runner has a stream, a renewal while a
	// stream holds the runner, or a superseded certificate. refusedPeer
	// is the refused call's peer address, existingPeer the stream's, or ""
	// when this replica does not know it (the stream is on another
	// replica, or there is none): the database knows it. The hook
	// throttles the event it sends.
	Duplicate func(ctx context.Context, runnerID uuid.UUID, why RunnerRefusal, refusedPeer, existingPeer string)
	// RunningRuns lists the runs the runner should keep: the run ids of
	// each ReconcileList. Nil means none.
	RunningRuns func(ctx context.Context, runnerID uuid.UUID) ([]string, error)
}

// RunnerInfo describes the runner stream a StartServer goes out on.
type RunnerInfo struct {
	RunnerID uuid.UUID
	// PublicKey is the stream's HPKE public key (raw X25519): what the
	// run's password is sealed to.
	PublicKey []byte
	// Seq is the StartServer's place in the stream's ReconcileList and
	// StartServer order.
	Seq uint64
}

// runnerSession is the one Connect stream of a runner on this replica.
type runnerSession struct {
	runnerID uuid.UUID
	// serial is the certificate the stream connected with.
	serial    string
	peer      string
	publicKey []byte
	ctx       context.Context
	cancel    context.CancelFunc
	// ended is closed once the stream is unregistered, after the
	// Disconnected hook released its claim (EndRunnerStreams waits for it).
	ended chan struct{}

	sendMu sync.Mutex
	stream pb.RunnerGateway_ConnectServer

	// seqLock orders the messages that carry a seq (ReconcileList and
	// StartServer): whoever holds it takes the next seq and sends its
	// message before the next one may, so the runner sees them in seq
	// order. It is a channel so that a wait can give up with its context.
	seqLock chan struct{}
	seq     uint64 // guarded by seqLock

	// Guarded by Gateway.mu: set once the identity was checked again and
	// the Connected hook succeeded.
	ready bool

	mu      sync.Mutex
	pending map[string]*pendingTunnel
	open    int

	// lastCapacity is when the stream's last Capacity was handled;
	// runMessages and unexpected count its run messages, all and the
	// unexpected ones (the receive loop only).
	lastCapacity time.Time
	runMessages  window
	unexpected   window
}

// window counts events within UnknownRunWindow.
type window struct{ at []time.Time }

// add counts an event at now (times only grow) and reports whether more
// than limit are within the window.
func (w *window) add(now time.Time, limit int) bool {
	i := 0
	for i < len(w.at) && now.Sub(w.at[i]) >= UnknownRunWindow {
		i++
	}
	w.at = append(w.at[i:], now)
	return len(w.at) > limit
}

// isRunMessage reports whether m is about a run or a tunnel.
func isRunMessage(m *pb.RunnerMessage) bool {
	switch m.Msg.(type) {
	case *pb.RunnerMessage_Ready, *pb.RunnerMessage_Failed, *pb.RunnerMessage_Removed, *pb.RunnerMessage_TunnelRejected:
		return true
	}
	return false
}

func (s *runnerSession) send(m *pb.ServerRunnerMessage) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	return s.stream.Send(m)
}

func (s *runnerSession) lockSeq(ctx context.Context) error {
	select {
	case s.seqLock <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-s.ctx.Done():
		return ErrRunnerOffline
	}
}

func (s *runnerSession) unlockSeq() { <-s.seqLock }

// nextSeq returns the stream's next seq; the caller holds seqLock.
func (s *runnerSession) nextSeq() uint64 {
	s.seq++
	return s.seq
}

// runnerServer serves RunnerGateway. It is apart from Gateway because
// AgentGateway has an Enroll, a RenewCert and a Tunnel too.
type runnerServer struct {
	pb.UnimplementedRunnerGatewayServer
	g *Gateway
}

// ---------------------------------------------------------------- identity

// checkRunnerIdentity returns the runner of a verified client certificate.
// Only a runner identity passes: an agent or probe certificate is refused
// with PermissionDenied. The runner must not be revoked, and the
// certificate must be its current one (restore_runners.cert_serial), or,
// with allowPrev (RenewCert only), the one the current one replaced. A
// certificate that is neither (nor the replaced one, which may only
// renew) is a superseded one: refused, and handed to the Duplicate hook,
// since the runner does not hold one in normal operation. A runner with a
// source network is refused from anywhere else, and the refusal is
// recorded.
func (g *Gateway) checkRunnerIdentity(ctx context.Context, allowPrev bool) (uuid.UUID, *x509.Certificate, error) {
	id, role, cert, err := clientIdentity(ctx)
	if err != nil {
		return uuid.Nil, nil, err
	}
	if role != pki.RoleRunner {
		g.Log.Warn("identity refused on RunnerGateway", "id", id, "role", role, "peer", peerAddr(ctx))
		return uuid.Nil, nil, status.Error(codes.PermissionDenied, "this identity may not use this service")
	}
	serial := pki.SerialHex(cert.SerialNumber)
	var revoked bool
	var st, cur, prev, cidr string
	err = g.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM revoked_certs WHERE serial = $1),
		COALESCE(r.status, ''), COALESCE(r.cert_serial, ''), COALESCE(r.prev_cert_serial, ''), COALESCE(r.source_cidr::text, '')
		FROM (SELECT 1) AS one LEFT JOIN restore_runners r ON r.id = $2`, serial, id).Scan(&revoked, &st, &cur, &prev, &cidr)
	if err != nil {
		return uuid.Nil, nil, status.Error(codes.Unavailable, "identity check failed")
	}
	if revoked || st == "revoked" || st == "" {
		return uuid.Nil, nil, status.Error(codes.PermissionDenied, "runner revoked")
	}
	if serial != cur {
		isPrev := prev != "" && serial == prev
		if !isPrev {
			return uuid.Nil, nil, g.refuseRunner(ctx, id, RefusedSuperseded, peerAddr(ctx), "")
		}
		if !allowPrev {
			g.Log.Warn("runner certificate is the previous one, which may only renew", "runner_id", id, "serial", serial, "peer", peerAddr(ctx))
			return uuid.Nil, nil, status.Error(codes.PermissionDenied, "runner certificate superseded")
		}
	}
	if err := g.checkRunnerSource(ctx, id, cidr); err != nil {
		return uuid.Nil, nil, err
	}
	return id, cert, nil
}

// checkRunnerSource refuses a peer outside the runner's source network
// (empty: anywhere) and records the refusal.
func (g *Gateway) checkRunnerSource(ctx context.Context, runnerID uuid.UUID, cidr string) error {
	if cidr == "" {
		return nil
	}
	peer := peerAddr(ctx)
	if peerInCIDR(peer, cidr) {
		return nil
	}
	g.Log.Warn("runner refused: outside its allowed network", "runner_id", runnerID, "peer", peer, "source_cidr", cidr)
	g.recordRunner(ctx, runnerID, "restore_runner.refused", "outside_source_cidr", map[string]any{"peer": peer, "source_cidr": cidr})
	return status.Error(codes.PermissionDenied, "runner connected from outside its allowed network")
}

// recordRunner writes the activity row action about the runner, with
// details and reason (details' "reason"), unless a row of that action and
// reason about it was written within RunnerRecordEvery: a refusal or a
// dropped stream that a runner, or a copy of its identity, repeats is
// recorded once per that time (the caller logs every one). A transaction lock (schedule.LockRunnerRecords) makes rows
// written at once one; it is not the runner's row, which Enroll holds when
// it calls checkRunnerSource. A failure is logged.
func (g *Gateway) recordRunner(ctx context.Context, runnerID uuid.UUID, action, reason string, details map[string]any) {
	details["reason"] = reason
	d, err := json.Marshal(details)
	if err == nil {
		err = store.Tx(ctx, g.DB, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, schedule.LockRunnerRecords); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO activity_log (actor_kind, action, object_type, object_id, details)
				SELECT 'system', $2, 'restore_runner', $1, $3::jsonb
				WHERE NOT EXISTS (SELECT 1 FROM activity_log WHERE at > now() - $4::interval
					AND action = $2 AND object_type = 'restore_runner' AND object_id = $1 AND details->>'reason' = $5)`,
				runnerID.String(), action, string(d), fmt.Sprintf("%d seconds", int(RunnerRecordEvery.Seconds())), reason)
			return err
		})
	}
	if err != nil && ctx.Err() == nil {
		g.Log.Error("record runner activity", "runner_id", runnerID, "action", action, "err", err)
	}
}

// peerInCIDR reports whether the host of peer ("host:port") is in cidr.
// Anything that does not parse is outside.
func peerInCIDR(peer, cidr string) bool {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	host, _, err := net.SplitHostPort(peer)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return prefix.Contains(ip.WithZone("").Unmap())
}

// ---------------------------------------------------------------- enroll and renew

// revokeRunnerSerialsSQL revokes the runner's current and previous serials.
const revokeRunnerSerialsSQL = `INSERT INTO revoked_certs (serial, runner_id)
	SELECT s.serial, r.id FROM restore_runners r, LATERAL (VALUES (r.cert_serial), (r.prev_cert_serial)) AS s(serial)
	WHERE r.id = $1 AND s.serial <> '' ON CONFLICT DO NOTHING`

// Enroll exchanges a runner's one-time install token for its client
// certificate. The token belongs to one pending runner, lasts until
// token_expires_at, and is used once. A token used from outside the
// runner's source network enrolls nothing and stays usable.
func (r *runnerServer) Enroll(ctx context.Context, req *pb.RunnerEnrollRequest) (*pb.RunnerEnrollResponse, error) {
	g := r.g
	if req.BootstrapToken == "" || len(req.CsrDer) == 0 {
		return nil, status.Error(codes.InvalidArgument, "bootstrap token and csr required")
	}
	tx, err := g.DB.Begin(ctx)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "database unavailable")
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	// The row lock makes a second Enroll with the same token wait, then
	// find the token gone.
	var id uuid.UUID
	var cidr string
	err = tx.QueryRow(ctx, `SELECT id, COALESCE(source_cidr::text, '') FROM restore_runners
		WHERE token_hash = $1 AND token_expires_at > now() AND status = 'pending' FOR UPDATE`,
		HashToken(req.BootstrapToken)).Scan(&id, &cidr)
	if errors.Is(err, pgx.ErrNoRows) {
		g.Log.Warn("runner enroll rejected", "reason", "invalid or expired token", "peer", peerAddr(ctx))
		return nil, status.Error(codes.PermissionDenied, "invalid or expired bootstrap token")
	}
	if err != nil {
		return nil, status.Error(codes.Unavailable, "database error")
	}
	if err := g.checkRunnerSource(ctx, id, cidr); err != nil {
		return nil, err
	}
	cert, err := g.CA.SignRunnerCSR(req.CsrDer, id.String(), pki.AgentCertValidity)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	serial := pki.SerialHex(cert.SerialNumber)
	// A runner that enrolled before (its token was issued again) gets a
	// new identity: the old one's certificates are revoked.
	if _, err := tx.Exec(ctx, revokeRunnerSerialsSQL, id); err != nil {
		return nil, status.Error(codes.Unavailable, "database error")
	}
	if _, err := tx.Exec(ctx, `UPDATE restore_runners SET cert_serial = $2, prev_cert_serial = '', cert_expires_at = $3,
		token_hash = NULL, version = $4 WHERE id = $1`, id, serial, cert.NotAfter, req.RunnerVersion); err != nil {
		return nil, status.Error(codes.Unavailable, "database error")
	}
	if _, err := tx.Exec(ctx, `INSERT INTO activity_log (actor_kind, action, object_type, object_id, details)
		VALUES ('system', 'restore_runner.enrolled', 'restore_runner', $1, jsonb_build_object('cert_serial', $2::text, 'runner_version', $3::text))`,
		id.String(), serial, req.RunnerVersion); err != nil {
		return nil, status.Error(codes.Unavailable, "database error")
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, status.Error(codes.Unavailable, "database error")
	}
	// The identity was replaced: a stream of the old one goes.
	g.DisconnectRunner(id)
	g.Log.Info("runner enrolled", "runner_id", id, "serial", serial)
	return &pb.RunnerEnrollResponse{RunnerId: id.String(), CertDer: cert.Raw, CaDer: g.CA.Cert.Raw}, nil
}

// RenewCert issues a new certificate for the authenticated runner. As for
// the probe, only the new certificate may connect from then on, and the
// one it replaced may retry the renewal until the runner connects with the
// new one (a renewal whose answer was lost). Unlike the probe, a runner
// renews only while no stream of it holds it (the Renewing hook): it closes
// its stream first.
func (r *runnerServer) RenewCert(ctx context.Context, req *pb.RenewCertRequest) (*pb.RenewCertResponse, error) {
	g := r.g
	runnerID, presented, err := g.checkRunnerIdentity(ctx, true)
	if err != nil {
		return nil, err
	}
	if h := g.RunnerHooks.Renewing; h != nil {
		if err := h(ctx, runnerID); err != nil {
			if errors.Is(err, ErrRunnerAlreadyConnected) {
				return nil, g.refuseRunner(ctx, runnerID, RefusedRenewal, peerAddr(ctx), "")
			}
			g.Log.Error("runner renewing hook", "runner_id", runnerID, "err", err)
			return nil, status.Error(codes.Unavailable, "server error")
		}
	}
	cert, err := g.CA.SignRunnerCSR(req.CsrDer, runnerID.String(), pki.AgentCertValidity)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// Renewing with the current certificate makes it the previous one;
	// renewing with the previous one keeps it so. The row is checked again
	// here: a runner revoked, renewed or connected since it authenticated
	// may find nothing to replace.
	old := pki.SerialHex(presented.SerialNumber)
	tag, err := g.DB.Exec(ctx, `UPDATE restore_runners SET
		prev_cert_serial = CASE WHEN cert_serial = $4 THEN $4 ELSE prev_cert_serial END,
		cert_serial = $2, cert_expires_at = $3
		WHERE id = $1 AND status <> 'revoked'
		  AND (cert_serial = $4 OR (prev_cert_serial <> '' AND prev_cert_serial = $4))`,
		runnerID, pki.SerialHex(cert.SerialNumber), cert.NotAfter, old)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "database error")
	}
	if tag.RowsAffected() == 0 {
		return nil, status.Error(codes.PermissionDenied, "runner revoked or certificate superseded")
	}
	g.Log.Info("runner certificate renewed", "runner_id", runnerID, "serial", pki.SerialHex(cert.SerialNumber), "replaced", old)
	return &pb.RenewCertResponse{CertDer: cert.Raw}, nil
}

// RevokeRunner denies the runner's certificates (the current one and the
// one it replaced) and drops its stream. Like Revoke it runs in the
// caller's transaction, so the caller calls DisconnectRunner again after
// commit: a runner reconnecting before the commit still sees the old state.
func (g *Gateway) RevokeRunner(ctx context.Context, q store.Querier, runnerID uuid.UUID) error {
	if _, err := q.Exec(ctx, revokeRunnerSerialsSQL, runnerID); err != nil {
		return err
	}
	tag, err := q.Exec(ctx, `UPDATE restore_runners SET status = 'revoked', prev_cert_serial = '', token_hash = NULL
		WHERE id = $1`, runnerID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	g.DisconnectRunner(runnerID)
	return nil
}

// DisconnectRunner drops the runner's stream on this replica, and with it
// the runner's tunnels.
func (g *Gateway) DisconnectRunner(runnerID uuid.UUID) {
	g.mu.Lock()
	s := g.runners[runnerID]
	g.mu.Unlock()
	if s != nil {
		s.cancel()
	}
}

// EndRunnerStreams ends every runner stream on this replica, for a server
// that stops, and refuses new ones from then on (Unavailable): a runner
// stream never ends on its own, so GracefulStop would wait for it until the
// process is killed. Each stream's end runs the Disconnected hook, which
// releases the runner's claim while the database is still open, so that
// the runner may connect to another replica, or renew, at once rather than
// after the claim lapses. It also marks the gateway as stopping: an agent's
// or a probe's session that ends from then on is ended by the stop, and
// does not run its Disconnected hook. It returns once every stream has
// ended, or with ctx's error.
func (g *Gateway) EndRunnerStreams(ctx context.Context) error {
	g.mu.Lock()
	g.runnersClosed = true
	g.stopping = true
	ss := make([]*runnerSession, 0, len(g.runners))
	for _, s := range g.runners {
		ss = append(ss, s)
	}
	g.mu.Unlock()
	for _, s := range ss {
		s.cancel()
	}
	for _, s := range ss {
		select {
		case <-s.ended:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// RunnerConnected reports whether the runner has a ready stream on this
// replica: StartRunnerServer, StopRunnerServer and DialRunner work here
// only when true.
func (g *Gateway) RunnerConnected(runnerID uuid.UUID) bool {
	return g.readyRunner(runnerID) != nil
}

func (g *Gateway) readyRunner(runnerID uuid.UUID) *runnerSession {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s := g.runners[runnerID]; s != nil && s.ready {
		return s
	}
	return nil
}

// ---------------------------------------------------------------- stream

// Connect handles a runner's long-lived stream.
func (r *runnerServer) Connect(stream pb.RunnerGateway_ConnectServer) error {
	return r.g.runnerConnect(stream)
}

func (g *Gateway) runnerConnect(stream pb.RunnerGateway_ConnectServer) error {
	runnerID, cert, err := g.checkRunnerIdentity(stream.Context(), false)
	if err != nil {
		return err
	}
	if h := g.testHooks.awaitingHello; h != nil {
		h(pki.RoleRunner)
	}
	first, err := recvFirst(stream.Context(), g.helloTimeout, stream.Recv)
	if err != nil {
		return err
	}
	hello := first.GetHello()
	if hello == nil {
		return status.Error(codes.FailedPrecondition, "first message must be RunnerHello")
	}
	// The run passwords are sealed with DHKEM(X25519).
	if _, err := ecdh.X25519().NewPublicKey(hello.HpkePublicKey); err != nil {
		return status.Error(codes.InvalidArgument, "hpke_public_key must be a raw X25519 public key")
	}
	peer := peerAddr(stream.Context())
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	s := &runnerSession{runnerID: runnerID, serial: pki.SerialHex(cert.SerialNumber), peer: peer, publicKey: bytes.Clone(hello.HpkePublicKey),
		ctx: ctx, cancel: cancel, ended: make(chan struct{}), stream: stream, seqLock: make(chan struct{}, 1), pending: map[string]*pendingTunnel{}}

	// The stream attaches as a probe stream does: register it, not ready
	// (DisconnectRunner sees it, StartRunnerServer and DialRunner do not);
	// check the identity again in the statement that clears the previous
	// serial; run the Connected hook; mark it ready. Unlike the agent, a
	// second stream is refused and the first one kept: a copied
	// certificate cannot take over a runner that is online.
	g.mu.Lock()
	if g.runnersClosed {
		g.mu.Unlock()
		return status.Error(codes.Unavailable, "the server is stopping")
	}
	if old := g.runners[runnerID]; old != nil {
		g.mu.Unlock()
		return g.refuseRunner(stream.Context(), runnerID, RefusedSecondStream, peer, old.peer)
	}
	g.runners[runnerID] = s
	g.mu.Unlock()
	// Closed last, after the deferred release below.
	defer close(s.ended)
	// claimed: the Connected hook succeeded, and the stream holds the
	// runner until Disconnected releases it.
	claimed := false
	defer func() {
		// Released while the stream is still registered: no other stream
		// of the runner can claim it on this replica meanwhile. The runner
		// sees the stream's end only after this.
		if claimed && g.RunnerHooks.Disconnected != nil {
			dctx, dcancel := context.WithTimeout(context.WithoutCancel(stream.Context()), 5*time.Second)
			g.RunnerHooks.Disconnected(dctx, runnerID, peer)
			dcancel()
		}
		g.mu.Lock()
		if g.runners[runnerID] == s {
			delete(g.runners, runnerID)
		}
		g.mu.Unlock()
		g.Log.Info("runner disconnected", "runner_id", runnerID)
	}()

	// The runner holds the current certificate: the one it replaced may
	// no longer renew.
	var still uuid.UUID
	err = g.DB.QueryRow(ctx, `UPDATE restore_runners SET prev_cert_serial = ''
		WHERE id = $1 AND status <> 'revoked' AND cert_serial = $2
		  AND NOT EXISTS (SELECT 1 FROM revoked_certs WHERE serial = $2)
		RETURNING id`, runnerID, s.serial).Scan(&still)
	if errors.Is(err, pgx.ErrNoRows) {
		g.Log.Warn("runner revoked or replaced before it attached", "runner_id", runnerID)
		return status.Error(codes.PermissionDenied, "runner revoked")
	}
	if err != nil {
		if ctx.Err() != nil {
			return status.Error(codes.Aborted, "session closed")
		}
		return status.Error(codes.Unavailable, "identity check failed")
	}
	if h := g.testHooks.attached; h != nil {
		h(pki.RoleRunner)
	}
	if ctx.Err() != nil {
		return status.Error(codes.Aborted, "session closed")
	}
	if g.RunnerHooks.Connected != nil {
		if err := g.RunnerHooks.Connected(ctx, runnerID, hello, peer); err != nil {
			if errors.Is(err, ErrRunnerAlreadyConnected) {
				// Connected on another replica: unregister first, so
				// the Duplicate hook does not see this stream.
				g.mu.Lock()
				if g.runners[runnerID] == s {
					delete(g.runners, runnerID)
				}
				g.mu.Unlock()
				return g.refuseRunner(stream.Context(), runnerID, RefusedSecondStream, peer, "")
			}
			g.Log.Error("runner connect hook", "runner_id", runnerID, "err", err)
			return status.Error(codes.Unavailable, "server error")
		}
		claimed = true
	}

	// Ready, with the first ReconcileList sent before any StartServer.
	if err := s.lockSeq(ctx); err != nil {
		return status.Error(codes.Aborted, "session closed")
	}
	g.mu.Lock()
	if ctx.Err() != nil {
		g.mu.Unlock()
		s.unlockSeq()
		return status.Error(codes.Aborted, "session closed")
	}
	s.ready = true
	g.mu.Unlock()
	err = g.reconcileLocked(ctx, s)
	s.unlockSeq()
	if err != nil {
		g.Log.Error("runner reconcile list", "runner_id", runnerID, "err", err)
		return status.Error(codes.Unavailable, "server error")
	}
	g.Log.Info("runner connected", "runner_id", runnerID, "peer", peer, "runner_version", runnerwire.Clip(hello.Version))

	go g.runnerTickers(s)
	return g.runnerReceive(s)
}

// refuseRunner refuses a use of the runner's identity that the runner does
// not make in normal operation (why), hands it to the Duplicate hook, and
// returns the refusal for the caller to return. The runner's stream, if
// any (at existingPeer, "" when this replica does not know it), is kept.
// Every such refusal goes through here. The caller does not hold g.mu.
func (g *Gateway) refuseRunner(ctx context.Context, runnerID uuid.UUID, why RunnerRefusal, refusedPeer, existingPeer string) error {
	g.Log.Warn("runner identity refused", "runner_id", runnerID, "refused", why, "peer", refusedPeer, "existing_peer", existingPeer)
	if g.RunnerHooks.Duplicate != nil {
		g.RunnerHooks.Duplicate(ctx, runnerID, why, refusedPeer, existingPeer)
	}
	switch why {
	case RefusedSecondStream:
		return status.Error(codes.AlreadyExists, "this runner is already connected")
	case RefusedRenewal:
		return status.Error(codes.PermissionDenied, runnerwire.RenewRefusedStreamOpen+": close it before renewing")
	default:
		return status.Error(codes.PermissionDenied, "runner certificate superseded")
	}
}

// reconcileLocked sends the runner the list of runs to keep. The caller
// holds s.seqLock. The seq is taken before the runs are read: a StartServer
// for a run not yet in the list gets a later seq, so the runner keeps it.
func (g *Gateway) reconcileLocked(ctx context.Context, s *runnerSession) error {
	seq := s.nextSeq()
	runs := []string{}
	if h := g.RunnerHooks.RunningRuns; h != nil {
		var err error
		if runs, err = h(ctx, s.runnerID); err != nil {
			return err
		}
	}
	return s.send(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Reconcile{Reconcile: &pb.ReconcileList{Seq: seq, RunIds: runs}}})
}

// runnerTickers pings the runner and sends it a fresh ReconcileList
// periodically, until the stream ends. A failed send ends the stream.
func (g *Gateway) runnerTickers(s *runnerSession) {
	ping := time.NewTicker(g.runnerPing)
	defer ping.Stop()
	reconcile := time.NewTicker(g.runnerReconcile)
	defer reconcile.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ping.C:
			if err := s.send(&pb.ServerRunnerMessage{Msg: &pb.ServerRunnerMessage_Ping{Ping: &pb.Ping{UnixNano: now.UnixNano()}}}); err != nil {
				s.cancel()
				return
			}
		case <-reconcile.C:
			if err := s.lockSeq(s.ctx); err != nil {
				return
			}
			err := g.reconcileLocked(s.ctx, s)
			s.unlockSeq()
			if err != nil && s.ctx.Err() == nil {
				// The next tick tries again; the runner keeps what it has.
				g.Log.Error("runner reconcile list", "runner_id", s.runnerID, "err", err)
			}
		}
	}
}

// runnerReceive reads the runner's messages until the stream ends. A
// watchdog closes the stream after OfflineAfter of silence, as for the
// agent.
func (g *Gateway) runnerReceive(s *runnerSession) error {
	ctx := s.ctx
	msgs := make(chan *pb.RunnerMessage)
	recvErr := make(chan error, 1)
	go func() {
		for {
			m, err := s.stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			select {
			case msgs <- m:
			case <-ctx.Done():
				return
			}
		}
	}()
	var lastSeenWrite time.Time
	idle := time.NewTimer(OfflineAfter)
	defer idle.Stop()
	for {
		select {
		case <-ctx.Done():
			return status.Error(codes.Aborted, "session closed")
		case err := <-recvErr:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case <-idle.C:
			g.Log.Warn("runner silent, dropping stream", "runner_id", s.runnerID)
			return status.Error(codes.DeadlineExceeded, "no traffic")
		case m := <-msgs:
			idle.Reset(OfflineAfter)
			if g.RunnerHooks.Seen != nil && time.Since(lastSeenWrite) > PingInterval/2 {
				lastSeenWrite = time.Now()
				g.RunnerHooks.Seen(ctx, s.runnerID, s.serial)
			}
			// The ceiling is checked before the message costs anything.
			if isRunMessage(m) && s.runMessages.add(time.Now(), RunMessageCeiling) {
				return g.dropRunner(ctx, s, "run_message_ceiling", RunMessageCeiling,
					"runner sent more than 300 messages about runs in a minute, dropping stream",
					"more than 300 messages about runs in a minute")
			}
			if expected := g.runnerDispatch(ctx, s, m); !expected && s.unexpected.add(time.Now(), UnknownRunLimit) {
				return g.dropRunner(ctx, s, "unknown_runs", UnknownRunLimit,
					"runner sent too many messages about runs it does not hold, dropping stream",
					"too many messages about runs this server does not hold for the runner, or repeats")
			}
		}
	}
}

// dropRunner ends a stream that went past a limit on its run messages
// (reason, limit): a warning (msg), the throttled activity row
// restore_runner.stream_dropped, and ResourceExhausted with why.
func (g *Gateway) dropRunner(ctx context.Context, s *runnerSession, reason string, limit int, msg, why string) error {
	g.Log.Warn(msg, "runner_id", s.runnerID, "peer", s.peer, "reason", reason, "limit", limit, "window", UnknownRunWindow)
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	g.recordRunner(rctx, s.runnerID, "restore_runner.stream_dropped", reason, map[string]any{"peer": s.peer, "limit": limit})
	cancel()
	return status.Error(codes.ResourceExhausted, why)
}

// runnerDispatch hands a runner's message to its hook. It returns false
// for a message the server did not expect (UnknownRunLimit): about a run
// or tunnel it does not hold for the runner, or a repeat.
func (g *Gateway) runnerDispatch(ctx context.Context, s *runnerSession, m *pb.RunnerMessage) bool {
	id := s.runnerID
	h := g.RunnerHooks
	switch v := m.Msg.(type) {
	case *pb.RunnerMessage_Capacity:
		// A runner cannot make the server write its row more often.
		if v.Capacity == nil || !s.lastCapacity.IsZero() && time.Since(s.lastCapacity) < CapacityEvery {
			return true
		}
		s.lastCapacity = time.Now()
		if h.Capacity != nil {
			h.Capacity(ctx, id, v.Capacity)
		}
	case *pb.RunnerMessage_Ready:
		if h.Ready != nil {
			return v.Ready != nil && h.Ready(ctx, id, v.Ready)
		}
	case *pb.RunnerMessage_Failed:
		if h.Failed != nil {
			return v.Failed != nil && h.Failed(ctx, id, v.Failed)
		}
	case *pb.RunnerMessage_Removed:
		if h.Removed != nil {
			return v.Removed != nil && h.Removed(ctx, id, v.Removed)
		}
	case *pb.RunnerMessage_TunnelRejected:
		if v.TunnelRejected == nil {
			return false
		}
		reason := runnerwire.Clip(v.TunnelRejected.Reason)
		pending := s.rejectTunnel(v.TunnelRejected.TunnelId, reason)
		g.Log.Warn("tunnel rejected by runner", "runner_id", id, "tunnel_id", runnerwire.Clip(v.TunnelRejected.TunnelId), "reason", reason,
			"pending", pending)
		return pending
	case *pb.RunnerMessage_TunnelAccepted, *pb.RunnerMessage_Pong, *pb.RunnerMessage_Hello:
		// The Tunnel RPC attaches a tunnel; a later hello changes nothing.
	}
	return true
}
