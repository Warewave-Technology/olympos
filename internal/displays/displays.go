// Package displays implements Metrics' displays (SPEC §23.8,
// docs/security-model.md › Displays): screens paired once by an operator
// that then read their playlist without anyone signed in.
//
// A display is its own kind of principal, never a user and never a session:
// it has its own table, its own token (olyd1_ and 32 random bytes, kept as
// SHA-256 only) and its own routes under /display/api/v1, where the
// dashboard, its variables, the cluster and the range come from the stored
// playlist, never from the request. /api/v1 answers 403 to any request that
// carries a display credential (internal/server/display_auth.go).
package displays

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Warewave-Technology/olympos/internal/activity"
	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/dashboards"
	"github.com/Warewave-Technology/olympos/internal/notify"
	"github.com/Warewave-Technology/olympos/internal/server"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// Lifetimes and limits (SPEC §23.8).
const (
	TokenLifetime = 90 * 24 * time.Hour
	CodeLifetime  = 10 * time.Minute
	// SeenEvery: last_seen is written at most once a minute.
	SeenEvery = time.Minute
	// OfflineAfter: display.offline once a display has not been seen for
	// this long, once per spell.
	OfflineAfter = 24 * time.Hour
	// OnlineWithin: a display seen this recently is online in the list.
	OnlineWithin = 5 * time.Minute

	CodesPerAddressHour = 5
	MaxWaitingCodes     = 100
	EntriesPerMinute    = 5

	MaxPlaylist  = 20
	MaxAllowlist = 20
	MaxName      = 80
)

// CodeAlphabet has 31 characters without look-alikes (no I, L, O, 0, 1).
const CodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// CodeLength is the number of characters of a pairing code (shown K7Q-4MX).
const CodeLength = 6

// Ranges a playlist item may show, ending now; DefaultRange when none is
// given.
var Ranges = map[string]time.Duration{
	"1h": time.Hour, "3h": 3 * time.Hour, "6h": 6 * time.Hour, "12h": 12 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour,
}

// DefaultRange is a playlist item's range when it names none.
const DefaultRange = "6h"

// Rotations are the rotation intervals offered, in seconds.
var Rotations = []int{15, 30, 60, 120, 300}

// Item is one screen of a playlist: a dashboard with its cluster (none for
// the war room, which fans out over the display's scope), variables and
// range, all fixed when the display is saved.
type Item struct {
	Dashboard string            `json:"dashboard"`
	Cluster   *uuid.UUID        `json:"cluster,omitempty"`
	Variables dashboards.Values `json:"variables,omitempty"`
	Range     string            `json:"range"`
}

// Display is a stored display.
type Display struct {
	ID              uuid.UUID  `json:"id"`
	Name            string     `json:"name"`
	Playlist        []Item     `json:"playlist"`
	RotationSeconds int        `json:"rotation_seconds"`
	Scope           string     `json:"scope"`
	IPAllowlist     []string   `json:"ip_allowlist"`
	CreatedBy       uuid.UUID  `json:"created_by"`
	OwnerID         uuid.UUID  `json:"owner_id"`
	TokenExpiresAt  *time.Time `json:"token_expires_at"`
	PairedAt        *time.Time `json:"paired_at"`
	PairedBy        *uuid.UUID `json:"paired_by"`
	RevokedAt       *time.Time `json:"revoked_at"`
	RevokedReason   *string    `json:"revoked_reason"`
	LastSeenAt      *time.Time `json:"last_seen_at"`
	LastSeenIP      *string    `json:"last_seen_ip"`
	OfflineSince    *time.Time `json:"offline_since"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`

	hasToken bool
}

// Status is what the list shows: not_paired, pairing (a code was entered,
// the screen has not taken its token yet), online, offline, expired or
// revoked.
func (d *Display) Status(now time.Time) string {
	switch {
	case d.RevokedAt != nil:
		return "revoked"
	case d.PairedAt == nil:
		return "not_paired"
	case !d.hasToken:
		return "pairing"
	case d.TokenExpiresAt != nil && !now.Before(*d.TokenExpiresAt):
		return "expired"
	case d.LastSeenAt != nil && now.Sub(*d.LastSeenAt) < OnlineWithin:
		return "online"
	}
	return "offline"
}

const columns = `id, name, playlist, rotation_seconds, scope, ip_allowlist::text[], created_by, owner_id, token_expires_at,
	paired_at, paired_by, revoked_at, revoked_reason, last_seen_at, last_seen_ip, offline_since, created_at, updated_at,
	token_hash IS NOT NULL`

func scan(row pgx.Row) (*Display, error) {
	d := &Display{}
	var playlist []byte
	if err := row.Scan(&d.ID, &d.Name, &playlist, &d.RotationSeconds, &d.Scope, &d.IPAllowlist, &d.CreatedBy, &d.OwnerID,
		&d.TokenExpiresAt, &d.PairedAt, &d.PairedBy, &d.RevokedAt, &d.RevokedReason, &d.LastSeenAt, &d.LastSeenIP,
		&d.OfflineSince, &d.CreatedAt, &d.UpdatedAt, &d.hasToken); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(playlist, &d.Playlist); err != nil {
		return nil, err
	}
	if d.IPAllowlist == nil {
		d.IPAllowlist = []string{}
	}
	return d, nil
}

// Get reads one display.
func Get(ctx context.Context, q store.Querier, id uuid.UUID) (*Display, error) {
	d, err := scan(q.QueryRow(ctx, `SELECT `+columns+` FROM displays WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return d, err
}

// ---------------------------------------------------------------- secrets

// Hash is the SHA-256 kept for a token, a code or a claim secret.
func Hash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// NewToken is a display token: the prefix and 32 random bytes.
func NewToken() string { return server.DisplayTokenPrefix + random32() }

func random32() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewCode is a pairing code of CodeLength characters from CodeAlphabet.
func NewCode() string {
	var b strings.Builder
	n := big.NewInt(int64(len(CodeAlphabet)))
	for range CodeLength {
		i, err := rand.Int(rand.Reader, n)
		if err != nil {
			panic(err)
		}
		b.WriteByte(CodeAlphabet[i.Int64()])
	}
	return b.String()
}

// ShowCode is how a screen shows a code: K7Q-4MX.
func ShowCode(c string) string { return c[:3] + "-" + c[3:] }

// NormalizeCode reads a code as typed: case, spaces and the dash do not
// matter. ok is false when it cannot be a code.
func NormalizeCode(s string) (string, bool) {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\t", "").Replace(s))
	if len(s) != CodeLength {
		return "", false
	}
	for _, c := range s {
		if !strings.ContainsRune(CodeAlphabet, c) {
			return "", false
		}
	}
	return s, true
}

// ---------------------------------------------------------------- checks

// Input is a display as an operator saves it.
type Input struct {
	Name            string   `json:"name"`
	Playlist        []Item   `json:"playlist"`
	RotationSeconds int      `json:"rotation_seconds"`
	Scope           string   `json:"scope"`
	IPAllowlist     []string `json:"ip_allowlist"`
}

// clusterInfo is a cluster's name and labels.
type clusterInfo struct {
	Name   string
	Labels map[string]string
}

func loadClusters(ctx context.Context, q store.Querier) (map[uuid.UUID]clusterInfo, error) {
	rows, err := q.Query(ctx, `SELECT id, name, labels FROM clusters`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]clusterInfo{}
	for rows.Next() {
		var id uuid.UUID
		var c clusterInfo
		if err := rows.Scan(&id, &c.Name, &c.Labels); err != nil {
			return nil, err
		}
		out[id] = c
	}
	return out, rows.Err()
}

// Check validates in for a saver: the scope lies within an operator grant
// of the saver and of the owner (the same person unless an admin edits
// another's display), and each playlist item names a built-in dashboard,
// a cluster in that scope (none for the war room), valid variables and a
// known range. It returns field errors, keyed like the JSON.
func Check(ctx context.Context, q store.Querier, set *dashboards.Set, in *Input, saver, owner *authz.Subject) (authz.Scope, map[string]string, error) {
	errs := map[string]string{}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > MaxName {
		errs["name"] = fmt.Sprintf("A name of 1 to %d characters.", MaxName)
	}
	if !slices.Contains(Rotations, in.RotationSeconds) {
		errs["rotation_seconds"] = "Every 15, 30, 60, 120 or 300 seconds."
	}
	scope, err := authz.ParseScope(in.Scope)
	scopeOK := err == nil
	switch {
	case err != nil:
		errs["scope"] = "Not a label selector: " + err.Error()
	case !saver.CanWithin(authz.PermOperate, scope):
		errs["scope"] = "These clusters are not all within your operator grant."
	case owner != nil && !owner.CanWithin(authz.PermOperate, scope):
		errs["scope"] = "These clusters are not all within the owner's operator grant."
	}
	in.Scope = scope.String()
	if len(in.IPAllowlist) > MaxAllowlist {
		errs["ip_allowlist"] = fmt.Sprintf("At most %d entries.", MaxAllowlist)
	}
	allow := make([]string, 0, len(in.IPAllowlist))
	for _, s := range in.IPAllowlist {
		p, ok := parsePrefix(s)
		if !ok {
			errs["ip_allowlist"] = fmt.Sprintf("%q is not an address or a CIDR range.", s)
			break
		}
		allow = append(allow, p.String())
	}
	in.IPAllowlist = allow
	if len(in.Playlist) == 0 || len(in.Playlist) > MaxPlaylist {
		errs["playlist"] = fmt.Sprintf("From 1 to %d dashboards.", MaxPlaylist)
	}
	clusters, err := loadClusters(ctx, q)
	if err != nil {
		return scope, nil, err
	}
	for i := range in.Playlist {
		it := &in.Playlist[i]
		key := fmt.Sprintf("playlist.%d", i)
		d, ok := set.Get(it.Dashboard)
		if !ok {
			errs[key] = "Not a built-in dashboard."
			continue
		}
		if it.Range == "" {
			it.Range = DefaultRange
		}
		if _, ok := Ranges[it.Range]; !ok {
			errs[key] = "Choose a range: 1h, 3h, 6h, 12h, 24h or 7d."
			continue
		}
		vals, err := dashboards.CheckValues(d, it.Variables)
		if err != nil {
			errs[key] = "Variables: " + err.Error() + "."
			continue
		}
		it.Variables = vals
		if d.Layout == "tv" {
			if it.Cluster != nil {
				errs[key] = "The war room shows every cluster of the display's scope; it takes no cluster."
			}
			continue
		}
		if it.Cluster == nil {
			errs[key] = "Choose a cluster."
			continue
		}
		c, ok := clusters[*it.Cluster]
		if !ok || !saver.Can(authz.PermRead, c.Labels) {
			errs[key] = "Not a cluster you can see."
			continue
		}
		if scopeOK && !scope.Matches(c.Labels) {
			errs[key] = "The cluster is outside the clusters this display may show."
			continue
		}
		if m := missingVariables(d, vals); m != "" {
			errs[key] = m
		}
	}
	return scope, errs, nil
}

// missingVariables is the editor's sentence for the variables of a
// dashboard that have no value and no All (Choose namespace and pod.), or
// "": every panel of the item can be read.
func missingVariables(d *dashboards.Dashboard, vals dashboards.Values) string {
	var names []string
	for _, v := range d.Variables {
		if len(vals[v.Name]) == 0 {
			n := v.Label
			if n == "" {
				n = v.Name
			}
			names = append(names, strings.ToLower(n))
		}
	}
	if len(names) == 0 {
		return ""
	}
	return "Choose " + strings.Join(names, " and ") + "."
}

// parsePrefix reads an address (a single-address prefix) or a CIDR range.
func parsePrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// Allowed reports whether addr is in the allowlist (an empty one allows
// every address).
func Allowed(allowlist []string, addr string) bool {
	if len(allowlist) == 0 {
		return true
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, s := range allowlist {
		if p, ok := parsePrefix(s); ok && p.Contains(a) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- events

// Link is where a display's messages point.
const Link = "/monitoring?tab=displays"

// record writes the activity row of a change to a display.
func record(ctx context.Context, q store.Querier, actor *uuid.UUID, action string, d *Display, details map[string]any) error {
	if details == nil {
		details = map[string]any{}
	}
	details["name"] = d.Name
	return activity.Record(ctx, q, activity.Entry{ActorID: actor, Action: action, ObjectType: "display", ObjectID: d.ID.String(), Details: details})
}

// emit sends one of the display.* events (routed like grant.changed).
func emit(ctx context.Context, q store.Querier, typ, key, title string, fields map[string]string) error {
	return notify.Emit(ctx, q, notify.Event{Type: typ, Key: typ + ":" + key, Title: title, Link: Link, Fields: fields})
}

// Revoke ends a display's token now: the next request is refused. reason
// is operator, admin or owner_access. A display already revoked is left as
// it is, with no second row or event: the screen's parallel requests each
// find its owner without operator, and one suspension is one event
// (v0.11.0-rc.1 lab test).
func Revoke(ctx context.Context, tx pgx.Tx, d *Display, actor *uuid.UUID, by, reason string) error {
	tag, err := tx.Exec(ctx, `UPDATE displays SET revoked_at = now(), revoked_reason = $2, token_hash = NULL, updated_at = now()
		WHERE id = $1 AND revoked_at IS NULL`, d.ID, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if err := DetachPairings(ctx, tx, d.ID, uuid.Nil); err != nil {
		return err
	}
	if err := record(ctx, tx, actor, "display.revoked", d, map[string]any{"reason": reason}); err != nil {
		return err
	}
	return emit(ctx, tx, notify.DisplayRevoked, d.ID.String()+":"+uuid.NewString(),
		fmt.Sprintf("Display revoked: %s (%s)", d.Name, reasonText(reason)), map[string]string{"display": d.Name, "reason": reason, "by": by})
}

// DetachPairings ends a display's pairings but keep (uuid.Nil: all): a
// waiting screen's claim no longer gives a token. The rows stay until the
// hourly cleanup, without their code and claim, so that every code an
// address asked for counts toward its limit for an hour (design point 19).
func DetachPairings(ctx context.Context, tx pgx.Tx, display, keep uuid.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE display_pairings SET display_id = NULL, token_ready = false, code_hash = NULL, claim_hash = NULL
		WHERE display_id = $1 AND id <> $2`, display, keep)
	return err
}

func reasonText(r string) string {
	switch r {
	case "owner_access":
		return "suspended: its owner no longer holds operator on its clusters"
	case "admin":
		return "by an admin"
	}
	return "by its operator"
}

// logger is the package's fallback logger.
func logger(l *slog.Logger) *slog.Logger {
	if l != nil {
		return l
	}
	return slog.Default()
}
