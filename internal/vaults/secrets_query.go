package vaults

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Warewave-Technology/olympos/internal/approvals"
)

// SecretsQuery is the parsed form of GET /api/v1/vaults/{id}/secrets.
type SecretsQuery struct {
	Q, Mount, Folder, Status, Sort, Order string
	ChangedBefore, ChangedAfter           *time.Time
	Page, PerPage                         int
}

var (
	secretsStatuses = map[string]bool{"waiting": true, "drift": true, "never_changed": true}
	secretsSorts    = map[string]bool{"path": true, "keys": true, "version": true, "changed": true, "written_by": true, "status": true}
	secretsPerPage  = map[int]bool{10: true, 25: true, 50: true, 100: true}
)

// maxSecretsPage bounds page so that the OFFSET stays sane.
const maxSecretsPage = 100000

// ParseSecretsQuery reads the list parameters. The map holds one message per
// invalid parameter, keyed by the parameter name; it is empty when the query
// is valid.
func ParseSecretsQuery(v url.Values) (SecretsQuery, map[string]string) {
	errs := map[string]string{}
	q := SecretsQuery{
		Q:       strings.TrimSpace(v.Get("q")),
		Status:  v.Get("status"),
		Sort:    orDefault(v.Get("sort"), "changed"),
		Order:   orDefault(v.Get("order"), "desc"),
		Page:    1,
		PerPage: 25,
	}

	q.Mount = approvals.NormalizeMount(v.Get("mount"))
	if q.Mount != "" && !approvals.ValidMountName(q.Mount) {
		errs["mount"] = "is not a valid mount name"
	}

	q.Folder = strings.Trim(strings.TrimSpace(v.Get("folder")), "/")
	if q.Folder != "" {
		q.Folder += "/"
	}

	if q.Status != "" && !secretsStatuses[q.Status] {
		errs["status"] = "must be one of waiting, drift, never_changed"
	}
	if !secretsSorts[q.Sort] {
		errs["sort"] = "must be one of path, keys, version, changed, written_by, status"
	}
	if q.Order != "asc" && q.Order != "desc" {
		errs["order"] = "must be asc or desc"
	}

	if s := v.Get("page"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > maxSecretsPage {
			errs["page"] = "must be a whole number from 1 to 100000"
		} else {
			q.Page = n
		}
	}
	if s := v.Get("per_page"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || !secretsPerPage[n] {
			errs["per_page"] = "must be one of 10, 25, 50, 100"
		} else {
			q.PerPage = n
		}
	}

	q.ChangedBefore = parseQueryTime(v, "changed_before", errs)
	q.ChangedAfter = parseQueryTime(v, "changed_after", errs)

	return q, errs
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// parseQueryTime reads an RFC 3339 time or a YYYY-MM-DD date (UTC midnight).
// It returns nil when the parameter is absent or invalid, and records the
// error in errs when invalid.
func parseQueryTime(v url.Values, key string, errs map[string]string) *time.Time {
	s := v.Get(key)
	if s == "" {
		return nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		t = t.UTC()
		return &t
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return &t
	}
	errs[key] = "must be an RFC 3339 time or a YYYY-MM-DD date"
	return nil
}
