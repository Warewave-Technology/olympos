package vaults

import (
	"strings"

	"github.com/google/uuid"
)

// Writer says who wrote a version of a secret (docs/design/vaults-v2.md):
//   - olympos: the version is in vault_managed_versions; the request's maker
//     and checker are named;
//   - imported: the version existed before Olympos managed the mount
//     (version <= baseline_version);
//   - outside: anything else, written without Olympos.
type Writer struct {
	Kind      string     `json:"kind"` // olympos | imported | outside
	RequestID *uuid.UUID `json:"request_id,omitempty"`
	Maker     string     `json:"maker,omitempty"`
	Approver  string     `json:"approver,omitempty"`
}

// Writer kinds.
const (
	WriterOlympos  = "olympos"
	WriterImported = "imported"
	WriterOutside  = "outside"
)

// writerName names a principal: the display name, else the UPN, else the
// subject. writerSortSQL is the same rule in SQL, for sorting.
func writerName(display, upn, subject string) string {
	for _, s := range []string{display, upn, subject} {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

// writerSortSQL is writerName over the principals row aliased p.
func writerSortSQL(p string) string {
	return `COALESCE(NULLIF(btrim(` + p + `.display_name_snapshot), ''), NULLIF(btrim(` + p + `.upn_snapshot), ''), btrim(` + p + `.subject), '')`
}
