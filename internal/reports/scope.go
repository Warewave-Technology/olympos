package reports

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/Warewave-Technology/olympos/internal/authz"
	"github.com/Warewave-Technology/olympos/internal/store"
)

// The scope rule of report-admin (spec §8): a report's scope can never
// exceed the scope of whoever made it. Recipients see a report whatever
// their own grants (from milestone G they may have no Olympos login), so the
// rule is checked when a definition is saved, when one of its reports is
// previewed or viewed, and again when each run is made, against the
// definition's owner: whoever saved it last.

// ScopeRefusal says why sub may not have a report over selector, or "" when
// it may. A report for all clusters needs report-admin (or admin) with scope
// all. A selector needs it through one grant whose scope contains the
// selector (authz.Scope.Within), so that no cluster registered or relabelled
// later falls into the report from outside that scope. Unlike runtime
// exceptions, naming clusters that are in scope today is not enough: a
// report is made every period, long after it was saved.
func ScopeRefusal(sub *authz.Subject, selector string) string {
	if !sub.CanAny(authz.PermReportEdit) {
		return "your role does not allow this action"
	}
	sc, err := authz.ParseScope(selector)
	if err != nil {
		return "invalid scope selector"
	}
	if sub.CanGlobal(authz.PermReportEdit) {
		return ""
	}
	if sc.All() {
		return "A report for all clusters needs the report-admin role with scope all. Choose clusters matching labels in your scope."
	}
	if !sub.CanWithin(authz.PermReportEdit, sc) {
		return fmt.Sprintf("The scope must lie inside your report-admin scope (%s): add its labels to the scope.",
			strings.Join(sub.Scopes(authz.PermReportEdit), " or "))
	}
	return ""
}

// errNoOwner: a definition saved outside the API (SQL) has no owner, so
// nobody vouches for its scope.
var errNoOwner = errors.New("the definition has no owner")

// OwnerRefusal says why the definition's owner may no longer have a report
// over selector, or "" when they may: the owner's current grants in the
// install's sign-in mode (issuer), as ScopeRefusal. An owner that is
// disabled, stale, of the other sign-in mode or gone holds no scope.
func OwnerRefusal(ctx context.Context, q store.Querier, owner *uuid.UUID, issuer, selector string) (string, error) {
	if owner == nil {
		return errNoOwner.Error() + "; save it again in Reports", nil
	}
	sub, err := authz.LoadSubject(ctx, q, *owner, issuer)
	if errors.Is(err, store.ErrNotFound) {
		return "the definition's owner no longer exists", nil
	}
	if err != nil {
		return "", err
	}
	if ScopeRefusal(sub, selector) != "" {
		who := sub.Principal.UPN
		if who == "" {
			who = sub.Principal.DisplayName
		}
		return fmt.Sprintf("%s, who saved the definition last, no longer holds report-admin over its scope (%s)", who, selector), nil
	}
	return "", nil
}
