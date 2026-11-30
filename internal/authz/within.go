package authz

import (
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
)

// Within reports whether every cluster s matches, now or after any later
// relabelling, is also matched by g: each requirement of g is implied by a
// requirement of s on the same key. The check is conservative: a selector
// that only a union of requirements would cover is not within.
func (s Scope) Within(g Scope) bool {
	if g.all {
		return true
	}
	if s.all {
		return false
	}
	have, _ := s.sel.Requirements()
	want, _ := g.sel.Requirements()
	for _, w := range want {
		ok := false
		for _, h := range have {
			if h.Key() == w.Key() && implies(h, w) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// implies reports whether every label set that satisfies h satisfies w (both
// on one key).
func implies(h, w labels.Requirement) bool {
	if h.String() == w.String() {
		return true
	}
	key := h.Key()
	switch h.Operator() {
	case selection.In, selection.Equals, selection.DoubleEquals:
		// The key has one of h's values: each must satisfy w.
		for v := range h.Values() {
			if !w.Matches(labels.Set{key: v}) {
				return false
			}
		}
		return true
	case selection.Exists, selection.GreaterThan, selection.LessThan:
		return w.Operator() == selection.Exists
	case selection.DoesNotExist:
		return w.Matches(labels.Set{})
	case selection.NotIn, selection.NotEquals:
		// Absent or none of h's values: w must exclude a subset of them.
		switch w.Operator() {
		case selection.NotIn, selection.NotEquals:
			hv := h.Values()
			for v := range w.Values() {
				if !hv.Has(v) {
					return false
				}
			}
			return true
		}
	}
	return false
}

// Pins reports whether s requires key to have one of a set of values
// (key=v or key in (…)).
func (s Scope) Pins(key string) bool {
	if s.all {
		return false
	}
	reqs, _ := s.sel.Requirements()
	for _, r := range reqs {
		if r.Key() != key {
			continue
		}
		switch r.Operator() {
		case selection.In, selection.Equals, selection.DoubleEquals:
			return true
		}
	}
	return false
}

// CanWithin reports whether the subject has p through one grant whose scope
// contains sc (Within).
func (s *Subject) CanWithin(p Permission, sc Scope) bool {
	if s == nil || !s.permAllowed(p) {
		return false
	}
	for _, g := range s.Grants {
		if s.usable(g) && hasPerm(g.Role, p) && sc.Within(g.Scope) {
			return true
		}
	}
	return false
}

// Scopes returns the scopes of the usable grants that hold p.
func (s *Subject) Scopes(p Permission) []string {
	if s == nil || !s.permAllowed(p) {
		return nil
	}
	var out []string
	for _, g := range s.Grants {
		if s.usable(g) && hasPerm(g.Role, p) {
			out = append(out, g.Scope.String())
		}
	}
	return out
}
