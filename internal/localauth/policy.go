package localauth

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/Warewave-Technology/olympos/internal/localauth/commonpw"
)

// Password length bounds, in characters after NFKC (spec §3.1).
const (
	MinPasswordLen = 14
	MaxPasswordLen = 128
)

// Normalize is what every password goes through before a rule or a hash.
func Normalize(password string) string { return norm.NFKC.String(password) }

// PolicyError is a password the policy refuses, with the reason shown to
// the person choosing it.
type PolicyError struct{ Reason string }

func (e *PolicyError) Error() string { return e.Reason }

// CheckPassword applies the password rules to an already normalised
// password: length, the common list, and the username or display name in
// it. No composition rules. The previous-password rule needs the stored
// hash and is the caller's (Service.SetPassword).
func CheckPassword(password, username, displayName string) error {
	n := utf8.RuneCountInString(password)
	switch {
	case !utf8.ValidString(password):
		return &PolicyError{"The password is not valid text."}
	case n < MinPasswordLen:
		return &PolicyError{"Use at least 14 characters."}
	case n > MaxPasswordLen:
		return &PolicyError{"Use at most 128 characters."}
	}
	lower := strings.ToLower(password)
	if commonpw.Contains(lower) {
		return &PolicyError{"This password is too common. Choose one that others are unlikely to use."}
	}
	for _, part := range nameParts(username, displayName) {
		if strings.Contains(lower, part) {
			return &PolicyError{"The password must not contain your username or name."}
		}
	}
	return nil
}

// nameParts are the lowercase forms the password must not contain: the
// username, and each word of the display name of 3 or more characters
// (a two-letter word is part of too many passwords by chance).
func nameParts(username, displayName string) []string {
	out := []string{strings.ToLower(Normalize(username))}
	for _, w := range strings.Fields(strings.ToLower(Normalize(displayName))) {
		if utf8.RuneCountInString(w) >= 3 {
			out = append(out, w)
		}
	}
	return out
}

// UsernameRE is the username rule (spec §3): lowercase, immutable, never
// reused.
var UsernameRE = regexp.MustCompile(`^[a-z][a-z0-9._-]{1,31}$`)

// NormalizeUsername is how a typed username is compared.
func NormalizeUsername(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
