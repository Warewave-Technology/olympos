package sensitive

import (
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Command lines of runtime detection events (docs/design/runtime-security.md
// › The pipeline in the agent, step 4). Falco's proc.cmdline joins a
// process's arguments with spaces; the agent redacts it before it leaves the
// cluster.

// RedactedArg replaces every value RedactCmdline removes.
const RedactedArg = "•••"

// MaxCmdline is how long a redacted command line may be, in bytes.
const MaxCmdline = 1024

// flagNames are option names, without dashes, whose value is a credential,
// on top of SensitiveName ("--password", "--token", "--client-secret").
var flagNames = map[string]bool{"pass": true, "pw": true}

// userFlags take "user:password" (curl -u, --proxy-user).
var userFlags = map[string]bool{"-u": true, "--user": true, "--proxy-user": true, "-U": true}

// mysqlClients take the password as -p<value> or -p <value>.
var mysqlClients = map[string]bool{
	"mysql": true, "mysqldump": true, "mysqladmin": true, "mysqlimport": true, "mysqlshow": true,
	"mysqlcheck": true, "mysqlpump": true, "mariadb": true, "mariadb-dump": true, "mariadb-admin": true,
}

var (
	// scheme://user:password@host
	userinfoRE = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://[^/\s:@'"]*:)([^@\s/'"]+)(@)`)
	// Query values whose names SensitiveName does not catch (sig, key).
	queryRE = regexp.MustCompile(`(?i)([?&;](?:sig|key|signature|token|password|secret|access_token|api_key|apikey|code)=)([^&\s'"#]+)`)
	tokenRE = regexp.MustCompile(`\S+`)
)

// RedactCmdline returns a command line with every credential it can
// recognize replaced by "•••", cut at MaxCmdline bytes (on a rune boundary)
// after redaction; cut reports that. It removes:
//   - values of credential options: --password, --token, --secret,
//     --api-key, --client-secret, --pass and any other SensitiveName option,
//     as "=value" or as the next argument;
//   - -p<value> and -p <value> after a MySQL or MariaDB client;
//   - the password of user:password after -u, --user and --proxy-user;
//   - values of name=value and "name: value" pairs with a sensitive name:
//     KEY=value assignments (PGPASSWORD=…), conninfo strings,
//     Authorization, Proxy-Authorization, Cookie and Set-Cookie headers (an
//     auth scheme such as "Bearer" is kept);
//   - the password in scheme://user:password@host;
//   - query values of token, sig, signature, password, key and secret;
//   - whatever the gitleaks rules find (when r.D is set).
func (r *Redactor) RedactCmdline(s string) (out string, cut bool) {
	b := []byte(redactArgs(s))
	b = redactPairsWith(b, RedactedArg)
	b = userinfoRE.ReplaceAll(b, []byte("${1}"+RedactedArg+"${3}"))
	b = queryRE.ReplaceAll(b, []byte("${1}"+RedactedArg))
	if r != nil && r.D != nil {
		for _, sec := range r.D.secrets(string(b)) {
			b = []byte(strings.ReplaceAll(string(b), sec, RedactedArg))
		}
	}
	out = string(b)
	if len(out) <= MaxCmdline {
		return out, false
	}
	n := MaxCmdline
	for n > 0 && !utf8.RuneStart(out[n]) {
		n--
	}
	return out[:n], true
}

// redactArgs applies the rules that need the argument list: option values
// given as the next argument, MySQL's -p and user:password.
func redactArgs(s string) string {
	spans := tokenRE.FindAllStringIndex(s, -1)
	if len(spans) == 0 {
		return s
	}
	tok := func(i int) string { return s[spans[i][0]:spans[i][1]] }
	type repl struct{ from, to int }
	var rs []repl
	mysql := false
	for i := range spans {
		t := strings.Trim(tok(i), `"'`)
		if mysqlClients[path.Base(t)] {
			mysql = true
			continue
		}
		next := i+1 < len(spans) && !strings.HasPrefix(tok(i+1), "-")
		switch {
		case mysql && t == "-p":
			if next {
				rs = append(rs, repl{spans[i+1][0], spans[i+1][1]})
			}
		case mysql && strings.HasPrefix(t, "-p") && !strings.HasPrefix(t, "--"):
			start := spans[i][0] + strings.Index(tok(i), "-p") + 2
			end := spans[i][1]
			if q := tok(i)[len(tok(i))-1]; q == '"' || q == '\'' {
				end--
			}
			if start < end {
				rs = append(rs, repl{start, end})
			}
		case userFlags[t]:
			if next {
				v := tok(i + 1)
				if c := strings.IndexByte(v, ':'); c >= 0 && c < len(v)-1 {
					rs = append(rs, repl{spans[i+1][0] + c + 1, spans[i+1][1]})
				}
			}
		case strings.HasPrefix(t, "-") && !strings.Contains(t, "="):
			name := strings.TrimLeft(t, "-")
			if name != "" && (flagNames[strings.ToLower(name)] || SensitiveName(name)) && next {
				rs = append(rs, repl{spans[i+1][0], spans[i+1][1]})
			}
		}
	}
	if len(rs) == 0 {
		return s
	}
	var sb strings.Builder
	last := 0
	for _, x := range rs {
		if x.from < last {
			continue
		}
		sb.WriteString(s[last:x.from])
		sb.WriteString(RedactedArg)
		last = x.to
	}
	sb.WriteString(s[last:])
	return sb.String()
}
