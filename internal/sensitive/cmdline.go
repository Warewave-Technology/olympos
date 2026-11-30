package sensitive

import (
	"path"
	"regexp"
	"sort"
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

// passName matches names that end in a separate "pass" or "pw" (DB_PASS,
// --db-pw): SensitiveName does not, so that "bypass" is not one.
var passName = regexp.MustCompile(`(?i)(^|[_.\-])(pass|pw)$`)

// cmdlineName reports whether an option or pair name in a command line
// marks a credential.
func cmdlineName(name string) bool {
	return flagNames[strings.ToLower(name)] || SensitiveName(name) || passName.MatchString(name)
}

// userFlags take "user:password" (curl -u, --proxy-user), as the next
// argument or after "=" (--user=admin:x); -u and -U also attached (-uadmin:x).
var userFlags = map[string]bool{"-u": true, "--user": true, "--proxy-user": true, "-U": true}

// cookieFlags are curl's options that take cookie data ("name=value; …")
// or a cookie file. The data is redacted up to the next option or URL; a
// file name (no "=") is kept.
var cookieFlags = map[string]bool{"-b": true, "--cookie": true}

// passwordFlag is a program's short options whose value is a password,
// spaced or attached (-p <value>, -p<value>). sub is the subcommand they
// need (docker login -p, not docker run -p); optional ones prompt when the
// value is left out, so a next argument that starts with "-" is not theirs.
type passwordFlag struct {
	sub      string
	flags    []string
	optional bool
}

var (
	mysqlFlag    = passwordFlag{flags: []string{"-p"}, optional: true}
	mongoFlag    = passwordFlag{flags: []string{"-p"}, optional: true}
	loginFlag    = passwordFlag{sub: "login", flags: []string{"-p"}}
	ldapFlag     = passwordFlag{flags: []string{"-w"}}
	sqlcmdFlag   = passwordFlag{flags: []string{"-P"}}
	passwordArgs = map[string]passwordFlag{
		"mysql": mysqlFlag, "mysqldump": mysqlFlag, "mysqladmin": mysqlFlag, "mysqlimport": mysqlFlag, "mysqlshow": mysqlFlag,
		"mysqlcheck": mysqlFlag, "mysqlpump": mysqlFlag, "mariadb": mysqlFlag, "mariadb-dump": mysqlFlag, "mariadb-admin": mysqlFlag,
		"mongosh": mongoFlag, "mongo": mongoFlag, "mongodump": mongoFlag, "mongorestore": mongoFlag, "mongoexport": mongoFlag, "mongoimport": mongoFlag,
		"sshpass":   {flags: []string{"-p"}},
		"redis-cli": {flags: []string{"-a"}},
		"sqlcmd":    sqlcmdFlag, "bcp": sqlcmdFlag,
		"docker": loginFlag, "podman": loginFlag, "nerdctl": loginFlag, "buildah": loginFlag, "skopeo": loginFlag, "helm": loginFlag, "az": loginFlag,
		"ldapsearch": ldapFlag, "ldapadd": ldapFlag, "ldapmodify": ldapFlag, "ldapdelete": ldapFlag, "ldapwhoami": ldapFlag,
		"ldappasswd": ldapFlag, "ldapcompare": ldapFlag, "ldapmodrdn": ldapFlag, "ldapexop": ldapFlag,
	}
)

// authSchemes are the Authorization schemes RedactCmdline keeps in front of
// the redacted value. Another first word may be the credential itself.
var authSchemes = map[string]bool{
	"bearer": true, "basic": true, "digest": true, "token": true, "apikey": true, "api-key": true, "key": true,
	"splunk": true, "ssws": true, "negotiate": true, "ntlm": true, "bot": true, "oauth": true, "dpop": true,
	"mac": true, "hawk": true, "hoba": true, "mutual": true, "vapid": true, "sharedkey": true,
	"sharedaccesssignature": true, "aws4-hmac-sha256": true, "geniekey": true,
}

var (
	// scheme://user:password@host
	userinfoRE = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://[^/\s:@'"]*:)([^@\s/'"]+)(@)`)
	// https://token@host: a user name alone, in an HTTP URL, is a token
	// (ssh://git@host is not redacted).
	tokenUserRE = regexp.MustCompile(`(?i)(\bhttps?://)([^/\s:@'"]+)(@)`)
	// Query values whose names SensitiveName does not catch (sig, key).
	queryRE = regexp.MustCompile(`(?i)([?&;](?:sig|key|signature|token|password|secret|access_token|api_key|apikey|code)=)([^&\s'"#]+)`)
	tokenRE = regexp.MustCompile(`\S+`)
	// A credential header inside a command line, after a space, a quote or
	// "=" (--header=Authorization: ...). Group 1 is that character.
	headerRE = regexp.MustCompile(`(?i)(^|[\s"'=])((?:proxy-)?authorization|(?:set-)?cookie):`)
)

// RedactCmdline returns a command line with every credential it can
// recognize replaced by "•••", cut at MaxCmdline bytes (on a rune boundary)
// after redaction; cut reports that. It removes:
//   - values of credential options: --password, --token, --secret,
//     --api-key, --client-secret, --pass, --db-pass and any other
//     SensitiveName option, as "=value" or as the next argument, whatever
//     that argument starts with;
//   - the password options of the programs in passwordArgs, spaced or
//     attached: -p of MySQL, MariaDB, MongoDB and sshpass clients, -p of
//     docker, podman, helm and az login, -a of redis-cli, -P of sqlcmd, -w
//     of the OpenLDAP clients;
//   - the password of user:password after -u, --user and --proxy-user
//     (spaced, after "=", or attached to -u);
//   - curl's cookie data after -b and --cookie (spaced, after "=", or
//     attached to -b);
//   - the rest of an Authorization or Proxy-Authorization header (a known
//     auth scheme such as "Bearer" is kept), and all of a Cookie or
//     Set-Cookie header: to its closing quote, or else up to the next
//     option or URL;
//   - values of name=value and "name: value" pairs with a sensitive name:
//     KEY=value assignments (PGPASSWORD=…, DB_PASS=…), conninfo strings;
//   - openssl's pass:<value> and "config set <sensitive name> <value>"
//     (aws configure set aws_secret_access_key …);
//   - the password in scheme://user:password@host, and the user name in
//     https://token@host;
//   - query values of token, sig, signature, password, key and secret;
//   - whatever the gitleaks rules find (when r.D is set).
func (r *Redactor) RedactCmdline(s string) (out string, cut bool) {
	b := []byte(redactHeaders(redactArgs(s)))
	b = redactPairsFunc(b, RedactedArg, func(name string, colon bool) bool {
		// redactHeaders did these.
		return !(colon && headerRE.MatchString(" "+name+":")) && cmdlineName(name)
	})
	b = userinfoRE.ReplaceAll(b, []byte("${1}"+RedactedArg+"${3}"))
	b = tokenUserRE.ReplaceAll(b, []byte("${1}"+RedactedArg+"${3}"))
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

// redactHeaders redacts the value of each credential header (headerRE).
// A quoted header ends at its closing quote. Falco drops the quotes of
// separate arguments, so an unquoted one runs over the next words up to
// one that starts with "-" or holds "://" (the next option or the URL).
func redactHeaders(s string) string {
	var sb strings.Builder
	last := 0
	for _, m := range headerRE.FindAllStringSubmatchIndex(s, -1) {
		start := m[1]
		if m[0] < last {
			continue
		}
		var end int
		if q := s[m[2]:m[3]]; q == `"` || q == "'" {
			end = closingQuote([]byte(s), start, q[0])
		} else {
			end = unquotedEnd(s, start)
		}
		v := s[start:end]
		lead := len(v) - len(strings.TrimLeft(v, " \t"))
		body := strings.TrimRight(v[lead:], " \t")
		if body == "" {
			continue
		}
		keep := lead
		if strings.HasSuffix(strings.ToLower(s[m[4]:m[5]]), "authorization") {
			if sp := strings.IndexAny(body, " \t"); sp > 0 && authSchemes[strings.ToLower(body[:sp])] {
				keep = lead + len(body) - len(strings.TrimLeft(body[sp:], " \t"))
			}
		}
		sb.WriteString(s[last : start+keep])
		sb.WriteString(RedactedArg)
		last = start + lead + len(body)
	}
	if last == 0 {
		return s
	}
	sb.WriteString(s[last:])
	return sb.String()
}

// unquotedEnd returns where an unquoted header value that starts at from
// ends: after its first word and every next word that is not an option or
// a URL.
func unquotedEnd(s string, from int) int {
	end := from
	for i, sp := range tokenRE.FindAllStringIndex(s[from:], -1) {
		w := s[from+sp[0] : from+sp[1]]
		if i > 0 && (strings.HasPrefix(w, "-") || strings.Contains(w, "://")) {
			break
		}
		end = from + sp[1]
	}
	return end
}

// redactArgs applies the rules that need the argument list: option values
// given as the next argument, the programs' password options,
// user:password, pass:<value> and config set.
func redactArgs(s string) string {
	spans := tokenRE.FindAllStringIndex(s, -1)
	if len(spans) == 0 {
		return s
	}
	tok := func(i int) string { return s[spans[i][0]:spans[i][1]] }
	type repl struct{ from, to int }
	var rs []repl
	// rest redacts token i from offset off, without a closing quote.
	rest := func(i, off int) {
		start, end := spans[i][0]+off, spans[i][1]
		if q := tok(i)[len(tok(i))-1]; q == '"' || q == '\'' {
			end--
		}
		if start < end {
			rs = append(rs, repl{start, end})
		}
	}
	var prog *passwordFlag
	curl := false
	// cookie redacts cookie data that starts at from, over the next words
	// up to an option or a URL, as an unquoted header value.
	cookie := func(from int) {
		if end := unquotedEnd(s, from); from < end {
			rs = append(rs, repl{from, end})
		}
	}
	for i := range spans {
		t := strings.Trim(tok(i), `"'`)
		lead := strings.Index(tok(i), t)
		if path.Base(t) == "curl" {
			curl = true
			continue
		}
		if pf, ok := passwordArgs[path.Base(t)]; ok {
			pf := pf
			prog = &pf
			continue
		}
		if prog != nil && prog.sub != "" && t == prog.sub {
			prog.sub = ""
			continue
		}
		next := i+1 < len(spans)
		nextValue := next && !strings.HasPrefix(tok(i+1), "-")
		if prog != nil && prog.sub == "" && strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") {
			done := false
			for _, f := range prog.flags {
				switch {
				case t == f && (nextValue || next && !prog.optional):
					rs = append(rs, repl{spans[i+1][0], spans[i+1][1]})
					done = true
				case t != f && strings.HasPrefix(t, f):
					rest(i, lead+len(f))
					done = true
				}
			}
			if done {
				continue
			}
		}
		name, val, eq := strings.Cut(t, "=")
		switch {
		case curl && cookieFlags[t]:
			if nextValue && strings.Contains(tok(i+1), "=") {
				cookie(spans[i+1][0])
			}
		case curl && eq && cookieFlags[name] && strings.Contains(val, "="):
			cookie(spans[i][0] + lead + len(name) + 1)
		case curl && strings.HasPrefix(t, "-b") && !strings.HasPrefix(t, "--") && strings.Contains(t, "="):
			cookie(spans[i][0] + lead + 2)
		case userFlags[t]:
			if nextValue {
				v := tok(i + 1)
				if c := strings.IndexByte(v, ':'); c >= 0 && c < len(v)-1 {
					rs = append(rs, repl{spans[i+1][0] + c + 1, spans[i+1][1]})
				}
			}
		case eq && userFlags[name]:
			if c := strings.IndexByte(val, ':'); c >= 0 {
				rest(i, lead+len(name)+1+c+1)
			}
		case (strings.HasPrefix(t, "-u") || strings.HasPrefix(t, "-U")) && !strings.HasPrefix(t, "--") && strings.Contains(t, ":"):
			rest(i, lead+strings.IndexByte(t, ':')+1)
		case strings.HasPrefix(t, "pass:"):
			rest(i, lead+len("pass:"))
		case t == "set" && i > 0 && (tok(i-1) == "config" || tok(i-1) == "configure") && i+2 < len(spans) && cmdlineName(strings.Trim(tok(i+1), `"'`)):
			rs = append(rs, repl{spans[i+2][0], spans[i+2][1]})
		case strings.HasPrefix(t, "-") && !eq:
			name := strings.TrimLeft(t, "-")
			// A credential option takes the next argument whatever it
			// starts with (--password -x); --no-password and
			// --password-stdin take none.
			flag := strings.HasPrefix(strings.ToLower(name), "no-") || strings.HasSuffix(strings.ToLower(name), "-stdin")
			if name != "" && !flag && cmdlineName(name) && next {
				rs = append(rs, repl{spans[i+1][0], spans[i+1][1]})
			}
		}
	}
	if len(rs) == 0 {
		return s
	}
	sort.Slice(rs, func(a, b int) bool { return rs[a].from < rs[b].from })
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
