package sensitive

import (
	"strings"
	"testing"
)

// The redaction table of docs/design/runtime-security.md › Acceptance and
// tests: no case may leak its secret. Falco's proc.cmdline joins the
// arguments with spaces and keeps no quotes, so most cases are written that
// way; a few keep shell quotes, as in a "sh -c '...'" argument.
func TestRedactCmdline(t *testing.T) {
	d, err := NewDetector()
	if err != nil {
		t.Fatal(err)
	}
	r := &Redactor{D: d}
	const x = "S3cr3tVal-42"
	gh := "ghp_" + strings.Repeat("aB3dE5fG7h", 3) + "aB3dE5" // a GitHub token (gitleaks)
	for _, tc := range []struct {
		in, want string
		secret   string
	}{
		{"mysql -p" + x + " -h db", "mysql -p••• -h db", x},
		{"mysql -p " + x + " -h db", "mysql -p ••• -h db", x},
		{"sh -c mysqldump -uroot -p" + x + " shop", "sh -c mysqldump -uroot -p••• shop", x},
		{"mariadb --password=" + x, "mariadb --password=•••", x},
		{"app --password " + x + " --verbose", "app --password ••• --verbose", x},
		{"app --passwd=" + x, "app --passwd=•••", x},
		{"vault login --token=" + x, "vault login --token=•••", x},
		{"vault login --token " + x, "vault login --token •••", x},
		{"cli --secret " + x, "cli --secret •••", x},
		{"cli --api-key=" + x, "cli --api-key=•••", x},
		{"az login --client-secret " + x, "az login --client-secret •••", x},
		{"xmrig --url stratum+tcp://pool.example:3333 --user wallet1 --pass " + x, "xmrig --url stratum+tcp://pool.example:3333 --user wallet1 --pass •••", x},
		{"curl -H Authorization: Bearer " + x + " https://api", "curl -H Authorization: Bearer ••• https://api", x},
		{`curl -H "Authorization: Bearer ` + x + `" https://api`, `curl -H "Authorization: Bearer •••" https://api`, x},
		{"curl -H Proxy-Authorization: Basic " + x, "curl -H Proxy-Authorization: Basic •••", x},
		{"curl -H 'Cookie: s=" + x + "' https://shop", "curl -H 'Cookie: •••' https://shop", x},
		{"curl --header Set-Cookie: s=" + x, "curl --header Set-Cookie: •••", x},
		{"psql https://u:" + x + "@host/db", "psql https://u:•••@host/db", x},
		{"psql postgres://app:" + x + "@db:5432/shop", "psql postgres://app:•••@db:5432/shop", x},
		{"curl https://blob.example/c?sv=2024&sig=" + x + "&se=1", "curl https://blob.example/c?sv=2024&sig=•••&se=1", x},
		{"curl https://x/?token=" + x, "curl https://x/?token=•••", x},
		{"curl https://x/?a=1&key=" + x, "curl https://x/?a=1&key=•••", x},
		{"AWS_SECRET_ACCESS_KEY=" + x + " aws s3 ls", "AWS_SECRET_ACCESS_KEY=••• aws s3 ls", x},
		{"env PGPASSWORD=" + x + " psql -h db", "env PGPASSWORD=••• psql -h db", x},
		{`psql -h localhost -U app "password=` + x + `"`, `psql -h localhost -U app "password=•••"`, x},
		{"curl -u admin:" + x + " https://x", "curl -u admin:••• https://x", x}, // gitleaks:allow
		{"git clone https://x/r --config http.extraheader=" + gh, "", gh},
		{"deploy " + gh, "deploy •••", gh},
		// Security review v0.5, finding 5: forms of the design's table
		// that passed. Any Authorization scheme, every cookie, user:pass
		// after "=" or attached to -u, and a value that starts with "-".
		{"curl -H Authorization: ApiKey " + x + " https://api", "curl -H Authorization: ApiKey ••• https://api", x},
		{"curl -H Authorization: Splunk " + x, "curl -H Authorization: Splunk •••", x},
		{"curl -H Authorization: SSWS " + x + " -d {}", "curl -H Authorization: SSWS ••• -d {}", x},
		{"curl -H Authorization: Negotiate " + x, "curl -H Authorization: Negotiate •••", x},
		{"curl -H Authorization: Bot " + x, "curl -H Authorization: Bot •••", x},
		{"curl -H Authorization: " + x + " https://api", "curl -H Authorization: ••• https://api", x},
		{`curl -H "Authorization: ApiKey ` + x + `" https://api`, `curl -H "Authorization: ApiKey •••" https://api`, x},
		// An unknown scheme may be the credential itself: all of it goes.
		{"curl -H Proxy-Authorization: Custom " + x, "curl -H Proxy-Authorization: •••", x},
		{"curl -H Authorization: TOKENVALUE out.txt", "curl -H Authorization: •••", "TOKENVALUE"},
		{"wget --header=Authorization: Key " + x + " https://api", "wget --header=Authorization: Key ••• https://api", x},
		{"curl -H Cookie: lang=en; PHPSESSID=" + x + " https://shop", "curl -H Cookie: ••• https://shop", x},
		{"curl -H 'Cookie: lang=en; PHPSESSID=" + x + "' https://shop", "curl -H 'Cookie: •••' https://shop", x},
		{"curl --header Set-Cookie: a=1; sid=" + x + "; Path=/", "curl --header Set-Cookie: •••", x},
		// The v0.5.0-rc.2 lab check: curl's own cookie option, cookie data
		// as the next argument, after "=" or attached. A cookie file stays.
		{"curl -s -b sid=" + x + " http://shop", "curl -s -b ••• http://shop", x},
		{"curl -b lang=en; sid=" + x + " http://shop", "curl -b ••• http://shop", x},
		{"curl --cookie sid=" + x + " http://shop", "curl --cookie ••• http://shop", x},
		{"curl --cookie=sid=" + x + " http://shop", "curl --cookie=••• http://shop", x},
		{"curl -bsid=" + x + " http://shop", "curl -b••• http://shop", x},
		{"curl --proxy-user=admin:" + x + " https://x", "curl --proxy-user=admin:••• https://x", x},
		{"curl --user=admin:" + x + " https://x", "curl --user=admin:••• https://x", x},
		{"curl -uadmin:" + x + " https://x", "curl -uadmin:••• https://x", x},
		{"app --password -" + x, "app --password •••", "-" + x},
		{"vault login --token -" + x, "vault login --token •••", "-" + x},
		// Finding 15: common forms outside the design's table.
		{"sshpass -p " + x + " ssh host", "sshpass -p ••• ssh host", x},
		{"sshpass -p" + x + " ssh host", "sshpass -p••• ssh host", x},
		{"docker login -u bob -p " + x + " registry.example", "docker login -u bob -p ••• registry.example", x},
		{"az login --service-principal -u app -p " + x + " --tenant t", "az login --service-principal -u app -p ••• --tenant t", x},
		{"mongosh -u app -p " + x + " db", "mongosh -u app -p ••• db", x},
		{"redis-cli -h cache -a " + x + " ping", "redis-cli -h cache -a ••• ping", x},
		{"sqlcmd -S db -U sa -P " + x, "sqlcmd -S db -U sa -P •••", x},
		{"ldapsearch -x -D cn=admin -w " + x + " -b dc=x", "ldapsearch -x -D cn=admin -w ••• -b dc=x", x},
		{"openssl pkcs12 -in a.p12 -passin pass:" + x + " -nodes", "openssl pkcs12 -in a.p12 -passin pass:••• -nodes", x},
		{"kubectl create secret generic db --from-literal=DB_PASS=" + x, "kubectl create secret generic db --from-literal=DB_PASS=•••", x},
		{"env DB_PW=" + x + " app", "env DB_PW=••• app", x},
		{"aws configure set aws_secret_access_key " + x, "aws configure set aws_secret_access_key •••", x},
		{"git clone https://" + x + "@host/r.git", "git clone https://•••@host/r.git", x},
	} {
		got, cut := r.RedactCmdline(tc.in)
		if strings.Contains(got, tc.secret) {
			t.Errorf("%q leaks its secret: %q", tc.in, got)
		}
		if tc.want != "" && got != tc.want {
			t.Errorf("%q:\n got %q\nwant %q", tc.in, got, tc.want)
		}
		if cut {
			t.Errorf("%q cut", tc.in)
		}
	}
	// Nothing to redact: unchanged.
	for _, s := range []string{
		"cat /etc/shadow", "apk --version", "/tmp/.x/kworker --url stratum+tcp://pool.example:3333",
		"mysql -h db -P 3306 shop", "ls -p /tmp", "curl -s -m 2 http://203.0.113.50:3333/",
		"sh -c /opt/etl/run.sh --since 1h", "java -Dkey.store=/etc/ks -jar app.jar",
		// The tool table applies to its own tool (and subcommand) only.
		"docker run -p 8080:80 nginx", "ssh -p 2222 host", "redis-server -a", "sort -u /tmp/x",
		"git clone ssh://git@host/r.git", "mysql -p -h db", "bypass=1 compass=n",
		// A cookie file; -b of another program (ldapsearch's base DN).
		"curl -b cookies.txt http://shop", "ldapsearch -x -b dc=example,dc=org",
	} {
		if got, _ := r.RedactCmdline(s); got != s {
			t.Errorf("%q changed to %q", s, got)
		}
	}
}

func TestRedactCmdlineTruncates(t *testing.T) {
	r := &Redactor{}
	long := "run " + strings.Repeat("a", 4096) + " --token=TAILSECRET"
	got, cut := r.RedactCmdline(long)
	if !cut || len(got) != MaxCmdline || strings.Contains(got, "TAILSECRET") {
		t.Fatalf("4 KiB command line: cut=%v len=%d", cut, len(got))
	}
	// Redacted before it is cut: a secret across the 1 KiB mark never shows.
	edge := "run " + strings.Repeat("a", MaxCmdline-20) + " --password=" + strings.Repeat("Z", 40)
	got, cut = r.RedactCmdline(edge)
	if !cut || strings.Contains(got, "ZZZ") {
		t.Fatalf("secret across the cut: %q", got[len(got)-40:])
	}
	// Cut on a rune boundary.
	got, _ = r.RedactCmdline(strings.Repeat("é", MaxCmdline))
	if !strings.HasSuffix(got, "é") || len(got) > MaxCmdline {
		t.Fatalf("cut inside a rune: len %d", len(got))
	}
}

// A pair named like a header but written name=value is still a pair.
func TestRedactCmdlineHeaderNamedPair(t *testing.T) {
	got, _ := (&Redactor{}).RedactCmdline("app cookie=a:S3cr3t authorization=x:S3cr3t")
	if strings.Contains(got, "S3cr3t") {
		t.Fatalf("leaks: %q", got)
	}
}
