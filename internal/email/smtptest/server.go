// Package smtptest is an SMTP server for tests: STARTTLS or implicit TLS
// with a certificate of its own test CA, PLAIN and LOGIN sign-in, and the
// replies a test chooses per recipient and for DATA. It keeps what it
// received. It never relays anything.
package smtptest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Mode is how the server secures connections.
type Mode int

const (
	// STARTTLS offers STARTTLS on the submission port and refuses MAIL
	// before it.
	STARTTLS Mode = iota
	// Implicit is TLS from the first byte (port 465).
	Implicit
	// Plain offers no STARTTLS at all: a client must refuse it.
	Plain
)

// Options configure a server.
type Options struct {
	Mode Mode
	// Username and Password are the account; empty: AUTH is not offered.
	Username, Password string
	// Mechanisms offered (default "PLAIN LOGIN").
	Mechanisms string
	// Rcpt answers RCPT TO (default 250).
	Rcpt func(addr string) (int, string)
	// Data answers the end of DATA (default 250).
	Data func(msg []byte) (int, string)
	// UntrustedCert serves a certificate of another CA (a bad certificate).
	UntrustedCert bool
}

// Received is one accepted message.
type Received struct {
	From string
	To   []string
	Data []byte
	TLS  bool
	Auth string // the user signed in, "" without
}

// Server is a running test server.
type Server struct {
	Addr string
	Host string
	Port int
	// CAPEM is the test CA that issued the server certificate; CAPool holds
	// it (pass it as the client's root CAs).
	CAPEM  string
	CAPool *x509.CertPool

	opts Options
	ln   net.Listener
	tls  *tls.Config

	mu       sync.Mutex
	received []Received
	sessions int
	wg       sync.WaitGroup
}

// Start starts a server on 127.0.0.1; it stops when the test ends.
func Start(t testing.TB, o Options) *Server {
	t.Helper()
	if o.Mechanisms == "" {
		o.Mechanisms = "PLAIN LOGIN"
	}
	ca, caKey, caPEM := newCA(t, "olympos smtptest CA")
	certCA, certKey := ca, caKey
	if o.UntrustedCert {
		certCA, certKey, _ = newCA(t, "someone else's CA")
	}
	leaf := newLeaf(t, certCA, certKey)
	s := &Server{opts: o, CAPEM: caPEM, CAPool: x509.NewCertPool(), Host: "127.0.0.1"}
	s.CAPool.AddCert(ca)
	s.tls = &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	s.Addr = ln.Addr().String()
	s.Port = ln.Addr().(*net.TCPAddr).Port
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(s.Close)
	return s
}

// Close stops the server.
func (s *Server) Close() {
	_ = s.ln.Close()
	s.wg.Wait()
}

// Received returns the messages accepted so far.
func (s *Server) Received() []Received {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Received(nil), s.received...)
}

// Sessions is how many connections the server took.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.sessions++
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.session(c)
		}()
	}
}

type session struct {
	s     *Server
	conn  net.Conn
	r     *bufio.Reader
	w     *bufio.Writer
	tls   bool
	user  string
	from  string
	to    []string
	hello bool
}

func (x *session) reply(code int, text string) {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		fmt.Fprintf(x.w, "%d%s%s\r\n", code, sep, l)
	}
	_ = x.w.Flush()
}

func (x *session) line() (string, error) {
	l, err := x.r.ReadString('\n')
	return strings.TrimRight(l, "\r\n"), err
}

func (s *Server) session(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	x := &session{s: s, conn: c}
	if s.opts.Mode == Implicit {
		tc := tls.Server(c, s.tls)
		if err := tc.Handshake(); err != nil {
			return
		}
		x.conn, x.tls = tc, true
	}
	x.r, x.w = bufio.NewReader(x.conn), bufio.NewWriter(x.conn)
	x.reply(220, "smtptest ready")
	for {
		l, err := x.line()
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(l, " ")
		switch strings.ToUpper(verb) {
		case "EHLO", "HELO":
			x.hello = true
			ext := []string{"smtptest", "8BITMIME"}
			if s.opts.Mode == STARTTLS && !x.tls {
				ext = append(ext, "STARTTLS")
			}
			if s.opts.Username != "" && x.tls {
				ext = append(ext, "AUTH "+s.opts.Mechanisms)
			}
			x.reply(250, strings.Join(ext, "\n"))
		case "STARTTLS":
			if s.opts.Mode != STARTTLS || x.tls {
				x.reply(502, "5.5.1 not offered")
				continue
			}
			x.reply(220, "2.0.0 go ahead")
			tc := tls.Server(x.conn, s.tls)
			if err := tc.Handshake(); err != nil {
				return
			}
			x.conn, x.tls, x.hello = tc, true, false
			x.r, x.w = bufio.NewReader(tc), bufio.NewWriter(tc)
		case "AUTH":
			x.auth(arg)
		case "MAIL":
			switch {
			case !x.tls:
				x.reply(530, "5.7.0 must issue a STARTTLS command first")
			case s.opts.Username != "" && x.user == "":
				x.reply(530, "5.7.0 authentication required")
			default:
				x.from, x.to = strings.TrimSuffix(strings.TrimPrefix(strings.Fields(arg)[0], "FROM:<"), ">"), nil
				x.reply(250, "2.1.0 ok")
			}
		case "RCPT":
			addr := strings.TrimSuffix(strings.TrimPrefix(arg, "TO:<"), ">")
			code, text := 250, "2.1.5 ok"
			if s.opts.Rcpt != nil {
				code, text = s.opts.Rcpt(addr)
			}
			if code/100 == 2 {
				x.to = append(x.to, addr)
			}
			x.reply(code, text)
		case "DATA":
			if len(x.to) == 0 {
				x.reply(554, "5.5.1 no valid recipients")
				continue
			}
			x.reply(354, "end with <CRLF>.<CRLF>")
			var b strings.Builder
			for {
				l, err := x.line()
				if err != nil {
					return
				}
				if l == "." {
					break
				}
				b.WriteString(strings.TrimPrefix(l, ".") + "\r\n")
			}
			msg := []byte(b.String())
			code, text := 250, "2.0.0 ok: queued as TEST"
			if s.opts.Data != nil {
				code, text = s.opts.Data(msg)
			}
			if code/100 == 2 {
				s.mu.Lock()
				s.received = append(s.received, Received{From: x.from, To: x.to, Data: msg, TLS: x.tls, Auth: x.user})
				s.mu.Unlock()
			}
			x.reply(code, text)
		case "RSET":
			x.from, x.to = "", nil
			x.reply(250, "2.0.0 ok")
		case "NOOP":
			x.reply(250, "2.0.0 ok")
		case "QUIT":
			x.reply(221, "2.0.0 bye")
			return
		default:
			x.reply(502, "5.5.2 unknown command")
		}
	}
}

func (x *session) auth(arg string) {
	o := x.s.opts
	if o.Username == "" || !x.tls {
		x.reply(503, "5.5.1 AUTH not offered")
		return
	}
	mech, initial, _ := strings.Cut(arg, " ")
	var user, pass string
	switch strings.ToUpper(mech) {
	case "PLAIN":
		if initial == "" {
			x.reply(334, "")
			initial, _ = x.line()
		}
		b, err := base64.StdEncoding.DecodeString(initial)
		parts := strings.Split(string(b), "\x00")
		if err != nil || len(parts) != 3 {
			x.reply(501, "5.5.2 bad PLAIN")
			return
		}
		user, pass = parts[1], parts[2]
	case "LOGIN":
		x.reply(334, base64.StdEncoding.EncodeToString([]byte("Username:")))
		u, _ := x.line()
		x.reply(334, base64.StdEncoding.EncodeToString([]byte("Password:")))
		p, _ := x.line()
		ub, _ := base64.StdEncoding.DecodeString(u)
		pb, _ := base64.StdEncoding.DecodeString(p)
		user, pass = string(ub), string(pb)
	default:
		x.reply(504, "5.5.4 mechanism not offered")
		return
	}
	if user != o.Username || pass != o.Password {
		x.reply(535, "5.7.8 authentication credentials invalid")
		return
	}
	x.user = user
	x.reply(235, "2.7.0 authenticated")
}

func newCA(t testing.TB, name string) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func newLeaf(t testing.TB, ca *x509.Certificate, caKey *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
