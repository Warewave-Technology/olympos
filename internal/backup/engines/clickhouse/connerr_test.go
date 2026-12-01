package clickhouse

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/ClickHouse/ch-go"
	"github.com/ClickHouse/ch-go/proto"

	"github.com/Warewave-Technology/olympos/internal/backup"
	"github.com/Warewave-Technology/olympos/internal/targettls"
)

func TestConnErrKind(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{targettls.ErrNoRoots, backup.ConnErrTLS},
		{fmt.Errorf("clickhouse: connect: %w", &ch.Exception{Code: proto.ErrAuthenticationFailed}), backup.ConnErrAuth},
		{&ch.Exception{Code: proto.ErrUnknownUser}, backup.ConnErrAuth},
		{&ch.Exception{Code: proto.ErrUnknownTable}, ""},
		{errors.New("dial: connection refused"), ""},
	} {
		if got := connErrKind(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

// With no CA trusted for targets, a port without TLS says so (the transfer
// mode is the fix), and a port with TLS says the CA is missing; no
// credential is read in either case.
func TestNoRootsSaysWhetherThePortHasTLS(t *testing.T) {
	if err := targettls.Configure("", false); err != nil {
		t.Fatal(err)
	}
	_, certPEM, keyPEM := testCerts(t)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	listen := func(tlsOn bool) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				if tlsOn {
					go func() { _ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake(); c.Close() }()
				} else {
					// A plaintext answer, as a native or HTTP port gives a ClientHello.
					go func() { _, _ = c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n")); c.Close() }()
				}
			}
		}()
		return l.Addr().String()
	}
	for _, c := range []struct {
		tlsOn bool
		want  error
	}{{false, ErrNoTLS}, {true, targettls.ErrNoRoots}} {
		addr := listen(c.tlsOn)
		ec := backup.EngineContext{UseTLS: true, TLSServerName: "ch.example",
			Dial: func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) },
			Credential: func(context.Context) (backup.Credential, error) {
				t.Fatal("a credential was read")
				return backup.Credential{}, nil
			}}
		if _, err := connect(context.Background(), ec, Options{}); !errors.Is(err, c.want) {
			t.Errorf("TLS on the port %v: %v, want %v", c.tlsOn, err, c.want)
		}
	}
}
