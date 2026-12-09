package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// Relay runs inside the restore container's network namespace, which has
// only loopback. It listens on <socketDir>/db.sock and pipes each connection
// to the database on 127.0.0.1:<dbPort>. With ingestPort > 0 it also listens
// on 127.0.0.1:<ingestPort> and pipes each connection to
// <socketDir>/ingest.sock, which the runner serves.
//
// Both targets are dialed per connection, so the database may start after the
// relay; a failed dial closes that client connection and the client retries.
// db.sock is created with mode 0666: the run directory is the access
// boundary. Relay returns nil once ctx is done and db.sock is removed.
func Relay(ctx context.Context, socketDir string, dbPort int, ingestPort int) error {
	if dbPort <= 0 || dbPort > 65535 {
		return fmt.Errorf("relay: invalid database port %d", dbPort)
	}
	dbSock := filepath.Join(socketDir, "db.sock")
	if err := os.Remove(dbSock); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("relay: remove stale socket: %w", err)
	}
	dbL, err := net.Listen("unix", dbSock)
	if err != nil {
		return fmt.Errorf("relay: listen on %s: %w", dbSock, err)
	}
	defer os.Remove(dbSock)
	if err := os.Chmod(dbSock, 0o666); err != nil {
		dbL.Close()
		return fmt.Errorf("relay: chmod %s: %w", dbSock, err)
	}
	listeners := []net.Listener{dbL}
	dbAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(dbPort))
	targets := []func() (net.Conn, error){func() (net.Conn, error) { return dialRelay(ctx, "tcp", dbAddr) }}
	if ingestPort > 0 {
		ingL, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(ingestPort)))
		if err != nil {
			dbL.Close()
			return fmt.Errorf("relay: listen on ingest port %d: %w", ingestPort, err)
		}
		listeners = append(listeners, ingL)
		ingSock := filepath.Join(socketDir, "ingest.sock")
		targets = append(targets, func() (net.Conn, error) { return dialRelay(ctx, "unix", ingSock) })
	}

	var wg sync.WaitGroup
	for i, l := range listeners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveRelay(ctx, l, targets[i])
		}()
	}
	<-ctx.Done()
	for _, l := range listeners {
		l.Close()
	}
	wg.Wait()
	return nil
}

func dialRelay(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// serveRelay accepts on l until it is closed and pipes each connection to
// the target. It returns after every piped connection has ended.
func serveRelay(ctx context.Context, l net.Listener, target func() (net.Conn, error)) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// A transient accept error (for example EMFILE): back off.
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			t, err := target()
			if err != nil {
				c.Close()
				return
			}
			pipe(ctx, c, t)
		}()
	}
}

// pipe copies both ways. When one direction ends it half-closes the other
// side, and it closes both when both are done or ctx ends.
func pipe(ctx context.Context, a, b net.Conn) {
	stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
	defer stop()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); copyHalf(b, a) }()
	go func() { defer wg.Done(); copyHalf(a, b) }()
	wg.Wait()
	a.Close()
	b.Close()
}

// copyHalf copies src to dst, then close-writes dst.
func copyHalf(dst, src net.Conn) {
	_, _ = io.Copy(dst, src)
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		dst.Close()
	}
}
