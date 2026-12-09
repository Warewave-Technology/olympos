package runner

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func startRelay(t *testing.T, dir string, dbPort, ingestPort int) (cancel func(), done chan error) {
	t.Helper()
	ctx, c := context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- Relay(ctx, dir, dbPort, ingestPort) }()
	t.Cleanup(c)
	return c, done
}

func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met within 5s")
}

func echoServer(t *testing.T) int {
	t.Helper()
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
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestRelayDB(t *testing.T) {
	dir := t.TempDir()
	port := echoServer(t)
	startRelay(t, dir, port, 0)
	sock := filepath.Join(dir, "db.sock")
	eventually(t, func() bool { _, err := os.Stat(sock); return err == nil })
	if fi, _ := os.Stat(sock); fi.Mode().Perm() != 0o666 {
		t.Fatalf("db.sock mode = %v, want 0666", fi.Mode().Perm())
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	// Half-close: the echo server sees EOF and closes; we see EOF.
	c.(*net.UnixConn).CloseWrite()
	if _, err := c.Read(buf); err != io.EOF {
		t.Fatalf("after close, read err = %v, want EOF", err)
	}
}

func TestRelayBackendClose(t *testing.T) {
	dir := t.TempDir()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			c.Close()
		}
	}()
	startRelay(t, dir, l.Addr().(*net.TCPAddr).Port, 0)
	sock := filepath.Join(dir, "db.sock")
	eventually(t, func() bool { _, err := os.Stat(sock); return err == nil })
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read err = %v, want EOF", err)
	}
}

func TestRelayDBDownIsRetriable(t *testing.T) {
	dir := t.TempDir()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close() // nothing listens yet
	startRelay(t, dir, port, 0)
	sock := filepath.Join(dir, "db.sock")
	eventually(t, func() bool { _, err := os.Stat(sock); return err == nil })
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected the connection to be closed")
	}
	c.Close()
}

func TestRelayIngest(t *testing.T) {
	dir := t.TempDir()
	ing, err := net.Listen("unix", filepath.Join(dir, "ingest.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ing.Close()
	go func() {
		for {
			c, err := ing.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	free, _ := net.Listen("tcp", "127.0.0.1:0")
	ingestPort := free.Addr().(*net.TCPAddr).Port
	free.Close()
	startRelay(t, dir, echoServer(t), ingestPort)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ingestPort))
	var c net.Conn
	eventually(t, func() bool { c, err = net.Dial("tcp", addr); return err == nil })
	defer c.Close()
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

func TestRelayStopsOnCancel(t *testing.T) {
	dir := t.TempDir()
	cancel, done := startRelay(t, dir, echoServer(t), 0)
	sock := filepath.Join(dir, "db.sock")
	eventually(t, func() bool { _, err := os.Stat(sock); return err == nil })
	c, _ := net.Dial("unix", sock)
	defer c.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Relay = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Relay did not stop")
	}
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Fatalf("db.sock still there: %v", err)
	}
}

func TestRelayReplacesStaleSocket(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "db.sock")
	os.WriteFile(sock, nil, 0o600)
	startRelay(t, dir, echoServer(t), 0)
	eventually(t, func() bool {
		c, err := net.Dial("unix", sock)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
}
