package app

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/Warewave-Technology/olympos/internal/ingest"
	"github.com/Warewave-Technology/olympos/internal/metrics"
)

// ingestServer is the S3 endpoint of native ClickHouse backups. The handler
// ends a failed or revoked stream by panicking with http.ErrAbortHandler so
// the client sees a broken transfer, never a truncated success: nothing may
// wrap it in a recover. The server sets no read or write timeout on a body
// (a part takes as long as ClickHouse needs; the sessions bound a run), but
// bounds the header read and drops idle connections. It speaks HTTP/1.1
// only, as ClickHouse does. Before it serves, the spill files a crash left
// behind are removed.
//
// With an http ingest.url it serves plain HTTP (lab use, inside a trusted
// network). The returned certFile (nil for the internal-CA certificate) is
// reloaded on SIGHUP, and unregister takes the endpoint's metrics off /metrics.
func (d *Deps) ingestServer() (srv *http.Server, cf *certFile, unregister func(), err error) {
	var tlsCfg *tls.Config // nil: an http ingest.url serves plain HTTP
	if d.Cfg.IngestTLS() {
		if tlsCfg, cf, err = d.ingestTLS(); err != nil {
			return nil, nil, nil, err
		}
	}
	m := ingest.NewMetrics()
	if err := metrics.Registry.Register(m); err != nil {
		return nil, nil, nil, err
	}
	if n, err := ingest.RemoveSpillFiles(d.Cfg.Ingest.SpillDir); err != nil {
		d.Log.Warn("ingest: could not remove old spill files", "dir", d.Cfg.Ingest.SpillDir, "err", err)
	} else if n > 0 {
		d.Log.Info("ingest: removed spill files a previous process left", "dir", d.Cfg.Ingest.SpillDir, "files", n)
	}
	h := ingest.NewHandler(d.Ingest, d.Log.With("component", "ingest"), m, ingest.WithSpillDir(d.Cfg.Ingest.SpillDir))
	srv = &http.Server{Addr: d.Cfg.Listen.Ingest, Handler: h, TLSConfig: tlsCfg,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
		// An empty, non-nil map turns HTTP/2 off.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	return srv, cf, func() { metrics.Registry.Unregister(m) }, nil
}

// ingestTLS is the ingest endpoint's TLS config: the certificate files when
// set (reloaded on SIGHUP), else a certificate of the internal CA for the
// host of ingest.url. Clients (ClickHouse) authenticate with SigV4, not a
// client certificate.
func (d *Deps) ingestTLS() (*tls.Config, *certFile, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if d.Cfg.Ingest.TLSCertFile != "" {
		cf, err := loadCertFile(d.Cfg.Ingest.TLSCertFile, d.Cfg.Ingest.TLSKeyFile)
		if err != nil {
			return nil, nil, err
		}
		c.GetCertificate = cf.get
		return c, cf, nil
	}
	get, err := d.internalServerCert("ingest", []string{d.Cfg.IngestHost()}, certValidity)
	if err != nil {
		return nil, nil, err
	}
	c.GetCertificate = get
	return c, nil, nil
}

// certValidity is the validity of the server certificates the internal CA
// issues for the gateway and the ingest endpoint.
const certValidity = 90 * 24 * time.Hour

// renewBefore is how long before expiry such a certificate is re-issued.
const renewBefore = 30 * 24 * time.Hour

// internalServerCert issues a certificate of the internal CA for hosts, valid
// for validity, and re-issues it when it has less than renewBefore left (a
// systemd service can run longer than that). what names the listener in the
// log.
func (d *Deps) internalServerCert(what string, hosts []string, validity time.Duration) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	var mu sync.Mutex
	var cur *tls.Certificate
	issue := func() error {
		der, key, err := d.CA.IssueServerCert(hosts, validity)
		if err != nil {
			return err
		}
		leaf, _ := x509.ParseCertificate(der)
		cur = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
		d.Log.Info("issued "+what+" certificate from internal CA", "hosts", hosts, "not_after", leaf.NotAfter)
		return nil
	}
	if err := issue(); err != nil {
		return nil, err
	}
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if time.Until(cur.Leaf.NotAfter) < renewBefore {
			if err := issue(); err != nil {
				d.Log.Error("renew "+what+" certificate", "err", err)
			}
		}
		return cur, nil
	}, nil
}

// restoreTestIngestCA is the CA a restore test's ClickHouse trusts for the
// ingest endpoint, as the agent install has ClickHouse trust it
// (docs/install.md › ClickHouse trusts the endpoint): the internal CA,
// which issues the endpoint's certificate by default. With
// ingest.tlsCertFile, the certificates the file holds after the leaf (its
// issuers), or the leaf itself when it is self-signed; none when the file
// holds only a leaf from a CA the server image trusts already. Nil for a
// plain-HTTP endpoint or one that is off. It is read once, at start.
func (d *Deps) restoreTestIngestCA() ([]byte, error) {
	if !d.Cfg.IngestEnabled() || !d.Cfg.IngestTLS() {
		return nil, nil
	}
	if d.Cfg.Ingest.TLSCertFile == "" {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d.CA.Cert.Raw}), nil
	}
	b, err := os.ReadFile(d.Cfg.Ingest.TLSCertFile)
	if err != nil {
		return nil, err
	}
	var leaf *x509.Certificate
	var issuers []byte
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if leaf == nil {
			if leaf, err = x509.ParseCertificate(block.Bytes); err != nil {
				return nil, fmt.Errorf("ingest.tlsCertFile: %w", err)
			}
			continue
		}
		issuers = append(issuers, pem.EncodeToMemory(block)...)
	}
	switch {
	case leaf == nil:
		return nil, errors.New("ingest.tlsCertFile holds no certificate")
	case len(issuers) > 0:
		return issuers, nil
	case bytes.Equal(leaf.RawIssuer, leaf.RawSubject) && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil:
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), nil
	}
	return nil, nil
}
