package main

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/straticus1/ads-darkapi-io/darkprobe/internal/tlstest"
	"github.com/straticus1/ads-darkapi-io/darkprobe/pkg/certs"
)

func TestDaemonRejectsTLS12Client(t *testing.T) {
	dir := t.TempDir()
	if err := certs.GenerateMTLSCerts(dir); err != nil {
		t.Fatal(err)
	}
	load := func(name string) tls.Certificate {
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key"))
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("invalid CA")
	}
	serverConfig := serverTLSConfig(load("server"), pool)
	clientConfig := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{load("client")}, ServerName: "localhost", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	serverErr, clientErr := tlstest.Handshake(t, serverConfig, clientConfig)
	if serverErr == nil || clientErr == nil || !strings.Contains(serverErr.Error(), "versions") {
		t.Fatalf("expected protocol version rejection: server=%v client=%v", serverErr, clientErr)
	}
	clientConfig.MinVersion, clientConfig.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	if serverErr, clientErr := tlstest.Handshake(t, serverConfig, clientConfig); serverErr != nil || clientErr != nil {
		t.Fatalf("TLS 1.3 mTLS failed: server=%v client=%v", serverErr, clientErr)
	}
	clientConfig.Certificates = nil
	if serverErr, _ := tlstest.Handshake(t, serverConfig, clientConfig); serverErr == nil || !strings.Contains(serverErr.Error(), "certificate") {
		t.Fatalf("expected missing client certificate rejection, got %v", serverErr)
	}
}
