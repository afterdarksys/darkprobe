// Package tlstest exercises verified TLS handshakes over in-memory connections.
package tlstest

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// Handshake returns both peers' results without listening on a network socket.
func Handshake(t *testing.T, serverConfig, clientConfig *tls.Config) (error, error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- tls.Server(a, serverConfig).HandshakeContext(ctx) }()
	clientErr := tls.Client(b, clientConfig).HandshakeContext(ctx)
	// A TLS 1.3 client can finish before the server rejects its certificate.
	// Close the transport so a pending server alert cannot block on net.Pipe.
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	return <-done, clientErr
}
