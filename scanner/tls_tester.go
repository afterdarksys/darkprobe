package scanner

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"time"
)

type CertificateInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	DNSNames  []string  `json:"dns_names"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	SHA256    string    `json:"sha256"`
}

type TLSResult struct {
	Domain            string            `json:"domain"`
	IP                string            `json:"ip"`
	Port              int               `json:"port"`
	ObservedAt        time.Time         `json:"observed_at"`
	Version           string            `json:"version"`
	Cipher            string            `json:"cipher"`
	Error             string            `json:"error,omitempty"`
	Verified          bool              `json:"verified"`
	VerificationError string            `json:"verification_error,omitempty"`
	Certificates      []CertificateInfo `json:"certificates"`
}

func InspectTLS(ctx context.Context, domain string, port int) (TLSResult, error) {
	return InspectTLSAddress(ctx, domain, domain, port)
}

func InspectTLSAddress(ctx context.Context, address, domain string, port int) (TLSResult, error) {
	result := TLSResult{Domain: domain, IP: address, Port: port, ObservedAt: time.Now().UTC(), Certificates: []CertificateInfo{}}
	if domain == "" || port < 1 || port > 65535 {
		return result, fmt.Errorf("domain and port 1-65535 are required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(address, strconv.Itoa(port)))
	if err != nil {
		return result, err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	// Inspection intentionally receives untrusted chains; verification below is explicit.
	conn := tls.Client(raw, &tls.Config{ServerName: domain, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	if err = conn.HandshakeContext(ctx); err != nil {
		return result, fmt.Errorf("TLS handshake: %w", err)
	}
	state := conn.ConnectionState()
	result.Version = tls.VersionName(state.Version)
	result.Cipher = tls.CipherSuiteName(state.CipherSuite)
	result.IP, _, _ = net.SplitHostPort(raw.RemoteAddr().String())
	if len(state.PeerCertificates) == 0 {
		return result, fmt.Errorf("peer sent no certificates")
	}
	intermediates := x509.NewCertPool()
	for i, c := range state.PeerCertificates {
		fingerprint := sha256.Sum256(c.Raw)
		result.Certificates = append(result.Certificates, CertificateInfo{Subject: c.Subject.String(), Issuer: c.Issuer.String(), DNSNames: append([]string{}, c.DNSNames...), NotBefore: c.NotBefore, NotAfter: c.NotAfter, SHA256: hex.EncodeToString(fingerprint[:])})
		if i > 0 {
			intermediates.AddCert(c)
		}
	}
	_, err = state.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: domain, Intermediates: intermediates})
	result.Verified = err == nil
	if err != nil {
		result.VerificationError = err.Error()
	}
	return result, nil
}

// DebugTLS is retained for Go callers; the CLI uses structured InspectTLS results.
func DebugTLS(domain string, port int) error {
	_, err := InspectTLS(context.Background(), domain, port)
	return err
}
