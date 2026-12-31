package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/straticus1/ads-darkapi-io/darkprobe/internal/tlstest"
	"github.com/straticus1/ads-darkapi-io/darkprobe/pkg/certs"
	pb "github.com/straticus1/ads-darkapi-io/darkprobe/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

func TestParsePorts(t *testing.T) {
	ports, err := parsePorts("443, 80, 22-24,23")
	if err != nil || !reflect.DeepEqual(ports, []int{22, 23, 24, 80, 443}) {
		t.Fatalf("ports=%v err=%v", ports, err)
	}
	for _, input := range []string{"bad", "80,bad", "0", "65536", "90-80", "1-2-3", "80,", " ", "-1", "1-65536"} {
		if _, err := parsePorts(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

type remoteTestServer struct {
	pb.UnimplementedDarkProbeServiceServer
}

func (remoteTestServer) Discover(ctx context.Context, req *pb.DiscoverRequest) (*pb.DiscoverResponse, error) {
	return &pb.DiscoverResponse{Hosts: []*pb.HostInfo{{Ip: "127.0.0.1", OpenPorts: []string{"443"}, Hostname: "test-host"}}}, nil
}

func TestRemoteClientMTLS(t *testing.T) {
	dir := t.TempDir()
	if err := certs.GenerateMTLSCerts(dir); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("invalid CA")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert})), grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		md, _ := metadata.FromIncomingContext(ctx)
		if !reflect.DeepEqual(md.Get("authorization"), []string{"Bearer integration-test"}) {
			t.Error("missing JWT metadata")
		}
		return handler(ctx, req)
	}))
	pb.RegisterDarkProbeServiceServer(server, remoteTestServer{})
	go server.Serve(listener)
	defer server.Stop()
	oldAddr, oldCA, oldCert, oldKey, oldJWT := daemonAddr, tlsCertFile, clientCertFile, clientKeyFile, jwtFile
	defer func() {
		daemonAddr, tlsCertFile, clientCertFile, clientKeyFile, jwtFile = oldAddr, oldCA, oldCert, oldKey, oldJWT
	}()
	daemonAddr = net.JoinHostPort("localhost", fmtPort(listener))
	tlsCertFile, clientCertFile, clientKeyFile, jwtFile = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key"), filepath.Join(dir, "token.json")
	if err := os.WriteFile(jwtFile, []byte(`{"token":"integration-test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, client, remoteCtx, err := getRemoteClient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	resp, err := client.Discover(remoteCtx, &pb.DiscoverRequest{Subnet: "127.0.0.1/32"})
	if err != nil || len(resp.GetHosts()) != 1 {
		t.Fatalf("response=%v err=%v", resp, err)
	}
	cancel()
	if remoteCtx.Err() != context.Canceled {
		t.Fatal("remote context does not inherit cancellation")
	}
}

func fmtPort(listener net.Listener) string {
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	return port
}

func TestReadScan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.json")
	for _, input := range []string{"null", "{}", "[] {}", "[] garbage", `[{"ip":"127.0.0.1","hostnames":[]}]`, `[null]`} {
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		hosts, err := readScan(path)
		// A null host decodes to a zero-value struct and is rejected by comparison.
		if input == "[null]" {
			if len(hosts) != 1 || hosts[0].IP != "" {
				t.Fatal("unexpected null decoding")
			}
			continue
		}
		if err == nil {
			t.Errorf("accepted %s", input)
		}
	}
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	if hosts, err := readScan(path); err != nil || hosts == nil {
		t.Fatalf("hosts=%v err=%v", hosts, err)
	}
}

func TestOutputFailure(t *testing.T) {
	old := outputFile
	defer func() { outputFile = old }()
	outputFile = filepath.Join(t.TempDir(), "missing", "scan.json")
	if err := writeOutput([]int{1}); err == nil {
		t.Fatal("expected write failure")
	}
}

func TestClientRejectsTLS12Server(t *testing.T) {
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
	clientConfig := clientTLSConfig(load("client"), pool)
	clientConfig.ServerName = "localhost"
	serverConfig := &tls.Config{Certificates: []tls.Certificate{load("server")}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	serverErr, clientErr := tlstest.Handshake(t, serverConfig, clientConfig)
	if serverErr == nil || clientErr == nil || !strings.Contains(serverErr.Error(), "versions") {
		t.Fatalf("expected version rejection: server=%v client=%v", serverErr, clientErr)
	}
	serverConfig.MinVersion, serverConfig.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	if serverErr, clientErr := tlstest.Handshake(t, serverConfig, clientConfig); serverErr != nil || clientErr != nil {
		t.Fatalf("TLS 1.3 mTLS failed: server=%v client=%v", serverErr, clientErr)
	}
}
