package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	pb "github.com/straticus1/ads-darkapi-io/darkprobe/proto"
	"github.com/straticus1/ads-darkapi-io/darkprobe/scanner"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type testStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s testStream) Context() context.Context { return s.ctx }

func TestJWTProtectsUnaryAndStreaming(t *testing.T) {
	secret := "test-secret"
	issuer := "lab-issuer"
	sign := func(method jwt.SigningMethod, key any, claims jwt.MapClaims) string {
		token, err := jwt.NewWithClaims(method, claims).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	claims := func() jwt.MapClaims {
		return jwt.MapClaims{"aud": "darkprobed", "iss": issuer, "exp": time.Now().Add(time.Hour).Unix()}
	}
	valid := sign(jwt.SigningMethodHS256, []byte(secret), claims())
	changed := func(field string, value any) string {
		c := claims()
		if value == nil {
			delete(c, field)
		} else {
			c[field] = value
		}
		return sign(jwt.SigningMethodHS256, []byte(secret), c)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(valid, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"aud":"darkprobed","iss":"lab-issuer","exp":4102444800}`))
	tampered := strings.Join(parts, ".")
	for _, tc := range []struct {
		name    string
		values  []string
		allowed bool
	}{
		{"missing", nil, false}, {"malformed", []string{"Bearer garbage"}, false},
		{"wrong signature", []string{"Bearer " + sign(jwt.SigningMethodHS256, []byte("wrong"), claims())}, false},
		{"no expiration", []string{"Bearer " + changed("exp", nil)}, false},
		{"expired", []string{"Bearer " + changed("exp", time.Now().Add(-time.Hour).Unix())}, false},
		{"wrong audience", []string{"Bearer " + changed("aud", "other-service")}, false},
		{"missing audience", []string{"Bearer " + changed("aud", nil)}, false},
		{"wrong issuer", []string{"Bearer " + changed("iss", "other-issuer")}, false},
		{"missing issuer", []string{"Bearer " + changed("iss", nil)}, false},
		{"wrong algorithm", []string{"Bearer " + sign(jwt.SigningMethodEdDSA, privateKey, claims())}, false},
		{"none algorithm", []string{"Bearer " + sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, claims())}, false},
		{"tampered", []string{"Bearer " + tampered}, false},
		{"valid", []string{"Bearer " + valid}, true}, {"no bearer", []string{valid}, false},
		{"duplicate", []string{"Bearer " + valid, "Bearer " + valid}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := metadata.NewIncomingContext(context.Background(), metadata.MD{"authorization": tc.values})
			called := false
			_, err := jwtInterceptor(secret, issuer)(ctx, nil, &grpc.UnaryServerInfo{}, func(context.Context, interface{}) (interface{}, error) { called = true; return nil, nil })
			if called != tc.allowed || (!tc.allowed && status.Code(err) != codes.Unauthenticated) || (tc.allowed && err != nil) {
				t.Fatalf("unary called=%v err=%v", called, err)
			}
			called = false
			err = jwtStreamInterceptor(secret, issuer)(nil, testStream{ctx: ctx}, &grpc.StreamServerInfo{}, func(interface{}, grpc.ServerStream) error { called = true; return nil })
			if called != tc.allowed || (!tc.allowed && status.Code(err) != codes.Unauthenticated) || (tc.allowed && err != nil) {
				t.Fatalf("stream called=%v err=%v", called, err)
			}
		})
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+changed("iss", nil)))
	if err := authenticate(ctx, secret, ""); err != nil {
		t.Fatalf("issuer should be optional when unconfigured: %v", err)
	}
	if err := authenticate(ctx, "", ""); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("empty secret accepted: %v", err)
	}
}

func TestDiscoverRPCPreservesOptionsAndSnapshot(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	resp, err := (&server{}).Discover(context.Background(), &pb.DiscoverRequest{Subnet: "127.0.0.1/32", Concurrency: 1, Ports: []int32{int32(port)}, TimeoutNs: int64(100 * time.Millisecond), SkipDns: true, Vantage: "rpc-lab"})
	if err != nil {
		t.Fatal(err)
	}
	var snapshot scanner.Snapshot
	if err := json.Unmarshal([]byte(resp.SnapshotJson), &snapshot); err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(resp.Hosts) != 1 || snapshot.Scope.Concurrency != 1 || snapshot.Scope.Timeout != 100*time.Millisecond || snapshot.Scope.Vantage != "rpc-lab" || !snapshot.Scope.SkipDNS || snapshot.Scope.Ports[0] != port {
		t.Fatalf("snapshot=%+v", snapshot)
	}
}
func TestTopologyRPCsReturnCapturedObservations(t *testing.T) {
	called := 0
	s := &server{captureFn: func(ctx context.Context, req *pb.SniffRequest) (scanner.Snapshot, error) {
		called++
		if req.Interface != "test0" || req.Duration != "1s" {
			t.Errorf("request=%+v", req)
		}
		return scanner.Snapshot{Capture: &scanner.CaptureReport{Neighbors: []scanner.NeighborInfo{{Protocol: "LLDP", ChassisID: "switch", PortID: "1"}}, RIP: []scanner.RIPInfo{{Source: "192.0.2.1", Metric: 2}}, BGP: []scanner.BGPInfo{{Asn: 64512, NeighborIp: "192.0.2.2"}}, OSPF: []scanner.OSPFInfo{{RouterId: "192.0.2.3", AreaId: "0.0.0.0"}}}}, nil
	}}
	neighbors, err := s.GetNeighbors(context.Background(), &pb.GetNeighborsRequest{Interface: "test0", Duration: "1s"})
	if err != nil || len(neighbors.Neighbors) != 1 || neighbors.Neighbors[0].Protocol != pb.NeighborInfo_LLDP {
		t.Fatalf("neighbors=%v err=%v", neighbors, err)
	}
	rip, err := s.GetRIPInfo(context.Background(), &pb.GetRIPInfoRequest{Interface: "test0", Duration: "1s"})
	if err != nil || rip.RipInfos[0].Metric != 2 {
		t.Fatalf("rip=%v err=%v", rip, err)
	}
	bgp, err := s.GetBGPInfo(context.Background(), &pb.GetBGPInfoRequest{Interface: "test0", Duration: "1s"})
	if err != nil || bgp.BgpInfos[0].Asn != 64512 {
		t.Fatalf("bgp=%v err=%v", bgp, err)
	}
	ospf, err := s.GetOSPFInfo(context.Background(), &pb.GetOSPFInfoRequest{Interface: "test0", Duration: "1s"})
	if err != nil || ospf.OspfInfos[0].RouterId != "192.0.2.3" {
		t.Fatalf("ospf=%v err=%v", ospf, err)
	}
	if called != 4 {
		t.Fatalf("captures=%d", called)
	}
}
func TestCanceledCaptureRPC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := (&server{}).Capture(ctx, &pb.SniffRequest{Interface: "test0", Duration: "1s"})
	if status.Code(err) != codes.Canceled {
		t.Fatalf("expected canceled, got %v", err)
	}
}
