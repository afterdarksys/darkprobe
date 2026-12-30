package main

import (
	"context"
	"encoding/json"
	pb "github.com/straticus1/ads-darkapi-io/darkprobe/proto"
	"github.com/straticus1/ads-darkapi-io/darkprobe/scanner"
	"net"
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
	sign := func(key string, expiry time.Time) string {
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"exp": expiry.Unix()}).SignedString([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	valid := sign(secret, time.Now().Add(time.Hour))
	noExpiry, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{}).SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		values  []string
		allowed bool
	}{
		{"missing", nil, false}, {"malformed", []string{"Bearer garbage"}, false},
		{"wrong signature", []string{"Bearer " + sign("wrong", time.Now().Add(time.Hour))}, false},
		{"no expiration", []string{"Bearer " + noExpiry}, false},
		{"expired", []string{"Bearer " + sign(secret, time.Now().Add(-time.Hour))}, false},
		{"valid", []string{"Bearer " + valid}, true}, {"no bearer", []string{valid}, false},
		{"duplicate", []string{"Bearer " + valid, "Bearer " + valid}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := metadata.NewIncomingContext(context.Background(), metadata.MD{"authorization": tc.values})
			called := false
			_, err := jwtInterceptor(secret)(ctx, nil, &grpc.UnaryServerInfo{}, func(context.Context, interface{}) (interface{}, error) { called = true; return nil, nil })
			if called != tc.allowed || (!tc.allowed && status.Code(err) != codes.Unauthenticated) || (tc.allowed && err != nil) {
				t.Fatalf("unary called=%v err=%v", called, err)
			}
			called = false
			err = jwtStreamInterceptor(secret)(nil, testStream{ctx: ctx}, &grpc.StreamServerInfo{}, func(interface{}, grpc.ServerStream) error { called = true; return nil })
			if called != tc.allowed || (!tc.allowed && status.Code(err) != codes.Unauthenticated) || (tc.allowed && err != nil) {
				t.Fatalf("stream called=%v err=%v", called, err)
			}
		})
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
