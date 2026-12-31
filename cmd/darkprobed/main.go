// Threats: mTLS and audience-bound JWTs reject unauthorized RPC admission and
// TLS downgrades; they do not protect a compromised client or signing secret.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io/ioutil"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/straticus1/ads-darkapi-io/darkprobe/internal/privatefile"
	pb "github.com/straticus1/ads-darkapi-io/darkprobe/proto"
	"github.com/straticus1/ads-darkapi-io/darkprobe/scanner"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func authenticate(ctx context.Context, secret, issuer string) error {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("authorization")
	if secret == "" || len(vals) != 1 || !strings.HasPrefix(vals[0], "Bearer ") {
		return status.Error(codes.Unauthenticated, "missing or invalid authorization token")
	}
	options := []jwt.ParserOption{jwt.WithExpirationRequired(), jwt.WithAudience("darkprobed"), jwt.WithValidMethods([]string{"HS256", "HS384", "HS512"})}
	if issuer != "" {
		options = append(options, jwt.WithIssuer(issuer))
	}
	token, err := jwt.Parse(strings.TrimPrefix(vals[0], "Bearer "), func(t *jwt.Token) (interface{}, error) {
		return []byte(secret), nil
	}, options...)
	if err != nil || !token.Valid {
		return status.Error(codes.Unauthenticated, "invalid JWT token")
	}
	return nil
}

func jwtInterceptor(secret, issuer string) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		if err := authenticate(ctx, secret, issuer); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

func jwtStreamInterceptor(secret, issuer string) grpc.StreamServerInterceptor {
	return func(srv interface{}, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := authenticate(stream.Context(), secret, issuer); err != nil {
			return err
		}
		return handler(srv, stream)
	}
}

// server implements DarkProbeService.
type server struct {
	pb.UnimplementedDarkProbeServiceServer
	captureFn func(context.Context, *pb.SniffRequest) (scanner.Snapshot, error)
}

func (s *server) Discover(ctx context.Context, req *pb.DiscoverRequest) (*pb.DiscoverResponse, error) {
	opts := &scanner.DiscoverOptions{Concurrency: int(req.Concurrency), Timeout: time.Duration(req.TimeoutNs), SkipDNS: req.SkipDns}
	for _, p := range req.Ports {
		opts.Ports = append(opts.Ports, int(p))
	}
	for _, p := range req.TlsPorts {
		opts.TLSPorts = append(opts.TLSPorts, int(p))
	}
	vantage := req.Vantage
	if vantage == "" {
		vantage, _ = os.Hostname()
	}
	snapshot, err := scanner.TakeSnapshot(ctx, req.Subnet, vantage, opts)
	if err != nil {
		return nil, rpcError(err)
	}
	hosts := snapshot.Hosts

	data, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	resp := &pb.DiscoverResponse{SnapshotJson: string(data)}
	for _, h := range hosts {
		info := &pb.HostInfo{Ip: h.IP, Mac: h.MAC, Os: h.OS, Hostname: h.Hostname}
		for _, port := range h.OpenPorts {
			info.OpenPorts = append(info.OpenPorts, strconv.Itoa(port))
		}
		resp.Hosts = append(resp.Hosts, info)
	}
	return resp, nil
}

func (s *server) Sniff(req *pb.SniffRequest, stream pb.DarkProbeService_SniffServer) error {
	snapshot, err := s.captureSnapshot(stream.Context(), req)
	if err != nil {
		return rpcError(err)
	}
	hosts := snapshot.Capture.Hosts

	for _, h := range hosts {
		resp := &pb.SniffResponse{Ip: h.IP, Mac: h.MAC, Os: h.InferredOS, L7Protocols: h.L7Protocols, Hostnames: h.Hostnames}
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) TLSInspect(ctx context.Context, req *pb.TLSInspectRequest) (*pb.TLSInspectResponse, error) {
	result, err := scanner.InspectTLS(ctx, req.Domain, int(req.Port))
	if err != nil {
		return nil, rpcError(err)
	}
	data, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &pb.TLSInspectResponse{Result: string(data)}, nil
}

func rpcError(err error) error {
	if err == context.Canceled || err == context.DeadlineExceeded {
		return status.FromContextError(err).Err()
	}
	return status.Error(codes.InvalidArgument, err.Error())
}

func (s *server) captureSnapshot(ctx context.Context, req *pb.SniffRequest) (scanner.Snapshot, error) {
	if s.captureFn != nil {
		return s.captureFn(ctx, req)
	}
	return capture(ctx, req)
}

func capture(ctx context.Context, req *pb.SniffRequest) (scanner.Snapshot, error) {
	dur, err := time.ParseDuration(req.Duration)
	if err != nil {
		return scanner.Snapshot{}, err
	}
	ps := scanner.NewPassiveScanner(nil)
	if (req.WpaSsid == "") != (req.WpaPsk == "") {
		return scanner.Snapshot{}, fmt.Errorf("both WPA SSID and passphrase are required")
	}
	if req.WpaSsid != "" {
		if err := ps.EnableWPA2Decryption(req.WpaSsid, req.WpaPsk); err != nil {
			return scanner.Snapshot{}, err
		}
	}
	vantage, _ := os.Hostname()
	return ps.CaptureSnapshot(ctx, req.Interface, vantage, dur, req.MonitorMode)
}
func (s *server) Capture(ctx context.Context, req *pb.SniffRequest) (*pb.CaptureResponse, error) {
	snapshot, err := s.captureSnapshot(ctx, req)
	if err != nil {
		return nil, rpcError(err)
	}
	data, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	return &pb.CaptureResponse{SnapshotJson: string(data)}, nil
}
func (s *server) topologyCapture(ctx context.Context, iface, duration string) (*scanner.CaptureReport, error) {
	if duration == "" {
		duration = "30s"
	}
	snapshot, err := s.captureSnapshot(ctx, &pb.SniffRequest{Interface: iface, Duration: duration})
	if err != nil {
		return nil, rpcError(err)
	}
	return snapshot.Capture, nil
}
func (s *server) GetNeighbors(ctx context.Context, req *pb.GetNeighborsRequest) (*pb.GetNeighborsResponse, error) {
	r, err := s.topologyCapture(ctx, req.Interface, req.Duration)
	if err != nil {
		return nil, err
	}
	out := &pb.GetNeighborsResponse{}
	for _, n := range r.Neighbors {
		protocol := pb.NeighborInfo_CDP
		if n.Protocol == "LLDP" {
			protocol = pb.NeighborInfo_LLDP
		}
		out.Neighbors = append(out.Neighbors, &pb.NeighborInfo{ChassisId: n.ChassisID, PortId: n.PortID, SystemName: n.SystemName, ManagementIp: n.ManagementIP, Capabilities: n.Capabilities, Protocol: protocol})
	}
	return out, nil
}
func (s *server) GetRIPInfo(ctx context.Context, req *pb.GetRIPInfoRequest) (*pb.GetRIPInfoResponse, error) {
	r, err := s.topologyCapture(ctx, req.Interface, req.Duration)
	if err != nil {
		return nil, err
	}
	out := &pb.GetRIPInfoResponse{}
	for _, v := range r.RIP {
		out.RipInfos = append(out.RipInfos, &pb.RIPInfo{Source: v.Source, Destination: v.Destination, Metric: v.Metric})
	}
	return out, nil
}
func (s *server) GetBGPInfo(ctx context.Context, req *pb.GetBGPInfoRequest) (*pb.GetBGPInfoResponse, error) {
	r, err := s.topologyCapture(ctx, req.Interface, req.Duration)
	if err != nil {
		return nil, err
	}
	out := &pb.GetBGPInfoResponse{}
	for _, v := range r.BGP {
		out.BgpInfos = append(out.BgpInfos, &pb.BGPInfo{Asn: v.Asn, NeighborIp: v.NeighborIp, Nlri: v.Nlri})
	}
	return out, nil
}
func (s *server) GetOSPFInfo(ctx context.Context, req *pb.GetOSPFInfoRequest) (*pb.GetOSPFInfoResponse, error) {
	r, err := s.topologyCapture(ctx, req.Interface, req.Duration)
	if err != nil {
		return nil, err
	}
	out := &pb.GetOSPFInfoResponse{}
	for _, v := range r.OSPF {
		out.OspfInfos = append(out.OspfInfos, &pb.OSPFInfo{RouterId: v.RouterId, AreaId: v.AreaId, LsaType: v.LsaType})
	}
	return out, nil
}

func serverTLSConfig(cert tls.Certificate, caPool *x509.CertPool) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: caPool}
}

func main() {
	// Flags for daemon mode.
	listenAddr := flag.String("listen", "localhost:50051", "gRPC listen address")
	certFile := flag.String("cert", "", "Server TLS certificate (PEM)")
	keyFile := flag.String("key", "", "Server TLS private key (PEM)")
	caFile := flag.String("ca", "", "CA certificate for client verification (PEM)")
	jwtSecret := flag.String("jwt-secret", "", "Deprecated: use --jwt-secret-file to avoid process-list exposure")
	secretFile := flag.String("jwt-secret-file", "", "Private file containing the JWT validation secret")
	issuer := flag.String("jwt-issuer", "", "Require this JWT issuer when configured")
	flag.Parse()
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "jwt-secret" {
			log.Print("Warning: --jwt-secret is deprecated; use --jwt-secret-file to avoid process-list exposure")
		}
	})

	if *secretFile != "" {
		if *jwtSecret != "" {
			log.Fatal("choose only one JWT secret source")
		}
		value, err := privatefile.Read(*secretFile)
		if err != nil {
			log.Fatal(err)
		}
		*jwtSecret = string(value)
	}
	if *certFile == "" || *keyFile == "" || *caFile == "" || *jwtSecret == "" {
		log.Fatalf("All TLS and JWT parameters must be provided")
	}

	if len(*jwtSecret) < 32 || strings.TrimSpace(*jwtSecret) != *jwtSecret || strings.ContainsAny(*jwtSecret, "\r\n") {
		log.Fatal("JWT secret must be at least 32 bytes on one line without surrounding whitespace")
	}
	// Load server cert.
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("failed to load server key pair: %v", err)
	}
	// Load CA pool.
	caData, err := ioutil.ReadFile(*caFile)
	if err != nil {
		log.Fatalf("failed to read CA file: %v", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caData) {
		log.Fatalf("failed to append CA certs")
	}
	tlsCreds := credentials.NewTLS(serverTLSConfig(cert, caPool))

	opts := []grpc.ServerOption{grpc.Creds(tlsCreds), grpc.UnaryInterceptor(jwtInterceptor(*jwtSecret, *issuer)), grpc.StreamInterceptor(jwtStreamInterceptor(*jwtSecret, *issuer))}
	grpcServer := grpc.NewServer(opts...)
	pb.RegisterDarkProbeServiceServer(grpcServer, &server{})

	lis, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("failed to listen: %v", err)
	}
	log.Printf("Daemon listening on %s", *listenAddr)

	// Set up signal handling for graceful shutdown
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		s := <-sigs
		log.Printf("Received signal %v. Shutting down gRPC server.", s)
		timer := time.AfterFunc(5*time.Second, grpcServer.Stop)
		grpcServer.GracefulStop()
		timer.Stop()
	}()

	if err := grpcServer.Serve(lis); err != nil {
		log.Fatalf("gRPC server failed: %v", err)
	}
	log.Println("gRPC server stopped.")
}
