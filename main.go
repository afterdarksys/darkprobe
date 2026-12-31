// Threats: verified TLS 1.3 prevents daemon impersonation and protocol downgrade;
// it does not protect credentials on a compromised endpoint.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/straticus1/ads-darkapi-io/darkprobe/internal/privatefile"
	pb "github.com/straticus1/ads-darkapi-io/darkprobe/proto"
	"github.com/straticus1/ads-darkapi-io/darkprobe/reporter"
	"github.com/straticus1/ads-darkapi-io/darkprobe/scanner"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

// ── Global flags ──────────────────────────────────────────────────────────────

var (
	// Reporting
	endpointFlag string
	apiKeyFlag   string
	apiKeyFile   string
	telemetry    *reporter.DarkAPIClient
	jsonOutput   bool
	outputFile   string

	// Remote daemon
	daemonAddr     string
	tlsCertFile    string
	jwtFile        string
	clientCertFile string
	clientKeyFile  string

	// Sniff
	interfaceFlag string
	durationFlag  string
	monitorFlag   bool
	wpaSSIDFlag   string
	wpaPSKFlag    string
	pluginDirFlag string

	// Discover
	subnetFlag      string
	concurrencyFlag int
	portsFlag       string
	scanTimeout     time.Duration
	skipDNS         bool

	// cert
	tlsPort int

	// radius
	radiusServer string
	radiusSecret string
	radiusUser   string
	radiusPass   string

	// jitter
	jitterPort     int
	jitterCount    int
	jitterInterval int

	// sip
	sipPort int
	sipUDP  bool
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := rootCmd.ExecuteContext(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:          "darkprobe",
	Short:        "DarkProbe — network reconnaissance and security testing",
	SilenceUsage: true, SilenceErrors: true,
	PersistentPreRunE: validateCommandFlags,
	Run:               func(cmd *cobra.Command, args []string) { _ = cmd.Help() },
}

// ── Remote client ─────────────────────────────────────────────────────────────

func clientTLSConfig(cert tls.Certificate, caPool *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: caPool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
}

// getRemoteClient dials the daemon with mTLS + JWT. Caller must defer conn.Close().
func getRemoteClient(parent context.Context) (*grpc.ClientConn, pb.DarkProbeServiceClient, context.Context, error) {
	caData, err := os.ReadFile(tlsCertFile)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to read CA cert: %v", err)
	}
	cp := x509.NewCertPool()
	if !cp.AppendCertsFromPEM(caData) {
		return nil, nil, nil, fmt.Errorf("failed to append CA certs")
	}
	cert, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load client certificate/key (--client-cert and --client-key): %w", err)
	}
	creds := credentials.NewTLS(clientTLSConfig(cert, cp))
	conn, err := grpc.NewClient(daemonAddr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create gRPC client: %v", err)
	}

	tokenBytes, err := privatefile.Read(jwtFile)
	if err != nil {
		conn.Close()
		return nil, nil, nil, fmt.Errorf("failed to read JWT file: %v", err)
	}
	var payload struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokenBytes, &payload); err != nil {
		conn.Close()
		return nil, nil, nil, fmt.Errorf("invalid JWT JSON: %v", err)
	}
	if strings.TrimSpace(payload.Token) == "" {
		conn.Close()
		return nil, nil, nil, fmt.Errorf("JWT token must not be empty")
	}

	md := metadata.Pairs("authorization", "Bearer "+payload.Token)
	ctx := metadata.NewOutgoingContext(parent, md)
	return conn, pb.NewDarkProbeServiceClient(conn), ctx, nil
}

// ── discover ──────────────────────────────────────────────────────────────────

var discoverCmd = &cobra.Command{Use: "discover", Short: "Discover hosts and optionally save a versioned snapshot", Args: cobra.NoArgs, RunE: runDiscovery}

// ── sniff ─────────────────────────────────────────────────────────────────────

var sniffCmd = &cobra.Command{Use: "sniff", Short: "Capture traffic, diagnostics, neighbors, and routing observations", Args: cobra.NoArgs, RunE: runSniff}

// ── cert ──────────────────────────────────────────────────────────────────────

var tlsCmd = &cobra.Command{Use: "cert [domain]", Short: "Inspect TLS certificates and verify their chain", Args: cobra.ExactArgs(1), RunE: runCert}

// ── radius ────────────────────────────────────────────────────────────────────

var radiusCmd = &cobra.Command{Use: "radius", Short: "Test RADIUS authentication", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
	if radiusServer == "" || radiusSecret == "" || radiusUser == "" || radiusPass == "" {
		return fmt.Errorf("--server, --secret, --user, and --pass are required")
	}
	err := scanner.TestRADIUSAuth(cmd.Context(), radiusServer, radiusSecret, radiusUser, radiusPass)
	return emitDiagnostic(map[string]any{"server": radiusServer, "accepted": err == nil}, err)
}}
var eapolCmd = &cobra.Command{Use: "eapol", Short: "Inject three EAPOL-Start frames", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
	if interfaceFlag == "" {
		return fmt.Errorf("--interface is required")
	}
	err := scanner.TestEAPOLStart(cmd.Context(), interfaceFlag)
	return emitDiagnostic(map[string]any{"interface": interfaceFlag, "injection_completed": err == nil}, err)
}}
var dnsTraceCmd = &cobra.Command{Use: "dns-trace [domain]", Short: "Trace DNS delegation and answers", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
	r, err := scanner.DNSTraceContext(cmd.Context(), args[0])
	return emitDiagnostic(r, err)
}}
var jitterCmd = &cobra.Command{Use: "jitter [target]", Short: "Measure round-trip UDP echo timing and loss", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
	r, err := scanner.MeasureJitter(cmd.Context(), args[0], jitterPort, jitterCount, jitterInterval)
	return emitDiagnostic(r, err)
}}
var sipCmd = &cobra.Command{Use: "sip [target]", Short: "Inspect a SIP OPTIONS response", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
	r, err := scanner.InspectSIP(cmd.Context(), args[0], sipPort, sipUDP)
	return emitDiagnostic(r, err)
}}

// ── init ──────────────────────────────────────────────────────────────────────

func init() {
	// Persistent (all commands)
	rootCmd.PersistentFlags().StringVar(&endpointFlag, "endpoint", "", "Opt in to reporting with an explicit HTTPS endpoint")
	rootCmd.PersistentFlags().StringVar(&apiKeyFile, "api-key-file", "", "Private DarkAPI token file (preferred over --api-key)")
	rootCmd.PersistentFlags().StringVar(&apiKeyFlag, "api-key", "", "DarkAPI key (or set DARKAPI_TOKEN)")
	if err := rootCmd.PersistentFlags().MarkDeprecated("api-key", "use --api-key-file to avoid process-list exposure"); err != nil {
		panic(err)
	}
	rootCmd.PersistentFlags().StringVar(&daemonAddr, "daemon-addr", "", "gRPC daemon address (e.g. localhost:50051)")
	rootCmd.PersistentFlags().StringVar(&tlsCertFile, "tls", "", "CA cert for mTLS (PEM)")
	rootCmd.PersistentFlags().StringVar(&clientCertFile, "client-cert", "", "Client certificate for mTLS (PEM)")
	rootCmd.PersistentFlags().StringVar(&clientKeyFile, "client-key", "", "Client private key for mTLS (PEM)")
	rootCmd.PersistentFlags().StringVar(&jwtFile, "jwt", "", `JWT token file {"token":"..."}`)
	rootCmd.PersistentFlags().BoolVar(&jsonOutput, "json", false, "Print results as JSON to stdout")
	rootCmd.PersistentFlags().StringVar(&outputFile, "output", "", "Write JSON results to file")

	// discover
	discoverCmd.Flags().StringVar(&subnetFlag, "subnet", "", "Subnet in CIDR notation (auto-detected if omitted)")
	discoverCmd.Flags().IntVar(&concurrencyFlag, "concurrency", 100, "Concurrent scan workers")
	discoverCmd.Flags().StringVar(&portsFlag, "ports", "", "Ports to scan: comma-separated or ranges (e.g. 22,80,443 or 1-1024)")

	discoverCmd.Flags().DurationVar(&scanTimeout, "timeout", 800*time.Millisecond, "Per-connection and reverse DNS timeout")
	discoverCmd.Flags().BoolVar(&skipDNS, "no-dns", false, "Skip reverse DNS lookups")

	// sniff
	sniffCmd.Flags().StringVar(&interfaceFlag, "interface", "", "Network interface (e.g. en0)")
	sniffCmd.Flags().StringVar(&durationFlag, "duration", "30s", "Capture duration")
	sniffCmd.Flags().BoolVar(&monitorFlag, "monitor-mode", false, "Enable 802.11 monitor mode")
	sniffCmd.Flags().StringVar(&wpaSSIDFlag, "wpa-ssid", "", "SSID for WPA2-PSK decryption")
	sniffCmd.Flags().StringVar(&wpaPSKFlag, "wpa-psk", "", "Passphrase for WPA2-PSK decryption")
	sniffCmd.Flags().StringVar(&pluginDirFlag, "plugin-dir", "", "Directory of Starlark (.star) plugins")

	// cert
	tlsCmd.Flags().IntVar(&tlsPort, "port", 443, "TLS port")

	// radius
	radiusCmd.Flags().StringVar(&radiusServer, "server", "", "RADIUS server (host:port)")
	radiusCmd.Flags().StringVar(&radiusSecret, "secret", "", "Shared secret")
	radiusCmd.Flags().StringVar(&radiusUser, "user", "", "Username")
	radiusCmd.Flags().StringVar(&radiusPass, "pass", "", "Password")

	// eapol
	eapolCmd.Flags().StringVar(&interfaceFlag, "interface", "", "Network interface (e.g. eth0)")

	// jitter
	jitterCmd.Flags().IntVar(&jitterPort, "port", 33434, "Target UDP port")
	jitterCmd.Flags().IntVar(&jitterCount, "count", 100, "Number of probe packets")
	jitterCmd.Flags().IntVar(&jitterInterval, "interval", 10, "Inter-packet interval (ms)")

	// sip
	sipCmd.Flags().IntVar(&sipPort, "port", 5060, "SIP port")
	sipCmd.Flags().BoolVar(&sipUDP, "udp", false, "Use UDP transport")

	rootCmd.AddCommand(discoverCmd, sniffCmd, tlsCmd, radiusCmd, eapolCmd, dnsTraceCmd, jitterCmd, sipCmd)
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func guessDefaultSubnet() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
			_, network, err := net.ParseCIDR(addr.String())
			if err == nil {
				return network.String()
			}
		}
	}
	return ""
}

func parsePorts(s string) ([]int, error) {
	if s == "" {
		return nil, nil
	}
	seen := make(map[int]bool)
	for _, part := range strings.Split(s, ",") {
		bounds := strings.Split(strings.TrimSpace(part), "-")
		if len(bounds) > 2 {
			return nil, fmt.Errorf("invalid port range %q", part)
		}
		lo, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
		if err != nil || lo < 1 || lo > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		hi := lo
		if len(bounds) == 2 {
			hi, err = strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil || hi < lo || hi > 65535 {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
		}
		for p := lo; p <= hi; p++ {
			seen[p] = true
		}
	}
	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

func writeOutput(v any) error {
	if !jsonOutput && outputFile == "" {
		return nil
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode JSON: %w", err)
	}
	if outputFile != "" {
		if err := scanner.WriteJSONFile(outputFile, v); err != nil {
			return fmt.Errorf("write %s: %w", outputFile, err)
		}
		log.Printf("Results written to %s", outputFile)
	}
	if jsonOutput {
		if _, err := fmt.Println(string(b)); err != nil {
			return err
		}
	}
	return nil
}

func reportActive(ctx context.Context, subnet string, hosts []scanner.Host) error {
	if telemetry == nil {
		return nil
	}
	if err := telemetry.Report(ctx, subnet, hosts); err != nil {
		return fmt.Errorf("reporting failed: %w", err)
	}
	log.Printf("Telemetry reported to DarkAPI.")
	return nil
}
