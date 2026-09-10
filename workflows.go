package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	pb "github.com/straticus1/ads-darkapi-io/darkprobe/proto"
	"github.com/straticus1/ads-darkapi-io/darkprobe/reporter"
	"github.com/straticus1/ads-darkapi-io/darkprobe/scanner"
)

var snapshotFile, vantageFlag, tlsPortsFlag string
var confirmFlag int
var watchInterval time.Duration
var watchCount int
var watchDir string
var replayInterface string

func vantage() string {
	if vantageFlag != "" {
		return vantageFlag
	}
	if daemonAddr != "" {
		return "daemon:" + daemonAddr
	}
	h, _ := os.Hostname()
	if h == "" {
		h = "local"
	}
	return h
}

func discoveryConfig() (string, *scanner.DiscoverOptions, error) {
	ports, err := parsePorts(portsFlag)
	if err != nil {
		return "", nil, err
	}
	tlsPorts, err := parsePorts(tlsPortsFlag)
	if err != nil {
		return "", nil, err
	}
	subnet := subnetFlag
	if subnet == "" && daemonAddr == "" {
		subnet = guessDefaultSubnet()
	}
	if subnet == "" {
		return "", nil, fmt.Errorf("--subnet is required")
	}
	if concurrencyFlag < 1 || scanTimeout <= 0 {
		return "", nil, fmt.Errorf("--concurrency and --timeout must be positive")
	}
	opts := &scanner.DiscoverOptions{Concurrency: concurrencyFlag, Ports: ports, Timeout: scanTimeout, SkipDNS: skipDNS, TLSPorts: tlsPorts}
	if _, err := scanner.DiscoveryScope(subnet, vantage(), opts); err != nil {
		return "", nil, err
	}
	return subnet, opts, nil
}

func acquireDiscovery(ctx context.Context) (scanner.Snapshot, error) {
	subnet, opts, err := discoveryConfig()
	if err != nil {
		return scanner.Snapshot{}, err
	}
	if daemonAddr == "" {
		return scanner.TakeSnapshot(ctx, subnet, vantage(), opts)
	}
	conn, client, remoteCtx, err := getRemoteClient(ctx)
	if err != nil {
		return scanner.Snapshot{}, err
	}
	defer conn.Close()
	req := &pb.DiscoverRequest{Subnet: subnet, Concurrency: int32(opts.Concurrency), TimeoutNs: int64(opts.Timeout), SkipDns: opts.SkipDNS, Vantage: vantage()}
	for _, p := range opts.Ports {
		req.Ports = append(req.Ports, int32(p))
	}
	for _, p := range opts.TLSPorts {
		req.TlsPorts = append(req.TlsPorts, int32(p))
	}
	resp, err := client.Discover(remoteCtx, req)
	if err != nil {
		return scanner.Snapshot{}, err
	}
	var s scanner.Snapshot
	if resp.SnapshotJson == "" {
		return s, fmt.Errorf("daemon lacks snapshot support; upgrade darkprobed to preserve scope and options")
	}
	if err := json.Unmarshal([]byte(resp.SnapshotJson), &s); err != nil {
		return s, err
	}
	if err := s.Validate(); err != nil {
		return s, err
	}
	scope, _ := scanner.DiscoveryScope(subnet, vantage(), opts)
	expected := scanner.Snapshot{Version: scanner.SnapshotVersion, Kind: "discovery", Scope: scope}
	a, _ := json.Marshal(expected.Scope)
	b, _ := json.Marshal(s.Scope)
	if string(a) != string(b) {
		return s, fmt.Errorf("daemon returned mismatched discovery scope")
	}
	if !s.Complete {
		return s, fmt.Errorf("daemon returned incomplete discovery")
	}
	return s, nil
}

func runDiscovery(cmd *cobra.Command, args []string) error {
	s, err := acquireDiscovery(cmd.Context())
	if snapshotFile != "" && s.Version != 0 {
		if saveErr := scanner.WriteSnapshot(snapshotFile, s); saveErr != nil {
			return saveErr
		}
	}
	if err != nil {
		return err
	}
	if err := writeOutput(s.Hosts); err != nil {
		return err
	}
	if !jsonOutput {
		log.Printf("Discovered %d host(s) with open selected TCP ports.", len(s.Hosts))
		for _, h := range s.Hosts {
			log.Printf("%s ports=%v os=%s hostname=%s", h.IP, h.OpenPorts, h.OS, h.Hostname)
		}
	}
	return reportActive(cmd.Context(), s.Scope.Subnet, s.Hosts)
}

func runSniff(cmd *cobra.Command, args []string) error {
	dur, err := time.ParseDuration(durationFlag)
	if err != nil || dur <= 0 {
		return fmt.Errorf("--duration must be positive")
	}
	if interfaceFlag == "" {
		return fmt.Errorf("--interface is required")
	}
	if (wpaSSIDFlag == "") != (wpaPSKFlag == "") {
		return fmt.Errorf("--wpa-ssid and --wpa-psk must be supplied together")
	}
	var s scanner.Snapshot
	if daemonAddr != "" {
		if pluginDirFlag != "" {
			return fmt.Errorf("plugins must be loaded locally; remote plugin loading is not supported")
		}
		conn, client, ctx, e := getRemoteClient(cmd.Context())
		if e != nil {
			return e
		}
		defer conn.Close()
		r, e := client.Capture(ctx, &pb.SniffRequest{Interface: interfaceFlag, Duration: durationFlag, MonitorMode: monitorFlag, WpaSsid: wpaSSIDFlag, WpaPsk: wpaPSKFlag})
		if e != nil {
			return e
		}
		if err = json.Unmarshal([]byte(r.SnapshotJson), &s); err != nil {
			return err
		}
		s.Scope.Vantage = vantage()
		if err = s.Validate(); err != nil {
			return err
		}
	} else {
		engine, e := loadEngine()
		if e != nil {
			return e
		}
		ps := scanner.NewPassiveScanner(engine)
		if wpaSSIDFlag != "" {
			if e := ps.EnableWPA2Decryption(wpaSSIDFlag, wpaPSKFlag); e != nil {
				return e
			}
		}
		s, err = ps.CaptureSnapshot(cmd.Context(), interfaceFlag, vantage(), dur, monitorFlag)
	}
	if snapshotFile != "" && s.Version != 0 {
		if e := scanner.WriteSnapshot(snapshotFile, s); e != nil {
			return e
		}
	}
	if err != nil {
		return err
	}
	if err = emit(s.Capture); err != nil {
		return err
	}
	if endpointFlag != "" && resolveToken() != "" {
		return reporter.NewClient(endpointFlag, resolveToken()).ReportPassive(cmd.Context(), "iface:"+interfaceFlag, s.Capture.Hosts)
	}
	return nil
}

func runCert(cmd *cobra.Command, args []string) error {
	var result scanner.TLSResult
	if daemonAddr != "" {
		conn, client, ctx, err := getRemoteClient(cmd.Context())
		if err != nil {
			return err
		}
		defer conn.Close()
		r, err := client.TLSInspect(ctx, &pb.TLSInspectRequest{Domain: args[0], Port: int32(tlsPort)})
		if err != nil {
			return err
		}
		if err = json.Unmarshal([]byte(r.Result), &result); err != nil {
			return fmt.Errorf("daemon did not return structured TLS results: %w", err)
		}
	} else {
		var err error
		result, err = scanner.InspectTLS(cmd.Context(), args[0], tlsPort)
		if err != nil {
			return err
		}
	}
	return emit(result)
}

// New diagnostic commands always display structured results; --output also saves them.
func emit(value any) error {
	if err := writeOutput(value); err != nil {
		return err
	}
	if !jsonOutput {
		b, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Println(string(b))
		return err
	}
	return nil
}
func loadEngine() (*scanner.StarlarkEngine, error) {
	if pluginDirFlag == "" {
		return nil, nil
	}
	return scanner.LoadPlugins(pluginDirFlag)
}

var monitorCmd = &cobra.Command{Use: "monitor BASELINE CURRENT [CURRENT...]", Short: "Confirm changes across consecutive compatible snapshots", Args: cobra.MinimumNArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
	history, err := scanner.ReadHistory(args)
	if err != nil {
		return err
	}
	report, err := scanner.MonitorHistory(history, confirmFlag)
	if err != nil {
		return err
	}
	return emit(report)
}}
var timelineCmd = &cobra.Command{Use: "timeline SNAPSHOT [SNAPSHOT...]", Short: "Correlate device and service identities with evidence and conflicts", Args: cobra.MinimumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
	history, err := scanner.ReadHistory(args)
	if err != nil {
		return err
	}
	report, err := scanner.IdentityTimeline(history)
	if err != nil {
		return err
	}
	return emit(report)
}}
var topologyCmd = &cobra.Command{Use: "topology SNAPSHOT SNAPSHOT [SNAPSHOT...]", Short: "Compare topology and service observations by vantage and time", Args: cobra.MinimumNArgs(2), RunE: func(cmd *cobra.Command, args []string) error {
	history, err := scanner.ReadHistory(args)
	if err != nil {
		return err
	}
	report, err := scanner.CompareTopology(history)
	if err != nil {
		return err
	}
	return emit(report)
}}
var replayCmd = &cobra.Command{Use: "replay FILE.pcap", Short: "Analyze PCAP/PCAPNG offline with packet diagnostics and plugins", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
	engine, err := loadEngine()
	if err != nil {
		return err
	}
	ps := scanner.NewPassiveScanner(engine)
	if (wpaSSIDFlag == "") != (wpaPSKFlag == "") {
		return fmt.Errorf("--wpa-ssid and --wpa-psk must be supplied together")
	}
	if wpaSSIDFlag != "" {
		if err := ps.EnableWPA2Decryption(wpaSSIDFlag, wpaPSKFlag); err != nil {
			return err
		}
	}
	report, err := ps.ReplayPCAP(cmd.Context(), args[0])
	if snapshotFile != "" {
		s := scanner.Snapshot{Version: scanner.SnapshotVersion, Kind: "capture", Scope: scanner.ScanScope{Vantage: vantage(), Interface: replayInterface}, StartedAt: report.FirstPacket, FinishedAt: report.LastPacket, Complete: err == nil, Hosts: []scanner.Host{}, Capture: &report}
		if s.StartedAt.IsZero() {
			return fmt.Errorf("cannot snapshot a capture with no timestamped packets")
		}
		if err != nil {
			s.Error = err.Error()
		}
		if e := scanner.WriteSnapshot(snapshotFile, s); e != nil {
			return e
		}
	}
	if err != nil {
		return err
	}
	return emit(report)
}}

var watchCmd = &cobra.Command{Use: "watch", Short: "Persist periodic discovery snapshots and emit confirmed change alerts", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
	if watchInterval <= 0 || watchCount < 0 || confirmFlag < 1 || confirmFlag > 100 || watchDir == "" {
		return fmt.Errorf("positive interval, confirm 1-100, nonnegative count, and --state-dir are required")
	}
	if outputFile != "" || snapshotFile != "" {
		return fmt.Errorf("watch writes snapshots to --state-dir and JSON lines to stdout; --output/--snapshot are not supported")
	}
	if _, _, err := discoveryConfig(); err != nil {
		return err
	}
	if err := os.MkdirAll(watchDir, 0700); err != nil {
		return err
	}
	var baseline scanner.Snapshot
	recent := []scanner.Snapshot{}
	announced := map[string]bool{}
	for i := 0; watchCount == 0 || i < watchCount; i++ {
		s, err := acquireDiscovery(cmd.Context())
		if s.Version != 0 {
			path := filepath.Join(watchDir, s.StartedAt.Format("20060102T150405.000000000Z")+".json")
			if e := scanner.WriteSnapshot(path, s); e != nil {
				return e
			}
		}
		if err != nil {
			return err
		}
		if i == 0 {
			baseline = s
			log.Printf("Baseline saved; watching %s from %s", s.Scope.Subnet, s.Scope.Vantage)
		} else {
			recent = append(recent, s)
			if len(recent) > confirmFlag {
				recent = recent[len(recent)-confirmFlag:]
			}
			report, e := scanner.MonitorHistory(append([]scanner.Snapshot{baseline}, recent...), confirmFlag)
			if e != nil {
				return e
			}
			next := map[string]bool{}
			for _, a := range report.Alerts {
				if a.Status != "confirmed" {
					continue
				}
				key := fmt.Sprintf("%s|%s|%d|%s|%s", a.Kind, a.IP, a.Port, a.Before, a.After)
				next[key] = true
				if !announced[key] {
					if err := json.NewEncoder(os.Stdout).Encode(a); err != nil {
						return err
					}
				}
			}
			announced = next
		}
		if watchCount > 0 && i+1 >= watchCount {
			break
		}
		timer := time.NewTimer(watchInterval)
		select {
		case <-cmd.Context().Done():
			timer.Stop()
			return cmd.Context().Err()
		case <-timer.C:
		}
	}
	return nil
}}

func init() {
	rootCmd.PersistentFlags().StringVar(&snapshotFile, "snapshot", "", "Save versioned snapshot with scope and evidence")
	rootCmd.PersistentFlags().StringVar(&vantageFlag, "vantage", "", "Stable observation location (default local hostname or daemon address)")
	discoverCmd.Flags().StringVar(&tlsPortsFlag, "tls-ports", "", "Inspect certificates on these selected open ports")
	monitorCmd.Flags().IntVar(&confirmFlag, "confirm", 2, "Consecutive observations required for confirmation")
	watchCmd.Flags().IntVar(&confirmFlag, "confirm", 2, "Consecutive observations required for confirmation")
	watchCmd.Flags().StringVar(&subnetFlag, "subnet", "", "Subnet to scan")
	watchCmd.Flags().IntVar(&concurrencyFlag, "concurrency", 100, "Concurrent scan workers")
	watchCmd.Flags().StringVar(&portsFlag, "ports", "", "Ports or ranges")
	watchCmd.Flags().DurationVar(&scanTimeout, "timeout", 800*time.Millisecond, "Per-connection timeout")
	watchCmd.Flags().BoolVar(&skipDNS, "no-dns", false, "Skip reverse DNS")
	watchCmd.Flags().StringVar(&tlsPortsFlag, "tls-ports", "", "Inspect certificates on these selected open ports")
	watchCmd.Flags().DurationVar(&watchInterval, "interval", time.Minute, "Wait between completed scans")
	watchCmd.Flags().IntVar(&watchCount, "count", 0, "Total scans including baseline (0 until interrupted)")
	watchCmd.Flags().StringVar(&watchDir, "state-dir", "", "Directory for atomic snapshot files")
	replayCmd.Flags().StringVar(&pluginDirFlag, "plugin-dir", "", "Starlark plugin directory")
	replayCmd.Flags().StringVar(&replayInterface, "interface", "offline", "Original interface label for snapshot grouping")
	replayCmd.Flags().StringVar(&wpaSSIDFlag, "wpa-ssid", "", "SSID for WPA2 replay")
	replayCmd.Flags().StringVar(&wpaPSKFlag, "wpa-psk", "", "Passphrase for WPA2 replay")
	rootCmd.AddCommand(monitorCmd, timelineCmd, topologyCmd, replayCmd, watchCmd)
}

func emitDiagnostic(value any, err error) error {
	if err != nil {
		if e := emit(map[string]any{"result": value, "error": err.Error()}); e != nil {
			return e
		}
		return err
	}
	return emit(value)
}

func validateCommandFlags(cmd *cobra.Command, args []string) error {
	switch cmd.Name() {
	case "discover", "sniff", "watch", "cert":
	default:
		if daemonAddr != "" {
			return fmt.Errorf("--daemon-addr is not supported by %s", cmd.Name())
		}
	}
	if snapshotFile != "" {
		switch cmd.Name() {
		case "discover", "sniff", "replay":
		default:
			return fmt.Errorf("--snapshot is not supported by %s", cmd.Name())
		}
		if outputFile != "" {
			a, _ := filepath.Abs(snapshotFile)
			b, _ := filepath.Abs(outputFile)
			if a == b {
				return fmt.Errorf("--snapshot and --output must use different files")
			}
		}
	}
	return nil
}
