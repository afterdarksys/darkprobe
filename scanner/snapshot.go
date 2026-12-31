// Threats: bounded snapshot I/O limits file-driven resource exhaustion; it does
// not authenticate evidence or impose a total budget across caller-supplied files.
package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"syscall"
	"time"
)

const SnapshotVersion = 1

const MaxSnapshotBytes = 64 << 20

type ScanScope struct {
	Concurrency int           `json:"concurrency,omitempty"`
	Subnet      string        `json:"subnet,omitempty"`
	Ports       []int         `json:"ports,omitempty"`
	TLSPorts    []int         `json:"tls_ports,omitempty"`
	Timeout     time.Duration `json:"timeout_ns,omitempty"`
	SkipDNS     bool          `json:"skip_dns"`
	Vantage     string        `json:"vantage"`
	Interface   string        `json:"interface,omitempty"`
	Duration    time.Duration `json:"duration_ns,omitempty"`
	MonitorMode bool          `json:"monitor_mode,omitempty"`
}

type Snapshot struct {
	Version    int            `json:"version"`
	Kind       string         `json:"kind"`
	Scope      ScanScope      `json:"scope"`
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt time.Time      `json:"finished_at"`
	Complete   bool           `json:"complete"`
	Error      string         `json:"error,omitempty"`
	Hosts      []Host         `json:"hosts"`
	Capture    *CaptureReport `json:"capture,omitempty"`
	Services   []TLSResult    `json:"services,omitempty"`
}

func DiscoveryScope(subnet, vantage string, opts *DiscoverOptions) (ScanScope, error) {
	p, err := netip.ParsePrefix(subnet)
	if err != nil {
		return ScanScope{}, err
	}
	if p.Addr().BitLen()-p.Bits() > 16 {
		return ScanScope{}, fmt.Errorf("subnet exceeds 65536 addresses")
	}
	o, err := normalizeDiscoverOptions(opts)
	if err != nil {
		return ScanScope{}, err
	}
	if vantage == "" {
		return ScanScope{}, fmt.Errorf("vantage must not be empty")
	}
	return ScanScope{Concurrency: o.Concurrency, Subnet: p.Masked().String(), Ports: o.Ports, TLSPorts: o.TLSPorts, Timeout: o.Timeout, SkipDNS: o.SkipDNS, Vantage: vantage}, nil
}

func TakeSnapshot(ctx context.Context, subnet, vantage string, opts *DiscoverOptions) (Snapshot, error) {
	scope, err := DiscoveryScope(subnet, vantage, opts)
	if err != nil {
		return Snapshot{}, err
	}
	s := Snapshot{Version: SnapshotVersion, Kind: "discovery", Scope: scope, StartedAt: time.Now().UTC()}
	s.Hosts, err = DiscoverNetwork(ctx, subnet, opts)
	if err == nil {
		tlsPorts := map[int]bool{}
		for _, port := range scope.TLSPorts {
			tlsPorts[port] = true
		}
	inspect:
		for _, host := range s.Hosts {
			for _, port := range host.OpenPorts {
				if ctx.Err() != nil {
					break inspect
				}
				if !tlsPorts[port] {
					continue
				}
				domain := host.Hostname
				if domain == "" {
					domain = host.IP
				}
				service, e := InspectTLSAddress(ctx, host.IP, domain, port)
				if e != nil {
					service.Error = e.Error()
				}
				s.Services = append(s.Services, service)
			}
		}
		err = ctx.Err()
	}

	s.FinishedAt = time.Now().UTC()
	s.Complete = err == nil
	if err != nil {
		s.Error = err.Error()
	}
	return s, err
}

func (s Snapshot) Validate() error {
	if s.Version != SnapshotVersion {
		return fmt.Errorf("unsupported snapshot version %d", s.Version)
	}
	if s.Scope.Vantage == "" {
		return fmt.Errorf("snapshot has no vantage point")
	}
	if s.StartedAt.IsZero() || s.FinishedAt.Before(s.StartedAt) {
		return fmt.Errorf("invalid snapshot timestamps")
	}
	if s.Complete && s.Error != "" {
		return fmt.Errorf("complete snapshot contains an error")
	}
	switch s.Kind {
	case "discovery":
		if len(s.Scope.Ports) == 0 || s.Scope.Timeout <= 0 {
			return fmt.Errorf("discovery scope requires ports and timeout")
		}
		scope, err := DiscoveryScope(s.Scope.Subnet, s.Scope.Vantage, &DiscoverOptions{Concurrency: s.Scope.Concurrency, Ports: s.Scope.Ports, TLSPorts: s.Scope.TLSPorts, Timeout: s.Scope.Timeout, SkipDNS: s.Scope.SkipDNS})
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(scope, s.Scope) {
			return fmt.Errorf("discovery scope is not canonical")
		}
		indexed, err := indexHosts(s.Hosts)
		if err != nil {
			return err
		}
		prefix := netip.MustParsePrefix(scope.Subnet)
		allowed := map[int]bool{}
		for _, p := range scope.Ports {
			allowed[p] = true
		}
		for _, h := range indexed {
			if !prefix.Contains(netip.MustParseAddr(h.IP)) {
				return fmt.Errorf("host %s outside scope", h.IP)
			}
			for _, p := range h.OpenPorts {
				if !allowed[p] {
					return fmt.Errorf("port %d outside scan scope", p)
				}
			}
		}
	case "capture":
		if s.Scope.Interface == "" || s.Scope.Duration < 0 || s.Capture == nil {
			return fmt.Errorf("capture snapshot requires interface, duration, and observations")
		}
	default:
		return fmt.Errorf("unknown snapshot kind %q", s.Kind)
	}
	return nil
}

func CompatibleSnapshots(a, b Snapshot) error {
	if err := a.Validate(); err != nil {
		return fmt.Errorf("baseline: %w", err)
	}
	if err := b.Validate(); err != nil {
		return fmt.Errorf("current: %w", err)
	}
	if !a.Complete || !b.Complete {
		return fmt.Errorf("cannot compare incomplete snapshots")
	}
	if a.Kind != b.Kind || !reflect.DeepEqual(a.Scope, b.Scope) {
		return fmt.Errorf("incompatible snapshot scope: kind, vantage, subnet, ports, timeout, DNS, and capture settings must match")
	}
	if !b.StartedAt.After(a.StartedAt) || b.StartedAt.Before(a.FinishedAt) {
		return fmt.Errorf("snapshots must be chronological and non-overlapping")
	}
	return nil
}

func CompareSnapshots(a, b Snapshot) (ScanDiff, error) {
	if err := CompatibleSnapshots(a, b); err != nil {
		return ScanDiff{}, err
	}
	if a.Kind != "discovery" {
		return ScanDiff{}, fmt.Errorf("host/port diff requires discovery snapshots; use topology for captures")
	}
	return CompareScans(a.Hosts, b.Hosts)
}

func ReadSnapshot(path string) (Snapshot, error) {
	var s Snapshot
	data, err := ReadSnapshotData(path)
	if err != nil {
		return s, err
	}
	return ParseSnapshot(data)
}

// ReadSnapshotData also bounds legacy discovery arrays used by diff.
func ReadSnapshotData(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("snapshot must be a regular file")
	}
	return readSnapshotData(f)
}

func readSnapshotData(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSnapshotBytes {
		return nil, fmt.Errorf("snapshot or history file exceeds 64 MiB limit")
	}
	return data, nil
}

func ParseSnapshot(data []byte) (Snapshot, error) {
	var s Snapshot
	if len(data) > MaxSnapshotBytes {
		return s, fmt.Errorf("snapshot exceeds 64 MiB limit")
	}
	if err := decodeStrict(data, &s); err != nil {
		return s, fmt.Errorf("snapshot: %w", err)
	}
	return s, s.Validate()
}

func decodeStrict(data []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func WriteSnapshot(path string, s Snapshot) error {
	if err := s.Validate(); err != nil {
		return err
	}
	return writeSnapshotJSON(path, s)
}

// Apply the same bound on writes so successful output can always be read back.
func writeSnapshotJSON(path string, value any) error {
	var b boundedJSONBuffer
	if err := json.NewEncoder(&b).Encode(value); err != nil {
		return err
	}
	return WriteReportFile(path, b.Bytes())
}

type boundedJSONBuffer struct{ bytes.Buffer }

func (b *boundedJSONBuffer) Write(p []byte) (int, error) {
	if len(p) > MaxSnapshotBytes-b.Len() {
		return 0, fmt.Errorf("snapshot or history file exceeds 64 MiB limit")
	}
	return b.Buffer.Write(p)
}

// WriteJSONFile keeps the previous file intact if encoding or writing fails.
func WriteJSONFile(path string, value any) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return WriteReportFile(path, append(b, '\n'))
}

// WriteReportFile atomically replaces a report with a private file.
func WriteReportFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".darkprobe-*.tmp")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func ReadHistory(paths []string) ([]Snapshot, error) {
	history := make([]Snapshot, 0, len(paths))
	for _, p := range paths {
		s, err := ReadSnapshot(p)
		if err != nil {
			return nil, err
		}
		history = append(history, s)
	}
	sort.SliceStable(history, func(i, j int) bool { return history[i].StartedAt.Before(history[j].StartedAt) })
	return history, nil
}
