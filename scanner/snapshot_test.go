package scanner

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func historySnapshot(t *testing.T, index int, hosts []Host) Snapshot {
	t.Helper()
	scope, err := DiscoveryScope("192.0.2.0/24", "lab", &DiscoverOptions{Concurrency: 2, Ports: []int{22, 80, 443}, Timeout: time.Second, SkipDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 9, 10, 0, index, 0, 0, time.UTC)
	return Snapshot{Version: 1, Kind: "discovery", Scope: scope, StartedAt: start, FinishedAt: start.Add(time.Second), Complete: true, Hosts: hosts}
}

func TestSnapshotsRejectIncompatibleAndIncomplete(t *testing.T) {
	a := historySnapshot(t, 0, []Host{{IP: "192.0.2.1", OpenPorts: []int{22}}})
	b := historySnapshot(t, 1, []Host{{IP: "192.0.2.1", OpenPorts: []int{443}}})
	diff, err := CompareSnapshots(a, b)
	if err != nil || len(diff.Changed) != 1 {
		t.Fatalf("diff=%v err=%v", diff, err)
	}
	for _, mutate := range []func(*Snapshot){
		func(s *Snapshot) { s.Complete = false }, func(s *Snapshot) { s.Scope.Vantage = "elsewhere" }, func(s *Snapshot) { s.Scope.Ports = []int{443} },
		func(s *Snapshot) { s.Scope.Timeout = 2 * time.Second }, func(s *Snapshot) { s.Scope.SkipDNS = false }, func(s *Snapshot) { s.Version = 99 },
		func(s *Snapshot) { s.StartedAt = a.StartedAt }, func(s *Snapshot) { s.Hosts = []Host{{IP: "203.0.113.1"}} }, func(s *Snapshot) { s.Hosts = []Host{{IP: "192.0.2.1", OpenPorts: []int{8443}}} },
	} {
		bad := b
		mutate(&bad)
		if _, err := CompareSnapshots(a, bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestSnapshotAtomicRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.json")
	s := historySnapshot(t, 0, []Host{})
	if err := WriteSnapshot(path, s); err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadSnapshot(path)
	if err != nil || !reflect.DeepEqual(s, decoded) {
		t.Fatalf("roundtrip=%+v err=%v", decoded, err)
	}
	before, _ := os.ReadFile(path)
	if err := WriteJSONFile(path, make(chan int)); err == nil {
		t.Fatal("accepted unencodable value")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("previous snapshot was destroyed")
	}
	if err := os.WriteFile(path, append(before, []byte(" {}")...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSnapshot(path); err == nil {
		t.Fatal("accepted trailing JSON")
	}
	var raw map[string]any
	if err := json.Unmarshal(before, &raw); err != nil {
		t.Fatal(err)
	}
	raw["surprise"] = true
	if err := WriteJSONFile(path, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSnapshot(path); err == nil {
		t.Fatal("accepted unknown schema field")
	}
}

func TestMonitorTransientLossAndConfirmation(t *testing.T) {
	host := []Host{{IP: "192.0.2.1", OpenPorts: []int{22}}}
	history := []Snapshot{historySnapshot(t, 0, host), historySnapshot(t, 1, []Host{}), historySnapshot(t, 2, host), historySnapshot(t, 3, []Host{})}
	report, err := MonitorHistory(history, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Alerts) != 1 || report.Alerts[0].Status != "pending" || report.Alerts[0].Consecutive != 1 {
		t.Fatalf("loss did not reset: %+v", report)
	}
	history = append(history, historySnapshot(t, 4, []Host{}))
	report, err = MonitorHistory(history, 2)
	if err != nil {
		t.Fatal(err)
	}
	if report.Alerts[0].Status != "confirmed" || len(report.Alerts[0].Evidence) != 2 {
		t.Fatalf("not confirmed: %+v", report)
	}
	history = append(history, historySnapshot(t, 5, host))
	report, err = MonitorHistory(history, 2)
	if err != nil || len(report.Alerts) != 0 {
		t.Fatalf("reappearance did not clear alert: %+v %v", report, err)
	}
}

func TestMonitorDifferentMetadataDoesNotAccumulate(t *testing.T) {
	makeHost := func(name string) []Host { return []Host{{IP: "192.0.2.1", OpenPorts: []int{22}, Hostname: name}} }
	history := []Snapshot{historySnapshot(t, 0, makeHost("old")), historySnapshot(t, 1, makeHost("new-a")), historySnapshot(t, 2, makeHost("new-b"))}
	report, err := MonitorHistory(history, 2)
	if err != nil || len(report.Alerts) != 1 || report.Alerts[0].Consecutive != 1 {
		t.Fatalf("report=%+v err=%v", report, err)
	}
}

func TestIdentityMACMoveAndConflict(t *testing.T) {
	a := historySnapshot(t, 0, []Host{{IP: "192.0.2.1", MAC: "02:00:00:00:00:01"}})
	b := historySnapshot(t, 1, []Host{{IP: "192.0.2.2", MAC: "02:00:00:00:00:01"}})
	c := historySnapshot(t, 2, []Host{{IP: "192.0.2.2", MAC: "02:00:00:00:00:02"}})
	tracks, err := IdentityTimeline([]Snapshot{a, b, c})
	if err != nil {
		t.Fatal(err)
	}
	if len(tracks) != 2 || len(tracks[0].Observations) != 2 || tracks[0].Confidence != "medium" || len(tracks[1].Conflicts) == 0 {
		t.Fatalf("tracks=%+v", tracks)
	}
}

func TestIdentityDoesNotUseQueriedNamesOrSharedCertificateAlone(t *testing.T) {
	a := historySnapshot(t, 0, []Host{{IP: "192.0.2.1"}})
	b := historySnapshot(t, 1, []Host{{IP: "192.0.2.2"}})
	a.Services = []TLSResult{{IP: "192.0.2.1", Domain: "one.example", Certificates: []CertificateInfo{{SHA256: "shared"}}}}
	b.Services = []TLSResult{{IP: "192.0.2.2", Domain: "two.example", Certificates: []CertificateInfo{{SHA256: "shared"}}}}
	tracks, err := IdentityTimeline([]Snapshot{a, b})
	if err != nil || len(tracks) != 2 {
		t.Fatalf("certificate alone merged devices: %+v %v", tracks, err)
	}
	a.Capture = &CaptureReport{Hosts: []PassiveHost{{IP: "192.0.2.1", Hostnames: []string{"queried.example"}}}}
	obs := identityObservations(a)
	for _, name := range obs[0].Names {
		if name == "queried.example" {
			t.Fatal("query treated as host identity")
		}
	}
}

func TestTopologyEvidenceAndOrdering(t *testing.T) {
	a := historySnapshot(t, 0, []Host{{IP: "192.0.2.1", OpenPorts: []int{22}}})
	b := historySnapshot(t, 1, []Host{{IP: "192.0.2.1", OpenPorts: []int{22, 443}}})
	a.Capture = &CaptureReport{Neighbors: []NeighborInfo{{Protocol: "LLDP", ChassisID: "switch", PortID: "1", SystemName: "old"}}}
	b.Capture = &CaptureReport{Neighbors: []NeighborInfo{{Protocol: "LLDP", ChassisID: "switch", PortID: "1", SystemName: "new"}}}
	report, err := CompareTopology([]Snapshot{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Segments) != 1 || len(report.Segments[0].Changes) != 1 || len(report.Segments[0].ServiceChanges) != 1 || len(report.Segments[0].Evidence) < 2 {
		t.Fatalf("report=%+v", report)
	}
}

func TestTopologyJoinsNearbyCaptureEvidence(t *testing.T) {
	a := historySnapshot(t, 0, []Host{{IP: "192.0.2.1", OpenPorts: []int{22}}})
	b := historySnapshot(t, 3, []Host{{IP: "192.0.2.1", OpenPorts: []int{22, 443}}})
	capture := func(i int) Snapshot {
		s := historySnapshot(t, i, []Host{})
		s.Kind = "capture"
		s.Scope = ScanScope{Vantage: "lab", Interface: "eth0", Duration: time.Second}
		s.Capture = &CaptureReport{Neighbors: []NeighborInfo{{Protocol: "LLDP", ChassisID: "switch", PortID: "1"}}}
		return s
	}
	report, err := CompareTopology([]Snapshot{a, capture(1), capture(2), b})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, segment := range report.Segments {
		for _, evidence := range segment.Evidence {
			if strings.Contains(evidence, "Nearby capture on eth0") {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("capture was not correlated: %+v", report)
	}
}

func TestDiscoverySnapshotCollectsTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	host, portString, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portString)
	snapshot, err := TakeSnapshot(context.Background(), host+"/32", "tls-lab", &DiscoverOptions{Ports: []int{port}, TLSPorts: []int{port}, SkipDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Services) != 1 || len(snapshot.Services[0].Certificates) != 1 || snapshot.Services[0].IP != host {
		t.Fatalf("snapshot=%+v", snapshot)
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestIdentitySharedMACPreventsCrossIPMerge(t *testing.T) {
	mac := "02:00:00:00:00:01"
	a := historySnapshot(t, 0, []Host{{IP: "192.0.2.1", MAC: mac}, {IP: "192.0.2.2", MAC: mac}})
	b := historySnapshot(t, 1, []Host{{IP: "192.0.2.3", MAC: mac}})
	tracks, err := IdentityTimeline([]Snapshot{a, b})
	if err != nil || len(tracks) != 3 {
		t.Fatalf("tracks=%+v err=%v", tracks, err)
	}
}
