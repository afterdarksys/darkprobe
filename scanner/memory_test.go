package scanner

import (
	"net"
	"reflect"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestMemoryScopesAndAdjacentChanges(t *testing.T) {
	makeSnapshot := func(i int, fp string) Snapshot {
		s := historySnapshot(t, i, []Host{{IP: "192.0.2.1", OpenPorts: []int{443}}})
		s.Scope.TLSPorts = []int{443}
		s.Services = []TLSResult{{IP: "192.0.2.1", Domain: "example.test", Port: 443, Certificates: []CertificateInfo{{SHA256: fp}}}}
		return s
	}
	a, b, c := makeSnapshot(0, "a"), makeSnapshot(1, "b"), makeSnapshot(2, "b")
	other := makeSnapshot(0, "c")
	other.Scope.Vantage = "other"
	r, err := NetworkMemory([]Snapshot{c, b, a, other})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Scopes) != 2 || len(r.Scopes[0].Devices) != 1 || len(r.Windows) != 4 || r.Windows[1].Baseline != nil || len(r.Windows[2].Changes) != 1 || r.Windows[2].Changes[0].Kind != "certificate_changed" || len(r.Windows[3].Changes) != 0 {
		t.Fatalf("%+v", r)
	}
	b.Services[0].Domain = "another.test"
	if len(certificateChanges(a, b)) != 0 {
		t.Fatal("compared distinct names")
	}
	if _, err := NetworkMemory([]Snapshot{a, a}); err == nil {
		t.Fatal("accepted overlapping snapshots")
	}
	a.Complete = false
	if _, err := NetworkMemory([]Snapshot{a}); err == nil {
		t.Fatal("accepted incomplete snapshot")
	}
}

func TestMemoryCaptureLoss(t *testing.T) {
	ps := NewPassiveScanner(nil)
	ps.maxEvents = 1
	rr := layers.DNSResourceRecord{Name: []byte("lab.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, IP: net.IPv4(192, 0, 2, 3)}
	frame := serializeUDP(t, net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2), 53, 50000, &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{rr, rr}})
	ps.processPacket(gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default))
	pkt := gopacket.NewPacket([]byte{1}, layers.LayerTypeEthernet, gopacket.Default)
	pkt.Metadata().Length = 100
	ps.processPacket(pkt)
	capture := ps.Report()
	if capture.DroppedDNS != 1 || len(capture.DNS) != 1 || capture.DroppedEvents < 1 || capture.DecodeErrors != 1 || capture.TruncatedPackets != 1 {
		t.Fatalf("%+v", capture)
	}
	drops := 2
	capture.KernelDrops = &drops
	a := historySnapshot(t, 0, nil)
	a.Kind = "capture"
	a.Scope = ScanScope{Interface: "test", Vantage: "local"}
	a.Capture = &capture
	b := historySnapshot(t, 1, nil)
	b.Kind, b.Scope, b.Capture = a.Kind, a.Scope, &CaptureReport{Packets: 1}
	r, err := NetworkMemory([]Snapshot{b, a})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"dropped_dns", "truncated_packets", "decode_errors", "kernel_drops", "dropped_events"}
	if !reflect.DeepEqual(r.Windows[0].Issues, want) || !reflect.DeepEqual(r.Windows[1].BaselineIssues, want) {
		t.Fatal(r.Windows)
	}
}

func TestIncidentEvidence(t *testing.T) {
	a := historySnapshot(t, 0, nil)
	b := historySnapshot(t, 1, []Host{{IP: "192.0.2.1", OpenPorts: []int{443}}})
	c, d := a, b
	c.Scope.Vantage = "remote"
	d.Scope.Vantage = "remote"
	e, f := a, b
	e.Kind, f.Kind = "capture", "capture"
	e.Scope = ScanScope{Interface: "offline", Vantage: "lab"}
	f.Scope = e.Scope
	f.Hosts = nil
	e.Capture = &CaptureReport{Packets: 1, DroppedDNS: 2}
	f.Capture = &CaptureReport{Packets: 1, Neighbors: []NeighborInfo{{Protocol: "LLDP", ChassisID: "test", PortID: "1"}}}
	report, err := NetworkMemory([]Snapshot{a, b, c, d, e, f})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Incidents) != 2 || report.Incidents[0].QualityWarning || !report.Incidents[1].QualityWarning {
		t.Fatal(report.Incidents)
	}
	last := report.Windows[5]
	if report.Incidents[1].Later != last.SnapshotID || last.BaselineID != report.Windows[2].SnapshotID || len(last.Nodes) != 1 || last.Nodes[0].Status != "added" {
		t.Fatal(last)
	}
	d.Hosts = []Host{{IP: "192.0.2.5", OpenPorts: []int{443}}}
	far := historySnapshot(t, 7, nil)
	f.StartedAt, f.FinishedAt = far.StartedAt, far.FinishedAt
	report, err = NetworkMemory([]Snapshot{a, b, c, d, e, f})
	if err != nil || len(report.Incidents) != 0 {
		t.Fatalf("unrelated incidents: %v %v", report.Incidents, err)
	}
}
