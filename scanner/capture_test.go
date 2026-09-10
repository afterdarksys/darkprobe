package scanner

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

func serializeUDP(t *testing.T, src, dst net.IP, srcPort, dstPort layers.UDPPort, body gopacket.SerializableLayer) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: src, DstIP: dst}
	udp := &layers.UDP{SrcPort: srcPort, DstPort: dstPort}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	b := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, body); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func writeCapture(t *testing.T, path string, frames [][]byte, ng bool) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var write func(gopacket.CaptureInfo, []byte) error
	if ng {
		w, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Flush()
		write = w.WritePacket
	} else {
		w := pcapgo.NewWriter(f)
		if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			t.Fatal(err)
		}
		write = w.WritePacket
	}
	for i, frame := range frames {
		ci := gopacket.CaptureInfo{Timestamp: time.Date(2026, 9, 10, 0, 0, i, 0, time.UTC), CaptureLength: len(frame), Length: len(frame)}
		if err := write(ci, frame); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReplayPCAPAndPCAPNG(t *testing.T) {
	dns := &layers.DNS{ID: 1, QR: true, ResponseCode: layers.DNSResponseCodeNXDomain, Questions: []layers.DNSQuestion{{Name: []byte("missing.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	frame := serializeUDP(t, net.IPv4(192, 0, 2, 53), net.IPv4(192, 0, 2, 1), 53, 53000, dns)
	for _, ng := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "capture.pcap")
		writeCapture(t, path, [][]byte{frame, {1, 2, 3}}, ng)
		ps := NewPassiveScanner(nil)
		report, err := ps.ReplayPCAP(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		if report.Packets != 2 || len(report.Events) < 2 || report.Events[0].Kind != "dns_failure" || report.FirstPacket.IsZero() {
			t.Fatalf("report=%+v", report)
		}
		if !reflect.DeepEqual(report, ps.Report()) {
			t.Fatal("repeated report changed or mutated state")
		}
	}
}

type fakePacketReader struct {
	err   error
	calls int
}

func (r *fakePacketReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	r.calls++
	if r.err == pcap.NextErrorTimeoutExpired {
		time.Sleep(time.Millisecond)
	}
	return nil, gopacket.CaptureInfo{}, r.err
}

func TestCaptureIdleCancellationEOFAndErrors(t *testing.T) {
	ps := NewPassiveScanner(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	r := &fakePacketReader{err: pcap.NextErrorTimeoutExpired}
	if err := ps.consume(ctx, r, layers.LinkTypeEthernet, time.Time{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if r.calls == 0 {
		t.Fatal("reader not exercised")
	}
	if err := ps.consume(context.Background(), r, layers.LinkTypeEthernet, time.Now().Add(5*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := ps.consume(context.Background(), &fakePacketReader{err: io.EOF}, layers.LinkTypeEthernet, time.Time{}); err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("bad capture")
	if err := ps.consume(context.Background(), &fakePacketReader{err: sentinel}, layers.LinkTypeEthernet, time.Time{}); !errors.Is(err, sentinel) {
		t.Fatalf("read error swallowed: %v", err)
	}
}

func TestPluginCompletionAndExecutionLimit(t *testing.T) {
	dir := t.TempDir()
	source := "def process_packet(pkt):\n    for i in range(1000000):\n        x = i * i\n"
	if err := os.WriteFile(filepath.Join(dir, "limit.star"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	engine, err := LoadPlugins(dir)
	if err != nil {
		t.Fatal(err)
	}
	frame := serializeUDP(t, net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2), 1000, 1001, gopacket.Payload([]byte("test")))
	ps := NewPassiveScanner(engine)
	ps.processPacket(gopacket.NewPacket(frame, layers.LinkTypeEthernet, gopacket.Default))
	if len(ps.Report().PluginErrors) != 1 {
		t.Fatal("plugin error not completed/reported before return")
	}
	if _, err := LoadPlugins(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing plugin path silently ignored")
	}
}

func TestRoutingParsersAndNeighborCapture(t *testing.T) {
	rip := make([]byte, 24)
	rip[0] = 2
	rip[1] = 2
	binary.BigEndian.PutUint16(rip[4:6], 2)
	copy(rip[8:12], []byte{192, 0, 2, 0})
	copy(rip[12:16], []byte{255, 255, 255, 0})
	binary.BigEndian.PutUint32(rip[20:24], 2)
	routes := parseRIP(rip, "192.0.2.1")
	if len(routes) != 1 || routes[0].Destination != "192.0.2.0/24" || routes[0].Metric != 2 {
		t.Fatalf("routes=%+v", routes)
	}
	bgp := make([]byte, 29)
	for i := 0; i < 16; i++ {
		bgp[i] = 255
	}
	binary.BigEndian.PutUint16(bgp[16:18], 29)
	bgp[18] = 1
	bgp[19] = 4
	binary.BigEndian.PutUint16(bgp[20:22], 64512)
	if peers := parseBGP(bgp, "192.0.2.1"); len(peers) != 1 || peers[0].Asn != 64512 {
		t.Fatalf("peers=%+v", peers)
	}
	if peers := parseBGP(bgp[:28], "192.0.2.1"); len(peers) != 0 {
		t.Fatal("accepted truncated BGP")
	}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{1, 128, 194, 0, 0, 14}, EthernetType: layers.EthernetTypeLinkLayerDiscovery}
	lldp := &layers.LinkLayerDiscovery{ChassisID: layers.LLDPChassisID{Subtype: layers.LLDPChassisIDSubTypeMACAddr, ID: []byte{2, 0, 0, 0, 0, 1}}, PortID: layers.LLDPPortID{Subtype: layers.LLDPPortIDSubtypeIfaceName, ID: []byte("eth0")}, TTL: 120}
	b := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true}, eth, lldp); err != nil {
		t.Fatal(err)
	}
	ps := NewPassiveScanner(nil)
	ps.processPacket(gopacket.NewPacket(b.Bytes(), layers.LinkTypeEthernet, gopacket.Default))
	if n := ps.GetNeighbors(); len(n) != 1 || n[0].PortID != "eth0" {
		t.Fatalf("neighbors=%+v", n)
	}
}

func TestCaptureEventBoundsAndCorrelation(t *testing.T) {
	ps := NewPassiveScanner(nil)
	ps.maxEvents = 2
	for i := 0; i < 4; i++ {
		ps.event(PacketEvent{Kind: "test"})
	}
	if len(ps.Report().Events) != 2 || ps.Report().DroppedEvents != 2 {
		t.Fatal("event bound not enforced")
	}
	now := time.Now()
	events := []PacketEvent{
		{ID: 1, Time: now, Kind: "dns_answer", Destination: "192.0.2.1", Detail: "192.0.2.2"},
		{ID: 2, Time: now.Add(time.Second), Kind: "tcp_syn", Source: "192.0.2.1", Destination: "192.0.2.2", SourcePort: 40000, DestinationPort: 443},
		{ID: 3, Time: now.Add(2 * time.Second), Kind: "tcp_reset", Source: "192.0.2.2", Destination: "192.0.2.1", SourcePort: 443, DestinationPort: 40000},
	}
	correlateEvents(events)
	if !reflect.DeepEqual(events[1].Related, []int{1}) || !reflect.DeepEqual(events[2].Related, []int{2}) {
		t.Fatalf("events=%+v", events)
	}
}

func FuzzPacketParsers(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{1, 2, 3})
	f.Add(make([]byte, 60))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			t.Skip()
		}
		ps := NewPassiveScanner(nil)
		ps.processPacket(gopacket.NewPacket(data, layers.LinkTypeEthernet, gopacket.Default))
		_ = ps.Report()
		_ = extractTLSSNI(data)
		_ = parseRIP(data, "192.0.2.1")
		_ = parseBGP(data, "192.0.2.1")
	})
}
func FuzzWirelessTruncation(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, 95))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			t.Skip()
		}
		w := &WPADecrypter{ClientStates: map[string]*WPAClientState{"02:00:00:00:00:02": {Valid: true, PTK: make([]byte, 64)}}}
		dot := &layers.Dot11{BaseLayer: layers.BaseLayer{Contents: data}, Flags: layers.Dot11FlagsWEP, Address1: net.HardwareAddr{2, 0, 0, 0, 0, 1}, Address2: net.HardwareAddr{2, 0, 0, 0, 0, 2}, Address3: net.HardwareAddr{2, 0, 0, 0, 0, 3}}
		w.ProcessEAPOL(dot, &layers.EAPOL{BaseLayer: layers.BaseLayer{Payload: data}})
		_, _ = w.DecryptPacket(dot, data)
	})
}

func TestSNIBoundaries(t *testing.T) {
	name := []byte("example.com")
	ext := append([]byte{0, byte(3 + len(name)), 0, 0, byte(len(name))}, name...)
	extensions := append([]byte{0, 0, 0, byte(len(ext))}, ext...)
	body := append(make([]byte, 34), 0, 0, 2, 0, 47, 1, 0, 0, byte(len(extensions)))
	body = append(body, extensions...)
	handshake := append([]byte{1, 0, 0, byte(len(body))}, body...)
	record := append([]byte{22, 3, 3, 0, byte(len(handshake))}, handshake...)
	if got := extractTLSSNI(record); got != "example.com" {
		t.Fatalf("SNI=%q", got)
	}
	for i := 0; i < len(record); i++ {
		if got := extractTLSSNI(record[:i]); got != "" {
			t.Fatalf("accepted truncation at %d: %q", i, got)
		}
	}
	malformed := append([]byte(nil), record...)
	malformed[len(malformed)-len(name)-1] = 255
	if got := extractTLSSNI(malformed); got != "" {
		t.Fatalf("accepted oversized name %q", got)
	}
}
