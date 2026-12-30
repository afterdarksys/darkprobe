package scanner

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

type PacketEvent struct {
	ID              int       `json:"id"`
	Time            time.Time `json:"time"`
	Kind            string    `json:"kind"`
	Source          string    `json:"source,omitempty"`
	Destination     string    `json:"destination,omitempty"`
	SourcePort      uint16    `json:"source_port,omitempty"`
	DestinationPort uint16    `json:"destination_port,omitempty"`
	Name            string    `json:"name,omitempty"`
	Detail          string    `json:"detail,omitempty"`
	Related         []int     `json:"related,omitempty"`
}

type DNSBinding struct {
	Name string    `json:"name"`
	IP   string    `json:"ip"`
	Time time.Time `json:"time"`
	TTL  uint32    `json:"ttl"`
}

type CaptureReport struct {
	FirstPacket      time.Time      `json:"first_packet"`
	LastPacket       time.Time      `json:"last_packet"`
	Hosts            []PassiveHost  `json:"hosts"`
	Neighbors        []NeighborInfo `json:"neighbors"`
	RIP              []RIPInfo      `json:"rip"`
	BGP              []BGPInfo      `json:"bgp"`
	OSPF             []OSPFInfo     `json:"ospf"`
	Events           []PacketEvent  `json:"events"`
	DNS              []DNSBinding   `json:"dns"`
	Packets          int            `json:"packets"`
	DroppedEvents    int            `json:"dropped_events"`
	DroppedDNS       int            `json:"dropped_dns,omitempty"`
	TruncatedPackets int            `json:"truncated_packets,omitempty"`
	DecodeErrors     int            `json:"decode_errors,omitempty"`
	KernelDrops      *int           `json:"kernel_drops,omitempty"`
	DroppedHosts     int            `json:"dropped_hosts"`
	PluginErrors     []string       `json:"plugin_errors"`
}

type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

func (ps *PassiveScanner) consume(ctx context.Context, source packetReader, link layers.LinkType, deadline time.Time) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return nil
		}
		data, ci, err := source.ReadPacketData()
		if errors.Is(err, pcap.NextErrorTimeoutExpired) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read capture: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		packet := gopacket.NewPacket(data, link, gopacket.Default)
		packet.Metadata().CaptureInfo = ci
		ps.processPacket(packet)
	}
}

// ReplayPCAP accepts classic PCAP and PCAPNG with a single link type. It never opens a network interface.
func (ps *PassiveScanner) ReplayPCAP(ctx context.Context, path string) (CaptureReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return CaptureReport{}, err
	}
	defer f.Close()
	b := bufio.NewReader(f)
	magic, err := b.Peek(4)
	if err != nil {
		return CaptureReport{}, err
	}
	var reader packetReader
	var link layers.LinkType
	if binary.BigEndian.Uint32(magic) == 0x0a0d0d0a {
		opts := pcapgo.DefaultNgReaderOptions
		opts.ErrorOnMismatchingLinkType = true
		r, e := pcapgo.NewNgReader(b, opts)
		if e != nil {
			return CaptureReport{}, e
		}
		reader = r
		link = r.LinkType()
	} else {
		r, e := pcapgo.NewReader(b)
		if e != nil {
			return CaptureReport{}, e
		}
		reader = r
		link = r.LinkType()
	}
	err = ps.consume(ctx, reader, link, time.Time{})
	return ps.Report(), err
}

func (ps *PassiveScanner) Report() CaptureReport {
	hosts := ps.getResults()
	ps.mu.Lock()
	defer ps.mu.Unlock()
	r := ps.report
	r.Hosts = hosts
	r.Packets = ps.packetCount
	r.DroppedHosts = ps.droppedHosts
	r.Neighbors = append([]NeighborInfo{}, ps.neighbors...)
	for i := range r.Neighbors {
		r.Neighbors[i].Capabilities = append([]string{}, r.Neighbors[i].Capabilities...)
	}
	r.RIP = append([]RIPInfo{}, ps.ripInfos...)
	r.BGP = append([]BGPInfo{}, ps.bgpPeers...)
	r.OSPF = append([]OSPFInfo{}, ps.ospfNeighbors...)
	for i := range r.BGP {
		r.BGP[i].Nlri = append([]string{}, r.BGP[i].Nlri...)
	}
	r.Events = append([]PacketEvent{}, ps.report.Events...)
	sort.SliceStable(r.Events, func(i, j int) bool { return r.Events[i].Time.Before(r.Events[j].Time) })
	r.DNS = append([]DNSBinding{}, ps.report.DNS...)
	sort.Slice(r.Neighbors, func(i, j int) bool { return neighborKey(r.Neighbors[i]) < neighborKey(r.Neighbors[j]) })
	sort.Slice(r.RIP, func(i, j int) bool {
		return r.RIP[i].Source+r.RIP[i].Destination < r.RIP[j].Source+r.RIP[j].Destination
	})
	sort.Slice(r.BGP, func(i, j int) bool { return r.BGP[i].NeighborIp < r.BGP[j].NeighborIp })
	sort.Slice(r.OSPF, func(i, j int) bool { return r.OSPF[i].RouterId+r.OSPF[i].AreaId < r.OSPF[j].RouterId+r.OSPF[j].AreaId })
	if ps.starlarkEngine != nil {
		r.PluginErrors = ps.starlarkEngine.Errors()
	} else {
		r.PluginErrors = []string{}
	}
	correlateEvents(r.Events)
	return r
}

func (ps *PassiveScanner) event(e PacketEvent) {
	if len(ps.report.Events) >= ps.maxEvents {
		ps.report.DroppedEvents++
		return
	}
	e.ID = len(ps.report.Events) + 1
	ps.report.Events = append(ps.report.Events, e)
}

// Correlation means a preceding observation on the same endpoint/flow, not proof of causation.
func correlateEvents(events []PacketEvent) {
	recent := map[string]PacketEvent{}
	answers := map[string]PacketEvent{}
	for i := range events {
		e := &events[i]
		e.Related = nil
		if e.Kind == "dns_answer" {
			answers[e.Destination+"|"+e.Detail] = *e
			continue
		}
		a := fmt.Sprintf("%s:%d", e.Source, e.SourcePort)
		b := fmt.Sprintf("%s:%d", e.Destination, e.DestinationPort)
		if a > b {
			a, b = b, a
		}
		key := a + "|" + b
		previous, found := recent[key]
		if e.Kind == "tcp_syn" {
			if dns, ok := answers[e.Source+"|"+e.Destination]; ok {
				previous = dns
				found = true
			}
		}
		if found && !e.Time.Before(previous.Time) && e.Time.Sub(previous.Time) <= 10*time.Second {
			e.Related = []int{previous.ID}
		}
		recent[key] = *e
	}
}

func (ps *PassiveScanner) observePacket(p gopacket.Packet) {
	ps.packetCount++
	meta := p.Metadata()
	if meta.Truncated || meta.Length > meta.CaptureLength {
		ps.report.TruncatedPackets++
	}
	if p.ErrorLayer() != nil {
		ps.report.DecodeErrors++
	}
	t := p.Metadata().Timestamp.UTC()
	if !t.IsZero() {
		if ps.report.FirstPacket.IsZero() || t.Before(ps.report.FirstPacket) {
			ps.report.FirstPacket = t
		}
		if t.After(ps.report.LastPacket) {
			ps.report.LastPacket = t
		}
	}
	e := PacketEvent{Time: p.Metadata().Timestamp.UTC()}
	if ip, ok := p.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok {
		e.Source = ip.SrcIP.String()
		e.Destination = ip.DstIP.String()
	}
	if ip, ok := p.Layer(layers.LayerTypeIPv6).(*layers.IPv6); ok {
		e.Source = ip.SrcIP.String()
		e.Destination = ip.DstIP.String()
	}
	if p.ErrorLayer() != nil {
		m := e
		m.Kind = "malformed"
		m.Detail = p.ErrorLayer().Error().Error()
		ps.event(m)
	}
	ps.observeTopology(p, e)
	if tcp, ok := p.Layer(layers.LayerTypeTCP).(*layers.TCP); ok {
		e.SourcePort = uint16(tcp.SrcPort)
		e.DestinationPort = uint16(tcp.DstPort)
		switch {
		case tcp.RST:
			e.Kind = "tcp_reset"
		case tcp.SYN && tcp.ACK:
			e.Kind = "tcp_syn_ack"
		case tcp.SYN:
			e.Kind = "tcp_syn"
		}
		if e.Kind != "" {
			ps.event(e)
		}
		payload := tcp.Payload
		if sni := extractTLSSNI(payload); sni != "" {
			e.Kind = "tls_client_hello"
			e.Name = sni
			ps.event(e)
		}
		if len(payload) >= 7 && payload[0] == 21 && payload[1] == 3 && binary.BigEndian.Uint16(payload[3:5]) == 2 {
			e.Kind = "tls_alert"
			e.Detail = fmt.Sprintf("plaintext alert level=%d description=%d", payload[5], payload[6])
			ps.event(e)
		}
	}
	if udp, ok := p.Layer(layers.LayerTypeUDP).(*layers.UDP); ok {
		e.SourcePort = uint16(udp.SrcPort)
		e.DestinationPort = uint16(udp.DstPort)
	}
	if dns, ok := p.Layer(layers.LayerTypeDNS).(*layers.DNS); ok {
		e.Kind = "dns_query"
		if dns.QR {
			e.Kind = "dns_response"
		}
		if dns.ResponseCode != layers.DNSResponseCodeNoErr {
			e.Kind = "dns_failure"
		}
		e.Detail = dns.ResponseCode.String()
		for _, q := range dns.Questions {
			e.Name = string(q.Name)
			ps.event(e)
		}
		for _, a := range dns.Answers {
			if (a.Type == layers.DNSTypeA || a.Type == layers.DNSTypeAAAA) && a.IP != nil {
				if len(ps.report.DNS) >= ps.maxEvents {
					ps.report.DroppedDNS++
				} else {
					ps.report.DNS = append(ps.report.DNS, DNSBinding{Name: string(a.Name), IP: a.IP.String(), Time: e.Time, TTL: a.TTL})
				}
				answer := e
				answer.Kind = "dns_answer"
				answer.Name = string(a.Name)
				answer.Detail = a.IP.String()
				ps.event(answer)
			}
		}
	}
}

func (ps *PassiveScanner) CaptureSnapshot(ctx context.Context, iface, vantage string, duration time.Duration, monitor bool) (Snapshot, error) {
	s := Snapshot{Version: SnapshotVersion, Kind: "capture", Scope: ScanScope{Vantage: vantage, Interface: iface, Duration: duration, MonitorMode: monitor}, StartedAt: time.Now().UTC(), Hosts: []Host{}}
	if vantage == "" {
		return s, fmt.Errorf("vantage is required")
	}
	_, err := ps.SniffNetwork(ctx, iface, duration, monitor)
	r := ps.Report()
	s.Capture = &r
	s.FinishedAt = time.Now().UTC()
	s.Complete = err == nil
	if err != nil {
		s.Error = err.Error()
	}
	return s, err
}
