package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// PassiveHost tracks passively discovered information about a host.
type PassiveHost struct {
	IP          string   `json:"ip"`
	MAC         string   `json:"mac,omitempty"`
	InferredOS  string   `json:"os,omitempty"`
	L7Protocols []string `json:"l7_protocols,omitempty"`
	Hostnames   []string `json:"hostnames,omitempty"`
}

// PassiveScanner accumulates host intelligence from captured packets.
type PassiveScanner struct {
	hosts          map[string]*PassiveHost
	neighbors      []NeighborInfo
	ripInfos       []RIPInfo
	bgpPeers       []BGPInfo
	ospfNeighbors  []OSPFInfo
	mu             sync.Mutex
	starlarkEngine *StarlarkEngine
	report         CaptureReport
	maxEvents      int
	packetCount    int
	maxHosts       int
	droppedHosts   int
	wpaDecrypter   *WPADecrypter
}

// NewPassiveScanner returns an initialised PassiveScanner.
func NewPassiveScanner(engine *StarlarkEngine) *PassiveScanner {
	return &PassiveScanner{
		hosts:          make(map[string]*PassiveHost),
		neighbors:      []NeighborInfo{},
		ripInfos:       []RIPInfo{},
		bgpPeers:       []BGPInfo{},
		ospfNeighbors:  []OSPFInfo{},
		starlarkEngine: engine,
		maxEvents:      10000,
		maxHosts:       65536,
	}
}

// EnableWPA2Decryption arms the scanner to decrypt WPA2-PSK traffic.
func (ps *PassiveScanner) EnableWPA2Decryption(ssid, passphrase string) error {
	if len(ssid) < 1 || len(ssid) > 32 || len(passphrase) < 8 || len(passphrase) > 63 {
		return fmt.Errorf("WPA2 requires SSID of 1-32 bytes and passphrase of 8-63 bytes")
	}
	ps.wpaDecrypter = NewWPADecrypter(ssid, passphrase)
	return nil
}

// SniffNetwork listens on iface for duration and returns discovered hosts.
func (ps *PassiveScanner) SniffNetwork(ctx context.Context, iface string, duration time.Duration, monitorMode bool) ([]PassiveHost, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if iface == "" || duration <= 0 {
		return nil, fmt.Errorf("interface and positive capture duration are required")
	}
	inactive, err := pcap.NewInactiveHandle(iface)
	if err != nil {
		return nil, err
	}
	defer inactive.CleanUp()
	if monitorMode {
		if err = inactive.SetRFMon(true); err != nil {
			return nil, fmt.Errorf("monitor mode: %w", err)
		}
	}
	if err = inactive.SetSnapLen(65535); err != nil {
		return nil, err
	}
	if err = inactive.SetPromisc(true); err != nil {
		return nil, err
	}
	// gopacket puts positive-timeout handles into nonblocking mode and polls.
	if err = inactive.SetTimeout(100 * time.Millisecond); err != nil {
		return nil, err
	}
	handle, err := inactive.Activate()
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	err = ps.consume(ctx, handle, handle.LinkType(), time.Now().Add(duration))
	if stats, statErr := handle.Stats(); statErr == nil {
		ps.mu.Lock()
		ps.report.KernelDrops = &stats.PacketsDropped
		ps.mu.Unlock()
	}
	return ps.getResults(), err
}

func (ps *PassiveScanner) processPacket(packet gopacket.Packet) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.observePacket(packet)
	if e := packet.ErrorLayer(); e != nil && ps.starlarkEngine != nil {
		ps.starlarkEngine.EvalMalformed("", "", e.Error().Error())
	}

	var srcIP, dstIP string
	var srcMAC string
	var ttl uint8
	var isWireless bool
	var detectedProtos []string

	// ── L2: Ethernet or 802.11 ──────────────────────────────────────────────
	if dot11Layer := packet.Layer(layers.LayerTypeDot11); dot11Layer != nil {
		dot11, _ := dot11Layer.(*layers.Dot11)
		srcMAC = dot11.Address2.String()
		isWireless = true
		detectedProtos = append(detectedProtos, "802.11")

		if ps.wpaDecrypter != nil {
			if eapolLayer := packet.Layer(layers.LayerTypeEAPOL); eapolLayer != nil {
				eapol, _ := eapolLayer.(*layers.EAPOL)
				ps.wpaDecrypter.ProcessEAPOL(dot11, eapol)
			} else if dataLayer := packet.Layer(layers.LayerTypeDot11Data); dataLayer != nil && dot11.Flags.WEP() {
				decrypted, err := ps.wpaDecrypter.DecryptPacket(dot11, dataLayer.LayerPayload())
				if err == nil && len(decrypted) > 0 {
					switch decrypted[0] >> 4 {
					case 4:
						if np := gopacket.NewPacket(decrypted, layers.LayerTypeIPv4, gopacket.Default); np.Layer(layers.LayerTypeIPv4) != nil {
							packet = np
						}
					case 6:
						if np := gopacket.NewPacket(decrypted, layers.LayerTypeIPv6, gopacket.Default); np.Layer(layers.LayerTypeIPv6) != nil {
							packet = np
						}
					}
				}
			}
		}
	} else if ethLayer := packet.Layer(layers.LayerTypeEthernet); ethLayer != nil {
		eth, _ := ethLayer.(*layers.Ethernet)
		srcMAC = eth.SrcMAC.String()
	}

	// 802.1X EAPOL frames
	if packet.Layer(layers.LayerTypeEAPOL) != nil {
		detectedProtos = append(detectedProtos, "802.1X (EAPOL)")
	}

	// ── L3 ───────────────────────────────────────────────────────────────────
	if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
		ip, _ := ipLayer.(*layers.IPv4)
		srcIP = ip.SrcIP.String()
		dstIP = ip.DstIP.String()
		ttl = ip.TTL
	} else if ipLayer := packet.Layer(layers.LayerTypeIPv6); ipLayer != nil {
		ip, _ := ipLayer.(*layers.IPv6)
		srcIP = ip.SrcIP.String()
		dstIP = ip.DstIP.String()
		ttl = ip.HopLimit
	} else {
		// Pure L2 frame (e.g. bare EAPOL) — track by MAC if available.
		if srcMAC != "" {
			srcIP = "MAC:" + srcMAC
		} else {
			return
		}
	}

	if _, exists := ps.hosts[srcIP]; !exists && len(ps.hosts) >= ps.maxHosts {
		ps.droppedHosts++
		return
	}
	host := ps.getOrCreateHost(srcIP)
	if srcMAC != "" && host.MAC == "" {
		host.MAC = srcMAC
	}
	if isWireless {
		ps.addProtocol(host, "Wireless (802.11)")
	}
	for _, proto := range detectedProtos {
		ps.addProtocol(host, proto)
	}

	// ── L4: TCP ──────────────────────────────────────────────────────────────
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp, _ := tcpLayer.(*layers.TCP)

		// Passive OS fingerprinting from TCP SYN.
		if tcp.SYN && !tcp.ACK && host.InferredOS == "" {
			host.InferredOS = fingerprintOS(ttl, tcp.Window, tcp.Options)
		}

		if app := packet.ApplicationLayer(); app != nil {
			payload := app.Payload()
			payloadStr := string(payload)
			if strings.HasPrefix(payloadStr, "GET ") || strings.HasPrefix(payloadStr, "POST ") ||
				strings.HasPrefix(payloadStr, "PUT ") || strings.HasPrefix(payloadStr, "HTTP/") {
				ps.addProtocol(host, "HTTP")
				for _, line := range strings.Split(payloadStr, "\r\n") {
					if strings.HasPrefix(line, "Host: ") {
						ps.addHostname(host, strings.TrimSpace(strings.TrimPrefix(line, "Host: ")))
					}
				}
			} else if tcp.DstPort == 443 || tcp.SrcPort == 443 {
				ps.addProtocol(host, "TLS")
				// Extract SNI from TLS ClientHello so we capture the target hostname.
				if sni := extractTLSSNI(payload); sni != "" {
					ps.addHostname(host, sni)
				}
			}
		} else if tcp.DstPort == 443 || tcp.SrcPort == 443 {
			ps.addProtocol(host, "TLS")
		}

		// ── L4: UDP ──────────────────────────────────────────────────────────────
	} else if udpLayer := packet.Layer(layers.LayerTypeUDP); udpLayer != nil {
		udp, _ := udpLayer.(*layers.UDP)
		ps.addProtocol(host, "UDP")
		if udp.DstPort == 53 || udp.SrcPort == 53 {
			ps.addProtocol(host, "DNS")
			if dnsLayer := packet.Layer(layers.LayerTypeDNS); dnsLayer != nil {
				dns, _ := dnsLayer.(*layers.DNS)
				for _, q := range dns.Questions {
					ps.addHostname(host, string(q.Name))
				}
			}
		}

		// ── L4: ICMP ─────────────────────────────────────────────────────────────
	} else if packet.Layer(layers.LayerTypeICMPv4) != nil {
		ps.addProtocol(host, "ICMP")
		if app := packet.ApplicationLayer(); app != nil {
			icmpPayload := string(app.Payload())
			if len(icmpPayload) > 64 {
				entropy := CalculateShannonEntropy(icmpPayload)
				if entropy > 4.8 {
					log.Printf("[ANOMALY] High-entropy ICMP payload from %s (entropy=%.2f) — possible tunnelling/exfil", srcIP, entropy)
					ps.addProtocol(host, fmt.Sprintf("ICMP Tunneling/C2 (entropy=%.2f)", entropy))
				}
			}
		}
	}

	if ps.starlarkEngine != nil {
		ps.starlarkEngine.EvalPassiveHost(*host)

	}

	_ = dstIP
}

// extractTLSSNI parses a TLS ClientHello and returns the SNI value, or "" if
// the record is not a ClientHello or does not contain an SNI extension.
func extractTLSSNI(payload []byte) string {
	if len(payload) < 9 || payload[0] != 22 || payload[5] != 1 {
		return ""
	}
	recordLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if recordLen < 4 || recordLen > len(payload)-5 {
		return ""
	}
	payload = payload[:5+recordLen]
	handshakeLen := int(payload[6])<<16 | int(payload[7])<<8 | int(payload[8])
	if handshakeLen > len(payload)-9 {
		return ""
	}
	payload = payload[:9+handshakeLen]
	offset := 43
	if len(payload) <= offset {
		return ""
	}
	offset += 1 + int(payload[offset])
	if offset+2 > len(payload) {
		return ""
	}
	cipherLen := int(binary.BigEndian.Uint16(payload[offset:]))
	offset += 2 + cipherLen
	if offset >= len(payload) {
		return ""
	}
	offset += 1 + int(payload[offset])
	if offset+2 > len(payload) {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(payload[offset:]))
	offset += 2
	end := offset + extLen
	if end > len(payload) {
		return ""
	}
	for offset+4 <= end {
		kind := binary.BigEndian.Uint16(payload[offset:])
		size := int(binary.BigEndian.Uint16(payload[offset+2:]))
		offset += 4
		if offset+size > end {
			return ""
		}
		ext := payload[offset : offset+size]
		if kind == 0 {
			if len(ext) < 2 || int(binary.BigEndian.Uint16(ext[:2])) != len(ext)-2 {
				return ""
			}
			for pos := 2; pos+3 <= len(ext); {
				nameType := ext[pos]
				n := int(binary.BigEndian.Uint16(ext[pos+1 : pos+3]))
				pos += 3
				if pos+n > len(ext) {
					return ""
				}
				if nameType == 0 {
					return string(ext[pos : pos+n])
				}
				pos += n
			}
		}
		offset += size
	}
	return ""
}

// ── Helper methods ────────────────────────────────────────────────────────────

func (ps *PassiveScanner) addNeighbor(ni NeighborInfo) {
	for i, existing := range ps.neighbors {
		if existing.ChassisID == ni.ChassisID && existing.PortID == ni.PortID && existing.Protocol == ni.Protocol {
			ps.neighbors[i] = ni
			return
		}
	}
	if len(ps.neighbors) < 65536 {
		ps.neighbors = append(ps.neighbors, ni)
	}
}

func (ps *PassiveScanner) addRIPInfo(info RIPInfo) {
	for i, existing := range ps.ripInfos {
		if existing.Source == info.Source && existing.Destination == info.Destination {
			ps.ripInfos[i] = info
			return
		}
	}
	if len(ps.ripInfos) < 65536 {
		ps.ripInfos = append(ps.ripInfos, info)
	}
}

func (ps *PassiveScanner) addBGPInfo(info BGPInfo) {
	for i, existing := range ps.bgpPeers {
		if existing.NeighborIp == info.NeighborIp {
			if info.Asn != 0 {
				ps.bgpPeers[i].Asn = info.Asn
			}
			ps.bgpPeers[i].Nlri = uniqueStrings(append(existing.Nlri, info.Nlri...))
			if len(ps.bgpPeers[i].Nlri) > 4096 {
				ps.bgpPeers[i].Nlri = ps.bgpPeers[i].Nlri[:4096]
			}
			return
		}
	}
	if len(ps.bgpPeers) < 65536 {
		ps.bgpPeers = append(ps.bgpPeers, info)
	}
}

func (ps *PassiveScanner) addOSPFInfo(info OSPFInfo) {
	for i, existing := range ps.ospfNeighbors {
		if existing.RouterId == info.RouterId && existing.AreaId == info.AreaId {
			ps.ospfNeighbors[i] = info
			return
		}
	}
	if len(ps.ospfNeighbors) < 65536 {
		ps.ospfNeighbors = append(ps.ospfNeighbors, info)
	}
}

func fingerprintOS(ttl uint8, windowSize uint16, options []layers.TCPOption) string {
	switch guessInitialTTL(ttl) {
	case 128:
		if windowSize == 8192 || windowSize == 64240 {
			return "Windows"
		}
		return "Windows (Generic)"
	case 64:
		if windowSize == 65535 {
			return "macOS / iOS / FreeBSD"
		}
		if windowSize == 5840 || windowSize == 29200 || windowSize == 64240 {
			return "Linux"
		}
		return "Linux/Unix"
	}
	return fmt.Sprintf("Unknown (TTL:%d, Win:%d)", ttl, windowSize)
}

func guessInitialTTL(ttl uint8) uint8 {
	if ttl <= 64 {
		return 64
	} else if ttl <= 128 {
		return 128
	}
	return 255
}

func (ps *PassiveScanner) getOrCreateHost(ip string) *PassiveHost {
	if h, ok := ps.hosts[ip]; ok {
		return h
	}
	h := &PassiveHost{IP: ip}
	ps.hosts[ip] = h
	return h
}

// addProtocol appends a deduplicated protocol. Plugins run once after packet processing.
func (ps *PassiveScanner) addProtocol(h *PassiveHost, proto string) {
	for _, p := range h.L7Protocols {
		if p == proto {
			return
		}
	}
	h.L7Protocols = append(h.L7Protocols, proto)

}

func (ps *PassiveScanner) addHostname(h *PassiveHost, hostname string) {
	if hostname == "" {
		return
	}
	for _, n := range h.Hostnames {
		if n == hostname {
			return
		}
	}
	h.Hostnames = append(h.Hostnames, hostname)

	if isDGA, entropy := IsDGA(hostname); isDGA {
		log.Printf("[ANOMALY] DGA domain detected: %s (entropy=%.2f) from %s", hostname, entropy, h.IP)
		ps.addProtocol(h, fmt.Sprintf("Malware C2 (DGA entropy=%.2f)", entropy))
	}
}

func (ps *PassiveScanner) getResults() []PassiveHost {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	res := make([]PassiveHost, 0, len(ps.hosts))
	for _, h := range ps.hosts {
		copyHost := *h
		copyHost.L7Protocols = append([]string(nil), h.L7Protocols...)
		copyHost.Hostnames = append([]string(nil), h.Hostnames...)
		sort.Strings(copyHost.L7Protocols)
		sort.Strings(copyHost.Hostnames)
		res = append(res, copyHost)
	}
	sort.Slice(res, func(i, j int) bool { return res[i].IP < res[j].IP })
	return res
}
