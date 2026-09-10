package scanner

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func neighborKey(n NeighborInfo) string { return n.Protocol + "|" + n.ChassisID + "|" + n.PortID }

func (ps *PassiveScanner) observeTopology(p gopacket.Packet, e PacketEvent) {
	if l, ok := p.Layer(layers.LayerTypeLinkLayerDiscovery).(*layers.LinkLayerDiscovery); ok {
		n := NeighborInfo{Protocol: "LLDP", ChassisID: fmt.Sprintf("%x", l.ChassisID.ID), PortID: string(l.PortID.ID)}
		if info, ok := p.Layer(layers.LayerTypeLinkLayerDiscoveryInfo).(*layers.LinkLayerDiscoveryInfo); ok {
			n.SystemName = info.SysName
			if len(info.MgmtAddress.Address) == 4 || len(info.MgmtAddress.Address) == 16 {
				n.ManagementIP = net.IP(info.MgmtAddress.Address).String()
			}
			c := info.SysCapabilities.EnabledCap
			for _, cap := range []struct {
				name    string
				enabled bool
			}{{"bridge", c.Bridge}, {"router", c.Router}, {"wlan_ap", c.WLANAP}, {"phone", c.Phone}, {"station", c.StationOnly}, {"repeater", c.Repeater}} {
				if cap.enabled {
					n.Capabilities = append(n.Capabilities, cap.name)
				}
			}
		}
		ps.addNeighbor(n)
	}
	if info, ok := p.Layer(layers.LayerTypeCiscoDiscoveryInfo).(*layers.CiscoDiscoveryInfo); ok {
		n := NeighborInfo{Protocol: "CDP", ChassisID: info.DeviceID, PortID: info.PortID, SystemName: info.SysName}
		if n.SystemName == "" {
			n.SystemName = info.DeviceID
		}
		if len(info.Addresses) > 0 {
			n.ManagementIP = info.Addresses[0].String()
		}
		c := info.Capabilities
		for _, cap := range []struct {
			name    string
			enabled bool
		}{{"router", c.L3Router}, {"switch", c.L2Switch}, {"bridge", c.TBBridge || c.SPBridge}, {"host", c.IsHost}, {"phone", c.IsPhone}} {
			if cap.enabled {
				n.Capabilities = append(n.Capabilities, cap.name)
			}
		}
		ps.addNeighbor(n)
	}
	if udp, ok := p.Layer(layers.LayerTypeUDP).(*layers.UDP); ok && (udp.SrcPort == 520 || udp.DstPort == 520) {
		for _, r := range parseRIP(udp.Payload, e.Source) {
			ps.addRIPInfo(r)
		}
	}
	if tcp, ok := p.Layer(layers.LayerTypeTCP).(*layers.TCP); ok && (tcp.SrcPort == 179 || tcp.DstPort == 179) {
		for _, b := range parseBGP(tcp.Payload, e.Source) {
			ps.addBGPInfo(b)
		}
	}
	if o, ok := p.Layer(layers.LayerTypeOSPF).(*layers.OSPFv2); ok {
		ps.addOSPFInfo(OSPFInfo{RouterId: ipv4Number(o.RouterID), AreaId: ipv4Number(o.AreaID), LsaType: o.Type.String()})
	}
	if o, ok := p.Layer(layers.LayerTypeOSPF).(*layers.OSPFv3); ok {
		ps.addOSPFInfo(OSPFInfo{RouterId: ipv4Number(o.RouterID), AreaId: ipv4Number(o.AreaID), LsaType: o.Type.String()})
	}
}
func ipv4Number(n uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return net.IP(b[:]).String()
}

func parseRIP(data []byte, src string) []RIPInfo {
	result := []RIPInfo{}
	if len(data) < 4 || data[0] != 2 || data[1] != 2 || (len(data)-4)%20 != 0 {
		return result
	}
	for b := data[4:]; len(b) >= 20; b = b[20:] {
		if binary.BigEndian.Uint16(b[:2]) != 2 {
			continue
		}
		metric := binary.BigEndian.Uint32(b[16:20])
		if metric < 1 || metric > 16 {
			continue
		}
		mask := net.IPMask(b[8:12])
		ones, bits := mask.Size()
		if bits != 32 {
			continue
		}
		prefix := fmt.Sprintf("%s/%d", net.IP(b[4:8]).Mask(mask), ones)
		result = append(result, RIPInfo{Source: src, Destination: prefix, Metric: metric})
	}
	return result
}

// parseBGP reports complete messages in this TCP segment. It does not invent
// missing bytes or claim a reconstructed routing table from partial sessions.
func parseBGP(data []byte, src string) []BGPInfo {
	result := []BGPInfo{}
	marker := bytes.Repeat([]byte{255}, 16)
	for len(data) >= 19 {
		if !bytes.Equal(data[:16], marker) {
			break
		}
		size := int(binary.BigEndian.Uint16(data[16:18]))
		if size < 19 || size > 4096 || size > len(data) {
			break
		}
		body := data[19:size]
		switch data[18] {
		case 1:
			if len(body) >= 10 && body[0] == 4 {
				result = append(result, BGPInfo{Asn: uint32(binary.BigEndian.Uint16(body[1:3])), NeighborIp: src})
			}
		case 2:
			if len(body) >= 4 {
				withdrawn := int(binary.BigEndian.Uint16(body[:2]))
				offset := 2 + withdrawn
				if offset+2 <= len(body) {
					attrs := int(binary.BigEndian.Uint16(body[offset : offset+2]))
					offset += 2 + attrs
					if offset <= len(body) {
						prefixes, ok := parseNLRIs(body[offset:])
						if ok {
							result = append(result, BGPInfo{NeighborIp: src, Nlri: prefixes})
						}
					}
				}
			}
		}
		data = data[size:]
	}
	return result
}
func parseNLRIs(b []byte) ([]string, bool) {
	result := []string{}
	for len(b) > 0 {
		bits := int(b[0])
		size := (bits + 7) / 8
		if bits > 32 || len(b) < 1+size {
			return nil, false
		}
		ip := make(net.IP, 4)
		copy(ip, b[1:1+size])
		ip = ip.Mask(net.CIDRMask(bits, 32))
		result = append(result, fmt.Sprintf("%s/%d", ip, bits))
		b = b[1+size:]
	}
	return result, true
}

func topologyValues(r *CaptureReport) map[string]string {
	values := map[string]string{}
	if r == nil {
		return values
	}
	for _, n := range r.Neighbors {
		values["neighbor:"+neighborKey(n)] = n.SystemName + " " + n.ManagementIP + " " + strings.Join(n.Capabilities, ",")
	}
	for _, v := range r.RIP {
		values["rip:"+v.Source+":"+v.Destination] = fmt.Sprint(v.Metric)
	}
	for _, v := range r.BGP {
		values["bgp:"+v.NeighborIp] = fmt.Sprintf("asn=%d prefixes=%v", v.Asn, v.Nlri)
	}
	for _, v := range r.OSPF {
		values["ospf:"+v.RouterId+":"+v.AreaId] = v.LsaType
	}
	return values
}
