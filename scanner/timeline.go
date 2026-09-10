package scanner

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
)

type IdentityObservation struct {
	Time         time.Time `json:"time"`
	IP           string    `json:"ip"`
	MAC          string    `json:"mac,omitempty"`
	Names        []string  `json:"names"`
	Fingerprints []string  `json:"fingerprints"`
	Ports        []int     `json:"ports"`
	Evidence     []string  `json:"evidence"`
}

type DeviceTimeline struct {
	SharedMAC    bool                  `json:"shared_mac"`
	ID           string                `json:"id"`
	Vantage      string                `json:"vantage"`
	Confidence   string                `json:"confidence"`
	Reason       string                `json:"reason"`
	Conflicts    []string              `json:"conflicts"`
	Observations []IdentityObservation `json:"observations"`
}

func IdentityTimeline(history []Snapshot) ([]DeviceTimeline, error) {
	tracks := []DeviceTimeline{}
	lastTime := map[string]time.Time{}
	for _, s := range history {
		if err := s.Validate(); err != nil {
			return nil, err
		}
		if !s.Complete {
			return nil, fmt.Errorf("identity history contains an incomplete snapshot")
		}
		if t := lastTime[s.Scope.Vantage]; !t.IsZero() && !s.StartedAt.After(t) {
			return nil, fmt.Errorf("identity history must be chronological per vantage")
		}
		lastTime[s.Scope.Vantage] = s.StartedAt
		observations := identityObservations(s)
		macCounts := map[string]int{}
		for _, o := range observations {
			if o.MAC != "" {
				macCounts[o.MAC]++
			}
		}
		for _, o := range observations {
			candidates := []int{}
			conflicts := []string{}
			confidence, reason := "low", "IP observation only; device identity is unverified."
			sharedMAC := o.MAC != "" && macCounts[o.MAC] > 1
			if sharedMAC {
				conflicts = append(conflicts, "MAC is shared by multiple IPs in this snapshot; it may be a router or multi-address device.")
			}
			for i, tr := range tracks {
				if tr.Vantage != s.Scope.Vantage {
					continue
				}
				prev := tr.Observations[len(tr.Observations)-1]
				if prev.Time.Equal(o.Time) {
					continue
				}
				if prev.IP == o.IP && prev.MAC != "" && o.MAC != "" && prev.MAC != o.MAC {
					conflicts = append(conflicts, "IP previously had a different MAC (possible DHCP reassignment or spoofing).")
					continue
				}
				if o.MAC != "" && prev.MAC == o.MAC && !sharedMAC && !tr.SharedMAC {
					candidates = append(candidates, i)
					confidence = "medium"
					reason = "Repeated unique MAC observation; MACs can be spoofed or appear across routed traffic."
				} else if prev.IP == o.IP {
					candidates = append(candidates, i)
				} else if o.MAC == "" && prev.MAC == "" && intersects(o.Names, prev.Names) && intersects(o.Fingerprints, prev.Fingerprints) {
					candidates = append(candidates, i)
					confidence = "medium"
					reason = "Matching DNS/service name and certificate fingerprint across IPs; shared service identity, not proof of the same hardware."
				}
			}
			if len(candidates) == 1 {
				tr := &tracks[candidates[0]]
				tr.Observations = append(tr.Observations, o)
				tr.SharedMAC = tr.SharedMAC || sharedMAC
				tr.Conflicts = uniqueStrings(append(tr.Conflicts, conflicts...))
				if sharedMAC {
					tr.Confidence = "low"
					tr.Reason = "Shared MAC observed; identity is ambiguous."
				} else if confidence == "medium" {
					tr.Confidence = confidence
					tr.Reason = reason
				}
			} else {
				if len(candidates) > 1 {
					confidence = "low"
					reason = "Ambiguous evidence; identities were not merged."
					conflicts = append(conflicts, "Multiple identities match this evidence; automatic merge withheld.")
				}
				if sharedMAC {
					reason = "IP observation with shared MAC; cross-IP merging withheld."
				}
				tracks = append(tracks, DeviceTimeline{SharedMAC: sharedMAC, ID: fmt.Sprintf("device-%04d", len(tracks)+1), Vantage: s.Scope.Vantage, Confidence: confidence, Reason: reason, Conflicts: conflicts, Observations: []IdentityObservation{o}})
			}
		}
	}
	return tracks, nil
}

func identityObservations(s Snapshot) []IdentityObservation {
	byIP := map[string]IdentityObservation{}
	add := func(ip, mac, name string, ports []int) {
		parsed, err := netip.ParseAddr(ip)
		if err != nil {
			return
		}
		ip = parsed.Unmap().String()
		o := byIP[ip]
		o.IP = ip
		o.Time = s.FinishedAt
		o.Ports = append(o.Ports, ports...)
		if mac != "" {
			if m, err := net.ParseMAC(mac); err == nil && len(m) == 6 && m[0]&1 == 0 {
				o.MAC = m.String()
				o.Evidence = append(o.Evidence, "Observed link-layer source MAC; may belong to a next-hop router.")
			}
		}
		if name != "" {
			o.Names = append(o.Names, strings.ToLower(strings.TrimSuffix(name, ".")))
			o.Evidence = append(o.Evidence, "Reverse DNS name from discovery.")
		}
		byIP[ip] = o
	}
	for _, h := range s.Hosts {
		add(h.IP, h.MAC, h.Hostname, h.OpenPorts)
	}
	if s.Capture != nil {
		for _, h := range s.Capture.Hosts {
			add(h.IP, h.MAC, "", nil)
		} // queried hostnames are not source identities
		for _, binding := range s.Capture.DNS {
			o, ok := byIP[binding.IP]
			if !ok {
				continue
			}
			if s.FinishedAt.Before(binding.Time) || s.FinishedAt.Sub(binding.Time) > time.Duration(binding.TTL)*time.Second {
				continue
			}
			o.Names = append(o.Names, strings.ToLower(strings.TrimSuffix(binding.Name, ".")))
			o.Evidence = append(o.Evidence, "DNS answer associated this address with a name within its observed TTL.")
			byIP[binding.IP] = o
		}
	}
	for _, service := range s.Services {
		add(service.IP, "", "", nil)
		o, ok := byIP[service.IP]
		if !ok {
			continue
		}
		if len(service.Certificates) > 0 {
			o.Fingerprints = append(o.Fingerprints, service.Certificates[0].SHA256)
			o.Names = append(o.Names, strings.ToLower(service.Domain))
			o.Evidence = append(o.Evidence, fmt.Sprintf("TLS leaf certificate observed on port %d; verified=%t.", service.Port, service.Verified))
			byIP[service.IP] = o
		}
	}
	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	result := make([]IdentityObservation, 0, len(ips))
	for _, ip := range ips {
		o := byIP[ip]
		o.Names = uniqueStrings(o.Names)
		o.Fingerprints = uniqueStrings(o.Fingerprints)
		o.Evidence = uniqueStrings(o.Evidence)
		sort.Ints(o.Ports)
		result = append(result, o)
	}
	return result
}
func uniqueStrings(s []string) []string {
	m := map[string]bool{}
	for _, v := range s {
		if v != "" {
			m[v] = true
		}
	}
	r := make([]string, 0, len(m))
	for v := range m {
		r = append(r, v)
	}
	sort.Strings(r)
	return r
}
func intersects(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y && x != "" {
				return true
			}
		}
	}
	return false
}
