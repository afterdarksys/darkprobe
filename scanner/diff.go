package scanner

import (
	"fmt"
	"net/netip"
	"sort"
)

// HostChange describes observed changes at one IP address, not device identity.
type HostChange struct {
	IP          string `json:"ip"`
	OpenedPorts []int  `json:"opened_ports"`
	ClosedPorts []int  `json:"closed_ports"`
	Before      Host   `json:"before"`
	After       Host   `json:"after"`
}

type ScanDiff struct {
	Added   []Host       `json:"added"`
	Missing []Host       `json:"missing"`
	Changed []HostChange `json:"changed"`
}

// CompareScans compares observations by IP. Missing hosts/ports are not proof
// that a host is offline or a service was removed; scan scope must match.
func CompareScans(before, after []Host) (ScanDiff, error) {
	result := ScanDiff{Added: []Host{}, Missing: []Host{}, Changed: []HostChange{}}
	old, err := indexHosts(before)
	if err != nil {
		return result, fmt.Errorf("baseline: %w", err)
	}
	current, err := indexHosts(after)
	if err != nil {
		return result, fmt.Errorf("current: %w", err)
	}
	for ip, h := range current {
		prev, found := old[ip]
		if !found {
			result.Added = append(result.Added, h)
			continue
		}
		opened, closed := portDifference(h.OpenPorts, prev.OpenPorts), portDifference(prev.OpenPorts, h.OpenPorts)
		if len(opened)+len(closed) > 0 || prev.MAC != h.MAC || prev.Hostname != h.Hostname || prev.OS != h.OS {
			result.Changed = append(result.Changed, HostChange{IP: ip, OpenedPorts: opened, ClosedPorts: closed, Before: prev, After: h})
		}
	}
	for ip, h := range old {
		if _, found := current[ip]; !found {
			result.Missing = append(result.Missing, h)
		}
	}
	less := func(a, b string) bool { return netip.MustParseAddr(a).Less(netip.MustParseAddr(b)) }
	sort.Slice(result.Added, func(i, j int) bool { return less(result.Added[i].IP, result.Added[j].IP) })
	sort.Slice(result.Missing, func(i, j int) bool { return less(result.Missing[i].IP, result.Missing[j].IP) })
	sort.Slice(result.Changed, func(i, j int) bool { return less(result.Changed[i].IP, result.Changed[j].IP) })
	return result, nil
}

func indexHosts(hosts []Host) (map[string]Host, error) {
	indexed := make(map[string]Host, len(hosts))
	for _, host := range hosts {
		ip, err := netip.ParseAddr(host.IP)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("invalid host IP %q", host.IP)
		}
		host.IP = ip.Unmap().String()
		if _, found := indexed[host.IP]; found {
			return nil, fmt.Errorf("duplicate host IP %s", host.IP)
		}
		ports := make(map[int]bool)
		for _, port := range host.OpenPorts {
			if port < 1 || port > 65535 {
				return nil, fmt.Errorf("invalid port %d for %s", port, host.IP)
			}
			ports[port] = true
		}
		host.OpenPorts = make([]int, 0, len(ports))
		for port := range ports {
			host.OpenPorts = append(host.OpenPorts, port)
		}
		sort.Ints(host.OpenPorts)
		indexed[host.IP] = host
	}
	return indexed, nil
}

func portDifference(a, b []int) []int {
	seen := make(map[int]bool, len(b))
	for _, port := range b {
		seen[port] = true
	}
	result := []int{}
	for _, port := range a {
		if !seen[port] {
			result = append(result, port)
		}
	}
	return result
}
