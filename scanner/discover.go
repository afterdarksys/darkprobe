package scanner

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Host represents a discovered network host.
type Host struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
	OS        string `json:"os,omitempty"`
	OpenPorts []int  `json:"open_ports,omitempty"`
}

// DiscoverOptions controls scan behaviour. Pass nil to use defaults.
type DiscoverOptions struct {
	Concurrency int           // concurrent workers (default 100)
	Ports       []int         // ports to probe (default: common set)
	Timeout     time.Duration // per connection timeout (default 800ms)
	TLSPorts    []int         // optional certificate inspection on selected open ports
	SkipDNS     bool          // skip reverse DNS lookups
}

var defaultPorts = []int{22, 80, 135, 139, 443, 445, 3389}

// DiscoverNetwork scans a subnet for active hosts via TCP port probing.
func DiscoverNetwork(ctx context.Context, subnet string, opts *DiscoverOptions) ([]Host, error) {
	opts, err := normalizeDiscoverOptions(opts)
	if err != nil {
		return nil, err
	}
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return nil, fmt.Errorf("invalid subnet: %w", err)
	}
	prefix = prefix.Masked()
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	if hostBits > 16 {
		return nil, fmt.Errorf("subnet has too many addresses; use at most 65536 addresses per scan")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	count := 1 << hostBits
	first := prefix.Addr()
	if first.Is4() && hostBits > 1 {
		first = first.Next()
		count -= 2
	}
	workers := min(opts.Concurrency, count)
	jobs := make(chan string)
	results := make([]Host, 0)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				ports := scanPorts(ctx, ip, opts.Ports, opts.Timeout)
				if len(ports) == 0 || ctx.Err() != nil {
					continue
				}
				host := Host{IP: ip, OpenPorts: ports, OS: guessOS(ctx, ports, ip)}
				if !opts.SkipDNS {
					lookupCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
					names, _ := net.DefaultResolver.LookupAddr(lookupCtx, ip)
					cancel()
					if len(names) > 0 {
						host.Hostname = strings.TrimSuffix(names[0], ".")
					}
				}
				mu.Lock()
				results = append(results, host)
				mu.Unlock()
			}
		}()
	}
enqueue:
	for ip, i := first, 0; i < count; ip, i = ip.Next(), i+1 {
		select {
		case <-ctx.Done():
			break enqueue
		case jobs <- ip.String():
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(results, func(i, j int) bool {
		return netip.MustParseAddr(results[i].IP).Less(netip.MustParseAddr(results[j].IP))
	})
	return results, ctx.Err()
}

func normalizeDiscoverOptions(input *DiscoverOptions) (*DiscoverOptions, error) {
	opts := DiscoverOptions{Concurrency: 100, Ports: defaultPorts, Timeout: 800 * time.Millisecond}
	if input != nil {
		if input.Concurrency < 0 || input.Concurrency > 1024 {
			return nil, fmt.Errorf("concurrency must be between 1 and 1024 (or 0 for default)")
		}
		if input.Timeout < 0 {
			return nil, fmt.Errorf("timeout must be positive")
		}
		if input.Concurrency != 0 {
			opts.Concurrency = input.Concurrency
		}
		if input.Timeout != 0 {
			opts.Timeout = input.Timeout
		}
		if len(input.Ports) > 0 {
			opts.Ports = input.Ports
		}
		opts.SkipDNS = input.SkipDNS
		opts.TLSPorts = append([]int(nil), input.TLSPorts...)
	}
	seen := make(map[int]bool)
	ports := make([]int, 0, len(opts.Ports))
	for _, port := range opts.Ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %d: must be between 1 and 65535", port)
		}
		if !seen[port] {
			ports = append(ports, port)
			seen[port] = true
		}
	}
	sort.Ints(ports)
	opts.Ports = ports
	tlsSet := map[int]bool{}
	for _, port := range opts.TLSPorts {
		if !seen[port] {
			return nil, fmt.Errorf("TLS port %d must be included in scan ports", port)
		}
		tlsSet[port] = true
	}
	opts.TLSPorts = nil
	for port := range tlsSet {
		opts.TLSPorts = append(opts.TLSPorts, port)
	}
	sort.Ints(opts.TLSPorts)
	return &opts, nil
}

func scanPorts(ctx context.Context, ip string, ports []int, timeout time.Duration) []int {
	var open []int
	dialer := net.Dialer{Timeout: timeout}
	for _, port := range ports {
		if ctx.Err() != nil {
			break
		}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
		if err == nil {
			conn.Close()
			open = append(open, port)
		}
	}
	return open
}

func guessOS(ctx context.Context, openPorts []int, ip string) string {
	hasPort := func(p int) bool {
		for _, port := range openPorts {
			if port == p {
				return true
			}
		}
		return false
	}
	if hasPort(445) || hasPort(135) || hasPort(3389) {
		return "Windows"
	}
	if hasPort(22) {
		banner := grabBanner(ctx, ip, 22)
		if strings.Contains(banner, "Ubuntu") {
			return "Ubuntu Linux"
		}
		if strings.Contains(banner, "Debian") {
			return "Debian Linux"
		}
		return "Linux/Unix"
	}
	return "Unknown"
}

func grabBanner(ctx context.Context, ip string, port int) string {
	dialer := net.Dialer{Timeout: time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return ""
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		return ""
	}
	return string(buf[:n])
}
