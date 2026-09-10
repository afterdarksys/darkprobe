package scanner

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type DNSHop struct {
	Server       string   `json:"server"`
	Question     string   `json:"question"`
	RTTMS        float64  `json:"rtt_ms"`
	ResponseCode string   `json:"response_code"`
	Answers      []string `json:"answers"`
	Delegations  []string `json:"delegations"`
	Error        string   `json:"error,omitempty"`
}
type DNSResult struct {
	Domain             string   `json:"domain"`
	Hops               []DNSHop `json:"hops"`
	UsedSystemResolver bool     `json:"used_system_resolver"`
}

var rootNameservers = []string{"198.41.0.4:53", "199.9.14.201:53", "192.33.4.12:53", "199.7.91.13:53"}

func DNSTraceContext(ctx context.Context, domain string) (DNSResult, error) {
	return traceDNS(ctx, domain, rootNameservers)
}
func DNSTrace(domain string) error {
	_, err := DNSTraceContext(context.Background(), domain)
	return err
}

func traceDNS(ctx context.Context, domain string, roots []string) (DNSResult, error) {
	result := DNSResult{Domain: dns.Fqdn(domain), Hops: []DNSHop{}}
	if _, ok := dns.IsDomainName(result.Domain); !ok || domain == "" {
		return result, fmt.Errorf("invalid DNS name")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	servers := append([]string(nil), roots...)
	question := result.Domain
	for depth := 0; depth < 12; depth++ {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		var response *dns.Msg
		var lastErr error
		for _, address := range servers {
			query := new(dns.Msg)
			query.SetQuestion(question, dns.TypeA)
			query.RecursionDesired = false
			client := &dns.Client{Timeout: 2 * time.Second}
			r, rtt, err := client.ExchangeContext(ctx, query, address)
			if err == nil && r.Truncated {
				client.Net = "tcp"
				r, rtt, err = client.ExchangeContext(ctx, query, address)
			}
			hop := DNSHop{Server: address, Question: question, RTTMS: msec(rtt), Answers: []string{}, Delegations: []string{}}
			if err != nil {
				hop.Error = err.Error()
				result.Hops = append(result.Hops, hop)
				lastErr = err
				continue
			}
			hop.ResponseCode = dns.RcodeToString[r.Rcode]
			for _, a := range r.Answer {
				hop.Answers = append(hop.Answers, a.String())
			}
			for _, n := range r.Ns {
				hop.Delegations = append(hop.Delegations, n.String())
			}
			result.Hops = append(result.Hops, hop)
			if r.Rcode == dns.RcodeServerFailure || r.Rcode == dns.RcodeRefused {
				lastErr = fmt.Errorf("DNS %s from %s", hop.ResponseCode, address)
				continue
			}
			response = r
			break
		}
		if response == nil {
			if lastErr == nil {
				lastErr = fmt.Errorf("no usable nameservers")
			}
			return result, lastErr
		}
		if response.Rcode != dns.RcodeSuccess {
			return result, fmt.Errorf("DNS response: %s", dns.RcodeToString[response.Rcode])
		}
		alias := ""
		for _, a := range response.Answer {
			if _, ok := a.(*dns.A); ok {
				return result, nil
			}
			if c, ok := a.(*dns.CNAME); ok {
				alias = c.Target
			}
		}
		if alias != "" {
			question = alias
			servers = roots
			continue
		}
		next := []string{}
		for _, rr := range response.Ns {
			ns, ok := rr.(*dns.NS)
			if !ok {
				continue
			}
			found := false
			for _, extra := range response.Extra {
				if !strings.EqualFold(extra.Header().Name, ns.Ns) {
					continue
				}
				switch a := extra.(type) {
				case *dns.A:
					next = append(next, net.JoinHostPort(a.A.String(), "53"))
					found = true
				case *dns.AAAA:
					next = append(next, net.JoinHostPort(a.AAAA.String(), "53"))
					found = true
				}
			}
			if !found {
				result.UsedSystemResolver = true
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, ns.Ns)
				if err == nil {
					for _, ip := range ips {
						next = append(next, net.JoinHostPort(ip.IP.String(), "53"))
					}
				}
			}
		}
		if len(next) == 0 {
			return result, nil
		} // authoritative NODATA is a valid diagnostic outcome
		servers = uniqueStrings(next)
	}
	return result, fmt.Errorf("DNS trace exceeded 12 hops (possible delegation/CNAME loop)")
}

type JitterResult struct {
	Target      string  `json:"target"`
	Sent        int     `json:"sent"`
	Received    int     `json:"received"`
	SendErrors  int     `json:"send_errors"`
	LossPercent float64 `json:"loss_percent"`
	MinMS       float64 `json:"min_ms"`
	MaxMS       float64 `json:"max_ms"`
	AverageMS   float64 `json:"average_ms"`
	JitterMS    float64 `json:"jitter_ms"`
	Explanation string  `json:"explanation"`
}

func MeasureJitter(ctx context.Context, target string, port, count, intervalMS int) (JitterResult, error) {
	result := JitterResult{Target: net.JoinHostPort(target, strconv.Itoa(port)), Explanation: "Requires an echo service. Only exact echoes of the current probe count; missing echoes cannot distinguish filtering from packet loss. Jitter is mean absolute consecutive RTT difference."}
	if port < 1 || port > 65535 || count < 1 || count > 100000 || intervalMS < 1 || intervalMS > 60000 {
		return result, fmt.Errorf("port 1-65535, count 1-100000, and interval 1-60000ms are required")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", result.Target)
	if err != nil {
		return result, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	interval := time.Duration(intervalMS) * time.Millisecond
	rtts := []time.Duration{}
	for i := 0; i < count; i++ {
		if err = ctx.Err(); err != nil {
			break
		}
		start := time.Now()
		deadline := start.Add(interval)
		payload := []byte(fmt.Sprintf("DARKPROBE %d %d", start.UnixNano(), i))
		if e := conn.SetDeadline(deadline); e != nil {
			return result, e
		}
		if _, e := conn.Write(payload); e != nil {
			result.SendErrors++
		} else {
			result.Sent++
			buf := make([]byte, 512)
			for {
				n, e := conn.Read(buf)
				if e != nil {
					break
				}
				if bytes.Equal(buf[:n], payload) {
					result.Received++
					rtts = append(rtts, time.Since(start))
					break
				}
			}
		}
		if i+1 < count {
			if remaining := time.Until(deadline); remaining > 0 {
				if e := waitContext(ctx, remaining); e != nil {
					err = e
					break
				}
			}
		}
	}
	if result.Sent > 0 {
		result.LossPercent = float64(result.Sent-result.Received) * 100 / float64(result.Sent)
	}
	if len(rtts) > 0 {
		min, max, sum := rtts[0], rtts[0], time.Duration(0)
		for i, r := range rtts {
			if r < min {
				min = r
			}
			if r > max {
				max = r
			}
			sum += r
			if i > 0 {
				result.JitterMS += math.Abs(msec(r - rtts[i-1]))
			}
		}
		result.MinMS = msec(min)
		result.MaxMS = msec(max)
		result.AverageMS = msec(sum) / float64(len(rtts))
		if len(rtts) > 1 {
			result.JitterMS /= float64(len(rtts) - 1)
		}
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if result.Sent == 0 {
		return result, fmt.Errorf("no probes were sent successfully")
	}
	return result, err
}
func UDPJitter(target string, port, count, intervalMS int) error {
	_, err := MeasureJitter(context.Background(), target, port, count, intervalMS)
	return err
}
func msec(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
func waitContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
