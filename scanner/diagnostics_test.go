package scanner

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestTLSInspectionReportsUntrustedChainAndFingerprint(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	host, portString, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portString)
	result, err := InspectTLS(context.Background(), host, port)
	if err != nil {
		t.Fatal(err)
	}
	if result.Verified || result.VerificationError == "" || len(result.Certificates) != 1 || len(result.Certificates[0].SHA256) != 64 || result.IP != host {
		t.Fatalf("result=%+v", result)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := InspectTLS(ctx, host, port); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation=%v", err)
	}
}

func TestDNSDiagnosticsWithLocalServer(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(q)
		response.Authoritative = true
		if q.Question[0].Name == "missing.example." {
			response.Rcode = dns.RcodeNameError
		} else {
			response.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 10)}}
		}
		_ = w.WriteMsg(response)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	result, err := traceDNS(context.Background(), "test.example", []string{conn.LocalAddr().String()})
	if err != nil || len(result.Hops) != 1 || len(result.Hops[0].Answers) != 1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	result, err = traceDNS(context.Background(), "missing.example", []string{conn.LocalAddr().String()})
	if err == nil || result.Hops[0].ResponseCode != "NXDOMAIN" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestJitterMatchesEchoAndHonorsCancellation(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteTo([]byte("unrelated"), addr)
			_, _ = conn.WriteTo(buf[:n], addr)
		}
	}()
	port := conn.LocalAddr().(*net.UDPAddr).Port
	start := time.Now()
	result, err := MeasureJitter(context.Background(), "127.0.0.1", port, 3, 10)
	if err != nil || result.Received != 3 || result.LossPercent != 0 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if time.Since(start) < 20*time.Millisecond {
		t.Fatal("fast echoes bypassed configured cadence")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := MeasureJitter(ctx, "127.0.0.1", port, 3, 100); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel=%v", err)
	}
}

func TestSIPUDPAndTCP(t *testing.T) {
	response := "SIP/2.0 200 OK\r\nServer: local-fixture\r\nAllow: OPTIONS, INVITE\r\nContent-Length: 0\r\n\r\n"
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 4096)
		_, addr, e := udp.ReadFrom(buf)
		if e == nil {
			_, _ = udp.WriteTo([]byte(response), addr)
		}
	}()
	result, err := InspectSIP(context.Background(), "127.0.0.1", udp.LocalAddr().(*net.UDPAddr).Port, true)
	if err != nil || result.Server != "local-fixture" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		c, e := tcp.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte(response))
	}()
	result, err = InspectSIP(context.Background(), "127.0.0.1", tcp.Addr().(*net.TCPAddr).Port, false)
	if err != nil || result.Allow != "OPTIONS, INVITE" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}
