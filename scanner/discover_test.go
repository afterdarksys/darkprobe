package scanner

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"
)

func TestDiscoverLocalListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	hosts, err := DiscoverNetwork(context.Background(), "127.0.0.1/32", &DiscoverOptions{Ports: []int{port, port}, SkipDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0].IP != "127.0.0.1" || !reflect.DeepEqual(hosts[0].OpenPorts, []int{port}) {
		t.Fatalf("unexpected hosts: %+v", hosts)
	}
}

func TestDiscoverRejectsInvalidInput(t *testing.T) {
	for _, subnet := range []string{"bad", "0.0.0.0/0", "10.0.0.0/8", "::/0", "2001:db8::/64"} {
		t.Run(subnet, func(t *testing.T) {
			if _, err := DiscoverNetwork(context.Background(), subnet, nil); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	for _, opts := range []*DiscoverOptions{{Ports: []int{0}}, {Ports: []int{65536}}, {Concurrency: -1}, {Concurrency: 1025}, {Timeout: -time.Second}} {
		if _, err := DiscoverNetwork(context.Background(), "127.0.0.1/32", opts); err == nil {
			t.Fatalf("accepted %+v", opts)
		}
	}
}

func TestDiscoverCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := DiscoverNetwork(ctx, "127.0.0.0/16", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestBannerCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan string, 1)
	go func() { done <- grabBanner(ctx, "127.0.0.1", listener.Addr().(*net.TCPAddr).Port) }()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("banner read did not stop on cancellation")
	}
}

func TestDiscoverIPv6SingleHost(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 unavailable: %v", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	hosts, err := DiscoverNetwork(context.Background(), "::1/128", &DiscoverOptions{Ports: []int{port}, SkipDNS: true})
	if err != nil || len(hosts) != 1 || hosts[0].IP != "::1" {
		t.Fatalf("hosts=%+v err=%v", hosts, err)
	}
}
