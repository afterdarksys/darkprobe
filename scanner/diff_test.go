package scanner

import (
	"reflect"
	"testing"
)

func TestCompareScans(t *testing.T) {
	before := []Host{{IP: "10.0.0.1", OpenPorts: []int{80, 22}}, {IP: "10.0.0.3"}, {IP: "10.0.0.4", Hostname: "old"}}
	after := []Host{{IP: "10.0.0.10"}, {IP: "10.0.0.2"}, {IP: "10.0.0.1", OpenPorts: []int{443, 22, 22}}, {IP: "10.0.0.4", Hostname: "new"}}
	diff, err := CompareScans(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Added) != 2 || diff.Added[0].IP != "10.0.0.2" || len(diff.Missing) != 1 || diff.Missing[0].IP != "10.0.0.3" || len(diff.Changed) != 2 {
		t.Fatalf("unexpected diff %+v", diff)
	}
	if !reflect.DeepEqual(diff.Changed[0].OpenedPorts, []int{443}) || !reflect.DeepEqual(diff.Changed[0].ClosedPorts, []int{80}) {
		t.Fatalf("unexpected ports %+v", diff.Changed[0])
	}
	if before[0].OpenPorts[0] != 80 || len(after[2].OpenPorts) != 3 {
		t.Fatal("input mutated")
	}
}

func TestCompareScansCanonicalAndInvalid(t *testing.T) {
	diff, err := CompareScans([]Host{{IP: "2001:db8::1", OpenPorts: []int{80, 22}}}, []Host{{IP: "2001:0db8::1", OpenPorts: []int{22, 80, 80}}})
	if err != nil || len(diff.Added)+len(diff.Missing)+len(diff.Changed) != 0 {
		t.Fatalf("diff=%+v err=%v", diff, err)
	}
	for _, hosts := range [][]Host{
		{{IP: "bad"}}, {{IP: "10.0.0.1"}, {IP: "::ffff:10.0.0.1"}}, {{IP: "10.0.0.1", OpenPorts: []int{65536}}},
	} {
		if _, err := CompareScans(hosts, nil); err == nil {
			t.Fatalf("accepted %+v", hosts)
		}
		if _, err := CompareScans(nil, hosts); err == nil {
			t.Fatalf("accepted %+v", hosts)
		}
	}
}
