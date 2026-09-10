package scanner

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

type ChangeAlert struct {
	Kind          string      `json:"kind"`
	IP            string      `json:"ip"`
	Port          int         `json:"port,omitempty"`
	Before        string      `json:"before,omitempty"`
	After         string      `json:"after,omitempty"`
	Status        string      `json:"status"`
	Consecutive   int         `json:"consecutive"`
	Required      int         `json:"required"`
	FirstObserved time.Time   `json:"first_observed"`
	LastObserved  time.Time   `json:"last_observed"`
	Evidence      []time.Time `json:"evidence"`
	Reason        string      `json:"reason"`
}

type MonitorReport struct {
	Baseline time.Time     `json:"baseline"`
	Current  time.Time     `json:"current"`
	Vantage  string        `json:"vantage"`
	Alerts   []ChangeAlert `json:"alerts"`
}

func MonitorHistory(history []Snapshot, confirm int) (MonitorReport, error) {
	result := MonitorReport{Alerts: []ChangeAlert{}}
	if len(history) < 2 || confirm < 1 {
		return result, fmt.Errorf("monitor requires a baseline, at least one current snapshot, and confirm >= 1")
	}
	base := history[0]
	result.Baseline = base.FinishedAt
	result.Vantage = base.Scope.Vantage
	active := map[string]ChangeAlert{}
	for i := 1; i < len(history); i++ {
		if err := CompatibleSnapshots(history[i-1], history[i]); err != nil {
			return result, err
		}
		diff, err := CompareSnapshots(base, history[i])
		if err != nil {
			return result, err
		}
		next := map[string]ChangeAlert{}
		add := func(kind, ip string, port int, before, after, reason string) {
			keyBytes, _ := json.Marshal([]any{kind, ip, port, before, after})
			key := string(keyBytes)
			a, ok := active[key]
			if !ok {
				a = ChangeAlert{Kind: kind, IP: ip, Port: port, Before: before, After: after, Required: confirm, FirstObserved: history[i].FinishedAt, Reason: reason}
			}
			a.Consecutive++
			a.LastObserved = history[i].FinishedAt
			a.Evidence = append(a.Evidence, history[i].FinishedAt)
			a.Status = "pending"
			if a.Consecutive >= confirm {
				a.Status = "confirmed"
			}
			next[key] = a
		}
		for _, h := range diff.Added {
			add("host_added", h.IP, 0, "", "observed", "Host has open selected TCP ports; it was not observed in the baseline.")
		}
		for _, h := range diff.Missing {
			add("host_missing", h.IP, 0, "observed", "", "No selected TCP port responded; this does not establish that the device is offline.")
		}
		for _, h := range diff.Changed {
			for _, p := range h.OpenedPorts {
				add("port_opened", h.IP, p, "not observed", "open", "TCP connection succeeded on a port not open in the baseline.")
			}
			for _, p := range h.ClosedPorts {
				add("port_missing", h.IP, p, "open", "not observed", "A previously open TCP port did not respond; filtering and loss remain possible.")
			}
			for _, field := range []struct{ name, a, b string }{{"hostname", h.Before.Hostname, h.After.Hostname}, {"os", h.Before.OS, h.After.OS}, {"mac", h.Before.MAC, h.After.MAC}} {
				if field.a != field.b {
					add(field.name+"_changed", h.IP, 0, field.a, field.b, "Observed metadata changed; OS labels are heuristic and IPs may be reassigned.")
				}
			}
		}
		active = next
		result.Current = history[i].FinishedAt
	}
	keys := make([]string, 0, len(active))
	for k := range active {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		result.Alerts = append(result.Alerts, active[k])
	}
	return result, nil
}
