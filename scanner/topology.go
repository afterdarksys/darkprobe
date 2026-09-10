package scanner

import (
	"fmt"
	"sort"
	"time"
)

type TopologyChange struct {
	Observation string `json:"observation"`
	Before      string `json:"before,omitempty"`
	After       string `json:"after,omitempty"`
	Status      string `json:"status"`
}

type SegmentIncident struct {
	Vantage        string           `json:"vantage"`
	Interface      string           `json:"interface,omitempty"`
	FirstObserved  time.Time        `json:"first_observed"`
	LastObserved   time.Time        `json:"last_observed"`
	Changes        []TopologyChange `json:"changes"`
	ServiceChanges []ChangeAlert    `json:"service_changes"`
	Evidence       []string         `json:"evidence"`
}

type TopologyReport struct {
	Segments    []SegmentIncident `json:"segments"`
	Explanation string            `json:"explanation"`
}

func CompareTopology(history []Snapshot) (TopologyReport, error) {
	report := TopologyReport{Segments: []SegmentIncident{}, Explanation: "Segments are observation vantage/interface groups, not inferred physical paths. First-observed ordering depends on capture timing and clock accuracy; it does not establish root cause. Routing entries are observed advertisements, not complete routing tables."}
	groups := map[string][]Snapshot{}
	for _, s := range history {
		if err := s.Validate(); err != nil {
			return report, err
		}
		if !s.Complete {
			return report, fmt.Errorf("topology history contains incomplete snapshot")
		}
		key := s.Scope.Vantage + "\x00" + s.Scope.Interface + "\x00" + s.Kind
		groups[key] = append(groups[key], s)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		series := groups[key]
		if len(series) < 2 {
			return report, fmt.Errorf("vantage %s kind %s needs at least two snapshots", series[0].Scope.Vantage, series[0].Kind)
		}
		for i := 1; i < len(series); i++ {
			a, b := series[i-1], series[i]
			if err := CompatibleSnapshots(a, b); err != nil {
				return report, err
			}
			incident := SegmentIncident{Vantage: b.Scope.Vantage, Interface: b.Scope.Interface, FirstObserved: b.FinishedAt, LastObserved: b.FinishedAt, Changes: []TopologyChange{}, ServiceChanges: []ChangeAlert{}, Evidence: []string{}}
			old, current := topologyValues(a.Capture), topologyValues(b.Capture)
			keys := map[string]bool{}
			for k := range old {
				keys[k] = true
			}
			for k := range current {
				keys[k] = true
			}
			names := make([]string, 0, len(keys))
			for k := range keys {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				av, aok := old[k]
				bv, bok := current[k]
				if av == bv && aok == bok {
					continue
				}
				status := "changed"
				if !aok {
					status = "added"
				}
				if !bok {
					status = "not_observed"
				}
				incident.Changes = append(incident.Changes, TopologyChange{Observation: k, Before: av, After: bv, Status: status})
			}
			if b.Kind == "discovery" {
				m, err := MonitorHistory([]Snapshot{a, b}, 1)
				if err != nil {
					return report, err
				}
				incident.ServiceChanges = m.Alerts
			}
			if len(incident.Changes)+len(incident.ServiceChanges) == 0 {
				continue
			}
			if b.Kind == "discovery" {
				latest := map[string]Snapshot{}
				for _, capture := range history {
					if capture.Kind != "capture" || capture.Scope.Vantage != b.Scope.Vantage || capture.FinishedAt.After(b.FinishedAt) || b.FinishedAt.Sub(capture.FinishedAt) > 5*time.Minute {
						continue
					}
					prev, ok := latest[capture.Scope.Interface]
					if !ok || prev.FinishedAt.Before(capture.FinishedAt) {
						latest[capture.Scope.Interface] = capture
					}
				}
				labels := make([]string, 0, len(latest))
				for label := range latest {
					labels = append(labels, label)
				}
				sort.Strings(labels)
				for _, label := range labels {
					capture := latest[label]
					for _, n := range capture.Capture.Neighbors {
						incident.Evidence = append(incident.Evidence, fmt.Sprintf("Nearby capture on %s at %s observed %s %s; same vantage only, not a proven service path", label, capture.FinishedAt.Format(time.RFC3339Nano), neighborKey(n), n.SystemName))
					}
				}
			}
			if b.Capture == nil || len(b.Capture.Neighbors) == 0 {
				incident.Evidence = append(incident.Evidence, "No neighbor evidence available; affected switch/port cannot be inferred.")
			} else {
				for _, n := range b.Capture.Neighbors {
					incident.Evidence = append(incident.Evidence, "Observed neighbor "+neighborKey(n)+" "+n.SystemName)
				}
			}
			incident.Evidence = append(incident.Evidence, "Baseline "+a.FinishedAt.Format(time.RFC3339Nano)+"; current "+b.FinishedAt.Format(time.RFC3339Nano))
			report.Segments = append(report.Segments, incident)
		}
	}
	sort.SliceStable(report.Segments, func(i, j int) bool { return report.Segments[i].FirstObserved.Before(report.Segments[j].FirstObserved) })
	return report, nil
}
