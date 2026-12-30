package scanner

import (
	"fmt"
	"sort"
	"time"
)

// ObservationNode is connected to its window's scope, never to an inferred peer.
type ObservationNode struct {
	Label  string `json:"label"`
	Detail string `json:"detail"`
	Status string `json:"status"`
}

func observationNodes(s Snapshot, changes []MemoryChange) []ObservationNode {
	values := topologyValues(s.Capture)
	if s.Capture != nil {
		for _, h := range s.Capture.Hosts {
			values[h.IP] = h.MAC
		}
	}
	for _, h := range s.Hosts {
		values[h.IP] = fmt.Sprintf("%s TCP %v", h.Hostname, h.OpenPorts)
	}
	statuses := map[string]string{}
	for _, c := range changes {
		switch c.Kind {
		case "host_missing", "not_observed":
			values[c.Subject] = c.Before
			statuses[c.Subject] = "not_observed"
		case "added", "host_added":
			statuses[c.Subject] = "added"
		default:
			if _, ok := values[c.Subject]; !ok {
				values[c.Subject] = c.Before + " → " + c.After
			}
			statuses[c.Subject] = "changed"
		}
	}
	nodes := make([]ObservationNode, 0, len(values))
	for label, detail := range values {
		status := statuses[label]
		if status == "" {
			status = "observed"
		}
		nodes = append(nodes, ObservationNode{label, detail, status})
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Label < nodes[j].Label })
	return nodes
}

type IncidentLink struct {
	Earlier        string `json:"earlier_snapshot_id"`
	Later          string `json:"later_snapshot_id"`
	Reason         string `json:"reason"`
	QualityWarning bool   `json:"quality_warning"`
}

func (w MemoryWindow) hasWarnings() bool { return len(w.Issues)+len(w.BaselineIssues) > 0 }

// Compare the latest changed window from each other scope within five minutes.
// Time proximity alone across different vantage points is insufficient.
func incidentLinks(r MemoryReport) []IncidentLink {
	links := []IncidentLink{}
	latest := make([]*MemoryWindow, len(r.Scopes))
	for i := range r.Windows {
		w := &r.Windows[i]
		if len(w.Changes) == 0 {
			continue
		}
		current := r.Scopes[w.ScopeID-1]
		for j, prev := range latest {
			if prev == nil || j == w.ScopeID-1 || w.Finished.Sub(prev.Finished) > 5*time.Minute {
				continue
			}
			other := r.Scopes[j]
			reason := ""
			if current.Scope.Vantage == other.Scope.Vantage && current.Kind != other.Kind {
				reason = "Discovery and topology changed at the same vantage within five minutes."
			} else if current.Scope.Vantage != other.Scope.Vantage && current.Kind == other.Kind {
				seen := map[MemoryChange]bool{}
				for _, c := range prev.Changes {
					seen[c] = true
				}
				for _, c := range w.Changes {
					if seen[c] {
						reason = fmt.Sprintf("Matching %s observation for %s at distinct vantages within five minutes.", c.Kind, c.Subject)
						break
					}
				}
			}
			if reason != "" {
				links = append(links, IncidentLink{prev.SnapshotID, w.SnapshotID, reason, prev.hasWarnings() || w.hasWarnings()})
			}
		}
		latest[w.ScopeID-1] = w
	}
	return links
}
