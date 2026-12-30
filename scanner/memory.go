package scanner

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

type MemoryReport struct {
	Incidents []IncidentLink `json:"incidents"`
	Schema    string         `json:"schema"`
	Scopes    []MemoryScope  `json:"scopes"`
	Windows   []MemoryWindow `json:"windows"`
}

type MemoryScope struct {
	ID      int              `json:"id"`
	Kind    string           `json:"kind"`
	Scope   ScanScope        `json:"scope"`
	Devices []DeviceTimeline `json:"devices"`
}

type MemoryWindow struct {
	SnapshotID string            `json:"snapshot_id"`
	BaselineID string            `json:"baseline_id,omitempty"`
	Nodes      []ObservationNode `json:"nodes"`

	ScopeID        int            `json:"scope_id"`
	Started        time.Time      `json:"started_at"`
	Finished       time.Time      `json:"finished_at"`
	Baseline       *time.Time     `json:"baseline_finished_at,omitempty"`
	Issues         []string       `json:"issues"`
	BaselineIssues []string       `json:"baseline_issues,omitempty"`
	Changes        []MemoryChange `json:"changes"`
}

type MemoryChange struct {
	Subject string `json:"subject"`
	Kind    string `json:"kind"`
	Before  string `json:"before,omitempty"`
	After   string `json:"after,omitempty"`
	Reason  string `json:"reason"`
}

// NetworkMemory compares consecutive observations only within an identical scope.
// Scope IDs follow first observation order. Input order breaks timestamp ties.
func NetworkMemory(history []Snapshot) (MemoryReport, error) {
	r := MemoryReport{Schema: "darkprobe.memory.v1"}
	if len(history) == 0 {
		return r, fmt.Errorf("memory requires at least one snapshot")
	}
	ordered := append([]Snapshot(nil), history...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].StartedAt.Before(ordered[j].StartedAt) })
	type key struct{ kind, scope string }
	ids := map[key]int{}
	groups := [][]Snapshot{}
	for _, s := range ordered {
		if err := s.Validate(); err != nil {
			return MemoryReport{}, err
		}
		if !s.Complete || (s.Kind != "capture" && s.Capture != nil) {
			return MemoryReport{}, fmt.Errorf("expected complete, consistent snapshots at %s", s.StartedAt)
		}
		encoded, err := json.Marshal(s.Scope)
		if err != nil {
			return MemoryReport{}, err
		}
		k := key{s.Kind, string(encoded)}
		id, ok := ids[k]
		if !ok {
			id = len(groups) + 1
			ids[k] = id
			groups = append(groups, nil)
			r.Scopes = append(r.Scopes, MemoryScope{ID: id, Kind: s.Kind, Scope: s.Scope})
		}
		groups[id-1] = append(groups[id-1], s)
	}
	for i, series := range groups {
		tracks, err := IdentityTimeline(series)
		if err != nil {
			return MemoryReport{}, err
		}
		r.Scopes[i].Devices = tracks
		for j, s := range series {
			id, err := SnapshotID(s)
			if err != nil {
				return MemoryReport{}, err
			}
			w := MemoryWindow{SnapshotID: id, ScopeID: i + 1, Started: s.StartedAt, Finished: s.FinishedAt, Issues: s.QualityIssues(), Changes: []MemoryChange{}}
			if j > 0 {
				prev := series[j-1]
				w.BaselineID = r.Windows[len(r.Windows)-1].SnapshotID
				w.Baseline = &prev.FinishedAt
				w.BaselineIssues = prev.QualityIssues()
				delta, err := CompareTopology(series[j-1 : j+1])
				if err != nil {
					return MemoryReport{}, err
				}
				for _, seg := range delta.Segments {
					for _, c := range seg.Changes {
						w.Changes = append(w.Changes, MemoryChange{c.Observation, c.Status, c.Before, c.After, delta.Explanation})
					}
					for _, c := range seg.ServiceChanges {
						subject := c.IP
						if c.Port != 0 {
							subject = fmt.Sprintf("%s TCP/%d", subject, c.Port)
						}
						w.Changes = append(w.Changes, MemoryChange{subject, c.Kind, c.Before, c.After, c.Reason})
					}
				}
				if s.Kind == "discovery" {
					w.Changes = append(w.Changes, certificateChanges(prev, s)...)
				}
			}
			w.Nodes = observationNodes(s, w.Changes)
			r.Windows = append(r.Windows, w)
		}
	}
	sort.SliceStable(r.Windows, func(i, j int) bool { return r.Windows[i].Finished.Before(r.Windows[j].Finished) })
	r.Incidents = incidentLinks(r)
	return r, nil
}

// Different server names on the same IP can legitimately present different leaves.
func certificateChanges(a, b Snapshot) []MemoryChange {
	type endpoint struct {
		ip, domain string
		port       int
	}
	leaves := func(s Snapshot) map[endpoint]string {
		m := map[endpoint]string{}
		for _, svc := range s.Services {
			if svc.Error != "" || len(svc.Certificates) == 0 {
				continue
			}
			k := endpoint{svc.IP, svc.Domain, svc.Port}
			fp := svc.Certificates[0].SHA256
			if old, ok := m[k]; ok && old != fp {
				fp = ""
			}
			m[k] = fp
		}
		return m
	}
	old := leaves(a)
	var changes []MemoryChange
	for k, fp := range leaves(b) {
		if prior := old[k]; prior != "" && fp != "" && prior != fp {
			changes = append(changes, MemoryChange{fmt.Sprintf("%s TCP/%d %s", k.ip, k.port, k.domain), "certificate_changed", prior, fp, "The same address, port and server name presented different leaf fingerprints. Rotation and load balancing are possible."})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Subject < changes[j].Subject })
	return changes
}
