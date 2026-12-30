package scanner

// QualityIssues returns inventory-free diagnostics for a validated snapshot.
func (s Snapshot) QualityIssues() []string {
	issues := []string{}
	fail := func(code string) { issues = append(issues, code) }
	if !s.Complete {
		fail("incomplete")
	}
	if c := s.Capture; c != nil {
		if s.Kind != "capture" {
			fail("unexpected_capture")
		}
		if c.DroppedEvents < 0 || c.DroppedHosts < 0 || c.Packets < 0 || c.DroppedDNS < 0 || c.DecodeErrors < 0 || c.TruncatedPackets < 0 || c.DecodeErrors > c.Packets || c.TruncatedPackets > c.Packets || (c.KernelDrops != nil && *c.KernelDrops < 0) {
			fail("invalid_counters")
		}
		if c.DroppedDNS > 0 {
			fail("dropped_dns")
		}
		if c.TruncatedPackets > 0 {
			fail("truncated_packets")
		}
		if c.DecodeErrors > 0 {
			fail("decode_errors")
		}
		if c.KernelDrops != nil && *c.KernelDrops > 0 {
			fail("kernel_drops")
		}
		if c.DroppedEvents > 0 {
			fail("dropped_events")
		}
		if c.DroppedHosts > 0 {
			fail("dropped_hosts")
		}
		if len(c.PluginErrors) > 0 {
			fail("plugin_errors")
		}
		if c.Packets == 0 {
			fail("empty_capture")
		}
	}
	return issues
}
