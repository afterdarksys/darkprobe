# Roadmap implementation contract

The user authorized implementation of ROADMAP.md on 2026-09-10.

1. Version-1 snapshots record kind, scope, vantage point, capture/scan times,
   completion status, observations, and errors. Writes are atomic. Comparisons
   reject incomplete, incompatible, overlapping, or unordered observations.
   Legacy discovery-array diff remains available with explicit limitations.
2. Monitoring compares consecutive compatible snapshots against a baseline.
   Changes require configurable repeated observations; a reappearance resets
   missing-host evidence. Alerts contain timestamps, counts, values, and reasons.
   A bounded-count or interruptible watch command persists snapshots locally.
3. Identity timelines retain evidence and confidence. MAC conflicts and shared
   certificates must not silently merge unrelated devices. Queried DNS names and
   SNI are destination observations, not source-host identity.
4. Offline PCAP/PCAPNG replay uses the same packet and plugin processing as live
   capture. Reports include DNS failures/answers, TCP resets/handshakes, visible
   TLS alerts, malformed packets, neighbors and routing observations. Correlation
   is evidence-based, does not claim causation or decrypt TLS, and is bounded.
5. Topology comparison groups changes by observed vantage/interface, reports
   neighbor/routing changes and the first observed incident per segment. It must
   label missing topology and avoid inventing physical paths.
6. Daemon RPCs return the same capture and TLS data as the CLI, preserve discovery
   options, enforce existing authentication, and honor cancellation.
7. Live capture must exit on idle cancellation/duration expiry, EOF, or read error;
   plugin work must finish before return. Packet parser fuzz seeds and local
   protocol fixtures cover malformed and normal input. No external network scans
   are needed for verification.
8. Diagnostic commands return errors to Cobra and produce structured output;
   network operations honor context cancellation. Generated protobuf sources have
   one authoritative location. Documentation describes actual tested boundaries.

Verification: race-enabled Go tests, vet, builds of CLI/daemon, bounded parser
fuzz runs, and CLI tests for snapshot/monitor/replay/timeline/topology workflows.
