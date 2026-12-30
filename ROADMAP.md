# DarkProbe roadmap — implemented

The roadmap features and supporting reliability changes now have working
CLI paths and regression coverage. Usage examples are in README.md.

| Area | Delivered | Verification |
| --- | --- | --- |
| Network memory | Private archive, chronological JSON and standalone HTML, scope-specific identities, observation graphs, incident links and quality warnings | Synthetic DNS loss, scope isolation, certificate rotation, HTML escaping, archive reimports, conflict preservation and incident timing |
| Trustworthy observations | Versioned snapshots, canonical scan scope, vantage/time/completion metadata, atomic storage, compatibility checks, legacy array diff | Snapshot round-trip, preservation on failure, invalid schema/scope/time tests, CLI checks |
| Explainable change monitoring | `monitor`, periodic `watch`, repeated-evidence confirmation, transient-loss reset, JSON-line alerts, saved history | Streak/reset/metadata tests and loopback CLI scenarios, interrupt check |
| Service identity timelines | `timeline`, optional discovery TLS inspection, DNS/MAC/certificate evidence, confidence, ambiguous/shared identity handling | MAC moves/reassignment, queried-name exclusion, shared-certificate tests |
| Offline capture diagnosis | PCAP/PCAPNG `replay`, shared live parser, packet event timeline, DNS/TCP/TLS correlation, bounded event storage | Generated capture fixtures, correlation/bounds tests, CLI replay, packet parser fuzzing |
| Topology incident comparison | `topology`, CDP/LLDP and routing observations, service changes with nearby capture evidence, ordered observation times | Neighbor/routing fixtures and comparison tests |
| Capture reliability | Nonblocking timed reads, cancellation/duration/EOF/error handling, serialized bounded plugins, reported plugin errors | Idle-reader and plugin completion/limit tests; race detector |
| Remote operation | Discovery options and snapshots, structured TLS, complete Capture response, implemented neighbor/routing RPCs, bounded shutdown | Local RPC/mTLS tests and captured-observation mapping checks |
| Diagnostic consistency | Context-aware DNS/TLS/SIP/jitter/RADIUS/EAPOL, structured CLI results, returned errors, exact UDP echo matching | Local DNS/TLS/SIP/echo tests and cancellation checks |
| Build/source hygiene | One generated protobuf tree, source-relative generator script, CLI + daemon build under bin/, refreshed wireless TODO | Both binaries build; vet; CLI help/workflows |

## Explicit protocol and operational boundaries

These are limits of the implemented features, not claims of untested support:

- Identity matching is heuristic. Shared service certificates, routed MACs,
  DHCP, and spoofing can make physical identity unknowable from these observations.
- Topology correlation groups evidence by vantage/interface and time; it does
  not reconstruct physical forwarding paths or establish causal root cause.
- BGP decoding covers complete messages within a packet, not stream reassembly,
  all BGP extensions, or reconstructed routing tables. OSPF records packet type,
  router, and area metadata rather than a complete link-state database.
- Capture event/host retention is bounded and reports truncation. Replay requires
  a single link type. Plugins are step-limited but are not a memory sandbox.
- TLS replay sees complete visible ClientHellos/plaintext alerts, not encrypted
  TLS 1.3 alert contents or reassembled fragmented records.
- WPA2 decryption remains experimental. Malformed-frame regression/fuzz coverage
  is not cryptographic interoperability certification. See TODO.
- Live hardware capture/monitor mode requires validation on the intended host.
  Automated checks use fixtures, timed fake readers, and loopback services.
- Each watch run starts a fresh baseline. It persists history but does not resume
  alert state after process restart; offline monitor can analyze saved snapshots.

## Validation commands

```sh
./build.sh test
./build.sh
python3 tests/cli_smoke.py ./bin/darkprobe
go test ./scanner -run '^$' -fuzz '^FuzzPacketParsers$' -fuzztime=10s -parallel=2
go test ./scanner -run '^$' -fuzz '^FuzzWirelessTruncation$' -fuzztime=10s -parallel=2
```
