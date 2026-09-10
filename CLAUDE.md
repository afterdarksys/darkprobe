# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

DarkProbe is a Go network reconnaissance and security-testing utility for host discovery,
OS fingerprinting, passive traffic analysis, and network diagnostics. It can run as a
standalone CLI or as a gRPC daemon (`darkprobed`) for remote execution, and reports
findings to darkapi.io for centralized intelligence. Intended for authorized security
testing and defensive research.

## Common commands

Requires Go 1.25+ and (for capture features) root / `CAP_NET_RAW`.

```bash
./build.sh build        # builds bin/darkprobe and bin/darkprobed
./build.sh all          # build and install both binaries (PREFIX configurable)
./build.sh clean        # remove bin/darkprobe and bin/darkprobed
go test -race ./...     # regression checks with loopback services
go vet ./...
python3 tests/cli_smoke.py ./bin/darkprobe
```

The repository has Go regression tests, packet parser fuzz targets, and a Python
CLI acceptance script. Tests use local listeners/generated captures; do not run
external scans for validation. `./build.sh test` runs race tests and vet.

Representative runtime usage (see README for the full set):

```bash
./bin/darkprobe                                   # auto-detect + scan local subnet
./bin/darkprobe --subnet 192.168.1.0/24           # scan a specific subnet
sudo ./bin/darkprobe sniff --interface en0 --duration 60s   # passive capture
sudo ./bin/darkprobe sniff --interface en0 --plugin-dir ./plugins  # with Starlark plugins
./bin/darkprobe radius|eapol|dns-trace|jitter|sip|cert ...  # test/diagnostic modules
```

## Architecture

CLI-and-daemon Go application. `main.go` is the Cobra-based CLI client; `cmd/darkprobed/`
is the gRPC daemon server. Remote execution is available on most commands via
`--daemon-addr` / `--tls` / `--jwt` flags — the client marshals the request over gRPC to
the daemon, which runs the scanner and streams results back.

Core engines live in `scanner/`:

- `discover.go` — active subnet discovery and host enumeration with OS fingerprinting.
- `pcap.go` — passive packet capture (802.11 monitor mode and Ethernet) via gopacket.
- `wpa2_decrypt.go` — WPA2-PSK CCMP decryption: captures the EAPOL 4-way handshake, derives
  the PTK (PBKDF2 + PRF-512), and decrypts AES-CCMP frames in real time.
- `neighbor.go` / `proto_types.go` — CDP/LLDP neighbor discovery and routing-protocol
  (RIP/BGP/OSPF) data structures for topology mapping.
- `starlark_engine.go` — runs user `.star` plugins that receive parsed packets
  (`process_packet(pkt)`); paired with `anomaly_engine.go` for threat/anomaly detection.
- `*_tester.go` — protocol-specific testers (RADIUS, 802.1X EAPOL, SIP, TLS/cert, jitter, DNS trace).

Supporting packages: `reporter/` sends telemetry to darkapi.io (via `DARKAPI_TOKEN` /
`--endpoint`); `proto/` holds the gRPC service definition (`darkprobe.proto`) and generated
`*.pb.go`; `plugins/` holds Starlark plugins. Daemon security is mTLS (mutual cert auth)
plus JWT authorization.

Module path: `github.com/straticus1/ads-darkapi-io/darkprobe`.

## Notes

`TODO` documents current wireless and packet-level protocol limits. `ROADMAP.md`
records delivered features and validation boundaries. New commands live in
`workflows.go`; snapshot, monitor, timeline, capture and topology engines live in
`scanner/`. Only `proto/` contains generated DarkProbe service bindings. Regenerate
with `scripts/generate-proto.sh` using source-relative paths.
