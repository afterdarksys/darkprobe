# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

DarkProbe is a Go network reconnaissance and security-testing utility for host discovery,
OS fingerprinting, passive traffic analysis, and network diagnostics. It can run as a
standalone CLI or as a gRPC daemon (`darkprobed`) for remote execution, and reports
findings to darkapi.io for centralized intelligence. Intended for authorized security
testing and defensive research.

## Common commands

Requires Go 1.24+ and (for capture features) root / `CAP_NET_RAW`.

```bash
./build.sh build        # go mod tidy && go build -o darkprobe
./build.sh all          # clean, build, install to /usr/local/bin
./build.sh clean        # remove the binary
go build -o darkprobe   # manual build
```

The repo has a `test_script.star` Starlark plugin but no Go test files or Makefile;
there is no lint/test target defined in-repo.

Representative runtime usage (see README for the full set):

```bash
./darkprobe                                   # auto-detect + scan local subnet
./darkprobe --subnet 192.168.1.0/24           # scan a specific subnet
sudo ./darkprobe sniff --interface en0 --duration 60s   # passive capture
sudo ./darkprobe sniff --interface en0 --plugin-dir ./plugins  # with Starlark plugins
./darkprobe radius|eapol|dns-trace|jitter|sip|cert ...  # test/diagnostic modules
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

The `TODO` file documents wireless limitations at an earlier point (it predates the WPA2-PSK
decryption now present in `scanner/wpa2_decrypt.go`); treat it as historical.
