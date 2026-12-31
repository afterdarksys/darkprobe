# DarkProbe

Network discovery, change monitoring, offline packet diagnosis, and topology
observation for networks you administer. Runs as a Go CLI or an authenticated
gRPC daemon.

## Build and test

Requires Go 1.25+ and libpcap headers/library. macOS supplies libpcap through its
SDK; on Debian/Ubuntu install `libpcap-dev`.

```sh
./build.sh                       # builds bin/darkprobe and bin/darkprobed
./build.sh test                  # race-enabled tests and go vet
python3 tests/cli_smoke.py ./bin/darkprobe
python3 tests/evidence_smoke.py ./bin/darkprobe
python3 tests/memory_smoke.py ./bin/darkprobe
python3 tests/security_smoke.py ./bin/darkprobe ./bin/darkprobed
```

Tests use generated captures and local listeners. They do not scan external
networks. Live capture needs root or the appropriate capture capabilities.
`PREFIX=/your/path ./build.sh install` installs both binaries without invoking
sudo automatically.

## Review network memory offline

```sh
./bin/darkprobe memory baseline.json current.json --output history.json
./bin/darkprobe memory baseline.json current.json --html --output history.html
```

Open the HTML file locally. Filter by scope, search for a device or change,
or select **Quality issues only** to see comparisons affected by warnings.
Expand a change to inspect its before and after values. Expand a device to
review observations, confidence and conflicting evidence. Reports contain
sensitive inventory and require no external resources.

The command reads complete snapshots in any order. Each distinct kind and
collection scope has its own baseline and device IDs. Overlapping snapshots
within a scope are rejected. The first snapshot establishes the baseline,
then each subsequent snapshot is compared with its immediate predecessor.
Discovery comparisons include host and port changes and leaf certificate
changes for the same IP, port and server name when both fingerprints are
available. Capture comparisons cover neighbors and routing advertisements.
Observation times do not establish causation or the exact time of a change.

JSON uses `darkprobe.memory.v1`. Join `windows[].scope_id` to `scopes[].id`.
Scope and device IDs are local to a report. Each window includes a
`snapshot_id` computed from the SHA-256 digest of the snapshot re-encoded
by DarkProbe. It identifies content across imports and does not authenticate
the source. `baseline_id` points to the previous window in that scope.

### Keep a local archive

```sh
./bin/darkprobe memory --store ./lab-history baseline.json current.json
./bin/darkprobe memory --store ./lab-history next.json --output review.json
./bin/darkprobe memory --store ./lab-history --keep-last 100 next.json
./bin/darkprobe memory --store ./lab-history --html --output review.html
```

The first import creates a private directory (0700) under an existing
parent. Use a dedicated directory and keep reports outside it. Subsequent
imports skip duplicate snapshot IDs. With no input files the command only
reads the archive. Without `--store`, only supplied files are used.

The archive contains full, unencrypted snapshots in `history.json` (0600).
The command locks the directory, checks the combined history and replaces
the archive atomically before writing a report. A conflicting observation
leaves existing history intact. If report output fails after import, rerun
without the input files. Each import atomically retains the newest 500 snapshots
across all scopes by observation start time; set `--keep-last N` to change that
positive limit. Duplicate-only imports also apply retention. Invalid or
conflicting snapshots are rejected before pruning. Reports use retained history,
so the earliest remaining snapshot in each scope becomes its baseline.
Read-only runs do not prune. There is no background collection or age-based expiry.

Each snapshot file and the complete archive are limited to 64 MiB on both read
and write. Oversized input is rejected with a size-limit error; an oversized
import leaves the previous archive intact. Reduce `--keep-last` when the retained
archive would exceed the byte limit. The bounded archive is loaded on each run;
comparison reports are built only for retained snapshots. `diff` reads only its
two specified files, once each.

### Explore observations and possible incidents

Expand **Observation graph** under a snapshot to inspect the hosts, services
with changes, neighbors and routing observations associated with that scope.
Expand individual nodes for details or select **Changes only**. Dashed nodes
show observations missing from the current window. A branch represents an
observation from that scope and does not imply a physical path.

For each changed snapshot, DarkProbe checks the latest changed snapshot in
each other scope that finished within the preceding five minutes. It links
discovery and topology changes at the same vantage, or identical changes of
the same collection kind at different vantages. The latter requires matching
subjects, change types and before/after values. Shared private addresses,
clock skew and collection schedules can produce misleading coincidences.

Each entry in `incidents` references two snapshot IDs and includes the
reason for the link. A quality warning covers both snapshots and their
baselines. Following either link in HTML clears filters to reveal the record.

Run `python3 tests/memory_smoke.py ./bin/darkprobe` for an offline check.

## Verify saved evidence offline

```sh
./bin/darkprobe verify baseline.json current.json --output audit.json
```

The command checks files independently and writes a JSON summary even when
some files fail. Exit 0 means all passed. Exit 1 means a quality issue or an
execution error. The report includes file paths, snapshot kinds and issue
codes. It omits network inventory, raw parser messages and plugin output.
Keep the audit file outside the set of inputs on later runs.

Checks include schema and scope validation, incomplete runs, broad file
permissions, missing or nonregular inputs, empty captures, invalid counters,
dropped hosts, events or DNS bindings, truncated packets, decoder errors,
reported kernel drops and plugin errors. Older captures can lack these
counters. Kernel drop statistics depend on live capture support and are
unavailable on replay. Older strict readers can reject new counter fields. A successful check cannot establish
provenance, detect all tampering, or guarantee complete network visibility.
Validate chronological compatibility separately when comparing snapshots.

The CLI refuses output paths that alias supplied evidence or credential
files, including hard links. Use regular output files and distinct snapshot
and report paths. Symlink output destinations are rejected.

Run `python3 tests/evidence_smoke.py ./bin/darkprobe` for an offline check.

## Discover and save trustworthy observations

```sh
./bin/darkprobe discover --subnet 192.168.1.0/24 \
  --ports 22,80,443 --concurrency 100 --timeout 800ms --no-dns \
  --vantage office-lan --snapshot baseline.json --json

# Run again later with the same settings:
./bin/darkprobe discover --subnet 192.168.1.0/24 \
  --ports 22,80,443 --concurrency 100 --timeout 800ms --no-dns \
  --vantage office-lan --snapshot current.json

./bin/darkprobe diff baseline.json current.json --json
```

Only hosts with an open selected TCP port are reported. OS labels are heuristics.
Discovery supports IPv4 and small IPv6 subnets, with at most 65,536 addresses per
scan and 1–1,024 workers. IPv4 /31 and /32 retain all addresses. IPv6 does not
exclude network/broadcast addresses. Ctrl-C cancels pending network work.

`--timeout` controls TCP probes and reverse DNS. SSH banner reads have a separate
one-second limit. `--no-dns` avoids reverse lookups. Ports are validated,
deduplicated, and sorted.

`--json` prints results; `--output FILE` atomically saves the result. Discovery
results remain compatible host arrays. `--snapshot FILE` separately saves a
versioned observation with scope, timestamps, completion status, and evidence.
Use different paths for output and snapshot. Snapshot files are created with
owner-only permissions, and failed writes preserve previous contents.

Snapshot comparisons require identical vantage point, subnet, port selection,
concurrency, timeout, DNS/TLS settings, and chronological, non-overlapping,
completed runs. Cancelled local runs can be saved as incomplete snapshots and
are rejected by comparisons. Legacy host-array comparisons remain available,
but cannot verify scope or completion; mixing arrays and snapshots is rejected.
A missing host or port is an observation, not proof of removal.

### Include service certificate evidence

```sh
./bin/darkprobe discover --subnet 192.168.1.0/24 \
  --ports 22,443,8443 --tls-ports 443,8443 \
  --vantage office-lan --snapshot services.json
```

TLS inspection only contacts the selected ports that were found open, and uses
the discovered IP directly. Snapshots retain certificate SHA-256 fingerprints,
subject/issuer, validity dates, negotiated TLS version/cipher, chain verification
results, and inspection errors. Individual TLS failures do not turn successful
TCP discovery into missing hosts. Each TLS attempt is bounded to five seconds.

## Monitor persistent changes

```sh
# Repeated observations against a fixed baseline:
./bin/darkprobe monitor baseline.json scan-2.json scan-3.json --confirm 2

# Collect observations continuously (Ctrl-C stops):
./bin/darkprobe watch --subnet 192.168.1.0/24 --ports 22,80,443 \
  --no-dns --vantage office-lan --interval 1m --confirm 2 --state-dir ./observations

# Or collect exactly five scans, including the baseline:
./bin/darkprobe watch --subnet 192.168.1.0/24 --ports 22,80,443 \
  --no-dns --vantage office-lan --interval 1m --count 5 --state-dir ./observations
```

Monitoring reports added/missing hosts, opened/missing ports, and changed
hostname/OS/MAC observations. Alerts carry pending/confirmed status, the required
and observed counts, observation timestamps, previous/current values, and the
reason. Reappearance clears a missing-host streak; differing metadata values do
not accumulate toward the same alert.

Each watch invocation creates a fresh baseline and timestamped snapshots. The
interval is the wait after a scan completes. Confirmed alerts are emitted as
JSON lines once per continuous occurrence; recovered changes can alert again.
Watch retains a bounded confirmation window (1–100 scans) and persists full
history on disk. It stops on scan/storage errors and does not send telemetry.
For historical analysis, pass saved snapshots to `monitor`; filenames are sorted
by their recorded timestamps. Duplicate/overlapping observations are rejected.

## Device and service identity timelines

```sh
./bin/darkprobe timeline observations/*.json --output timeline.json
```

The timeline tracks observations by vantage point with explicit evidence,
confidence, and conflicts. Unique repeated MAC observations can link an address
change; a changed MAC at the same IP creates a separate identity with a conflict.
Shared MACs are ambiguous. Matching service names plus certificate fingerprints
can suggest the same service across IPs, but a shared certificate alone does not
merge devices. These are correlations, not hardware identity guarantees.

DNS answer bindings are used only within their observed TTL. Queried DNS names,
HTTP Host headers, and TLS SNI on client traffic are not treated as the client's
identity. Capture and discovery snapshots can both contribute observations.

## Capture and replay

```sh
sudo ./bin/darkprobe sniff --interface en0 --duration 30s \
  --vantage office-lan --snapshot capture.json --output capture-report.json

./bin/darkprobe replay incident.pcap --interface en0 --vantage office-lan \
  --snapshot replay.json --output replay-report.json

./bin/darkprobe replay incident.pcapng --plugin-dir ./plugins
```

Live and offline analysis share the same packet processing. Reports include
passive hosts, DNS queries/answers/failures, TCP SYN/SYN-ACK/reset events, visible
TLS ClientHello names and plaintext alerts, malformed packet details,
CDP/LLDP neighbors, RIPv2 responses, BGP observations, and OSPF packet metadata.
Nearby DNS answers and matching transport flows have related event IDs. This
links observations without claiming a proven cause for a failure.

Replay accepts classic PCAP and PCAPNG with one link type and runs without
network access. Capture timestamps drive replay snapshots. Empty captures can
be reported but cannot become a timestamped snapshot. Replayed snapshots use a
zero configured capture duration; live snapshots retain their requested duration.
Compare captures from matching sources/settings, not live and replay snapshots
with different scope metadata.

Live capture uses timed nonblocking reads so idle interfaces do not prevent
cancellation or duration expiry. EOF/read errors terminate processing. Plugins
run serially once per processed host packet and finish before return; each
Starlark execution is limited to 100,000 steps. Missing/broken plugin files are
errors, and runtime plugin errors appear in the report. Captures retain at most
10,000 diagnostic events and 65,536 hosts; dropped events/hosts are counted.

### Wireless analysis

```sh
sudo ./bin/darkprobe sniff --interface en0 --monitor-mode --duration 30s \
  --wpa-ssid MyNetwork --wpa-psk MyPassphrase
```

Monitor mode must be supported by the interface. WPA2-PSK decryption remains
experimental: malformed-frame checks and fuzz tests do not establish full
handshake validation, replay protection, or correct decryption for every QoS
mode. WPA2-Enterprise, WPA3-SAE, and WDS decryption are not implemented. See
[TODO](TODO) for protocol boundaries.

## Topology-aware incident comparison

```sh
./bin/darkprobe topology capture-before.json capture-after.json \
  baseline.json current.json --output incident.json
```

Provide at least two compatible snapshots per vantage/interface/kind group.
The report shows neighbor and routing changes, service changes, and the first
observation time of each comparison, sorted across segments. Discovery changes
can include nearby neighbor evidence from captures at the same vantage, up to
five minutes earlier. Missing neighbor data is explicit; the tool does not infer
a physical forwarding path or claim that the earliest observation is the cause.
Clock synchronization matters when comparing multiple vantage points.

BGP parsing handles complete messages within individual TCP segments, not TCP
reassembly or a full routing table. TLS replay does not decrypt encrypted alerts
or reconstruct fragmented ClientHellos. Routing data represents observed
advertisements and packet metadata.

## Structured diagnostics

```sh
./bin/darkprobe cert example.com --port 443
./bin/darkprobe dns-trace example.com
./bin/darkprobe jitter 192.168.1.1 --port 33434 --count 100 --interval 10
./bin/darkprobe sip 192.168.1.100 --port 5060 --udp
./bin/darkprobe radius --server 192.168.1.1:1812 --secret SECRET --user USER --pass PASS
sudo ./bin/darkprobe eapol --interface eth0
```

Diagnostics return structured JSON, support `--output`, and return nonzero exit
status for execution failures. DNS tracing records referrals/answers and notes
when missing glue requires the system resolver. Jitter requires a UDP echo
service and counts only exact current-probe echoes; absent echoes cannot
distinguish filtering from packet loss. TLS inspection returns the received
chain even if verification fails, with `verified: false` and an explanation.
EAPOL results establish injection completion, not switch authentication state.

## Remote daemon

```sh
./bin/darkprobe token --jwt-secret-file /etc/darkprobe/jwt.key \
  --jwt-issuer office --expires-in 1h --output token.json

sudo ./bin/darkprobed --listen localhost:50051 \
  --cert server.crt --key server.key --ca ca.crt \
  --jwt-secret-file /etc/darkprobe/jwt.key --jwt-issuer office

./bin/darkprobe discover --daemon-addr localhost:50051 \
  --tls ca.crt --client-cert client.crt --client-key client.key --jwt token.json \
  --subnet 192.168.1.0/24 --ports 22,443 --timeout 500ms --no-dns \
  --vantage office-daemon --snapshot remote.json
```

`token.json` contains `{"token":"SIGNED_JWT"}`. Both client certificates and a
signed HMAC JWT with an unexpired `exp` claim and audience `darkprobed` are required
at RPC admission. The daemon accepts only HS256, HS384 and HS512. If
`--jwt-issuer` is configured, tokens must include that exact issuer. The offline
`token` command mints HS256 tokens with this audience and an optional matching
issuer; it requires a private secret file and writes only to a private `--output`
file. Its default lifetime is one hour (allowed range: one second to 24 hours).
Existing tokens without this audience must be reissued. Both daemon and client
require TLS 1.3 and verify certificates.
Daemon secrets must contain at least 32 bytes on one line. Use a randomly
generated secret and rotate any short legacy secret before upgrading.
The legacy `--jwt-secret` flag exposes its value in process arguments and prints
a deprecation warning pointing to `--jwt-secret-file`.
Use a private secret file instead. JWT, daemon secret and API token files
must be regular files owned by the effective user, with mode 0600 or 0400,
no symlink at the final component and a maximum size of 64 KiB.
`discover`, `watch`, `sniff`, and `cert` support remote execution; local analysis
commands reject remote flags. Discovery options and complete structured results
cross the RPC boundary. Upgrade both binaries together for snapshot support.

The daemon implements `Capture`, `GetNeighbors`, `GetRIPInfo`, `GetBGPInfo`, and
`GetOSPFInfo`. Each topology RPC performs a bounded capture using its interface
and duration (default 30 seconds); no hidden long-running collector is assumed.
Legacy streaming `Sniff` remains available. Plugins load locally, not through
remote file paths. Daemon shutdown allows five seconds for graceful completion
before stopping remaining RPCs.

The authoritative schema is `proto/darkprobe.proto`. With `protoc`,
`protoc-gen-go`, and `protoc-gen-go-grpc` installed, regenerate using
`scripts/generate-proto.sh`; it writes only to `proto/`.

## Telemetry

Reporting is off by default, even if the environment contains `DARKAPI_TOKEN`.
To retain reporting after upgrading, explicitly supply the trusted HTTPS
`--endpoint` on each `discover` or `sniff` invocation. Use `--api-key-file`
for a private single-line token, or supply `DARKAPI_TOKEN`. The legacy
`--api-key` remains available but exposes its value in process arguments and
prints a deprecation warning pointing to `--api-key-file`.
An explicit credential flag requires an endpoint. The two credential flags
are mutually exclusive. Explicit credentials take precedence over the environment.

The client rejects embedded credentials, query strings, fragments, plaintext
HTTP and redirects. Offline commands and `watch` reject reporting options.
Treat reports as sensitive network inventory.

Threats: audience/issuer validation and TLS 1.3 protect daemon admission from
cross-service tokens and protocol downgrades. Private, locked archives, bounded
file I/O and retention limit disclosure, concurrent writes and storage growth.
These controls do not authenticate snapshot provenance, encrypt archives, prevent
replay of a still-valid stolen token, or protect a compromised local account or
signing secret. Negative tests cover token rejection, TLS downgrade refusal,
oversized input/output, unsafe stores, lock contention and failed imports.

## Project status

[ROADMAP.md](ROADMAP.md) records implemented features and validation boundaries.
Use DarkProbe for authorized network administration, diagnostics, and security
testing.

Copyright AfterDark Systems. All rights reserved.
