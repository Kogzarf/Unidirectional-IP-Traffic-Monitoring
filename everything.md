# UniShield — Complete Project Guide

> Passive AI-based detection of cyber threats in unidirectional IP traffic.
>
> This document explains the entire project: what it does, how every layer works,
> how to run it, how to demo it, what is verified, and what is still missing.
>
> Last updated: 15 November 2026.

---

## 1. What UniShield is

UniShield is a passive network threat-detection system. It reads packets from a
PCAP file or from a live capture interface, reconstructs network flows, extracts
behavioural features, runs detectors, correlates the resulting alerts, and
streams them to a React dashboard.

The project is built around a difficult constraint: **the traffic may be
unidirectional**. A monitoring point may see only one side of a conversation.
UniShield therefore never assumes that reverse traffic exists. Features that
require both directions are explicitly marked as unavailable instead of being
fabricated.

UniShield never transmits, injects, blocks, or modifies packets. It never
decrypts TLS payloads. All analysis is metadata-only and read-only.

### Core capabilities

- Streaming PCAP replay with original timing, scaled by a speed factor.
- Live capture through Wireshark/dumpcap, a growing PCAP file, or Scapy/Npcap.
- Flow reconstruction with bidirectional key normalisation and visibility
  tracking.
- 97 numeric flow features covering volume, timing, DNS, TLS, scanning, and
  rolling windows.
- Twelve rule-based detectors:
  - SYN flood
  - UDP flood
  - port scanning
  - C2 beaconing
  - DNS tunnelling
  - DGA domains
  - encrypted-traffic anomalies
  - data exfiltration
  - host discovery
  - ARP spoofing
  - IP spoofing
  - lateral movement
- Event-time deduplication and incident correlation.
- FastAPI REST API, WebSocket alert stream, persistent alert and flow history.
- React/TypeScript dashboard with live traffic/capture health, alert detail,
  filters, detection status, model-artifact status, and recent flows.
- ML training pipeline, dataset generation, model cards, and metrics.
- CLI, benchmark, smoke-test, diagnostic, and acceptance scripts.

---

## 2. Current status snapshot

| Item | Value |
|---|---|
| Backend version | `0.2.0` |
| Python | 3.11+ supported; tested on 3.14 |
| Unit test suite | 247 passed |
| Detector acceptance | 17 scenario tests passed |
| Full regression suite | 264 passed (`pytest -q`) |
| Dataset | `data/processed/flows.parquet`, 10,000 rows, 114 columns, 10 classes x 1,000 |
| Model | `models/threat_classifier_20261209_172712.joblib` promoted to `threat_classifier_latest.joblib` |
| Model config version | `2.0` |
| Model features | 97 |
| Model classes | 10 (`BENIGN`, `C2_BEACON`, `DDOS`, `DGA`, `DNS_TUNNEL`, `ENCRYPTED_ANOMALY`, `EXFILTRATION`, `HOST_DISCOVERY`, `LATERAL_MOVEMENT`, `PORT_SCAN`) |
| Model test accuracy | 0.9463 (hardened synthetic corpus, capture-separated split) |
| Model macro F1 | 0.9408 (10 classes x 1,000, hard negatives included) |
| Independent PCAP holdout | 5,405 bundled scenario flows, 1.0000 accuracy (no hard negatives) |
| Dashboard | React 19 + TypeScript + Vite; lint and production build pass |
| Live capture | Wireshark/dumpcap engine, PCAP tailing, Scapy fallback |
| Local live validation | PCAP-tail path verified; Wireshark/Npcap is not installed on this machine |

Important nuance: the **rule-based detectors** remain the only alert decision
path. On every closed flow, the trained Random Forest now runs in independent
shadow mode and its class/confidence are stored and displayed separately. It
cannot create, suppress, or alter an alert. The Isolation Forest is not wired.
See section 27 for the complete gap list.

---

## 3. Design principles and constraints

1. **Passive and read-only.** No packet injection, no blocking, no active
   response. `security.allow_raw_socket` is false.
2. **Metadata only.** No payload is stored in `PacketEvent`. TLS is never
   decrypted. `payload_inspected` is always false.
3. **Unidirectional-aware.** Visibility is tracked per flow. Reverse-traffic
   features become `None` when the flow is not bidirectional.
4. **Event time, not wall time.** Replay can run at 1000x, so deduplication and
   incident correlation use capture timestamps, not `time.time()`.
5. **Explainability.** Every alert carries detector name, confidence, severity,
   evidence, visibility, and limitations.
6. **Bounded memory.** Flows, DNS name lists, windows, and queues all have
   explicit caps.
7. **Local-first.** SQLite database, local dashboard, no cloud dependency.

---

## 4. High-level architecture

```
                         +----------------------+
  PCAP file  ----------->|  ReplayEngine        |
                         |  (Scapy PcapReader)  |
                         +----------+-----------+
                                    |
  Live interface  ------>+----------v-----------+      +------------------+
  dumpcap/tshark         |  LiveCaptureEngine   |----->|  PacketParser    |
  growing PCAP           |  queue + worker      |      |  Scapy -> event  |
  Scapy sniff            +----------------------+      +--------+---------+
                                                                  |
                                                                  v
                                                       +----------+---------+
                                                       |  FlowManager       |
                                                       |  5-tuple, stats,   |
                                                       |  windows, timeouts |
                                                       +----------+---------+
                                                                  |
                                                                  v
                                                       +----------+---------+
                                                       | Feature extraction |
                                                       | 96 numeric features|
                                                       +----------+---------+
                                                                  |
                                                                  v
                                                       +----------+---------+
                                                       | DetectionPipeline  |
                                                       | 8 rule detectors   |
                                                       +----------+---------+
                                                                  |
                                                                  v
                                                       +----------+---------+
                                                       | AlertManager       |
                                                       | dedup + incidents  |
                                                       +----+----------+----+
                                                            |          |
                                     +----------------------+          +-------------------+
                                     v                                                 v
                          +----------+----------+                            +----------+---------+
                          | Repository (SQLite) |                            | FastAPI + WebSocket|
                          +---------------------+                            +----------+---------+
                                                                                        |
                                                                                        v
                                                                            +-----------+----------+
                                                                            | React dashboard      |
                                                                            +----------------------+
```

---

## 5. End-to-end data flow

1. **Ingest.** `ReplayEngine` reads packets incrementally from a PCAP.
   `LiveCaptureEngine` captures or tails a growing PCAP and pushes parsed events
   into a bounded queue.
2. **Parse.** `PacketParser` converts a Scapy packet into a frozen
   `PacketEvent`. Only metadata is retained: timestamp, IPs, ports, protocol,
   length, TCP flags, DNS metadata, and visible TLS metadata.
3. **Flow reconstruction.** `FlowManager` normalises the 5-tuple, creates or
   updates `FlowState`, updates counters and visibility, and maintains rolling
   windows.
4. **Feature extraction.** `extract_features()` combines basic, timing, DNS,
   TLS, scan, and windowed features into one dictionary.
5. **Detection.** `DetectionPipeline` runs every detector against every active
   flow, immediately after each packet and during a one-second sweep.
6. **Alert processing.** Each `AlertCandidate` gets event timestamp, ports, and
   protocol filled in. `AlertManager` asks the correlation engine to deduplicate
   and assign an incident ID, then creates an `AlertEvent`.
7. **Persistence and broadcast.** Accepted alerts and closed-flow summaries are
   queued for serialized SQLite persistence. Alerts are broadcast over
   `/ws/alerts` without holding up packet processing.
8. **Presentation.** The dashboard polls `/status` and `/flows`, receives new
   alerts over the WebSocket, and displays capture/queue/parser health.

---

## 6. Repository map

```
src/
  backend/app.py              FastAPI app, REST, WebSocket, run state
  cli.py                      replay and live commands
  config.py                   cached YAML loader with env overrides
  pipeline.py                 shared detection pipeline
  packets/
    schema.py                 PacketEvent, DNSMetadata, TLSMetadata, enums
    parser.py                 Scapy packet -> PacketEvent
  ingestion/
    replay.py                 streaming PCAP replay
    live.py                   Wireshark/PCAP-tail/Scapy live capture
  flows/
    flow.py                   FlowState, FlowStats, Visibility
    flow_manager.py           flow lifecycle and key normalisation
    window.py                 SlidingWindow, WindowManager
  features/
    basic.py                  volume, rates, packet sizes, ports, IPs
    timing.py                 inter-arrival statistics, periodicity
    dns.py                    DNS counts, entropy, lexical features
    tls.py                    visible TLS metadata features
    scan.py                   fan-out and scan-score features
    windowed.py               w1/w5/w30/w60 aggregate features
    pipeline.py               feature orchestration and 96-feature schema
  detectors/
    base.py                   ThreatClass, Severity, AlertCandidate
    ddos.py                   SYN and UDP flood detectors
    scanning.py               port-scan detector
    c2.py                     C2 beacon detector
    dns_tunnel.py             DNS tunnelling detector
    dga.py                    DGA detector
    encrypted.py              encrypted-session anomaly detector
    exfiltration.py           data-exfiltration detector
    anomaly.py                Isolation Forest detector (not wired)
  correlation/incident_engine.py  dedup and incident grouping
  alerts/
    schema.py                 AlertEvent
    manager.py                alert lifecycle and callbacks
    severity.py               weighted severity helper (not wired)
  ml/train.py                 Random Forest training and artifacts
  storage/
    models.py                 SQLAlchemy tables
    repository.py             alert persistence and lookup
dashboard/                    React + TypeScript + Vite UI
config/                       app.yaml, thresholds.yaml, models.yaml, logging.yaml
data/raw_pcaps/               12 synthetic scenario captures
data/processed/               flows.parquet and flows_full.parquet
models/                       model versions, metrics, model cards
scripts/                      generation, dataset, tests, benchmark, diagnostics
tests/                        unit and integration tests
```

---

## 7. Core data structures

### 7.1 `PacketEvent`

Defined in `src/packets/schema.py`. Frozen Pydantic model.

| Field | Meaning |
|---|---|
| `ts` | Packet timestamp in epoch seconds |
| `src_ip`, `dst_ip` | IP addresses |
| `src_port`, `dst_port` | Transport ports, optional |
| `protocol` | `TCP`, `UDP`, `ICMP`, or `OTHER` |
| `length` | Total packet length |
| `tcp_flags` | Human-readable flag string such as `SYN`, `ACK`, `SYN-ACK` |
| `dns` | `DNSMetadata`: query name, type, response code/data, recursion |
| `tls` | `TLSMetadata`: version, cipher, extensions, JA3/JA4 fields, SNI |
| `capture_direction` | `S2D`, `D2S`, or `UNKNOWN` |
| `capture_file` | Source PCAP name for traceability |

No payload bytes are stored.

### 7.2 `FlowState` and `FlowStats`

A flow is identified by a normalised 5-tuple:

- The two IPs are sorted.
- The two ports are sorted.
- The protocol string is included.

This means both directions of a conversation map to the same flow.

`FlowState` tracks:

- `flow_id` (`F-` plus 12 hex characters)
- Normalised 5-tuple
- `visibility`: `BIDIRECTIONAL`, `UNIDIRECTIONAL_S2D`,
  `UNIDIRECTIONAL_D2S`, or `UNKNOWN`
- `original_src_ip`: the source of the first observed packet
- `FlowStats`: packet/byte counts, first/last timestamps, per-direction
  counters, packet-size sums, and inter-arrival times
- TCP counters: SYN, ACK, RST, FIN
- DNS state: query count, response count, long queries, NXDOMAIN count, query
  names (capped at 5,000)
- TLS state: handshake seen, version, SNI
- `last_activity`

`FlowStats` derives duration, packets/bytes per second, mean/std packet size,
and outbound ratio.

### 7.3 Sliding windows

`WindowManager` maintains four rolling windows by default: 1 s, 5 s, 30 s, and
60 s. Each `SlidingWindow` stores timestamped packet samples with source,
destination, destination port, and length.

- Time eviction removes entries older than the window.
- A hard cap of 200,000 entries per window prevents unbounded growth.
- Stats include packet count, unique sources, unique destinations, unique
  ports, byte count, packets per second, and bytes per second.

The pipeline passes an explicit evaluation timestamp when extracting features.
This matters when a flow is finalised after replay: using the flow's own
`last_seen` would let the window include packets from the future of that flow.

### 7.4 `AlertCandidate` and `AlertEvent`

`AlertCandidate` is the detector output:

- threat class
- confidence (0.0-1.0)
- severity
- detector name
- evidence dictionary
- flow ID, source/destination IPs and ports, protocol
- visibility
- `payload_inspected` (always false)
- limitations list
- optional event timestamp

`AlertEvent` is the persisted/broadcast form. It adds:

- `alert_id` (a process-independent `ALR-` UUID-derived identifier)
- incident ID
- occurrence count

The model is frozen.

### 7.5 `Incident`

`Incident` groups related alerts:

- `incident_id` (`INC-000001`)
- alerts list
- first/last seen
- state: `NEW`, `ACTIVE`, `ESCALATED`, `RESOLVED`, `CLOSED`
- threat classes
- source IPs
- peak severity
- occurrence count

Current correlation is intentionally simple: a new alert joins an existing
incident if it has the same source IP and falls inside the correlation window
(default 300 seconds).

---

## 8. Ingestion

### 8.1 PCAP replay (`src/ingestion/replay.py`)

- Uses Scapy `PcapReader` and reads packets in batches of 64.
- Never loads the whole capture into memory.
- Preserves inter-packet timing, divided by the speed multiplier.
- `speed` must be positive; the backend clamps it to 0.1-1000.
- Supports `stop()`, `pause()`, and `resume()`.
- Tracks packets read, parsed, dropped, bytes read, PCAP duration, protocols,
  and real elapsed time.
- Normal end-of-file is silent; a real read error is logged.

CLI example:

```powershell
python -m src.cli replay --pcap data/raw_pcaps/c2/c2_beacon.pcap --speed 20
```

### 8.2 Live capture (`src/ingestion/live.py`)

`LiveCaptureEngine` runs a background worker thread and feeds a bounded queue
(default 20,000 events). It selects one of three modes automatically.

#### Mode 1: Wireshark engine (recommended on Windows)

- Finds `dumpcap.exe` or `tshark.exe` through `UNISHIELD_DUMPCAP`, `PATH`, or
  the standard Wireshark install directories.
- Resolves a friendly interface name to a Wireshark device ID.
- Starts the tool writing a temporary classic `.pcap` under `data/live/`.
- Tails that growing file with a small pcap-record parser.
- `dumpcap` is invoked with `-P` to force classic pcap instead of pcapng.
- `tshark` is invoked with `-F pcap` for the same reason.
- `-f <bpf>` applies an optional BPF capture filter.
- `-q` keeps the tool quiet.

#### Mode 2: Follow an existing PCAP

- Supply `--pcap-file` or `pcap_file` in the API.
- UniShield tails the file while another tool writes it.
- Classic `.pcap` only. `.pcapng` is rejected with a clear error.
- If the writer truncates or replaces the file, the reader detects a smaller
  file and resets to the global header.

#### Mode 3: Scapy/Npcap direct sniff

- Used when no Wireshark tool is found.
- Calls Scapy `sniff(timeout=1)` repeatedly so the stop flag is checked.
- Optional `iface` and BPF `filter`.
- Requires Npcap or libpcap.

All modes are passive. The worker thread only reads.

`LiveCaptureStats` tracks mode, interface, pcap file, tool, status, error,
packets read/parsed/dropped, bytes, start time, last packet time, protocol
counts, and the last 10 engine log lines.

`events()` terminates when the queue is empty and the worker is stopping or
dead. This prevents the backend from waiting forever after a capture failure.

### 8.3 Interface discovery

`list_capture_interfaces()` first tries `dumpcap -D` / `tshark -D`. If that
fails, it falls back to Scapy's interface list, filtering out WFP, QoS, native
WiFi filters, VirtualBox NDIS, Teredo, ISATAP, pseudo-interfaces, and similar
non-capture devices.

The response shape is:

```json
{
  "wireshark_available": true,
  "tool": "C:\\Program Files\\Wireshark\\dumpcap.exe",
  "tool_name": "dumpcap.exe",
  "interfaces": [
    {"id": "1", "name": "Wi-Fi", "device": "...", "description": "..."}
  ]
}
```

### 8.4 Wireshark/Npcap setup

1. Install Wireshark from <https://www.wireshark.org/>. The installer includes
   Npcap.
2. For the Scapy fallback, enable "Install Npcap in WinPcap API-compatible
   Mode". The Wireshark engine works either way.
3. Start UniShield and open the Live Capture panel.
4. If no interfaces appear, run Wireshark or the terminal as Administrator once
   so Npcap permissions are granted.
5. Set `UNISHIELD_DUMPCAP` if the tool is in a non-standard location.

---

## 9. Flow engine

### 9.1 Packet processing

`FlowManager.process_packet()`:

1. Increments total packet count.
2. Adds the packet to every rolling window.
3. Finds or creates the flow by normalised key.
4. Determines direction relative to `original_src_ip`.
5. Updates stats and visibility.
6. Updates TCP/DNS/TLS state.
7. Moves the flow to the most-recently-used end.
8. Checks idle and max-duration timeouts.
9. Enforces the flow memory cap.

### 9.2 Visibility

- First packet sets `UNIDIRECTIONAL_S2D` or `UNIDIRECTIONAL_D2S`.
- Seeing traffic in the opposite direction promotes the flow to
  `BIDIRECTIONAL`.
- `syn_ack_ratio` and `outbound_ratio` are set to `None` when the flow is not
  bidirectional.
- `_visibility_limited` is set for downstream consumers.

### 9.3 Timeouts and memory

- Idle timeout: 60 seconds.
- Max duration: 3,600 seconds.
- Max active flows: 1,000,000.
- Closed flows are delivered through `on_flow_closed`.
- `close_all()` is used at the end of a replay or when finalising a live run.
- `get_active_flows()` is used by the pipeline's periodic sweep.

### 9.4 Direction counters

`FlowStats` tracks S2D and D2S packet/byte counts separately. The outbound
ratio is S2D bytes divided by D2S bytes. If there are no D2S bytes but there
are S2D bytes, the ratio is infinity; if there are no S2D bytes, it is zero.

---

## 10. Feature extraction

`extract_features(flow, window_manager, ts=None)` returns one flat dictionary.
The optional `ts` controls the window evaluation time. The pipeline passes the
current capture time so finalised flows are evaluated against the correct
window state.

### 10.1 Feature groups

| Group | Source | Examples |
|---|---|---|
| Basic volume | `basic.py` | duration, packet/byte counts, rates, packet-size stats |
| Direction | `basic.py` | S2D/D2S counts and bytes, outbound ratio |
| TCP | `basic.py` | SYN/ACK/RST/FIN counts, SYN-ACK ratio |
| DNS counts | `basic.py`, `dns.py` | query/response counts, long queries, NXDOMAIN |
| TLS metadata | `basic.py`, `tls.py` | handshake seen, version flags, SNI properties |
| Timing | `timing.py` | IAT mean/median/std/CV/min/max/range, burstiness, periodicity |
| DNS lexical | `dns.py` | mean/max query length, mean/max entropy, unique ratio, high-entropy ratio |
| Scan | `scan.py` | well-known port, connection attempts, RST ratio, SYN-only ratio, window fan-out |
| Windowed | `windowed.py` | per-window packet count, unique sources/destinations/ports, pps, bps |
| Identity | `basic.py`, `pipeline.py` | ports, IP integers, port categories, protocol, schema version, timestamps |

### 10.2 The 96 model features

The trained model uses these 96 columns in this order:

```text
feature_schema_version, src_port, dst_port, protocol, is_bidirectional,
src_ip_int, dst_ip_int, src_port_category, dst_port_category,
first_seen, last_seen,
duration, packet_count, byte_count, packets_per_second, bytes_per_second,
min_packet_size, max_packet_size, mean_packet_size, std_packet_size,
s2d_packet_count, s2d_byte_count, d2s_packet_count, d2s_byte_count,
outbound_ratio, syn_count, ack_count, rst_count, fin_count, syn_ack_ratio,
dns_query_count, dns_response_count, dns_long_queries, tls_handshake_seen,
tls_version,
iat_count, iat_mean, iat_median, iat_std, iat_cv, iat_min, iat_max, iat_range,
burstiness, periodicity_score,
dns_long_query_ratio, dns_mean_query_length, dns_max_query_length,
dns_mean_entropy, dns_max_entropy, dns_unique_domains, dns_unique_ratio,
dns_high_entropy_ratio, dns_has_responses, dns_nxdomain_count,
dns_nxdomain_ratio,
tls_version_is_weak, tls_version_is_13, tls_version_is_12, tls_sni_length,
tls_sni_has_ip, tls_sni_is_localhost, tls_no_sni, tls_weak_version_no_sni,
dst_port_is_well_known, connection_attempts, rst_ratio, syn_only_ratio,
window_unique_sources, window_unique_destinations, window_unique_ports,
window_packet_count,
w1_packet_count, w1_unique_sources, w1_unique_destinations, w1_unique_ports,
w1_pps, w1_bps,
w5_packet_count, w5_unique_sources, w5_unique_destinations, w5_unique_ports,
w5_pps, w5_bps,
w30_packet_count, w30_unique_sources, w30_unique_destinations,
w30_unique_ports, w30_pps, w30_bps,
w60_packet_count, w60_unique_sources, w60_unique_destinations,
w60_unique_ports, w60_pps, w60_bps
```

Notes:

- Categorical strings such as `protocol`, `tls_version`, and port categories
  are converted to category codes by the dataset preparation step.
- Missing values (for example IAT features on single-packet flows) are filled
  with zero during training.
- `window_unique_*` and `window_packet_count` are evaluated over a 60-second
  window. They previously defaulted to a 10-second window that did not exist in
  the configured window set, which made them permanently zero. That bug is
  fixed.
- The 60-second window features and the `window_*` scan features overlap by
  design; the scan detector uses the `w60_*` family.

### 10.3 Visibility gating

The following are `None` for non-bidirectional flows:

- `syn_ack_ratio`
- `outbound_ratio`

The following are `None` when the relevant observation is unavailable:

- IAT features for flows with fewer than two packets
- TLS version/SNI features when no TLS metadata was seen

The exfiltration detector has a separate conservative branch for
`UNIDIRECTIONAL_S2D`.

### 10.4 Window rate semantics

`get_packets_per_second()` divides the window count by the observed span from
the first entry to the evaluation timestamp. If the span is zero (for example a
single entry), it returns the count as an instantaneous fallback. Because the
pipeline now evaluates closed flows at the capture time rather than each flow's
own last-seen time, future packets are no longer included in a closed flow's
window.

---

## 11. Detection pipeline

`src/pipeline.py` is the shared orchestration layer used by both replay and
live capture.

### 11.1 Construction

- Reads flow settings, window sizes, dedup cooldown, and detector thresholds
  from configuration.
- Builds all twelve rule detectors.
- Creates a `FlowManager` with an `on_flow_closed` callback.
- Creates or accepts an `AlertManager`.
- Registers an optional `on_alert` callback.

### 11.2 Per-packet processing

`process_event(event)`:

1. Resets the pending-alert list.
2. Updates run statistics (packets, bytes, first/last event time).
3. Sends the packet to the flow manager.
4. Detects on the updated flow immediately.
5. Every second of event time, sweeps all active flows.
6. Returns the alerts produced during this call.

Immediate detection is important for long-lived flows: C2 beacons and slow
scans must not wait for a flow to close.

### 11.3 Live housekeeping

`tick(now_ts)`:

- Closes flows that exceeded idle or max-duration timeouts.
- Sweeps remaining active flows.

The backend and CLI call this once per second while a live capture runs, even
when no packets arrive.

### 11.4 Finalisation

`finalize()`:

- Closes all remaining flows.
- Runs a final sweep.
- Returns any new alerts.

### 11.5 Run statistics

`PipelineStats` tracks packets, bytes, flows created/closed, alerts, first/last
event timestamp, start time, and error. It exposes elapsed event time and
packets per second.

`traffic_summary()` returns totals, active/closed flows, packets per second,
and elapsed seconds for the dashboard.

---

## 12. Rule detectors

All detectors implement `BaseDetector.detect(features)` and return
`AlertCandidate` objects. Detector failures are caught per detector and logged,
so one bad detector cannot stop the pipeline.

Severity is computed by `BaseDetector._compute_severity`:

```text
score = confidence * 60 + traffic_impact * 40
score >= 75 -> CRITICAL
score >= 50 -> HIGH
score >= 25 -> MEDIUM
otherwise  -> LOW
```

`traffic_impact` is chosen per detector. The weighted helper in
`src/alerts/severity.py` exists but is not used by the runtime detectors.

### 12.1 SYN flood (`syn_flood_v1`)

Signals:

- `w5_pps` above `syn_packets_per_second` (default 500)
- `syn_ack_ratio` below `syn_ack_ratio_max` (default 0.1) **or**
  `w5_unique_sources` at least `unique_sources_min` (default 5)

Confidence combines the rate ratio, missing completions, and source fan-out.
Non-bidirectional visibility multiplies confidence by 0.8 and adds a limitation
note. Traffic impact is 0.9.

### 12.2 UDP flood (`udp_flood_v1`)

Signals:

- Protocol is UDP
- `w5_pps` above `udp_packets_per_second` (default 300)
- `w5_unique_sources` at least 5

Confidence combines rate and source fan-out. Traffic impact is 0.8.

### 12.3 Port scan (`port_scan_v1`)

Uses source-specific 60-second features:

- unique destination ports reached by the initiating source
- unique destinations reached by that source
- source-originated TCP SYN probe count
- per-flow RST ratio and SYN-only ratio

It requires at least five source-originated SYN probes, port or host fan-out
past the configured threshold, and failed-probe evidence (RST or SYN-only
ratio at least 0.5). Reply-side client ephemeral ports and global packet volume
are deliberately excluded, preventing normal browser traffic from appearing as
a scan.

`compute_scan_score` weights:

```text
0.35 * port_score
0.25 * host_score
0.25 * attempt_score
0.15 * rate_score
```

Thresholds are 25 ports, 10 hosts, 50 attempts, and a score threshold of 0.5.
The rate is attempts divided by the 60-second window. Traffic impact is 0.4.

### 12.4 C2 beacon (`c2_beacon_v1`)

Signals:

- At least 5 packets
- IAT coefficient of variation below 0.2
- Periodicity score above 0.6
- Mean IAT at least 1 second (rejects sub-second bulk transfers)

Confidence:

```text
0.4 * cv_score + 0.4 * periodicity_score + 0.2 * min(1, packet_count / 20)
```

The detector requires confidence above 0.3. Non-bidirectional visibility
multiplies confidence by 0.85. Traffic impact is 0.7.

The synthetic C2 capture uses a fixed source port and no responses, so all
beacons share one flow and the IAT series stays clean.

This detector is intentionally evidence-gated, not delayed by the replay
engine: it cannot alert before packet five, and the supplied 30-second beacon
capture therefore first satisfies the gates after roughly 120 seconds of
capture time. C2 timing is currently calculated per 5-tuple. Beacons that
rotate source ports are split across flows and may take longer to classify or
not accumulate enough evidence; production deployment would aggregate by a
host/destination service identity.

### 12.5 DNS tunnel (`dns_tunnel_v1`)

Signals:

- At least 5 DNS queries
- Long-query ratio at least 0.3

Confidence:

```text
0.45 * long_query_ratio
+ 0.25 * min(1, mean_entropy / 5)
+ 0.20 * min(1, dns_queries / 50)
+ 0.10 * high_entropy_ratio
```

Traffic impact is 0.6. The detector explicitly notes that DNS payload content
is not inspected.

DNS statistics are also aggregated per 5-tuple. A resolver/client that rotates
its UDP source port splits queries across flows, so live DNS tunnelling can be
delayed or missed despite each individual query being visible. This is a known
aggregation limitation, not a WebSocket or replay timing failure.

### 12.6 DGA (`dga_v1`)

Requires at least 10 DNS queries. It detects either:

- Lexical DGA: long-query ratio above 0.5, response ratio below 0.3, and a
  lexical signal (entropy at least 3.2, at least 5 unique domains, or legacy
  callers with no lexical fields), or
- NXDOMAIN DGA: NXDOMAIN ratio at least 0.5, at least 5 unique domains, and
  mean entropy at least 3.2.

Confidence is the average of four components: long-query ratio, response
score, lexical score, and NXDOMAIN ratio. Traffic impact is 0.5.

The fallback for legacy callers was added so a feature dictionary containing
only aggregate counts does not silently suppress detection.

### 12.7 Encrypted anomaly (`encrypted_anomaly_v1`)

Requires a TLS handshake. Indicators:

| Indicator | Weight |
|---|---|
| Weak TLS version (SSLv3, TLS 1.0, TLS 1.1) | 0.30 |
| No SNI | 0.25 |
| IP address used as SNI | 0.30 |
| Repeated weak ClientHellos in one flow (at least 3) | 0.25 |
| Very regular timing (IAT CV < 0.1) | 0.15 |
| Short session (0 < duration < 2 s) | 0.10 |

An alert requires weak TLS and no SNI plus one stronger signal: IP-based SNI,
very regular timing, or repeated weak ClientHellos. A short session alone is
not sufficient. Confidence is the sum of weights capped at 1.0. Traffic impact
is 0.5. The alert lists the limitations "payload not decrypted",
"metadata-only analysis", and "encrypted content not inspected".

### 12.8 Exfiltration (`exfiltration_v1`)

Bidirectional branch:

- Outbound/inbound byte ratio above 5
- Total bytes above 1,000,000

Confidence combines ratio, volume, and duration. Traffic impact is 0.8.

Unidirectional S2D branch:

- S2D bytes above 2,000,000 (threshold multiplied by 2.0)

Confidence is deliberately conservative: 0.45 plus up to 0.35 based on volume.
The alert notes that the inbound baseline is unavailable and that content
cannot be confirmed.

---

## 13. Machine learning and anomaly detection

### 13.1 Training pipeline

`src/ml/train.py`:

1. Loads `data/processed/flows.parquet`.
2. Excludes non-feature columns:
   `flow_id`, `src_ip`, `dst_ip`, `tls_sni`, `label`, `source_pcap`,
   `visibility`, `_visibility_limited`, `first_seen`, `last_seen`,
   `src_ip_int`, `dst_ip_int`, `original_src_ip`, `original_src_port`,
   `original_dst_ip`, `original_dst_port`, `scan_source_ip` and
   `feature_schema_version`.
3. Replaces infinities, fills missing values with zero, and converts booleans
   and categorical strings to numeric values. The exact categorical mappings
   are stored inside the model artifact for matching runtime inference.
4. Label-encodes the ten flow-observable classes.
5. Splits data 70/15/15 train/validation/test, stratified and capture-separated
   when capture metadata is available.
6. Trains a Random Forest with 100 trees, max depth 10, balanced class weights.
7. Evaluates accuracy, macro precision/recall/F1, per-class report, confusion
   matrix, and cross-validation.
8. Saves a versioned joblib model, metrics JSON, and model card JSON.

Outputs use UTC timestamps such as `threat_classifier_20261209_172712.joblib`.

### 13.2 Current model results

Dataset: 10,000 rows, 114 columns, generated by
`scripts/generate_synthetic_dataset.py` through the production flow and feature
pipeline. The model excludes identifiers, timestamps and label metadata, leaving
97 behavioural features.

| Metric | Value |
|---|---|
| Accuracy | 0.9463 |
| Macro precision | 0.9644 |
| Macro recall | 0.9455 |
| Macro F1 | 0.9408 |
| CV macro F1 mean | 0.9501 (5 folds) |
| CV macro F1 std | 0.0460 |
| Training samples | 3,330 |
| Validation samples | 3,320 |
| Test samples | 3,350 |
| Split strategy | capture-separated stratified group |

Class distribution:

| Class | Rows |
|---|---:|
| BENIGN | 1,000 |
| DDOS | 1,000 |
| PORT_SCAN | 1,000 |
| C2_BEACON | 1,000 |
| DGA | 1,000 |
| DNS_TUNNEL | 1,000 |
| ENCRYPTED_ANOMALY | 1,000 |
| EXFILTRATION | 1,000 |
| HOST_DISCOVERY | 1,000 |
| LATERAL_MOVEMENT | 1,000 |

Benign traffic includes deliberate hard negatives: inventory ICMP sweeps,
admin/backup SMB fan-out, bulk uploads, long CDN DNS labels, and legacy TLS.
The model therefore confuses legitimate inventory traffic with host discovery,
which yields a realistic **0.9463 accuracy / 0.9408 macro F1** instead of a
perfect score. ARP spoofing and IP spoofing have no flow representation and
remain Layer 2 rule detectors. The bundled 5,405-flow PCAP holdout still scores
1.0 because it contains no hard-negative captures; treat it as a scenario
sanity check only.

### 13.3 Dataset v2 (CIC rebuild)

`data/processed/ml_v2/` now contains a reproducible rebuild from the local
CICIDS2017 and CSE-CIC-IDS2018 sources. It reads 18,546,812 rows, removes
2,621,636 exact duplicate vectors and 3,757,274 conflicting-label vectors,
and retains 11,918,505 model rows. The train, validation and natural test
partitions have disjoint capture groups; a balanced test set is derived only
from the untouched natural test set.

Only classes with at least 1,000 rows and three independent capture groups are
included: `BENIGN`, `DDOS`, `DOS_OR_DDOS`, `WEB_ATTACK`, and `INFILTRATION`.
Botnet, credential brute force, port scan and Heartbleed stay in the exclusion
audit because they do not meet those capture-group requirements. C2 beacon,
DNS tunnel, DGA, exfiltration and encrypted anomaly are never fabricated from
generic CIC labels.

The complete provenance, label mapping, leakage audit and acceptance checks
are in `data/processed/ml_v2/dataset_report.md`. Eight active/idle features
require live-extractor additions; the current candidate uses the 28 remaining
live-compatible features.

### 13.4 Model-v2 candidate evaluation (not promoted)

`models/threat_classifier_v2_candidate_20261116_155103.joblib` was trained as
a candidate using HistGradientBoosting and a bounded stratified sample of
340,327 training rows. It was evaluated only after fitting against the
capture-group-held-out partitions; neither test set was used for training or
hyperparameter selection.

| Evaluation split | Rows | Accuracy | Macro F1 |
|---|---:|---:|---:|
| Validation | 1,754,611 | 0.7154 | 0.1699 |
| Natural test | 1,999,491 | 0.6369 | 0.2176 |
| Balanced test | 2,080 | 0.3538 | 0.2865 |

The model is intentionally **not promoted** to
`models/threat_classifier_latest.joblib` and is not used by the dashboard.
The balanced result shows that it does not generalise reliably across held-out
captures, especially for `DDOS` and `DOS_OR_DDOS`; presenting a high
natural-test accuracy alone would be misleading because benign traffic is the
majority class. Candidate metrics and confusion matrices are stored in
`models/metrics_v2_candidate_20261116_155103.json`.

The next ML work is data/feature work, not a dashboard swap: add independent
captures for the excluded classes, align CICFlowMeter and UniShield flow
semantics, add the active/idle extractor features, then retrain and compare
against this baseline.

### 13.5 Runtime status

Runtime detection uses the twelve rule detectors. Separately, the backend
loads `threat_classifier_latest.joblib` after a flow closes, rebuilds its
numeric feature vector in the saved order, runs `predict` and `predict_proba`,
and persists the predicted class, confidence, model version, and any error on
that flow. The dashboard's **ML Classifier Evidence** panel shows these
results. This is intentionally *shadow evaluation*: ML output never emits an
`AlertCandidate` and cannot alter a detector alert.

The Isolation Forest detector in `src/detectors/anomaly.py` is also not wired.
It can be fitted on benign features and produces anomaly scores, but no
training script or pipeline hook currently uses it.

### 13.6 Legacy synthetic dataset preparation

`scripts/prepare_dataset.py`:

- Iterates over `data/raw_pcaps/*/*.pcap`.
- Maps filename to ground-truth label.
- Streams packets with Scapy `PcapReader`.
- Builds flows with configured timeouts and window sizes.
- Extracts features using the capture's final event timestamp.
- Drops metadata columns for the ML dataset.
- Converts booleans and objects to numeric.
- Replaces infinities with nulls.
- Writes `flows.parquet` and `flows_full.parquet`.

Regeneration commands:

```powershell
python scripts/generate_pcaps.py
python scripts/prepare_dataset.py
python -m src.ml.train data/processed/flows.parquet
$model = Get-ChildItem models\threat_classifier_*.joblib |
  Sort-Object LastWriteTime -Descending | Select-Object -First 1
Copy-Item $model.FullName models\threat_classifier_latest.joblib -Force
```

---

## 14. Correlation, deduplication, and alerts

### 14.1 Deduplication

`DeduplicationManager` uses the key:

```text
threat_class : source_ip : destination_ip : detector
```

If the same key appears again within the cooldown window, the alert is
suppressed. The cooldown is read from `thresholds.yaml` (10 seconds in the
current configuration).

The comparison uses the event timestamp when available. This prevents a
high-speed replay from collapsing an entire capture into one wall-clock
cooldown window.

### 14.2 Incidents

`CorrelationEngine` assigns each accepted alert to an incident:

- It searches incidents within the correlation window (default 300 seconds).
- If the alert's source IP is already in that incident, it joins it.
- Otherwise, a new incident is created.

Incident IDs are `INC-000001`, `INC-000002`, and so on.

### 14.3 Alert lifecycle

`AlertManager.process_candidate`:

1. Runs correlation/deduplication.
2. Creates a frozen `AlertEvent`.
3. Appends it to the in-memory list.
4. Logs it.
5. Calls every registered callback; callback errors are logged and ignored.

The backend registers a callback that persists to SQLite and broadcasts over
WebSocket.

`AlertManager.reset()` clears the in-memory alerts and correlation state. The
API clear route also deletes persisted alert history. Alert IDs are UUID-derived,
so they remain collision-resistant across resets and backend restarts.

### 14.4 Alert fields

| Field | Description |
|---|---|
| `alert_id` | Unique alert ID |
| `timestamp` | Event time in epoch seconds |
| `flow_id` | Related flow |
| `source_ip`, `destination_ip` | Endpoints |
| `source_port`, `destination_port` | Ports |
| `protocol` | Transport protocol |
| `threat_class` | Threat category |
| `severity` | LOW, MEDIUM, HIGH, CRITICAL |
| `confidence` | 0.0-1.0 |
| `detector` | Detector name |
| `evidence` | Supporting measurements |
| `incident_id` | Correlated incident |
| `visibility` | Flow visibility |
| `payload_inspected` | Always false |
| `limitations` | Known analysis limits |
| `occurrence_count` | Incident occurrence count |

---

## 15. Backend API

The backend is a FastAPI application in `src/backend/app.py`. It uses a single
global run state, one shared `AlertManager`, one `Repository`, and one
WebSocket client list.

### 15.1 Run state

```text
mode:   IDLE | REPLAY | LIVE
status: STOPPED | STARTED | RUNNING | COMPLETED | ERROR
```

Only one replay or live capture can run at a time. Starting a second one
returns HTTP 409.

### 15.2 REST endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness, version, mode, feed status |
| GET | `/status` | Full state, alert stats, traffic, capture info |
| GET | `/alerts` | Paginated alerts with optional class/severity filters |
| POST | `/alerts/clear` | Clear current and persisted alert history plus correlation state |
| POST | `/activity/clear` | Clear alert history, completed-flow history, and the live packet buffer |
| GET | `/alerts/{alert_id}` | One alert or 404 |
| GET | `/traffic/summary` | Packet/flow counters |
| GET | `/metrics` | Alerts, traffic, feed state |
| GET | `/scenarios` | Nine built-in demo scenarios |
| GET | `/capture/interfaces` | Wireshark/Scapy interface list |
| GET | `/capture/status` | Feed, capture, and traffic state |
| POST | `/capture/start` | Start live capture |
| POST | `/capture/stop` | Stop live capture |
| POST | `/replay/start` | Start PCAP replay |
| POST | `/replay/stop` | Stop PCAP replay |
| WS | `/ws/alerts` | Push new alerts |

### 15.3 Request bodies

Live start:

```json
{
  "interface": "Wi-Fi",
  "bpf_filter": "tcp or udp",
  "prefer_wireshark": true
}
```

Or follow a file:

```json
{
  "pcap_file": "C:\\captures\\live.pcap"
}
```

Replay start:

```json
{
  "pcap": "c2/c2_beacon.pcap",
  "speed": 20
}
```

Replay paths are resolved inside either `data/raw_pcaps` (built-in scenarios)
or `data/imports` (files accepted by `POST /replay/upload`). A path traversal
attempt returns HTTP 400. The upload route accepts bounded classic `.pcap`
files only, generates its own stored filename, and rejects `.pcapng`. Replay
speed is clamped to 0.1-1000.

### 15.4 Replay task

`_run_replay`:

- Creates a `DetectionPipeline` using the shared `AlertManager`.
- Streams events from `ReplayEngine`.
- Checks the stop flag before each event.
- Updates capture stats every 50 packets.
- Calls `finalize()` at the end.
- Sets `COMPLETED`, `STOPPED`, or `ERROR`.

### 15.5 Live task

`_run_live`:

- Creates a pipeline and starts the `LiveCaptureEngine`.
- Runs a one-second ticker that flushes idle flows and refreshes counters.
- Streams events until the engine ends or the status is `STOPPED`.
- Finalises flows and records engine errors.
- Cancels the ticker and stops the engine in `finally`.

### 15.6 Persistence and WebSocket

Every accepted alert is written to SQLite by `Repository.save_alert` and then
broadcast as:

```json
{
  "type": "ALERT",
  "alert": { "...": "AlertEvent fields" }
}
```

A client can send `ping` and receives `{"type": "PONG"}`. Dead WebSocket
clients are removed on send failure.

During live capture the backend also batches compact packet-metadata messages
as `{"type":"PACKETS","packets":[...]}` every 100 ms (up to 100 packets per
batch). This keeps the dashboard's activity log visually immediate without
creating one WebSocket task per packet.

Completed flows are also persisted and are available through `GET /flows`.
Alert history survives a backend restart: `GET /alerts` merges current alerts
with persisted rows, while `/status` reports persistent alert totals.
Flow history is ordered by the time UniShield recorded the flow rather than its
PCAP timestamp, so a newly replayed historical capture appears immediately in
the dashboard ahead of older live-capture records.
Each closed flow also retains its rule verdict: `THREAT` if a rule detector
raised an alert for that flow, otherwise `NORMAL`. This makes ordinary traffic
visible without counting it as a security alert.

### 15.7 CORS

Allowed origins include `localhost` and `127.0.0.1` on ports 5173 and 3000.

---

## 16. Dashboard

The dashboard is a React 19 + TypeScript + Vite application under `dashboard/`.
It defaults to `http://127.0.0.1:8000`; set `VITE_API_BASE` when the backend is
served elsewhere.

- `http://127.0.0.1:8000`
- `ws://127.0.0.1:8000/ws/alerts`

### 16.1 Components

| Component | Role |
|---|---|
| `App.tsx` | State, polling, WebSocket, replay/live handlers, theme |
| `StatusBar.tsx` | Total/critical/high alerts, packets, flows, threat types, run state |
| `LiveCapture.tsx` | Interface selection, BPF filter, PCAP file tail, engine status |
| `ReplayControls.tsx` | Scenario selection, start/stop replay, PCAP drag-and-drop |
| `AlertList.tsx` | Newest-first detection and traffic log; includes closed NORMAL flows |
| `AlertDetail.tsx` | Full evidence, visibility, limitations, confidence |
| `ThreatDistribution.tsx` | Threat-class distribution chart |
| `ConfidenceBar.tsx` | Confidence visualisation |
| `ThreatBadge.tsx` | Threat-class badge |
| `EngineStatus.tsx` | Rule-engine and trained-classifier artifact status |
| `FlowMonitor.tsx` | Latest closed flows persisted by the backend |
| `MlPredictions.tsx` | Per-flow Random Forest class/confidence in shadow mode |

### 16.2 Workspace navigation

The UI is separated into three focused workspaces rather than a single long
screen:

- **Live Monitor**: live capture controls and the newest-first traffic/detection
  log.
- **Replay Lab**: scenario/imported PCAP replay controls and threat
  distribution.
- **Flow Intelligence**: rule-engine health, completed-flow inventory, a
  model-performance scorecard with real holdout/CV metrics and corpus counts,
  and separate Random Forest evidence.

Both Replay Lab and Live Monitor keep their **Stop** control visible at all
times. It is enabled only for the active capture mode, so a short replay that
finishes between status refreshes does not make the control appear to vanish.

### 16.3 Data flow

- On mount: fetch alerts, status, scenarios, interfaces, and recent flows
  including their persisted ML prediction fields.
- Open the WebSocket, prepend new alerts, and prepend batched live packet
  observations within about 100 ms.
- Poll `/status` every 1000 ms for stats, mode, traffic, and capture info.
- Replay start sends `speed = 20`.
- Live start sends interface or PCAP file plus optional BPF filter.
- **Clear Threat Alerts** calls `/alerts/clear`; **Clear Log** calls
  `/activity/clear` and clears alerts, completed-flow history, and the current
  browser packet feed.
- The Live Monitor traffic log merges detector alerts with closed flows labelled
  `NORMAL`; normal rows never affect threat counters and remain visible when
  threat alerts are cleared.

### 16.4 Dashboard limitations

- The PCAP drag-and-drop zone uploads a bounded classic `.pcap` file to
  `data/imports/`, selects its generated import ID, and replays it through the
  normal pipeline. `.pcapng` is rejected by the import endpoint.
- Set `VITE_API_BASE` to use a backend address other than the local default.
- There is no authentication; intended for local demo use.

### 16.5 Build

```powershell
cd dashboard
npm install
npm run build
```

---

## 17. CLI

The CLI is `src/cli.py`, exposed as `unishield` after `pip install -e .`.

### 17.1 Replay

```powershell
python -m src.cli replay --pcap data/raw_pcaps/c2/c2_beacon.pcap --speed 20
python -m src.cli replay --pcap data/raw_pcaps/ddos/syn_flood.pcap --speed 50 --verbose
```

Prints each alert as it is produced, then replay statistics, flow count, and
alert count.

### 17.2 Live

```powershell
python -m src.cli live --interface "Wi-Fi" --filter "tcp or udp"
python -m src.cli live --pcap-file "C:\captures\live.pcap"
```

The live command prints one status line per second and a final summary.

### 17.3 Module entry points

```powershell
python -m src.ml.train data/processed/flows.parquet
python scripts/prepare_dataset.py
python scripts/generate_pcaps.py
```

---

## 18. Configuration

### 18.1 `config/app.yaml`

| Section | Key settings |
|---|---|
| `app` | Name, version, description |
| `server` | Host `127.0.0.1`, port `8000`, CORS origins |
| `database` | SQLite URL `sqlite:///./unishield.db` |
| `replay` | Default speed 10, max speed 1000 |
| `live_capture` | Default filter, queue 20,000, poll 0.1 s, pcap dir `data/live`, prefer Wireshark |
| `logging` | Level and format |
| `security` | Max PCAP 500 MB, max parse 65,535 bytes, raw socket disabled |

### 18.2 `config/thresholds.yaml`

| Section | Values |
|---|---|
| `flow` | Idle 60 s, max duration 3,600 s, max flows 1,000,000 |
| `windows` | 1, 5, 30, 60 seconds |
| `syn_flood` | 500 pps, SYN/ACK max 0.1, 5 sources, 5 s window |
| `udp_flood` | 300 pps, 1,000,000 B/s, 5 sources, 5 s window |
| `port_scan` | 25 ports, 10 hosts, 50 attempts, 60 s window |
| `c2_beacon` | 5 connections, CV 0.2, periodicity 0.6, 300 s window |
| `dns_tunnel` | Query length 50, entropy 3.5, 5 qps, long ratio 0.3, 5 queries |
| `dga` | Entropy 3.2, length 12, n-gram -5.0, 5 NXDOMAINs, 10 queries |
| `encrypted_anomaly` | Cipher 0.8, timing 2.0, destination rarity 0.9 |
| `exfiltration` | Ratio 5.0, 1 MB, unidirectional multiplier 2.0, z-score 3.0, rarity 0.9, 30 min baseline |
| `severity` | 0-24 LOW, 25-49 MEDIUM, 50-74 HIGH, 75-100 CRITICAL; weights |
| `dedup` | 10 s cooldown, max 1,000 occurrences |
| `alert` | 20 evidence items, `ALR` prefix, counter start 1 |

Not every configured value is consumed by the current detectors. See section
27.

### 18.3 `config/models.yaml`

| Model | Version | Path |
|---|---|---|
| Threat classifier | 2.0 | `models/threat_classifier_latest.joblib` |
| Anomaly detector | 1.0 | `models/anomaly_detector_v1.joblib` (not wired) |
| DNS n-gram model | 1.0 | `models/dns_ngram_v1.joblib` (not wired) |

### 18.4 Environment variables

| Variable | Effect |
|---|---|
| `UNISHIELD_DB_URL` | Override database URL |
| `UNISHIELD_HOST` | Override backend host |
| `UNISHIELD_PORT` | Override backend port |
| `UNISHIELD_LOG_LEVEL` | Override logging level |
| `UNISHIELD_REPLAY_DEFAULT_SPEED` | Override default replay speed |
| `UNISHIELD_DUMPCAP` | Explicit path to `dumpcap.exe` or `tshark.exe` |

Configuration is cached with `lru_cache`. Tests call `reset_config_cache()` when
they need to reload.

---

## 19. Data and scenarios

All PCAPs are synthetic and generated by `scripts/generate_pcaps.py` using
Scapy. Each capture has known ground truth.

| File | Packets | Scenario | Label |
|---|---:|---|---|
| `benign/normal_web.pcap` | 100 | 50 HTTP-like request/response pairs from 10 clients | BENIGN |
| `benign/normal_dns.pcap` | 100 | 50 DNS query/response pairs for common domains | BENIGN |
| `benign/mixed_benign.pcap` | 100 | Mixed web, DNS, and keepalive traffic | BENIGN |
| `ddos/syn_flood.pcap` | 3,000 | 600 SYN packets/s for 5 s from random sources | DDOS |
| `ddos/udp_flood.pcap` | 2,000 | 400 UDP packets/s for 5 s with payload | DDOS |
| `scanning/port_scan_fast.pcap` | 200 | 100 sequential ports, 10 ms apart, with RST responses | PORT_SCAN |
| `scanning/port_scan_slow.pcap` | 50 | 50 sequential ports, 1 s apart | PORT_SCAN |
| `c2/c2_beacon.pcap` | 20 | 20 beacons, 30 s interval, fixed source port | C2_BEACON |
| `dns_tunneling/dns_tunnel.pcap` | 100 | 50 long high-entropy TXT queries, fixed source port | DNS_TUNNEL |
| `dga/dga.pcap` | 60 | 50 random hash-like domains, 20% NXDOMAIN | DGA |
| `encrypted_anomaly/encrypted_anomaly.pcap` | 45 | 15 TLS 1.0 ClientHellos with no SNI | ENCRYPTED_ANOMALY |
| `exfiltration/large_upload.pcap` | 1,060 | 50 normal pairs, then 800 large outbound packets plus ACKs | EXFILTRATION |

There is also `data/raw_pcaps/test_small.pcap`, used for lightweight parser and
replay tests. It is not part of the dataset because it is at the root rather
than inside a category directory.

### 19.1 Expected detections

Latest smoke test (`python scripts/smoke_test.py`):

```text
Benign Web                0 alerts
Benign DNS                0 alerts
Benign Mixed              0 alerts
SYN Flood             3,000 alerts  DDOS
UDP Flood             2,000 alerts  DDOS
Port Scan               100 alerts  PORT_SCAN
Port Scan Slow           50 alerts  PORT_SCAN
C2 Beacon                 1 alert   C2_BEACON
DNS Tunnel                1 alert   DNS_TUNNEL
DGA                       2 alerts  DGA + DNS_TUNNEL
Encrypted Anomaly         1 alert   ENCRYPTED_ANOMALY
Exfiltration              1 alert   EXFILTRATION
```

DGA also triggers DNS tunnel because the generated domains are long and
high-entropy. This is realistic overlap, not a test failure.

The backend may report different alert counts than the smoke test because it
detects continuously, applies deduplication, and may split or merge flows
depending on timing.

---

## 20. Dataset and model

### 20.1 Dataset

`data/processed/flows.parquet`:

- 10,000 rows, 1,000 per class, 10 flow-observable classes
- 114 columns
- 97 model features plus labels, capture metadata, visibility flags and
  excluded identifiers/timestamps
- Model input excludes `flow_id`, IP and SNI strings, timestamps,
  `source_pcap`, `visibility`, `_visibility_limited`, `src_ip_int`,
  `dst_ip_int`, `original_src_ip`, `original_src_port`, `original_dst_ip`,
  `original_dst_port`, `scan_source_ip` and `feature_schema_version`

`data/processed/flows_legacy_5405.parquet` preserves the previous imbalanced
corpus, and `data/processed/flows_full.parquet` keeps legacy metadata for
inspection.

### 20.2 Model artifacts

For each training run:

- `models/threat_classifier_<timestamp>.joblib`
- `models/metrics_<timestamp>.json`
- `models/model_card_<timestamp>.json`
- `models/threat_classifier_latest.joblib` (manual copy of the chosen version)

The joblib payload contains the fitted model, label encoder, feature names,
categorical feature mappings, schema version, metrics, version, and model type.

### 20.3 Metrics interpretation

The hardened corpus reaches **0.9463 accuracy** and **0.9408 macro F1** on a
capture-separated test split. The remaining errors are concentrated in benign
inventory-versus-host-discovery confusion, which is realistic when raw IPs are
excluded from features. The bundled 5,405-flow PCAP holdout still scores 1.0
because it lacks those hard-negative captures. This is a reproducible synthetic
benchmark, not a real-world guarantee. The correct statement is:

> The model separates ten flow-observable synthetic classes with 94.6% accuracy
> and 94.1% macro F1, while benign inventory traffic remains confusable with
> host discovery. ARP/IP spoofing stay in Layer 2 rules. Rule detectors remain
> the production alert path, and the classifier is shadow evidence until it is
> validated on independent real-world traffic.

### 20.4 Training caveats

- Synthetic scenario data with hard negatives only; metrics are not a
  real-world guarantee.
- The 10-class flow corpus excludes Layer 2-only ARP/IP spoofing; those remain
  deterministic rule detectors. Dataset-v2 labels (`BRUTE_FORCE`,
  `WEB_ATTACK`, `BOTNET`, `INFILTRATION`) are outside this flow corpus.
- Benign inventory, admin, backup and legacy-TLS traffic can resemble attacks;
  deploy with environment-specific allowlists.
- Thresholds are environment-independent defaults.
- The classifier is evaluated after a flow closes, but it is deliberately not
  allowed to influence runtime alert decisions.
- Feature schema version is stored in the model and in each feature vector.

---

## 21. Storage

SQLite database: `unishield.db` at the project root by default.

### 21.1 Tables

`flows`:

- id, flow_id, first_seen, last_seen
- src_ip, dst_ip, src_port, dst_port, protocol
- packet_count, byte_count, visibility, label

`alerts`:

- id, alert_id, timestamp, flow_id
- source/destination IP and port, protocol
- threat_class, severity, confidence, detector
- evidence_json, incident_id, visibility
- payload_inspected, created_at

`scenarios`:

- scenario_id, name, label, source_file

`model_runs`:

- model_version, run_time, training_dataset, metrics_json

`Repository` creates tables and query indexes on construction. Alerts and
closed flows are written asynchronously through a single persistence worker.
The API retrieves persisted alerts after restart and provides completed-flow
history at `GET /flows`.

---

## 22. Scripts

| Script | Purpose |
|---|---|
| `scripts/generate_pcaps.py` | Generate all 12 synthetic scenario PCAPs |
| `scripts/prepare_dataset.py` | Build labeled feature parquet from PCAPs |
| `scripts/validate_dataset.py` | Check missing values, duplicates, infinities, leakage, labels |
| `scripts/benchmark.py` | Measure throughput, stage timing, and memory |
| `scripts/smoke_test.py` | Replay every PCAP and compare detections to expectations |
| `scripts/diagnose.py` | Dump per-flow features and alerts for selected scenarios |
| `scripts/demo_acceptance.py` | Check PCAPs, run detection acceptance, run pytest |

### 22.1 Demo acceptance

```powershell
python scripts/demo_acceptance.py
```

It checks that all scenario PCAPs exist, runs the detection pipeline on each
scenario, compares detected threat classes to expectations, and runs the full
test suite. Exit code 0 means all checks passed.

### 22.2 Benchmark

```powershell
python scripts/benchmark.py
```

Reports packets, flows, alerts, total time, parse time, detect time,
throughput, and peak memory per PCAP, plus a summary.

### 22.3 Dataset validation

```powershell
python scripts/validate_dataset.py data/processed/flows.parquet
```

Checks expected missing values, class distribution, duplicate rows, infinite
values, negative durations, invalid ports, feature leakage, and label presence.

---

## 23. Tests

Run:

```powershell
python -m pytest -q
```

Latest result: **166 tests passed**: 154 unit tests plus all 12
detector-acceptance scenarios. The dashboard lint and production build pass.

| File | Tests | Coverage |
|---|---:|---|
| `tests/unit/test_parser.py` | 23 | Packet schema, TCP flags, DNS, TLS, no payload storage |
| `tests/unit/test_flow.py` | 25 | Flow stats, visibility, keys, timeouts, windows |
| `tests/unit/test_features.py` | 31 | Basic, timing, DNS, TLS, scan, windowed features |
| `tests/unit/test_detectors.py` | 21 | All rule detectors, severity, correlation |
| `tests/unit/test_replay.py` | 7 | Streaming, timing, stop, speed, empty/missing PCAP |
| `tests/unit/test_live.py` | 7 | Interface listing, PCAP tail, growing file, pcapng rejection, command format |
| `tests/unit/test_pipeline.py` | 3 | Detector construction, traffic summary, C2 replay |
| `tests/unit/test_ml_pipeline.py` | 3 | Dataset loading and training smoke test |
| `tests/unit/test_backend.py` | 13 | Health, status, alerts, clear, 404, scenarios, replay, live start/stop |
| `tests/integration/test_detector_acceptance.py` | 12 | All benign and malicious scenarios end to end |

Warnings are expected:

- Scapy DNS deprecation warnings from synthetic packet construction.
- scikit-learn warning that a class has one sample.

Live Npcap sniffing is not tested locally because Wireshark/Npcap is not
installed. The growing-PCAP tail path is tested instead.

---

## 24. Demo runbook

### 24.1 Before the demo

```powershell
# 1. Verify tests
python -m pytest -q

# 2. Build the dashboard once
cd dashboard
npm install
npm run build
cd ..

# 3. Start the backend
python -m uvicorn src.backend.app:app --host 127.0.0.1 --port 8000

# 4. In a second terminal, start the dashboard
cd dashboard
npm run dev
```

Open <http://localhost:5173>.

### 24.2 Replay demo (works without Wireshark)

1. In the Replay panel select `C2 Beaconing`.
2. Press Start. The UI sends speed 20.
3. Alerts stream over WebSocket; counters update every second.
4. Click an alert to show evidence, visibility, confidence, and limitations.
5. Press Stop if needed, then Clear before the next scenario.

CLI alternative:

```powershell
python -m src.cli replay --pcap data/raw_pcaps/c2/c2_beacon.pcap --speed 20
```

Other good scenarios: `Data Exfiltration`, `Port Scan`, `DNS Tunnelling`,
`Encrypted Anomaly`, `SYN Flood`.

### 24.3 Live demo with Wireshark

1. Install Wireshark/Npcap.
2. Start the backend and dashboard.
3. Refresh the Live Capture panel. It should show `Wireshark engine:
   dumpcap.exe`.
4. Select the active interface, for example `Wi-Fi`.
5. Optionally enter a BPF filter such as `tcp or udp`.
6. Press Start live analysis.
7. Generate traffic (open a website, run `ping`, or `curl`).
8. Watch packets, flows, and detections update.
9. Press Stop capture.

CLI alternative:

```powershell
python -m src.cli live --interface "Wi-Fi" --filter "tcp or udp"
```

### 24.4 Live demo without Npcap: PCAP tail

If Wireshark is writing a classic PCAP:

```powershell
python -m src.cli live --pcap-file "C:\captures\live.pcap"
```

Or capture with dumpcap and follow the file:

```powershell
& "C:\Program Files\Wireshark\dumpcap.exe" -i "Wi-Fi" -w "C:\captures\live.pcap" -f "tcp or udp" -P
python -m src.cli live --pcap-file "C:\captures\live.pcap"
```

`-P` forces classic pcap. Without it, dumpcap may write pcapng, which the tail
reader rejects.

### 24.5 Demo reset

```powershell
curl -X POST http://127.0.0.1:8000/alerts/clear
```

Or use the Clear button in the dashboard.

---

## 25. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Dashboard shows no data | Backend not running or wrong port | Start uvicorn on 8000; check `GET /health` |
| `Wireshark not detected` | Wireshark/Npcap not installed | Install Wireshark; refresh; set `UNISHIELD_DUMPCAP` |
| No interfaces listed | Npcap permission or filter | Run as Administrator once; check Npcap install |
| Live capture starts but no packets | Wrong interface, BPF filter, or no traffic | Select active interface; clear filter; generate traffic |
| `This is a pcapng file` | Tail reader requires classic pcap | Save/convert with `editcap -F pcap`; use dumpcap `-P` |
| `Unknown PCAP` on replay | Not a known scenario or uploaded import | Use a listed scenario or upload a classic `.pcap` in the Replay panel |
| No alerts after replay | Alerts already cleared or scenario benign | Check `/metrics`; choose a malicious scenario; clear before run |
| Port already in use | Another backend process | Stop it or use `UNISHIELD_PORT` |
| Tests fail on a clean machine | Missing dev dependencies | `pip install -e ".[dev]"` |
| sklearn rare-class warning | Five classes have one sample | Expected; not a test failure |
| Scapy DNS deprecation warnings | Scapy 2.7 API change | Expected; does not affect results |
| Model metrics look low | Macro averages include one-sample classes | Report accuracy and common-class results separately |

---

## 26. Security and privacy

- No packet injection, blocking, or active response.
- No raw socket usage in the default configuration.
- No payload storage or logging.
- TLS payloads are never decrypted; only visible handshake metadata is used.
- DNS query names are retained for lexical analysis, but no DNS payload content
  is reconstructed beyond query metadata.
- Replay paths are constrained to `data/raw_pcaps` or `data/imports`; imported
  files receive generated names and path traversal is rejected.
- PCAP size and packet parse size are bounded by configuration.
- The API has no authentication and binds to localhost by default. Do not
  expose it to an untrusted network without adding authentication and TLS.
- SQLite is local and unencrypted.

---

## 27. Known limitations and gaps

### Runtime

- **ML classifier is shadow-only.** It produces and persists per-flow evidence,
  but `DetectionPipeline` intentionally does not use it to create alerts.
- **Anomaly detector is not wired.** `AnomalyDetector` can be fitted manually,
  but no training or pipeline hook uses it.
- **Severity helper is unused.** `src/alerts/severity.py` implements weighted
  severity, but detectors use `BaseDetector._compute_severity`.
- **Some configuration values are unused.** Examples include C2 window seconds,
  encrypted-anomaly thresholds, exfiltration z-score/rarity/baseline settings,
  DGA n-gram/length settings, and several DNS-tunnel thresholds.
- **No authentication or TLS** on the API.
- **One capture at a time.** The backend uses a single global state.
- **Correlation is simple.** It groups by source IP within a time window; it
  does not model kill chains or multi-stage campaigns.

### Data and detection

- Synthetic PCAPs only.
- Five classes have one sample each, so macro metrics are not meaningful.
- Thresholds are defaults, not tuned per environment.
- Unidirectional captures reduce confidence for flood and exfiltration
  detection.
- TLS analysis is metadata-only; encrypted payload anomalies cannot be
  inspected.
- The DGA capture also triggers DNS tunnel detection; this overlap is expected.
- The exfiltration unidirectional branch is deliberately conservative and may
  miss smaller transfers.
- C2 and DNS evidence is maintained per 5-tuple. Source-port rotation can
  fragment C2 beacons or DNS queries and delay/miss the threshold; the current
  synthetic scenarios use a fixed source port.

### Live capture

- PCAP tailing supports classic `.pcap`, not `.pcapng`.
- Wireshark/Npcap is required for direct live capture; it is not installed on
  the current development machine, so only the PCAP-tail path is locally
  verified.
- Scapy sniffing depends on Npcap/libpcap permissions.
- Capture queues drop the oldest event when full.

### Operational

- SQLite is suitable for a demo, not high-volume production.
- Alert and flow writes are serialized off the packet-processing path; SQLite
  remains a local single-node database.
- No retention policy for `data/live/` captures.
- The repository contains many historical model artifacts; only
  `threat_classifier_latest.joblib` and `config/models.yaml` matter at runtime.

---

## 28. Glossary

| Term | Meaning |
|---|---|
| Flow | Packets sharing a normalised 5-tuple |
| S2D | Source-to-destination direction |
| D2S | Destination-to-source direction |
| Visibility | Whether one or both directions were observed |
| IAT | Inter-arrival time between packets |
| CV | Coefficient of variation (std / mean) |
| BPF | Berkeley Packet Filter capture expression |
| PCAP | Classic libpcap capture format |
| PCAPNG | Wireshark's newer capture format |
| DGA | Domain generation algorithm |
| C2 | Command and control |
| NXDOMAIN | DNS response indicating a non-existent domain |
| SNI | TLS Server Name Indication |
| Incident | A group of correlated alerts |
| Dedup | Suppression of repeated alerts within a cooldown |
| Alert candidate | Raw detector output before dedup and ID assignment |

---

## 29. Key file reference

| Concern | File |
|---|---|
| Shared pipeline | `src/pipeline.py` |
| Backend | `src/backend/app.py` |
| CLI | `src/cli.py` |
| Config loader | `src/config.py` |
| Packet schema/parser | `src/packets/schema.py`, `src/packets/parser.py` |
| Replay | `src/ingestion/replay.py` |
| Live capture | `src/ingestion/live.py` |
| Flow engine | `src/flows/flow.py`, `flow_manager.py`, `window.py` |
| Features | `src/features/*.py` |
| Detectors | `src/detectors/*.py` |
| Correlation | `src/correlation/incident_engine.py` |
| Alerts | `src/alerts/*.py` |
| ML training | `src/ml/train.py` |
| Storage | `src/storage/models.py`, `repository.py` |
| Dashboard | `dashboard/src/App.tsx`, `api/client.ts`, `components/*` |
| Config | `config/app.yaml`, `thresholds.yaml`, `models.yaml` |
| Scenario generation | `scripts/generate_pcaps.py` |
| Dataset | `scripts/prepare_dataset.py` |
| Tests | `tests/unit/*`, `tests/integration/*` |
| Demo docs | `README.md`, `IMPLEMENTED_FEATURES.md`, this file |

---

## 30. Verification log

Commands and results from the current working tree:

```text
python -m pytest -q
264 passed

python scripts/smoke_test.py
12 PASSED, 0 FAILED

python scripts/generate_synthetic_dataset.py
10,000 rows, 114 columns

python -m src.ml.train data/processed/flows.parquet
Model: threat_classifier_20261209_172712.joblib
Accuracy: 0.9463
Macro F1: 0.9408

python scripts/evaluate_on_real_pcaps.py
Rows: 5,405  Accuracy: 1.0000 (legacy scenario holdout; no hard negatives)

python -m compileall -q src scripts tests
OK

npm run build (dashboard)
TypeScript + Vite build succeeds
```

Live capture verification:

- PCAP-tail live mode was tested end to end with a running backend: 20 packets,
  1 flow, 16 C2 alerts, and a clean stop.
- API replay verification returned `C2_BEACON` at 0.61 confidence from the
  persisted shadow-classifier result while `/status` remained `rule_based` for
  alert decisions.
- Benign replay verification returned newest-first `NORMAL` flow entries before
  ML scoring completed; the ML result then resolved to `BENIGN` at 1.0
  confidence without increasing the alert total.
- Direct Wireshark/Npcap capture could not be tested on this machine because
  neither Wireshark nor Npcap is installed.
- The dumpcap command now forces classic pcap with `-P`; tshark uses
  `-F pcap`.

---

## 31. One-paragraph summary for a presentation

UniShield is a passive network threat-detection system for unidirectional
traffic. It ingests PCAPs or live Wireshark captures, reconstructs flows,
extracts 97 behavioural features, and runs twelve explainable detectors for
floods, scans, C2 beaconing, DNS tunnelling, DGA, encrypted anomalies, host
discovery, ARP/IP spoofing, lateral movement, and data exfiltration. Alerts are deduplicated by event time, correlated into incidents,
persisted to SQLite, and streamed to a React dashboard. The system never
injects packets or decrypts payloads. It includes a complete ML training
pipeline and a trained Random Forest. Rule detectors make alert decisions,
while the Random Forest independently scores every completed flow and displays
its class/confidence in a separate dashboard panel. The unit suite has passing
tests, detector-acceptance scenarios pass, and the dashboard lint/build pass.
The PCAP-tail live path is verified; direct Wireshark capture requires
Wireshark or dumpcap with Npcap on the demo machine.
