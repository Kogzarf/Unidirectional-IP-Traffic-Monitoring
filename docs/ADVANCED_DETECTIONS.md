# Advanced Network Detections

UniShield includes four detectors that extend the original flow-based threat
coverage:

| Detector | Threat class | Data source | L2 required |
| --- | --- | --- | --- |
| `host_discovery_v1` | `HOST_DISCOVERY` | Flow metadata plus ARP | Only for the ARP path |
| `arp_spoofing_v1` | `ARP_SPOOFING` | Ethernet/ARP | Yes |
| `ip_spoofing_v1` | `IP_SPOOFING` | Ethernet source MACs | Yes |
| `lateral_movement_v1` | `LATERAL_MOVEMENT` | Flow metadata | No |

All thresholds are configured in `config/thresholds.yaml`. Detectors are
registered by `src/pipeline.py`; the backend exposes detector metadata and
telemetry through `GET /status` under `detection.detector_details` and
`detection.telemetry`.

## Design Rules

- Alerts require observable evidence. An unfamiliar IP address or a single ARP
  discrepancy is not enough.
- A detector that lacks the required telemetry reports no conclusion instead of
  fabricating an alert. In particular, ARP spoofing needs ARP frames and IP
  spoofing needs Ethernet source MACs.
- Every alert carries `evidence`, `visibility`, `payload_inspected` (always
  `false`) and `limitations` fields.
- Detector-local cooldowns and the correlation engine suppress duplicate alerts;
  they do not increase confidence or severity by repetition.

## Host Discovery (`host_discovery_v1`)

Detects network sweeping using two independent paths.

**Flow path**

- One source creates short probe-like flows to many distinct destination hosts
  inside a window.
- A probe is an ICMP/ICMPv6 echo request flow or a TCP flow with at least one
  SYN and at most one ACK, no more than `max_packets_per_host` packets and no
  more than `max_bytes_per_host` bytes.
- Configured default: `unique_hosts_min: 15`, `window_seconds: 60`,
  `max_packets_per_host: 3`, `max_bytes_per_host: 1200`,
  `probe_ratio_min: 0.8`.

**ARP path**

- One sender MAC requests many distinct ARP targets inside a window.
- Configured default: `arp_unique_targets_min: 15`,
  `arp_window_seconds: 60`.
- Requires Ethernet/ARP visibility. Raw-IP and routed captures cannot expose
  this path.

Detection is response-independent: replies are never required to alert.
Evidence includes the evidence path, unique probe destinations or ARP targets,
probe/request counts, ratios, the configured threshold and sample destinations.
It also records:

- `assessment: suspected_discovery` — the alert never claims confirmed
  malicious intent.
- `response_independent: true` — missing replies do not suppress the alert.
- `answered_probe_destinations` / `answered_targets` — how many targets were
  observed responding.
- `target_state: unconfirmed` or `confirmed_responsive` — distinguishes an
  unanswered sweep from one where target replies were observed.

Limitations: fan-out suggests reconnaissance but does not prove intent; slow
sweeps may fall outside the window; legitimate inventory and monitoring
scanners must be allowlisted.

## ARP Spoofing (`arp_spoofing_v1`)

Detects conflicting ARP replies for the same IPv4 address. A baseline binding
must be observed before a different MAC repeatedly claims the same address.

- Configured default: `window_seconds: 60`, `binding_ttl_seconds: 600`,
  `min_conflicting_replies: 2`, `min_baseline_observations: 1`,
  `alert_cooldown_seconds: 60`.
- Ignores non-reply operations, unusable or non-unicast MACs, and allowlisted
  IPs/MACs.
- Requires Ethernet/ARP frames. The detector is marked `requires_l2=true`; when
  no ARP telemetry is seen, the pipeline reports
  `arp_visibility: unavailable_no_arp_telemetry` and the detector as
  `not evaluable without ARP frames`.

Evidence includes `claimed_ip`, `original_mac`, `offending_mac`,
`conflicting_replies`, `offending_mac_replies`, baseline observations,
gratuitous-reply count, window and binding TTL. Limitations: this is strong
local evidence of impersonation but does not prove a victim cache was poisoned;
VRRP/HSRP failover, proxy ARP, HA clusters and MAC virtualization can resemble
poisoning and should be allowlisted.

## IP Spoofing (`ip_spoofing_v1`)

Detects one local IPv4 address used by multiple Ethernet source MACs. The
detector tracks bindings for configured local CIDRs and alerts only when a
conflict is observed repeatedly.

- Configured default local CIDRs: `10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`.
- Configured default: `window_seconds: 60`, `binding_ttl_seconds: 300`,
  `min_distinct_macs: 2`, `min_observations: 4`,
  `min_conflict_span_seconds: 1.0`.
- `protected_bindings` can pin an expected MAC for a specific IP; a conflicting
  MAC raises confidence.
- Requires Ethernet source-MAC visibility. Raw-IP and routed captures are not
  evaluated; the pipeline reports
  `ethernet_visibility: unavailable_no_ethernet_telemetry` and the detector as
  `not evaluable without Ethernet source MACs`.

Evidence includes the claimed IP, observed source MACs, distinct MAC count,
observation count and span, configured thresholds, and the expected MAC when a
protected binding applies. Limitations: a MAC/IP conflict does not prove
packets were accepted downstream; HA failover, VRRP/HSRP, proxy ARP, MAC
virtualization and NAT can produce multiple MACs for one IP. Off-subnet
spoofing may not be visible at the monitoring point at all.

## Lateral Movement (`lateral_movement_v1`)

Detects internal fan-out to remote-administration service ports.

- Configured default service ports: `22, 135, 139, 445, 1433, 3306, 3389, 5432,
  5900, 5985, 5986`.
- Configured default: at least `unique_internal_hosts_min: 5` destinations,
  `min_successful_connections: 3`, `success_ratio_min: 0.6`, at most
  `max_distinct_service_ports: 3`, inside `window_seconds: 300`.
- "Successful" means the flow was bidirectional (a reverse packet was
  observed). It does not mean authentication or an application command
  succeeded.
- This is flow metadata only: credentials, authentication outcomes, commands,
  file access and application responses are not visible.

Evidence includes unique internal hosts, successful and total connections,
success ratio, service ports, window and threshold values, sample destinations,
and the explicit `success_signal: bidirectional flow observed (not
authentication)` marker. Limitations: unidirectional capture points cannot
confirm success and therefore do not produce this alert; administrative jump
hosts, vulnerability scanners and backup systems must be allowlisted.

## Telemetry and Status

`DetectionPipeline.telemetry_status()` reports:

| Field | Meaning |
| --- | --- |
| `arp_frames` / `ethernet_frames` | Frames observed with the required telemetry |
| `arp_visibility` | `available` or `unavailable_no_arp_telemetry` |
| `ethernet_visibility` | `available` or `unavailable_no_ethernet_telemetry` |
| `notes` | Per-detector evaluation status, including unavailable reasons |

`GET /status` exposes this information so an operator can distinguish "no
threat detected" from "not evaluable with this capture".

## Configuration Guidance

- Start with the shipped thresholds, then tune against a labelled capture from
  the deployment environment.
- Keep `allowlist_ips`, `allowlist_macs`, `allowlist_sources` and
  `allowlist_destinations` narrow. Do not allowlist an entire subnet unless it
  is a documented shared network device range.
- For IP spoofing, use `protected_bindings` for critical routers or servers
  whose MAC should not change.
- For lateral movement, list only approved administrative jump hosts and
  backup systems; the detector intentionally does not treat a single host as
  movement.
- Raising windows improves slow-sweep coverage at the cost of detection
  latency.

## Verification

Replay fixtures:

- `data/raw_pcaps/host_discovery/arp_sweep.pcap`
- `data/raw_pcaps/host_discovery/icmp_sweep.pcap`
- `data/raw_pcaps/arp_spoofing/arp_poisoning.pcap`
- `data/raw_pcaps/ip_spoofing/source_mac_conflict.pcap`
- `data/raw_pcaps/lateral_movement/smb_lateral.pcap`

Automated coverage:

- `tests/unit/test_advanced_detectors.py` — positive, benign, boundary,
  allowlist, missing-telemetry, cooldown and attribution cases.
- `tests/integration/test_detector_acceptance.py` — full pipeline replay for
  each fixture.
- `tests/unit/test_live.py` — pcap-tail ARP frames reach the Layer 2 detection
  path.
- `tests/unit/test_backend.py` — an ARP spoofing alert is broadcast over the
  WebSocket and persisted to SQLite.
- `tests/unit/test_pipeline.py` — detector registration, metadata and telemetry
  status.
- `tests/unit/test_repository.py` — persistence of every advanced threat class.
- `scripts/demo_acceptance.py` — all replay scenarios plus the full test suite.
