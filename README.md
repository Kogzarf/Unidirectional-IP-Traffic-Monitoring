# UniShield

Passive AI-based detection of cyber threats in unidirectional IP traffic.

UniShield analyses packet captures and live network traffic without transmitting
anything. It reconstructs flows, extracts behavioural features, runs rule-based
detectors, correlates incidents, and streams alerts to a React dashboard. The
trained Random Forest independently scores every completed flow in shadow mode;
its class and confidence appear in a separate dashboard panel, while only
rule-based detectors make alert decisions.

## Features

- Passive PCAP replay and live capture (Wireshark/Npcap engine or pcap tailing)
- Flow reconstruction with correct idle/max-duration eviction
- Detectors for SYN/UDP floods, port scans, C2 beaconing, DNS tunnelling, DGA,
  encrypted-traffic anomalies, data exfiltration, host discovery, ARP spoofing,
  IP spoofing and lateral movement
- Event-time deduplication and incident correlation
- FastAPI REST + WebSocket backend with persistent historical alerts
- React/TypeScript dashboard with separate Live Monitor, Replay Lab and Flow
  Intelligence workspaces; live packet/flow counters, capture health,
  detector/model status, model performance scorecard and alert filtering
- CLI for replay, live capture, diagnostics, benchmarking and acceptance checks

## Advanced network detections

Four additional rule detectors extend coverage beyond the flow-based classes.
Thresholds live in `config/thresholds.yaml`; `GET /status` exposes detector
metadata and live telemetry under `detection.detector_details` and
`detection.telemetry`.

| Detector | Evidence | Telemetry requirement | Key limitation |
| --- | --- | --- | --- |
| `host_discovery_v1` | Short ICMP echo/TCP SYN flows from one source to at least 15 distinct hosts, or ARP requests to at least 15 targets | Flow metadata for the ICMP/TCP path; Ethernet/ARP frames for the ARP path | Detection never requires replies; evidence marks `unconfirmed` or `confirmed_responsive`, and fan-out does not prove intent |
| `arp_spoofing_v1` | A conflicting ARP reply claims an IPv4 address already bound to another MAC | Ethernet/ARP frames; reports unavailable without L2 | Strong impersonation evidence, but does not prove a cache was poisoned |
| `ip_spoofing_v1` | One local source IPv4 observed with two or more Ethernet source MACs over multiple observations | Ethernet source MACs; reports unavailable on raw-IP/routed captures | Unfamiliar source addresses alone never alert; HA/failover can resemble spoofing |
| `lateral_movement_v1` | One internal source reaches at least 5 internal hosts on a few administration service ports with at least 3 bidirectional flows | Flow metadata only | Bidirectional traffic is a success proxy; authentication and command execution are not observable |

Allowlist legitimate inventory scanners, monitoring systems, VRRP/HSRP or
proxy-ARP addresses, MAC virtualization/failover pairs, and administrative jump
hosts before tuning thresholds. Alerts are evidence for analyst review, not
proof of compromise.

Scenario PCAPs for all four detections are available in Replay Lab and can be
validated with:

```powershell
python scripts/demo_acceptance.py
```

## ML dataset v2

The project includes a reproducible leakage-safe dataset builder for the local
CICIDS2017 and CSE-CIC-IDS2018 archives. It keeps capture groups separate
across train/validation/test, removes identifiers and timestamps, audits
duplicates and label conflicts, and preserves a natural test set plus a
balanced evaluation-only test set.

```powershell
python scripts/build_ml_dataset_v2.py --config config/dataset_v2.yaml
```

The generated dataset is under `data/processed/ml_v2/`; see its
`dataset_report.md` before training. It intentionally does not fabricate
C2-beacon, DNS-tunnel, DGA, exfiltration, or encrypted-anomaly labels. The
existing runtime classifier remains active until a compatible model-v2 training
and inference integration is completed.

## Quick start

```powershell
# Python 3.11+ (tested on 3.14)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# Backend
python -m uvicorn src.backend.app:app --host 127.0.0.1 --port 8000

# Dashboard (second terminal)
cd dashboard
npm install
npm run dev
```

Open http://localhost:5173.

## Replay a PCAP

1. Start the backend and dashboard.
2. Open **Replay Lab**, pick a scenario such as `C2 Beaconing`, and press
   **Start replay**. Alerts stream into the dashboard over WebSocket. The
   **Stop** control stays visible and is enabled while a replay is active.
3. **Clear Threat Alerts** resets alerts; **Clear Log** also removes completed
   flow history and the current live packet feed between runs.

You can also drop a classic `.pcap` file into the Replay panel. UniShield
uploads it to `data/imports/` under a generated name, selects it automatically,
and replays it through the same pipeline. `.pcapng` uploads are rejected because
the live-tail and replay inputs use the classic PCAP parser.

CLI alternative:

```powershell
python -m src.cli replay --pcap data/raw_pcaps/c2/c2_beacon.pcap --speed 20
```

## Live traffic with Wireshark

UniShield uses the same capture engine as Wireshark, passively.

1. Install Wireshark from https://www.wireshark.org/. The installer includes
   Npcap. For the Scapy fallback, enable "Install Npcap in WinPcap API-compatible
   Mode"; the Wireshark engine works either way.
2. Start the backend and dashboard. In **Live Monitor**, the **Live Capture** panel shows
   `Wireshark engine: dumpcap.exe` and lists interfaces.
3. Select an interface (for example `Wi-Fi`), optionally enter a BPF filter such
   as `tcp or udp`, and press **Start live analysis**.
4. Traffic counters and detections update in real time. Press **Stop capture**
   when finished. The dashboard displays parser drops, queue depth, queue loss,
   and protocol totals so capture health is visible. Captures are written to
   `data/live/`.

CLI alternative:

```powershell
python -m src.cli live --interface "Wi-Fi" --filter "tcp or udp"
```

If Wireshark/Npcap is not installed, UniShield can still follow a pcap file that
Wireshark or `dumpcap` is writing:

```powershell
# In Wireshark: Capture -> Options -> Output -> create a classic .pcap file
python -m src.cli live --pcap-file "C:\captures\live.pcap"
```

Or capture directly with dumpcap and follow the file:

```powershell
& "C:\Program Files\Wireshark\dumpcap.exe" -i "Wi-Fi" -w "C:\captures\live.pcap" -f "tcp or udp"
python -m src.cli live --pcap-file "C:\captures\live.pcap"
```

Notes:

- Live tailing supports classic `.pcap`, not `.pcapng`. In Wireshark choose
  **Save As -> pcap**, or convert with
  `editcap -F pcap input.pcapng output.pcap`.
- If no interfaces appear, run the terminal/Wireshark as Administrator once so
  Npcap capture permissions are granted.
- Set `UNISHIELD_DUMPCAP` to an explicit `dumpcap.exe`/`tshark.exe` path if it is
  installed in a non-standard location.

### Capture modes

| Mode | When | How |
| --- | --- | --- |
| `wireshark` | Wireshark/dumpcap found | dumpcap/tshark writes a temp pcap; UniShield tails it |
| `pcap_tail` | A pcap file is supplied | UniShield tails the growing file |
| `scapy` | Only Npcap/libpcap available | Scapy sniff fallback |

All modes are read-only. UniShield never injects packets.

## Configuration

- `config/app.yaml` — server, database, replay limits, live-capture settings
- `config/thresholds.yaml` — detector thresholds (including host discovery,
  ARP/IP spoofing and lateral movement), dedup cooldown, severity weights,
  allowlists and protected IP/MAC bindings
- `config/models.yaml` — model paths and versions
- `src/config.py` — cached loader with environment overrides:
  `UNISHIELD_DB_URL`, `UNISHIELD_HOST`, `UNISHIELD_PORT`,
  `UNISHIELD_LOG_LEVEL`, `UNISHIELD_REPLAY_DEFAULT_SPEED`,
  `UNISHIELD_DUMPCAP`

Detector thresholds are read from `config/thresholds.yaml` at runtime.

## Training

```powershell
# Recommended: reproducible balanced corpus (10 classes x 1,000 = 10,000 flows)
python scripts/generate_synthetic_dataset.py

# Alternative: rebuild only from the bundled scenario PCAPs. This overwrites
# data/processed/flows.parquet with an imbalanced 5,405-flow corpus.
# python scripts/prepare_dataset.py

python -m src.ml.train data/processed/flows.parquet
$model = Get-ChildItem models\threat_classifier_*.joblib |
  Sort-Object LastWriteTime -Descending | Select-Object -First 1
Copy-Item $model.FullName models\threat_classifier_latest.joblib -Force

# Independent check against the bundled real-scenario PCAPs
python scripts/evaluate_on_real_pcaps.py
```

`scripts/generate_synthetic_dataset.py` builds packet streams in memory and runs
them through the production `FlowManager` and `extract_features` code, so the
parquet schema matches live/replay inference. It mirrors the bundled scenario
PCAPs: one-packet benign flows, multi-thousand-flow DDoS windows, sequential
port scans, ICMP host-discovery sweeps, internal SMB fan-out, and one long flow
per C2/DNS-tunnel/DGA/encrypted-anomaly/exfiltration capture. Benign traffic has
deliberate hard negatives (inventory sweeps, admin SMB, bulk uploads, long CDN
DNS labels, legacy TLS) so the benchmark is not trivially separable. Training
and evaluation use capture-separated splits, so rows from one capture never
straddle train and test.

The 10-class flow corpus covers `BENIGN`, `DDOS`, `PORT_SCAN`, `C2_BEACON`,
`DNS_TUNNEL`, `DGA`, `ENCRYPTED_ANOMALY`, `EXFILTRATION`, `HOST_DISCOVERY`,
and `LATERAL_MOVEMENT`. ARP/IP spoofing are Layer 2-only detectors and are not
forced into flow ML. The current capture-separated test is **0.9463 accuracy**
and **0.9408 macro F1**. The 5,405-flow bundled PCAP holdout still scores 1.0
because it contains no hard-negative captures; treat that as a scenario sanity
check, not a real-world guarantee. Rule detectors remain authoritative.

## API

- `GET /health`, `GET /status`, `GET /metrics`, `GET /traffic/summary`
- `GET /alerts`, `GET /alerts/{id}`, `POST /alerts/clear`, `POST /activity/clear`
- `GET /scenarios`, `POST /replay/start`, `POST /replay/stop`
- `POST /replay/upload` (raw classic-PCAP upload; send the file name in
  `X-Filename`)
- `GET /capture/interfaces`, `POST /capture/start`, `POST /capture/stop`,
  `GET /capture/status`
- `WS /ws/alerts`

`GET /status` also reports capture health, loaded detector names, classifier
readiness, and model metrics. Each closed flow is independently scored by the
trained model and shown in **ML Classifier Evidence**; the **Model Performance**
scorecard shows the active artifact's holdout accuracy, macro F1, cross-validation
result, corpus size, and class/feature counts. Rule detection remains the
authoritative alert path.

The right-hand **Detection & Traffic Log** is newest-first and includes every
completed flow. Flows with no triggered rule are labelled **NORMAL** and do not
increase alert totals.

During live capture it also receives packet-metadata batches roughly every
100 ms, so newly observed traffic appears immediately like a lightweight
Wireshark feed.

Example live start:

```json
POST /capture/start
{"interface": "Wi-Fi", "bpf_filter": "tcp or udp"}
```

Or follow a file:

```json
POST /capture/start
{"pcap_file": "C:\\captures\\live.pcap"}
```

## Tests

```powershell
python -m pytest -q
```

The suite covers parsing, flows, features, detectors, replay streaming, the
unified pipeline, live pcap tailing, backend endpoints, advanced PCAP replay
scenarios, WebSocket alert delivery, and SQLite persistence for every threat
class. Live Npcap sniffing cannot run in CI without Npcap; the pcap-tail path is
tested instead, including ARP delivery to the Layer 2 detectors.

## Project layout

```
src/
  backend/       FastAPI app and WebSocket alerts
  ingestion/     replay engine and live capture engine
  packets/       Scapy parser and PacketEvent schema
  flows/         flow state, manager, sliding windows
  features/      basic, timing, DNS, TLS, scan, windowed features
  detectors/     rule-based detectors and ML anomaly detector
  correlation/   deduplication and incident engine
  alerts/        alert schema, manager, severity
  ml/            dataset training
  storage/       SQLAlchemy models and repository
  pipeline.py    shared replay/live detection pipeline
  cli.py         command-line interface
dashboard/       React + TypeScript + Vite UI
config/          app, threshold and model configuration
data/            raw pcaps, processed datasets, live captures
docs/            advanced-detection telemetry and behavior notes
models/          trained model versions and metrics
tests/           unit and integration tests
```

## Limitations

- Passive only: no packet injection, blocking, or active response.
- Unidirectional captures reduce confidence; reverse-traffic features are gated.
- TLS payloads are not decrypted; encrypted-traffic detection uses metadata.
- Synthetic training data; thresholds should be tuned per environment.
- Live capture requires Wireshark/Npcap or a growing pcap file.
- C2 and DNS evidence is maintained per 5-tuple; source-port rotation can
  fragment a signal and delay or prevent threshold-based detection.
- ARP spoofing and IP spoofing require Ethernet/ARP visibility. Raw-IP, routed
  or unidirectional captures cannot conclusively evaluate them; `/status`
  reports the corresponding telemetry as unavailable.
- Host discovery can miss slow, low-rate sweeps and may flag legitimate
  inventory or monitoring scanners; tune `host_discovery` and allowlists.
- Lateral movement is inferred from flow metadata. Bidirectional traffic is
  used as a success proxy; the detector cannot see authentication, credentials,
  commands or file access.
#   U n i d i r e c t i o n a l - I P - T r a f f i c - M o n i t o r i n g  
 