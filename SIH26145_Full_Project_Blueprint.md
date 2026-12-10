# SIH26145 — AI-Based Detection of Cyber Threats in Unidirectional IP Traffic

## Complete Software Project Blueprint

> **Purpose of this document:** This is the implementation plan for a software-only prototype of SIH26145. It explains what the team should build, how the pieces fit together, what to implement first, what data to generate, how the AI/ML layer should work, how to simulate the one-way constraint with PCAP replay, what to measure, how to test it, and how to present it.

---

## 0. Executive summary

### What the project is

Build a **passive, read-only network threat detection system** that receives a one-way stream of observed network traffic, converts packets into flows and behavioural features, detects multiple classes of cyber threats in near real time, and produces explainable alerts on a dashboard.

### What the project is not

This project is **not**:

- a physical data diode project;
- a firewall that blocks traffic;
- an inline IPS;
- a tool that probes suspicious hosts;
- a tool that completes handshakes to investigate hosts;
- a TLS/QUIC decryption system;
- a generic "train one neural network and call it cybersecurity" project.

The physical data diode is part of the deployment environment described by the problem. The SIH solution itself is a **software prototype** consisting of traffic ingest, feature extraction, model/rule inference, alert output, and a dashboard.

### The one-line concept

> **Read network traffic exactly as observed, never talk back to the source, learn/detect suspicious behaviour from metadata, and report the threat with evidence.**

---

# 1. Problem statement requirements you must satisfy

The SIH problem describes a monitoring enclave that receives traffic in one direction and has no return path to the production network. It asks for an AI/ML pipeline that works only from passively observed data, processes traffic incrementally, handles specific threat classes, and produces structured alerts.

The current SIH problem listing identifies SIH26145 as a **Software** problem under the **Blockchain & Cybersecurity** theme, from NTRO. The listed submission deadline is **30 September 2026**.

### Required constraints

| Requirement | What our implementation will do |
|---|---|
| Read-only ingest | PCAP reader/replay only reads captured traffic; detection code never transmits to the monitored network |
| No return path | No scanning, no active probes, no callbacks to observed IPs |
| No payload decryption | TLS/QUIC handled using visible metadata/fingerprints/timing/size patterns only |
| Streaming | PCAP is replayed incrementally rather than processed only at the end |
| Bounded latency | Measure time from an observed event/window to generated alert |
| Throughput target | Publish a tested flows/sec and Mbps target and benchmark the system |
| Standard alert schema | Every alert has timestamp, flow identifier, threat class, confidence and evidence |
| Threat coverage | DDoS, C2 beaconing, DGA/DNS tunnelling, encrypted-session malware indicators, reconnaissance/port scanning, data exfiltration |
| Working prototype | End-to-end runnable repository + sample data + dashboard + documentation |

**Important:** The exact SIH text should be treated as the source of truth for judging compliance with the problem statement. Use the official SIH portal entry when preparing final submission material.

---

# 2. The real-life scenario we are modelling

A critical environment may intentionally prevent a monitored system from establishing a path back into the protected network. A data diode/unidirectional gateway is designed to enforce one-way data movement. NIST defines a data diode as a device that allows data to travel in only one direction. NIST also documents unidirectional monitoring architectures for electric utilities, where monitoring data can be moved from operations into enterprise analysis environments. The UK NCSC notes that data diodes can be useful for ingesting logs/network captures into an isolated security-monitoring environment.

In that real deployment, the architecture can look like this:

```text
             PROTECTED / OBSERVED NETWORK
        +--------------------------------------+
        | Servers / Hosts / OT / Network Links |
        +------------------+-------------------+
                           |
                           | observed traffic
                           v
                    [ passive tap / diode ]
                           |
                           | one-way
                           v
             +-------------------------------+
             | SECURITY MONITORING ENCLAVE   |
             |                               |
             | traffic ingest                |
             | feature extraction           |
             | detection engine              |
             | alert engine                  |
             | dashboard                     |
             +-------------------------------+
```

For our college prototype we replace the physical boundary with a **software-simulated one-way input**:

```text
                  PCAP FILE
                     |
                     | read only
                     v
              +--------------+
              | PCAP Replay  |
              +------+-------+
                     |
                     v
              +--------------+
              | Flow Builder |
              +------+-------+
                     |
                     v
              +--------------+
              | Feature Eng. |
              +------+-------+
                     |
                     v
       +-------------+-------------+
       |             |             |
       v             v             v
     DDoS           DNS          C2 etc.
       |             |             |
       +-------------+-------------+
                     |
                     v
              +--------------+
              | Alert Engine |
              +------+-------+
                     |
                     v
              +--------------+
              | Dashboard    |
              +--------------+
```

### The crucial statement for the teacher

> The data diode is the **deployment constraint**; our deliverable is the **software detection layer** that operates on a one-way feed. We simulate the feed with PCAP replay and deliberately do not inject packets back into the network.

---

# 3. The exact software product we are building

The product name can be something like:

**UniShield — Passive AI Threat Detection for Unidirectional Network Feeds**

Other options:

- OneSight IDS
- UniSOC
- DiodeWatch
- OneWayGuard
- UniThreat

Avoid putting "IPS", "firewall", or "active response" in the name because the system is intentionally passive.

### Product promise

> **Observe. Explain. Alert. Never talk back.**

---

# 4. Final architecture

Use a modular architecture. Keep the first implementation local and simple; only add distributed infrastructure after the core pipeline works.

## 4.1 Recommended architecture

```text
                           DATA LAYER
+---------------------------------------------------------------+
|  benign.pcap | ddos.pcap | scan.pcap | dns.pcap | c2.pcap   |
+-----------------------------+---------------------------------+
                              |
                              v
                         INGESTION
                  +-----------------------+
                  | PCAP Reader / Replay  |
                  | timing-preserving     |
                  | read-only             |
                  +-----------+-----------+
                              |
                              v
                      PACKET NORMALIZER
                  +-----------------------+
                  | packet -> common event |
                  +-----------+-----------+
                              |
                              v
                       FLOW MANAGER
                  +-----------------------+
                  | 5-tuple / bidirectional|
                  | or unidirectional view |
                  +-----------+-----------+
                              |
                              v
                    FEATURE EXTRACTION
        +---------------------+----------------------+
        |                     |                      |
        v                     v                      v
   Flow features         DNS features          TLS/QUIC metadata
        |                     |                      |
        +---------------------+----------------------+
                              |
                              v
                       DETECTION LAYER
      +------------------------------------------------+
      | rule detectors | ML classifiers | anomaly model|
      +-------------------------+----------------------+
                                |
                                v
                       CORRELATION LAYER
                  +-----------------------+
                  | combine signals       |
                  | calculate confidence   |
                  | assign severity        |
                  +-----------+-----------+
                              |
                              v
                         ALERT SCHEMA
                              |
                              +------------+
                              |            |
                              v            v
                         REST/WebSocket  Database
                              |
                              v
                          DASHBOARD
```

---

# 5. Why use PCAP replay instead of real packet injection?

For this project, PCAP replay is the safest and clearest way to demonstrate the one-way constraint.

A PCAP is a recording of packets. We can read each packet sequentially and feed it into our internal pipeline.

### Avoid this for the main demo

Do not build the project around a packet injector that sends replayed packets back onto a real interface. That makes the "read-only" story harder to prove and creates unnecessary lab risk.

### Preferred demo flow

```text
PCAP -> application reads packet -> features -> detection -> alert
```

No packet leaves the application as part of detection.

### How to describe this

> We are simulating the data-diode input rather than physically manufacturing a data diode. The detector receives captured observations, not a live bidirectional session.

---

# 6. Data strategy

We need reliable datasets for two purposes:

1. **Training/validation** of detectors.
2. **End-to-end demo/replay**.

Use a mixture of synthetic, lab-generated and carefully selected public datasets where licensing permits.

## 6.1 Recommended initial dataset structure

```text
data/
├── raw_pcaps/
│   ├── benign/
│   ├── ddos/
│   ├── scanning/
│   ├── c2/
│   ├── dns_tunneling/
│   ├── dga/
│   ├── encrypted_anomaly/
│   └── exfiltration/
│
├── processed/
│   ├── flows.parquet
│   ├── dns_features.parquet
│   ├── tls_features.parquet
│   └── labels.csv
│
└── manifests/
    ├── dataset_manifest.csv
    └── scenario_manifest.yaml
```

Every file should have a manifest entry with:

- filename;
- source;
- generation method;
- date generated;
- traffic class;
- scenario ID;
- expected label;
- packet count;
- approximate duration;
- notes;
- license/source URL if externally obtained.

---

# 7. Traffic scenarios to create

Start with **six mandatory threat classes**, then add optional scenarios.

## Scenario A — Benign baseline

Create varied normal traffic:

- DNS requests;
- TCP connections;
- UDP traffic;
- file-like transfers;
- HTTP/HTTPS-like traffic;
- mixed source/destination patterns.

Goal: teach the system what normal looks like.

---

## Scenario B — SYN flood

Generate a large number of SYN attempts toward a target.

Useful observed features:

- SYN packets/sec;
- unique source count;
- connection attempt rate;
- completed handshake count where visible;
- SYN-to-ACK or SYN-to-completion ratios when the observation point permits it;
- source-IP entropy;
- destination concentration.

Expected result:

```text
Threat class: SYN_FLOOD
Severity: HIGH/CRITICAL depending on calibrated threshold
Evidence: abnormal SYN rate + abnormal completion ratio + source distribution
```

---

## Scenario C — UDP volumetric / amplification-like traffic

Generate or replay a large UDP volume.

Features:

- bytes/sec;
- packets/sec;
- destination concentration;
- source count;
- packet-size distribution;
- source entropy;
- sudden rate change.

Do not claim true reflection/amplification detection unless the available traffic provides the necessary evidence. A passive detector must only assert what the observed data supports.

---

## Scenario D — Port scan / reconnaissance

One source contacts many ports and/or many hosts.

Features:

- unique destination ports;
- unique destination IPs;
- connection attempts per time window;
- fan-out;
- failed/sparse connection behaviour if visible;
- scan rate;
- sequential or distributed port behaviour.

Expected alert:

```text
RECONNAISSANCE / PORT_SCAN
```

---

## Scenario E — C2 beaconing

Create repeated connections at controlled intervals.

Example:

```text
30.0 s
30.1 s
29.9 s
30.0 s
30.2 s
```

Useful features:

- inter-arrival times;
- coefficient of variation;
- periodicity score;
- destination repetition;
- flow-size consistency;
- number of repeated sessions;
- quiet-period behaviour.

Expected result:

```text
Possible C2 beacon
Confidence: calibrated score
Evidence: periodicity + repeated destination + stable timing
```

---

## Scenario F — DNS tunnelling

Use a safe lab-generated DNS tunnelling sample.

Features:

- query length;
- label length;
- Shannon entropy;
- number of unique labels;
- character distribution;
- n-gram likelihood;
- queries/sec;
- TXT and other record-type patterns;
- ratio of long queries.

Expected result:

```text
DNS_TUNNELING
```

Do not simply equate high entropy with malicious activity. Many legitimate domains contain random-looking strings. Correlate multiple features.

---

## Scenario G — DGA

Generate domains from controlled DGA algorithms or use a properly licensed dataset.

Features:

- domain length;
- entropy;
- vowel/consonant distribution;
- n-gram score;
- character-class distribution;
- suspicious TLD frequency where relevant;
- NXDOMAIN behaviour if the observed DNS response information is available.

Expected result:

```text
DGA_LIKELIHOOD
```

DGA and DNS tunnelling should remain separate labels because they are different behaviours.

---

## Scenario H — Suspicious encrypted traffic

Do not decrypt TLS/QUIC.

Use visible metadata:

- TLS version;
- cipher-suite metadata where visible;
- TLS handshake metadata;
- JA3/JA3S where available;
- JA4-family fingerprints where available and legally/technically appropriate;
- packet-size sequence;
- timing sequence;
- connection duration;
- direction/ratio features;
- destination repetition.

The goal is not:

> "This encrypted flow definitely contains malware."

The goal is:

> "This encrypted flow exhibits a behavioural/fingerprint combination associated with the malicious class represented in our training data."

This is a much more defensible claim.

---

## Scenario I — Data exfiltration

Create a benign baseline and then a scenario with unusually high outbound transfer volume.

Features:

- outbound bytes;
- inbound bytes;
- outbound/inbound ratio;
- flow duration;
- bytes/sec;
- destination rarity;
- number of long-lived outbound sessions;
- temporal burstiness.

Expected result:

```text
POSSIBLE_DATA_EXFILTRATION
```

Again, do not claim that any large upload is theft. The detector should report **suspicious exfiltration-like behaviour**.

---

# 8. Packet processing: the first implementation milestone

Before ML, make the system capable of reliably reading PCAPs.

## 8.1 Packet event schema

Create an internal representation like:

```python
PacketEvent(
    ts=...,                  # packet timestamp
    src_ip=...,              # source IP
    dst_ip=...,              # destination IP
    src_port=...,            # optional
    dst_port=...,            # optional
    protocol=...,            # TCP/UDP/ICMP/etc.
    length=...,              # packet length
    tcp_flags=...,            # optional
    dns_name=...,             # optional
    dns_type=...,             # optional
    tls_metadata=...,         # optional
)
```

Do not keep every raw packet in memory for large captures.

---

# 9. Flow definition

Start with a 5-tuple:

```text
(src_ip, dst_ip, src_port, dst_port, protocol)
```

If both directions are visible in the capture, you can optionally normalize them into a bidirectional conversation. However, because the SIH problem explicitly allows the monitoring point to have incomplete directionality, your code must know whether it has:

- both directions;
- source-to-destination only;
- destination-to-source only;
- uncertain/incomplete visibility.

Store this explicitly.

### Suggested field

```text
visibility = BIDIRECTIONAL | UNIDIRECTIONAL | UNKNOWN
```

### Why this matters

Some features are only trustworthy when both directions are visible. For example, a response-based feature cannot be inferred if no response traffic exists in the observed feed.

Never silently invent missing information.

---

# 10. Flow timeout strategy

Use both:

### Inactivity timeout

Close a flow after a configurable amount of inactivity.

Example starting value:

```text
30–120 seconds depending on protocol/use case
```

### Maximum flow age

Prevent extremely long-lived flows from staying open forever.

Make these configuration values, not hard-coded constants.

Example:

```yaml
flow:
  idle_timeout_seconds: 60
  max_duration_seconds: 3600
```

Tune them with validation data.

---

# 11. Feature engineering

Keep the features organized by purpose.

## 11.1 Basic flow features

Recommended starting set:

- duration;
- packet count;
- byte count;
- packets/sec;
- bytes/sec;
- average packet size;
- minimum packet size;
- maximum packet size;
- packet-size standard deviation;
- source port;
- destination port;
- protocol;
- source IP representation;
- destination IP representation;
- direction/visibility flag.

---

## 11.2 Timing features

For packet timestamps within a flow/window:

- mean inter-arrival time;
- median inter-arrival time;
- standard deviation;
- coefficient of variation;
- min/max inter-arrival time;
- burstiness metric;
- periodicity score.

For beacon detection, timing features are central.

---

## 11.3 Windowed features

Instead of computing only per-flow values, maintain rolling time windows.

Example:

```text
1 second window
5 second window
30 second window
60 second window
```

Within each window calculate:

- packets/sec;
- bytes/sec;
- new flows;
- unique sources;
- unique destinations;
- unique ports;
- entropy measures;
- top-N destinations.

This makes the system useful for volumetric attacks and scanning.

---

# 12. Source IP entropy

A simplified Shannon entropy over source-IP frequencies can help distinguish concentrated and distributed patterns.

For probabilities \(p_i\):

```text
H = - Σ p_i log2(p_i)
```

Interpretation should be contextual:

- very low entropy may indicate traffic dominated by a few sources;
- higher entropy may indicate many sources.

Do not hard-code "high entropy = attack". Use entropy together with rate and destination features.

---

# 13. DNS feature extraction

For a DNS query name:

### Length

```text
query_length = len(full_query_or_relevant_name)
```

### Label length

Measure the longest label and average label length.

### Shannon entropy

Calculate the entropy of characters.

### N-gram score

Train a simple character n-gram model on known benign domain names. Compute a likelihood or surprisal score for a new query.

### Character ratios

Useful simple features:

- digits/letters ratio;
- vowels/consonants;
- hyphens;
- hexadecimal-looking characters;
- Base32/Base64-like alphabet frequency.

Again: these are evidence, not proof.

---

# 14. C2 beacon detection

Implement this in stages.

## Stage 1 — candidate generation

Flag sources that repeatedly contact the same destination within a rolling window.

Example condition:

```text
same source + same destination
multiple connections
```

## Stage 2 — timing analysis

Calculate:

```text
mean interval
std(interval)
coefficient of variation
periodicity score
```

## Stage 3 — correlation

Combine:

```text
periodicity
+ repeated destination
+ rare destination
+ stable flow size
+ suspicious metadata
```

Only then issue a strong alert.

---

# 15. Port scanning detector

Maintain a per-source sliding window.

Example state:

```text
source = 10.0.0.25
window = 10 seconds
unique_ports = 37
unique_hosts = 8
attempts = 140
```

Create a scan score based on multiple indicators.

A simple initial rule might be:

```text
if unique_ports >= PORT_THRESHOLD
and attempts >= ATTEMPT_THRESHOLD
within WINDOW:
    scan_candidate = true
```

Then move to ML or calibrated statistical thresholds.

---

# 16. DDoS detector

Build separate detectors for:

- SYN flood;
- UDP volumetric flood.

Use sliding windows.

### SYN flood features

```text
syn_rate
ack_rate
syn_ack_ratio
new_connection_rate
unique_source_count
source_entropy
bytes_per_second
packets_per_second
```

### UDP volumetric features

```text
udp_packets_per_second
udp_bytes_per_second
unique_sources
unique_destinations
mean_packet_size
burstiness
```

---

# 17. Data exfiltration detector

The easiest defensible approach is **baseline + anomaly**.

Build an entity profile for each internal source:

```text
normal outbound bytes / minute
normal destination count
normal protocol mix
normal average flow duration
normal upload/download ratio
```

Then calculate deviation from baseline.

Example standardized score:

```text
z = (observed - baseline_mean) / baseline_std
```

Do not rely on z-scores alone. Use robust statistics when distributions are non-normal.

---

# 18. Encrypted-session analysis

The system must explicitly respect:

> **No payload decryption.**

Use only metadata available from the captured traffic.

Possible feature groups:

```text
TLS metadata
- version
- cipher-suite metadata
- extension metadata
- fingerprint

Flow metadata
- duration
- packet count
- byte count
- packet-size statistics
- timing statistics

Behavioural metadata
- destination rarity
- periodicity
- outbound ratio
- session frequency
```

Add a field to every feature record:

```text
payload_inspected = false
```

For the final audit/demo, show that this remains false.

---

# 19. AI/ML strategy

Do NOT start by selecting a deep-learning model.

Start by defining the labels and features.

## Recommended model stack

### Layer 1 — deterministic detectors

Use transparent rules for patterns that are easy to state:

- obvious high-rate floods;
- obvious port scanning;
- obvious periodicity candidates.

### Layer 2 — supervised classification

Train classical models such as:

- Random Forest;
- Gradient Boosting;
- XGBoost/LightGBM if permitted by the team environment;
- Logistic Regression as a baseline.

Classical models are easier to explain and often sufficient for tabular flow data.

### Layer 3 — anomaly detection

Use something such as:

- Isolation Forest;
- One-Class SVM;
- robust statistical baseline.

The anomaly detector is especially useful for behaviours not well represented in the labeled training set.

### Layer 4 — correlation

Combine independent signals rather than trusting one score.

---

# 20. Recommended first ML experiment

Train a Random Forest classifier on tabular flow features.

### Input

A row might look like:

```text
packet_count
byte_count
duration
packets_per_sec
bytes_per_sec
mean_pkt_size
std_pkt_size
unique_dest_ports
unique_dest_ips
syn_rate
ack_rate
entropy
periodicity
...
```

### Output

```text
BENIGN
DDOS
PORT_SCAN
C2_BEACON
DNS_TUNNEL
DGA
EXFILTRATION
ENCRYPTED_ANOMALY
```

The exact labels depend on the final dataset.

---

# 21. Do not leak labels through features

A major ML mistake is using a feature that indirectly tells the model the answer.

Bad example:

```text
feature = file_name
```

where filenames contain `ddos` or `scan`.

Another bad example:

```text
feature = dataset_source_label
```

Instead, only use information that could realistically exist at inference time.

---

# 22. Train/validation/test split

Do not randomly split nearly identical packets from the same capture into all three sets if you can avoid it.

Better:

```text
Capture/session A -> training
Capture/session B -> validation
Capture/session C -> test
```

This tests generalization to a different capture rather than memorization.

For temporal scenarios, preserve time order where appropriate.

Recommended:

```text
70% train
15% validation
15% test
```

But dataset construction quality matters more than the exact percentages.

---

# 23. Metrics

Never present only accuracy.

Report:

- precision;
- recall;
- F1-score;
- confusion matrix;
- false-positive rate;
- false-negative rate;
- per-class performance;
- inference latency;
- end-to-end alert latency;
- throughput.

For cybersecurity, **false positives matter** because an alerting system that flags everything will not be useful.

---

# 24. Confidence score versus probability

Be careful with wording.

A model output of `0.97` is not automatically a calibrated 97% probability of compromise.

Call it a:

> **confidence score / model score**

unless you explicitly calibrate it and can justify the probabilistic interpretation.

You can use probability calibration methods such as:

- Platt scaling;
- isotonic regression;

if needed.

---

# 25. Severity model

Threat type and severity are not necessarily the same thing.

For example, a small port scan may be lower severity than a large DDoS event.

Create a transparent severity policy.

Example:

```text
severity_score = weighted combination of
    threat_score
    traffic_impact
    confidence
    persistence
    asset_context (if available)
```

Then map to:

```text
0–24   LOW
25–49  MEDIUM
50–74  HIGH
75–100 CRITICAL
```

These boundaries should be configurable and documented, not presented as universal industry standards.

---

# 26. Alert schema

Every alert must conform to one schema.

Recommended JSON structure:

```json
{
  "alert_id": "ALR-2026-000001",
  "timestamp": "2026-09-29T12:05:32.120Z",
  "flow_id": "F-0010231",
  "source_ip": "10.0.0.25",
  "destination_ip": "185.10.10.20",
  "source_port": 51542,
  "destination_port": 443,
  "protocol": "TCP",
  "threat_class": "C2_BEACON",
  "severity": "HIGH",
  "confidence": 0.91,
  "detector": "c2_periodicity_v1",
  "evidence": {
    "period_seconds": 30.1,
    "interval_std_seconds": 0.12,
    "repeated_destination_count": 42,
    "destination_rarity": 0.96
  },
  "visibility": "BIDIRECTIONAL",
  "payload_inspected": false
}
```

The exact fields can be expanded, but timestamp, flow identifier, threat class, confidence and evidence should always be present.

---

# 27. Alert evidence is one of the most important features

The dashboard must answer:

> **Why did the system raise this alert?**

Instead of:

```text
C2 detected — 94%
```

show:

```text
C2 BEACONING
Confidence: 94%

Evidence:
• repeated destination for 4 minutes
• inter-arrival mean: 30.1 s
• interval variation: 0.12 s
• destination is rare in baseline
```

This makes the project explainable and easier to defend.

---

# 28. Correlation engine

Threats do not always appear in isolation.

Example timeline:

```text
12:00:00  Port scan
12:00:08  Repeated outbound connection
12:00:39  C2 periodicity begins
12:02:00  Large outbound transfer
```

Your correlation engine can group these alerts under a single incident ID:

```text
INC-001
Potential compromise sequence
```

However, do not claim that the sequence proves compromise. Phrase it as:

> **correlated suspicious behaviour consistent with a potential intrusion progression**

unless your evidence is stronger.

---

# 29. Backend

Use **FastAPI** for the first complete version.

## Endpoints

```text
GET  /health
GET  /status
POST /replay/start
POST /replay/stop
GET  /alerts
GET  /alerts/{id}
GET  /traffic/summary
GET  /metrics
GET  /flows/{id}
```

Add a WebSocket:

```text
/ws/alerts
```

so the dashboard receives alerts immediately.

---

# 30. Internal event bus

For version 1, Python async queues are enough:

```text
PCAP reader
    ↓
async queue
    ↓
flow builder
    ↓
async queue
    ↓
feature engine
    ↓
async queue
    ↓
detectors
    ↓
alert queue
```

This lets you demonstrate streaming without introducing Kafka on day one.

---

# 31. When to use Kafka

Kafka is optional.

Only add Kafka after the local pipeline works.

Use it if you need to demonstrate:

- independent scaling;
- multiple detection workers;
- durable streaming;
- high event volume;
- replayable event streams.

For a first SIH prototype, Kafka can create more setup work than value.

A good development plan is:

```text
Version 1: Python queues
Version 2: optional Kafka adapter
```

---

# 32. Database

Use PostgreSQL for a strong final prototype.

Store:

### flows

```text
flow_id
first_seen
last_seen
src_ip
dst_ip
src_port
dst_port
protocol
packet_count
byte_count
visibility
```

### alerts

```text
alert_id
timestamp
flow_id
threat_class
severity
confidence
detector
evidence_json
```

### scenarios

```text
scenario_id
name
label
source_file
```

### model_runs

```text
model_version
run_time
training_dataset
metrics_json
```

---

# 33. Dashboard design

Use React + TypeScript for a polished final dashboard.

For a very early prototype, Streamlit is fine.

## Main screen

Show:

```text
+---------------------------------------------------------+
| UNISHIELD                                                |
| Passive Unidirectional Threat Monitor                   |
+---------------------------------------------------------+
| Traffic    | Active threats | Alerts | Throughput       |
| 420 Mbps   | 4              | 21     | 12.4k flows/s   |
+---------------------------------------------------------+
| Live Traffic Timeline                                   |
|                                                         |
+---------------------------------------------------------+
| Threat distribution       | Recent alerts              |
| DDoS        █████         | 12:05 HIGH C2              |
| C2          ███           | 12:06 CRIT DDoS            |
| DNS         ██            | 12:07 HIGH DNS             |
+---------------------------------------------------------+
```

---

# 34. Alert details page

When clicking an alert, show:

### Summary

```text
Threat: C2 Beaconing
Severity: HIGH
Confidence: 91%
```

### Five-tuple

```text
10.0.0.25:51120 -> 185.x.x.x:443
Protocol: TCP
```

### Evidence

```text
Periodic interval: 30.1 s
Timing variation: low
Destination frequency: high
Destination rarity: high
```

### Timeline

Show the connections over time.

### Raw observation metadata

Only metadata required for the alert.

### Explicit boundary

```text
Payload decrypted: NO
Active probe performed: NO
Mitigation action issued: NO
```

This is a very good visual way to demonstrate that the architecture obeys the SIH constraint.

---

# 35. Replay controller

The dashboard should allow:

```text
Scenario: SYN Flood
Speed: 1x / 2x / 5x / 10x
Start
Pause
Stop
```

But the replay speed should be bounded by the benchmark configuration.

For example:

```text
Replay mode
1x = original timestamps
2x = half the original time intervals
5x = fifth of original intervals
```

At high speed, clearly label that it is **accelerated replay**, not real traffic.

---

# 36. Project API flow

```text
POST /replay/start
{
  "pcap": "c2_beacon.pcap",
  "speed": 1.0
}
```

The response:

```json
{
  "replay_id": "R-1001",
  "status": "STARTED"
}
```

Then the frontend subscribes to:

```text
/ws/alerts
```

and receives:

```json
{
  "type": "ALERT",
  "alert": {...}
}
```

---

# 37. Read-only security control

This project itself must not accidentally become a network attack tool.

Implement a hard software boundary:

### Detection process permissions

It needs:

- read access to PCAP files;
- local IPC/queue access;
- access to the local database;
- local API communication with the dashboard.

It should **not require raw packet transmit capability**.

### Demonstration

Document:

```text
No packet injection API
No active scan API
No outbound destination probe
No mitigation socket
```

If the deployment later reads a live feed, the live interface should be a receive-only path at the architecture level. For a college demonstration, PCAP replay avoids this complexity altogether.

---

# 38. Repository structure

Recommended:

```text
unishield/
|
+-- README.md
+-- LICENSE
+-- .env.example
+-- docker-compose.yml
+-- pyproject.toml
+|
+|-- config/
|   +-- app.yaml
|   +-- thresholds.yaml
|   +-- models.yaml
|   +-- logging.yaml
|
+|-- data/
|   |-- raw_pcaps/
|   |-- processed/
|   +-- manifests/
|
+|-- src/
|   |-- ingestion/
|   |   +-- pcap_reader.py
|   |   +-- replay.py
|   |
|   |-- packets/
|   |   +-- parser.py
|   |   +-- normalizer.py
|   |
|   |-- flows/
|   |   +-- flow.py
|   |   +-- flow_manager.py
|   |
|   |-- features/
|   |   +-- basic.py
|   |   +-- timing.py
|   |   +-- dns.py
|   |   +-- tls.py
|   |   +-- scan.py
|   |
|   |-- detectors/
|   |   +-- ddos.py
|   |   +-- scanning.py
|   |   +-- c2.py
|   |   +-- dns_tunnel.py
|   |   +-- dga.py
|   |   +-- encrypted.py
|   |   +-- exfiltration.py
|   |   +-- anomaly.py
|   |
|   |-- ml/
|   |   +-- train.py
|   |   +-- evaluate.py
|   |   +-- predict.py
|   |   +-- calibration.py
|   |
|   |-- correlation/
|   |   +-- incident_engine.py
|   |
|   |-- alerts/
|   |   +-- schema.py
|   |   +-- manager.py
|   |
|   |-- backend/
|   |   +-- app.py
|   |   +-- routes.py
|   |   +-- websocket.py
|   |
|   +-- storage/
|       +-- models.py
|       +-- repository.py
|
|-- dashboard/
|   +-- src/
|   +-- package.json
|
|-- tests/
|   |-- unit/
|   |-- integration/
|   |-- regression/
|   +-- performance/
|
|-- scripts/
|   +-- generate_traffic.sh
|   +-- prepare_dataset.py
|   +-- train_all.py
|   +-- replay_demo.py
|   +-- benchmark.py
|   +-- validate_alerts.py
|
+-- docs/
    |-- ARCHITECTURE.md
    |-- DATA.md
    |-- MODELS.md
    |-- ALERT_SCHEMA.md
    |-- BENCHMARK.md
    |-- THREAT_COVERAGE.md
    |-- LIMITATIONS.md
    +-- DEMO.md
```

---

# 39. Development order

Do not build everything simultaneously.

## Phase 1 — Day 1–2: skeleton

Build:

```text
repo
Python environment
config
logging
PCAP reader
basic CLI
```

Command:

```bash
python -m src.ingestion.replay --pcap data/raw_pcaps/normal.pcap
```

Output:

```text
Packets read: 10000
Duration: 30.2 s
Protocols: TCP 72%, UDP 26%, ICMP 2%
```

**Do not start ML yet.**

---

## Phase 2 — Day 3–4: flow engine

Implement:

```text
packet -> 5-tuple -> flow state -> flow close
```

Tests:

- same 5-tuple should remain in same flow;
- direction normalization works;
- timeout works;
- counters are correct;
- timestamps are preserved;
- no memory leak for long captures.

---

## Phase 3 — Day 5–6: basic features

Implement:

```text
packet count
byte count
duration
rate
packet size
basic timing
unique IP/port counts
```

Export:

```text
flows.parquet
```

Then manually inspect a few rows.

---

## Phase 4 — Day 7–8: first detector

Implement **port scan** or **SYN flood** first.

Reason: the behaviour is easier to validate than C2/DGA.

Pipeline:

```text
PCAP
↓
flows
↓
features
↓
rule
↓
alert JSON
```

Do not add the dashboard until a terminal alert works.

---

## Phase 5 — Day 9: dashboard

Connect:

```text
FastAPI
↓
WebSocket
↓
React
```

Make one alert appear live.

Now you have an end-to-end MVP.

---

## Phase 6 — Day 10–12: add threat classes

Order:

1. SYN flood
2. UDP volumetric
3. Port scan
4. DNS tunnelling
5. DGA
6. C2 beaconing
7. Exfiltration
8. encrypted-session anomalies

---

## Phase 7 — Day 13–15: ML

Add:

- labeled feature dataset;
- baseline model;
- Random Forest/Gradient Boosting;
- cross-validation;
- test-set evaluation;
- confusion matrix;
- calibrated/clearly named score;
- model versioning.

---

## Phase 8 — Day 16–18: correlation and explainability

Add:

```text
multiple alerts
↓
incident grouping
↓
evidence summary
↓
timeline
```

---

## Phase 9 — Day 19–21: performance

Measure:

- PCAP reader throughput;
- flow construction throughput;
- feature extraction throughput;
- inference throughput;
- end-to-end alert latency;
- memory usage;
- dropped/late events.

---

## Phase 10 — Final days: polish and proof

Freeze the model and dataset versions.

Prepare:

- architecture diagram;
- threat matrix;
- screenshots;
- benchmark report;
- limitations;
- demo PCAPs;
- README;
- presentation;
- Q&A sheet.

Do not make major architecture changes on the final day.

---

# 40. MVP definition

Your minimum acceptable working prototype is:

```text
PCAP
 ↓
Read-only sequential replay
 ↓
Flow construction
 ↓
Features
 ↓
At least 3 working detectors
 ↓
Structured alert
 ↓
Live dashboard
```

At least one threat must be detected end-to-end with real evidence.

A stronger MVP:

```text
PCAP
 ↓
Flow extraction
 ↓
6+ threat detectors
 ↓
ML + rules
 ↓
confidence + severity
 ↓
WebSocket dashboard
 ↓
benchmark
```

---

# 41. Testing strategy

There should be five kinds of tests.

## 41.1 Unit tests

Test functions independently.

Examples:

```text
entropy("aaaa")
inter_arrival([1,2,3])
flow_key(packet)
scan_score(state)
```

---

## 41.2 Integration tests

Test:

```text
PCAP -> flow -> features -> detector -> alert
```

The test passes only if the expected alert appears.

---

## 41.3 Regression tests

Keep a fixed small set of PCAPs.

Whenever code changes:

```text
run regression suite
compare expected threat classes
compare false positive counts
```

---

## 41.4 Performance tests

Run the same workload repeatedly.

Record:

```text
flows/sec
Mbps
CPU
RAM
alert latency
```

---

## 41.5 Adversarial/robustness tests

Change superficial properties:

- source IPs;
- ports;
- packet timing slightly;
- burst size;
- capture duration.

The detector should not collapse because one fixed IP changed.

---

# 42. Benchmark plan

The SIH statement requires a defined throughput target.

Do not invent a heroic number before testing.

## Start with a target

For a laptop prototype, choose a realistic target after initial measurements.

Example target format:

> **Target: 10,000 flow records/sec at under 500 ms median end-to-end alert latency on the team's test laptop.**

The final number must come from actual measurement.

### Record:

```text
Hardware
CPU model
RAM
OS
Python version
Model version
Dataset size
```

### Measure:

```text
Input packets/sec
Input Mbps
Output flows/sec
Alerts/sec
Median latency
P95 latency
CPU peak
RAM peak
```

---

# 43. Latency measurement

Define precisely:

```text
observation timestamp
        |
        | traffic event becomes available
        v
feature update
        |
        v
detector inference
        |
        v
alert creation
        |
        v
dashboard event
```

Measure at least:

```text
T_alert_creation - T_observation
```

and optionally:

```text
T_dashboard - T_observation
```

Report median and P95 rather than only average.

---

# 44. Missing-data handling

A one-way monitored feed can be incomplete.

Potential missing information:

- reverse traffic;
- payloads;
- DNS responses;
- packet fragments;
- dropped packets;
- partial sessions.

Your system should not break.

Represent missing values explicitly:

```text
null
NaN
UNKNOWN
NOT_OBSERVED
```

Do not replace everything with zero because zero and "not observed" mean different things.

---

# 45. Explainability

For every detector, keep a reason list.

Example:

```json
"evidence": [
  {
    "feature": "packets_per_second",
    "value": 18200,
    "reason": "above learned baseline"
  },
  {
    "feature": "unique_destination_ports",
    "value": 42,
    "reason": "high fan-out in 10-second window"
  }
]
```

For tree models, you can additionally expose feature importance or a local explanation method such as SHAP where appropriate. Do not make SHAP mandatory for the first version.

---

# 46. Threat coverage matrix

Create this table in the final documentation and update it as features mature.

| Threat | Main signals | Detector type | Payload needed? | Demo method |
|---|---|---|---|---|
| SYN flood | SYN rate, completion ratio, source entropy | Rule + ML | No | lab-generated/replayed PCAP |
| UDP volumetric | bytes/sec, packets/sec, destination concentration | Rule + ML | No | lab-generated/replayed PCAP |
| Port scan | port/host fan-out, attempts/window | Rule + ML | No | scanner lab PCAP |
| C2 beaconing | periodicity, repeated destination, timing | Statistical + ML | No | controlled beacon PCAP |
| DNS tunnelling | entropy, query length, n-grams, rate | Rule + ML | DNS metadata only | lab DNS tunnel |
| DGA | domain entropy/n-grams/length | ML | DNS metadata only | generated domains |
| Encrypted anomaly | TLS/QUIC metadata, fingerprints, size/timing | ML/anomaly | **No decryption** | controlled encrypted traffic |
| Exfiltration | outbound/inbound ratio, rare destination, volume | Baseline + anomaly | No | controlled transfer |

---

# 47. Important technical limitation: what "unidirectional" means for detection

Do not promise that the system can infer information that physically isn't visible.

Example:

If the feed only contains:

```text
A -> B
```

and not:

```text
B -> A
```

then response-dependent signals may not be available.

The detector should therefore record:

```text
visibility = UNIDIRECTIONAL
```

and adjust what it claims.

This is a key part of making the project scientifically honest.

---

# 48. Do not overclaim AI

The following claims are too strong unless experimentally supported:

```text
"Detects every cyberattack"
"Guarantees zero false positives"
"Can identify malware with certainty"
"Can see inside encrypted traffic"
"Predicts attacks with 100% accuracy"
```

Better wording:

```text
"detects patterns associated with the evaluated threat classes"
"produces confidence scores"
"uses metadata-only analysis for encrypted traffic"
"evaluated on controlled scenarios"
"reports limitations and blind spots"
```

---

# 49. Security of the detector itself

The monitoring application becomes a security-sensitive component.

Implement:

- input validation;
- safe parsing;
- bounded memory use;
- file size limits for uploaded PCAPs;
- timeouts;
- structured logging;
- dependency pinning;
- least privilege;
- no shell execution from user-supplied strings;
- no arbitrary file path access;
- safe serialization.

Remember: NCSC cautions that software parsing of untrusted data can create its own attack surface. This matters because our system is deliberately ingesting captured network data.

---

# 50. Privacy and data hygiene

If using real-world traffic captures, sanitize them where required.

Prefer synthetic/lab traffic for the college demo.

If external captures are used:

- respect the dataset license;
- remove unnecessary personal data;
- document provenance;
- do not expose sensitive IP addresses without authorization.

---

# 51. Logging

Application logs should include:

```text
startup
PCAP loaded
replay started
replay stopped
flow finalized
model loaded
alert generated
errors
benchmark events
```

Do not log full packet payloads.

For this project, logs should support debugging without turning the detector into a packet-content archive.

---

# 52. Configuration

Make thresholds configurable.

Example:

```yaml
replay:
  default_speed: 1.0

flow:
  idle_timeout_seconds: 60

thresholds:
  syn_packets_per_second: 5000
  scan_unique_ports: 25
  scan_window_seconds: 10
  beacon_min_connections: 8
  beacon_cv_max: 0.15
```

Do not use these numbers as universal security thresholds. They are placeholders for your lab and must be tuned against your data.

---

# 53. Model versioning

Every prediction should know which model produced it.

Example:

```text
model_id = threat_classifier_v1.2
feature_schema = features_v3
training_dataset = dataset_2026_09_28
```

Store a model card:

```text
Model name
Purpose
Features
Training data
Test data
Metrics
Known limitations
Expected input distribution
Version
```

---

# 54. How the PCAP replay should work internally

Pseudo-flow:

```text
open PCAP

for each packet in chronological order:

    wait according to replay speed

    packet_event = normalize(packet)

    emit packet_event to flow manager

    update flow state

    update rolling windows

    if enough evidence exists:
        calculate features
        run detectors
        combine detector scores
        if alert condition is met:
            create structured alert
            store alert
            publish alert to WebSocket

at end:
    flush remaining flows
```

This is a **stream processor over a replayed capture**.

---

# 55. Flow manager pseudo-logic

```text
INPUT: packet event

1. Build normalized flow key.
2. Find existing flow state.
3. If absent, create new state.
4. Update:
   - packet count
   - byte count
   - first timestamp
   - last timestamp
   - packet-size stats
   - timing stats
   - protocol-specific state
5. Update rolling source/destination windows.
6. Check timeout conditions.
7. If flow closes, emit completed flow.
8. Independently allow window-based detectors to evaluate current state.
```

Important: **Do not only detect after flow close**, because some threats must be detected while the flow/window is still active.

---

# 56. Detection cadence

Use two kinds of detectors:

### Event-driven

Triggered when a packet/flow event updates state.

### Window-driven

Triggered every fixed interval.

Example:

```text
Every 1 second:
    evaluate DDoS
    evaluate scanning

Every 5 seconds:
    evaluate C2 candidates
    evaluate exfiltration anomalies

On DNS query:
    evaluate DGA/DNS features
```

This gives bounded work rather than running every heavy calculation for every packet.

---

# 57. Deduplication

Without deduplication, one sustained attack could create thousands of identical alerts.

Create a suppression key:

```text
(threat_class, source, destination, detector)
```

Then apply a cooldown.

Example:

```text
same key -> do not create identical alert for 30 seconds
```

Instead, update an existing incident with:

```text
occurrence_count
last_seen
peak_rate
```

Make the cooldown configurable.

---

# 58. Incident state

Possible states:

```text
NEW
ACTIVE
ESCALATED
RESOLVED
CLOSED
```

For the college prototype, at minimum:

```text
NEW -> ACTIVE -> RESOLVED
```

The system can mark an alert resolved when the suspicious signal falls below the configured recovery condition for a defined period.

---

# 59. Dashboard charts to include

Do not fill the dashboard with random graphs.

Use charts that answer security questions.

### Chart 1 — Traffic rate

```text
Mbps over time
```

### Chart 2 — Flows/sec

Shows spikes.

### Chart 3 — Threat timeline

Shows when alerts started.

### Chart 4 — Threat distribution

Counts by class.

### Chart 5 — Top suspicious sources

Rank by alert count or risk score. Label this as a dashboard ordering, not an objective security ranking.

### Chart 6 — Evidence timeline for selected alert

Shows repeated connections, scan fan-out, DNS query burst, or outbound volume.

---

# 60. Demo script — exact order

This should be practiced until it can be completed smoothly.

## Scene 1 — Show the architecture

Say:

> "The real deployment has a one-way observation path. Our prototype represents that path with a PCAP replay input. The detector never sends packets to the source."

---

## Scene 2 — Show normal traffic

Load `benign.pcap`.

Dashboard:

```text
Status: NORMAL
Traffic: ...
Alerts: 0
```

Explain baseline.

---

## Scene 3 — SYN flood

Start `syn_flood.pcap`.

Expected:

```text
SYN FLOOD
High severity
High confidence
```

Click the alert and show evidence.

---

## Scene 4 — Port scan

Replay `portscan.pcap`.

Show:

```text
high destination-port fan-out
many attempts in short window
```

---

## Scene 5 — C2 beacon

Replay `c2.pcap`.

Show the timing graph:

```text
connection
   |
   | 30s
   |
connection
   |
   | 30s
   |
connection
```

This is visually convincing.

---

## Scene 6 — DNS tunnelling

Replay the DNS scenario.

Show:

```text
query length
entropy
query rate
```

---

## Scene 7 — encrypted traffic

Replay encrypted sessions.

Show:

```text
Payload inspection: NO
TLS/QUIC metadata: YES
```

Then show the alert evidence.

---

## Scene 8 — data exfiltration

Show the baseline outbound/inbound ratio and the abnormal scenario.

---

## Scene 9 — prove the one-way constraint

This is the signature part of the project.

Show an architecture or audit panel saying:

```text
Active probes:          0
Outbound detection pkts:0
Payload decryption:     0
Mitigation commands:    0
Input mode:             READ ONLY
```

Do not claim that a software label alone proves a physical diode. Instead say:

> "The physical one-way enforcement is represented by the deployment boundary. Our detector is designed with no active return path and uses a read-only input in this prototype."

---

# 61. What the teacher may ask

## Q1. Why not just use a normal IDS?

Answer:

> "A normal IDS can monitor traffic, but this problem imposes a stronger architectural constraint: the analysis environment cannot rely on any return path, active probing or payload decryption. Our system is designed specifically to provide detection intelligence under that constraint."

---

## Q2. Why is hardware not required?

Answer:

> "SIH26145 is a software problem. A physical data diode is part of the real deployment architecture that enforces one-way communication. Our software prototype consumes the one-way observation feed. We simulate that feed using read-only PCAP replay."

---

## Q3. Why AI?

Answer:

> "Rules handle clear patterns, but behavioural detection benefits from learning combinations of timing, rate, distribution, DNS and flow features. We therefore use a hybrid approach: deterministic rules plus classical ML and anomaly detection."

---

## Q4. Why not decrypt HTTPS?

Answer:

> "The SIH problem explicitly prohibits payload decryption for TLS/QUIC. Instead, we use metadata such as handshake information, fingerprints, packet sizes and timing behaviour."

---

## Q5. How do you know an encrypted flow is malicious?

Answer:

> "We do not claim certainty from encryption alone. We detect combinations of metadata and behavioural features that match patterns in the evaluated malicious class and report a confidence score plus evidence."

---

## Q6. How is this real time if you use PCAP?

Answer:

> "The PCAP is replayed incrementally using the original or an explicitly accelerated timing schedule. Packets are processed as a stream, rolling features are updated continuously, and alerts are emitted before the capture ends."

---

## Q7. What if only one direction is visible?

Answer:

> "We track visibility explicitly. Features requiring the reverse direction are marked unavailable rather than fabricated. Detection confidence can therefore be conditioned on what was actually observable."

---

## Q8. What is your throughput?

Answer with your measured benchmark only:

> "On [hardware], we sustained X flows/sec and Y Mbps, with P95 alert latency of Z ms on dataset version [name]."

Never invent this number before benchmarking.

---

## Q9. Which ML algorithm?

Recommended answer:

> "Our first supervised baseline is Random Forest because the input is structured/tabular network metadata and we need interpretability and fast inference. We compare it with a simpler baseline and an anomaly detector."

---

## Q10. How do you prevent false positives?

Answer:

> "We use a baseline, multiple features, calibrated thresholds where applicable, alert suppression/correlation, and evaluate precision, recall, F1 and false-positive rate on held-out captures."

---

# 62. Teacher-friendly real-life explanation

Use this short scenario:

> "Imagine a power utility where the protected network cannot have a normal return connection into the security monitoring system. A one-way data path sends network observations into an isolated monitoring enclave. If a compromised machine starts beaconing to a command-and-control server every 30 seconds, a normal active security tool might investigate by contacting the machine, but our architecture cannot do that. Our system instead observes the recorded network behaviour, detects the periodic pattern from flow timing and metadata, produces a high-confidence alert with evidence, and never sends a packet back. The same principle can be used to detect scanning, DDoS-like traffic, DNS tunnelling, suspicious encrypted sessions and abnormal outbound transfers."

---

# 63. Why the project is cybersecurity-relevant

The project sits primarily in:

```text
Network Security
+ Threat Detection
+ Security Monitoring
+ Detection Engineering
+ Digital Forensics / Evidence Support
+ ML for Cybersecurity
```

The OT/critical-infrastructure environment is the motivating deployment scenario, but most of the engineering you are building is generic network security:

```text
packet capture
flow analysis
network telemetry
behavioural detection
anomaly detection
threat classification
security alerts
SOC visualization
```

This makes the project defensible as a cybersecurity project while remaining honest about its original critical-infrastructure motivation.

---

# 64. Recommended tech stack

## Core

```text
Python 3.11+
Scapy or PyShark/tshark
Pandas / Polars / NumPy
scikit-learn
FastAPI
Pydantic
PostgreSQL
```

## Dashboard

```text
React
TypeScript
WebSocket
Recharts / ECharts / another charting library
```

## Optional

```text
Zeek
Kafka
Redis
Docker
MLflow
```

### Development philosophy

Use the smallest stack that can demonstrate the requirement. A complex architecture is not automatically a better SIH project.

---

# 65. What to install first

A practical first setup:

```bash
python -m venv .venv
```

Activate the virtual environment, then install the core libraries.

Example packages:

```text
scapy
pandas
numpy
scikit-learn
fastapi
uvicorn
pydantic
sqlalchemy
psycopg
websockets
joblib
pyyaml
pytest
```

For packet parsing that relies on tshark/pyshark, install Wireshark/tshark separately as required by the chosen parser path.

Use a lock file or pinned dependency versions once the environment works.

---

# 66. Development commands

Target commands should look like:

```bash
# validate a PCAP
python -m src.ingestion.replay --pcap data/raw_pcaps/normal.pcap --dry-run

# run replay
python -m src.ingestion.replay --pcap data/raw_pcaps/syn_flood.pcap --speed 1

# train models
python -m src.ml.train --dataset data/processed/flows.parquet

# evaluate
python -m src.ml.evaluate --model models/threat_classifier_v1.joblib

# run API
uvicorn src.backend.app:app --host 127.0.0.1 --port 8000

# run tests
pytest

# run benchmark
python scripts/benchmark.py --pcap data/raw_pcaps/benchmark.pcap
```

---

# 67. Model training pipeline

```text
Raw PCAPs
   ↓
Packet parser
   ↓
Flow extraction
   ↓
Feature extraction
   ↓
Label assignment
   ↓
Dataset validation
   ↓
Train/validation/test split
   ↓
Baseline model
   ↓
Candidate model(s)
   ↓
Metric comparison
   ↓
Calibration if needed
   ↓
Model artifact
   ↓
Model card
```

Never train directly from the raw PCAP with no documented feature pipeline.

---

# 68. Data quality checks

Before training, run:

```text
missing-value count
class balance
duplicate rows
infinite values
impossible durations
negative/invalid counters
invalid IP/port values
feature leakage check
train/test overlap check
```

Create a dataset report.

---

# 69. Class imbalance

Cybersecurity datasets can be heavily imbalanced.

Example:

```text
Benign        90%
DDoS           3%
Scan           2%
C2             2%
DNS tunnel     1%
Others         2%
```

Accuracy could look excellent even when the rare classes perform badly.

Use:

- class weights;
- appropriate resampling;
- per-class metrics;
- macro F1;
- precision/recall curves where useful.

Do not blindly oversample test data.

---

# 70. Baselines

Always compare the main model to a baseline.

### Baseline 1

Majority class.

### Baseline 2

Simple rule engine.

### Candidate

Random Forest/Gradient Boosting.

The point is to demonstrate that your chosen approach adds value beyond a trivial baseline.

---

# 71. Optional anomaly-learning design

For unknown threats, train on mostly benign traffic.

Example:

```text
Benign baseline
       ↓
Isolation Forest
       ↓
anomaly score
       ↓
correlate with known detectors
```

This is useful because the real world contains attacks not perfectly represented in a fixed list.

But do not label every anomaly as a specific malware family. Anomaly means **unusual**, not automatically **malicious**.

---

# 72. Security evidence chain

Make every alert traceable:

```text
alert_id
 ↓
flow_id
 ↓
feature snapshot
 ↓
input event/window
 ↓
source PCAP + scenario ID
```

This allows the judge/teacher to click an alert and understand where it came from.

For a forensic-oriented project, this traceability is valuable.

---

# 73. Reproducibility

Someone else should be able to clone the repository and reproduce the demo.

README should say:

```text
1. install dependencies
2. start database
3. train/load model
4. start API
5. start dashboard
6. choose demo scenario
```

Use deterministic random seeds for model experiments where appropriate.

Record:

```text
Git commit
model version
dataset manifest
Python version
OS
hardware
```

---

# 74. What should be in README.md

README sections:

```text
1. Problem
2. Why it matters
3. Architecture
4. Threat classes
5. Data generation
6. Installation
7. Quick start
8. Demo
9. ML methodology
10. Benchmark
11. Limitations
12. Security model
13. Team contributions
14. License
15. References
```

The README should contain a 2-minute demo path.

---

# 75. What should be in the final technical report

## Chapter 1 — Introduction

Problem and motivation.

## Chapter 2 — Background

- unidirectional monitoring;
- passive network monitoring;
- flow analysis;
- threat detection;
- ML concepts used.

## Chapter 3 — Requirements

Translate SIH constraints into software requirements.

## Chapter 4 — Architecture

Detailed component diagrams.

## Chapter 5 — Feature engineering

Document every feature group and why it exists.

## Chapter 6 — Detection algorithms

Rules, ML, anomaly detection.

## Chapter 7 — Dataset and validation

Generation, provenance, splits and quality checks.

## Chapter 8 — Implementation

Code modules and APIs.

## Chapter 9 — Results

Metrics, benchmark, screenshots.

## Chapter 10 — Limitations

Be explicit.

## Chapter 11 — Future work

Live receive-only feeds, distributed processing, richer correlation, additional protocols, model updates.

---

# 76. Known limitations to state openly

At minimum:

1. **PCAP replay is a simulation of the production feed**, not a physical data diode.
2. Detection quality depends on the visibility available in the one-way feed.
3. Metadata-only encrypted traffic analysis is probabilistic and can produce false positives/false negatives.
4. Synthetic attack traffic may not fully represent sophisticated real-world attackers.
5. Throughput depends on hardware and implementation details.
6. ML performance can degrade when traffic distribution changes.
7. Thresholds require environment-specific tuning.

Being honest about these limitations increases credibility.

---

# 77. Future version

After the PCAP prototype is stable, a production-style architecture could add:

```text
passive network tap
        ↓
Zeek / flow exporter
        ↓
Kafka
        ↓
feature workers
        ↓
ML/rule detectors
        ↓
SIEM/SOC
```

The core detector can remain unchanged while the input adapter changes from:

```text
PCAPAdapter
```

to:

```text
LiveFlowAdapter
```

That is a clean architectural design.

---

# 78. Optional SIEM integration

A strong extension is to export alerts in formats compatible with:

- syslog;
- CEF-like structures;
- JSON over HTTPS to a controlled internal endpoint;
- a local SIEM adapter.

But this should be **output from the isolated monitoring side**, not a response path into the monitored network.

---

# 79. Suggested team allocation

For 6 students:

### Member 1 — Network/PCAP

- packet parser;
- replay engine;
- flow manager.

### Member 2 — Feature engineering

- flow features;
- timing;
- DNS;
- TLS metadata.

### Member 3 — Threat detectors

- DDoS;
- scanning;
- exfiltration.

### Member 4 — AI/ML

- dataset building;
- model training;
- evaluation;
- calibration.

### Member 5 — Backend

- FastAPI;
- WebSocket;
- PostgreSQL;
- alert API.

### Member 6 — Frontend/demo/documentation

- React dashboard;
- visualizations;
- demo flow;
- architecture diagrams;
- presentation.

Everyone should understand the whole pipeline because SIH judges may ask anyone about any module.

---

# 80. Minimum coding milestones

The team should consider these as checkpoints.

```text
[ ] PCAP can be opened
[ ] packet events are normalized
[ ] flows are created correctly
[ ] basic features are correct
[ ] one detector works
[ ] one alert is emitted
[ ] dashboard shows alert
[ ] replay is incremental
[ ] 3 threat classes work
[ ] all required threat classes have a detection path
[ ] ML baseline trained
[ ] test-set metrics generated
[ ] alert confidence explained
[ ] throughput benchmark completed
[ ] latency benchmark completed
[ ] no active probing exists
[ ] no payload decryption exists
[ ] README works from clean machine
[ ] full demo can run offline
```

---

# 81. Final demo dataset plan

Make a small, reliable demonstration pack.

```text
demo/
├── 01_benign.pcap
├── 02_syn_flood.pcap
├── 03_udp_flood.pcap
├── 04_port_scan.pcap
├── 05_c2_beacon.pcap
├── 06_dns_tunnel.pcap
├── 07_dga.pcap
├── 08_encrypted_anomaly.pcap
├── 09_exfiltration.pcap
└── README.md
```

The demo pack should be small enough to run quickly.

Do not rely on an internet connection during the final presentation.

---

# 82. Offline demo requirement

The entire demonstration should work with:

```text
Laptop
Docker/venv
local PCAPs
local model
local database
local dashboard
```

No external API should be required for core detection.

That means if Wi-Fi dies during the demo, your project still works.

---

# 83. What NOT to waste time on

Avoid spending major development time on:

- custom physical hardware;
- a fancy 3D dashboard;
- one giant deep neural network;
- training on enormous datasets before the pipeline works;
- a chat interface that adds little security value;
- automatic blocking/response;
- payload decryption;
- unnecessary blockchain components just because the theme says Blockchain & Cybersecurity.

The problem is strongest when the engineering directly maps to its requirements.

---

# 84. Optional AI explanation assistant

A local LLM can be added later to convert structured evidence into a short analyst explanation.

Example input:

```json
{
  "threat_class": "PORT_SCAN",
  "unique_ports": 41,
  "attempts": 133,
  "window_seconds": 10
}
```

Output:

> "The source contacted 41 distinct destination ports within a 10-second window, producing a high fan-out pattern consistent with reconnaissance."

But this is **optional**.

The security detector should work without the LLM. Never let an LLM make the only threat decision.

---

# 85. Stronger version: confidence + evidence + uncertainty

An advanced alert could contain:

```json
{
  "threat_class": "C2_BEACON",
  "confidence": 0.91,
  "visibility": "UNIDIRECTIONAL",
  "evidence": [
    "periodicity detected",
    "repeated destination",
    "low timing variation"
  ],
  "limitations": [
    "reverse traffic not observed",
    "payload unavailable"
  ]
}
```

This is a very strong design choice because the detector communicates both:

**what it knows** and **what it cannot know**.

---

# 86. How to describe the innovation

Do not claim that "AI-based network intrusion detection" itself is new.

The project innovation is the combination of:

1. **strict passive/read-only architecture**;
2. **metadata-only encrypted traffic analysis**;
3. **streaming detection under a one-way constraint**;
4. **multi-threat behavioural analysis**;
5. **evidence-backed alerts**;
6. **explicit uncertainty when visibility is incomplete**.

That is a much stronger and more defensible innovation story.

---

# 87. Final architecture slide for presentation

Use this exact conceptual diagram:

```text
                     OBSERVED TRAFFIC
                           |
                           v
                  +------------------+
                  | READ-ONLY INPUT  |
                  | PCAP / FLOW FEED |
                  +--------+---------+
                           |
                           v
                  +------------------+
                  | STREAM PROCESSOR |
                  +--------+---------+
                           |
                           v
                  +------------------+
                  | FLOW + FEATURES  |
                  +--------+---------+
                           |
              +------------+------------+
              |            |            |
              v            v            v
            RULES         ML        ANOMALY
              |            |            |
              +------------+------------+
                           |
                           v
                  +------------------+
                  | CORRELATION      |
                  +--------+---------+
                           |
                           v
                  +------------------+
                  | ALERT + EVIDENCE |
                  +--------+---------+
                           |
                           v
                  +------------------+
                  | SOC DASHBOARD    |
                  +------------------+

        NO PROBING / NO DECRYPTION / NO RESPONSE
```

---

# 88. The three things that make or break the project

## 1. Detection quality

If the demo only shows fabricated alerts, it is weak.

The detector must actually operate on network data.

## 2. Architectural compliance

If the system starts sending packets to investigate targets, it violates the spirit of the problem.

Keep it passive.

## 3. Measured performance

A real benchmark is much stronger than:

> "It works in real time."

Show actual numbers.

---

# 89. Final checklist before submission

## Functionality

```text
[ ] PCAP ingestion works
[ ] Replay works
[ ] Flow engine works
[ ] Features are validated
[ ] Required threat classes have a detection path
[ ] Alerts are structured
[ ] Dashboard is live
```

## Security constraints

```text
[ ] no active probes
[ ] no return connection to observed source
[ ] no payload decryption
[ ] no active mitigation
[ ] parser input is handled safely
```

## ML

```text
[ ] data provenance documented
[ ] train/validation/test separation
[ ] baseline model
[ ] candidate model
[ ] precision/recall/F1
[ ] confusion matrix
[ ] false positives measured
[ ] model version recorded
```

## Performance

```text
[ ] throughput target stated
[ ] flows/sec measured
[ ] Mbps measured
[ ] median latency measured
[ ] P95 latency measured
[ ] CPU/RAM recorded
```

## Documentation

```text
[ ] architecture diagram
[ ] threat matrix
[ ] feature list
[ ] model card
[ ] benchmark report
[ ] limitations
[ ] installation steps
[ ] demo steps
[ ] team contribution
[ ] references
```

## Presentation

```text
[ ] 20-second explanation
[ ] 1-minute real-life scenario
[ ] architecture slide
[ ] live normal traffic
[ ] live attack replay
[ ] evidence view
[ ] throughput result
[ ] limitations slide
[ ] Q&A practice
```

---

# 90. Final 2-minute explanation

Use this when someone asks **"What exactly did you build?"**

> We built a software-based passive threat detection system for a network monitoring environment where the analysis side is not allowed to communicate back to the observed network. For the prototype, we simulate the one-way traffic feed with PCAP replay. The system reads packets sequentially, converts them into flows, and extracts behavioural features such as rates, timing, entropy, port fan-out, DNS statistics and TLS/QUIC metadata. A hybrid detection layer uses transparent rules, classical machine learning and anomaly detection to identify threats such as DDoS, reconnaissance, C2 beaconing, DGA/DNS tunnelling, suspicious encrypted traffic and data exfiltration. Every detection produces a structured alert with timestamp, flow ID, threat class, confidence, severity and supporting evidence. A live dashboard displays the detections and their timeline. The system never actively probes the source, never sends a mitigation command and never decrypts payloads. We benchmark throughput and alert latency so the prototype can demonstrate not only detection accuracy but also its streaming performance.

---

# 91. The final build order in one line

```text
PCAPs
 -> replay
 -> packet normalization
 -> flow tracking
 -> rolling windows
 -> features
 -> rules
 -> ML
 -> correlation
 -> alert schema
 -> WebSocket/API
 -> dashboard
 -> benchmark
 -> documentation
 -> demo
```

---

# 92. Recommended "definition of done"

The project is **done enough for SIH demonstration** only when all of these are true:

1. A clean machine can start the application using documented commands.
2. A benign PCAP produces mostly normal status with a known baseline.
3. Each core attack scenario can be replayed locally and produces the intended alert class with evidence.
4. Alerts appear during replay rather than only after the file is completely processed.
5. The system can demonstrate its measured throughput and latency.
6. The dashboard can drill into an alert and show why it was raised.
7. Encrypted traffic is analyzed without payload decryption.
8. The application has no active probing or mitigation path.
9. Train/test methodology and model metrics are documented.
10. Limitations are explicitly stated.

---

# 93. References and evidence

Use these sources when writing the final report/presentation. The SIH problem statement itself should remain the primary specification.

1. **Smart India Hackathon 2026 problem entry — SIH26145**
   - https://sih2026.vuce.in/ps/SIH26145
   - Use this for the problem description, category, organization and constraints.

2. **NIST — Data Diode glossary**
   - https://csrc.nist.gov/glossary/term/data_diode
   - Defines a data diode/unidirectional device as allowing data to travel only one way.

3. **NIST — Situational Awareness for Electric Utilities, SP 1800-7**
   - https://www.nccoe.nist.gov/publication/1800-7/VolB/index.html
   - Provides a documented example of monitoring/data collection and unidirectional gateway architecture in electric utilities.

4. **NCSC — Secure connectivity principles for Operational Technology, Principle 5**
   - https://www.ncsc.gov.uk/collection/operational-technology/secure-connectivity/principle-5
   - Discusses data diodes and notes their usefulness for ingesting logs/network captures into isolated security monitoring environments.

5. **NCSC — Isolation planning, Principle 8**
   - https://www.ncsc.gov.uk/collection/operational-technology/secure-connectivity/principle-8
   - Discusses isolation strategies and retaining safe telemetry/monitoring flows.

6. **CISA — Red Team findings and network monitoring mitigations**
   - https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-059a
   - Supports the importance of establishing network baselines and monitoring for anomalous behaviour.

7. **NIST — Guide to Industrial Control Systems Security**
   - https://nvlpubs.nist.gov/nistpubs/specialpublications/NIST.SP.800-82r2.pdf
   - Background on ICS security and data-diode use.

### Note on third-party SIH repositories

Public GitHub repositories implementing SIH26145 can be useful for learning and for seeing how other teams structure prototypes, but they are **not authoritative SIH specifications**. The official SIH problem statement should decide what your submission must satisfy.

---

# 94. Final recommendation for the team

Build in this order:

```text
WEEK 1
PCAP -> flow -> features -> first detector

WEEK 2
3–4 detectors -> alert schema -> dashboard

WEEK 3
remaining detectors -> ML -> correlation

WEEK 4
benchmark -> polish -> presentation -> Q&A
```

Most importantly:

> **Get one complete pipeline working early.**

A small system that genuinely goes:

```text
PCAP -> detection -> explainable alert -> dashboard
```

is far more valuable than six unfinished models.

---

# 95. Quick reference: what each team member should be able to explain

Every team member should know these 10 answers:

```text
1. What is unidirectional traffic?
2. Why is the system read-only?
3. What is a PCAP?
4. What is a flow?
5. Which features are extracted?
6. How is each threat detected?
7. Why are rules + ML used together?
8. How do encrypted sessions get analyzed without decryption?
9. How do you measure real-time performance?
10. What are the system's limitations?
```

If everyone can answer these cleanly, the project is much easier to defend.

---

# End

**Project core:**

> **Passive network telemetry + streaming flow analysis + explainable hybrid detection + read-only architecture + measurable performance.**
