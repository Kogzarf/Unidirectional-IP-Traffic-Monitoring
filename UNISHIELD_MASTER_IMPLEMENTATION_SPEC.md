# UniShield — Master Industry-Level Implementation Specification

**Project:** UniShield  
**SIH Problem Statement:** SIH26145 — AI-Based Detection of Cyber Threats in Unidirectional IP Traffic  
**Purpose:** Final implementation contract for taking the current prototype to a production-oriented, internationally competitive cybersecurity system.  
**Baseline assessed:** 29 September 2026  

> **Status vocabulary**
> - `[DONE]` = already implemented in the current codebase according to `IMPLEMENTED_FEATURES.md`.
> - `[BUILD]` = must be implemented or upgraded.
> - `[VERIFY]` = must be proven by an automated test, benchmark, artifact, or reproducible evidence.
> - `[DOC]` = must be documented as part of the final repository.
>
> **Completion rule:** The project is not considered finished merely because code exists. Every `[BUILD]` item must have implementation, automated verification where applicable, documentation, and a repeatable demonstration. Every external claim must be backed by measured evidence rather than a fabricated number.

---

## 0. Current Baseline — Do Not Rebuild What Already Works

The current implementation already has the SIH core pipeline: read-only PCAP replay, no active probing or packet injection, metadata-only encrypted traffic handling, streaming replay, bounded-latency measurement, structured alerts, eight threat detectors, a flow/feature/detection/correlation stack, FastAPI/WebSocket APIs, SQLite storage, and a React/TypeScript dashboard.

The latest implementation report records **143/143 tests passing** and a successful dashboard production build. It also identifies the remaining gaps in integration/regression/adversarial testing, latency percentiles, environment capture, documentation, dataset manifest/demo packaging, deployment, interoperability, and selected MLOps/explainability capabilities.

**Do not remove or weaken the existing one-way constraints while adding functionality.**

---

# 1. NON-NEGOTIABLE SYSTEM CONTRACT

## 1.1 One-way / passive boundary enforcement

- [DONE] PCAP-only read path for the current prototype.
- [DONE] No packet injection.
- [DONE] No active scan.
- [DONE] No outbound target probing.
- [DONE] No mitigation commands.
- [DONE] No payload decryption.
- [BUILD] Add a **hard data-plane egress guard** for production mode.
  - Monitoring processes must have no route to monitored-network destinations.
  - Production sensor container/process must run with a deny-by-default egress policy.
  - Management/UI traffic must use a separately documented management plane.
  - The detector must remain functional if all management-plane connectivity is unavailable.
- [BUILD] Add a **read-only sensor mode** with explicit runtime assertion that no socket-send API is reachable from the sensor process.
- [VERIFY] Add automated repository/static checks that fail CI if forbidden capabilities are introduced (raw socket send, packet transmit libraries, subprocess-based network commands, scan libraries, etc.).
- [VERIFY] Add runtime integration test proving a monitored event can generate an alert but cannot create outbound packet traffic.
- [DOC] Document deployment variants:
  - PCAP replay demo
  - SPAN/TAP mirror feed
  - hardware data-diode deployment
  - broker-fed unidirectional feed

## 1.2 Payload/privacy boundary

- [DONE] TLS processing is metadata-only.
- [DONE] `payload_inspected=false` is represented in alerts.
- [BUILD] Enforce a global **payload-never-required** design:
  - no plaintext body storage
  - no decrypted content storage
  - no content-based model feature
  - no secret/session-key processing
- [BUILD] Allow only protocol metadata required for detection: timestamps, lengths, headers/handshake metadata, DNS names/types where observable, TLS/QUIC metadata, TCP/IP flags and counters.
- [BUILD] Add an explicit `analysis_boundary` object to every alert/run describing exactly what was observed and what was not.
- [VERIFY] Test that feeding encrypted traffic cannot cause a decryption attempt or key lookup.

## 1.3 Determinism and reproducibility

- [BUILD] Pin runtime dependencies.
- [BUILD] Pin model/feature/config schema versions.
- [BUILD] Record Git commit, build identifier, Python/Node versions, OS, CPU, RAM, model hashes, dataset hashes, config hashes for every benchmark/model run.
- [BUILD] Make replay reproducible from the same PCAP, configuration, seed and model artifacts.
- [VERIFY] Same inputs + same version + same seed = same alert class/evidence within defined floating-point tolerance.

---

# 2. DATA INGESTION & SENSOR ADAPTER LAYER

## 2.1 Canonical event model

- [DONE] Immutable `PacketEvent` exists.
- [BUILD] Version the packet schema (`packet_schema_version`).
- [BUILD] Add optional fields for production telemetry without breaking current PCAP flows:
  - sensor_id
  - capture_interface / zone
  - VLAN ID / QinQ metadata
  - IPv4/IPv6 family
  - TTL / hop-limit
  - IP fragmentation metadata
  - DSCP/ECN
  - TCP window / retransmission indicators when derivable
  - packet capture offset / source record identifier
  - event_time_quality
- [BUILD] Define strict validation and normalization rules for every field.
- [VERIFY] Fuzz-test the parser with malformed/truncated packets, invalid lengths, extension headers, fragmentation, unusual flags and unsupported protocol layers.

## 2.2 IPv4 + IPv6 production coverage

- [BUILD] Full IPv4 handling.
- [BUILD] Full IPv6 handling including extension-header traversal.
- [BUILD] IPv6 fragmentation handling.
- [BUILD] IPv4 fragmentation handling.
- [BUILD] ICMP/ICMPv6 metadata handling.
- [BUILD] Graceful handling for GRE/VXLAN/VLAN encapsulation where observable.
- [VERIFY] Dedicated parser and regression PCAPs for each case.

## 2.3 Ingestion adapters

Implement a common adapter interface:

```text
Source Adapter -> Packet/Flow Normalizer -> Flow Engine -> Feature Engine -> Detection
```

- [DONE] PCAP/Scapy replay adapter.
- [BUILD] Live passive interface adapter (capture only; no transmit capability).
- [BUILD] Zeek-log adapter for `conn`, `dns`, `ssl/tsv`, `quic`-style metadata where available.
- [BUILD] NetFlow/IPFIX adapter.
- [BUILD] Kafka/Redpanda input adapter for environments where telemetry is delivered through a one-way broker path.
- [BUILD] Canonical adapter contract tests so every source produces equivalent internal semantics.
- [BUILD] Backpressure handling between adapters and the processing pipeline.
- [VERIFY] Same logical traffic represented in PCAP and flow telemetry must map to the same canonical field semantics as far as the source permits.

## 2.4 Capture integrity and provenance

- [BUILD] Create `data/manifests/manifest.yaml` or `.csv` for every dataset/PCAP.
- Each record must include:
  - unique capture ID
  - source/provenance
  - collection date/time if known
  - environment description
  - traffic/attack scenario
  - expected labels
  - capture duration
  - packet count
  - size
  - license/usage terms
  - preprocessing/mutation history
  - SHA-256
- [BUILD] SHA-256 verification before processing.
- [BUILD] Refuse or clearly flag mismatched/corrupted files.
- [BUILD] Keep original captures immutable.
- [BUILD] Maintain generated/mutated datasets separately from source captures.

---

# 3. FLOW ENGINE — PRODUCTION ROBUSTNESS

- [DONE] 5-tuple flow tracking.
- [DONE] Direction/visibility states.
- [DONE] Idle timeout and maximum flow age.
- [DONE] Flow count and byte/packet counters.
- [DONE] Active-flow detection.

## 3.1 Required upgrades

- [BUILD] Explicit **event time vs processing time**.
- [BUILD] Late/out-of-order packet handling.
- [BUILD] Duplicate packet handling.
- [BUILD] Fragment-aware accounting.
- [BUILD] TCP retransmission/out-of-order/handshake state where observable.
- [BUILD] Flow eviction policy with a measurable reason code.
- [BUILD] Memory-pressure mode that degrades predictably instead of failing catastrophically.
- [BUILD] Flow counters for:
  - packets seen
  - bytes seen
  - first/last seen
  - inter-arrival statistics
  - source/destination cardinality
  - protocol flags
  - DNS/TLS/QUIC metadata counts
  - packet-loss/unknown-data indicators where inferable
- [BUILD] Per-zone/per-interface flow contexts.
- [BUILD] Optional passive asset profile keyed by observed IP/subnet/service.
- [VERIFY] Stress test with millions of synthetic flow keys and bounded-memory assertions.

## 3.2 Visibility-aware confidence

- [DONE] Visibility enum and gating.
- [BUILD] Add an **evidence quality score** independent of threat confidence.
- [BUILD] Every detector must declare:
  - minimum visibility requirement
  - features unavailable under one-way observation
  - confidence penalties for missing directions
  - explicit "insufficient visibility" reason codes
- [VERIFY] The same attack replayed with missing return traffic must not be incorrectly represented as fully observed bidirectional evidence.

---

# 4. FEATURE ENGINE — INDUSTRY-GRADE METADATA ANALYTICS

Keep the current feature modules, but make the feature system versioned, typed, documented and reproducible.

## 4.1 Core flow features

- [DONE] Duration, packet/byte counts, rate, packet sizes, ports, protocol, direction and TCP flags.
- [BUILD] Quantiles: p50/p90/p95/p99 packet size and IAT.
- [BUILD] Burst length/count and burst-to-idle ratio.
- [BUILD] Connection attempt/completion ratios.
- [BUILD] TCP handshake completion/abnormal termination signals.
- [BUILD] Retransmission and reset indicators when derivable.
- [BUILD] Source/destination cardinality and entropy.
- [BUILD] Per-service and per-zone baselines.

## 4.2 Timing / beaconing

- [DONE] IAT statistics, burstiness, periodicity/autocorrelation.
- [BUILD] Multi-window timing signatures.
- [BUILD] Jitter-tolerant periodicity detection.
- [BUILD] Time scaling / clock-rate invariance features.
- [BUILD] Low-and-slow beaconing features.
- [BUILD] Connection phase/state features.
- [VERIFY] Test with deterministic, jittered, delayed and randomized beacon schedules.

## 4.3 DNS analytics

- [DONE] Query length, entropy, n-gram and character composition features.
- [BUILD] NXDOMAIN/response-rate statistics.
- [BUILD] Label-level entropy and per-label variance.
- [BUILD] Unique-domain and unique-subdomain cardinality.
- [BUILD] Query/response timing relationship.
- [BUILD] RR-type distribution.
- [BUILD] DoH/DoT visibility indicators where metadata permits.
- [BUILD] Baseline-aware DNS rarity score.
- [BUILD] Optional offline threat-intel/enrichment table for known benign/malicious domains; never perform per-event external lookups from the sensor.

## 4.4 DGA analytics

- [DONE] Domain structure heuristics.
- [BUILD] Multiple statistical DGA signals rather than a single score.
- [BUILD] NXDOMAIN burst analysis.
- [BUILD] Domain-length and character-distribution profiles.
- [BUILD] Domain-family clustering to avoid treating every long domain as DGA.
- [BUILD] Optional trained DGA classifier with independent validation corpus.
- [VERIFY] False-positive testing on CDN, telemetry, cloud and legitimate long-domain traffic.

## 4.5 TLS / encrypted-session metadata

- [DONE] TLS version and SNI metadata.
- [BUILD] JA3/JA3S where safely derivable.
- [BUILD] JA4-family metadata where safely derivable.
- [BUILD] Cipher-suite metadata.
- [BUILD] ALPN metadata.
- [BUILD] Certificate/handshake metadata without decryption when available.
- [BUILD] SNI/domain/IP consistency features.
- [BUILD] Session length and packet-size/timing sequence features.
- [BUILD] TLS version anomaly/legacy indicators.
- [BUILD] QUIC version/transport/handshake metadata where visible.
- [BUILD] Explicit uncertainty when encrypted metadata is incomplete.
- [VERIFY] Assert zero payload decryption under all encrypted-session test cases.

## 4.6 Reconnaissance / scanning

- [DONE] Fan-out, unique ports/hosts, RST/SYN-only statistics.
- [BUILD] Horizontal scan detection.
- [BUILD] Vertical scan detection.
- [BUILD] Block/segment scan detection.
- [BUILD] Distributed/slow scan detection.
- [BUILD] Service enumeration patterns.
- [BUILD] Port sequence and destination entropy features.
- [BUILD] Known-authorized scanner allowlist with expiry/audit trail.

## 4.7 Exfiltration analytics

- [DONE] Outbound/inbound ratio and volume with bidirectional gating.
- [BUILD] Multi-window upload progression.
- [BUILD] Long-duration low-rate exfiltration detection.
- [BUILD] Destination rarity and first-seen destination features.
- [BUILD] Burst/periodic chunking signatures.
- [BUILD] DNS-based exfil indicators.
- [BUILD] Web/cloud-service exfil indicators from metadata only.
- [BUILD] Exfil-over-C2 correlation.
- [VERIFY] Test slow, bursty, chunked and obfuscated exfil patterns.

## 4.8 DDoS / spoofing / reflection

- [DONE] SYN and UDP volumetric detection.
- [BUILD] Explicit spoofed-source flood analytics.
- [BUILD] Source-address cardinality/churn.
- [BUILD] Source/subnet diversity and abnormal distribution.
- [BUILD] Response-amplification ratio where request/response visibility permits.
- [BUILD] Known reflection-service signatures from passive evidence.
- [BUILD] TCP/UDP/ICMP volumetric families.
- [BUILD] Distributed low-rate flooding detection.
- [VERIFY] Regression scenarios for direct flood, reflection/amplification, spoof-like source distribution and mixed floods.

---

# 5. DETECTION ENGINE — FOUR-LAYER ARCHITECTURE

Maintain and formalize:

```text
Layer 1: deterministic rules
Layer 2: supervised classification
Layer 3: anomaly / novelty detection
Layer 4: correlation + incident reasoning
```

## 5.1 Rule engine

- [DONE] Eight current detectors.
- [BUILD] Standard detector interface returning:
  - detector_id/version
  - threat_class
  - evidence
  - raw score
  - confidence contribution
  - visibility requirement
  - threshold/config version
  - reason code
- [BUILD] Per-rule suppression/allowlisting with expiration.
- [BUILD] Rule hot-reload only through validated configuration, never arbitrary runtime code.
- [BUILD] Rule unit tests with boundary conditions.

## 5.2 Supervised ML

- [DONE] Random Forest training and Gradient Boosting option.
- [BUILD] Treat model probability as a probability **only after calibration**.
- [BUILD] Compare a small, defensible model family rather than accumulating unnecessary models.
  - Random Forest baseline
  - Gradient Boosting baseline
  - one additional strong tabular baseline if dependencies are acceptable
- [BUILD] Persist:
  - model artifact
  - feature schema
  - label encoder
  - training dataset hash
  - split manifest
  - random seed
  - library versions
  - training timestamp
  - Git commit
  - metrics
  - model card
- [BUILD] Model fallback mode: rules-only operation if model artifact is missing, invalid or incompatible.

## 5.3 Novelty / anomaly detection

- [DONE] Isolation Forest.
- [BUILD] Separate **unknown anomaly** from known threat classes.
- [BUILD] Establish benign baseline training data that is not contaminated by known attacks.
- [BUILD] Add novelty threshold tuning and false-positive measurement.
- [BUILD] Optional second novelty baseline only when it adds measurable value.

## 5.4 Evidence fusion

- [BUILD] Replace ad-hoc score summation with a documented fusion model.
- [BUILD] Keep rule score, model probability, anomaly score and final confidence separately.
- [BUILD] Store the exact contributions used to derive the final confidence.
- [BUILD] Weight evidence according to visibility and evidence quality.
- [VERIFY] Same evidence + same config/model version produces deterministic final confidence.

---

# 6. MODEL EVALUATION — FIX THE BIGGEST TRUST GAP

The current report records 100% holdout accuracy and 95.5% cross-validation F1 on the current dataset. Those numbers must **not** be presented as proof of real-world generalization by themselves.

## 6.1 Leakage-resistant evaluation

- [BUILD] Split by **capture/session/scenario group**, not only random flow rows.
- [BUILD] Prefer `StratifiedGroupKFold` or equivalent grouped methodology when labels permit.
- [BUILD] Add leave-one-capture-out evaluation.
- [BUILD] Add temporal holdout where timestamps are meaningful.
- [BUILD] Add cross-dataset/cross-environment holdout.
- [BUILD] Prevent identical or near-identical windows from crossing train/test boundaries.
- [VERIFY] Automated dataset-leakage report.

## 6.2 Required metrics

Report at minimum:

- accuracy
- macro F1
- weighted F1
- per-class precision
- per-class recall
- per-class F1
- confusion matrix
- ROC-AUC where meaningful
- PR-AUC where meaningful
- support/count per class
- false-positive rate on benign traffic
- false-positive alerts per hour
- false-positive alerts per GB / million packets
- detection rate by visibility state
- first-detection latency
- alert aggregation rate
- confidence calibration error

## 6.3 Statistical confidence

- [BUILD] Bootstrap confidence intervals for key metrics.
- [BUILD] Report dataset size and class support beside every metric.
- [BUILD] Report both aggregate and per-capture metrics.
- [BUILD] Do not use “100% accuracy” as the headline unless the evaluation protocol genuinely supports that claim and the evidence is shown.

## 6.4 Calibration

- [BUILD] Evaluate raw probability calibration.
- [BUILD] Implement Platt scaling and/or isotonic regression as appropriate.
- [BUILD] Report reliability curves.
- [BUILD] Report Expected Calibration Error (ECE) and Brier score.
- [BUILD] Store calibrator with the model artifact.

---

# 7. ADVERSARIAL / EVASION ROBUSTNESS

Build an **offline PCAP mutation test framework**. It must mutate data; it must never transmit packets.

Required transformations:

- [BUILD] source IP randomization
- [BUILD] destination IP randomization
- [BUILD] source-port randomization
- [BUILD] destination-port variation
- [BUILD] packet timing jitter
- [BUILD] burst smoothing
- [BUILD] time scaling
- [BUILD] packet reordering where semantically safe
- [BUILD] packet loss simulation
- [BUILD] duplicate packet simulation
- [BUILD] low-and-slow attack transformation
- [BUILD] distributed-source transformation
- [BUILD] legitimate-background traffic mixing
- [BUILD] benign look-alike traffic generation
- [BUILD] fragmentation/encapsulation variations where supported

For every mutation set:

- [VERIFY] expected threat remains known
- [VERIFY] detector recall is measured
- [VERIFY] false-positive impact is measured
- [VERIFY] degradation from the original capture is reported
- [DOC] mutation seed and parameters are recorded

---

# 8. REGRESSION + END-TO-END TESTING

## 8.1 Dedicated test hierarchy

Create and maintain:

```text
tests/
├── unit/
├── integration/
├── regression/
├── adversarial/
├── performance/
├── security/
├── api/
├── data_quality/
└── fixtures/
```

## 8.2 Mandatory end-to-end pipeline test

- [BUILD] Automated test:

```text
PCAP
 -> parser
 -> PacketEvent
 -> flow manager
 -> features
 -> rule detectors
 -> ML
 -> anomaly detector
 -> correlation
 -> AlertEvent
 -> database
 -> API
```

- [VERIFY] Assert expected alert class, minimum evidence, visibility, confidence bounds and no payload inspection.

## 8.3 Golden regression suite

- [BUILD] One golden scenario per threat class.
- [BUILD] Multiple benign golden scenarios.
- [BUILD] Store expected outcomes in machine-readable JSON/YAML.
- [VERIFY] CI compares actual vs expected detections.
- [VERIFY] CI detects accidental alert explosions and missing alerts.

## 8.4 Fault-injection tests

Simulate:

- corrupt PCAP
- parser exception
- unknown protocol
- model file missing
- corrupted model
- incompatible feature schema
- database unavailable
- database write failure
- WebSocket client disconnect
- full bounded queue
- flow-table saturation
- disk full / low-disk condition
- configuration syntax error
- invalid API payload
- extremely large but permitted input

Expected behavior must be documented for each case.

## 8.5 Coverage and quality gates

- [BUILD] Python unit/integration coverage threshold.
- [BUILD] TypeScript type-check and lint gate.
- [BUILD] Dead-code and unreachable-path checks where practical.
- [BUILD] Mutation testing for critical detector logic where practical.
- [VERIFY] CI fails on test, lint, type, security or schema-contract failures.

---

# 9. PERFORMANCE ENGINEERING & SLOs

## 9.1 Benchmark harness

Upgrade `scripts/benchmark.py` into a reproducible benchmark suite.

Capture automatically:

- CPU model and core count
- RAM
- operating system/kernel
- Python version
- Node version for dashboard builds
- dependency lock/hash
- Git commit
- model versions/hashes
- dataset/PCAP hashes
- configuration hash

Measure:

- packets/sec
- Mbps
- flows/sec
- active-flow peak
- alerts/sec
- parse latency
- feature latency
- rule latency
- ML latency
- correlation latency
- end-to-end event latency
- P50 latency
- P95 latency
- P99 latency
- peak RSS / allocated memory
- queue depth
- dropped/late events
- backpressure occurrences
- CPU utilization

## 9.2 Load levels

Run at increasing load until the system breaches its defined service objective.

The benchmark must show:

```text
load -> throughput -> latency -> CPU/RAM -> backlog -> drop/degrade behavior
```

Do not invent a throughput number. Define the target in configuration and publish the **measured achieved result** for the exact benchmark hardware.

## 9.3 Backpressure and overload behavior

- [BUILD] Bounded queues.
- [BUILD] Priority classes so critical signals are not starved by noisy low-priority events.
- [BUILD] Explicit drop/degrade policy.
- [BUILD] Counters for dropped packets/events/flows.
- [BUILD] Dashboard visibility of overload state.
- [VERIFY] Sustained overload test.

---

# 10. FALSE-POSITIVE CONTROL & BASELINE MANAGEMENT

This is critical for SOC realism.

- [BUILD] Passive baseline profiling per site/zone/subnet/service.
- [BUILD] Known-good application/service allowlists.
- [BUILD] Known scanner/monitoring-tool allowlists.
- [BUILD] Maintenance-window configuration.
- [BUILD] Alert suppression with:
  - scope
  - reason
  - owner
  - expiry
  - audit trail
- [BUILD] Rate-limited repeated alerts with aggregation rather than silent loss.
- [BUILD] Analyst feedback labels:
  - true positive
  - false positive
  - benign expected
  - insufficient evidence
  - needs review
- [BUILD] Feedback export for future retraining.
- [VERIFY] Every suppression action is auditable and reversible.

---

# 11. INCIDENT CORRELATION & INVESTIGATION

- [DONE] Incident grouping by source/time and deduplication.
- [BUILD] Multi-source correlation across:
  - same source
  - same destination
  - related domains
  - related ports
  - related flow windows
  - threat progression
- [BUILD] Attack progression state model.
- [BUILD] Incident timeline view.
- [BUILD] Alert-to-incident relationship graph.
- [BUILD] First-seen / last-seen tracking.
- [BUILD] Peak severity / peak confidence tracking.
- [BUILD] Related-host view.
- [BUILD] Evidence snapshot for every state transition.
- [BUILD] Analyst notes/tags without any automated mitigation capability.
- [BUILD] Exportable incident bundle containing structured metadata only unless a separately authorized raw-capture artifact is included.

---

# 12. MITRE ATT&CK ALIGNMENT

Map detections to ATT&CK techniques where the evidence genuinely supports the mapping.

Minimum mappings should cover applicable examples such as:

- **T1046 — Network Service Discovery** for recon/port scanning.
- **T1041 — Exfiltration Over C2 Channel** for exfiltration correlated with command-and-control behavior.
- **T1567 — Exfiltration Over Web Service** for applicable web/cloud-service exfiltration patterns.

For every mapping:

- [BUILD] technique ID
- [BUILD] technique name
- [BUILD] detector/analytic ID
- [BUILD] evidence required
- [BUILD] visibility constraints
- [BUILD] confidence/limitations
- [VERIFY] regression case showing why the mapping is emitted
- [DOC] source link to the current MITRE technique page

Do not force an ATT&CK label when the observed metadata does not support it.

---

# 13. EXPLAINABILITY & ANALYST TRUST

## 13.1 Rule explanations

- [DONE] Evidence array exists.
- [BUILD] Standardize evidence items as:
  - feature
  - observed value
  - threshold/baseline
  - contribution
  - explanation
  - visibility quality
- [BUILD] Human-readable “Why this fired” panel.

## 13.2 ML explanations

- [BUILD] SHAP or an equivalent local feature-attribution mechanism for the selected production model.
- [BUILD] Global feature importance.
- [BUILD] Per-alert top contributing features.
- [BUILD] Model/version references.
- [BUILD] Explanation confidence/limitations.

## 13.3 “Why not detected?”

- [BUILD] Provide structured non-detection reason codes for supported scenarios:
  - insufficient packet count
  - insufficient visibility
  - below threshold
  - insufficient persistence
  - conflicting benign evidence
  - model unavailable
  - anomaly score below cutoff

Never claim certainty about benignness merely because no alert was raised.

---

# 14. MODEL GOVERNANCE / MLOPS

## 14.1 Model registry

Create a lightweight registry with:

- model ID
- model version
- status (`candidate`, `validated`, `production`, `retired`)
- artifact SHA-256
- dataset manifest/hash
- feature schema version
- training code version / Git commit
- training timestamp
- environment
- hyperparameters
- metrics
- calibration metrics
- limitations
- approval/change record

## 14.2 Champion/challenger lifecycle

- [BUILD] Train candidate.
- [BUILD] Evaluate on locked validation/test data.
- [BUILD] Compare to current champion.
- [BUILD] Produce machine-readable evaluation report.
- [BUILD] Promote only when acceptance gates pass.
- [BUILD] Preserve previous model for rollback.
- [BUILD] Support shadow evaluation before promotion.

## 14.3 Drift monitoring

Monitor:

- feature distribution drift
- label distribution drift
- confidence drift
- alert-rate drift
- per-threat prevalence drift
- unknown/anomaly-rate drift

Use documented statistical measures such as PSI/JS/KL where appropriate.

- [BUILD] Define thresholds and actions for warning/critical drift.
- [VERIFY] Synthetic drift test demonstrates the monitor triggers correctly.

## 14.4 Data/feature contracts

- [BUILD] Feature names/types/ranges/version.
- [BUILD] Min/max or expected range checks.
- [BUILD] Null/inf policy.
- [BUILD] Backward-compatibility rules.
- [BUILD] Model refuses incompatible feature schema rather than producing silent garbage.

---

# 15. ALERT SCHEMA — FINAL STANDARD

Keep the existing `AlertEvent`, but extend it with versioned provenance and interoperability fields.

Required/strongly recommended fields:

```text
alert_id
alert_schema_version
timestamp
processing_timestamp
sensor_id
site_id / zone_id (optional deployment context)
flow_id
incident_id
src_ip
src_port
dst_ip
dst_port
protocol
threat_class
severity
confidence
confidence_type
raw_scores
detector_id
detector_version
evidence[]
evidence_quality
visibility
payload_inspected
analysis_boundary
limitations[]
attack_framework[]
model_id / model_version (when applicable)
feature_schema_version
config_version
pcap/capture_id (when applicable)
occurrence_count
first_seen
last_seen
suppression_state
```

- [BUILD] Add schema versioning.
- [BUILD] Publish JSON Schema/OpenAPI definition.
- [BUILD] Add compatibility tests for schema consumers.
- [VERIFY] Every generated alert validates against the published schema.

---

# 16. INTEROPERABILITY WITH REAL SOC TOOLING

## 16.1 OCSF mapping

- [BUILD] Map UniShield events/alerts to an OCSF-compatible representation.
- [BUILD] Preserve the native UniShield schema as the lossless internal form.
- [VERIFY] Round-trip tests for exported/imported fields.

## 16.2 STIX/TAXII

- [BUILD] Export selected threat intelligence/incident observations as STIX 2.1 where the semantics fit.
- [BUILD] Support import of curated offline STIX bundles for enrichment.
- [BUILD] Optional TAXII 2.1 connector in the management plane.
- [VERIFY] Validate produced STIX objects against the selected STIX 2.1 schema/validator.
- [SECURITY] No direct CTI lookup from the monitored data plane.

## 16.3 Syslog / CEF

- [BUILD] Structured Syslog output.
- [BUILD] CEF export for SIEM ingestion.
- [BUILD] Include correlation and detector identifiers.
- [BUILD] Document escaping and truncation rules.

## 16.4 Streaming output

- [BUILD] Kafka/Redpanda producer adapter for environments where a one-way broker path is available.
- [BUILD] Delivery guarantees and duplicate handling documented.
- [BUILD] Backpressure/queue behavior measured.

---

# 17. API & BACKEND — PRODUCTION HARDENING

The current FastAPI endpoints are a good prototype interface. Add:

- [DONE] health/status/alerts/metrics/replay endpoints.
- [BUILD] `/api/v1/...` versioning.
- [BUILD] OpenAPI/Swagger cleanup and endpoint descriptions.
- [BUILD] Request/response JSON schemas.
- [BUILD] Pagination for alert/incident listings.
- [BUILD] Filtering:
  - time range
  - threat class
  - severity
  - confidence
  - source/destination
  - protocol
  - detector
  - incident
  - visibility
- [BUILD] Sort/order semantics.
- [BUILD] Server-side rate limiting.
- [BUILD] Authentication.
- [BUILD] RBAC:
  - viewer
  - analyst
  - administrator
  - model/operator role as required
- [BUILD] Audit logging for administrative changes.
- [BUILD] Configurable CORS allowlist.
- [BUILD] Security headers.
- [BUILD] Request size limits.
- [BUILD] WebSocket authentication/authorization.
- [BUILD] Graceful shutdown.
- [BUILD] Readiness/liveness endpoints.
- [BUILD] Database migration framework.

---

# 18. DATABASE & STORAGE

## 18.1 Demo storage

- [DONE] SQLite support.

## 18.2 Production storage

- [BUILD] PostgreSQL support via repository abstraction.
- [BUILD] Schema migrations.
- [BUILD] Indexes for alert/incident time-series queries.
- [BUILD] Retention policies.
- [BUILD] Archival policy.
- [BUILD] Backup and restore scripts.
- [BUILD] Restore verification test.
- [BUILD] Database least-privilege account.

## 18.3 Tamper evidence

- [BUILD] Append-only audit/event chain using cryptographic hashes.
- Each event/alert record may reference:
  - previous record hash
  - current record hash
  - canonical serialized content
- [BUILD] Periodic Merkle-root or equivalent batch digest for evidence sets.
- [BUILD] Optional external anchoring only on the management plane if ever required.
- [VERIFY] Tamper a stored record and demonstrate integrity verification failure.

This gives the project a concrete integrity mechanism without adding blockchain merely for the sake of the theme.

---

# 19. DASHBOARD — SOC-QUALITY UX

Keep the current React/TypeScript dashboard, then add:

## 19.1 Operations overview

- [DONE] Live alerts and threat distribution.
- [BUILD] Current ingestion status.
- [BUILD] packets/sec, flows/sec, Mbps.
- [BUILD] queue/backpressure status.
- [BUILD] CPU/RAM.
- [BUILD] active flows.
- [BUILD] dropped/late events.
- [BUILD] model status/version.
- [BUILD] database health.
- [BUILD] last benchmark/result status.

## 19.2 Incident investigation

- [BUILD] incident timeline
- [BUILD] related alerts
- [BUILD] related hosts/domains/ports
- [BUILD] evidence expansion
- [BUILD] ATT&CK mapping
- [BUILD] visibility limitations
- [BUILD] confidence history
- [BUILD] first/last seen
- [BUILD] analyst notes and labels

## 19.3 Analytics

- [BUILD] threat trends over time
- [BUILD] alert volume by detector
- [BUILD] false-positive feedback rate
- [BUILD] confidence calibration chart
- [BUILD] visibility distribution
- [BUILD] top anomalous services/domains
- [BUILD] model drift status

## 19.4 Forensic-safe drilldown

- [BUILD] Flow-level timeline and packet statistics.
- [BUILD] Do not reveal/decrypt payload.
- [BUILD] Show exactly why a detector fired.
- [BUILD] Provide capture ID and reproducibility references when available.

## 19.5 Architecture audit

Retain the current audit panel and expand it to show:

```text
Active probe: NO
Packet transmit: NO
Mitigation: NO
Payload decryption: NO
Sensor egress to monitored zone: DENIED
Data source: PCAP / PASSIVE TAP / FLOW
```

---

# 20. OBSERVABILITY

Adopt a consistent observability design.

- [BUILD] Structured JSON logs for production.
- [BUILD] Correlation/request IDs.
- [BUILD] Metrics export.
- [BUILD] Tracing for API/replay/detection pipeline where practical.
- [BUILD] OpenTelemetry instrumentation for service telemetry.
- [BUILD] Standard metric names and units.
- [BUILD] Dashboard/system health alerts.
- [BUILD] Log redaction of sensitive values.
- [BUILD] Retention configuration.
- [VERIFY] Health telemetry still works during partial subsystem failure.

OpenTelemetry currently defines traces, metrics and logs as supported observability signals; use that model for consistent service telemetry rather than inventing incompatible monitoring semantics.

---

# 21. SECURITY OF UNISHIELD ITSELF

## 21.1 Threat model

Create `docs/THREAT_MODEL.md` covering:

- assets
- trust boundaries
- attacker capabilities
- attack surfaces
- abuse cases
- mitigations
- residual risks

Threat-model at least:

- malicious PCAP
- crafted packet parser input
- malicious API request
- dashboard compromise
- model poisoning
- dataset poisoning
- compromised model artifact
- config tampering
- database tampering
- log injection
- alert flooding
- resource exhaustion
- path traversal
- dependency compromise
- unauthorized analyst access

## 21.2 Application security

- [BUILD] Secure defaults.
- [BUILD] No arbitrary shell execution.
- [DONE] Safe parsing/input validation.
- [BUILD] Strict path allowlisting for PCAP imports.
- [BUILD] File size and decompression limits.
- [BUILD] Zip/tar bomb defenses if archive uploads are ever allowed.
- [BUILD] Secrets only through environment/secret manager.
- [BUILD] No secrets in Git.
- [BUILD] Dependency vulnerability scanning.
- [BUILD] Static analysis.
- [BUILD] Secret scanning.
- [BUILD] SBOM generation.
- [BUILD] Container image scanning.

## 21.3 Container hardening

- [BUILD] Non-root user.
- [BUILD] Read-only root filesystem where practical.
- [BUILD] Drop unnecessary Linux capabilities.
- [BUILD] Seccomp/AppArmor profile where deployment supports it.
- [BUILD] Resource CPU/memory limits.
- [BUILD] Dedicated volumes with least privilege.
- [BUILD] No Docker socket inside application containers.
- [BUILD] Explicit network policy.

---

# 22. DEPLOYMENT

## 22.1 Local developer deployment

- [BUILD] `docker-compose.yml` with reproducible services.
- [BUILD] One command to start backend + frontend + database.
- [BUILD] Health checks.
- [BUILD] Persistent but clearly separated demo data volumes.

## 22.2 Production-oriented deployment profile

Provide a documented reference deployment with:

- sensor
- management/API service
- database
- UI
- optional message broker
- optional observability stack

- [BUILD] Separate data-plane and management-plane network design.
- [BUILD] Explicit no-mitigation/no-transmit statement in deployment documentation.
- [BUILD] Configurable resource limits.
- [BUILD] Rolling upgrade procedure.
- [BUILD] Database migration procedure.
- [BUILD] Rollback procedure.
- [BUILD] Backup/restore procedure.

## 22.3 High availability / graceful degradation

- [BUILD] Service restart policy.
- [BUILD] Idempotent replay and ingestion processing.
- [BUILD] Model fallback.
- [BUILD] Database outage buffering where safe.
- [BUILD] UI outage must not stop detection.
- [BUILD] Observability outage must not stop detection.
- [VERIFY] Failure-injection tests for each dependency.

---

# 23. CI/CD & SUPPLY-CHAIN QUALITY

Create a CI workflow that runs on every change.

Minimum gates:

1. Python formatting/lint.
2. Python type checks.
3. Unit tests.
4. Integration tests.
5. Golden regression tests.
6. Adversarial tests.
7. Security/static scans.
8. Dependency vulnerability scan.
9. Frontend type-check/lint/build.
10. OpenAPI/schema validation.
11. Dataset manifest validation.
12. Benchmark smoke test.
13. Container build.
14. SBOM generation.

- [BUILD] Versioned release artifacts.
- [BUILD] Release notes.
- [BUILD] Build provenance.
- [BUILD] Artifact hashes.
- [BUILD] Model artifact hashes.
- [BUILD] Optional artifact signing for production releases.

---

# 24. DATASET ENGINEERING

The current dataset is useful for proving functionality but is not enough by itself to establish generalization.

## 24.1 Dataset composition

Create a broader corpus containing:

- benign web
- benign DNS
- benign mixed traffic
- normal encrypted traffic
- high-volume legitimate services
- SYN floods
- UDP floods
- reflection/amplification
- spoof-like source distributions
- fast scans
- slow scans
- distributed scans
- C2 periodic beacons
- jittered C2
- DNS tunneling
- DGA
- encrypted anomalies
- high-volume exfiltration
- low-and-slow exfiltration
- DNS/web exfil patterns
- unknown anomalies

## 24.2 Diversity

- [BUILD] Multiple captures per class.
- [BUILD] Different host/IP/port combinations.
- [BUILD] Different timing characteristics.
- [BUILD] Multiple attack intensities.
- [BUILD] Multiple benign environments.
- [BUILD] At least one independent evaluation source not used in training.

## 24.3 Labels and manifests

Every sample must define:

```text
capture_id
scenario_id
threat_class
start/end time
source/provenance
label confidence
visibility
transformation history
sha256
license
```

## 24.4 Dataset quality checks

- duplicate detection
- near-duplicate detection where practical
- NaN/inf checks
- invalid ranges
- label conflicts
- class counts
- temporal overlaps
- leakage detection
- hash verification

---

# 25. THREAT DETECTION ACCEPTANCE MATRIX

For every threat class, the implementation must contain all of these fields:

| Threat | Detector | Minimum evidence | Visibility rule | Regression PCAP | Adversarial variants | ATT&CK mapping (where applicable) | Per-class metrics |
|---|---|---|---|---|---|---|---|
| SYN flood | Required | SYN rate, SYN/ACK behavior, source distribution | Explicit | Required | Required | Documented where applicable | Required |
| UDP volumetric | Required | PPS/bytes/source distribution | Explicit | Required | Required | Documented where applicable | Required |
| Spoofed-source flood | Required | source churn/distribution + traffic impact | Explicit | Required | Required | Documented where applicable | Required |
| Reflection/amplification | Required | request/response asymmetry + volume | Bidirectional evidence where necessary | Required | Required | Documented where applicable | Required |
| Port scan/recon | Required | host/port fan-out + timing | Explicit | Required | Required | T1046 where supported | Required |
| C2 beaconing | Required | periodicity + jitter + persistence | Explicit | Required | Required | C2 mappings where supported | Required |
| DNS tunneling | Required | entropy/length/volume/timing | Explicit | Required | Required | Mapping only if evidence supports | Required |
| DGA | Required | domain statistics + NXDOMAIN/rarity | Explicit | Required | Required | Mapping only if evidence supports | Required |
| Encrypted anomaly | Required | TLS/QUIC metadata/timing | Metadata-only | Required | Required | Mapping only if evidence supports | Required |
| Data exfiltration | Required | directional volume + persistence + destination/context | Visibility-gated | Required | Required | T1041/T1567 where supported | Required |
| Unknown anomaly | Required | anomaly score + evidence quality | Explicit | Required | Required | No forced ATT&CK label | Required |

---

# 26. ATTACK SCENARIO & DEMO SYSTEM

Create a numbered demo pack with deterministic replay.

Required demo sequence:

1. System startup and health.
2. Architecture + one-way boundary proof.
3. Benign baseline.
4. SYN flood.
5. UDP flood.
6. spoofed-source / reflection scenario.
7. fast scan.
8. slow/distributed scan.
9. C2 beacon.
10. jittered C2.
11. DNS tunneling.
12. DGA.
13. encrypted anomaly.
14. high-rate exfiltration.
15. low-and-slow exfiltration.
16. correlation into incidents.
17. analyst drilldown and explanation.
18. overload/backpressure scenario.
19. model/version/provenance view.
20. clean shutdown / replay completion.

- [BUILD] `scripts/replay_demo.py` orchestrates this.
- [BUILD] Every scenario has expected output.
- [VERIFY] Demo replay can be run from a clean machine using documented commands.

---

# 27. OPERATOR EXPERIENCE / RUNBOOKS

Create `docs/RUNBOOK.md` with procedures for:

- installation
- startup
- health verification
- dataset import
- PCAP replay
- live passive capture setup
- alert investigation
- false-positive suppression
- analyst feedback
- model update
- model rollback
- config rollback
- database backup
- restore
- disk-pressure handling
- high-load handling
- parser failures
- sensor restart
- UI failure
- database failure
- security incident involving UniShield
- upgrade/downgrade

Every runbook command must be non-destructive unless explicitly documented and must preserve the passive-monitoring boundary.

---

# 28. DOCUMENTATION PACKAGE — DO NOT LEAVE THIS UNTIL THE END

The repository must contain:

```text
README.md
LICENSE
SECURITY.md
CONTRIBUTING.md
CHANGELOG.md

SIH26145_Full_Project_Blueprint.md
IMPLEMENTED_FEATURES.md
UNISHIELD_MASTER_IMPLEMENTATION_SPEC.md

docs/
├── ARCHITECTURE.md
├── DATA.md
├── DATASET_MANIFEST.md
├── MODELS.md
├── MODEL_CARD.md
├── MLOPS.md
├── ALERT_SCHEMA.md
├── API.md
├── BENCHMARK.md
├── PERFORMANCE.md
├── THREAT_COVERAGE.md
├── ATTACK_MAPPING.md
├── EXPLAINABILITY.md
├── LIMITATIONS.md
├── SECURITY.md
├── THREAT_MODEL.md
├── DEPLOYMENT.md
├── RUNBOOK.md
├── DEMO.md
├── TESTING.md
├── INTEROPERABILITY.md
└── PRIVACY.md

reports/
├── technical_report.md
├── evaluation_report.md
├── benchmark_report.md
└── model_evaluation_report.md

demo/
├── README.md
├── manifest.yaml
└── scenarios/...

scripts/
├── generate_pcaps.py
├── prepare_dataset.py
├── validate_dataset.py
├── benchmark.py
├── validate_alerts.py
├── train_all.py
└── replay_demo.py
```

## Documentation acceptance rule

- [VERIFY] Every command shown in README/DEMO docs is tested on a clean environment.
- [VERIFY] Every API endpoint documented actually exists.
- [VERIFY] Every metric shown in the report can be reproduced from a script.
- [VERIFY] Every model result has a corresponding dataset/model hash.
- [VERIFY] Every stated limitation is consistent with the implementation.

---

# 29. PRESENTATION / HACKATHON EVIDENCE PACKAGE

Prepare a final presentation demonstrating engineering evidence, not just screenshots.

Required evidence slides/sections:

- problem and operational constraint
- one-way architecture
- threat coverage
- feature engineering
- detection stack
- correlation
- alert schema
- ML evaluation protocol
- unseen-capture results
- false-positive results
- robustness testing
- performance benchmark
- SOC dashboard
- ATT&CK mappings
- explainability
- interoperability
- security architecture
- deployment model
- limitations
- future operational deployment path

Do not make unsupported claims such as “100% real-world detection.” Use exact measured datasets, scenarios, and limitations.

---

# 30. FINAL RELEASE / GO-LIVE CHECKLIST

The project is **NOT COMPLETE** until all of the following are true:

## Code

- [ ] All `[BUILD]` items in this document implemented or formally marked out-of-scope with a documented reason.
- [ ] No known broken imports/dead endpoints.
- [ ] Production configuration validates at startup.
- [ ] Model and feature versions are enforced.
- [ ] One-way restrictions cannot be bypassed by normal application paths.

## Detection

- [ ] All mandatory threat classes have detectors.
- [ ] Unknown anomaly class exists.
- [ ] Every detector has evidence and visibility requirements.
- [ ] Correlation works across related alerts.
- [ ] Deduplication prevents alert storms without silently hiding critical activity.

## ML

- [ ] Group/capture-aware evaluation complete.
- [ ] Independent holdout evaluated.
- [ ] Per-class precision/recall/F1 reported.
- [ ] PR-AUC/ROC-AUC used where appropriate.
- [ ] Calibration measured.
- [ ] Drift monitoring exists.
- [ ] Model registry/provenance exists.
- [ ] Rollback works.

## Data

- [ ] Dataset manifest complete.
- [ ] All files hashed.
- [ ] Provenance/license information recorded.
- [ ] Dataset leakage checks pass.
- [ ] Benign diversity expanded.
- [ ] Adversarial variants included.

## Testing

- [ ] Unit tests pass.
- [ ] Integration tests pass.
- [ ] Golden regression tests pass.
- [ ] Adversarial tests pass.
- [ ] Security tests pass.
- [ ] Fault-injection tests pass.
- [ ] API/schema tests pass.
- [ ] Frontend build/type/lint checks pass.

## Performance

- [ ] Benchmark environment auto-captured.
- [ ] P50/P95/P99 latency published.
- [ ] Throughput published.
- [ ] CPU/RAM published.
- [ ] Queue/backpressure published.
- [ ] Overload behavior published.
- [ ] Benchmark reproducible from a clean machine.

## Security

- [ ] Threat model complete.
- [ ] No packet transmission from sensor.
- [ ] No active probing.
- [ ] No payload decryption.
- [ ] Auth/RBAC enabled in production profile.
- [ ] Dependency/SAST/secret/container scans pass.
- [ ] SBOM generated.
- [ ] Database and audit integrity controls tested.

## Operations

- [ ] Docker Compose deployment works.
- [ ] Production-oriented deployment guide exists.
- [ ] Health/readiness/liveness work.
- [ ] Backup/restore tested.
- [ ] Failure behavior documented.
- [ ] Runbooks complete.

## SOC interoperability

- [ ] OCSF mapping complete.
- [ ] STIX 2.1 export/import path validated where used.
- [ ] CEF/Syslog export tested.
- [ ] Optional Kafka/Redpanda adapter tested if included.
- [ ] Zeek/NetFlow/IPFIX adapters conform to canonical schema if included.

## User interface

- [ ] Live dashboard works.
- [ ] Incident drilldown works.
- [ ] Explainability works.
- [ ] Health/overload/model status visible.
- [ ] One-way/no-decryption audit remains visible.
- [ ] Analyst annotation works.

## Documentation

- [ ] README works on a clean machine.
- [ ] Demo runs from one documented command sequence.
- [ ] Technical report complete.
- [ ] Evaluation report complete.
- [ ] Benchmark report complete.
- [ ] Model cards complete.
- [ ] Limitations are honest and current.

## Evidence

- [ ] Every claimed metric has a reproducible source.
- [ ] Every detector has at least one positive and one benign regression case.
- [ ] Every major limitation has a visible explanation.
- [ ] Every release artifact has a version/hash.

---

# 31. WHAT NOT TO ADD

Industry-level does **not** mean adding technology for decoration.

Do **not** add:

- blockchain solely because the SIH theme mentions blockchain,
- an LLM solely to call the project “AI-powered,”
- a huge deep-learning stack without measurable benefit,
- active scanning, exploitation, packet injection or mitigation,
- payload decryption,
- arbitrary internet lookups from the monitoring data plane,
- dozens of redundant ML models,
- unsupported “real-time” or “enterprise-scale” claims without benchmark evidence.

Every new component must have:

```text
Operational problem
    -> measurable benefit
    -> implementation
    -> tests
    -> benchmark/evidence
    -> documentation
```

---

# 32. RECOMMENDED IMPLEMENTATION ORDER

Execute in this order so the project becomes trustworthy before becoming larger.

### Phase A — Correctness foundation

1. Group-aware ML evaluation and leakage audit.
2. Golden end-to-end integration tests.
3. Golden regression suite.
4. Dataset manifest + SHA-256 provenance.
5. P50/P95/P99 benchmark and environment capture.
6. Explicit spoof/reflection DDoS coverage.
7. Unknown anomaly + visibility/evidence-quality handling.

### Phase B — Detection quality

8. Adversarial PCAP mutation harness.
9. TLS/QUIC metadata expansion.
10. DNS/DGA/exfil/C2 robustness upgrades.
11. False-positive baseline and allowlist/suppression lifecycle.
12. Calibration + explanation.

### Phase C — SOC integration

13. Incident timeline + investigation workflow.
14. ATT&CK mappings.
15. OCSF normalization.
16. STIX/TAXII interoperability.
17. CEF/Syslog and optional broker output.
18. Analyst feedback loop.

### Phase D — Production engineering

19. PostgreSQL + migrations + backups.
20. Auth/RBAC + audit.
21. OpenTelemetry/structured observability.
22. Docker Compose + hardened production profile.
23. CI/CD + SBOM + security scanning.
24. Model registry + champion/challenger + drift.
25. Data-plane egress enforcement.
26. Fault-injection and graceful-degradation testing.

### Phase E — Final submission proof

27. Full benchmark report.
28. Full model evaluation report.
29. Technical report.
30. Demo pack.
31. Presentation.
32. Clean-machine verification.
33. Final release/tag/hash.

---

# 33. DEFINITION OF “LITERALLY NOTHING LEFT”

UniShield reaches the final state only when there are **zero unresolved engineering gaps** in these dimensions:

```text
Functional correctness
Detection coverage
Generalization
Adversarial robustness
Performance
Scalability behavior
Reliability
Security
Privacy
Explainability
Data provenance
Model governance
Interoperability
Observability
Deployment
Operations
Testing
Documentation
Demo reproducibility
Release integrity
```

A green checklist without evidence is not completion. The final release must prove that the software works, measure how well it works, show where it does not work, preserve the one-way/passive boundary, and provide the artifacts needed for another engineer to reproduce the result.

---

# 34. REFERENCE BASIS

The implementation direction above is aligned with the following public standards/frameworks:

- NIST SP 800-94 — enterprise intrusion detection/prevention guidance and network-based IDPS considerations: https://csrc.nist.gov/pubs/sp/800/94/final
- NIST AI Risk Management Framework 1.0 — validity/reliability, security/resilience, accountability/transparency, explainability/interpretability and related trustworthiness characteristics: https://www.nist.gov/itl/ai-risk-management-framework
- MITRE ATT&CK T1046 — Network Service Discovery: https://attack.mitre.org/techniques/T1046/
- MITRE ATT&CK T1567 — Exfiltration Over Web Service: https://attack.mitre.org/techniques/T1567/
- OCSF — vendor-agnostic cybersecurity event schema framework: https://ocsf.io/
- OASIS STIX 2.1 — structured cyber threat information representation: https://www.oasis-open.org/standard/stix2-1/
- OASIS TAXII 2.1 — cyber threat information exchange protocol: https://www.oasis-open.org/standard/taxii-version-2-1/
- OpenTelemetry Signals — traces, metrics, logs and related observability concepts: https://opentelemetry.io/docs/concepts/signals/

These references are implementation guidance, not a claim that UniShield is automatically compliant with any standard merely by using a matching term. Compliance claims require the corresponding controls and evidence.

---

# 35. FINAL ENGINEERING PRINCIPLE

> **Do not add features until the system can prove them.**
>
> The final UniShield should be a passive, metadata-only, evidence-driven network threat detection platform whose claims are backed by reproducible datasets, leakage-resistant evaluation, adversarial testing, latency/throughput benchmarks, explainable alerts, operational controls, secure deployment, and SOC-compatible outputs.

---

# 36. LIVE PACKET CAPTURE (REAL-TIME INPUT)

## 36.1 Objective

Extend UniShield from PCAP-file replay to real-time packet capture from a live network interface, enabling continuous monitoring without an intermediate file-based workflow.

## 36.2 Architecture

The existing pipeline is source-agnostic — every downstream component (`FlowManager`, `FeaturePipeline`, detectors, correlation engine) consumes `PacketEvent` objects. Live capture introduces a new ingestion source that produces the same `PacketEvent` type:

```
Network Interface → scapy.sniff() → PacketParser.parse() → PacketEvent
                                                                ↓
                                                     FlowManager.process_packet()
                                                                ↓
                                                     FeaturePipeline.extract()
                                                                ↓
                                                     Detectors.detect()
                                                                ↓
                                                     AlertManager → Dashboard (WebSocket)
```

The only new component is `src/ingestion/live_capture.py`. No changes to parsers, flows, features, detectors, or alerts.

## 36.3 Prerequisites

| Requirement | Detail |
|---|---|
| **Npcap** | Windows libpcap-compatible driver. Must be installed with "WinPcap API-compatible Mode" enabled. Download: https://npcap.com/#download |
| **Administrator privileges** | Packet capture on Windows requires elevated process rights. Run the backend as admin or via `runas`. |
| **Single interface** | `sniff()` targets one network interface. For multi-interface deployments, run one capture per interface or use a mirrored SPAN port. |

## 36.4 Implementation — `LiveCaptureEngine`

```python
# src/ingestion/live_capture.py

import asyncio
import logging
import time
from typing import AsyncIterator, Callable, Optional

from scapy.all import AsyncSniffer, Packet

from src.packets.parser import PacketParser
from src.packets.schema import CaptureDirection, PacketEvent

logger = logging.getLogger(__name__)


class LiveCaptureEngine:
    """Captures packets from a live network interface and yields PacketEvents.

    Uses scapy.AsyncSniffer for non-blocking capture. Each raw scapy
    packet is passed through the same PacketParser used by ReplayEngine,
    producing identical PacketEvent objects.

    This is a READ-ONLY operation. No packets are injected back.
    """

    def __init__(
        self,
        interface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
        direction: CaptureDirection = CaptureDirection.UNKNOWN,
        packet_callback: Optional[Callable[[PacketEvent], None]] = None,
    ):
        self.interface = interface  # None = scapy's default
        self.bpf_filter = bpf_filter  # e.g. "tcp port 443"
        self.parser = PacketParser(direction=direction)
        self.packet_callback = packet_callback
        self._sniffer: Optional[AsyncSniffer] = None
        self._stopped = False
        self.stats = {
            "packets_captured": 0,
            "packets_parsed": 0,
            "packets_dropped": 0,
            "bytes_captured": 0,
            "start_time": 0.0,
            "end_time": 0.0,
        }

    def _process_raw_packet(self, pkt: Packet) -> None:
        """Callback for AsyncSniffer — parses raw packet and queues it."""
        if self._stopped:
            return
        self.stats["packets_captured"] += 1
        self.stats["bytes_captured"] += len(pkt)
        event = self.parser.parse(pkt)
        if event is None:
            self.stats["packets_dropped"] += 1
            return
        self.stats["packets_parsed"] += 1
        if self.packet_callback:
            self.packet_callback(event)

    async def start(self) -> None:
        """Start async packet capture on the specified interface."""
        self._stopped = False
        self.stats = {k: 0.0 if isinstance(v, float) else 0
                      for k, v in self.stats.items()}
        self.stats["start_time"] = time.monotonic()

        self._sniffer = AsyncSniffer(
            iface=self.interface,
            filter=self.bpf_filter,
            prn=self._process_raw_packet,
            store=False,
        )
        self._sniffer.start()
        logger.info("Live capture started on interface: %s", self.interface or "default")

    async def stop(self) -> None:
        """Stop packet capture."""
        self._stopped = True
        if self._sniffer:
            self._sniffer.stop()
        self.stats["end_time"] = time.monotonic()
        logger.info("Live capture stopped. %s", self.stats)

    async def events(self) -> AsyncIterator[PacketEvent]:
        """Yield PacketEvents as they arrive.

        This is an alternative to the callback model — use either
        packet_callback or events(), not both simultaneously.
        """
        queue: asyncio.Queue[Optional[PacketEvent]] = asyncio.Queue()

        def _enqueue(event: PacketEvent) -> None:
            queue.put_nowait(event)

        self.packet_callback = _enqueue
        await self.start()

        try:
            while not self._stopped:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=1.0)
                    yield event
                except asyncio.TimeoutError:
                    continue
        finally:
            await self.stop()
```

## 36.5 Backend Integration

Add two new FastAPI endpoints to `src/backend/app.py`:

| Endpoint | Method | Body | Description |
|---|---|---|---|
| `/capture/start` | POST | `{ "interface": "eth0", "bpf_filter": "tcp", "speed": 1 }` | Start live capture |
| `/capture/stop` | POST | `{}` | Stop live capture |

The capture task runs in the background via `asyncio.create_task`, feeding `PacketEvent`s into the same `FlowManager` → `FeaturePipeline` → detectors chain used by `_run_replay`.

## 36.6 Dashboard Changes

| Component | Change |
|---|---|
| `ReplayControls` | Add a "Live Capture" mode toggle. When active, show interface selector + BPF filter input instead of PCAP dropdown. Start/Stop buttons control `/capture/start` and `/capture/stop`. |
| `StatusBar` | Replay status shows "LIVE" with a red pulsing dot when capturing. |
| No new components | Reuse existing alert list, detail, charts — the data shape is identical. |

## 36.7 BPF Filter Examples

| Use Case | Filter |
|---|---|
| All TCP traffic | `tcp` |
| HTTP only | `tcp port 80` |
| DNS only | `udp port 53` |
| Specific host | `host 192.168.1.100` |
| Exclude management | `not port 22 and not port 3389` |

## 36.8 Limitations

| Limitation | Mitigation |
|---|---|
| Requires admin on Windows | Document in README; provide `runas` script or manifest |
| Single interface per sniffer | Use SPAN/mirror port for full visibility |
| No packet injection | Preserve unidirectional assumption — `capture_direction` defaults to `UNKNOWN` |
| CPU-bound at high PPS | Add ring buffer + drop counter; BPF filter to reduce volume |
| No PCAP export from live | Future: add ring buffer that dumps to PCAP on stop for reproducibility |

## 36.9 Testing

| Test | Method |
|---|---|
| Unit: `LiveCaptureEngine` | Mock `AsyncSniffer`, verify `_process_raw_packet` calls `PacketParser.parse` and yields correct `PacketEvent`s |
| Integration: capture + detect | Start capture on loopback, inject traffic via scapy `send()`, verify alerts fire |
| Smoke: `scripts/live_capture_test.py` | Start capture for 5s on loopback, generate synthetic traffic, assert alert count > 0 |

## 36.10 Future Enhancements

- **PCAP export**: Write captured packets to a rotating ring buffer file for replay/debugging
- **Multi-interface**: Aggregate `PacketEvent`s from multiple `AsyncSniffer` instances
- **eBPF integration**: Higher-performance kernel-level capture for 10Gbps+ links
- **Windowspcap**: Native Windows pcap provider for lower overhead than scapy's fallback

