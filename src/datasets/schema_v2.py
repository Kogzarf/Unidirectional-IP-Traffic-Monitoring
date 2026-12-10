"""Canonical feature and label contract for the UniShield flow dataset v2.

This module is deliberately data-free: it defines the schema, the source-column
aliases, and the explicit label mapping.  Build logic lives in build_v2.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

DATASET_VERSION = "2.0.0"
FEATURE_SCHEMA_VERSION = "2.0"

# ---------------------------------------------------------------------------
# Canonical feature contract
# ---------------------------------------------------------------------------

DType = Literal["int8", "int16", "int32", "int64", "float64"]


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    dtype: DType
    unit: str
    description: str
    source_2017: str
    source_2018: str
    derivation: str
    live_field: str | None
    live_status: str
    live_available: bool
    missing_policy: str
    leakage_note: str


def _f(
    name: str,
    dtype: DType,
    unit: str,
    description: str,
    source_2017: str,
    source_2018: str,
    derivation: str,
    live_field: str | None,
    live_status: str,
    live_available: bool,
    missing_policy: str,
    leakage_note: str = "Behavioural flow statistic; no identity or capture metadata.",
) -> FeatureSpec:
    return FeatureSpec(
        name=name,
        dtype=dtype,
        unit=unit,
        description=description,
        source_2017=source_2017,
        source_2018=source_2018,
        derivation=derivation,
        live_field=live_field,
        live_status=live_status,
        live_available=live_available,
        missing_policy=missing_policy,
        leakage_note=leakage_note,
    )


FEATURE_SPECS: tuple[FeatureSpec, ...] = (
    _f(
        "protocol_is_tcp", "int8", "boolean",
        "1 when the IP protocol number is 6 (TCP).",
        "Protocol", "Protocol", "Protocol == 6",
        "protocol", "implemented_with_adapter", True,
        "One-hot derived from protocol; rows with missing protocol are excluded.",
        "Protocol is behavioural, not an identity field.",
    ),
    _f(
        "protocol_is_udp", "int8", "boolean",
        "1 when the IP protocol number is 17 (UDP).",
        "Protocol", "Protocol", "Protocol == 17",
        "protocol", "implemented_with_adapter", True,
        "One-hot derived from protocol; rows with missing protocol are excluded.",
    ),
    _f(
        "protocol_is_other", "int8", "boolean",
        "1 when the IP protocol is present but neither TCP nor UDP.",
        "Protocol", "Protocol", "Protocol not in (6, 17)",
        "protocol", "implemented_with_adapter", True,
        "One-hot derived from protocol; rows with missing protocol are excluded.",
    ),
    _f(
        "flow_duration_seconds", "float64", "seconds",
        "Elapsed time between the first and last observed packet in the flow.",
        "Flow Duration", "Flow Duration", "Flow Duration / 1,000,000",
        "duration", "implemented", True,
        "Rows with missing or negative duration are excluded.",
    ),
    _f(
        "packet_count", "int64", "packets",
        "Total packets observed in both directions.",
        "Total Fwd Packets + Total Backward Packets",
        "Tot Fwd Pkts + Tot Bwd Pkts",
        "s2d_packet_count + d2s_packet_count",
        "packet_count", "implemented", True,
        "Rows with missing or negative counts are excluded.",
    ),
    _f(
        "byte_count", "int64", "bytes",
        "Total bytes observed in both directions.",
        "Fwd Packets Length Total + Bwd Packets Length Total",
        "TotLen Fwd Pkts + TotLen Bwd Pkts",
        "s2d_byte_count + d2s_byte_count",
        "byte_count", "implemented", True,
        "Rows with missing or negative byte counts are excluded.",
        "Live byte counts depend on the capture framing (L2 vs L3); see leakage audit.",
    ),
    _f(
        "s2d_packet_count", "int64", "packets",
        "Packets from the flow initiator to the responder (forward).",
        "Total Fwd Packets", "Tot Fwd Pkts", "raw value",
        "s2d_packet_count", "implemented", True,
        "Rows with missing or negative counts are excluded.",
    ),
    _f(
        "s2d_byte_count", "int64", "bytes",
        "Bytes from the flow initiator to the responder (forward).",
        "Fwd Packets Length Total", "TotLen Fwd Pkts", "raw value",
        "s2d_byte_count", "implemented", True,
        "Rows with missing or negative byte counts are excluded.",
    ),
    _f(
        "d2s_packet_count", "int64", "packets",
        "Packets from the responder back to the initiator (backward).",
        "Total Backward Packets", "Tot Bwd Pkts", "raw value",
        "d2s_packet_count", "implemented", True,
        "Rows with missing or negative counts are excluded.",
    ),
    _f(
        "d2s_byte_count", "int64", "bytes",
        "Bytes from the responder back to the initiator (backward).",
        "Bwd Packets Length Total", "TotLen Bwd Pkts", "raw value",
        "d2s_byte_count", "implemented", True,
        "Rows with missing or negative byte counts are excluded.",
    ),
    _f(
        "outbound_ratio", "float64", "ratio",
        "Smoothed forward-to-backward byte ratio: s2d / (d2s + 1).",
        "Fwd Packets Length Total, Bwd Packets Length Total",
        "TotLen Fwd Pkts, TotLen Bwd Pkts",
        "s2d_byte_count / (d2s_byte_count + 1.0)",
        "outbound_ratio", "implemented_with_adapter", True,
        "Never missing; the +1 denominator avoids Infinity for unidirectional flows.",
        "Direction is relative to the observed initiator; a capture-visibility artefact remains possible.",
    ),
    _f(
        "packets_per_second", "float64", "packets/second",
        "Flow packet rate computed from canonical counts and duration.",
        "Total Fwd Packets, Total Backward Packets, Flow Duration",
        "Tot Fwd Pkts, Tot Bwd Pkts, Flow Duration",
        "packet_count / duration_seconds when duration > 0, otherwise 0",
        "packets_per_second", "implemented", True,
        "Never missing; zero when duration is zero.",
    ),
    _f(
        "bytes_per_second", "float64", "bytes/second",
        "Flow byte rate computed from canonical counts and duration.",
        "Fwd Packets Length Total, Bwd Packets Length Total, Flow Duration",
        "TotLen Fwd Pkts, TotLen Bwd Pkts, Flow Duration",
        "byte_count / duration_seconds when duration > 0, otherwise 0",
        "bytes_per_second", "implemented", True,
        "Never missing; zero when duration is zero.",
    ),
    _f(
        "min_packet_size", "int32", "bytes",
        "Minimum observed packet length.",
        "Packet Length Min", "Pkt Len Min", "raw value",
        "min_packet_size", "implemented", True,
        "Rows with missing or negative packet sizes are excluded.",
    ),
    _f(
        "max_packet_size", "int32", "bytes",
        "Maximum observed packet length.",
        "Packet Length Max", "Pkt Len Max", "raw value",
        "max_packet_size", "implemented", True,
        "Rows with missing or negative packet sizes are excluded.",
    ),
    _f(
        "mean_packet_size", "float64", "bytes",
        "Mean packet length, recomputed from canonical bytes and packets.",
        "Fwd Packets Length Total, Bwd Packets Length Total, Total Fwd Packets, Total Backward Packets",
        "TotLen Fwd Pkts, TotLen Bwd Pkts, Tot Fwd Pkts, Tot Bwd Pkts",
        "byte_count / packet_count",
        "mean_packet_size", "implemented", True,
        "Rows with zero packets or missing sizes are excluded.",
    ),
    _f(
        "std_packet_size", "float64", "bytes",
        "Population standard deviation of packet length.",
        "Packet Length Std", "Pkt Len Std", "raw value",
        "std_packet_size", "implemented", True,
        "0 when packet_count < 2; otherwise train-median imputation if source is null.",
    ),
    _f(
        "iat_mean_seconds", "float64", "seconds",
        "Mean inter-arrival time between consecutive packets.",
        "Flow IAT Mean", "Flow IAT Mean", "Flow IAT Mean / 1,000,000",
        "iat_mean", "implemented", True,
        "0 when packet_count < 2; otherwise train-median imputation if source is null/negative.",
    ),
    _f(
        "iat_std_seconds", "float64", "seconds",
        "Standard deviation of packet inter-arrival times.",
        "Flow IAT Std", "Flow IAT Std", "Flow IAT Std / 1,000,000",
        "iat_std", "implemented", True,
        "0 when packet_count < 2; otherwise train-median imputation if source is null/negative.",
    ),
    _f(
        "iat_min_seconds", "float64", "seconds",
        "Minimum inter-arrival time.",
        "Flow IAT Min", "Flow IAT Min", "Flow IAT Min / 1,000,000",
        "iat_min", "implemented", True,
        "0 when packet_count < 2; otherwise train-median imputation if source is null/negative.",
    ),
    _f(
        "iat_max_seconds", "float64", "seconds",
        "Maximum inter-arrival time.",
        "Flow IAT Max", "Flow IAT Max", "Flow IAT Max / 1,000,000",
        "iat_max", "implemented", True,
        "0 when packet_count < 2; otherwise train-median imputation if source is null/negative.",
    ),
    _f(
        "iat_range_seconds", "float64", "seconds",
        "Difference between maximum and minimum inter-arrival time.",
        "Flow IAT Max, Flow IAT Min", "Flow IAT Max, Flow IAT Min",
        "iat_max_seconds - iat_min_seconds",
        "iat_range", "implemented", True,
        "0 when packet_count < 2; otherwise train-median imputation if a bound is null.",
    ),
    _f(
        "iat_cv", "float64", "ratio",
        "Coefficient of variation of inter-arrival times.",
        "Flow IAT Mean, Flow IAT Std", "Flow IAT Mean, Flow IAT Std",
        "iat_std_seconds / iat_mean_seconds when mean > 0, otherwise 0",
        "iat_cv", "implemented", True,
        "0 when mean is zero or packet_count < 2; otherwise train-median imputation if std is null.",
        "Live burstiness is mathematically identical to this field and is not duplicated.",
    ),
    _f(
        "syn_count", "int32", "packets",
        "Number of TCP SYN packets observed.",
        "SYN Flag Count", "SYN Flag Cnt", "raw value",
        "syn_count", "implemented", True,
        "Rows with missing or negative flag counts are excluded.",
    ),
    _f(
        "ack_count", "int32", "packets",
        "Number of TCP ACK packets observed.",
        "ACK Flag Count", "ACK Flag Cnt", "raw value",
        "ack_count", "implemented", True,
        "Rows with missing or negative flag counts are excluded.",
    ),
    _f(
        "rst_count", "int32", "packets",
        "Number of TCP RST packets observed.",
        "RST Flag Count", "RST Flag Cnt", "raw value",
        "rst_count", "implemented", True,
        "Rows with missing or negative flag counts are excluded.",
    ),
    _f(
        "fin_count", "int32", "packets",
        "Number of TCP FIN packets observed.",
        "FIN Flag Count", "FIN Flag Cnt", "raw value",
        "fin_count", "implemented", True,
        "Rows with missing or negative flag counts are excluded.",
    ),
    _f(
        "syn_ack_ratio", "float64", "ratio",
        "Smoothed ACK-to-SYN ratio: ack_count / (syn_count + 1).",
        "ACK Flag Count, SYN Flag Count", "ACK Flag Cnt, SYN Flag Cnt",
        "ack_count / (syn_count + 1.0)",
        "syn_ack_ratio", "implemented_with_adapter", True,
        "Never missing; the +1 denominator avoids Infinity when no SYN is present.",
    ),
    _f(
        "active_mean_seconds", "float64", "seconds",
        "Mean active (non-idle) period duration.",
        "Active Mean", "Active Mean", "Active Mean / 1,000,000",
        None, "reproducible_requires_extractor_change", False,
        "0 when packet_count < 2 or duration <= 0; otherwise train-median imputation.",
        "CICFlowMeter active/idle timeout semantics may differ from UniShield's future extractor.",
    ),
    _f(
        "active_std_seconds", "float64", "seconds",
        "Standard deviation of active period durations.",
        "Active Std", "Active Std", "Active Std / 1,000,000",
        None, "reproducible_requires_extractor_change", False,
        "0 when packet_count < 2 or duration <= 0; otherwise train-median imputation.",
    ),
    _f(
        "active_max_seconds", "float64", "seconds",
        "Maximum active period duration.",
        "Active Max", "Active Max", "Active Max / 1,000,000",
        None, "reproducible_requires_extractor_change", False,
        "0 when packet_count < 2 or duration <= 0; otherwise train-median imputation.",
    ),
    _f(
        "active_min_seconds", "float64", "seconds",
        "Minimum active period duration.",
        "Active Min", "Active Min", "Active Min / 1,000,000",
        None, "reproducible_requires_extractor_change", False,
        "0 when packet_count < 2 or duration <= 0; otherwise train-median imputation.",
    ),
    _f(
        "idle_mean_seconds", "float64", "seconds",
        "Mean idle period duration.",
        "Idle Mean", "Idle Mean", "Idle Mean / 1,000,000",
        None, "reproducible_requires_extractor_change", False,
        "0 when packet_count < 2 or duration <= 0; otherwise train-median imputation.",
    ),
    _f(
        "idle_std_seconds", "float64", "seconds",
        "Standard deviation of idle period durations.",
        "Idle Std", "Idle Std", "Idle Std / 1,000,000",
        None, "reproducible_requires_extractor_change", False,
        "0 when packet_count < 2 or duration <= 0; otherwise train-median imputation.",
    ),
    _f(
        "idle_max_seconds", "float64", "seconds",
        "Maximum idle period duration.",
        "Idle Max", "Idle Max", "Idle Max / 1,000,000",
        None, "reproducible_requires_extractor_change", False,
        "0 when packet_count < 2 or duration <= 0; otherwise train-median imputation.",
    ),
    _f(
        "idle_min_seconds", "float64", "seconds",
        "Minimum idle period duration.",
        "Idle Min", "Idle Min", "Idle Min / 1,000,000",
        None, "reproducible_requires_extractor_change", False,
        "0 when packet_count < 2 or duration <= 0; otherwise train-median imputation.",
    ),
)

FEATURE_NAMES: tuple[str, ...] = tuple(spec.name for spec in FEATURE_SPECS)
FEATURE_BY_NAME: dict[str, FeatureSpec] = {spec.name: spec for spec in FEATURE_SPECS}
FLOAT_FEATURES: tuple[str, ...] = tuple(
    spec.name for spec in FEATURE_SPECS if spec.dtype == "float64"
)

METADATA_COLUMNS: tuple[str, ...] = (
    "source_dataset",
    "capture_group",
    "source_file",
    "label_raw",
    "label_family",
    "label_model",
)

# Columns present in the audit file but never in model training data.
AUDIT_COLUMNS: tuple[str, ...] = (
    "exclusion_reason",
    "label_model_candidate",
    "feature_hash",
)

FORBIDDEN_FEATURE_TOKENS: tuple[str, ...] = (
    "ip", "src", "dst", "port", "flow_id", "timestamp", "time_stamp",
    "file", "filename", "date", "day", "host", "seen", "source",
    "dataset", "capture", "label",
)


def assert_schema_safe() -> None:
    """Fail fast if a name could leak identity/capture metadata."""
    assert len(FEATURE_NAMES) == len(set(FEATURE_NAMES)), "duplicate feature names"
    for name in FEATURE_NAMES:
        parts = set(re.split(r"[^a-z0-9]+", name.lower()))
        hits = parts.intersection(FORBIDDEN_FEATURE_TOKENS)
        if hits:
            raise AssertionError(f"feature {name!r} contains forbidden token(s): {sorted(hits)}")
        if name in METADATA_COLUMNS or name in AUDIT_COLUMNS:
            raise AssertionError(f"feature {name!r} collides with a metadata/audit column")


assert_schema_safe()


# ---------------------------------------------------------------------------
# Raw source aliases (2017 vs 2018 CICFlowMeter schemas)
# ---------------------------------------------------------------------------

RAW_ALIASES_2017: dict[str, str] = {
    "protocol": "Protocol",
    "flow_duration_us": "Flow Duration",
    "fwd_packets": "Total Fwd Packets",
    "bwd_packets": "Total Backward Packets",
    "fwd_bytes": "Fwd Packets Length Total",
    "bwd_bytes": "Bwd Packets Length Total",
    "packet_len_min": "Packet Length Min",
    "packet_len_max": "Packet Length Max",
    "packet_len_mean": "Packet Length Mean",
    "packet_len_std": "Packet Length Std",
    "iat_mean_us": "Flow IAT Mean",
    "iat_std_us": "Flow IAT Std",
    "iat_max_us": "Flow IAT Max",
    "iat_min_us": "Flow IAT Min",
    "syn_count": "SYN Flag Count",
    "ack_count": "ACK Flag Count",
    "rst_count": "RST Flag Count",
    "fin_count": "FIN Flag Count",
    "active_mean_us": "Active Mean",
    "active_std_us": "Active Std",
    "active_max_us": "Active Max",
    "active_min_us": "Active Min",
    "idle_mean_us": "Idle Mean",
    "idle_std_us": "Idle Std",
    "idle_max_us": "Idle Max",
    "idle_min_us": "Idle Min",
    "label_raw": "Label",
}

RAW_ALIASES_2018: dict[str, str] = {
    "protocol": "Protocol",
    "flow_duration_us": "Flow Duration",
    "fwd_packets": "Tot Fwd Pkts",
    "bwd_packets": "Tot Bwd Pkts",
    "fwd_bytes": "TotLen Fwd Pkts",
    "bwd_bytes": "TotLen Bwd Pkts",
    "packet_len_min": "Pkt Len Min",
    "packet_len_max": "Pkt Len Max",
    "packet_len_mean": "Pkt Len Mean",
    "packet_len_std": "Pkt Len Std",
    "iat_mean_us": "Flow IAT Mean",
    "iat_std_us": "Flow IAT Std",
    "iat_max_us": "Flow IAT Max",
    "iat_min_us": "Flow IAT Min",
    "syn_count": "SYN Flag Cnt",
    "ack_count": "ACK Flag Cnt",
    "rst_count": "RST Flag Cnt",
    "fin_count": "FIN Flag Cnt",
    "active_mean_us": "Active Mean",
    "active_std_us": "Active Std",
    "active_max_us": "Active Max",
    "active_min_us": "Active Min",
    "idle_mean_us": "Idle Mean",
    "idle_std_us": "Idle Std",
    "idle_max_us": "Idle Max",
    "idle_min_us": "Idle Min",
    "label_raw": "Label",
}

# Features that must be present and non-negative for a row to be valid.
CORE_REQUIRED_KEYS: tuple[str, ...] = (
    "protocol", "flow_duration_us", "fwd_packets", "bwd_packets",
    "fwd_bytes", "bwd_bytes", "packet_len_min", "packet_len_max",
    "packet_len_mean", "syn_count", "ack_count", "rst_count", "fin_count",
)
CORE_NONNEGATIVE_KEYS: tuple[str, ...] = CORE_REQUIRED_KEYS


# ---------------------------------------------------------------------------
# Explicit label mapping
# ---------------------------------------------------------------------------

LABEL_FAMILY_BY_NORMALIZED: dict[str, str] = {
    # BENIGN
    "benign": "BENIGN",
    # DDoS
    "ddos": "DDOS",
    "ddos attacks loic http": "DDOS",
    "ddos attack loic udp": "DDOS",
    "ddos attack hoic": "DDOS",
    # DoS (kept distinct from DDoS)
    "dos hulk": "DOS_OR_DDOS",
    "dos goldeneye": "DOS_OR_DDOS",
    "dos slowloris": "DOS_OR_DDOS",
    "dos slowhttptest": "DOS_OR_DDOS",
    "dos attacks hulk": "DOS_OR_DDOS",
    "dos attacks goldeneye": "DOS_OR_DDOS",
    "dos attacks slowloris": "DOS_OR_DDOS",
    "dos attacks slowhttptest": "DOS_OR_DDOS",
    # Credential brute force
    "ftp patator": "BRUTE_FORCE",
    "ssh patator": "BRUTE_FORCE",
    "ftp bruteforce": "BRUTE_FORCE",
    "ssh bruteforce": "BRUTE_FORCE",
    # Web attacks (including web brute force)
    "web attack brute force": "WEB_ATTACK",
    "web attack xss": "WEB_ATTACK",
    "web attack sql injection": "WEB_ATTACK",
    "brute force web": "WEB_ATTACK",
    "brute force xss": "WEB_ATTACK",
    "sql injection": "WEB_ATTACK",
    # Botnet (never C2_BEACON)
    "bot": "BOTNET",
    # Infiltration
    "infiltration": "INFILTRATION",
    "infilteration": "INFILTRATION",
    # Heartbleed
    "heartbleed": "HEARTBLEED",
    # Port scan
    "portscan": "PORT_SCAN",
}

KNOWN_LABEL_FAMILIES: frozenset[str] = frozenset(LABEL_FAMILY_BY_NORMALIZED.values())
CUSTOM_CLASSES: tuple[str, ...] = (
    "C2_BEACON", "DNS_TUNNEL", "DGA", "EXFILTRATION", "ENCRYPTED_ANOMALY",
)
HEADER_LABEL_NORMALIZED = "label"
UNKNOWN_FAMILY = "UNKNOWN"

_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def normalize_label(raw: object) -> str | None:
    """Normalize a raw label while preserving its semantic text."""
    if raw is None:
        return None
    text = str(raw).strip().lower()
    if not text:
        return None
    return _NON_ALNUM.sub(" ", text).strip()


def map_label(raw: object) -> tuple[str | None, str | None]:
    """Return (label_family, exclusion_reason) for a raw label.

    ``label_family`` is None only for blank/malformed header rows.  Unknown
    labels keep the family ``UNKNOWN`` and are excluded from model data.
    """
    norm = normalize_label(raw)
    if norm is None:
        return None, "BLANK_LABEL"
    if norm == HEADER_LABEL_NORMALIZED:
        return None, "MALFORMED_REPEATED_HEADER"
    family = LABEL_FAMILY_BY_NORMALIZED.get(norm)
    if family is None:
        return UNKNOWN_FAMILY, "UNMAPPED_LABEL"
    return family, None


# Explicitly documented feature exclusions. These are source columns that were
# considered and rejected, not silently forgotten.
EXCLUDED_SOURCE_FEATURES: dict[str, str] = {
    "Flow ID": "Direct host/flow identifier; identity leakage.",
    "Src IP": "Direct host identity; identity leakage.",
    "Dst IP": "Direct host identity; identity leakage.",
    "Src Port": "Raw port identity; absent from 2017 and inconsistent across 2018 files.",
    "Dst Port": "Raw port identity; absent from 2017 and inconsistent across 2018 files.",
    "Timestamp": "Capture time; temporal leakage and dataset fingerprinting.",
    "Fwd Header Length": "CICFlowMeter-specific; not emitted by live UniShield.",
    "Bwd Header Length": "CICFlowMeter-specific; not emitted by live UniShield.",
    "Fwd Packets/s": "Directional rate not emitted by live UniShield; derivable but not in current extractor.",
    "Bwd Packets/s": "Directional rate not emitted by live UniShield; derivable but not in current extractor.",
    "Fwd IAT Total": "Directional IAT total not emitted by live UniShield.",
    "Fwd IAT Mean": "Directional IAT statistic not emitted by live UniShield.",
    "Fwd IAT Std": "Directional IAT statistic not emitted by live UniShield.",
    "Fwd IAT Max": "Directional IAT statistic not emitted by live UniShield.",
    "Fwd IAT Min": "Directional IAT statistic not emitted by live UniShield.",
    "Bwd IAT Total": "Directional IAT total not emitted by live UniShield.",
    "Bwd IAT Mean": "Directional IAT statistic not emitted by live UniShield.",
    "Bwd IAT Std": "Directional IAT statistic not emitted by live UniShield.",
    "Bwd IAT Max": "Directional IAT statistic not emitted by live UniShield.",
    "Bwd IAT Min": "Directional IAT statistic not emitted by live UniShield.",
    "Fwd Packet Length Max": "Directional packet-size statistic not emitted by live UniShield.",
    "Fwd Packet Length Min": "Directional packet-size statistic not emitted by live UniShield.",
    "Fwd Packet Length Mean": "Directional packet-size statistic not emitted by live UniShield.",
    "Fwd Packet Length Std": "Directional packet-size statistic not emitted by live UniShield.",
    "Bwd Packet Length Max": "Directional packet-size statistic not emitted by live UniShield.",
    "Bwd Packet Length Min": "Directional packet-size statistic not emitted by live UniShield.",
    "Bwd Packet Length Mean": "Directional packet-size statistic not emitted by live UniShield.",
    "Bwd Packet Length Std": "Directional packet-size statistic not emitted by live UniShield.",
    "Flow Bytes/s": "Recomputed from canonical counts/duration to match live semantics.",
    "Flow Packets/s": "Recomputed from canonical counts/duration to match live semantics.",
    "Packet Length Variance": "Deterministic duplicate of std_packet_size (std squared).",
    "Average Packet Size": "Deterministic duplicate of mean_packet_size.",
    "Down/Up Ratio": "Different denominator semantics from live outbound_ratio; replaced by byte ratio.",
    "Fwd Avg Bytes/Bulk": "CICFlowMeter bulk heuristic; not emitted live; semantics ambiguous.",
    "Fwd Avg Packets/Bulk": "CICFlowMeter bulk heuristic; not emitted live; semantics ambiguous.",
    "Fwd Avg Bulk Rate": "CICFlowMeter bulk heuristic; not emitted live; semantics ambiguous.",
    "Bwd Avg Bytes/Bulk": "CICFlowMeter bulk heuristic; not emitted live; semantics ambiguous.",
    "Bwd Avg Packets/Bulk": "CICFlowMeter bulk heuristic; not emitted live; semantics ambiguous.",
    "Bwd Avg Bulk Rate": "CICFlowMeter bulk heuristic; not emitted live; semantics ambiguous.",
    "Subflow Fwd Packets": "CICFlowMeter subflow artefact; not emitted live.",
    "Subflow Fwd Bytes": "CICFlowMeter subflow artefact; not emitted live.",
    "Subflow Bwd Packets": "CICFlowMeter subflow artefact; not emitted live.",
    "Subflow Bwd Bytes": "CICFlowMeter subflow artefact; not emitted live.",
    "Init Fwd Win Bytes": "TCP window field; -1 sentinels and capture-stack dependence.",
    "Init Bwd Win Bytes": "TCP window field; -1 sentinels and capture-stack dependence.",
    "Fwd Act Data Packets": "Not tracked by live UniShield.",
    "Fwd Seg Size Min": "Not tracked by live UniShield; overlaps packet-size minimum.",
    "Fwd PSH Flags": "PSH not tracked by live UniShield.",
    "Bwd PSH Flags": "PSH not tracked by live UniShield.",
    "Fwd URG Flags": "URG not tracked by live UniShield.",
    "Bwd URG Flags": "URG not tracked by live UniShield.",
    "PSH Flag Count": "PSH count not tracked by live UniShield.",
    "URG Flag Count": "URG count not tracked by live UniShield.",
    "CWE Flag Count": "CWE count not tracked by live UniShield.",
    "ECE Flag Cnt": "ECE count not tracked by live UniShield.",
    "Fwd Seg Size Avg": "Directional segment average not tracked by live UniShield.",
    "Bwd Seg Size Avg": "Directional segment average not tracked by live UniShield.",
    "Pkt Size Avg": "Deterministic duplicate of mean_packet_size.",
    "Fwd Pkts/b Avg": "CICFlowMeter bulk heuristic; not emitted live.",
    "Fwd Byts/b Avg": "CICFlowMeter bulk heuristic; not emitted live.",
    "Fwd Blk Rate Avg": "CICFlowMeter bulk heuristic; not emitted live.",
    "Bwd Pkts/b Avg": "CICFlowMeter bulk heuristic; not emitted live.",
    "Bwd Byts/b Avg": "CICFlowMeter bulk heuristic; not emitted live.",
    "Bwd Blk Rate Avg": "CICFlowMeter bulk heuristic; not emitted live.",
}


def schema_document() -> dict[str, object]:
    """Build the serialisable feature-schema document."""
    return {
        "dataset_version": DATASET_VERSION,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "model_feature_count": len(FEATURE_SPECS),
        "model_features": [
            {
                "name": spec.name,
                "dtype": spec.dtype,
                "unit": spec.unit,
                "description": spec.description,
                "source_mapping": {
                    "cicids2017": spec.source_2017,
                    "cse_cic_ids2018": spec.source_2018,
                    "derivation": spec.derivation,
                },
                "live_unishield": {
                    "available": spec.live_available,
                    "field": spec.live_field,
                    "status": spec.live_status,
                },
                "missing_value_policy": spec.missing_policy,
                "leakage_note": spec.leakage_note,
            }
            for spec in FEATURE_SPECS
        ],
        "metadata_columns": list(METADATA_COLUMNS),
        "audit_columns": list(AUDIT_COLUMNS),
        "label_columns": {
            "label_raw": "Original source label, preserved verbatim.",
            "label_family": "Explicit mapped family, including excluded/unknown families.",
            "label_model": "Training target; null for excluded/ambiguous rows.",
        },
        "excluded_source_features": EXCLUDED_SOURCE_FEATURES,
        "feature_hash": {
            "algorithm": "polars struct hash over all canonical model features before imputation",
            "collision_note": "64-bit hash; collision probability is negligible for this row count and is audited.",
        },
    }
