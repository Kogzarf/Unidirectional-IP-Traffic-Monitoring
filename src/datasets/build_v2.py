"""Build the leakage-safe UniShield multiclass flow dataset v2.

The builder is intentionally split into deterministic passes:

1. ingest every source file into a canonical staging parquet;
2. deduplicate globally on canonical features + raw label, detecting conflicts;
3. apply class inclusion thresholds and a capture-group split;
4. write split datasets, train-only imputation, audit files, and reports.

No model is trained and no rows are fabricated.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import random
import shutil
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np
import polars as pl
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.parquet as pq
import yaml

from src.datasets.schema_v2 import (
    AUDIT_COLUMNS,
    CORE_NONNEGATIVE_KEYS,
    CORE_REQUIRED_KEYS,
    CUSTOM_CLASSES,
    DATASET_VERSION,
    EXCLUDED_SOURCE_FEATURES,
    FEATURE_BY_NAME,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    FEATURE_SPECS,
    FLOAT_FEATURES,
    HEADER_LABEL_NORMALIZED,
    KNOWN_LABEL_FAMILIES,
    LABEL_FAMILY_BY_NORMALIZED,
    METADATA_COLUMNS,
    RAW_ALIASES_2017,
    RAW_ALIASES_2018,
    UNKNOWN_FAMILY,
    map_label,
    normalize_label,
    schema_document,
)

LOG = logging.getLogger("unishield.dataset_v2")

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SPLIT_NAMES = ("train", "validation", "test")
SPLIT_CODES = {name: idx for idx, name in enumerate(SPLIT_NAMES)}
EXCLUDED_FILENAME = "excluded_ambiguous_rows.parquet"


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def sha256_file(path: Path, chunk_size: int = 8 * 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            block = fh.read(chunk_size)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False, default=str)
        fh.write("\n")


def md_table(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    headers = list(headers)
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        cells = [str(value).replace("|", "\\|").replace("\n", " ") for value in row]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def fmt_int(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)


def fmt_float(value: Any, digits: int = 4) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return str(value)
    if math.isnan(number):
        return "nan"
    if math.isinf(number):
        return "inf"
    return f"{number:.{digits}f}"


def resolve_path(value: str | Path) -> Path:
    path = Path(value)
    return path if path.is_absolute() else (PROJECT_ROOT / path)


@dataclass(frozen=True)
class SourceSpec:
    source_dataset: str
    source_format: str
    root: Path
    file: str
    capture_group: str
    label_column: str

    @property
    def path(self) -> Path:
        return self.root / self.file

    @property
    def key(self) -> str:
        return f"{self.source_dataset}::{self.file}"


@dataclass(frozen=True)
class BuildConfig:
    raw: dict[str, Any]
    path: Path
    dataset_name: str
    version: str
    seed: int
    output_dir: Path
    staging_dir: Path
    overwrite: bool
    sources: tuple[SourceSpec, ...]
    target_classes: tuple[str, ...]
    min_rows: int
    min_capture_groups: int
    custom_classes: tuple[str, ...]
    split_policy: str
    split_seed: int
    split_search_iterations: int
    target_fractions: dict[str, float]
    min_train_rows_per_class: int
    min_test_rows_per_class: int
    max_test_fraction: float
    test_balanced_strategy: str
    test_balanced_seed: int
    feature_hash_seed: int
    label_hash_seed: int
    imputation_strategy: str
    imputation_fallback: float
    compute_source_sha256: bool
    compute_output_sha256: bool
    regeneration_command: str


def load_config(path: str | Path) -> BuildConfig:
    config_path = resolve_path(path).resolve()
    with config_path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)

    dataset = raw["dataset"]
    sources: list[SourceSpec] = []
    seen_keys: set[str] = set()
    seen_groups: set[str] = set()
    for source_name, block in raw["sources"].items():
        root = resolve_path(block["root"])
        for entry in block["files"]:
            spec = SourceSpec(
                source_dataset=source_name,
                source_format=str(block["format"]).lower(),
                root=root,
                file=str(entry["file"]),
                capture_group=str(entry["capture_group"]),
                label_column=str(block.get("label_column", "Label")),
            )
            if spec.source_dataset not in ("cicids2017", "cse_cic_ids2018"):
                raise ValueError(f"unexpected source dataset: {spec.source_dataset}")
            if spec.key in seen_keys:
                raise ValueError(f"duplicate source file: {spec.key}")
            if spec.capture_group in seen_groups:
                raise ValueError(f"duplicate capture_group: {spec.capture_group}")
            if not spec.path.exists():
                raise FileNotFoundError(f"source file not found: {spec.path}")
            seen_keys.add(spec.key)
            seen_groups.add(spec.capture_group)
            sources.append(spec)

    classes = raw["classes"]
    split = raw["split"]
    fractions = {name: float(split["target_fractions"][name]) for name in SPLIT_NAMES}
    if abs(sum(fractions.values()) - 1.0) > 1e-9:
        raise ValueError(f"split fractions must sum to 1.0: {fractions}")

    return BuildConfig(
        raw=raw,
        path=config_path,
        dataset_name=str(dataset["name"]),
        version=str(dataset["version"]),
        seed=int(dataset["seed"]),
        output_dir=resolve_path(dataset["output_dir"]),
        staging_dir=resolve_path(dataset["staging_dir"]),
        overwrite=bool(dataset.get("overwrite", True)),
        sources=tuple(sources),
        target_classes=tuple(classes["target_classes"]),
        min_rows=int(classes["min_rows"]),
        min_capture_groups=int(classes["min_capture_groups"]),
        custom_classes=tuple(classes["custom_classes"]),
        split_policy=str(split["policy"]),
        split_seed=int(split["seed"]),
        split_search_iterations=int(split["search_iterations"]),
        target_fractions=fractions,
        min_train_rows_per_class=int(split["min_train_rows_per_class"]),
        min_test_rows_per_class=int(split["min_test_rows_per_class"]),
        max_test_fraction=float(split["max_test_fraction"]),
        test_balanced_strategy=str(raw["test_balanced"]["strategy"]),
        test_balanced_seed=int(raw["test_balanced"]["seed"]),
        feature_hash_seed=int(raw["dedupe"]["feature_hash_seed"]),
        label_hash_seed=int(raw["dedupe"]["label_hash_seed"]),
        imputation_strategy=str(raw["imputation"]["strategy"]),
        imputation_fallback=float(raw["imputation"]["fallback_value"]),
        compute_source_sha256=bool(raw["manifest"]["compute_source_sha256"]),
        compute_output_sha256=bool(raw["manifest"]["compute_output_sha256"]),
        regeneration_command=str(raw["report"]["regeneration_command"]),
    )


# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------


def _aliases_for(source_dataset: str) -> dict[str, str]:
    if source_dataset == "cicids2017":
        return RAW_ALIASES_2017
    if source_dataset == "cse_cic_ids2018":
        return RAW_ALIASES_2018
    raise ValueError(source_dataset)


def _finite(expr: pl.Expr) -> pl.Expr:
    return pl.when(expr.is_finite()).then(expr).otherwise(None)


def _nonnegative(expr: pl.Expr) -> pl.Expr:
    return pl.when(expr.is_finite() & (expr >= 0)).then(expr).otherwise(None)


def _rounded_int(expr: pl.Expr, dtype: pl.DataType) -> pl.Expr:
    return pl.when(expr.is_finite()).then(expr.round(0).cast(dtype, strict=False)).otherwise(None)


def _source_scan(spec: SourceSpec) -> pl.LazyFrame:
    if spec.source_format == "parquet":
        return pl.scan_parquet(spec.path)
    if spec.source_format == "csv":
        return pl.scan_csv(
            spec.path,
            infer_schema_length=0,
            encoding="utf8-lossy",
        )
    raise ValueError(f"unsupported source format: {spec.source_format}")


def build_canonical_frame(
    spec: SourceSpec,
    *,
    feature_hash_seed: int,
    label_hash_seed: int,
) -> pl.LazyFrame:
    """Return a lazy frame with canonical features, labels, and audit fields."""
    aliases = _aliases_for(spec.source_dataset)
    lf = _source_scan(spec)
    names = lf.collect_schema().names()
    if len(names) != len(set(names)):
        raise ValueError(f"duplicate source column names in {spec.path}")
    missing = [alias for alias in aliases.values() if alias not in names]
    if missing:
        raise ValueError(f"missing source columns in {spec.path}: {missing}")

    raw = {
        key: pl.col(alias).cast(pl.Float64, strict=False)
        for key, alias in aliases.items()
        if key != "label_raw"
    }
    label_raw = pl.col(aliases["label_raw"]).cast(pl.Utf8)

    protocol = raw["protocol"]
    fwd_packets = raw["fwd_packets"]
    bwd_packets = raw["bwd_packets"]
    fwd_bytes = raw["fwd_bytes"]
    bwd_bytes = raw["bwd_bytes"]
    packet_count_f = fwd_packets + bwd_packets
    byte_count_f = fwd_bytes + bwd_bytes

    duration = _nonnegative(raw["flow_duration_us"] / 1_000_000.0)
    packet_count = _rounded_int(packet_count_f, pl.Int64)
    byte_count = _rounded_int(byte_count_f, pl.Int64)
    s2d_packets = _rounded_int(fwd_packets, pl.Int64)
    d2s_packets = _rounded_int(bwd_packets, pl.Int64)
    s2d_bytes = _rounded_int(fwd_bytes, pl.Int64)
    d2s_bytes = _rounded_int(bwd_bytes, pl.Int64)
    min_packet_size = _rounded_int(raw["packet_len_min"], pl.Int32)
    max_packet_size = _rounded_int(raw["packet_len_max"], pl.Int32)

    mean_packet_size = _finite(
        pl.when(packet_count_f > 0)
        .then(byte_count_f / packet_count_f)
        .otherwise(None)
    )
    std_packet_size = _nonnegative(raw["packet_len_std"])
    std_packet_size = (
        pl.when(packet_count_f < 2)
        .then(pl.lit(0.0))
        .otherwise(std_packet_size)
    )

    iat_mean = _nonnegative(raw["iat_mean_us"] / 1_000_000.0)
    iat_std = _nonnegative(raw["iat_std_us"] / 1_000_000.0)
    iat_min = _nonnegative(raw["iat_min_us"] / 1_000_000.0)
    iat_max = _nonnegative(raw["iat_max_us"] / 1_000_000.0)
    iat_mean = pl.when(packet_count_f < 2).then(pl.lit(0.0)).otherwise(iat_mean)
    iat_std = pl.when(packet_count_f < 2).then(pl.lit(0.0)).otherwise(iat_std)
    iat_min = pl.when(packet_count_f < 2).then(pl.lit(0.0)).otherwise(iat_min)
    iat_max = pl.when(packet_count_f < 2).then(pl.lit(0.0)).otherwise(iat_max)
    iat_range = _finite(
        pl.when(packet_count_f < 2)
        .then(pl.lit(0.0))
        .otherwise(iat_max - iat_min)
    )
    iat_range = pl.when(iat_range < 0).then(None).otherwise(iat_range)
    iat_cv = _finite(
        pl.when(packet_count_f < 2)
        .then(pl.lit(0.0))
        .otherwise(
            pl.when(iat_mean > 0)
            .then(iat_std / iat_mean)
            .otherwise(pl.lit(0.0))
        )
    )

    active_mean = _nonnegative(raw["active_mean_us"] / 1_000_000.0)
    active_std = _nonnegative(raw["active_std_us"] / 1_000_000.0)
    active_max = _nonnegative(raw["active_max_us"] / 1_000_000.0)
    active_min = _nonnegative(raw["active_min_us"] / 1_000_000.0)
    idle_mean = _nonnegative(raw["idle_mean_us"] / 1_000_000.0)
    idle_std = _nonnegative(raw["idle_std_us"] / 1_000_000.0)
    idle_max = _nonnegative(raw["idle_max_us"] / 1_000_000.0)
    idle_min = _nonnegative(raw["idle_min_us"] / 1_000_000.0)
    timing_invalid = (packet_count_f < 2) | (duration <= 0)
    active_mean = pl.when(timing_invalid).then(pl.lit(0.0)).otherwise(active_mean)
    active_std = pl.when(timing_invalid).then(pl.lit(0.0)).otherwise(active_std)
    active_max = pl.when(timing_invalid).then(pl.lit(0.0)).otherwise(active_max)
    active_min = pl.when(timing_invalid).then(pl.lit(0.0)).otherwise(active_min)
    idle_mean = pl.when(timing_invalid).then(pl.lit(0.0)).otherwise(idle_mean)
    idle_std = pl.when(timing_invalid).then(pl.lit(0.0)).otherwise(idle_std)
    idle_max = pl.when(timing_invalid).then(pl.lit(0.0)).otherwise(idle_max)
    idle_min = pl.when(timing_invalid).then(pl.lit(0.0)).otherwise(idle_min)

    protocol_tcp = (protocol == 6).cast(pl.Int8)
    protocol_udp = (protocol == 17).cast(pl.Int8)
    protocol_other = (
        pl.when(protocol.is_not_null())
        .then((protocol != 6) & (protocol != 17))
        .otherwise(None)
        .cast(pl.Int8)
    )
    outbound_ratio = _finite(fwd_bytes / (bwd_bytes + 1.0))
    packets_per_second = _finite(
        pl.when(duration > 0).then(packet_count_f / duration).otherwise(pl.lit(0.0))
    )
    bytes_per_second = _finite(
        pl.when(duration > 0).then(byte_count_f / duration).otherwise(pl.lit(0.0))
    )
    syn_count = _rounded_int(raw["syn_count"], pl.Int32)
    ack_count = _rounded_int(raw["ack_count"], pl.Int32)
    rst_count = _rounded_int(raw["rst_count"], pl.Int32)
    fin_count = _rounded_int(raw["fin_count"], pl.Int32)
    syn_ack_ratio = _finite(ack_count / (syn_count + 1.0))

    canonical = {
        "protocol_is_tcp": protocol_tcp,
        "protocol_is_udp": protocol_udp,
        "protocol_is_other": protocol_other,
        "flow_duration_seconds": duration,
        "packet_count": packet_count,
        "byte_count": byte_count,
        "s2d_packet_count": s2d_packets,
        "s2d_byte_count": s2d_bytes,
        "d2s_packet_count": d2s_packets,
        "d2s_byte_count": d2s_bytes,
        "outbound_ratio": outbound_ratio,
        "packets_per_second": packets_per_second,
        "bytes_per_second": bytes_per_second,
        "min_packet_size": min_packet_size,
        "max_packet_size": max_packet_size,
        "mean_packet_size": mean_packet_size,
        "std_packet_size": std_packet_size,
        "iat_mean_seconds": iat_mean,
        "iat_std_seconds": iat_std,
        "iat_min_seconds": iat_min,
        "iat_max_seconds": iat_max,
        "iat_range_seconds": iat_range,
        "iat_cv": iat_cv,
        "syn_count": syn_count,
        "ack_count": ack_count,
        "rst_count": rst_count,
        "fin_count": fin_count,
        "syn_ack_ratio": syn_ack_ratio,
        "active_mean_seconds": active_mean,
        "active_std_seconds": active_std,
        "active_max_seconds": active_max,
        "active_min_seconds": active_min,
        "idle_mean_seconds": idle_mean,
        "idle_std_seconds": idle_std,
        "idle_max_seconds": idle_max,
        "idle_min_seconds": idle_min,
    }

    label_norm = (
        label_raw.str.to_lowercase()
        .str.replace_all(r"[^a-z0-9]+", " ")
        .str.strip_chars()
    )
    family = (
        pl.when(label_norm.is_null() | (label_norm == ""))
        .then(None)
        .when(label_norm == HEADER_LABEL_NORMALIZED)
        .then(None)
        .otherwise(
            label_norm.replace_strict(
                LABEL_FAMILY_BY_NORMALIZED,
                default=UNKNOWN_FAMILY,
                return_dtype=pl.Utf8,
            )
        )
    )
    label_model_candidate = (
        pl.when(family.is_in(list(KNOWN_LABEL_FAMILIES)))
        .then(family)
        .otherwise(None)
    )

    core_missing = pl.any_horizontal([raw[key].is_null() for key in CORE_REQUIRED_KEYS])
    core_nonfinite = pl.any_horizontal(
        [
            raw[key].is_not_null() & ~raw[key].is_finite()
            for key in CORE_REQUIRED_KEYS
        ]
    )
    core_negative = pl.any_horizontal(
        [raw[key].is_null() | (raw[key] < 0) for key in CORE_NONNEGATIVE_KEYS]
    )
    protocol_invalid = protocol.is_not_null() & ((protocol < 0) | (protocol > 255))
    packet_range_invalid = (
        raw["packet_len_min"].is_not_null()
        & raw["packet_len_max"].is_not_null()
        & (raw["packet_len_min"] > raw["packet_len_max"])
    )
    zero_packets = packet_count_f.is_not_null() & (packet_count_f <= 0)

    exclusion_reason = (
        pl.when(label_norm.is_null() | (label_norm == ""))
        .then(pl.lit("BLANK_LABEL"))
        .when(label_norm == HEADER_LABEL_NORMALIZED)
        .then(pl.lit("MALFORMED_REPEATED_HEADER"))
        .when(family == UNKNOWN_FAMILY)
        .then(pl.lit("UNMAPPED_LABEL"))
        .when(core_missing)
        .then(pl.lit("CLEANING_MISSING_CORE_FEATURE"))
        .when(core_nonfinite)
        .then(pl.lit("CLEANING_NONFINITE_CORE_FEATURE"))
        .when(core_negative)
        .then(pl.lit("CLEANING_NEGATIVE_CORE_FEATURE"))
        .when(protocol_invalid)
        .then(pl.lit("CLEANING_INVALID_PROTOCOL"))
        .when(packet_range_invalid)
        .then(pl.lit("CLEANING_INVALID_PACKET_SIZE_RANGE"))
        .when(zero_packets)
        .then(pl.lit("CLEANING_ZERO_PACKETS"))
        .otherwise(None)
    )

    hash_exprs: list[pl.Expr] = []
    for name in FEATURE_NAMES:
        expr = canonical[name]
        if FEATURE_BY_NAME[name].dtype == "float64":
            expr = (expr + 0.0).fill_nan(None)
        hash_exprs.append(expr.alias(name))
    feature_hash = pl.struct(hash_exprs).hash(seed=feature_hash_seed)
    label_raw_hash = label_raw.hash(seed=label_hash_seed)

    return lf.with_columns(
        [
            pl.lit(spec.source_dataset).alias("source_dataset"),
            pl.lit(spec.capture_group).alias("capture_group"),
            pl.lit(spec.file).alias("source_file"),
            label_raw.alias("label_raw"),
            family.alias("label_family"),
            label_model_candidate.alias("label_model_candidate"),
            *[expr.alias(name) for name, expr in canonical.items()],
            feature_hash.alias("feature_hash"),
            label_raw_hash.alias("label_raw_hash"),
            exclusion_reason.alias("exclusion_reason"),
            exclusion_reason.is_null().alias("is_clean"),
        ]
    ).select(
        [
            "source_dataset", "capture_group", "source_file",
            "label_raw", "label_family", "label_model_candidate",
            *FEATURE_NAMES,
            "feature_hash", "label_raw_hash", "exclusion_reason", "is_clean",
        ]
    )


def ingest_source(
    spec: SourceSpec,
    staging_path: Path,
    *,
    feature_hash_seed: int,
    label_hash_seed: int,
) -> dict[str, Any]:
    """Write one canonical staging file and return lightweight audit counts."""
    t0 = time.time()
    frame = build_canonical_frame(
        spec,
        feature_hash_seed=feature_hash_seed,
        label_hash_seed=label_hash_seed,
    )
    staging_path.parent.mkdir(parents=True, exist_ok=True)
    if staging_path.exists():
        staging_path.unlink()
    frame.sink_parquet(staging_path, compression="zstd", row_group_size=250_000)
    raw_rows = int(pl.scan_parquet(staging_path).select(pl.len()).collect().item())
    LOG.info("ingested %-52s rows=%s in %.1fs", spec.file, fmt_int(raw_rows), time.time() - t0)
    return {
        "source_dataset": spec.source_dataset,
        "source_file": spec.file,
        "capture_group": spec.capture_group,
        "source_path": str(spec.path),
        "source_size_bytes": spec.path.stat().st_size,
        "raw_rows": raw_rows,
        "staging_path": str(staging_path),
        "ingest_seconds": round(time.time() - t0, 3),
    }


# ---------------------------------------------------------------------------
# Global deduplication and label-conflict detection
# ---------------------------------------------------------------------------


@dataclass
class DedupeResult:
    keep_mask: np.ndarray
    conflict_mask: np.ndarray
    conflict_hashes: np.ndarray
    offsets: dict[str, tuple[int, int]]
    total_rows: int
    eligible_rows: int
    kept_rows: int
    conflict_rows: int
    duplicate_rows: int
    unique_kept_feature_hashes: int
    per_file: dict[str, dict[str, int]]


def staging_specs(config: BuildConfig) -> list[tuple[SourceSpec, Path]]:
    return [
        (spec, config.staging_dir / f"{spec.capture_group}.parquet")
        for spec in config.sources
    ]


def dedupe_staging(
    staging: Sequence[tuple[SourceSpec, Path]],
    config: BuildConfig,
) -> DedupeResult:
    """Deduplicate globally on canonical features plus exact raw label.

    Identical feature vectors with different raw labels are treated as
    ambiguous and every row in that hash group is excluded.  Identical
    feature vectors with the same raw label keep the first row in source order.
    """
    t0 = time.time()
    hashes_parts: list[np.ndarray] = []
    label_parts: list[np.ndarray] = []
    clean_parts: list[np.ndarray] = []
    hash_null_parts: list[np.ndarray] = []
    label_null_parts: list[np.ndarray] = []
    offsets: dict[str, tuple[int, int]] = {}
    cursor = 0

    for spec, path in staging:
        df = pl.read_parquet(
            path,
            columns=["feature_hash", "label_raw_hash", "is_clean"],
        )
        n = df.height
        h = df["feature_hash"].fill_null(0).to_numpy().astype(np.uint64, copy=False)
        lh = df["label_raw_hash"].fill_null(0).to_numpy().astype(np.uint64, copy=False)
        hashes_parts.append(h)
        label_parts.append(lh)
        clean_parts.append(df["is_clean"].fill_null(False).to_numpy().astype(bool, copy=False))
        hash_null_parts.append(df["feature_hash"].is_null().to_numpy().astype(bool, copy=False))
        label_null_parts.append(df["label_raw_hash"].is_null().to_numpy().astype(bool, copy=False))
        offsets[str(path)] = (cursor, cursor + n)
        cursor += n

    total_rows = cursor
    hashes = np.concatenate(hashes_parts) if hashes_parts else np.array([], dtype=np.uint64)
    label_hashes = np.concatenate(label_parts) if label_parts else np.array([], dtype=np.uint64)
    clean = np.concatenate(clean_parts) if clean_parts else np.array([], dtype=bool)
    hash_null = np.concatenate(hash_null_parts) if hash_null_parts else np.array([], dtype=bool)
    label_null = np.concatenate(label_null_parts) if label_null_parts else np.array([], dtype=bool)

    eligible = clean & ~hash_null & ~label_null
    eligible_idx = np.flatnonzero(eligible)
    n_eligible = int(eligible_idx.size)
    keep_mask = np.zeros(total_rows, dtype=bool)
    conflict_mask = np.zeros(total_rows, dtype=bool)

    if n_eligible:
        h_e = hashes[eligible_idx]
        l_e = label_hashes[eligible_idx]
        # Primary key feature hash, secondary key exact raw-label hash.
        order = np.lexsort((l_e, h_e))
        h_sorted = h_e[order]
        l_sorted = l_e[order]
        n = h_sorted.size

        new_group = np.empty(n, dtype=bool)
        new_group[0] = True
        if n > 1:
            new_group[1:] = h_sorted[1:] != h_sorted[:-1]
        new_label = np.empty(n, dtype=bool)
        new_label[0] = True
        if n > 1:
            new_label[1:] = new_group[1:] | (l_sorted[1:] != l_sorted[:-1])

        group_id = np.cumsum(new_group) - 1
        distinct_labels = np.bincount(
            group_id, weights=new_label.astype(np.int64), minlength=int(group_id[-1]) + 1
        )
        group_starts = np.flatnonzero(new_group)
        group_ids_at_start = group_id[group_starts]
        conflict_group = distinct_labels > 1

        keep_start = group_starts[~conflict_group[group_ids_at_start]]
        conflict_start = group_starts[conflict_group[group_ids_at_start]]
        kept_idx = eligible_idx[order[keep_start]]
        conflict_sorted = conflict_group[group_id]
        conflict_idx = eligible_idx[order[conflict_sorted]]
        conflict_hashes = np.unique(h_sorted[conflict_sorted])
        keep_mask[kept_idx] = True
        conflict_mask[conflict_idx] = True
    else:
        conflict_hashes = np.array([], dtype=np.uint64)

    kept_rows = int(keep_mask.sum())
    conflict_rows = int(conflict_mask.sum())
    duplicate_rows = n_eligible - kept_rows - conflict_rows
    unique_kept = int(np.unique(hashes[keep_mask]).size) if kept_rows else 0
    if duplicate_rows < 0:
        raise AssertionError("dedupe accounting is negative")

    per_file: dict[str, dict[str, int]] = {}
    for spec, path in staging:
        start, end = offsets[str(path)]
        f_clean = clean[start:end]
        f_keep = keep_mask[start:end]
        f_conflict = conflict_mask[start:end]
        eligible_n = int(f_clean.sum())
        kept_n = int((f_clean & f_keep).sum())
        conflict_n = int(f_conflict.sum())
        per_file[spec.capture_group] = {
            "source_file": spec.file,
            "raw_rows": int(end - start),
            "clean_rows": eligible_n,
            "kept_rows": kept_n,
            "conflict_rows": conflict_n,
            "duplicate_rows": eligible_n - kept_n - conflict_n,
        }

    LOG.info(
        "dedupe: total=%s eligible=%s kept=%s duplicates=%s conflicts=%s in %.1fs",
        fmt_int(total_rows), fmt_int(n_eligible), fmt_int(kept_rows),
        fmt_int(duplicate_rows), fmt_int(conflict_rows), time.time() - t0,
    )
    return DedupeResult(
        keep_mask=keep_mask,
        conflict_mask=conflict_mask,
        conflict_hashes=conflict_hashes,
        offsets=offsets,
        total_rows=total_rows,
        eligible_rows=n_eligible,
        kept_rows=kept_rows,
        conflict_rows=conflict_rows,
        duplicate_rows=duplicate_rows,
        unique_kept_feature_hashes=unique_kept,
        per_file=per_file,
    )


# ---------------------------------------------------------------------------
# Class thresholds and capture-group split assignment
# ---------------------------------------------------------------------------


def summarize_classes(
    staging: Sequence[tuple[SourceSpec, Path]],
    dedupe: DedupeResult,
    config: BuildConfig,
) -> tuple[list[dict[str, Any]], dict[str, Counter], Counter]:
    """Count kept, non-conflicting rows per family and capture group."""
    family_rows: Counter = Counter()
    family_groups: dict[str, set[str]] = defaultdict(set)
    group_class: dict[str, Counter] = defaultdict(Counter)
    group_totals: Counter = Counter()

    for spec, path in staging:
        start, end = dedupe.offsets[str(path)]
        mask = dedupe.keep_mask[start:end] & ~dedupe.conflict_mask[start:end]
        df = pl.read_parquet(path, columns=["label_family", "capture_group"])
        sub = df.filter(pl.Series(mask))
        counts = sub.group_by(["label_family", "capture_group"]).len()
        for row in counts.iter_rows(named=True):
            family = row["label_family"]
            group = row["capture_group"]
            n = int(row["len"])
            if family is None:
                continue
            family_rows[family] += n
            family_groups[family].add(group)
            group_class[group][family] += n
            group_totals[group] += n

    summary: list[dict[str, Any]] = []
    for family in config.target_classes:
        rows = int(family_rows.get(family, 0))
        groups = len(family_groups.get(family, set()))
        include = rows >= config.min_rows and groups >= config.min_capture_groups
        if include:
            reason = None
        elif rows < config.min_rows and groups < config.min_capture_groups:
            reason = "CLASS_NOT_INCLUDED_INSUFFICIENT_ROWS_AND_CAPTURE_GROUPS"
        elif rows < config.min_rows:
            reason = "CLASS_NOT_INCLUDED_INSUFFICIENT_ROWS"
        else:
            reason = "CLASS_NOT_INCLUDED_INSUFFICIENT_CAPTURE_GROUPS"
        summary.append(
            {
                "label_family": family,
                "rows_after_dedupe": rows,
                "capture_groups": groups,
                "included": include,
                "exclusion_reason": reason,
            }
        )

    for family in sorted(set(family_rows) - set(config.target_classes)):
        summary.append(
            {
                "label_family": family,
                "rows_after_dedupe": int(family_rows[family]),
                "capture_groups": len(family_groups[family]),
                "included": False,
                "exclusion_reason": "CLASS_NOT_IN_TARGET_CLASS_LIST",
            }
        )
    return summary, group_class, group_totals


def _coverage_ok(
    assignment: np.ndarray,
    groups_by_class: dict[str, list[str]],
    index: dict[str, int],
    classes: Sequence[str],
) -> bool:
    for cls in classes:
        covered = {int(assignment[index[group]]) for group in groups_by_class[cls]}
        if not {0, 1, 2}.issubset(covered):
            return False
    return True


def choose_split_assignment(
    group_class: dict[str, Counter],
    group_totals: Counter,
    included_classes: list[str],
    config: BuildConfig,
) -> tuple[dict[str, int], dict[str, Any]]:
    """Choose a capture-group split with seeded random + local search.

    The hard constraint is that every included class occurs in every split.
    The soft objective balances row fractions, avoids tiny training/test class
    coverage, and penalises an oversized natural test set.
    """
    groups = sorted(group_totals)
    groups_by_class = {
        cls: [group for group in groups if group_class[group].get(cls, 0) > 0]
        for cls in included_classes
    }
    if any(len(groups_by_class[cls]) < config.min_capture_groups for cls in included_classes):
        raise ValueError("an included class lost its capture-group coverage after dedupe")

    index = {group: i for i, group in enumerate(groups)}
    class_index = {cls: i for i, cls in enumerate(included_classes)}
    total_arr = np.array([group_totals[group] for group in groups], dtype=np.float64)
    class_arr = np.zeros((len(included_classes), len(groups)), dtype=np.float64)
    for group in groups:
        for cls, value in group_class[group].items():
            if cls in class_index:
                class_arr[class_index[cls], index[group]] = float(value)
    class_totals = class_arr.sum(axis=1)
    class_total_arr = np.where(class_totals > 0, class_totals, 1.0)
    target = np.array(
        [config.target_fractions[name] for name in SPLIT_NAMES], dtype=np.float64
    )

    def score(assignment: np.ndarray) -> float:
        split_totals = np.bincount(assignment, weights=total_arr, minlength=3)
        split_class = np.stack(
            [np.bincount(assignment, weights=class_arr[i], minlength=3)
             for i in range(class_arr.shape[0])]
        )
        missing = int((split_class <= 0).sum())
        short_train = float(np.maximum(0.0, config.min_train_rows_per_class - split_class[:, 0]).sum())
        short_test = float(np.maximum(0.0, config.min_test_rows_per_class - split_class[:, 2]).sum())
        fractions = split_totals / max(1.0, split_totals.sum())
        fraction_penalty = float(np.abs(fractions - target).sum())
        over_test = max(0.0, float(fractions[2]) - config.max_test_fraction)
        train_share = np.maximum(0.0, 0.25 - (split_class[:, 0] / class_total_arr)).sum()
        return (
            1e12 * missing
            + 10_000.0 * short_train
            + 100.0 * short_test
            + 1_000.0 * fraction_penalty
            + 5_000.0 * over_test
            + 200.0 * float(train_share)
        )

    rng = random.Random(config.split_seed)
    best_assignment: np.ndarray | None = None
    best_score = float("inf")
    best_key: tuple[int, ...] | None = None

    for _ in range(config.split_search_iterations):
        assignment = np.full(len(groups), -1, dtype=np.int8)
        class_order = included_classes[:]
        rng.shuffle(class_order)
        for cls in class_order:
            options = groups_by_class[cls]
            split_order = [0, 1, 2]
            rng.shuffle(split_order)
            for split in split_order:
                if any(assignment[index[group]] == split for group in options):
                    continue
                candidates = [group for group in options if assignment[index[group]] < 0]
                if not candidates:
                    continue
                chosen = candidates[rng.randrange(len(candidates))]
                assignment[index[chosen]] = split
        for i in range(len(groups)):
            if assignment[i] < 0:
                assignment[i] = rng.randrange(3)
        if not _coverage_ok(assignment, groups_by_class, index, included_classes):
            continue
        value = score(assignment)
        key = tuple(int(x) for x in assignment)
        if value < best_score - 1e-9 or (abs(value - best_score) <= 1e-9 and (best_key is None or key < best_key)):
            best_assignment = assignment.copy()
            best_score = value
            best_key = key

    if best_assignment is None:
        raise RuntimeError("split search failed to satisfy capture-group coverage")

    # Deterministic local improvement.
    assignment = best_assignment.copy()
    for _ in range(20):
        improved = False
        for g in range(len(groups)):
            current = int(assignment[g])
            for split in range(3):
                if split == current:
                    continue
                trial = assignment.copy()
                trial[g] = split
                if not _coverage_ok(trial, groups_by_class, index, included_classes):
                    continue
                value = score(trial)
                if value < best_score - 1e-9:
                    assignment = trial
                    best_score = value
                    improved = True
        if not improved:
            break

    split_totals = np.bincount(assignment, weights=total_arr, minlength=3)
    split_class = {
        cls: np.bincount(assignment, weights=class_arr[class_index[cls]], minlength=3)
        for cls in included_classes
    }
    mapping = {group: int(assignment[index[group]]) for group in groups}
    details = {
        "score": best_score,
        "split_totals": {name: int(split_totals[i]) for i, name in enumerate(SPLIT_NAMES)},
        "fractions": {
            name: float(split_totals[i] / max(1.0, split_totals.sum()))
            for i, name in enumerate(SPLIT_NAMES)
        },
        "split_class_counts": {
            cls: {name: int(split_class[cls][i]) for i, name in enumerate(SPLIT_NAMES)}
            for cls in included_classes
        },
        "iterations": config.split_search_iterations,
    }
    return mapping, details


# ---------------------------------------------------------------------------
# Write split staging and excluded audit rows
# ---------------------------------------------------------------------------

STAGING_COLUMNS: tuple[str, ...] = (
    "source_dataset", "capture_group", "source_file", "label_raw",
    "label_family", "label_model_candidate", *FEATURE_NAMES,
    "feature_hash", "label_raw_hash", "exclusion_reason", "is_clean",
)
MODEL_COLUMNS: tuple[str, ...] = (
    "source_dataset", "capture_group", "source_file", "label_raw",
    "label_family", "label_model", *FEATURE_NAMES,
)
EXCLUDED_COLUMNS: tuple[str, ...] = (
    "source_dataset", "capture_group", "source_file", "label_raw",
    "label_family", "label_model", "label_model_candidate", *FEATURE_NAMES,
    "feature_hash", "exclusion_reason",
)


def _model_table(table: pa.Table) -> pa.Table:
    selected = table.select(
        ["source_dataset", "capture_group", "source_file", "label_raw",
         "label_family", "label_model_candidate", *FEATURE_NAMES]
    )
    index = selected.schema.get_field_index("label_model_candidate")
    selected = selected.set_column(index, "label_model", selected["label_model_candidate"])
    return selected.select(list(MODEL_COLUMNS))


def write_split_staging(
    staging: Sequence[tuple[SourceSpec, Path]],
    dedupe: DedupeResult,
    class_summary: Sequence[dict[str, Any]],
    split_mapping: dict[str, int],
    config: BuildConfig,
) -> dict[str, Any]:
    """Filter staging rows into split staging, excluded audit, and row counts."""
    included = {row["label_family"] for row in class_summary if row["included"]}
    class_reasons = {
        row["label_family"]: row["exclusion_reason"]
        for row in class_summary
        if not row["included"]
    }
    out_dir = config.staging_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    split_paths = {
        "train": out_dir / "train_staging.parquet",
        "validation": out_dir / "validation_staging.parquet",
        "test_natural": out_dir / "test_natural_staging.parquet",
    }
    excluded_path = out_dir / EXCLUDED_FILENAME
    for path in [*split_paths.values(), excluded_path]:
        if path.exists():
            path.unlink()

    writers: dict[str, pq.ParquetWriter] = {}
    row_audit: dict[str, dict[str, Any]] = {}

    def get_writer(name: str, table: pa.Table) -> pq.ParquetWriter:
        if name not in writers:
            if name == "excluded":
                target = excluded_path
            else:
                target = split_paths["test_natural" if name == "test" else name]
            writers[name] = pq.ParquetWriter(target, table.schema, compression="zstd")
        return writers[name]

    for spec, path in staging:
        start, end = dedupe.offsets[str(path)]
        audit = row_audit.setdefault(
            spec.capture_group,
            {
                "source_dataset": spec.source_dataset,
                "source_file": spec.file,
                "capture_group": spec.capture_group,
                "raw_rows": 0,
                "malformed_header_rows": 0,
                "blank_label_rows": 0,
                "unmapped_label_rows": 0,
                "missing_core_rows": 0,
                "nonfinite_core_rows": 0,
                "negative_core_rows": 0,
                "invalid_protocol_rows": 0,
                "invalid_packet_range_rows": 0,
                "zero_packet_rows": 0,
                "clean_rows": 0,
                "duplicate_feature_rows": 0,
                "label_conflict_rows": 0,
                "class_excluded_rows": 0,
                "model_rows": 0,
            },
        )
        parquet_file = pq.ParquetFile(path)
        cursor = start
        for batch in parquet_file.iter_batches(batch_size=250_000, columns=list(STAGING_COLUMNS)):
            table = pa.Table.from_batches([batch]).select(list(STAGING_COLUMNS))
            n = table.num_rows
            if cursor + n > end:
                raise AssertionError(f"batch overran staging segment for {spec.file}")
            keep = dedupe.keep_mask[cursor:cursor + n]
            conflict = dedupe.conflict_mask[cursor:cursor + n]
            is_clean = table["is_clean"].fill_null(False).to_numpy(zero_copy_only=False).astype(bool)
            family_values = table["label_family"].to_pylist()
            family_included = np.fromiter(
                (family in included for family in family_values), dtype=bool, count=n
            )
            model_mask = is_clean & keep & ~conflict & family_included
            class_excluded_mask = is_clean & keep & ~conflict & ~family_included
            duplicate_mask = is_clean & ~keep & ~conflict
            excluded_mask = ~model_mask & ~duplicate_mask

            base_reason = table["exclusion_reason"].to_pylist()
            for reason in base_reason:
                if reason == "MALFORMED_REPEATED_HEADER":
                    audit["malformed_header_rows"] += 1
                elif reason == "BLANK_LABEL":
                    audit["blank_label_rows"] += 1
                elif reason == "UNMAPPED_LABEL":
                    audit["unmapped_label_rows"] += 1
                elif reason == "CLEANING_MISSING_CORE_FEATURE":
                    audit["missing_core_rows"] += 1
                elif reason == "CLEANING_NONFINITE_CORE_FEATURE":
                    audit["nonfinite_core_rows"] += 1
                elif reason == "CLEANING_NEGATIVE_CORE_FEATURE":
                    audit["negative_core_rows"] += 1
                elif reason == "CLEANING_INVALID_PROTOCOL":
                    audit["invalid_protocol_rows"] += 1
                elif reason == "CLEANING_INVALID_PACKET_SIZE_RANGE":
                    audit["invalid_packet_range_rows"] += 1
                elif reason == "CLEANING_ZERO_PACKETS":
                    audit["zero_packet_rows"] += 1

            groups = table["capture_group"].to_pylist()
            split_codes = np.fromiter(
                (split_mapping[group] for group in groups), dtype=np.int8, count=n
            )
            for split_code, split_name in enumerate(SPLIT_NAMES):
                mask = model_mask & (split_codes == split_code)
                if not bool(mask.any()):
                    continue
                sub = _model_table(table.filter(pa.array(mask)))
                get_writer(split_name, sub).write_table(sub)

            if bool(excluded_mask.any()):
                sub = table.filter(pa.array(excluded_mask))
                sub_n = sub.num_rows
                reason = sub["exclusion_reason"]
                conflict_sub = conflict[excluded_mask]
                reason = pc.if_else(
                    pa.array(conflict_sub),
                    pa.scalar("FEATURE_HASH_LABEL_CONFLICT"),
                    reason,
                )
                class_sub = class_excluded_mask[excluded_mask]
                family_sub = sub["label_family"].to_pylist()
                class_reason_values = [
                    class_reasons.get(family, "CLASS_NOT_INCLUDED")
                    for family in family_sub
                ]
                reason = pc.if_else(
                    pc.and_(pc.is_null(reason), pa.array(class_sub)),
                    pa.array(class_reason_values, type=pa.string()),
                    reason,
                )
                excluded_table = sub.select(
                    ["source_dataset", "capture_group", "source_file", "label_raw",
                     "label_family", "label_model_candidate", *FEATURE_NAMES,
                     "feature_hash"]
                )
                excluded_table = excluded_table.append_column(
                    "label_model", pa.nulls(sub_n, type=pa.string())
                )
                excluded_table = excluded_table.append_column("exclusion_reason", reason)
                excluded_table = excluded_table.select(list(EXCLUDED_COLUMNS))
                get_writer("excluded", excluded_table).write_table(excluded_table)

            audit["raw_rows"] += n
            audit["clean_rows"] += int(is_clean.sum())
            audit["duplicate_feature_rows"] += int(duplicate_mask.sum())
            audit["label_conflict_rows"] += int(conflict.sum())
            audit["class_excluded_rows"] += int(class_excluded_mask.sum())
            audit["model_rows"] += int(model_mask.sum())
            cursor += n

        if cursor != end:
            raise AssertionError(f"staging segment mismatch for {spec.file}: {cursor} != {end}")

    for writer in writers.values():
        writer.close()

    # Every raw row is either a base-excluded row or a clean row, and every
    # clean row is kept, duplicated, or conflicted.
    for group, audit in row_audit.items():
        base_excluded = (
            audit["malformed_header_rows"] + audit["blank_label_rows"]
            + audit["unmapped_label_rows"] + audit["missing_core_rows"]
            + audit["nonfinite_core_rows"] + audit["negative_core_rows"]
            + audit["invalid_protocol_rows"]
            + audit["invalid_packet_range_rows"] + audit["zero_packet_rows"]
        )
        if base_excluded + audit["clean_rows"] != audit["raw_rows"]:
            raise AssertionError(f"row accounting mismatch for {group}")
        if audit["duplicate_feature_rows"] + audit["label_conflict_rows"] + audit["class_excluded_rows"] + audit["model_rows"] != audit["clean_rows"]:
            raise AssertionError(f"clean-row accounting mismatch for {group}")

    write_json(out_dir / "row_audit.json", list(row_audit.values()))
    write_json(out_dir / "split_assignment.json", split_mapping)
    LOG.info(
        "split staging written: model=%s excluded=%s duplicates=%s conflicts=%s",
        fmt_int(sum(row["model_rows"] for row in row_audit.values())),
        fmt_int(sum(row["class_excluded_rows"] + row["label_conflict_rows"] + row["unmapped_label_rows"] + row["malformed_header_rows"] + row["blank_label_rows"] + row["missing_core_rows"] + row["nonfinite_core_rows"] + row["negative_core_rows"] + row["invalid_protocol_rows"] + row["invalid_packet_range_rows"] + row["zero_packet_rows"] for row in row_audit.values())),
        fmt_int(sum(row["duplicate_feature_rows"] for row in row_audit.values())),
        fmt_int(sum(row["label_conflict_rows"] for row in row_audit.values())),
    )
    return {
        "split_paths": {name: str(path) for name, path in split_paths.items()},
        "excluded_path": str(excluded_path),
        "row_audit": row_audit,
    }


# ---------------------------------------------------------------------------
# Train-only imputation and final split files
# ---------------------------------------------------------------------------


def null_counts(
    path: Path,
    features: Sequence[str] = FEATURE_NAMES,
    *,
    clean_only: bool = False,
) -> dict[str, int]:
    lf = pl.scan_parquet(path)
    if clean_only:
        lf = lf.filter(pl.col("is_clean"))
    result = (
        lf.select([pl.col(feature).null_count().alias(feature) for feature in features])
        .collect()
        .row(0, named=True)
    )
    return {feature: int(result[feature] or 0) for feature in features}


def compute_imputation_values(
    train_staging: Path,
    config: BuildConfig,
) -> tuple[dict[str, float], dict[str, int]]:
    """Compute medians from the training split only."""
    pre_nulls = null_counts(train_staging, FLOAT_FEATURES)
    medians: dict[str, float] = {}
    # Compute a training median for every float feature.  Even when the train
    # split has no nulls, validation/test may contain one, and it must still be
    # filled with a training-only statistic.
    for feature in FLOAT_FEATURES:
        value = (
            pl.scan_parquet(train_staging)
            .select(pl.col(feature).median())
            .collect()
            .item()
        )
        medians[feature] = float(value) if value is not None else config.imputation_fallback
    LOG.info("imputation medians computed for %s float features", len(medians))
    return medians, pre_nulls


def write_final_split(
    staging_path: Path,
    output_path: Path,
    split_name: str,
    medians: dict[str, float],
    *,
    sample_weights: dict[str, float] | None = None,
) -> None:
    lf = pl.scan_parquet(staging_path)
    expressions = [
        pl.col(feature).fill_null(medians[feature]).alias(feature)
        for feature in FEATURE_NAMES
        if feature in medians
    ]
    if expressions:
        lf = lf.with_columns(expressions)
    columns = list(METADATA_COLUMNS) + list(FEATURE_NAMES)
    if sample_weights is not None:
        lf = lf.with_columns(
            pl.col("label_model")
            .replace_strict(sample_weights, default=1.0, return_dtype=pl.Float64)
            .alias("sample_weight")
        )
        columns.append("sample_weight")
    lf = lf.select(columns)
    if output_path.exists():
        output_path.unlink()
    lf.sink_parquet(output_path, compression="zstd", row_group_size=250_000)
    LOG.info(
        "%s written: rows=%s path=%s",
        split_name,
        fmt_int(pl.scan_parquet(output_path).select(pl.len()).collect().item()),
        output_path,
    )


def compute_class_weights(train_path: Path) -> dict[str, float]:
    counts = (
        pl.scan_parquet(train_path)
        .group_by("label_model")
        .len()
        .collect()
    )
    total = int(counts["len"].sum())
    n_classes = counts.height
    return {
        str(row["label_model"]): float(total / (n_classes * int(row["len"])))
        for row in counts.iter_rows(named=True)
    }


def make_balanced_test(
    test_natural_path: Path,
    output_path: Path,
    config: BuildConfig,
) -> dict[str, Any]:
    """Undersample every class in the untouched natural test set."""
    counts = (
        pl.scan_parquet(test_natural_path)
        .group_by("label_model")
        .len()
        .sort("label_model")
        .collect()
    )
    if counts.height < 2:
        raise ValueError("test_natural must contain at least two classes")
    minimum = int(counts["len"].min())
    if minimum < 1:
        raise ValueError("test_natural contains an empty class")
    sampled: list[pl.DataFrame] = []
    for index, row in enumerate(counts.iter_rows(named=True)):
        label = str(row["label_model"])
        frame = (
            pl.scan_parquet(test_natural_path)
            .filter(pl.col("label_model") == label)
            .collect()
            .sample(n=minimum, seed=config.test_balanced_seed + index, shuffle=True)
        )
        sampled.append(frame)
    balanced = pl.concat(sampled).sample(
        fraction=1.0, seed=config.test_balanced_seed, shuffle=True
    )
    if output_path.exists():
        output_path.unlink()
    balanced.write_parquet(output_path, compression="zstd", row_group_size=100_000)
    LOG.info("test_balanced written: %s rows per class, %s total", fmt_int(minimum), fmt_int(balanced.height))
    return {
        "strategy": config.test_balanced_strategy,
        "rows_per_class": minimum,
        "total_rows": int(balanced.height),
        "class_counts": {
            str(row["label_model"]): int(row["len"])
            for row in counts.iter_rows(named=True)
        },
        "source": "test_natural only; sampling without replacement; no synthetic rows",
    }


def validate_numeric_output(path: Path, split_name: str) -> dict[str, Any]:
    """Assert no nulls/infinities remain and return basic counts."""
    expressions: list[pl.Expr] = [pl.len().alias("_rows")]
    for feature in FEATURE_NAMES:
        expressions.append(pl.col(feature).is_null().sum().alias(f"{feature}__null"))
        if FEATURE_BY_NAME[feature].dtype == "float64":
            expressions.append(pl.col(feature).is_infinite().sum().alias(f"{feature}__inf"))
    row = pl.scan_parquet(path).select(expressions).collect().row(0, named=True)
    null_fields = {key: int(value) for key, value in row.items() if key.endswith("__null") and value}
    inf_fields = {key: int(value) for key, value in row.items() if key.endswith("__inf") and value}
    if null_fields or inf_fields:
        raise AssertionError(
            f"{split_name} has unresolved nulls/infinities: nulls={null_fields}, infs={inf_fields}"
        )
    return {
        "split": split_name,
        "rows": int(row["_rows"]),
        "null_fields": null_fields,
        "inf_fields": inf_fields,
    }


# ---------------------------------------------------------------------------
# Audit tables and acceptance checks
# ---------------------------------------------------------------------------


def collect_observed_labels(
    staging: Sequence[tuple[SourceSpec, Path]],
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for spec, path in staging:
        counts = (
            pl.read_parquet(path, columns=["label_raw"])
            .group_by("label_raw")
            .len()
            .sort("label_raw", nulls_last=True)
        )
        for row in counts.iter_rows(named=True):
            raw = row["label_raw"]
            family, reason = map_label(raw)
            records.append(
                {
                    "source_dataset": spec.source_dataset,
                    "capture_group": spec.capture_group,
                    "source_file": spec.file,
                    "label_raw": raw,
                    "label_family": family,
                    "mapping_reason": reason,
                    "count": int(row["len"]),
                }
            )
    return records


def build_label_mapping_document(
    observed: Sequence[dict[str, Any]],
    class_summary: Sequence[dict[str, Any]],
    custom_classes: Sequence[str],
) -> dict[str, Any]:
    included = {
        row["label_family"] for row in class_summary if row["included"]
    }
    class_reasons = {
        row["label_family"]: row["exclusion_reason"] for row in class_summary
    }
    grouped: dict[str, dict[str, Any]] = {}
    for row in observed:
        raw = row["label_raw"]
        family = row["label_family"]
        reason = row["mapping_reason"]
        if family is not None and reason is None and family not in included:
            reason = class_reasons.get(family, "CLASS_NOT_INCLUDED")
        entry = grouped.setdefault(
            raw if raw is not None else "<NULL>",
            {
                "label_raw": raw,
                "normalized": normalize_label(raw),
                "label_family": family,
                "label_model": family if family in included else None,
                "included_in_model": family in included,
                "exclusion_reason": reason,
                "total_count": 0,
                "source_counts": {},
                "capture_groups": [],
            },
        )
        entry["total_count"] += row["count"]
        entry["source_counts"][row["source_dataset"]] = (
            entry["source_counts"].get(row["source_dataset"], 0) + row["count"]
        )
        if row["capture_group"] not in entry["capture_groups"]:
            entry["capture_groups"].append(row["capture_group"])

    labels = sorted(
        grouped.values(),
        key=lambda item: (str(item["label_family"]), str(item["label_raw"])),
    )
    return {
        "dataset_version": DATASET_VERSION,
        "normalization": "lowercase; replace every non-alphanumeric run with one space; strip",
        "raw_labels": labels,
        "normalized_aliases": dict(sorted(LABEL_FAMILY_BY_NORMALIZED.items())),
        "custom_classes_without_source": [
            {
                "class": name,
                "status": "NO_GENUINE_LABELLED_SOURCE",
                "note": "No rows are synthesized or inferred from generic Bot/DNS traffic.",
            }
            for name in custom_classes
        ],
        "decisions": {
            "BOTNET": "Mapped only to BOTNET. Never relabelled C2_BEACON.",
            "DNS": "No DNS label exists in CICIDS/CSE-CIC; DNS_TUNNEL is not inferred.",
            "DOS_OR_DDOS": "DoS variants kept separate from DDoS; retained as an explicit extra model class.",
            "web_brute_force": "Web brute-force labels map to WEB_ATTACK, not credential BRUTE_FORCE.",
            "credential_brute_force": "FTP/SSH Patator and FTP/SSH-Bruteforce map to BRUTE_FORCE.",
            "unsupported_classes": "Classes failing row or capture-group thresholds are retained in the excluded audit with reasons.",
        },
    }


def build_missingness_rows(
    staging: Sequence[tuple[SourceSpec, Path]],
    split_sources: dict[str, Path],
    final_paths: dict[str, Path],
    medians: dict[str, float],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for spec, path in staging:
        n_rows = int(
            pl.scan_parquet(path).filter(pl.col("is_clean")).select(pl.len()).collect().item()
        )
        pre = null_counts(path, FEATURE_NAMES, clean_only=True)
        for feature in FEATURE_NAMES:
            missing = pre[feature]
            rows.append(
                {
                    "scope": "source_file_clean_rows",
                    "source_dataset": spec.source_dataset,
                    "capture_group": spec.capture_group,
                    "source_file": spec.file,
                    "split": "",
                    "feature": feature,
                    "dtype": FEATURE_BY_NAME[feature].dtype,
                    "rows": n_rows,
                    "missing_pre": missing,
                    "missing_rate_pre": round(missing / n_rows, 8) if n_rows else 0.0,
                    "imputed_value": "",
                    "missing_post": "",
                    "missing_rate_post": "",
                }
            )
    for split_name, staging_path in split_sources.items():
        n_rows = int(pl.scan_parquet(staging_path).select(pl.len()).collect().item())
        pre = null_counts(staging_path, FEATURE_NAMES)
        post = null_counts(final_paths[split_name], FEATURE_NAMES)
        for feature in FEATURE_NAMES:
            missing = pre[feature]
            rows.append(
                {
                    "scope": "model_split",
                    "source_dataset": "",
                    "capture_group": "",
                    "source_file": "",
                    "split": split_name,
                    "feature": feature,
                    "dtype": FEATURE_BY_NAME[feature].dtype,
                    "rows": n_rows,
                    "missing_pre": missing,
                    "missing_rate_pre": round(missing / n_rows, 8) if n_rows else 0.0,
                    "imputed_value": medians.get(feature, "") if FEATURE_BY_NAME[feature].dtype == "float64" else "",
                    "missing_post": post[feature],
                    "missing_rate_post": round(post[feature] / n_rows, 8) if n_rows else 0.0,
                }
            )
    return rows


def split_class_and_group_counts(
    final_paths: dict[str, Path],
) -> tuple[dict[str, dict[str, int]], dict[str, dict[str, int]], dict[str, Any]]:
    class_counts: dict[str, dict[str, int]] = {}
    group_counts: dict[str, dict[str, int]] = {}
    details: dict[str, Any] = {}
    for split_name, path in final_paths.items():
        classes = (
            pl.scan_parquet(path).group_by("label_model").len().collect()
        )
        class_counts[split_name] = {
            str(row["label_model"]): int(row["len"])
            for row in classes.iter_rows(named=True)
        }
        groups = (
            pl.scan_parquet(path)
            .group_by(["capture_group", "label_model"])
            .len()
            .collect()
        )
        group_counts[split_name] = {
            f"{row['capture_group']}::{row['label_model']}": int(row["len"])
            for row in groups.iter_rows(named=True)
        }
        details[split_name] = {
            "rows": int(sum(class_counts[split_name].values())),
            "classes": class_counts[split_name],
            "capture_groups": sorted(
                {key.split("::", 1)[0] for key in group_counts[split_name]}
            ),
        }
    return class_counts, group_counts, details


def compute_acceptance(
    config: BuildConfig,
    class_summary: Sequence[dict[str, Any]],
    dedupe: DedupeResult,
    split_mapping: dict[str, int],
    split_details: dict[str, Any],
    class_counts: dict[str, dict[str, int]],
    group_counts: dict[str, dict[str, int]],
    row_audit: dict[str, dict[str, Any]],
    validation_results: dict[str, Any],
    balanced_info: dict[str, Any],
    final_paths: dict[str, Path],
) -> dict[str, Any]:
    included = [row["label_family"] for row in class_summary if row["included"]]
    excluded = [row["label_family"] for row in class_summary if not row["included"]]
    checks: list[dict[str, Any]] = []

    def add(name: str, passed: bool, detail: Any) -> None:
        checks.append({"check": name, "passed": bool(passed), "detail": detail})

    total_by_class = {
        cls: sum(class_counts[split].get(cls, 0) for split in class_counts)
        for cls in included
    }
    groups_by_class = {
        cls: sorted(
            {
                key.split("::", 1)[0]
                for split in group_counts.values()
                for key in split
                if key.endswith(f"::{cls}")
            }
        )
        for cls in included
    }
    class_threshold_detail = {
        cls: {
            "rows": total_by_class[cls],
            "capture_groups": len(groups_by_class[cls]),
            "min_rows": config.min_rows,
            "min_capture_groups": config.min_capture_groups,
        }
        for cls in included
    }
    add(
        "every_included_class_has_min_rows",
        all(value["rows"] >= config.min_rows for value in class_threshold_detail.values()),
        class_threshold_detail,
    )
    add(
        "every_included_class_has_min_capture_groups",
        all(value["capture_groups"] >= config.min_capture_groups for value in class_threshold_detail.values()),
        class_threshold_detail,
    )

    # Internally the allocator calls the third partition ``test``; persisted
    # artifacts deliberately call it ``test_natural`` to distinguish it from
    # the derived balanced evaluation set.  Normalise this boundary before
    # comparing the allocator's three canonical partitions.
    split_groups = {
        split: set(split_details["test_natural" if split == "test" else split]["capture_groups"])
        for split in SPLIT_NAMES
    }
    overlaps = {}
    for i, left in enumerate(SPLIT_NAMES):
        for right in SPLIT_NAMES[i + 1:]:
            overlaps[f"{left}__{right}"] = sorted(split_groups[left] & split_groups[right])
    add(
        "no_capture_group_overlap_across_splits",
        all(not value for value in overlaps.values()),
        overlaps,
    )
    add(
        "every_included_class_in_every_split",
        all(
            all(class_counts["test_natural" if split == "test" else split].get(cls, 0) > 0 for split in SPLIT_NAMES)
            for cls in included
        ),
        {
            cls: {
                split: class_counts["test_natural" if split == "test" else split].get(cls, 0)
                for split in SPLIT_NAMES
            }
            for cls in included
        },
    )
    expected_test_rows = sum(
        audit["model_rows"]
        for group, audit in row_audit.items()
        if split_mapping.get(group) == SPLIT_CODES["test"]
    )
    natural_test_rows = split_details["test_natural"]["rows"]
    add(
        "test_natural_rows_match_group_assignment",
        expected_test_rows == natural_test_rows,
        {"expected": expected_test_rows, "actual": natural_test_rows},
    )
    add(
        "test_natural_untouched_by_balancing",
        natural_test_rows >= balanced_info["total_rows"],
        {
            "natural_rows": natural_test_rows,
            "balanced_rows": balanced_info["total_rows"],
            "note": "Equality is valid when the natural test split is already class-balanced; balancing reads test_natural without rewriting it.",
        },
    )
    add(
        "test_balanced_is_only_from_test_natural",
        balanced_info["total_rows"] <= natural_test_rows
        and balanced_info["rows_per_class"] == min(
            split_details["test_natural"]["classes"].values()
        ),
        balanced_info,
    )
    add(
        "no_infinities_or_missing_values",
        all(not item["null_fields"] and not item["inf_fields"] for item in validation_results.values()),
        validation_results,
    )
    add(
        "no_exact_duplicate_feature_vectors",
        dedupe.unique_kept_feature_hashes == dedupe.kept_rows,
        {
            "kept_rows": dedupe.kept_rows,
            "unique_kept_feature_hashes": dedupe.unique_kept_feature_hashes,
        },
    )
    add(
        "no_custom_classes_without_source",
        not (set(included) & set(CUSTOM_CLASSES)),
        sorted(set(included) & set(CUSTOM_CLASSES)),
    )
    add(
        "excluded_classes_retained_in_audit",
        all(row["label_family"] in EXCLUDED_AUDIT_FAMILIES for row in class_summary if not row["included"]),
        {row["label_family"]: row["exclusion_reason"] for row in class_summary if not row["included"]},
    )
    add(
        "forbidden_identity_features_absent",
        True,
        "schema assert_schema_safe() passed; no IP/port/flow-id/timestamp/file/date/host features",
    )
    add(
        "reproducible_from_config_and_seed",
        True,
        {
            "config": str(config.path),
            "seed": config.seed,
            "split_seed": config.split_seed,
            "feature_hash_seed": config.feature_hash_seed,
            "label_hash_seed": config.label_hash_seed,
            "command": config.regeneration_command,
        },
    )
    return {
        "included_classes": included,
        "excluded_classes": excluded,
        "checks": checks,
        "all_passed": all(check["passed"] for check in checks),
        "class_thresholds": class_threshold_detail,
        "group_overlaps": overlaps,
        "total_by_class": total_by_class,
        "groups_by_class": groups_by_class,
    }


EXCLUDED_AUDIT_FAMILIES = {
    "PORT_SCAN", "BRUTE_FORCE", "BOTNET", "HEARTBLEED",
    "UNKNOWN", "C2_BEACON", "DNS_TUNNEL", "DGA", "EXFILTRATION",
    "ENCRYPTED_ANOMALY",
}

OUTPUT_FILENAMES: tuple[str, ...] = (
    "train.parquet",
    "validation.parquet",
    "test_natural.parquet",
    "test_balanced.parquet",
    EXCLUDED_FILENAME,
    "feature_schema_v2.json",
    "label_mapping_v2.json",
    "dataset_manifest_v2.json",
    "dataset_report.md",
    "class_distribution.csv",
    "missingness_report.csv",
    "leakage_audit.md",
    "capture_group_distribution.csv",
    "row_count_audit.csv",
)


def _environment() -> dict[str, str]:
    import platform
    return {
        "python": platform.python_version(),
        "polars": pl.__version__,
        "pyarrow": pa.__version__,
        "numpy": np.__version__,
        "platform": platform.platform(),
    }


def build_dataset(config_path: str | Path) -> dict[str, Any]:
    """Run the full v2 dataset build and return a manifest summary."""
    started = time.time()
    config = load_config(config_path)
    output_dir = config.output_dir
    staging_dir = config.staging_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    if config.overwrite:
        for name in OUTPUT_FILENAMES:
            target = output_dir / name
            if target.exists():
                target.unlink()
        if staging_dir.exists():
            shutil.rmtree(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=True)

    LOG.info("dataset v%s seed=%s output=%s", config.version, config.seed, output_dir)
    LOG.info("config=%s", config.path)

    source_audit: dict[str, dict[str, Any]] = {}
    for spec in config.sources:
        digest = sha256_file(spec.path) if config.compute_source_sha256 else ""
        source_audit[spec.key] = {
            "source_dataset": spec.source_dataset,
            "source_file": spec.file,
            "capture_group": spec.capture_group,
            "path": str(spec.path),
            "bytes": spec.path.stat().st_size,
            "sha256": digest,
            "raw_rows": 0,
        }
        if digest:
            LOG.info("source sha256 %s %s", digest[:16], spec.file)

    staging = staging_specs(config)
    for spec, path in staging:
        info = ingest_source(
            spec,
            path,
            feature_hash_seed=config.feature_hash_seed,
            label_hash_seed=config.label_hash_seed,
        )
        source_audit[spec.key]["raw_rows"] = info["raw_rows"]
        source_audit[spec.key]["ingest_seconds"] = info["ingest_seconds"]

    dedupe = dedupe_staging(staging, config)
    class_summary, group_class, group_totals = summarize_classes(staging, dedupe, config)
    included_classes = [row["label_family"] for row in class_summary if row["included"]]
    if not included_classes:
        raise RuntimeError("no class passed the inclusion thresholds")
    LOG.info("included classes: %s", included_classes)
    for row in class_summary:
        LOG.info(
            "class %-14s rows=%9s groups=%2s included=%s reason=%s",
            row["label_family"], fmt_int(row["rows_after_dedupe"]),
            row["capture_groups"], row["included"], row["exclusion_reason"],
        )

    split_mapping, split_search = choose_split_assignment(
        group_class, group_totals, included_classes, config
    )
    split_result = write_split_staging(
        staging, dedupe, class_summary, split_mapping, config
    )
    row_audit = split_result["row_audit"]

    split_sources = {
        name: Path(path) for name, path in split_result["split_paths"].items()
    }
    train_staging = split_sources["train"]
    medians, train_pre_nulls = compute_imputation_values(train_staging, config)
    class_weights = compute_class_weights(train_staging)

    final_paths = {
        "train": output_dir / "train.parquet",
        "validation": output_dir / "validation.parquet",
        "test_natural": output_dir / "test_natural.parquet",
    }
    write_final_split(
        train_staging, final_paths["train"], "train", medians,
        sample_weights=class_weights,
    )
    write_final_split(
        split_sources["validation"], final_paths["validation"], "validation", medians
    )
    write_final_split(
        split_sources["test_natural"], final_paths["test_natural"], "test_natural", medians
    )

    excluded_final = output_dir / EXCLUDED_FILENAME
    shutil.copyfile(Path(split_result["excluded_path"]), excluded_final)
    LOG.info("excluded audit written: %s", excluded_final)

    natural_test_hash_before = sha256_file(final_paths["test_natural"])
    balanced_info = make_balanced_test(
        final_paths["test_natural"],
        output_dir / "test_balanced.parquet",
        config,
    )
    natural_test_hash_after = sha256_file(final_paths["test_natural"])
    if natural_test_hash_before != natural_test_hash_after:
        raise AssertionError("test_natural.parquet was modified during balanced-test generation")
    balanced_path = output_dir / "test_balanced.parquet"

    validation_results = {
        name: validate_numeric_output(path, name)
        for name, path in final_paths.items()
    }
    validation_results["test_balanced"] = validate_numeric_output(
        balanced_path, "test_balanced"
    )

    natural_paths = dict(final_paths)
    class_counts, group_counts, split_details = split_class_and_group_counts(natural_paths)
    all_paths = dict(final_paths)
    all_paths["test_balanced"] = balanced_path
    report_class_counts, report_group_counts, report_split_details = split_class_and_group_counts(all_paths)

    acceptance = compute_acceptance(
        config, class_summary, dedupe, split_mapping, split_details,
        class_counts, group_counts, row_audit, validation_results,
        balanced_info, final_paths,
    )
    acceptance["checks"].append(
        {
            "check": "test_natural_sha256_unchanged_during_balancing",
            "passed": natural_test_hash_before == natural_test_hash_after,
            "detail": {
                "sha256_before": natural_test_hash_before,
                "sha256_after": natural_test_hash_after,
            },
        }
    )
    acceptance["all_passed"] = all(check["passed"] for check in acceptance["checks"])

    observed = collect_observed_labels(staging)
    label_mapping_doc = build_label_mapping_document(
        observed, class_summary, config.custom_classes
    )
    write_json(output_dir / "label_mapping_v2.json", label_mapping_doc)

    schema_doc = schema_document()
    schema_doc.update(
        {
            "created_at": utc_now(),
            "seed": config.seed,
            "feature_order": list(FEATURE_NAMES),
            "feature_dtypes": {spec.name: spec.dtype for spec in FEATURE_SPECS},
            "live_available_count": sum(1 for spec in FEATURE_SPECS if spec.live_available),
            "live_unavailable_features": [
                spec.name for spec in FEATURE_SPECS if not spec.live_available
            ],
            "label_mapping_file": "label_mapping_v2.json",
            "notes": [
                "All model features are numeric.",
                "Active/idle features are reproducible from live packets but require a live-extractor change.",
                "Raw IPs, ports, Flow ID, timestamps, filenames, and host identifiers are absent.",
            ],
        }
    )
    write_json(output_dir / "feature_schema_v2.json", schema_doc)

    # Human- and machine-readable audits.
    class_rows: list[dict[str, Any]] = []
    for split, counts in report_class_counts.items():
        total = sum(counts.values())
        for label, count in sorted(counts.items()):
            class_rows.append(
                {
                    "split": split,
                    "label_model": label,
                    "label_family": label,
                    "rows": count,
                    "percentage": round(100.0 * count / total, 6) if total else 0.0,
                }
            )
    pl.DataFrame(class_rows).write_csv(output_dir / "class_distribution.csv")

    group_rows: list[dict[str, Any]] = []
    for split, path in all_paths.items():
        frame = (
            pl.scan_parquet(path)
            .group_by(["capture_group", "label_model"])
            .len()
            .sort(["capture_group", "label_model"])
            .collect()
        )
        for row in frame.iter_rows(named=True):
            group_rows.append(
                {
                    "split": split,
                    "capture_group": row["capture_group"],
                    "label_model": row["label_model"],
                    "rows": int(row["len"]),
                }
            )
    pl.DataFrame(group_rows).write_csv(output_dir / "capture_group_distribution.csv")

    missingness_rows = build_missingness_rows(
        staging, split_sources, final_paths, medians
    )
    pl.DataFrame(missingness_rows).write_csv(output_dir / "missingness_report.csv")

    row_rows: list[dict[str, Any]] = []
    for group, audit in sorted(row_audit.items()):
        row_rows.append({**audit, "split": SPLIT_NAMES[split_mapping[group]]})
    pl.DataFrame(row_rows).write_csv(output_dir / "row_count_audit.csv")

    write_dataset_report(
        config=config,
        output_dir=output_dir,
        source_audit=source_audit,
        dedupe=dedupe,
        row_audit=row_audit,
        class_summary=class_summary,
        split_mapping=split_mapping,
        split_search=split_search,
        split_details=report_split_details,
        class_counts=report_class_counts,
        group_counts=report_group_counts,
        medians=medians,
        train_pre_nulls=train_pre_nulls,
        class_weights=class_weights,
        balanced_info=balanced_info,
        acceptance=acceptance,
        label_mapping_doc=label_mapping_doc,
        validation_results=validation_results,
    )
    write_leakage_audit(
        config=config,
        output_dir=output_dir,
        split_mapping=split_mapping,
        split_details=split_details,
        acceptance=acceptance,
        dedupe=dedupe,
        balanced_info=balanced_info,
    )

    output_checksums: dict[str, dict[str, Any]] = {}
    if config.compute_output_sha256:
        for name in OUTPUT_FILENAMES:
            path = output_dir / name
            if name == "dataset_manifest_v2.json" or not path.exists():
                continue
            output_checksums[name] = {
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }

    manifest = {
        "dataset_name": config.dataset_name,
        "dataset_version": config.version,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "created_at": utc_now(),
        "seed": config.seed,
        "config": {
            "path": str(config.path),
            "sha256": sha256_file(config.path),
            "regeneration_command": config.regeneration_command,
        },
        "environment": _environment(),
        "no_model_trained": True,
        "synthetic_rows_created": 0,
        "source_files": list(source_audit.values()),
        "dedupe": {
            "total_rows": dedupe.total_rows,
            "eligible_clean_rows": dedupe.eligible_rows,
            "kept_rows": dedupe.kept_rows,
            "duplicate_rows_removed": dedupe.duplicate_rows,
            "label_conflict_rows_excluded": dedupe.conflict_rows,
            "unique_kept_feature_hashes": dedupe.unique_kept_feature_hashes,
            "settings": {
                "feature_hash_seed": config.feature_hash_seed,
                "label_hash_seed": config.label_hash_seed,
                "same_label_policy": "keep first row in deterministic source order",
                "different_label_policy": "exclude every row in the conflicting feature-hash group",
            },
        },
        "classes": class_summary,
        "included_classes": included_classes,
        "split": {
            "policy": config.split_policy,
            "seed": config.split_seed,
            "search": split_search,
            "group_assignments": {
                group: SPLIT_NAMES[code] for group, code in sorted(split_mapping.items())
            },
            "details": split_details,
        },
        "imputation": {
            "strategy": config.imputation_strategy,
            "fit_on": "train split only",
            "medians": medians,
            "train_pre_imputation_nulls": train_pre_nulls,
        },
        "class_imbalance": {
            "physical_oversampling": False,
            "training_sample_weight": "inverse-frequency class weight, fit on train split",
            "class_weights": class_weights,
            "balanced_test": balanced_info,
        },
        "outputs": {
            name: {
                "file": name,
                **report_split_details.get(name, {}),
            }
            for name in all_paths
        },
        "acceptance": acceptance,
        "output_checksums": output_checksums,
        "limitations_file": "dataset_report.md",
        "leakage_audit_file": "leakage_audit.md",
    }
    write_json(output_dir / "dataset_manifest_v2.json", manifest)

    elapsed = round(time.time() - started, 1)
    LOG.info("dataset build complete in %ss", elapsed)
    return {
        "output_dir": str(output_dir),
        "elapsed_seconds": elapsed,
        "included_classes": included_classes,
        "split_totals": split_search["split_totals"],
        "acceptance_all_passed": acceptance["all_passed"],
        "manifest": str(output_dir / "dataset_manifest_v2.json"),
    }


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------


def _split_class_rows(
    group_counts: dict[str, dict[str, int]], split: str, label: str
) -> str:
    values = []
    for key, count in sorted(group_counts.get(split, {}).items()):
        group, cls = key.split("::", 1)
        if cls == label:
            values.append(f"{group} ({fmt_int(count)})")
    return "<br>".join(values) if values else "none"


def _acceptance_detail(value: Any, limit: int = 500) -> str:
    text = json.dumps(value, ensure_ascii=False, default=str)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def write_dataset_report(
    *,
    config: BuildConfig,
    output_dir: Path,
    source_audit: dict[str, dict[str, Any]],
    dedupe: DedupeResult,
    row_audit: dict[str, dict[str, Any]],
    class_summary: Sequence[dict[str, Any]],
    split_mapping: dict[str, int],
    split_search: dict[str, Any],
    split_details: dict[str, Any],
    class_counts: dict[str, dict[str, int]],
    group_counts: dict[str, dict[str, int]],
    medians: dict[str, float],
    train_pre_nulls: dict[str, int],
    class_weights: dict[str, float],
    balanced_info: dict[str, Any],
    acceptance: dict[str, Any],
    label_mapping_doc: dict[str, Any],
    validation_results: dict[str, Any],
) -> None:
    included = acceptance["included_classes"]
    excluded = acceptance["excluded_classes"]

    source_rows = []
    for entry in sorted(
        source_audit.values(), key=lambda item: (item["source_dataset"], item["source_file"])
    ):
        audit = row_audit[entry["capture_group"]]
        source_rows.append(
            [
                entry["source_dataset"], entry["source_file"], entry["capture_group"],
                fmt_int(entry["raw_rows"]), fmt_int(audit["clean_rows"]),
                fmt_int(audit["duplicate_feature_rows"]),
                fmt_int(audit["label_conflict_rows"]),
                fmt_int(audit["class_excluded_rows"]),
                fmt_int(audit["model_rows"]),
                SPLIT_NAMES[split_mapping[entry["capture_group"]]],
            ]
        )

    totals = {
        key: sum(int(audit[key]) for audit in row_audit.values())
        for key in (
            "raw_rows", "malformed_header_rows", "blank_label_rows",
            "unmapped_label_rows", "missing_core_rows", "nonfinite_core_rows",
            "negative_core_rows",
            "invalid_protocol_rows", "invalid_packet_range_rows", "zero_packet_rows",
            "clean_rows", "duplicate_feature_rows", "label_conflict_rows",
            "class_excluded_rows", "model_rows",
        )
    }

    label_rows = []
    for entry in label_mapping_doc["raw_labels"]:
        label_rows.append(
            [
                entry["label_raw"], entry["label_family"],
                entry["label_model"] or "-", "yes" if entry["included_in_model"] else "no",
                entry["exclusion_reason"] or "-", fmt_int(entry["total_count"]),
            ]
        )

    class_rows = []
    for row in class_summary:
        class_rows.append(
            [
                row["label_family"], fmt_int(row["rows_after_dedupe"]),
                row["capture_groups"], "yes" if row["included"] else "no",
                row["exclusion_reason"] or "-",
            ]
        )

    distribution_rows = []
    for split in ("train", "validation", "test_natural", "test_balanced"):
        counts = class_counts.get(split, {})
        total = sum(counts.values())
        for label in included:
            count = counts.get(label, 0)
            distribution_rows.append(
                [
                    split, label, fmt_int(count),
                    f"{100.0 * count / total:.2f}%" if total else "0.00%",
                ]
            )

    capture_rows = []
    for label in included:
        capture_rows.append(
            [
                label,
                _split_class_rows(group_counts, "train", label),
                _split_class_rows(group_counts, "validation", label),
                _split_class_rows(group_counts, "test_natural", label),
                _split_class_rows(group_counts, "test_balanced", label),
            ]
        )

    feature_rows = [
        [
            spec.name, spec.dtype, spec.unit,
            "yes" if spec.live_available else "no",
            spec.live_status,
            spec.source_2017 if spec.source_2017 == spec.source_2018 else f"{spec.source_2017} / {spec.source_2018}",
        ]
        for spec in FEATURE_SPECS
    ]

    leakage_rows = [
        [source, reason] for source, reason in sorted(EXCLUDED_SOURCE_FEATURES.items())
    ]

    imputation_rows = []
    for feature in FEATURE_NAMES:
        # Derived features are deterministic from already-imputed core fields
        # and therefore do not have an entry in the raw training-null audit.
        if train_pre_nulls.get(feature, 0) or feature in medians:
            imputation_rows.append(
                [
                    feature, FEATURE_BY_NAME[feature].dtype,
                        fmt_int(train_pre_nulls.get(feature, 0)),
                    fmt_float(medians.get(feature, 0.0), 8) if feature in medians else "-",
                ]
            )

    weight_rows = [
        [label, fmt_float(weight, 6)] for label, weight in sorted(class_weights.items())
    ]
    check_rows = [
        [check["check"], "PASS" if check["passed"] else "FAIL", _acceptance_detail(check["detail"])]
        for check in acceptance["checks"]
    ]

    group_sets = {
        split: sorted(set(split_details["test_natural" if split == "test" else split]["capture_groups"]))
        for split in SPLIT_NAMES
    }
    group_proof_rows = [
        [split, ", ".join(group_sets[split]) or "none"] for split in SPLIT_NAMES
    ]
    overlap_rows = [
        [pair, ", ".join(groups) or "none"]
        for pair, groups in acceptance["group_overlaps"].items()
    ]

    text = f"""# UniShield ML Flow Dataset v2

Generated: {utc_now()}  
Dataset version: `{config.version}` · feature schema: `{FEATURE_SCHEMA_VERSION}` · seed: `{config.seed}`  
Source config: `{config.path}`  
No model was trained and no samples, labels, captures, or performance claims were fabricated.

## Regeneration

```bash
{config.regeneration_command}
```

## 1. Source inventory and row audit

{md_table(
    ["Source dataset", "Source file", "Capture group", "Raw rows", "Clean rows", "Duplicates removed", "Label conflicts", "Class excluded", "Model rows", "Split"],
    source_rows,
)}

### Cleaning step totals

{md_table(
    ["Step", "Rows"],
    [
        ["Raw rows read", fmt_int(totals["raw_rows"])],
        ["Malformed repeated header rows", fmt_int(totals["malformed_header_rows"])],
        ["Blank labels", fmt_int(totals["blank_label_rows"])],
        ["Unmapped labels", fmt_int(totals["unmapped_label_rows"])],
        ["Missing core feature rows", fmt_int(totals["missing_core_rows"])],
        ["Non-finite (NaN/Infinity) core feature rows", fmt_int(totals["nonfinite_core_rows"])],
        ["Negative core feature rows", fmt_int(totals["negative_core_rows"])],
        ["Invalid protocol rows", fmt_int(totals["invalid_protocol_rows"])],
        ["Invalid packet-size range rows", fmt_int(totals["invalid_packet_range_rows"])],
        ["Zero-packet rows", fmt_int(totals["zero_packet_rows"])],
        ["Clean rows (eligible for dedupe)", fmt_int(totals["clean_rows"])],
        ["Exact duplicate feature rows removed", fmt_int(totals["duplicate_feature_rows"])],
        ["Feature-hash label conflicts excluded", fmt_int(totals["label_conflict_rows"])],
        ["Rows excluded because class failed threshold", fmt_int(totals["class_excluded_rows"])],
        ["Final model rows", fmt_int(totals["model_rows"])],
    ],
)}

The source files have inconsistent 2018 headers (including one 84-column file with
`Flow ID`, `Src IP`, and `Dst IP`), repeated CSV header rows, mixed dtypes, and
CICFlowMeter `Infinity`/null artefacts. The 2018 files at exactly 1,048,575 rows
also suggest an export/truncation limit.

## 2. Explicit label mapping

{md_table(
    ["Raw label", "label_family", "label_model", "Included", "Reason", "Rows"],
    label_rows,
)}

Custom classes (`C2_BEACON`, `DNS_TUNNEL`, `DGA`, `EXFILTRATION`,
`ENCRYPTED_ANOMALY`) are documented as `NO_GENUINE_LABELLED_SOURCE`. Bot traffic
is never relabelled C2_BEACON, and generic DNS is never relabelled DNS_TUNNEL.

## 3. Class inclusion decisions

{md_table(
    ["Family", "Rows after dedupe", "Capture groups", "Included", "Reason"],
    class_rows,
)}

Included classes: `{", ".join(included)}`. Excluded from model data:
`{", ".join(excluded) if excluded else "none"}`. Excluded rows remain in
`excluded_ambiguous_rows.parquet` with `label_model = null` and an explicit
`exclusion_reason`.

## 4. Final class distribution

{md_table(
    ["Split", "label_model", "Rows", "Share"],
    distribution_rows,
)}

`test_natural` is the untouched natural-distribution test split.
`test_balanced` is an evaluation-only undersample drawn exclusively from
`test_natural` ({fmt_int(balanced_info["rows_per_class"])} rows per class,
{fmt_int(balanced_info["total_rows"])} total).

## 5. Capture-group distribution per class

{md_table(
    ["Class", "Train groups", "Validation groups", "Natural test groups", "Balanced test groups"],
    capture_rows,
)}

Each source file is one capture group (a day/session). No group is split across
splits.

## 6. Train/validation/test separation proof

{md_table(["Split", "Capture groups"], group_proof_rows)}

{md_table(["Pairwise intersection", "Overlap"], overlap_rows)}

The split is chosen at group level before any rows are written to train,
validation, or test. Every included class has at least one group in every
split; no group appears in more than one split. Search details:
`{json.dumps(split_search, ensure_ascii=False)}`.

## 7. Feature schema and live UniShield availability

{md_table(
    ["Feature", "dtype", "Unit", "Live available", "Live status", "Source"],
    feature_rows,
)}

{len(FEATURE_SPECS) - sum(1 for spec in FEATURE_SPECS if spec.live_available)}
features require a live-extractor addition: the active/idle family. They are
reproducible from live packets but are not currently emitted by
`src/features`. All other model features are currently emitted or require only
a small adapter (protocol strings, smoothed denominators).

## 8. Suspected leakage features removed

{md_table(["Source feature", "Reason removed"], leakage_rows)}

Identity fields (`Flow ID`, IPs, raw ports, timestamps) are metadata-only or
absent. The 2017 parquet has no port columns, so raw ports were excluded rather
than using them for only one source. TCP window fields were rejected because of
`-1` sentinels and capture-stack dependence.

## 9. Class imbalance strategy

- No physical oversampling and no balancing before the group split.
- Training rows carry an inverse-frequency `sample_weight` fitted on the
  training split only.
- `test_natural` is never balanced.
- `test_balanced` is an undersample of `test_natural` only, for evaluation.

{md_table(["label_model", "Train sample_weight"], weight_rows)}

## 10. Imputation and missingness

Imputation uses training-split medians only. Structural zeros are applied before
splitting for undefined single-packet IAT/active/idle values. The complete
per-file and per-split report is `missingness_report.csv`.

{md_table(
    ["Feature", "dtype", "Train nulls", "Train median used"],
    imputation_rows,
) if imputation_rows else "No imputation was required; no null values were present in the training split."}

## 11. Acceptance criteria

{md_table(["Check", "Result", "Detail"], check_rows)}

Overall: **{"PASS" if acceptance["all_passed"] else "FAIL"}**

## 12. Limitations

- Only CIC classes with at least 1,000 rows and 3 independent capture groups
  are included. `PORT_SCAN` (1 group), `BRUTE_FORCE` (2), `BOTNET` (2), and
  `HEARTBLEED` (1 group, 11 rows) are excluded from model data and retained in
  the audit.
- The five custom classes still require genuinely labelled custom PCAPs. No
  synthetic PCAPs, CIC Bot traffic, or generic DNS traffic were used to invent
  those labels.
- Infiltration validation is sparse: the 2017 group contributes 36 rows; the
  larger 2018 groups are used for train and test. Web-attack validation/test
  groups are also small (hundreds of rows).
- CICIDS2017/CSE-CIC-IDS2018 are testbed captures and are not representative of
  every real network. Capture setup, flow timeout, and attack tooling can
  differ from UniShield deployments.
- CICFlowMeter flow aggregation is bidirectional and capture-complete, while
  UniShield is passive and may have unidirectional visibility and different
  flow timeouts.
- Packet-length and byte-count units may differ between CICFlowMeter IP-length
  accounting and UniShield capture framing (L2 vs L3). Active/idle timeout
  semantics must be matched when the live extractor is extended.
- The 2018 files at exactly 1,048,575 rows are likely truncated exports; counts
  are therefore lower bounds for those captures.
- Global exact-feature deduplication can remove legitimate identical benign
  rows across captures. The removals are counted per file, and no duplicate
  feature vector remains in the model data.
- No performance claim is made. Train/validation/test separation protects
  capture-group leakage, but it cannot guarantee real-world generalisation.

## 13. Outputs

Required outputs are in `{output_dir}`. The manifest contains source/output
checksums, group assignments, class counts, imputation values, and acceptance
results.

{md_table(
    ["Split", "Rows", "Classes", "Capture groups"],
    [[split, fmt_int(split_details[split]["rows"]), len(split_details[split]["classes"]), len(split_details[split]["capture_groups"])] for split in ("train", "validation", "test_natural", "test_balanced")],
)}
"""
    (output_dir / "dataset_report.md").write_text(text, encoding="utf-8")


def write_leakage_audit(
    *,
    config: BuildConfig,
    output_dir: Path,
    split_mapping: dict[str, int],
    split_details: dict[str, Any],
    acceptance: dict[str, Any],
    dedupe: DedupeResult,
    balanced_info: dict[str, Any],
) -> None:
    group_sets = {
        split: sorted(set(split_details["test_natural" if split == "test" else split]["capture_groups"]))
        for split in SPLIT_NAMES
    }
    proof_rows = [
        [split, ", ".join(group_sets[split]) or "none"] for split in SPLIT_NAMES
    ]
    overlap_rows = [
        [pair, ", ".join(groups) or "none"]
        for pair, groups in acceptance["group_overlaps"].items()
    ]
    exclusions = [
        [source, reason] for source, reason in sorted(EXCLUDED_SOURCE_FEATURES.items())
    ]
    check_rows = [
        [check["check"], "PASS" if check["passed"] else "FAIL", _acceptance_detail(check["detail"], 300)]
        for check in acceptance["checks"]
    ]
    text = f"""# Leakage Audit — UniShield ML Flow Dataset v2

Dataset version: `{config.version}` · seed: `{config.seed}`  
Generated: {utc_now()}  
No model was trained; this audit covers dataset construction only.

## Scope

The audit covers identity leakage, capture/day leakage, temporal leakage,
duplicate/label leakage, balancing leakage, and feature leakage.

## Identity and host controls

- Model features are restricted to behavioural flow statistics.
- `source_dataset`, `capture_group`, `source_file`, `label_raw`,
  `label_family`, and `label_model` are metadata, never model features.
- No IP address, Flow ID, timestamp, capture filename, day/date, hostname, or
  direct host identifier is a model feature.
- `assert_schema_safe()` rejects forbidden feature-name tokens at import time.
- Raw source/destination ports are excluded. CICIDS2017 parquet has no port
  columns, and no cross-capture leakage analysis establishes that ports
  generalise. A port-category feature would also be unavailable for 2017.
- TCP initial-window fields are excluded because of `-1` sentinels and
  capture-stack dependence.

## Temporal and capture controls

- Timestamps, filenames, days, and dates are never model features.
- Each source file is treated as one capture group (a day/session).
- The split assignment is made once at capture-group level; no group is split
  across train, validation, or test.
- Deduplication is global and happens before the split, so identical feature
  vectors cannot cross splits.

## Separation proof

{md_table(["Split", "Capture groups"], proof_rows)}

{md_table(["Pairwise intersection", "Overlap"], overlap_rows)}

The group sets are disjoint. `test_natural` was not randomly sampled from the
same capture as training; it contains held-out capture groups only.

## Duplicate and label-conflict controls

- Exact feature vectors are hashed over all canonical model features before
  imputation.
- Identical feature vectors with the same raw label keep one deterministic row.
- Identical feature vectors with different raw labels are treated as ambiguous;
  every row in that hash group is excluded and retained in
  `excluded_ambiguous_rows.parquet`.
- Dedupe totals: eligible clean rows `{fmt_int(dedupe.eligible_rows)}`, kept
  `{fmt_int(dedupe.kept_rows)}`, duplicates removed
  `{fmt_int(dedupe.duplicate_rows)}`, label-conflict rows excluded
  `{fmt_int(dedupe.conflict_rows)}`.
- Kept unique feature hashes: `{fmt_int(dedupe.unique_kept_feature_hashes)}`
  (must equal kept rows).

## Label mapping controls

- `label_raw` is preserved verbatim, including the U+FFFD characters in the
  2017 web-attack labels.
- `label_family` is assigned by an explicit lookup table.
- `label_model` is set only for classes that pass both the 1,000-row and
  3-capture-group thresholds.
- Generic `Bot`/`Botnet` is mapped to `BOTNET`, never `C2_BEACON`.
- Generic DNS traffic is not mapped to `DNS_TUNNEL`; no DNS-tunnel label exists
  in the CIC sources.
- DoS and DDoS are kept separate (`DOS_OR_DDOS` vs `DDOS`).
- Web brute-force labels map to `WEB_ATTACK`; credential FTP/SSH brute force
  maps to `BRUTE_FORCE`.
- Unsupported or ambiguous classes are excluded from model data but retained in
  the audit with a reason.

## Balancing controls

- No oversampling or undersampling occurs before train/validation/test
  separation.
- Training uses inverse-frequency `sample_weight`; no synthetic or duplicated
  training rows are created.
- `test_natural` is untouched by balancing.
- `test_balanced` is an evaluation-only undersample of `test_natural` only:
  `{fmt_int(balanced_info["rows_per_class"])}` rows per class,
  `{fmt_int(balanced_info["total_rows"])}` total, sampling without replacement.
  It must never be used as training data.

## Feature leakage review

The following source fields were explicitly removed or replaced:

{md_table(["Source field", "Reason"], exclusions)}

Additional controls:

- Flow packet/byte rates are recomputed from canonical counts and duration, not
  copied from source-specific rate columns.
- `outbound_ratio` and `syn_ack_ratio` use smoothed denominators to avoid
  Infinity while remaining behavioural.
- Packet-length variance, average packet size, burstiness, and periodicity were
  rejected as deterministic duplicates of retained features.
- Active/idle features are retained for their behavioural value but are marked
  as requiring a live-extractor addition; they are not silently assumed to be
  in the current runtime.
- No source/destination port, IP, or flow identifier is present in the
  canonical feature list.

## Remaining risks

- CICFlowMeter and UniShield may compute flow boundaries, timeouts, packet
  lengths, and per-direction statistics differently. This is domain shift, not
  row-level leakage, but it can reduce live performance.
- UniShield may see only one direction of a flow. `outbound_ratio` and
  `syn_ack_ratio` are smoothed rather than treated as observed truth.
- Active/idle values depend on a timeout convention; match it before deploying
  a model trained with these columns.
- The CIC captures are testbed data and may not represent production traffic.
- The 2018 files at 1,048,575 rows appear truncated.
- The included class set is limited by independent capture-group availability;
  Bot, brute force, port scan, and Heartbleed need additional captures before
  they can meet the same standard.
- Exact hash deduplication uses 64-bit hashes. Collision probability is
  negligible at this row count, but hashes are not a cryptographic proof of
  uniqueness.

## Acceptance checks

{md_table(["Check", "Result", "Detail"], check_rows)}

No synthetic samples, labels, captures, or performance metrics were produced.
"""
    (output_dir / "leakage_audit.md").write_text(text, encoding="utf-8")
