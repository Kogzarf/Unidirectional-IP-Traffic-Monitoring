#!/usr/bin/env python
"""CLI for the UniShield leakage-safe flow dataset v2."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.datasets.build_v2 import build_dataset  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build the versioned UniShield multiclass flow dataset."
    )
    parser.add_argument(
        "--config",
        default="config/dataset_v2.yaml",
        help="Path to the dataset YAML configuration (default: config/dataset_v2.yaml).",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging level.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    result = build_dataset(args.config)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["acceptance_all_passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
