"""Configuration loader for UniShield.

Loads YAML files from ``config/`` once, applies environment overrides,
and exposes small helpers used by the pipeline and backend.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = PROJECT_ROOT / "config"


def _load_yaml(name: str) -> dict[str, Any]:
    path = CONFIG_DIR / name
    if not path.exists():
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return data if isinstance(data, dict) else {}


@lru_cache(maxsize=1)
def get_config() -> dict[str, Any]:
    """Return the merged application configuration.

    Environment variables override the most important deployment settings:
    ``UNISHIELD_DB_URL``, ``UNISHIELD_HOST``, ``UNISHIELD_PORT``,
    ``UNISHIELD_LOG_LEVEL`` and ``UNISHIELD_REPLAY_DEFAULT_SPEED``.
    """
    config = {
        "app": _load_yaml("app.yaml"),
        "thresholds": _load_yaml("thresholds.yaml"),
        "models": _load_yaml("models.yaml"),
    }

    server = config["app"].setdefault("server", {})
    server["host"] = os.getenv("UNISHIELD_HOST", server.get("host", "127.0.0.1"))
    server["port"] = int(os.getenv("UNISHIELD_PORT", server.get("port", 8000)))

    database = config["app"].setdefault("database", {})
    database["url"] = os.getenv("UNISHIELD_DB_URL", database.get("url", "sqlite:///./unishield.db"))

    replay = config["app"].setdefault("replay", {})
    replay["default_speed"] = float(
        os.getenv("UNISHIELD_REPLAY_DEFAULT_SPEED", replay.get("default_speed", 1.0))
    )

    logging_cfg = config["app"].setdefault("logging", {})
    logging_cfg["level"] = os.getenv("UNISHIELD_LOG_LEVEL", logging_cfg.get("level", "INFO"))

    return config


def reset_config_cache() -> None:
    """Clear the cached configuration (used by tests)."""
    get_config.cache_clear()


def thresholds() -> dict[str, Any]:
    """Return the ``thresholds`` section of thresholds.yaml."""
    return get_config().get("thresholds", {}).get("thresholds", {})


def flow_settings() -> dict[str, Any]:
    return get_config().get("thresholds", {}).get("flow", {})


def window_sizes() -> list[float]:
    sizes = get_config().get("thresholds", {}).get("windows", {}).get("sizes_seconds")
    if isinstance(sizes, list) and sizes:
        return [float(s) for s in sizes]
    return [1.0, 5.0, 30.0, 60.0]


def app_settings() -> dict[str, Any]:
    return get_config().get("app", {})


def database_url() -> str:
    return app_settings().get("database", {}).get("url", "sqlite:///./unishield.db")