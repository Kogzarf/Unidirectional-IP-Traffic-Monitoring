"""Shared helpers for enterprise Layer 2 and flow-metadata detectors."""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Any, Iterable, Optional

logger = logging.getLogger(__name__)

_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def as_str_list(value: Any) -> list[str]:
    """Normalize a YAML/list/string configuration value to a string list."""
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value).strip()]


def normalize_mac(value: Any) -> Optional[str]:
    """Return a canonical lower-case MAC address or None."""
    if value is None:
        return None
    text = str(value).strip().lower().replace("-", ":")
    return text if _MAC_RE.match(text) else None


def is_usable_unicast_mac(value: Any) -> bool:
    """Reject broadcast/multicast/all-zero MACs before using them as evidence."""
    mac = normalize_mac(value)
    if mac is None:
        return False
    first_octet = int(mac[:2], 16)
    if mac == "00:00:00:00:00:00":
        return False
    if first_octet & 0x01:  # multicast / broadcast
        return False
    return True


def parse_networks(values: Iterable[str]) -> list[ipaddress._BaseNetwork]:
    """Parse CIDR/IP entries, skipping invalid values with a warning."""
    networks: list[ipaddress._BaseNetwork] = []
    for raw in values:
        try:
            networks.append(ipaddress.ip_network(str(raw).strip(), strict=False))
        except ValueError:
            logger.warning("Ignoring invalid network in detector configuration: %r", raw)
    return networks


def ip_in_networks(ip: str, networks: list[ipaddress._BaseNetwork]) -> bool:
    """Return True when an IP belongs to at least one configured network."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


def matches_entries(ip: str, entries: Iterable[str]) -> bool:
    """Match an IP against an allowlist that may contain IPs or CIDRs."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for raw in entries:
        text = str(raw).strip()
        if not text:
            continue
        try:
            if "/" in text:
                if address in ipaddress.ip_network(text, strict=False):
                    return True
            elif address == ipaddress.ip_address(text):
                return True
        except ValueError:
            continue
    return False


def clamp_confidence(value: float) -> float:
    return max(0.0, min(0.99, round(value, 3)))
