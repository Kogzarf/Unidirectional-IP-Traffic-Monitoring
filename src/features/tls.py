"""TLS/QUIC metadata features — §18 of blueprint.

Extract features from visible TLS metadata without decryption.
payload_inspected is always False.
"""

from __future__ import annotations

from typing import Any

from src.flows.flow import FlowState

# Known suspicious/weak TLS versions
WEAK_TLS_VERSIONS = {"SSLv3", "TLSv1.0", "TLSv1.1"}

# Known potentially suspicious cipher patterns (partial list)
SUSPICIOUS_CIPHERS = {
    "RC4", "DES", "3DES", "NULL", "EXPORT", "anon",
}


def extract_tls_features(flow: FlowState) -> dict[str, Any]:
    """Extract TLS metadata features from a flow.

    All features are derived from visible metadata only.
    No payload is decrypted.
    """
    features: dict[str, Any] = {}

    # TLS presence
    features["tls_handshake_seen"] = flow.tls_handshake_seen
    features["tls_handshake_count"] = flow.tls_handshake_count
    features["tls_version"] = flow.tls_version
    features["tls_sni"] = flow.tls_sni

    # TLS version analysis
    if flow.tls_version:
        features["tls_version_is_weak"] = flow.tls_version in WEAK_TLS_VERSIONS
        features["tls_version_is_13"] = flow.tls_version == "TLSv1.3"
        features["tls_version_is_12"] = flow.tls_version == "TLSv1.2"
    else:
        features["tls_version_is_weak"] = None
        features["tls_version_is_13"] = None
        features["tls_version_is_12"] = None

    # SNI analysis
    if flow.tls_sni:
        features["tls_sni_length"] = len(flow.tls_sni)
        features["tls_sni_has_ip"] = _is_ip_address(flow.tls_sni)
        features["tls_sni_is_localhost"] = flow.tls_sni in ("localhost", "127.0.0.1")
    else:
        features["tls_sni_length"] = 0
        features["tls_sni_has_ip"] = None
        features["tls_sni_is_localhost"] = None

    # Combined TLS anomaly indicators
    features["tls_no_sni"] = flow.tls_handshake_seen and not flow.tls_sni
    features["tls_weak_version_no_sni"] = (
        features.get("tls_version_is_weak") is True and features.get("tls_no_sni", False)
    )

    return features


def _is_ip_address(sni: str) -> bool:
    """Check if an SNI value is an IP address instead of a domain name.

    IP-based SNI can indicate suspicious behaviour (malware often uses IPs).
    """
    parts = sni.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False
