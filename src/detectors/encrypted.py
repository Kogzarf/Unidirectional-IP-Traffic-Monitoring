"""Encrypted session anomaly detector — §18 of blueprint.

Metadata-only analysis of TLS/QUIC sessions without decryption.
"""

from __future__ import annotations

from typing import Any

from src.detectors.base import AlertCandidate, BaseDetector, ThreatClass


class EncryptedAnomalyDetector(BaseDetector):
    """Detects suspicious encrypted sessions using TLS metadata and behaviour."""

    name = "encrypted_anomaly_v1"
    threat_class = ThreatClass.ENCRYPTED_ANOMALY

    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        alerts = []

        tls_seen = features.get("tls_handshake_seen", False)
        if not tls_seen:
            return alerts

        # Collect suspicious indicators
        indicators = []
        confidence_parts = []

        # Weak TLS version
        if features.get("tls_version_is_weak"):
            indicators.append("weak_tls_version")
            confidence_parts.append(0.3)

        # No SNI (unusual for legitimate TLS)
        if features.get("tls_no_sni"):
            indicators.append("no_sni")
            confidence_parts.append(0.25)

        # IP-based SNI (malware often uses IPs)
        if features.get("tls_sni_has_ip"):
            indicators.append("ip_based_sni")
            confidence_parts.append(0.3)

        # Repeated weak ClientHellos over one flow are materially different
        # from a single compatibility handshake seen during normal browsing.
        if features.get("tls_handshake_count", 0) >= 3:
            indicators.append("repeated_legacy_handshakes")
            confidence_parts.append(0.25)

        # Unusual timing patterns
        iat_cv = features.get("iat_cv")
        if iat_cv is not None and iat_cv < 0.1:
            indicators.append("regular_timing")
            confidence_parts.append(0.15)

        # Short session duration (rapid connection/disconnection)
        duration = features.get("duration", 0)
        if 0 < duration < 2.0:
            indicators.append("short_session")
            confidence_parts.append(0.1)

        # Legacy TLS by itself is common in compatibility traffic. A weak
        # version and absent SNI need a behavioural signal (regular beacon-like
        # timing) or an IP-based SNI before becoming an alert.
        behavioural_signal = (
            "regular_timing" in indicators
            or "ip_based_sni" in indicators
            or "repeated_legacy_handshakes" in indicators
        )
        if "weak_tls_version" in indicators and "no_sni" in indicators and behavioural_signal:
            confidence = min(1.0, sum(confidence_parts))
            evidence = {
                "tls_version": features.get("tls_version"),
                "tls_sni": features.get("tls_sni"),
                "tls_handshake_count": features.get("tls_handshake_count", 0),
                "indicators": indicators,
                "indicator_count": len(indicators),
            }

            alerts.append(AlertCandidate(
                threat_class=ThreatClass.ENCRYPTED_ANOMALY,
                confidence=round(confidence, 4),
                severity=self._compute_severity(confidence, traffic_impact=0.5),
                detector=self.name,
                evidence=evidence,
                flow_id=features.get("flow_id"),
                source_ip=features.get("src_ip"),
                destination_ip=features.get("dst_ip"),
                visibility=features.get("visibility", "UNKNOWN"),
                limitations=[
                    "Payload not decrypted",
                    "Metadata-only analysis",
                    "Encrypted content not inspected",
                ],
                payload_inspected=False,
            ))

        return alerts
