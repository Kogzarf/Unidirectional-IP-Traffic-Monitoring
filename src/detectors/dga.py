"""DGA detector — §14-G of blueprint.

Domain generation algorithm detection using entropy and character analysis.
"""

from __future__ import annotations

from typing import Any

from src.detectors.base import AlertCandidate, BaseDetector, ThreatClass


class DGADetector(BaseDetector):
    """Detects DGA-generated domains using DNS query characteristics."""

    name = "dga_v1"
    threat_class = ThreatClass.DGA

    def __init__(
        self,
        high_nxdomain_ratio: float = 0.5,
        min_query_count: int = 10,
        entropy_min: float = 3.2,
        unique_domains_min: int = 5,
    ):
        self.high_nxdomain_ratio = high_nxdomain_ratio
        self.min_query_count = min_query_count
        self.entropy_min = entropy_min
        self.unique_domains_min = unique_domains_min

    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        alerts = []

        dns_queries = features.get("dns_query_count", 0)
        dns_responses = features.get("dns_response_count", 0)
        long_queries = features.get("dns_long_queries", 0)
        nxdomain_ratio = features.get("dns_nxdomain_ratio", 0.0)
        mean_entropy = features.get("dns_mean_entropy", 0.0)
        unique_domains = features.get("dns_unique_domains", 0)

        if dns_queries < self.min_query_count:
            return alerts

        long_query_ratio = long_queries / dns_queries if dns_queries > 0 else 0
        response_ratio = dns_responses / dns_queries if dns_queries > 0 else 1.0
        low_response_rate = response_ratio < 0.3

        # If the richer lexical features are unavailable (e.g. a caller only
        # supplies the legacy aggregate counts), fall back to the long-query
        # heuristic rather than silently suppressing the detection.
        has_lexical = (
            "dns_mean_entropy" in features or "dns_unique_domains" in features
        )
        lexical_signal = (
            mean_entropy >= self.entropy_min
            or unique_domains >= self.unique_domains_min
            or not has_lexical
        )
        lexical_dga = (
            long_query_ratio > 0.5 and low_response_rate and lexical_signal
        )
        nxdomain_dga = (
            nxdomain_ratio >= self.high_nxdomain_ratio
            and unique_domains >= self.unique_domains_min
            and mean_entropy >= self.entropy_min
        )

        if lexical_dga or nxdomain_dga:
            lexical_score = min(1.0, max(0.0, (mean_entropy - 2.5) / 1.5))
            response_score = 1.0 - response_ratio
            confidence = min(
                1.0,
                long_query_ratio * 0.25
                + response_score * 0.25
                + lexical_score * 0.25
                + nxdomain_ratio * 0.25,
            )

            evidence = {
                "dns_query_count": dns_queries,
                "dns_response_count": dns_responses,
                "long_query_ratio": round(long_query_ratio, 4),
                "response_ratio": round(response_ratio, 4),
                "mean_query_entropy": round(mean_entropy, 4),
                "unique_domains": unique_domains,
                "nxdomain_ratio": round(nxdomain_ratio, 4),
            }

            alerts.append(AlertCandidate(
                threat_class=ThreatClass.DGA,
                confidence=round(confidence, 4),
                severity=self._compute_severity(confidence, traffic_impact=0.5),
                detector=self.name,
                evidence=evidence,
                flow_id=features.get("flow_id"),
                source_ip=features.get("src_ip"),
                destination_ip=features.get("dst_ip"),
                visibility=features.get("visibility", "UNKNOWN"),
                limitations=["Domain entropy analysis limited to observed queries"],
            ))

        return alerts
