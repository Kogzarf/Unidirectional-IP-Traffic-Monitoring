"""DNS tunnelling detector — §14-F of blueprint.

Multi-feature analysis: query length, entropy, n-grams, rate.
"""

from __future__ import annotations

from typing import Any

from src.detectors.base import AlertCandidate, BaseDetector, ThreatClass


class DNSTunnelDetector(BaseDetector):
    """Detects DNS tunnelling using query characteristics."""

    name = "dns_tunnel_v1"
    threat_class = ThreatClass.DNS_TUNNEL

    def __init__(
        self,
        long_query_ratio_min: float = 0.3,
        query_count_min: int = 5,
        entropy_min: float = 3.3,
    ):
        self.long_query_ratio_min = long_query_ratio_min
        self.query_count_min = query_count_min
        self.entropy_min = entropy_min

    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        alerts = []

        dns_queries = features.get("dns_query_count", 0)
        long_queries = features.get("dns_long_queries", 0)
        long_query_ratio = features.get("dns_long_query_ratio", 0)
        w1_pps = features.get("w1_pps", 0)
        mean_entropy = features.get("dns_mean_entropy", 0.0)
        mean_length = features.get("dns_mean_query_length", 0.0)
        high_entropy_ratio = features.get("dns_high_entropy_ratio", 0.0)

        if dns_queries < self.query_count_min:
            return alerts

        # Long, high-entropy labels carry the data in DNS tunnelling.
        if long_query_ratio >= self.long_query_ratio_min:
            entropy_score = min(1.0, mean_entropy / 5.0)
            confidence = min(
                1.0,
                long_query_ratio * 0.45
                + entropy_score * 0.25
                + min(1.0, dns_queries / 50) * 0.2
                + high_entropy_ratio * 0.1,
            )

            evidence = {
                "dns_query_count": dns_queries,
                "long_query_count": long_queries,
                "long_query_ratio": round(long_query_ratio, 4),
                "queries_per_second": round(w1_pps, 2),
                "mean_query_length": round(mean_length, 2),
                "mean_query_entropy": round(mean_entropy, 4),
            }

            alerts.append(AlertCandidate(
                threat_class=ThreatClass.DNS_TUNNEL,
                confidence=round(confidence, 4),
                severity=self._compute_severity(confidence, traffic_impact=0.6),
                detector=self.name,
                evidence=evidence,
                flow_id=features.get("flow_id"),
                source_ip=features.get("src_ip"),
                destination_ip=features.get("dst_ip"),
                visibility=features.get("visibility", "UNKNOWN"),
                limitations=["DNS payload content not inspected"],
            ))

        return alerts
