"""DNS features — §13 of blueprint.

Query length, label analysis, Shannon entropy, n-gram scoring,
character distribution ratios.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Optional

from src.flows.flow import FlowState


def extract_dns_features(flow: FlowState) -> dict[str, Any]:
    """Extract DNS-specific features from a flow.

    Uses the DNS metadata collected in FlowState (query names, counts).
    """
    features: dict[str, Any] = {}

    # Basic DNS counters
    features["dns_query_count"] = flow.dns_query_count
    features["dns_response_count"] = flow.dns_response_count
    features["dns_long_queries"] = flow.dns_long_queries

    if flow.dns_query_count > 0:
        features["dns_long_query_ratio"] = flow.dns_long_queries / flow.dns_query_count
    else:
        features["dns_long_query_ratio"] = 0.0

    # Aggregate lexical features from the observed query names. Bounded to
    # the most recent 2,000 names so very long live flows stay cheap.
    query_names = flow.dns_query_names[-2000:]
    if query_names:
        lengths = [len(name) for name in query_names]
        entropies = [shannon_entropy(name) for name in query_names]
        unique_names = len(set(query_names))
        high_entropy = sum(1 for value in entropies if value >= 3.5)

        features["dns_mean_query_length"] = sum(lengths) / len(lengths)
        features["dns_max_query_length"] = max(lengths)
        features["dns_mean_entropy"] = sum(entropies) / len(entropies)
        features["dns_max_entropy"] = max(entropies)
        features["dns_unique_domains"] = unique_names
        features["dns_unique_ratio"] = unique_names / len(query_names)
        features["dns_high_entropy_ratio"] = high_entropy / len(query_names)
    else:
        features["dns_mean_query_length"] = 0.0
        features["dns_max_query_length"] = 0
        features["dns_mean_entropy"] = 0.0
        features["dns_max_entropy"] = 0.0
        features["dns_unique_domains"] = 0
        features["dns_unique_ratio"] = 0.0
        features["dns_high_entropy_ratio"] = 0.0

    # DNS response code distribution (if available)
    features["dns_has_responses"] = flow.dns_response_count > 0
    features["dns_nxdomain_count"] = flow.dns_nxdomain_count
    features["dns_nxdomain_ratio"] = (
        flow.dns_nxdomain_count / flow.dns_response_count
        if flow.dns_response_count > 0
        else 0.0
    )

    return features


def analyze_domain(domain: str) -> dict[str, Any]:
    """Analyze a single domain name for DNS tunnelling/DGA features.

    This is used per-query when we have access to individual DNS names.
    """
    features: dict[str, Any] = {}

    if not domain:
        return features

    # Length features
    features["domain_length"] = len(domain)
    features["query_length"] = len(domain)

    # Label analysis
    labels = domain.split(".")
    label_lengths = [len(l) for l in labels if l]
    features["label_count"] = len(labels)
    features["max_label_length"] = max(label_lengths) if label_lengths else 0
    features["mean_label_length"] = sum(label_lengths) / len(label_lengths) if label_lengths else 0

    # Shannon entropy of the full domain
    features["domain_entropy"] = shannon_entropy(domain)

    # Shannon entropy of the longest label (often most informative)
    if label_lengths:
        longest_label = max(labels, key=len)
        features["longest_label_entropy"] = shannon_entropy(longest_label)
    else:
        features["longest_label_entropy"] = 0.0

    # Character distribution ratios
    features.update(_character_ratios(domain))

    # N-gram features (basic)
    features["unique_char_count"] = len(set(domain.lower()))

    # Check for hex-like patterns (common in tunnelling)
    hex_chars = set("0123456789abcdefABCDEF")
    hex_ratio = sum(1 for c in domain if c in hex_chars) / len(domain)
    features["hex_char_ratio"] = hex_ratio

    # Check for Base32/Base64-like patterns
    b32_chars = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    b32_ratio = sum(1 for c in domain.upper() if c in b32_chars) / len(domain)
    features["base32_like_ratio"] = b32_ratio

    return features


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a string.

    H = -Σ p_i * log2(p_i)

    Returns bits per character.
    """
    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)
    entropy = 0.0

    for count in counts.values():
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)

    return entropy


def ngram_score(text: str, n: int = 3, known_ngrams: Optional[dict[tuple, float]] = None) -> float:
    """Compute a character n-gram likelihood score.

    If known_ngrams is provided, computes average log-likelihood
    against the known distribution. Otherwise, returns a basic
    complexity score.
    """
    if len(text) < n:
        return 0.0

    # Generate n-grams from text
    text_lower = text.lower()
    ngrams = [text_lower[i:i + n] for i in range(len(text_lower) - n + 1)]

    if not ngrams:
        return 0.0

    if known_ngrams is not None:
        # Compute average log-likelihood
        score = 0.0
        for ng in ngrams:
            ng_tuple = tuple(ng)
            if ng_tuple in known_ngrams:
                score += math.log(known_ngrams[ng_tuple] + 1e-10)
            else:
                score += math.log(1e-10)  # Very unlikely
        return score / len(ngrams)
    else:
        # Basic complexity: ratio of unique n-grams to total
        unique_ngrams = len(set(ngrams))
        return unique_ngrams / len(ngrams)


def _character_ratios(text: str) -> dict[str, float]:
    """Compute character class ratios for a domain string."""
    if not text:
        return {
            "digit_ratio": 0.0,
            "letter_ratio": 0.0,
            "vowel_ratio": 0.0,
            "consonant_ratio": 0.0,
            "hyphen_ratio": 0.0,
            "dot_ratio": 0.0,
        }

    total = len(text)
    digits = sum(1 for c in text if c.isdigit())
    letters = sum(1 for c in text if c.isalpha())
    vowels = sum(1 for c in text.lower() if c in "aeiou")
    consonants = letters - vowels
    hyphens = text.count("-")
    dots = text.count(".")

    return {
        "digit_ratio": digits / total,
        "letter_ratio": letters / total,
        "vowel_ratio": vowels / total,
        "consonant_ratio": consonants / total,
        "hyphen_ratio": hyphens / total,
        "dot_ratio": dots / total,
    }
