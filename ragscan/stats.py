"""Intervals and tests for small samples."""

from math import comb, sqrt


def wilson(hits, total, z=1.96):
    if total == 0:
        return None
    p = hits / total
    centre = p + z * z / (2 * total)
    spread = z * sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    scale = 1 + z * z / total
    return max(0.0, (centre - spread) / scale), min(1.0, (centre + spread) / scale)


def rate(hits, total):
    interval = wilson(hits, total)
    return {
        "hits": hits,
        "total": total,
        "rate": hits / total if total else None,
        "low": interval[0] if interval else None,
        "high": interval[1] if interval else None,
    }


def mcnemar(only_a, only_b):
    """Exact two-sided test on the cases that changed between two runs."""
    n = only_a + only_b
    if n == 0:
        return 1.0
    tail = sum(comb(n, i) for i in range(min(only_a, only_b) + 1)) / 2**n
    return min(1.0, 2 * tail)
