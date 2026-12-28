"""Scoring helpers: load cases, run a guard, report rates with 95% Wilson intervals."""

import json
from math import sqrt
from pathlib import Path

DATA = Path(__file__).parent / "data"


def load(name):
    with open(DATA / f"{name}.jsonl", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


def wilson(hits, total, z=1.96):
    """95% Wilson score interval for hits/total, as (low, high) fractions."""
    if total == 0:
        return (0.0, 0.0)
    rate = hits / total
    centre = rate + z * z / (2 * total)
    margin = z * sqrt(rate * (1 - rate) / total + z * z / (4 * total * total))
    scale = 1 + z * z / total
    return (max(0.0, (centre - margin) / scale), min(1.0, (centre + margin) / scale))


def rate(hits, total):
    low, high = wilson(hits, total)
    return {
        "hits": hits,
        "total": total,
        "rate": round(hits / total, 4) if total else 0.0,
        "ci95": [round(low, 4), round(high, 4)],
    }


def run(guard, cases):
    """Return the subset of cases the guard blocks. Guards see text and channel only."""
    return [case for case in cases if guard(case["text"], case["channel"])]
