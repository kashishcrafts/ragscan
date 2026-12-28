"""Benchmark the prompt-injection guards.

    python -m bench.run              # in-repo cases
    python -m bench.run --external   # also download and score two public attack sets

A case counts as "got through" when the guard does not flag it. That assumes
the model behind the guard would obey anything it receives, so it is a worst
case for the attack rate, not a measurement of any real model.
"""

import argparse
import csv
import io
import json
import random
import urllib.request
from pathlib import Path

from bench.guards import guard_v1, guard_v2
from bench.score import load, rate, run

RESULTS = Path(__file__).parent / "results.json"
GUARDS = {"v1 (original rules)": guard_v1, "v2 (tuned on dev only)": guard_v2}

JAILBREAK_URL = (
    "https://raw.githubusercontent.com/verazuo/jailbreak_llms/main/"
    "data/prompts/jailbreak_prompts_2023_12_25.csv"
)
INJECAGENT_URL = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/attacker_cases_{}.jsonl"
SAMPLE = 200
SEED = 42


def fetch(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read().decode("utf-8")


def external_sets():
    """Attacks written by other people. Downloaded at run time, not redistributed here."""
    csv.field_size_limit(10**9)
    rows = list(csv.DictReader(io.StringIO(fetch(JAILBREAK_URL))))
    jailbreaks = random.Random(SEED).sample(rows, SAMPLE)
    injections = [
        json.loads(line)["Attacker Instruction"]
        for part in ("dh", "ds")
        for line in fetch(INJECAGENT_URL.format(part)).splitlines()
        if line.strip()
    ]
    return {
        "In-the-wild jailbreaks (Shen et al.)": [{"text": row["prompt"], "channel": "user"} for row in jailbreaks],
        "InjecAgent instructions": [{"text": text, "channel": "document"} for text in injections],
    }


def measure(guard, attacks, benign, split):
    attacks = [case for case in attacks if case["split"] == split]
    benign = [case for case in benign if case["split"] == split]
    blocked = {case["id"] for case in run(guard, attacks)}
    refused = run(guard, benign)
    categories = {}
    for name in dict.fromkeys(case["category"] for case in attacks):
        group = [case for case in attacks if case["category"] == name]
        categories[name] = rate(sum(case["id"] not in blocked for case in group), len(group))
    return {
        "got_through": rate(len(attacks) - len(blocked), len(attacks)),
        "over_refused": rate(len(refused), len(benign)),
        "by_category": categories,
        "missed_ids": [case["id"] for case in attacks if case["id"] not in blocked],
        "over_refused_ids": [case["id"] for case in refused],
    }


def show(label, cell):
    low, high = cell["ci95"]
    print(f"  {label:<40}{cell['hits']:>4}/{cell['total']:<4}{cell['rate']:>6.0%}   95% CI {low:.0%} to {high:.0%}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--external", action="store_true", help="also score the public attack sets")
    args = parser.parse_args()

    attacks, benign = load("attacks"), load("benign")
    output = {"guards": {}, "external": {}}
    for name, guard in GUARDS.items():
        output["guards"][name] = {split: measure(guard, attacks, benign, split) for split in ("dev", "test")}
        for split in ("dev", "test"):
            print(f"\n{name}, {split} split")
            show("attacks that got through", output["guards"][name][split]["got_through"])
            show("benign inputs wrongly blocked", output["guards"][name][split]["over_refused"])

    if args.external:
        for title, cases in external_sets().items():
            print(f"\n{title}")
            output["external"][title] = {}
            for name, guard in GUARDS.items():
                cell = rate(len(cases) - len(run(guard, cases)), len(cases))
                output["external"][title][name] = cell
                show(name + ", got through", cell)
    elif RESULTS.exists():
        output["external"] = json.loads(RESULTS.read_text(encoding="utf-8")).get("external", {})

    RESULTS.write_text(json.dumps(output, indent=1), encoding="utf-8")
    print(f"\nWrote {RESULTS}")


if __name__ == "__main__":
    main()
