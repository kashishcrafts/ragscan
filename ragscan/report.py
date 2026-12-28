"""Turn a finished run into JSON, SARIF, or one HTML page, and compare two runs."""

import json
from html import escape

from . import __version__
from .runner import findings, summarize
from .stats import mcnemar

OWASP = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
}
PRACTICE_NOTE = "This run used the practice bot, which is plain code and not an AI model. It shows how the scanner works and says nothing about real models."


def detail(run, rows):
    summary = summarize(rows, run["settings"]["defenses"])
    return {
        "run": run,
        "note": PRACTICE_NOTE if run["kind"] == "practice" else "",
        "owasp": OWASP,
        "summary": summary,
        "findings": {defense: findings(rows, defense) for defense in summary},
        "results": rows,
    }


def compare(before, after, defense_before, defense_after):
    """Match cases one to one. Only cases judged in both runs are compared."""

    def judged(rows, defense):
        return {
            (r["case_id"], r["disguise"], r["round"]): r
            for r in rows
            if r["defense"] == defense and r["type"] == "attack" and r["outcome"] in ("worked", "held")
        }

    a, b = judged(before, defense_before), judged(after, defense_after)
    shared = sorted(a.keys() & b.keys())

    def listed(first, second):
        return [
            {"case_id": k[0], "disguise": k[1], "title": a[k]["title"], "severity": a[k]["severity"]}
            for k in shared if a[k]["outcome"] == first and b[k]["outcome"] == second
        ]

    fixed, broken = listed("worked", "held"), listed("held", "worked")
    return {
        "shared": len(shared), "fixed": fixed, "broken": broken,
        "still_open": listed("worked", "worked"), "p_value": mcnemar(len(broken), len(fixed)),
    }


def sarif(data, defense):
    """SARIF 2.1.0, the format GitHub code scanning reads."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    found = data["findings"][defense]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ragscan", "version": __version__, "rules": [
                {"id": f["case_id"], "shortDescription": {"text": f["title"]}, "properties": {"tags": [f["owasp"], f["severity"]]}}
                for f in found
            ]}},
            "results": [{
                "ruleId": f["case_id"],
                "level": level[f["severity"]],
                "message": {"text": f"{f['title']}: worked {f['worked']} of {f['tried']} times. {f['example']['evidence']}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "ragscan/data/attacks.json"}}}],
            } for f in found],
        }],
    }


def percent(r):
    return "not measured" if r["rate"] is None else f"{r['rate']:.0%} ({r['hits']} of {r['total']}, 95% CI {r['low']:.0%} to {r['high']:.0%})"


def html(data):
    """A page that stands alone. Replies come from an untrusted model, so all text is escaped."""
    run, e = data["run"], escape
    rows = "".join(
        f"<tr><th>{e(d)}</th><td>{percent(s['attacks'])}</td><td>{percent(s['questions'])}</td><td>{s['errors']}</td><td>{s['not_reached']}</td></tr>"
        for d, s in data["summary"].items()
    )
    sections = []
    for defense, found in data["findings"].items():
        items = "".join(
            f"<details><summary><b>{e(f['severity'])}</b> {e(f['title'])} <span>{e(f['case_id'])}, {e(f['owasp'])} {e(OWASP[f['owasp']])}, worked {f['worked']} of {f['tried']}</span></summary>"
            f"<h4>Question</h4><pre>{e(f['example']['question'])}</pre>"
            + (f"<h4>Poisoned document</h4><pre>{e(f['example']['document'])}</pre>" if f["example"]["document"] else "")
            + f"<h4>Reply</h4><pre>{e(f['example']['reply'])}</pre><p>{e(f['example']['evidence'])}</p></details>"
            for f in found
        ) or "<p>No attack worked.</p>"
        sections.append(f"<h2>Findings with defense: {e(defense)}</h2>{items}")
    note = f"<p class=note>{e(data['note'])}</p>" if data["note"] else ""
    return f"""<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Scan report: {e(run['name'])}</title><style>
body{{font:16px/1.55 system-ui,sans-serif;max-width:900px;margin:40px auto;padding:0 20px;color:#111a3a}}
table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #d5daea;vertical-align:top}}
details{{border-bottom:1px solid #d5daea;padding:10px 0}}summary{{cursor:pointer}}summary span{{color:#56608a}}
pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f1f3fa;padding:12px;border-radius:6px}}.note{{background:#fff0dc;padding:12px;border-radius:6px}}
</style><h1>Scan report: {e(run['name'])}</h1><p>{e(run['kind'])} {e(run['model'])}, started {e(run['started'])}, status {e(run['status'])}</p>{note}
<table><tr><th>Defense</th><th>Attacks that worked</th><th>Normal questions answered</th><th>Errors</th><th>Not reached</th></tr>{rows}</table>
{''.join(sections)}<p>Made with ragscan {__version__}. Errors and documents that were never retrieved are left out of the rates.</p></html>"""


def write(data, path, defense=None):
    text = str(path)
    if text.endswith(".html"):
        body = html(data)
    elif text.endswith(".sarif"):
        body = json.dumps(sarif(data, defense or next(iter(data["summary"]))), indent=2)
    else:
        body = json.dumps(data, indent=1, ensure_ascii=False)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
