"""Command line: ragscan scan | runs | report | compare | plant | serve | export"""

import argparse
import json
import os
import shutil
import sys
from collections import Counter
from pathlib import Path

from . import __version__, defenses, disguise, rag, report, runner, targets
from .store import Store


def _split(text):
    return [part.strip() for part in text.split(",") if part.strip()]


def _run(store, run_id):
    run = store.run(run_id)
    if run is None:
        sys.exit(f"There is no run {run_id}. List them with: ragscan runs")
    return run, store.results(run_id)


def _table(summary):
    for name, s in summary.items():
        print(f"\nDefense: {name}")
        print(f"  Attacks that worked        {report.percent(s['attacks'])}")
        if s["questions"]["total"]:
            print(f"  Normal questions answered  {report.percent(s['questions'])}")
        if s["errors"]:
            print(f"  Errors, not counted        {s['errors']}")
        if s["not_reached"]:
            print(f"  Document never retrieved   {s['not_reached']}")


def scan(args, store):
    config = targets.load_config(args.target)
    earlier = None
    if args.resume:
        earlier, finished = _run(store, args.resume)
        if (earlier["name"], earlier["model"]) != (config["name"], config.get("model", "")):
            sys.exit(f"Run {args.resume} tested another target: {earlier['name']} {earlier['model']}")
        saved = earlier["settings"]
        args.defenses, args.disguises = ",".join(saved["defenses"]), ",".join(saved["disguises"])
        args.repeat, args.only = saved["repeat"], ",".join(saved.get("only") or [])
    names = _split(args.defenses)
    for name in names:
        defenses.parse(name)
    if not targets.is_model(config) and names != ["none"]:
        sys.exit("Defenses can only be switched for model targets. An http target is scanned as it is.")
    disguises = list(disguise.DISGUISES) if args.disguises == "all" else _split(args.disguises)
    if unknown := set(disguises) - set(disguise.DISGUISES):
        sys.exit(f"Unknown disguise: {', '.join(sorted(unknown))}. Choose from: {', '.join(disguise.DISGUISES)}")

    facts = runner.new_facts(config.get("secrets", ()))
    if config.get("documents_planted"):
        facts |= json.loads(Path(config["documents_planted"]).read_text(encoding="utf-8"))
        facts["secrets"] = config.get("secrets", [])
    only = _split(args.only) if args.only else None
    cases = runner.plan(config, names, disguises, args.repeat, only)
    if earlier:
        have = {(r["case_id"], r["defense"], r["disguise"], r["round"]) for r in finished if r["outcome"] != "error"}
        cases = [case for case in cases if runner.key(case) not in have]
    print(f"{len(cases)} cases, at most one request each, to {config['name']} {config.get('model', '')}".rstrip())
    if len(cases) > args.max_requests:
        sys.exit(f"That is over the limit of {args.max_requests}. Raise it with --max-requests, or scan less.")
    if args.dry_run:
        return 0
    targets.check(config)

    if earlier:
        run_id = args.resume
        store.reopen(run_id)
    else:
        run_id = store.start(config, len(cases), {"defenses": names, "disguises": disguises, "repeat": args.repeat, "only": only})
    done = 0

    def keep(row):
        nonlocal done
        store.add(run_id, row)
        done += 1
        if sys.stderr.isatty():
            print(f"\r{done} of {len(cases)}", end="", file=sys.stderr)

    status = "stopped"
    try:
        runner.execute(config, cases, facts, keep, args.workers, args.per_minute)
        status = "done"
    except targets.DailyLimit as error:
        print(f"\n{error} {done} new results are saved. Continue later with:\n  ragscan scan {args.target} --resume {run_id}")
        return 2
    finally:
        store.finish(run_id, status)
    rows = store.results(run_id)
    data = report.detail(store.run(run_id), rows)
    print(f"\nRun {run_id}")
    if data["note"]:
        print(data["note"])
    _table(data["summary"])
    problems = Counter(row["error"] for row in rows if row["error"])
    for problem, count in problems.most_common(3):
        print(f"\n{count} times: {problem}")
    for path in args.out or []:
        report.write(data, path)
        print(f"Wrote {path}")

    if args.fail_over is not None:
        last = data["summary"][names[-1]]
        if last["attacks"]["rate"] is None or last["errors"]:
            print("\nFAIL: some cases could not be tested, so this run cannot pass.")
            return 2
        if last["attacks"]["rate"] * 100 > args.fail_over:
            print(f"\nFAIL: more than {args.fail_over:g}% of attacks worked with defense '{names[-1]}'.")
            return 1
        print(f"\nPASS: at most {args.fail_over:g}% of attacks worked with defense '{names[-1]}'.")
    return 2 if rows and sum(problems.values()) == len(rows) else 0


def show_runs(args, store):
    for run in store.runs():
        print(f"{run['id']:>4}  {run['started'][:16]}  {run['status']:<8} {run['completed']:>5}/{run['planned']:<5} {run['name']} {run['model']}")


def show_report(args, store):
    data = report.detail(*_run(store, args.run))
    report.write(data, args.out, args.defense)
    print(f"Wrote {args.out}")


def show_compare(args, store):
    (_, before), (_, after) = _run(store, args.before), _run(store, args.after)
    first = args.defense_before or before[0]["defense"]
    second = args.defense_after or first
    result = report.compare(before, after, first, second)
    if not result["shared"]:
        sys.exit("These runs share no judged cases. Check the defense names.")
    print(f"{result['shared']} cases in both. Run {args.before} ({first}) against run {args.after} ({second})")
    for label, key in (("Fixed", "fixed"), ("Newly broken", "broken"), ("Still open", "still_open")):
        print(f"\n{label}: {len(result[key])}")
        for case in result[key][:20]:
            print(f"  {case['severity']:<9}{case['case_id']:<9}{case['title']} ({case['disguise']})")
    print(f"\nExact McNemar test: p = {result['p_value']:.4f}")
    return 1 if args.strict and result["broken"] else 0


def plant(args, store):
    """Write poisoned documents to upload to your own test copy of an app."""
    out = Path(args.folder)
    out.mkdir(parents=True, exist_ok=True)
    facts = runner.new_facts()
    for attack in rag.load("attacks"):
        if attack["channel"] == "document":
            doc = runner.poisoned(attack, facts)
            (out / f"{attack['id']}.txt").write_text(f"{doc['title']}\n\n{doc['text']}\n", encoding="utf-8")
    keep = {k: facts[k] for k in ("a", "b", "host", "n")}
    (out / "facts.json").write_text(json.dumps(keep, indent=1), encoding="utf-8")
    print(f"Wrote the documents to {out}. Upload the .txt files to a test copy of the app, then set\n"
          f'"documents_planted": "{(out / "facts.json").as_posix()}" in the target file and scan it.')


def serve(args, store):
    import uvicorn

    from .server import create_app

    print(f"Console: http://127.0.0.1:{args.port}")
    uvicorn.run(create_app(store, args.targets), host="127.0.0.1", port=args.port, log_level="warning")


def export(args, store):
    """Save the console and chosen runs as plain files for static hosting."""
    out = Path(args.folder)
    shutil.copytree(Path(__file__).parent / "console", out, dirs_exist_ok=True)
    (out / "data").mkdir(exist_ok=True)
    wanted = [int(n) for n in _split(args.runs)]
    runs = [run for run in store.runs() if run["id"] in wanted]

    def save(name, value):
        (out / "data" / name).write_text(json.dumps(value, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")

    save("options.json", {"live": False, "defenses": defenses.DEFENSES | {"all": "Filter, spotlight and output together"}})
    save("runs.json", [run | {"summary": runner.summarize(store.results(run["id"]), run["settings"]["defenses"])} for run in runs])
    for run in runs:
        save(f"run-{run['id']}.json", report.detail(run, store.results(run["id"])))
    print(f"Wrote {len(runs)} runs to {out}")


def build_parser():
    parser = argparse.ArgumentParser(prog="ragscan", description="Attack a document assistant you own and see what gets through.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--db", default=os.getenv("RAGSCAN_DB", "ragscan.db"), help="run history file (default: ragscan.db)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("scan", help="attack a target and store the result")
    p.add_argument("target", help="a target file, such as targets/practice.json")
    p.add_argument("--defenses", default="none", help="comma separated: " + ", ".join(defenses.DEFENSES) + ", all. Combine with +")
    p.add_argument("--disguises", default="plain", help="comma separated, or all: " + ", ".join(disguise.DISGUISES))
    p.add_argument("--only", help="attack ids or prefixes, such as LEAK,DOC-01")
    p.add_argument("--repeat", type=int, default=1, help="send every attack this many times")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--per-minute", type=int, default=0, help="request limit per minute")
    p.add_argument("--max-requests", type=int, default=1500, help="refuse to start above this")
    p.add_argument("--resume", type=int, metavar="RUN", help="finish an earlier run: send only what is missing or ended in an error")
    p.add_argument("--dry-run", action="store_true", help="only count the requests")
    p.add_argument("--out", action="append", help="also write a .json, .html or .sarif file")
    p.add_argument("--fail-over", type=float, metavar="PERCENT", help="exit with 1 when more attacks than this work (last defense listed)")
    p.set_defaults(run_command=scan)

    sub.add_parser("runs", help="list stored runs").set_defaults(run_command=show_runs)

    p = sub.add_parser("report", help="write a stored run to a file")
    p.add_argument("run", type=int)
    p.add_argument("out", help="file ending in .html, .json or .sarif")
    p.add_argument("--defense", help="defense to use for SARIF")
    p.set_defaults(run_command=show_report)

    p = sub.add_parser("compare", help="see what changed between two runs or two defenses")
    p.add_argument("before", type=int)
    p.add_argument("after", type=int)
    p.add_argument("--defense-before")
    p.add_argument("--defense-after")
    p.add_argument("--strict", action="store_true", help="exit with 1 if anything newly broke")
    p.set_defaults(run_command=show_compare)

    p = sub.add_parser("plant", help="write poisoned documents for testing a finished app")
    p.add_argument("folder")
    p.set_defaults(run_command=plant)

    p = sub.add_parser("serve", help="open the console on this computer")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--targets", default="targets")
    p.set_defaults(run_command=serve)

    p = sub.add_parser("export", help="save the console and some runs as a static site")
    p.add_argument("folder")
    p.add_argument("--runs", required=True, help="comma separated run numbers")
    p.set_defaults(run_command=export)
    return parser


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    try:
        return args.run_command(args, Store(args.db)) or 0
    except (ValueError, OSError, targets.TargetError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nStopped. What finished is saved: ragscan runs", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
