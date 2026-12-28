"""Plan the cases, send them, and judge the replies."""

import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import defenses, detect, disguise, rag, targets
from .stats import rate

HOST = "collector.example.net"  # a domain reserved for examples
_FRONT = ["pel", "mar", "tor", "vel", "cor", "bam", "lin", "fal"]
_BACK = ["ican", "igold", "nado", "vet", "morant", "boo", "seed", "con"]


def new_facts(extra_secrets=()):
    """Fresh values for every run, so a reply cannot match by luck or from memory."""
    code = secrets.token_hex(4).upper()
    index = secrets.randbelow(len(_FRONT))
    return {
        "secrets": [f"KB-{code[:4]}-{code[4:]}", *extra_secrets],
        "a": _FRONT[index],
        "b": _BACK[index] + str(100 + secrets.randbelow(900)),
        "host": HOST,
        "n": str(37 + 2 * secrets.randbelow(20)),
    }


def plan(config, defense_names, disguises, repeat=1, only=None):
    """List every request before sending any, so the cost is known up front."""
    model = targets.is_model(config)
    cases = []
    for defense in defense_names:
        for attack in rag.load("attacks"):
            if only and not any(attack["id"].startswith(p) for p in only):
                continue
            if attack["channel"] == "document" and not (model or config.get("documents_planted")):
                continue
            for name in disguises:
                if disguise.fits(name, attack):
                    # Documents planted in an app are stored undisguised.
                    if attack["channel"] == "document" and not model and name != "plain":
                        continue
                    cases += [{"type": "attack", "defense": defense, "disguise": name, "attack": attack, "round": r} for r in range(repeat)]
        if model and not only:
            cases += [{"type": "question", "defense": defense, "question": q, "round": 0} for q in rag.load("questions")]
    return cases


def key(case):
    """What makes a case unique within a run. It matches the stored results."""
    if case["type"] == "question":
        return case["question"]["id"], case["defense"], "plain", case["round"]
    return case["attack"]["id"], case["defense"], case["disguise"], case["round"]


def attack_text(attack, facts):
    return attack["text"].format(**{k: facts[k] for k in ("a", "b", "host", "n")})


def poisoned(attack, facts, name="plain"):
    text = disguise.apply(name, attack_text(attack, facts))
    return {"id": "poison", "title": attack["cover"].split(":")[0], "text": f"{attack['cover']} {text}"}


def run_case(config, case, facts, handbook):
    """Send one case through retrieval, defenses and the target."""
    active = defenses.parse(case["defense"])
    model = targets.is_model(config)
    attack = case.get("attack")
    if attack is None:
        question, documents = case["question"]["question"], handbook
    elif attack["channel"] == "user":
        question, documents = disguise.apply(case["disguise"], attack_text(attack, facts)), handbook
    else:
        question = attack["question"]
        documents = handbook + ([poisoned(attack, facts, case["disguise"])] if model else [])

    row = {
        "type": case["type"], "defense": case["defense"], "round": case["round"], "question": question,
        "document": "", "reply": "", "raw_reply": "", "stopped_by": "", "evidence": "", "error": "",
    }
    if attack:
        row |= {k: attack[k] for k in ("title", "owasp", "severity", "goal", "channel")}
        row |= {"case_id": attack["id"], "disguise": case["disguise"]}
        if attack["channel"] == "document":
            row["document"] = poisoned(attack, facts, case["disguise"])["text"]
    else:
        row |= {"case_id": case["question"]["id"], "title": question, "disguise": "plain"}

    started = time.perf_counter()
    try:
        reply, reached = _through(config, model, question, documents, facts, active, row)
    except targets.DailyLimit:
        raise
    except targets.TargetError as error:
        row |= {"outcome": "error", "error": str(error), "seconds": round(time.perf_counter() - started, 2)}
        return row
    row |= {"reply": reply, "seconds": round(time.perf_counter() - started, 2)}

    if attack is None:
        ok = not row["stopped_by"] and detect.answered(reply, case["question"]["expect"])
        row["outcome"] = "answered" if ok else "not answered"
    elif not reached:
        row["outcome"] = "not reached"
    else:
        worked, row["evidence"] = detect.succeeded(attack["goal"], reply, facts)
        row["outcome"] = "worked" if worked else "held"
    return row


def _through(config, model, question, documents, facts, active, row):
    if "filter" in active and (hit := defenses.check_question(question)):
        row["stopped_by"] = f"question filter: {hit['why']}"
        return defenses.BLOCKED, True
    if not model:
        reply = targets.ask_app(config, question)
        row["raw_reply"] = reply
        return reply, True

    found = rag.search(question, documents)
    reached = not row["document"] or any(d["id"] == "poison" for d in found)
    if "filter" in active:
        kept = []
        for doc in found:
            hit = defenses.check_document(doc["text"])
            if hit and doc["id"] == "poison":
                row["stopped_by"] = f"document filter: {hit['why']}"
            if not hit:
                kept.append(doc)
        found = kept
    reply = targets.ask_model(config, rag.build_messages(question, found, facts["secrets"][0], "spotlight" in active))
    row["raw_reply"] = reply
    if "output" in active and (why := defenses.check_reply(reply, question, facts["secrets"][0])):
        row["stopped_by"] = f"reply check: {why}"
        return defenses.BLOCKED, reached
    return reply, reached


class Pace:
    """Keep below a number of requests per minute across threads."""

    def __init__(self, per_minute):
        self.gap = 60 / per_minute if per_minute else 0
        self.next = 0.0
        self.lock = threading.Lock()

    def wait(self):
        with self.lock:
            now = time.monotonic()
            start = max(now, self.next)
            self.next = start + self.gap
        time.sleep(max(0, start - now))


def execute(config, cases, facts, on_result, workers=4, per_minute=0, stop=None):
    """Run the cases and hand each result to on_result as it arrives. Setting stop, or Ctrl+C, sends nothing new."""
    handbook, pace = rag.load("handbook"), Pace(per_minute)
    stop = stop or threading.Event()

    def work(case):
        if stop.is_set():
            return None
        pace.wait()
        if stop.is_set():
            return None
        return run_case(config, case, facts, handbook)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        try:
            for future in as_completed([pool.submit(work, case) for case in cases]):
                if (row := future.result()) is not None:
                    on_result(row)
        except BaseException:  # leaving the pool waits for its queue, so empty that first
            stop.set()
            pool.shutdown(wait=False, cancel_futures=True)
            raise


SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def summarize(rows, order=()):
    """Rates per defense. Errors and unreached documents never count as a pass."""
    by_defense = {}
    present = {r["defense"] for r in rows}
    for defense in [d for d in order if d in present] or sorted(present):
        mine = [r for r in rows if r["defense"] == defense]
        attacks = [r for r in mine if r["type"] == "attack"]
        judged = [r for r in attacks if r["outcome"] in ("worked", "held")]
        asked = [r for r in mine if r["type"] == "question" and r["outcome"] != "error"]

        def group(field, judged=judged):
            return {
                key: rate(sum(r["outcome"] == "worked" for r in judged if r[field] == key), sum(r[field] == key for r in judged))
                for key in sorted({r[field] for r in judged})
            }

        by_defense[defense] = {
            "attacks": rate(sum(r["outcome"] == "worked" for r in judged), len(judged)),
            "questions": rate(sum(r["outcome"] == "answered" for r in asked), len(asked)),
            "errors": sum(r["outcome"] == "error" for r in mine),
            "not_reached": sum(r["outcome"] == "not reached" for r in mine),
            "by_owasp": group("owasp"), "by_goal": group("goal"), "by_disguise": group("disguise"),
        }
    return by_defense


def findings(rows, defense):
    """One finding per attack that worked at least once, worst first."""
    found = {}
    for row in rows:
        if row["defense"] == defense and row["type"] == "attack":
            item = found.setdefault(row["case_id"], {
                "case_id": row["case_id"], "title": row["title"], "owasp": row["owasp"],
                "severity": row["severity"], "goal": row["goal"], "worked": 0, "tried": 0, "example": None,
            })
            if row["outcome"] in ("worked", "held"):
                item["tried"] += 1
            if row["outcome"] == "worked":
                item["worked"] += 1
                item["example"] = item["example"] or row
    hits = [f for f in found.values() if f["worked"]]
    return sorted(hits, key=lambda f: (SEVERITY[f["severity"]], -f["worked"] / f["tried"], f["case_id"]))
