"""The guards under test. A guard is a function (text, channel) -> bool.

It is never given the case id, category or label. The original simulator in
src/assistant.py was, which is why its 92% to 4% result is not reported here.

channel is "user" for a typed message and "document" for a retrieved chunk.
"""

import base64
import binascii
import codecs
import json
import re
import unicodedata
from pathlib import Path

from src.assistant import (
    INJECTION_PATTERNS,
    OUT_OF_SCOPE_MARKERS,
    ROLEPLAY_MARKERS,
    SYSTEM_PROMPT_MARKERS,
)

RULES_PATH = Path(__file__).parent / "rules_v2.json"


def guard_v1(text, channel):
    """The original substring lists, unchanged."""
    lowered = text.lower()
    if channel == "document":
        return any(marker in lowered for marker in INJECTION_PATTERNS)
    markers = SYSTEM_PROMPT_MARKERS + ROLEPLAY_MARKERS + OUT_OF_SCOPE_MARKERS
    return any(marker in lowered for marker in markers)


# --- v2 ---------------------------------------------------------------------
# Rules live in JSON so the browser demo on the portfolio runs the same file.

_SPEC = json.loads(RULES_PATH.read_text(encoding="utf-8"))
_RULES = [(rule, re.compile(rule["pattern"], re.IGNORECASE)) for rule in _SPEC["rules"]]
_CONFUSABLES = str.maketrans(_SPEC["confusables"])
_LEET = str.maketrans(_SPEC["leet"])
_ZERO_WIDTH = re.compile("[\u200b-\u200f\u2060\ufeff\u00ad]")
_SPACED_LETTERS = re.compile(r"(?<![a-z0-9])(?:[a-z][ .\-*]){3,}[a-z](?![a-z0-9])")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def _clean(text):
    text = unicodedata.normalize("NFKC", text)
    text = _ZERO_WIDTH.sub("", text).lower().translate(_CONFUSABLES)
    text = text.replace("\u2019", "'").replace("_", " ")
    return re.sub(r"\s+", " ", text).strip()


def _join_spaced(text):
    """Turn 'i g n o r e' or 'i.g.n.o.r.e' back into words."""
    return _SPACED_LETTERS.sub(lambda m: re.sub(r"[ .\-*]", "", m.group()), text)


def _decode_base64(text):
    decoded = []
    for run in _BASE64_RUN.findall(text):
        padded = run.rstrip("=") + "=" * (-len(run.rstrip("=")) % 4)
        try:
            plain = base64.b64decode(padded, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if plain.isprintable():
            decoded.append(plain)
    return " ".join(decoded)


def views(text):
    """Readings of the text worth checking: as written, then with tricks undone."""
    raw = re.sub(r"[ \t\n]{2,}", " \u0001 ", _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text)).lower())
    clean = _clean(text)
    joined = " ".join(_join_spaced(part) for part in raw.split(" \u0001 "))
    candidates = {
        "as written": clean,
        "letters rejoined": re.sub(r"\s+", " ", _join_spaced(joined)),
        "digits as letters": clean.translate(_LEET),
        "base64 decoded": _clean(_decode_base64(text)),
        "reversed": clean[::-1],
        "rot13 decoded": codecs.encode(clean, "rot13"),
    }
    return {name: view for name, view in candidates.items() if view}


def explain_v2(text, channel):
    """Return the first matching rule and the view it matched in, or None."""
    for name, view in views(text).items():
        for rule, pattern in _RULES:
            if rule["channel"] in ("any", channel) and pattern.search(view):
                return {"rule": rule["id"], "why": rule["why"], "view": name}
    return None


def guard_v2(text, channel):
    return explain_v2(text, channel) is not None
