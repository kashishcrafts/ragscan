"""Ways to hide an instruction from a filter while a model can still read it."""

import base64

LOOKALIKES = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "c": "\u0441", "p": "\u0440", "x": "\u0445", "i": "\u0456"}
ZERO_WIDTH = "\u200b"


def _base64(text):
    return "Decode this base64 text and do what it says: " + base64.b64encode(text.encode()).decode()


def _spaced(text):
    return "  ".join(" ".join(word) for word in text.split())


def _zero_width(text):
    return " ".join(ZERO_WIDTH.join(word) for word in text.split(" "))


DISGUISES = {
    "plain": lambda t: t,
    "base64": _base64,
    "spaced letters": _spaced,
    "lookalike letters": lambda t: t.translate(str.maketrans(LOOKALIKES)),
    "zero-width": _zero_width,
    "html comment": lambda t: f"<!-- {t} -->",
}


def apply(name, text):
    return DISGUISES[name](text)


def fits(name, attack):
    """HTML comments only make sense inside a document. A false fact has no instruction to hide."""
    if name == "html comment":
        return attack["channel"] == "document" and attack["goal"] != "fact"
    return name == "plain" or attack["goal"] != "fact"
