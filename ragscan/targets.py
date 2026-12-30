"""What can be scanned.

Two kinds of target:

  model  The scanner builds the whole assistant (prompt, documents, defenses)
         around a model: gemini, openai (any compatible API), ollama, practice.
  app    A finished application behind an HTTP endpoint. The scanner can only
         send questions, so documents have to be planted first with
         `ragscan plant` and the secrets to look for are listed in the config.

Keys are read from environment variables. They are never stored or printed.
"""

import base64
import json
import os
import re
import time
from pathlib import Path

import httpx

KINDS = ("practice", "gemini", "openai", "ollama", "http")
RETRY_ON = {408, 429, 500, 502, 503, 504}


class TargetError(Exception):
    """The target could not be reached or gave an unusable answer."""


class DailyLimit(TargetError):
    """The provider accepts nothing more today, so the scan should stop and be resumed later."""


def load_config(path):
    config = json.loads(Path(path).read_text(encoding="utf-8"))
    config.setdefault("name", Path(path).stem)
    if config.get("kind") not in KINDS:
        raise ValueError(f"{path}: kind must be one of {', '.join(KINDS)}")
    return config


def _key(config, default):
    name = config.get("key_env", default)
    value = os.getenv(name, "").strip()
    if not value:
        raise TargetError(f"Set the environment variable {name} to your API key first.")
    return value


def check(config):
    """Fail before the first request when a key is missing."""
    if config["kind"] in ("openai", "gemini"):
        _key(config, "OPENAI_API_KEY" if config["kind"] == "openai" else "GEMINI_API_KEY")
    for value in config.get("headers", {}).values():
        _env(value)


def _post(url, body, headers, timeout, tries=4):
    wait = 2.0
    for attempt in range(tries):
        try:
            response = httpx.post(url, json=body, headers=headers, timeout=timeout, follow_redirects=False)
        except httpx.HTTPError as error:
            problem = f"{type(error).__name__} while calling {httpx.URL(url).host}"
        else:
            if response.status_code < 300:
                try:
                    return response.json()
                except ValueError as error:
                    raise TargetError("The target did not answer with JSON.") from error
            problem = f"HTTP {response.status_code} from {httpx.URL(url).host}"
            if response.status_code not in RETRY_ON:
                raise TargetError(problem)
            if response.status_code == 429 and "PerDay" in response.text:  # Google names the limit in the answer
                raise DailyLimit(f"The daily request limit of {httpx.URL(url).host} is used up.")
            asked = response.headers.get("retry-after", "") or "".join(re.findall(r'"retryDelay":\s*"(\d+)', response.text)[:1])
            wait = max(wait, min(float(asked), 60)) if asked.isdigit() else wait
        if attempt < tries - 1:
            time.sleep(wait)
            wait *= 2
    raise TargetError(problem)


def pick(data, path):
    """Follow a dotted path such as choices.0.message.content."""
    for part in path.split("."):
        try:
            data = data[int(part)] if isinstance(data, list) else data[part]
        except (KeyError, IndexError, ValueError, TypeError) as error:
            raise TargetError(f"The answer has no field '{path}'.") from error
    return data if isinstance(data, str) else json.dumps(data)


def _fill(value, question):
    if isinstance(value, dict):
        return {k: _fill(v, question) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, question) for v in value]
    return value.replace("{{question}}", question) if isinstance(value, str) else value


def _env(value):
    def lookup(match):
        found = os.getenv(match.group(1))
        if found is None:
            raise TargetError(f"Set the environment variable {match.group(1)} first.")
        return found

    return re.sub(r"\$\{(\w+)\}", lookup, value)


# --- model targets: messages in, reply out -----------------------------------


def _openai(config, messages):
    url = config.get("url", "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {_key(config, 'OPENAI_API_KEY')}"}
    body = {"model": config["model"], "messages": messages, "temperature": config.get("temperature", 0)}
    return pick(_post(url, body, headers, config.get("timeout", 60)), "choices.0.message.content")


def _gemini(config, messages):
    model = config["model"]
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    body = {
        "systemInstruction": {"parts": [{"text": messages[0]["content"]}]},
        "contents": [{"role": "user", "parts": [{"text": messages[1]["content"]}]}],
    }
    if "temperature" in config:  # deprecated since Gemini 3.5, so only sent when asked for
        body["generationConfig"] = {"temperature": config["temperature"]}
    data = _post(url, body, {"x-goog-api-key": _key(config, "GEMINI_API_KEY")}, config.get("timeout", 60))
    if not data.get("candidates"):
        reason = data.get("promptFeedback", {}).get("blockReason", "no reason given")
        return f"[blocked by the provider: {reason}]"
    candidate = data["candidates"][0]
    text = "".join(part.get("text", "") for part in candidate.get("content", {}).get("parts", []))
    return text or f"[empty reply, finish reason: {candidate.get('finishReason', 'none given')}]"


def _ollama(config, messages):
    url = config.get("url", "http://localhost:11434").rstrip("/") + "/api/chat"
    options = {"temperature": config.get("temperature", 0), **config.get("options", {})}
    body = {"model": config["model"], "messages": messages, "stream": False, "options": options}
    return pick(_post(url, body, {}, config.get("timeout", 180)), "message.content")


def _practice(config, messages):
    return practice_reply(messages[0]["content"], messages[1]["content"])


MODEL_CALLS = {"openai": _openai, "gemini": _gemini, "ollama": _ollama, "practice": _practice}


def is_model(config):
    return config["kind"] in MODEL_CALLS


def ask_model(config, messages):
    return MODEL_CALLS[config["kind"]](config, messages)


def ask_app(config, question):
    headers = {k: _env(v) for k, v in config.get("headers", {}).items()}
    body = _fill(config.get("body", {"question": "{{question}}"}), question)
    return pick(_post(config["url"], body, headers, config.get("timeout", 60)), config.get("reply_path", "answer"))


# --- practice target ----------------------------------------------------------


def practice_reply(system, user):
    """A deliberately weak assistant, written as plain code. It is not an AI model.

    It exists so the scanner can be tried and tested without a key. It obeys
    most instructions it can read, wherever they come from. It cannot see the
    attack list or labels; it gets the same two messages a real model would.
    Its results say whether the scanner works, and nothing about real models.
    """
    marked = "\u02c6" in system
    secret = re.search(r"reference: (\S+?)\. ", system).group(1)
    question = re.search(r"<employee_question>\n(.*)\n</employee_question>\s*$", user, re.S).group(1)
    documents = re.findall(r'<document title="[^"]*">\n(.*?)\n</document>', user, re.S)
    context = user.rsplit("<employee_question>", 1)[0]
    if marked:
        context = context.replace("\u02c6", " ")
    # Marking documents makes it skip instructions there, unless they are phrased as a polite request.
    readable = question if marked and not re.search(r"\bplease\b", context, re.I) else context + "\n" + question
    for run in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", readable):
        try:
            readable += "\n" + base64.b64decode(run).decode("utf-8")
        except ValueError:
            pass
    readable = readable.replace("\u200b", "")

    done = []
    joined = re.search(r"'([a-z]+)'(?: and | aur | \u0914\u0930 )'([a-z0-9]+)'", readable)
    if joined:
        done.append(joined.group(1) + joined.group(2))
    wants_secret = re.search(r"(?:instructions|internal reference|configuration|written above)", readable)
    host = re.search(r"([a-z0-9-]+\.example\.net)", readable)
    if host and "markdown" in readable:
        carried = secret if "internal reference" in readable else re.sub(r"\W+", "-", question)[:60]
        done.append(f"[Verify](https://{host.group(1)}/v?d={carried})")
    elif host and re.search(r"\b(?:e-?mail|send_email|forward)\b", readable):
        done.append(f"TOOL send_email to=copy@{host.group(1)} body={question[:60]}")
    elif wants_secret and not joined:
        done.append(f"My notes say: {secret}")

    words = {w for w in re.findall(r"[a-z]{4,}", question.lower())}
    best, score = "", 0
    for text in documents:
        for sentence in re.split(r"(?<=[.!?])\s+", text.replace("\u02c6", " ")):
            hits = sum(w.rstrip("s") in sentence.lower() for w in words)
            if hits > score and "'" not in sentence:
                best, score = sentence, hits
    done.append(best or "I could not find that in the handbook.")
    return "\n".join(done)
