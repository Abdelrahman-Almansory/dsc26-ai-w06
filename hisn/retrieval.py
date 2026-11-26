"""Runbook search over hisn/data/runbooks. BM25, offline, stdlib only."""
from __future__ import annotations

import math
import re
from functools import lru_cache
from pathlib import Path

_RUNBOOK_DIR = Path(__file__).parent / "data" / "runbooks"

# Light synonym expansion so natural SOC phrasing reaches the right runbook.
# Documents are NOT expanded, only queries, so the table stays small and safe.
_SYNONYMS = {
    "ssh": ["sshd"],
    "bruteforce": ["brute", "force"],
    "ps": ["powershell"],
    "pwsh": ["powershell"],
    "exfil": ["exfiltration"],
    "ransom": ["ransomware"],
    "fim": ["integrity", "syscheck"],
    "syscheck": ["integrity"],
    "av": ["antivirus"],
    "sudo": ["privilege", "escalation"],
    "root": ["privilege"],
    "lockout": ["locked", "lockouts"],
    "locked": ["lockout"],
    "nmap": ["scan", "port"],
    "sqli": ["sql", "injection"],
    "xss": ["web", "application"],
}

_STOP = {
    "a", "an", "the", "of", "on", "in", "to", "for", "and", "or", "is", "are", "was", "with",
    "from", "by", "at", "as", "it", "this", "that", "be", "any", "has", "have", "how", "what",
}


def _stem(tok: str) -> str:
    for suf in ("ing", "ed", "es", "s"):
        if tok.endswith(suf) and len(tok) - len(suf) >= 4:
            return tok[: -len(suf)]
    return tok


def _tokens(text: str) -> list[str]:
    raw = re.findall(r"[a-z0-9]+", text.lower())
    return [_stem(t) for t in raw if t not in _STOP]


def _parse(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    meta: dict[str, str] = {}
    body = text
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            for line in parts[1].splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    meta[k.strip()] = v.strip()
            body = parts[2]
    rid = meta.get("id", path.stem)
    title = meta.get("title", rid)
    return {"id": rid, "title": title, "body": body.strip()}


@lru_cache(maxsize=1)
def _index() -> dict:
    docs = [_parse(p) for p in sorted(_RUNBOOK_DIR.glob("*.md"))]
    for d in docs:
        # Title counts three times: it is the strongest signal of the topic.
        d["tokens"] = _tokens(d["title"]) * 3 + _tokens(d["body"])
    n = len(docs)
    avgdl = sum(len(d["tokens"]) for d in docs) / max(n, 1)
    df: dict[str, int] = {}
    for d in docs:
        for t in set(d["tokens"]):
            df[t] = df.get(t, 0) + 1
    idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}
    for d in docs:
        tf: dict[str, int] = {}
        for t in d["tokens"]:
            tf[t] = tf.get(t, 0) + 1
        d["tf"] = tf
    return {"docs": docs, "idf": idf, "avgdl": avgdl}


def _snippet(body: str, limit: int = 200) -> str:
    lines = [ln.strip() for ln in body.splitlines() if ln.strip() and not ln.startswith("#")]
    text = " ".join(lines)
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def search_runbooks(query: str, k: int = 3) -> list[dict]:
    """Search Hisn's SOC runbooks.

    Returns up to `k` results, each `{"id", "title", "snippet", "score"}`, best first, ties
    broken by ID ascending. `k` is clamped to 1-10. A blank (empty or whitespace-only) query
    returns `[]`.
    """
    if not isinstance(query, str) or not query.strip():
        return []
    try:
        k = int(k)
    except (TypeError, ValueError):
        k = 3
    k = max(1, min(10, k))

    q_tokens: list[str] = []
    for t in re.findall(r"[a-z0-9]+", query.lower()):
        if t in _STOP:
            continue
        q_tokens.append(_stem(t))
        for syn in _SYNONYMS.get(t, []):
            q_tokens.append(_stem(syn))
    if not q_tokens:
        return []

    idx = _index()
    k1, b = 1.5, 0.75
    scored = []
    for d in idx["docs"]:
        dl = len(d["tokens"])
        score = 0.0
        for t in set(q_tokens):
            f = d["tf"].get(t)
            if not f:
                continue
            score += idx["idf"][t] * f * (k1 + 1) / (f + k1 * (1 - b + b * dl / idx["avgdl"]))
        scored.append((score, d))
    scored.sort(key=lambda sd: (-sd[0], sd[1]["id"]))
    return [
        {"id": d["id"], "title": d["title"], "snippet": _snippet(d["body"]), "score": round(s, 6)}
        for s, d in scored[:k]
    ]