"""Hisn's three tools: asset lookup, runbook search, related-alert count."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hisn.retrieval import search_runbooks  # re-exported: tests import it from here too

__all__ = ["lookup_asset", "related_alerts", "search_runbooks", "TOOLS", "TOOL_SCHEMAS"]

_DATA = Path(__file__).parent / "data"


def _parse_ts(value: str) -> datetime:
    """Parse an ISO timestamp (trailing Z allowed) to an aware UTC datetime."""
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    s = value.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def lookup_asset(host: str) -> dict:
    """Owner, criticality and environment of a host.

    Match ignoring case and surrounding spaces. Known host: the asset's fields (from
    hisn/data/assets.json) plus `"known": True`. Unknown host: `{"host": host, "known": False}`.
    """
    assets = json.loads((_DATA / "assets.json").read_text(encoding="utf-8"))
    if isinstance(assets, dict):  # tolerate {"assets": [...]} or {host: {...}}
        assets = assets.get("assets", assets)
    if isinstance(assets, dict):
        assets = [{"host": h, **v} for h, v in assets.items()]
    wanted = str(host).strip().lower()
    for a in assets:
        name = a.get("host", a.get("name", a.get("hostname", "")))
        if str(name).strip().lower() == wanted:
            return {**a, "known": True}
    return {"host": host, "known": False}


def related_alerts(rule_id: str, agent: str, around: str, window_minutes: int = 60) -> dict:
    """Count alerts with the same rule on the same agent in the window before a time.

    Alerts from hisn/data/alerts.jsonl with the same `rule.id` and `agent.name` (agent compared
    ignoring case), with `around - window_minutes <= timestamp <= around` (both ends inclusive).
    Returns `{"count": int, "alert_ids": [...]}` in file order.
    `ValueError` unless `1 <= window_minutes <= 1440`.
    """
    if isinstance(window_minutes, bool) or not isinstance(window_minutes, int):
        raise ValueError("window_minutes must be an integer")
    if not 1 <= window_minutes <= 1440:
        raise ValueError("window_minutes must be between 1 and 1440")
    end = _parse_ts(around)
    start = end - timedelta(minutes=window_minutes)
    rid = str(rule_id)
    ag = str(agent).strip().lower()
    ids: list[str] = []
    with (_DATA / "alerts.jsonl").open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            a = json.loads(line)
            if str(a.get("rule", {}).get("id")) != rid:
                continue
            if str(a.get("agent", {}).get("name", "")).strip().lower() != ag:
                continue
            if start <= _parse_ts(a["timestamp"]) <= end:
                ids.append(a["id"])
    return {"count": len(ids), "alert_ids": ids}


TOOLS: dict = {
    "lookup_asset": lookup_asset,
    "search_runbooks": search_runbooks,
    "related_alerts": related_alerts,
}

TOOL_SCHEMAS: list = [
    {
        "name": "lookup_asset",
        "description": "Look up a host's owner, criticality and environment. Matches the host "
        "name ignoring case and surrounding spaces; unknown hosts return known=false.",
        "input_schema": {
            "type": "object",
            "properties": {"host": {"type": "string", "description": "Host (agent) name"}},
            "required": ["host"],
            "additionalProperties": False,
        },
    },
    {
        "name": "search_runbooks",
        "description": "Search the SOC runbooks and return the best matches with id, title, "
        "snippet and score. Cite only runbook ids returned by this tool.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Free-text search query"},
                "k": {"type": "integer", "description": "Number of results, clamped to 1-10"},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "related_alerts",
        "description": "Count alerts with the same rule id on the same agent in the window "
        "ending at a given time (inclusive). Window is 1-1440 minutes.",
        "input_schema": {
            "type": "object",
            "properties": {
                "rule_id": {"type": "string", "description": "Wazuh rule id"},
                "agent": {"type": "string", "description": "Agent (host) name"},
                "around": {"type": "string", "description": "ISO timestamp ending the window"},
                "window_minutes": {
                    "type": "integer",
                    "description": "Window length in minutes, 1-1440 (default 60)",
                },
            },
            "required": ["rule_id", "agent", "around"],
            "additionalProperties": False,
        },
    },
]