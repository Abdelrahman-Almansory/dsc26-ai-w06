"""MCP server exposing Hisn's three tools (mcp 2.x, the v2 SDK)."""
from __future__ import annotations

from typing import Any

from mcp.server import MCPServer

from hisn import tools as _tools
from hisn.retrieval import search_runbooks as _search_runbooks

server = MCPServer("hisn-triage")


@server.tool()
def lookup_asset(host: str) -> dict[str, Any]:
    """Look up a host's owner, criticality and environment (case and spaces ignored)."""
    return _tools.lookup_asset(host)


@server.tool()
def search_runbooks(query: str, k: int = 3) -> list[dict[str, Any]]:
    """Search the SOC runbooks; returns id, title, snippet and score, best first."""
    return _search_runbooks(query, k)


@server.tool()
def related_alerts(rule_id: str, agent: str, around: str, window_minutes: int = 60) -> dict[str, Any]:
    """Count alerts with the same rule id on the same agent in the window ending at `around`."""
    return _tools.related_alerts(rule_id, agent, around, window_minutes)


if __name__ == "__main__":
    server.run()