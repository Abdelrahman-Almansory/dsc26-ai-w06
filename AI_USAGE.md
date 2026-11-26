# AI_USAGE.md

## Tools and what I used them for

- Claude (AI assistant): drafted `retrieval.py` (BM25 over the ten runbooks, title weighted 3x, small query-synonym table), `tools.py`, `server.py` and the `agent.py` loop from the task spec, and wrote the scripted-model test cases I used to check each graded behaviour.
- I read the spec, checked the generated code against each rule (escaping, one tool message per tool call, three-strike repair, citation filtering) and ran everything myself against `ScriptedLLM` and an in-memory MCP client.

## MCP v1 vs v2 (FastMCP)

- Assistants default to the v1 import `from mcp.server.fastmcp import FastMCP`. That is v1 code and does not exist in the v2 SDK that this task pins. I kept the import in the starter, `from mcp.server import MCPServer`, with `@server.tool()`, and verified by importing `hisn.server` and listing/calling the tools through the in-memory `Client`.
- NOTE for the author: fill in how _you_ noticed it (for example, the import error, or comparing against the starter's own comment) if your assistant produced FastMCP code in your own session. I did not see a failing FastMCP import in this build.

## A hostile model move the spec does not mention

**Citing a runbook ID that was retrieved only in a _failed_ tool call, or in a different spelling.** A scripted or real model can call `search_runbooks` with a bad argument (rejected as `invalid arguments`), then cite an ID it "remembers", or cite `rb-01` / ` RB-01` in different case or padding.

- The loop only records runbook IDs from _successful_ `search_runbooks` results, and compares citations by exact string match. A failed call retrieves nothing, and `rb-01` is dropped into `dropped_citations` rather than normalised.
- Related defence: a final answer with `"action": "close"` fails `TriageNote` validation (no such value), so it is never accepted. Three such answers end in `needs_human` / `invalid_output`.
