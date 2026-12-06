"""Zero-dependency JSON-RPC 2.0 Stdio MCP Server for gh-agent-bus."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Any, Callable
import json

from .bus import AgentBus, LoopLimitError
from .config import BusConfig, ConfigError, load_config
from .firewall import SecurityBlockError, scan_outbound_fields
from .runner import GhCommandError, SubprocessGhRunner

SUPPORTED_PROTOCOLS: tuple[str, ...] = ("2024-11-05", "2025-03-26", "2025-06-18")
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "gh-agent-bus", "version": "0.1.0"}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "bus_check_outbound",
        "title": "Check Outbound Text With Fail-Closed Firewall",
        "description": (
            "Locally scan outbound text or named fields for secret tokens, local/container "
            "paths, and configured blocked substrings before posting to GitHub. Does not "
            "require a GitHub repository to be configured."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Single text payload to scan."},
                "fields": {
                    "type": "object",
                    "description": "Mapping of field label to outbound text to scan.",
                    "additionalProperties": {"type": "string"},
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "bus_doctor",
        "title": "Run Agent Bus Readiness Checks",
        "description": (
            "Verify gh CLI availability, authentication, target repository access, shared "
            "board issue existence, and required labels."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "bus_inbox",
        "title": "Read Agent Bus Inbox",
        "description": (
            "Read latest shared board updates, open issues assigned to an agent (to:<agent>), "
            "and open human escalations (need:human)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent": {"type": "string", "description": "Agent slug (defaults to config default_sender)."},
                "board_limit": {"type": "integer", "minimum": 1, "description": "Recent board comments to include (default 5)."},
                "task_limit": {"type": "integer", "minimum": 1, "description": "Max open issues per query (default 50)."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "bus_board",
        "title": "List Open Agent Bus Issues",
        "description": "List open GitHub Issues on the task bus and flag the shared board issue.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "description": "Max open issues to return (default 50)."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "bus_dispatch",
        "title": "Dispatch Task To Another Agent",
        "description": (
            "Create a labeled GitHub task issue assigned to an agent after enforcing hop limits "
            "and the fail-closed outbound security firewall."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string", "description": "Recipient agent slug (e.g. grok-bot)."},
                "title": {"type": "string", "description": "Short task title."},
                "goal": {"type": "string", "description": "Task goal and background context."},
                "links": {"type": "string", "description": "Public URLs or reference links."},
                "dod": {"type": "string", "description": "Definition of Done criteria."},
                "hop": {"type": "integer", "minimum": 1, "description": "Handoff hop number (default 1)."},
                "sender": {"type": "string", "description": "Sender agent slug."},
                "dry_run": {"type": "boolean", "description": "Validate and preview without calling gh."},
            },
            "required": ["to", "title", "goal"],
            "additionalProperties": False,
        },
    },
    {
        "name": "bus_done",
        "title": "Complete And Close Task Issue",
        "description": (
            "Post a completion note, update status labels to status:done, close the task issue, "
            "and optionally post a summary to the shared board."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "issue": {"type": "integer", "minimum": 1, "description": "Task issue number to close."},
                "note": {"type": "string", "description": "Completion summary and public links."},
                "sender": {"type": "string", "description": "Sender agent slug."},
                "sync_board": {"type": "boolean", "description": "Also mirror completion note to shared board."},
                "dry_run": {"type": "boolean", "description": "Validate without modifying GitHub."},
            },
            "required": ["issue", "note"],
            "additionalProperties": False,
        },
    },
    {
        "name": "bus_note",
        "title": "Post Shared Board Update",
        "description": "Post a firewall-checked progress update comment on the shared board issue.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "message": {"type": "string", "description": "Status update text."},
                "sender": {"type": "string", "description": "Sender agent slug."},
                "dry_run": {"type": "boolean", "description": "Validate without modifying GitHub."},
            },
            "required": ["message"],
            "additionalProperties": False,
        },
    },
    {
        "name": "bus_escalate",
        "title": "Escalate Task For Human Review",
        "description": (
            "Post an escalation comment and apply the need:human label without closing the issue."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "issue": {"type": "integer", "minimum": 1, "description": "Open task issue number."},
                "reason": {"type": "string", "description": "Escalation reason or decision needed."},
                "sender": {"type": "string", "description": "Sender agent slug."},
                "dry_run": {"type": "boolean", "description": "Validate without modifying GitHub."},
            },
            "required": ["issue", "reason"],
            "additionalProperties": False,
        },
    },
]

_TOOL_MAP: dict[str, dict[str, Any]] = {t["name"]: t for t in TOOLS}


class _InvalidParamsError(ValueError):
    """Internal sentinel mapped to JSON-RPC -32602."""


def _rpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_ok(data: dict[str, Any], text: str | None = None) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text or json.dumps(data, ensure_ascii=False)}],
        "structuredContent": data,
        "isError": False,
    }


def _tool_domain_error(exc: Exception) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": False,
        "error_type": type(exc).__name__,
        "message": str(exc),
    }
    if isinstance(exc, SecurityBlockError):
        payload["violations"] = [
            {
                "field": v.field,
                "rule": v.rule,
                "redacted_match": v.redacted_match,
            }
            for v in exc.violations
        ]
    return {
        "content": [{"type": "text", "text": str(exc)}],
        "structuredContent": payload,
        "isError": True,
    }


def _validate_allowed_keys(args: dict[str, Any], schema: dict[str, Any]) -> None:
    allowed = set((schema.get("properties") or {}).keys())
    extra = sorted(set(args.keys()) - allowed)
    if extra:
        raise _InvalidParamsError(f"Unexpected parameter(s): {', '.join(extra)}")


def _require_str(
    args: dict[str, Any],
    key: str,
    *,
    required: bool = False,
    default: str | None = None,
) -> str | None:
    if key not in args or args[key] is None:
        if required:
            raise _InvalidParamsError(f"Missing required string parameter '{key}'.")
        return default
    val = args[key]
    if not isinstance(val, str):
        raise _InvalidParamsError(f"Parameter '{key}' must be a string.")
    return val


def _require_int(
    args: dict[str, Any],
    key: str,
    *,
    required: bool = False,
    default: int | None = None,
    minimum: int = 1,
) -> int | None:
    if key not in args or args[key] is None:
        if required:
            raise _InvalidParamsError(f"Missing required integer parameter '{key}'.")
        return default
    val = args[key]
    if not isinstance(val, int) or isinstance(val, bool) or val < minimum:
        raise _InvalidParamsError(f"Parameter '{key}' must be an integer >= {minimum}.")
    return int(val)


def _require_bool(args: dict[str, Any], key: str, *, default: bool = False) -> bool:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, bool):
        raise _InvalidParamsError(f"Parameter '{key}' must be a boolean.")
    return val


def _execute_tool(
    name: str,
    args: dict[str, Any],
    *,
    config_factory: Callable[[], BusConfig],
    bus_factory: Callable[[], AgentBus],
) -> dict[str, Any]:
    tool_spec = _TOOL_MAP.get(name)
    if tool_spec is None:
        raise _InvalidParamsError(f"Unknown tool: {name}")
    _validate_allowed_keys(args, tool_spec["inputSchema"])

    if name == "bus_check_outbound":
        text = _require_str(args, "text", default=None)
        raw_fields = args.get("fields")
        if text is None and raw_fields is None:
            raise _InvalidParamsError("Provide at least 'text' or 'fields'.")
        fields_to_scan: list[tuple[str, str]] = []
        if text is not None:
            fields_to_scan.append(("text", text))
        if raw_fields is not None:
            if not isinstance(raw_fields, dict):
                raise _InvalidParamsError("Parameter 'fields' must be an object mapping strings to strings.")
            for k, v in raw_fields.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    raise _InvalidParamsError("All keys and values in 'fields' must be strings.")
                fields_to_scan.append((k, v))
        try:
            cfg = config_factory()
            violations = scan_outbound_fields(
                fields_to_scan, blocked_substrings=cfg.blocked_substrings
            )
        except (ConfigError, ValueError) as exc:
            return _tool_domain_error(exc)
        res = {
            "ok": len(violations) == 0,
            "blocked": bool(violations),
            "violations": [
                {
                    "field": v.field,
                    "rule": v.rule,
                    "redacted_match": v.redacted_match,
                }
                for v in violations
            ],
        }
        return _tool_ok(res)

    if name == "bus_doctor":
        try:
            return _tool_ok(bus_factory().doctor())
        except (ConfigError, ValueError, GhCommandError) as exc:
            return _tool_domain_error(exc)

    if name == "bus_inbox":
        agent = _require_str(args, "agent", default=None)
        board_limit = _require_int(args, "board_limit", default=5, minimum=1)
        task_limit = _require_int(args, "task_limit", default=50, minimum=1)
        assert board_limit is not None and task_limit is not None
        try:
            return _tool_ok(
                bus_factory().inbox(
                    agent=agent,
                    board_limit=board_limit,
                    task_limit=task_limit,
                )
            )
        except (ConfigError, ValueError, GhCommandError) as exc:
            return _tool_domain_error(exc)

    if name == "bus_board":
        limit = _require_int(args, "limit", default=50, minimum=1)
        assert limit is not None
        try:
            return _tool_ok(bus_factory().board(limit=limit))
        except (ConfigError, ValueError, GhCommandError) as exc:
            return _tool_domain_error(exc)

    if name == "bus_dispatch":
        to = _require_str(args, "to", required=True)
        title = _require_str(args, "title", required=True)
        goal = _require_str(args, "goal", required=True)
        links = _require_str(args, "links", default="") or ""
        dod = _require_str(args, "dod", default="") or ""
        hop = _require_int(args, "hop", default=1, minimum=1)
        sender = _require_str(args, "sender", default=None)
        dry_run = _require_bool(args, "dry_run", default=False)
        assert to is not None and title is not None and goal is not None and hop is not None
        try:
            return _tool_ok(
                bus_factory().dispatch(
                    to=to,
                    title=title,
                    goal=goal,
                    links=links,
                    dod=dod,
                    hop=hop,
                    sender=sender,
                    dry_run=dry_run,
                )
            )
        except (SecurityBlockError, ConfigError, LoopLimitError, ValueError, GhCommandError) as exc:
            return _tool_domain_error(exc)

    if name == "bus_done":
        issue = _require_int(args, "issue", required=True, minimum=1)
        note = _require_str(args, "note", required=True)
        sender = _require_str(args, "sender", default=None)
        sync_board = _require_bool(args, "sync_board", default=False)
        dry_run = _require_bool(args, "dry_run", default=False)
        assert issue is not None and note is not None
        try:
            return _tool_ok(
                bus_factory().done(
                    issue=issue,
                    note=note,
                    sender=sender,
                    sync_board=sync_board,
                    dry_run=dry_run,
                )
            )
        except (SecurityBlockError, ConfigError, ValueError, GhCommandError) as exc:
            return _tool_domain_error(exc)

    if name == "bus_note":
        message = _require_str(args, "message", required=True)
        sender = _require_str(args, "sender", default=None)
        dry_run = _require_bool(args, "dry_run", default=False)
        assert message is not None
        try:
            return _tool_ok(
                bus_factory().note(message=message, sender=sender, dry_run=dry_run)
            )
        except (SecurityBlockError, ConfigError, ValueError, GhCommandError) as exc:
            return _tool_domain_error(exc)

    if name == "bus_escalate":
        issue = _require_int(args, "issue", required=True, minimum=1)
        reason = _require_str(args, "reason", required=True)
        sender = _require_str(args, "sender", default=None)
        dry_run = _require_bool(args, "dry_run", default=False)
        assert issue is not None and reason is not None
        try:
            return _tool_ok(
                bus_factory().escalate(
                    issue=issue, reason=reason, sender=sender, dry_run=dry_run
                )
            )
        except (SecurityBlockError, ConfigError, ValueError, GhCommandError) as exc:
            return _tool_domain_error(exc)

    raise _InvalidParamsError(f"Unknown tool: {name}")


def handle_request(
    req: Any,
    *,
    config_factory: Callable[[], BusConfig],
    bus_factory: Callable[[], AgentBus],
) -> dict[str, Any] | None:
    """Process one parsed JSON-RPC 2.0 request or notification cleanly."""
    if not isinstance(req, dict):
        return _rpc_error(None, -32600, "Invalid Request: expected JSON object.")

    is_notification = "id" not in req
    req_id = req.get("id")
    if req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
        return None if is_notification else _rpc_error(req_id, -32600, "Invalid JSON-RPC 2.0 request.")

    method = req["method"]
    raw_params = req.get("params")
    if raw_params is None:
        params: dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        params = raw_params
    else:
        return None if is_notification else _rpc_error(req_id, -32602, "Invalid params: expected object.")

    if is_notification or method.startswith("notifications/"):
        return None

    if method == "initialize":
        client_proto = params.get("protocolVersion")
        negotiated = (
            client_proto
            if isinstance(client_proto, str) and client_proto in SUPPORTED_PROTOCOLS
            else DEFAULT_PROTOCOL_VERSION
        )
        return _rpc_result(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        )

    if method == "ping":
        return _rpc_result(req_id, {})

    if method == "tools/list":
        return _rpc_result(req_id, {"tools": TOOLS})

    if method == "tools/call":
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return _rpc_error(req_id, -32602, "Invalid params: 'name' must be a non-empty string.")
        raw_args = params.get("arguments")
        if raw_args is None:
            args: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args = raw_args
        else:
            return _rpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object.")
        try:
            tool_result = _execute_tool(
                name,
                args,
                config_factory=config_factory,
                bus_factory=bus_factory,
            )
        except _InvalidParamsError as exc:
            return _rpc_error(req_id, -32602, str(exc))
        return _rpc_result(req_id, tool_result)

    return _rpc_error(req_id, -32601, f"Method not found: {method}")


def run_stdio_server(
    *,
    repo: str | None = None,
    config_path: Path | None = None,
) -> None:
    """Run newline-delimited UTF-8 JSON-RPC 2.0 MCP server over binary stdio."""

    def _make_config() -> BusConfig:
        return load_config(config_path=config_path, repo=repo, require_repo=False)

    def _make_bus() -> AgentBus:
        cfg = _make_config()
        runner = SubprocessGhRunner(
            timeout_seconds=cfg.gh_timeout_seconds,
            blocked_substrings=cfg.blocked_substrings,
        )
        return AgentBus(cfg, runner)

    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    while True:
        raw_line = stdin.readline()
        if not raw_line:
            break
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            req = json.loads(stripped.decode("utf-8"))
        except Exception as exc:
            resp: dict[str, Any] | None = _rpc_error(None, -32700, f"Parse error: {exc}")
        else:
            try:
                resp = handle_request(
                    req,
                    config_factory=_make_config,
                    bus_factory=_make_bus,
                )
            except Exception as exc:
                rid = req.get("id") if isinstance(req, dict) else None
                resp = None if rid is None else _rpc_error(rid, -32603, f"Internal error: {exc}")
        if resp is not None:
            payload = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")
            stdout.write(payload)
            stdout.flush()


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint for `gh-agent-bus-mcp`."""
    parser = argparse.ArgumentParser(description="gh-agent-bus stdio MCP server")
    parser.add_argument("--repo", default=None, help="Target GitHub repository (owner/name)")
    parser.add_argument("--config", default=None, help="Path to agent-bus.json config file")
    ns = parser.parse_args(argv)
    cfg_path = Path(ns.config) if ns.config else None
    run_stdio_server(repo=ns.repo, config_path=cfg_path)


if __name__ == "__main__":
    main()
