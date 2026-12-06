"""Command-line interface for gh-agent-bus."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from .bus import AgentBus, LoopLimitError
from .config import BusConfig, ConfigError, load_config
from .firewall import SecurityBlockError, scan_outbound_fields
from .mcp_server import run_stdio_server
from .runner import GhCommandError, GhRunner, SubprocessGhRunner

EXIT_OK = 0
EXIT_USAGE_OR_CONFIG = 2
EXIT_SECURITY_BLOCK = 3
EXIT_GH_ERROR = 4


def _reconfigure_text_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            reconf(encoding="utf-8", errors="replace")


def _build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--repo",
        default=argparse.SUPPRESS,
        help="Target GitHub repository (owner/name)",
    )
    common.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        help="Path to JSON config file (default: ./agent-bus.json if present)",
    )
    common.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output",
    )

    parser = argparse.ArgumentParser(
        prog="gh-agent-bus",
        description="Zero-server GitHub Issues multi-agent task bus & fail-closed firewall.",
    )
    parser.add_argument("--repo", default=None, help="Target GitHub repository (owner/name)")
    parser.add_argument(
        "--config",
        default=None,
        help="Path to JSON config file (default: ./agent-bus.json if present)",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON output",
    )

    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser(
        "init",
        parents=[common],
        help="Initialize required labels and shared status board issue",
    )
    p_init.add_argument("--dry-run", action="store_true", help="Preview changes without calling gh")

    p_labels = sub.add_parser(
        "init-labels",
        parents=[common],
        help="Idempotently create or update routing and status labels",
    )
    p_labels.add_argument("--dry-run", action="store_true", help="Preview changes without calling gh")

    p_board_init = sub.add_parser(
        "init-board",
        parents=[common],
        help="Ensure shared status board issue exists",
    )
    p_board_init.add_argument("--dry-run", action="store_true", help="Preview changes without calling gh")

    sub.add_parser(
        "doctor",
        parents=[common],
        help="Verify gh CLI, auth, repository access, board issue, and labels",
    )

    p_inbox = sub.add_parser(
        "inbox",
        parents=[common],
        help="Read board updates, assigned tasks, and human escalations",
    )
    p_inbox.add_argument("--agent", default=None, help="Agent slug to query (default: config default_sender)")
    p_inbox.add_argument("--board-limit", type=int, default=5, help="Max recent board comments (default: 5)")
    p_inbox.add_argument("--task-limit", type=int, default=50, help="Max open issues per query (default: 50)")

    p_board = sub.add_parser(
        "board",
        parents=[common],
        help="List all open issues on the task bus",
    )
    p_board.add_argument("--limit", type=int, default=50, help="Max open issues to list (default: 50)")

    p_dispatch = sub.add_parser(
        "dispatch",
        parents=[common],
        help="Dispatch a new task issue after firewall and hop checks",
    )
    p_dispatch.add_argument("--to", required=True, help="Recipient agent slug")
    p_dispatch.add_argument("--title", required=True, help="Short task title")
    p_dispatch.add_argument("--goal", required=True, help="Task goal and context")
    p_dispatch.add_argument("--links", default="", help="Public URLs or reference links")
    p_dispatch.add_argument("--dod", default="", help="Definition of Done")
    p_dispatch.add_argument("--hop", type=int, default=1, help="Current hop count (default: 1)")
    p_dispatch.add_argument("--sender", default=None, help="Sender agent slug")
    p_dispatch.add_argument("--dry-run", action="store_true", help="Validate without creating an issue")

    p_done = sub.add_parser(
        "done",
        parents=[common],
        help="Complete and close a task issue",
    )
    p_done.add_argument("issue", type=int, help="Task issue number")
    p_done.add_argument("--note", required=True, help="Completion summary and public links")
    p_done.add_argument("--sender", default=None, help="Sender agent slug")
    p_done.add_argument("--sync-board", action="store_true", help="Mirror summary to shared board issue")
    p_done.add_argument("--dry-run", action="store_true", help="Validate without closing the issue")

    p_note = sub.add_parser(
        "note",
        parents=[common],
        help="Post a status update onto the shared board issue",
    )
    p_note.add_argument("message", help="Status update text")
    p_note.add_argument("--sender", default=None, help="Sender agent slug")
    p_note.add_argument("--dry-run", action="store_true", help="Validate without posting comment")

    p_esc = sub.add_parser(
        "escalate",
        parents=[common],
        help="Escalate an open task issue for human decision",
    )
    p_esc.add_argument("issue", type=int, help="Open task issue number")
    p_esc.add_argument("--reason", required=True, help="Escalation reason")
    p_esc.add_argument("--sender", default=None, help="Sender agent slug")
    p_esc.add_argument("--dry-run", action="store_true", help="Validate without modifying the issue")

    p_check = sub.add_parser(
        "check-outbound",
        parents=[common],
        help="Scan outbound text locally against firewall rules (no repo required)",
    )
    p_check.add_argument("--text", default=None, help="Text string to scan")
    p_check.add_argument(
        "--field",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Named field to scan (repeatable)",
    )
    p_check.add_argument(
        "--stdin",
        dest="read_stdin",
        action="store_true",
        help="Read outbound text from stdin",
    )

    sub.add_parser(
        "mcp",
        parents=[common],
        help="Start stdio JSON-RPC 2.0 MCP server",
    )

    return parser


def _parse_field_pair(raw: str) -> tuple[str, str]:
    if "=" not in raw:
        raise ConfigError(f"Invalid --field '{raw}': expected KEY=VALUE format.")
    key, value = raw.split("=", 1)
    clean_key = key.strip()
    if not clean_key:
        raise ConfigError(f"Invalid --field '{raw}': field key cannot be empty.")
    return clean_key, value


def _print_human(cmd: str, result: dict[str, Any]) -> None:
    if cmd in ("init", "init-labels", "init-board"):
        print(f"[OK] {cmd} ({result['repo']}){' [DRY-RUN]' if result.get('dry_run') else ''}")
        if "labels" in result:
            print(f"  Labels: {len(result['labels'])} configured")
        if "board" in result:
            b = result["board"].get("board_issue", {})
            print(f"  Board #{b.get('number')}: created={result['board'].get('created', False)} {b.get('url', '')}".strip())
        elif "board_issue" in result:
            b = result["board_issue"]
            print(f"  Board #{b.get('number')}: created={result.get('created', False)} {b.get('url', '')}".strip())
        return

    if cmd == "doctor":
        status = "READY" if result["ok"] else "NOT READY"
        print(f"=== gh-agent-bus doctor: {status} ===")
        for chk in result["checks"]:
            mark = "PASS" if chk["ok"] else "FAIL"
            print(f"[{mark}] {chk['name']}: {chk['detail']}")
            if chk.get("remediation"):
                print(f"       fix: {chk['remediation']}")
        return

    if cmd == "inbox":
        print(f"=== Board #{result['board_issue']} (latest {len(result['board_updates'])}) ===")
        if not result["board_updates"]:
            print("(no board comments)")
        for upd in result["board_updates"]:
            print(f"- [{upd['created_at']}] {upd['summary']}")
        print(f"\n=== Assigned to {result['agent']} ({len(result['assigned_tasks'])}) ===")
        if not result["assigned_tasks"]:
            print("(none)")
        for item in result["assigned_tasks"]:
            print(f"#{item['number']} [{', '.join(item['labels'])}] {item['title']} -> {item['url']}")
        print(f"\n=== Escalations: need:human ({len(result['human_escalations'])}) ===")
        if not result["human_escalations"]:
            print("(none)")
        for item in result["human_escalations"]:
            print(f"#{item['number']} {item['title']} -> {item['url']}")
        return

    if cmd == "board":
        print(f"=== {result['repo']} open issues ({result['open_count']}) ===")
        for item in result["issues"]:
            tag = " [BOARD]" if item["is_board"] else ""
            lbls = ", ".join(item["labels"])
            print(f"#{item['number']}{tag} [{lbls}] {item['title']}")
        return

    if cmd == "check-outbound":
        if result["ok"]:
            print("[PASS] Outbound payload passed firewall checks.")
        else:
            print("[BLOCKED] Outbound payload failed firewall checks:")
            for v in result["violations"]:
                print(f"  - {v['field']} [{v['rule']}: {v['redacted_match']}]")
        return

    if cmd == "dispatch":
        prefix = "[DRY-RUN] " if result.get("dry_run") else ""
        print(f"{prefix}Dispatched {result['title']} -> {result.get('url') or '(validated)'}")
        return

    if cmd == "done":
        prefix = "[DRY-RUN] " if result.get("dry_run") else ""
        print(f"{prefix}Completed issue #{result['issue']}")
        return

    if cmd == "note":
        prefix = "[DRY-RUN] " if result.get("dry_run") else ""
        print(f"{prefix}Posted board note to #{result['board_issue']} -> {result.get('url') or '(validated)'}")
        return

    if cmd == "escalate":
        prefix = "[DRY-RUN] " if result.get("dry_run") else ""
        print(f"{prefix}Escalated issue #{result['issue']} (added need:human)")


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    runner_factory: type[GhRunner] | Any = None,
) -> int:
    """Execute CLI command and return POSIX exit code."""
    parser = _build_parser()
    ns = parser.parse_args(argv)

    cfg_path = Path(ns.config) if ns.config else None
    if ns.cmd == "mcp":
        run_stdio_server(repo=ns.repo, config_path=cfg_path)
        return EXIT_OK

    _reconfigure_text_streams()

    def _emit(payload: dict[str, Any]) -> None:
        if ns.json_output:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            _print_human(ns.cmd, payload)

    def _emit_error(err_type: str, exc: Exception) -> None:
        if ns.json_output:
            data: dict[str, Any] = {
                "ok": False,
                "error_type": err_type,
                "message": str(exc),
            }
            if isinstance(exc, SecurityBlockError):
                data["violations"] = [
                    {
                        "field": v.field,
                        "rule": v.rule,
                        "redacted_match": v.redacted_match,
                    }
                    for v in exc.violations
                ]
            print(json.dumps(data, ensure_ascii=False, indent=2), file=sys.stderr)
        else:
            print(f"[ERROR:{err_type}] {exc}", file=sys.stderr)

    try:
        cfg: BusConfig = load_config(config_path=cfg_path, repo=ns.repo, require_repo=False)

        if ns.cmd == "check-outbound":
            fields: list[tuple[str, str]] = []
            if ns.text is not None:
                fields.append(("text", ns.text))
            for pair in ns.field:
                fields.append(_parse_field_pair(pair))
            if ns.read_stdin:
                fields.append(("stdin", sys.stdin.read()))
            if not fields:
                raise ConfigError("Provide --text, --field KEY=VALUE, or --stdin.")
            violations = scan_outbound_fields(fields, blocked_substrings=cfg.blocked_substrings)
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
            _emit(res)
            return EXIT_SECURITY_BLOCK if violations else EXIT_OK

        if runner_factory is None:
            runner: GhRunner = SubprocessGhRunner(
                timeout_seconds=cfg.gh_timeout_seconds,
                blocked_substrings=cfg.blocked_substrings,
            )
        else:
            runner = runner_factory(cfg)

        bus = AgentBus(cfg, runner)

        if ns.cmd == "init":
            _emit(bus.init(dry_run=ns.dry_run))
        elif ns.cmd == "init-labels":
            _emit(bus.init_labels(dry_run=ns.dry_run))
        elif ns.cmd == "init-board":
            _emit(bus.init_board(dry_run=ns.dry_run))
        elif ns.cmd == "doctor":
            _emit(bus.doctor())
        elif ns.cmd == "inbox":
            _emit(
                bus.inbox(
                    agent=ns.agent,
                    board_limit=ns.board_limit,
                    task_limit=ns.task_limit,
                )
            )
        elif ns.cmd == "board":
            _emit(bus.board(limit=ns.limit))
        elif ns.cmd == "dispatch":
            _emit(
                bus.dispatch(
                    to=ns.to,
                    title=ns.title,
                    goal=ns.goal,
                    links=ns.links,
                    dod=ns.dod,
                    hop=ns.hop,
                    sender=ns.sender,
                    dry_run=ns.dry_run,
                )
            )
        elif ns.cmd == "done":
            _emit(
                bus.done(
                    issue=ns.issue,
                    note=ns.note,
                    sender=ns.sender,
                    sync_board=ns.sync_board,
                    dry_run=ns.dry_run,
                )
            )
        elif ns.cmd == "note":
            _emit(bus.note(message=ns.message, sender=ns.sender, dry_run=ns.dry_run))
        elif ns.cmd == "escalate":
            _emit(
                bus.escalate(
                    issue=ns.issue,
                    reason=ns.reason,
                    sender=ns.sender,
                    dry_run=ns.dry_run,
                )
            )
        return EXIT_OK

    except SecurityBlockError as exc:
        _emit_error("SecurityBlockError", exc)
        return EXIT_SECURITY_BLOCK
    except (ConfigError, LoopLimitError, ValueError) as exc:
        _emit_error(type(exc).__name__, exc)
        return EXIT_USAGE_OR_CONFIG
    except GhCommandError as exc:
        _emit_error("GhCommandError", exc)
        return EXIT_GH_ERROR


def main(argv: Sequence[str] | None = None) -> None:
    """Console script entrypoint."""
    raise SystemExit(run_cli(argv))


if __name__ == "__main__":
    main()
