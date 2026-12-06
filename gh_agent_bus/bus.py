"""Core GitHub Issues multi-agent task bus operations."""

from __future__ import annotations

import datetime
import json
import re
from typing import Any

from .config import BusConfig
from .firewall import guard_outbound_fields
from .runner import GhCommandError, GhRunner

_AGENT_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_STATIC_LABELS: tuple[tuple[str, str, str], ...] = (
    ("status:todo", "fbca04", "Task queued for execution"),
    ("status:doing", "0e8a16", "Task in progress"),
    ("status:done", "5319e7", "Task completed"),
    ("need:human", "d93f0b", "Requires human decision or approval"),
)
_BOARD_ISSUE_TITLE = "[board] Shared Multi-Agent Status Board"
_BOARD_ISSUE_BODY = (
    "## Shared Multi-Agent Status Board\n\n"
    "This issue acts as the persistent cross-agent status timeline.\n"
    "Keep this issue **OPEN** at all times.\n\n"
    "- Post high-level progress notes via `gh-agent-bus note`\n"
    "- Check assigned tasks and recent status via `gh-agent-bus inbox`\n"
)


class LoopLimitError(ValueError):
    """Raised when handoff hop count exceeds configured max_hops."""


def _require_positive_int(value: Any, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f"'{name}' must be an integer >= 1.")
    return int(value)


def _utc_today_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).date().isoformat()


def _first_nonempty_line(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return "(empty)"


def _parse_json_output(raw: str, context: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GhCommandError(f"Invalid JSON output from gh during {context}: {exc}") from exc


def _extract_label_names(item: dict[str, Any]) -> list[str]:
    labels = item.get("labels") or []
    names: list[str] = []
    for lbl in labels:
        if isinstance(lbl, dict) and isinstance(lbl.get("name"), str):
            names.append(lbl["name"])
        elif isinstance(lbl, str):
            names.append(lbl)
    return names


def _is_not_found_error(stderr: str) -> bool:
    low = stderr.lower()
    return (
        "could not resolve" in low
        or "not found" in low
        or "no issue" in low
        or "http 404" in low
    )


class AgentBus:
    """Orchestrates agent task handoffs over GitHub Issues with fail-closed security."""

    def __init__(self, config: BusConfig, runner: GhRunner) -> None:
        self.config = config
        self.runner = runner

    def _resolve_sender(self, sender: str | None) -> str:
        raw = self.config.default_sender if sender is None else sender
        slug = raw.strip().lower()
        if not slug or not _AGENT_SLUG_RE.match(slug):
            raise ValueError(
                f"Invalid sender '{raw}': must be lowercase alphanumeric/hyphen/underscore (1-32 chars)."
            )
        return slug

    def _expected_labels(self) -> list[tuple[str, str, str]]:
        items: list[tuple[str, str, str]] = [
            (f"to:{agent}", "1d76db", f"Tasks assigned to {agent}")
            for agent in self.config.agents
        ]
        items.extend(_STATIC_LABELS)
        return items

    def init_labels(self, *, dry_run: bool = False) -> dict[str, Any]:
        """Idempotently create or update required workflow and agent routing labels."""
        repo = self.config.require_repo()
        specs = self._expected_labels()
        created_or_updated: list[dict[str, str]] = []
        for name, color, desc in specs:
            if not dry_run:
                self.runner.run(
                    [
                        "label",
                        "create",
                        name,
                        "--repo",
                        repo,
                        "--color",
                        color,
                        "--description",
                        desc,
                        "--force",
                    ]
                )
            created_or_updated.append({"name": name, "color": color, "description": desc})
        return {
            "ok": True,
            "repo": repo,
            "dry_run": dry_run,
            "labels": created_or_updated,
        }

    def init_board(self, *, dry_run: bool = False) -> dict[str, Any]:
        """Ensure the shared status board issue exists without duplicating it."""
        repo = self.config.require_repo()
        res = self.runner.run(
            [
                "issue",
                "view",
                str(self.config.board_issue),
                "--repo",
                repo,
                "--json",
                "number,title,state,url",
            ],
            check=False,
        )
        if res.returncode == 0:
            info = _parse_json_output(res.stdout, "board issue check")
            return {
                "ok": True,
                "repo": repo,
                "created": False,
                "dry_run": dry_run,
                "board_issue": info,
            }

        if not _is_not_found_error(res.stderr or res.stdout):
            raise GhCommandError(
                f"Failed to check board issue #{self.config.board_issue}: {res.stderr or res.stdout}"
            )

        if dry_run:
            return {
                "ok": True,
                "repo": repo,
                "created": False,
                "would_create": True,
                "dry_run": True,
                "board_issue": {
                    "number": self.config.board_issue,
                    "title": _BOARD_ISSUE_TITLE,
                },
            }

        created_res = self.runner.run(
            [
                "issue",
                "create",
                "--repo",
                repo,
                "--title",
                _BOARD_ISSUE_TITLE,
                "--body-file",
                "-",
            ],
            input=_BOARD_ISSUE_BODY,
        )
        return {
            "ok": True,
            "repo": repo,
            "created": True,
            "dry_run": False,
            "board_issue": {
                "number": self.config.board_issue,
                "title": _BOARD_ISSUE_TITLE,
                "url": created_res.stdout.strip(),
            },
        }

    def init(self, *, dry_run: bool = False) -> dict[str, Any]:
        """Initialize required labels and shared status board issue."""
        labels_res = self.init_labels(dry_run=dry_run)
        board_res = self.init_board(dry_run=dry_run)
        return {
            "ok": True,
            "repo": labels_res["repo"],
            "dry_run": dry_run,
            "labels": labels_res["labels"],
            "board": board_res,
        }

    def doctor(self) -> dict[str, Any]:
        """Run non-destructive readiness checks for gh CLI, auth, repo, board, and labels."""
        checks: list[dict[str, Any]] = []

        gh_ok = False
        try:
            ver = self.runner.run(["--version"], check=False)
            gh_ok = ver.returncode == 0
            detail = _first_nonempty_line(ver.stdout or ver.stderr)
        except GhCommandError as exc:
            detail = str(exc)
        checks.append({"name": "gh_installed", "ok": gh_ok, "detail": detail})

        auth_ok = False
        if gh_ok:
            auth = self.runner.run(["auth", "status"], check=False)
            auth_ok = auth.returncode == 0
            auth_detail = "authenticated" if auth_ok else _first_nonempty_line(auth.stderr or auth.stdout)
        else:
            auth_detail = "skipped (gh CLI unavailable)"
        checks.append({"name": "gh_auth", "ok": auth_ok, "detail": auth_detail})

        repo = self.config.repo
        repo_configured = bool(repo)
        checks.append(
            {
                "name": "repo_configured",
                "ok": repo_configured,
                "detail": repo if repo_configured else "missing repo (--repo or AGENT_BUS_REPO)",
            }
        )

        repo_ok = False
        if gh_ok and auth_ok and repo_configured:
            rv = self.runner.run(
                ["repo", "view", repo, "--json", "nameWithOwner,isPrivate,url"],
                check=False,
            )
            repo_ok = rv.returncode == 0
            repo_detail = repo if repo_ok else _first_nonempty_line(rv.stderr or rv.stdout)
        else:
            repo_detail = "skipped"
        checks.append({"name": "repo_accessible", "ok": repo_ok, "detail": repo_detail})

        board_ok = False
        if repo_ok:
            bv = self.runner.run(
                [
                    "issue",
                    "view",
                    str(self.config.board_issue),
                    "--repo",
                    repo,
                    "--json",
                    "number,state,url",
                ],
                check=False,
            )
            if bv.returncode == 0:
                info = _parse_json_output(bv.stdout, "doctor board view")
                state = str(info.get("state") or "").upper()
                board_ok = state == "OPEN"
                board_detail = f"#{self.config.board_issue} ({state or 'UNKNOWN'})"
            else:
                board_detail = f"missing board issue #{self.config.board_issue}"
        else:
            board_detail = "skipped"
        board_entry: dict[str, Any] = {
            "name": "board_issue_exists",
            "ok": board_ok,
            "detail": board_detail,
        }
        if repo_ok and not board_ok:
            board_entry["remediation"] = f"gh-agent-bus init --repo {repo}"
        checks.append(board_entry)

        labels_ok = False
        if repo_ok:
            lv = self.runner.run(
                ["label", "list", "--repo", repo, "--limit", "100", "--json", "name"],
                check=False,
            )
            if lv.returncode == 0:
                raw_labels = _parse_json_output(lv.stdout, "doctor label list")
                present = {
                    str(entry.get("name"))
                    for entry in raw_labels
                    if isinstance(entry, dict) and entry.get("name")
                }
                expected = [name for name, _, _ in self._expected_labels()]
                missing = [name for name in expected if name not in present]
                labels_ok = not missing
                labels_detail = (
                    "all required labels present"
                    if labels_ok
                    else f"missing labels: {', '.join(missing)}"
                )
            else:
                labels_detail = _first_nonempty_line(lv.stderr or lv.stdout)
        else:
            labels_detail = "skipped"
        labels_entry: dict[str, Any] = {
            "name": "required_labels",
            "ok": labels_ok,
            "detail": labels_detail,
        }
        if repo_ok and not labels_ok:
            labels_entry["remediation"] = f"gh-agent-bus init --repo {repo}"
        checks.append(labels_entry)

        return {
            "ok": all(c["ok"] for c in checks),
            "repo": repo,
            "checks": checks,
        }

    def inbox(
        self,
        *,
        agent: str | None = None,
        board_limit: int = 5,
        task_limit: int = 50,
    ) -> dict[str, Any]:
        """Read recent shared board updates, tasks assigned to agent, and human escalations."""
        repo = self.config.require_repo()
        _require_positive_int(board_limit, "board_limit")
        _require_positive_int(task_limit, "task_limit")

        target_agent = (agent or self.config.default_sender).strip().lower()
        if target_agent not in self.config.agents:
            raise ValueError(
                f"Unknown agent '{target_agent}'. Configured agents: {', '.join(self.config.agents)}"
            )

        board_res = self.runner.run(
            [
                "issue",
                "view",
                str(self.config.board_issue),
                "--repo",
                repo,
                "--json",
                "title,comments",
            ]
        )
        board_data = _parse_json_output(board_res.stdout, "inbox board view")
        comments = board_data.get("comments") or []
        board_updates: list[dict[str, Any]] = []
        for comment in comments[-board_limit:]:
            ts = str(comment.get("createdAt") or "")[:16].replace("T", " ")
            summary = _first_nonempty_line(str(comment.get("body") or ""))
            board_updates.append({"created_at": ts, "summary": summary})

        mine_res = self.runner.run(
            [
                "issue",
                "list",
                "--repo",
                repo,
                "--state",
                "open",
                "--label",
                f"to:{target_agent}",
                "--limit",
                str(task_limit),
                "--json",
                "number,title,labels,createdAt,url",
            ]
        )
        assigned_raw = _parse_json_output(mine_res.stdout, "inbox assigned tasks")
        assigned_tasks = [
            {
                "number": item.get("number"),
                "title": item.get("title"),
                "labels": _extract_label_names(item),
                "created_at": item.get("createdAt"),
                "url": item.get("url"),
            }
            for item in assigned_raw
        ]

        human_res = self.runner.run(
            [
                "issue",
                "list",
                "--repo",
                repo,
                "--state",
                "open",
                "--label",
                "need:human",
                "--limit",
                str(task_limit),
                "--json",
                "number,title,labels,createdAt,url",
            ]
        )
        human_raw = _parse_json_output(human_res.stdout, "inbox human escalations")
        human_escalations = [
            {
                "number": item.get("number"),
                "title": item.get("title"),
                "labels": _extract_label_names(item),
                "created_at": item.get("createdAt"),
                "url": item.get("url"),
            }
            for item in human_raw
        ]

        return {
            "ok": True,
            "repo": repo,
            "agent": target_agent,
            "board_issue": self.config.board_issue,
            "board_updates": board_updates,
            "assigned_tasks": assigned_tasks,
            "human_escalations": human_escalations,
        }

    def board(self, *, limit: int = 50) -> dict[str, Any]:
        """List all open issues on the task bus, marking the shared status board."""
        repo = self.config.require_repo()
        _require_positive_int(limit, "limit")
        res = self.runner.run(
            [
                "issue",
                "list",
                "--repo",
                repo,
                "--state",
                "open",
                "--limit",
                str(limit),
                "--json",
                "number,title,labels,createdAt,url",
            ]
        )
        items = _parse_json_output(res.stdout, "board issue list")
        formatted = [
            {
                "number": item.get("number"),
                "title": item.get("title"),
                "labels": _extract_label_names(item),
                "created_at": item.get("createdAt"),
                "url": item.get("url"),
                "is_board": item.get("number") == self.config.board_issue,
            }
            for item in items
        ]
        return {
            "ok": True,
            "repo": repo,
            "board_issue": self.config.board_issue,
            "open_count": len(formatted),
            "issues": formatted,
        }

    def dispatch(
        self,
        *,
        to: str,
        title: str,
        goal: str,
        links: str = "",
        dod: str = "",
        hop: int = 1,
        sender: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Dispatch a new task issue after validating hops and fail-closed firewall."""
        repo = self.config.require_repo()
        target = to.strip().lower()
        if target not in self.config.agents:
            raise ValueError(
                f"Invalid recipient '{target}'. Configured agents: {', '.join(self.config.agents)}"
            )
        _require_positive_int(hop, "hop")
        if hop > self.config.max_hops:
            raise LoopLimitError(
                f"Loop guard triggered: hop {hop} exceeds max_hops ({self.config.max_hops}). "
                "Use escalate() to request human review instead."
            )

        clean_title = title.strip()
        clean_goal = goal.strip()
        if not clean_title:
            raise ValueError("'title' cannot be empty.")
        if not clean_goal:
            raise ValueError("'goal' cannot be empty.")

        effective_sender = self._resolve_sender(sender)
        clean_links = links.strip()
        clean_dod = dod.strip()

        guard_outbound_fields(
            [
                ("title", clean_title),
                ("goal", clean_goal),
                ("links", clean_links),
                ("dod", clean_dod),
                ("sender", effective_sender),
            ],
            blocked_substrings=self.config.blocked_substrings,
        )

        prefix = f"[{target}]"
        if clean_title.lower().startswith(prefix):
            rest = clean_title[len(prefix) :].lstrip()
            normalized_title = f"{prefix} {rest}" if rest else prefix
        else:
            normalized_title = f"{prefix} {clean_title}"

        body = (
            f"- **From**: {effective_sender}\n"
            f"- **To**: {target}\n"
            f"- **Hop**: {hop} / {self.config.max_hops}\n"
            f"- **Goal**: {clean_goal}\n"
            f"- **Links & Context**: {clean_links or '(none)'}\n"
            f"- **Definition of Done**: {clean_dod or 'Reply with public result/URL, apply status:done, and close issue.'}\n"
        )
        labels = [f"to:{target}", "status:todo"]

        url: str | None = None
        if not dry_run:
            res = self.runner.run(
                [
                    "issue",
                    "create",
                    "--repo",
                    repo,
                    "--title",
                    normalized_title,
                    "--label",
                    labels[0],
                    "--label",
                    labels[1],
                    "--body-file",
                    "-",
                ],
                input=body,
            )
            url = res.stdout.strip() or None

        return {
            "ok": True,
            "repo": repo,
            "dry_run": dry_run,
            "to": target,
            "sender": effective_sender,
            "hop": hop,
            "max_hops": self.config.max_hops,
            "title": normalized_title,
            "labels": labels,
            "body": body,
            "url": url,
        }

    def done(
        self,
        *,
        issue: int,
        note: str,
        sender: str | None = None,
        sync_board: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Complete and close a task issue, optionally syncing a summary to the board."""
        repo = self.config.require_repo()
        _require_positive_int(issue, "issue")
        if issue == self.config.board_issue:
            raise ValueError(
                f"Refusing to close shared board issue #{self.config.board_issue}."
            )
        clean_note = note.strip()
        if not clean_note:
            raise ValueError("'note' cannot be empty.")

        effective_sender = self._resolve_sender(sender)
        guard_outbound_fields(
            [("note", clean_note), ("sender", effective_sender)],
            blocked_substrings=self.config.blocked_substrings,
        )

        today = _utc_today_iso()
        comment_body = f"[{today}] [{effective_sender}] Task completed:\n\n{clean_note}"
        board_msg = f"[{today}] [{effective_sender}] Completed #{issue}: {clean_note}"

        if not dry_run:
            self.runner.run(
                [
                    "issue",
                    "comment",
                    str(issue),
                    "--repo",
                    repo,
                    "--body-file",
                    "-",
                ],
                input=comment_body,
            )
            for old_lbl in ("status:todo", "status:doing", "need:human"):
                self.runner.run(
                    [
                        "issue",
                        "edit",
                        str(issue),
                        "--repo",
                        repo,
                        "--remove-label",
                        old_lbl,
                    ],
                    check=False,
                )
            self.runner.run(
                [
                    "issue",
                    "edit",
                    str(issue),
                    "--repo",
                    repo,
                    "--add-label",
                    "status:done",
                ]
            )
            self.runner.run(["issue", "close", str(issue), "--repo", repo])
            if sync_board:
                self.runner.run(
                    [
                        "issue",
                        "comment",
                        str(self.config.board_issue),
                        "--repo",
                        repo,
                        "--body-file",
                        "-",
                    ],
                    input=board_msg,
                )

        return {
            "ok": True,
            "repo": repo,
            "dry_run": dry_run,
            "issue": issue,
            "sender": effective_sender,
            "sync_board": sync_board,
            "board_issue": self.config.board_issue if sync_board else None,
        }

    def note(
        self,
        *,
        message: str,
        sender: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Post a status update comment onto the shared status board issue."""
        repo = self.config.require_repo()
        clean_msg = message.strip()
        if not clean_msg:
            raise ValueError("'message' cannot be empty.")

        effective_sender = self._resolve_sender(sender)
        guard_outbound_fields(
            [("message", clean_msg), ("sender", effective_sender)],
            blocked_substrings=self.config.blocked_substrings,
        )

        today = _utc_today_iso()
        board_msg = f"[{today}] [{effective_sender}] {clean_msg}"
        url: str | None = None
        if not dry_run:
            res = self.runner.run(
                [
                    "issue",
                    "comment",
                    str(self.config.board_issue),
                    "--repo",
                    repo,
                    "--body-file",
                    "-",
                ],
                input=board_msg,
            )
            url = res.stdout.strip() or None

        return {
            "ok": True,
            "repo": repo,
            "dry_run": dry_run,
            "board_issue": self.config.board_issue,
            "sender": effective_sender,
            "body": board_msg,
            "url": url,
        }

    def escalate(
        self,
        *,
        issue: int,
        reason: str,
        sender: str | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Escalate an open task issue for human decision without closing it."""
        repo = self.config.require_repo()
        _require_positive_int(issue, "issue")
        if issue == self.config.board_issue:
            raise ValueError(
                f"Refusing to escalate shared board issue #{self.config.board_issue}."
            )
        clean_reason = reason.strip()
        if not clean_reason:
            raise ValueError("'reason' cannot be empty.")

        effective_sender = self._resolve_sender(sender)
        guard_outbound_fields(
            [("reason", clean_reason), ("sender", effective_sender)],
            blocked_substrings=self.config.blocked_substrings,
        )

        today = _utc_today_iso()
        esc_body = f"[{today}] [{effective_sender}] Escalated for human review:\n\n{clean_reason}"
        if not dry_run:
            self.runner.run(
                [
                    "issue",
                    "comment",
                    str(issue),
                    "--repo",
                    repo,
                    "--body-file",
                    "-",
                ],
                input=esc_body,
            )
            self.runner.run(
                [
                    "issue",
                    "edit",
                    str(issue),
                    "--repo",
                    repo,
                    "--add-label",
                    "need:human",
                ]
            )

        return {
            "ok": True,
            "repo": repo,
            "dry_run": dry_run,
            "issue": issue,
            "sender": effective_sender,
            "label_added": "need:human",
        }
