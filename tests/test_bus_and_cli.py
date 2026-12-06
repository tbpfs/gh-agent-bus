"""Offline unit tests for config, AgentBus operations, and CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from gh_agent_bus.bus import AgentBus, LoopLimitError
from gh_agent_bus.cli import (
    EXIT_GH_ERROR,
    EXIT_OK,
    EXIT_SECURITY_BLOCK,
    EXIT_USAGE_OR_CONFIG,
    run_cli,
)
from gh_agent_bus.config import BusConfig, ConfigError, load_config
from gh_agent_bus.firewall import SecurityBlockError
from gh_agent_bus.runner import CommandResult, GhCommandError, SubprocessGhRunner


def _join(*parts: str) -> str:
    return "".join(parts)


class FakeGhRunner:
    """In-memory gh runner recording invocations and returning scripted results."""

    def __init__(self, handler=None) -> None:
        self.calls: list[tuple[list[str], str | None, bool]] = []
        self.handler = handler

    def run(
        self,
        args,
        *,
        input: str | None = None,
        check: bool = True,
    ) -> CommandResult:
        arg_list = list(args)
        self.calls.append((arg_list, input, check))
        if self.handler is not None:
            res = self.handler(arg_list, input, check)
            if check and res.returncode != 0:
                raise GhCommandError(res.stderr or res.stdout or "fake gh error")
            return res
        return CommandResult(returncode=0, stdout="", stderr="")


class ConfigTests(unittest.TestCase):
    def test_precedence_and_union_merged_blocklist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "agent-bus.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "repo": "file-org/file-repo",
                        "board_issue": 2,
                        "agents": ["coder-a", "grok-bot"],
                        "max_hops": 3,
                        "blocked_substrings": ["file-secret.invalid", ""],
                    }
                ),
                encoding="utf-8",
            )
            env = {
                "AGENT_BUS_REPO": "env-org/env-repo",
                "AGENT_BUS_BLOCKLIST": "env-secret.invalid, ,file-secret.invalid",
            }
            cfg = load_config(
                config_path=cfg_file,
                env=env,
                repo="cli-org/cli-repo",
                blocked_substrings=("cli-secret.invalid",),
            )
            self.assertEqual(cfg.repo, "cli-org/cli-repo")
            self.assertEqual(cfg.board_issue, 2)
            self.assertEqual(cfg.agents, ("coder-a", "grok-bot"))
            self.assertEqual(cfg.default_sender, "coder-a")
            self.assertEqual(cfg.max_hops, 3)
            self.assertEqual(
                cfg.blocked_substrings,
                ("file-secret.invalid", "env-secret.invalid", "cli-secret.invalid"),
            )

    def test_fail_closed_on_missing_explicit_config_or_malformed_json(self) -> None:
        with self.assertRaises(ConfigError):
            load_config(config_path=Path("does-not-exist-agent-bus.json"), env={})
        with self.assertRaises(ConfigError):
            load_config(env={"AGENT_BUS_CONFIG": "missing-env-config.json"})
        with tempfile.TemporaryDirectory() as tmp:
            bad_file = Path(tmp) / "bad.json"
            bad_file.write_text("{not-valid-json", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(config_path=bad_file, env={})

    def test_repo_optional_until_require_repo(self) -> None:
        cfg = load_config(env={})
        self.assertEqual(cfg.repo, "")
        with self.assertRaises(ConfigError):
            cfg.require_repo()
        with self.assertRaises(ConfigError):
            load_config(env={}, require_repo=True)


class AgentBusTests(unittest.TestCase):
    def _make_cfg(self, **overrides) -> BusConfig:
        base = {
            "repo": "acme/agent-bus",
            "agents": ("grok-build", "grok-bot", "codex"),
            "max_hops": 2,
            "blocked_substrings": ("forbidden-host.invalid",),
        }
        base.update(overrides)
        return BusConfig(**base)

    def test_init_idempotent_and_creates_board_via_stdin(self) -> None:
        board_created = {"flag": False}

        def handler(args, body_in, _check):
            if args[:2] == ["issue", "view"]:
                if not board_created["flag"]:
                    return CommandResult(1, "", "Could not resolve to an Issue with the number of 1.")
                return CommandResult(
                    0,
                    json.dumps(
                        {
                            "number": 1,
                            "title": "[board] Shared Multi-Agent Status Board",
                            "state": "OPEN",
                            "url": "https://github.com/acme/agent-bus/issues/1",
                        }
                    ),
                    "",
                )
            if args[:2] == ["issue", "create"]:
                board_created["flag"] = True
                return CommandResult(0, "https://github.com/acme/agent-bus/issues/1", "")
            return CommandResult(0, "", "")

        runner = FakeGhRunner(handler)
        bus = AgentBus(self._make_cfg(), runner)

        res1 = bus.init()
        self.assertTrue(res1["board"]["created"])
        create_calls = [c for c in runner.calls if c[0][:2] == ["issue", "create"]]
        self.assertEqual(len(create_calls), 1)
        self.assertIn("--body-file", create_calls[0][0])
        self.assertIn("-", create_calls[0][0])
        self.assertIsNotNone(create_calls[0][1])

        res2 = bus.init()
        self.assertFalse(res2["board"]["created"])

    def test_doctor_reports_remediation_when_board_or_labels_missing(self) -> None:
        def handler(args, _in, _check):
            if args == ["--version"]:
                return CommandResult(0, "gh version 2.60.0", "")
            if args == ["auth", "status"]:
                return CommandResult(0, "Logged in", "")
            if args[:2] == ["repo", "view"]:
                return CommandResult(0, json.dumps({"nameWithOwner": "acme/agent-bus"}), "")
            if args[:2] == ["issue", "view"]:
                return CommandResult(1, "", "Could not resolve to an Issue")
            if args[:2] == ["label", "list"]:
                return CommandResult(0, json.dumps([{"name": "status:todo"}]), "")
            return CommandResult(0, "", "")

        bus = AgentBus(self._make_cfg(), FakeGhRunner(handler))
        report = bus.doctor()
        self.assertFalse(report["ok"])
        by_name = {c["name"]: c for c in report["checks"]}
        self.assertTrue(by_name["repo_accessible"]["ok"])
        self.assertFalse(by_name["board_issue_exists"]["ok"])
        self.assertIn("gh-agent-bus init", by_name["board_issue_exists"]["remediation"])
        self.assertFalse(by_name["required_labels"]["ok"])
        self.assertIn("gh-agent-bus init", by_name["required_labels"]["remediation"])

    def test_inbox_handles_empty_comments_and_explicit_limits(self) -> None:
        def handler(args, _in, _check):
            if args[:2] == ["issue", "view"]:
                return CommandResult(
                    0,
                    json.dumps(
                        {
                            "title": "Board",
                            "comments": [
                                {"createdAt": "2026-12-07T01:00:00Z", "body": "\n  \n"},
                                {"createdAt": "2026-12-07T02:00:00Z", "body": "Shipped v0.1.0\nMore details"},
                            ],
                        }
                    ),
                    "",
                )
            if args[:2] == ["issue", "list"]:
                return CommandResult(0, "[]", "")
            return CommandResult(0, "", "")

        runner = FakeGhRunner(handler)
        bus = AgentBus(self._make_cfg(), runner)
        res = bus.inbox(agent="grok-bot", board_limit=5, task_limit=25)
        self.assertEqual(res["board_updates"][0]["summary"], "(empty)")
        self.assertEqual(res["board_updates"][1]["summary"], "Shipped v0.1.0")
        list_calls = [c[0] for c in runner.calls if c[0][:2] == ["issue", "list"]]
        self.assertEqual(len(list_calls), 2)
        for lc in list_calls:
            self.assertIn("--limit", lc)
            self.assertIn("25", lc)

        with self.assertRaises(ValueError):
            bus.inbox(board_limit=0)
        with self.assertRaises(ValueError):
            bus.inbox(board_limit=True)  # type: ignore[arg-type]

    def test_board_marks_board_issue(self) -> None:
        def handler(args, _in, _check):
            return CommandResult(
                0,
                json.dumps(
                    [
                        {"number": 1, "title": "[board]", "labels": [], "createdAt": "2026-12-07T00:00:00Z", "url": "u1"},
                        {"number": 2, "title": "[grok-bot] Task", "labels": [{"name": "to:grok-bot"}], "createdAt": "2026-12-07T01:00:00Z", "url": "u2"},
                    ]
                ),
                "",
            )

        bus = AgentBus(self._make_cfg(), FakeGhRunner(handler))
        res = bus.board()
        self.assertEqual(res["open_count"], 2)
        self.assertTrue(res["issues"][0]["is_board"])
        self.assertFalse(res["issues"][1]["is_board"])

    def test_dispatch_guards_stdin_hops_and_firewall(self) -> None:
        runner = FakeGhRunner(lambda _a, _i, _c: CommandResult(0, "https://github.com/acme/agent-bus/issues/2", ""))
        bus = AgentBus(self._make_cfg(), runner)

        dry = bus.dispatch(
            to="grok-bot",
            title="Announce release",
            goal="Publish release link",
            dry_run=True,
        )
        self.assertEqual(dry["title"], "[grok-bot] Announce release")
        self.assertEqual(len(runner.calls), 0)

        live = bus.dispatch(
            to="grok-bot",
            title="[GROK-BOT]   Announce release",
            goal="Publish release link",
            hop=2,
        )
        self.assertEqual(live["title"], "[grok-bot] Announce release")
        self.assertEqual(runner.calls[0][0][-2:], ["--body-file", "-"])
        self.assertTrue((runner.calls[0][1] or "").startswith("- **From**:"))

        with self.assertRaises(LoopLimitError):
            bus.dispatch(to="grok-bot", title="Loop", goal="Too deep", hop=3)
        with self.assertRaises(ValueError):
            bus.dispatch(to="grok-bot", title="Bad hop", goal="Zero", hop=0)

        bad_key = _join("xai", "-", "X" * 24)
        with self.assertRaises(SecurityBlockError):
            bus.dispatch(to="grok-bot", title="Leak", goal=f"Key {bad_key}")
        self.assertEqual(len(runner.calls), 1)

    def test_done_note_and_escalate_guards(self) -> None:
        runner = FakeGhRunner()
        bus = AgentBus(self._make_cfg(), runner)

        with self.assertRaises(ValueError):
            bus.done(issue=1, note="Close board")
        with self.assertRaises(ValueError):
            bus.done(issue=-1, note="Flag injection")
        with self.assertRaises(ValueError):
            bus.escalate(issue=1, reason="Escalate board")
        with self.assertRaises(ValueError):
            bus.escalate(issue=-5, reason="Flag injection")

        with self.assertRaises(SecurityBlockError):
            bus.note(message="Check forbidden-host.invalid")
        bus_sender_guard = AgentBus(
            self._make_cfg(blocked_substrings=("blocked-sender",)), runner
        )
        with self.assertRaises(SecurityBlockError):
            bus_sender_guard.note(message="Clean", sender="blocked-sender")
        with self.assertRaises(SecurityBlockError):
            bus.escalate(issue=2, reason="Need approval for " + _join("C:", "\\Users\\", "dev\\file"))

        done_res = bus.done(issue=2, note="Published post", sync_board=True)
        self.assertTrue(done_res["sync_board"])
        self.assertEqual(len(runner.calls), 7)

        runner.calls.clear()
        esc_res = bus.escalate(issue=3, reason="Need sign-off before posting")
        self.assertEqual(esc_res["label_added"], "need:human")
        self.assertEqual(runner.calls[0][0][:3], ["issue", "comment", "3"])
        self.assertEqual(runner.calls[1][0][-2:], ["--add-label", "need:human"])

    def test_subprocess_runner_redacts_stderr_and_missing_gh(self) -> None:
        runner = SubprocessGhRunner(timeout_seconds=10, blocked_substrings=("internal.secret",))
        fake_key = _join("ghp", "_", "Z" * 24)
        with mock.patch(
            "subprocess.run",
            return_value=mock.Mock(returncode=1, stdout="", stderr=f"fatal: {fake_key} at internal.secret"),
        ):
            with self.assertRaises(GhCommandError) as ctx:
                runner.run(["issue", "list"], input="clean stdin")
            msg = str(ctx.exception)
            self.assertNotIn(fake_key, msg)
            self.assertNotIn("internal.secret", msg)
            self.assertIn("ghp_***", msg)
            self.assertIn("[CUSTOM_BLOCKLIST]", msg)

        with mock.patch("subprocess.run", side_effect=FileNotFoundError("gh")):
            with self.assertRaises(GhCommandError):
                runner.run(["--version"])


class CliTests(unittest.TestCase):
    def test_cli_json_flag_positions_and_exit_codes(self) -> None:
        fake_key = _join("sk", "-", "A" * 24)
        buf_out = io.StringIO()
        buf_err = io.StringIO()
        with mock.patch("sys.stdout", buf_out), mock.patch("sys.stderr", buf_err):
            code_clean = run_cli(["--json", "check-outbound", "--text", "All good"])
        self.assertEqual(code_clean, EXIT_OK)
        self.assertTrue(json.loads(buf_out.getvalue())["ok"])

        buf_out = io.StringIO()
        buf_err = io.StringIO()
        with mock.patch("sys.stdout", buf_out), mock.patch("sys.stderr", buf_err):
            code_blk = run_cli(["check-outbound", "--json", "--field", f"goal=Key {fake_key}"])
        self.assertEqual(code_blk, EXIT_SECURITY_BLOCK)
        parsed = json.loads(buf_out.getvalue())
        self.assertTrue(parsed["blocked"])
        self.assertNotIn(fake_key, buf_out.getvalue())

        buf_out = io.StringIO()
        buf_err = io.StringIO()
        with mock.patch("sys.stdout", buf_out), mock.patch("sys.stderr", buf_err):
            code_cfg = run_cli(["inbox", "--config", "nonexistent-cfg.json"])
        self.assertEqual(code_cfg, EXIT_USAGE_OR_CONFIG)

        buf_out = io.StringIO()
        buf_err = io.StringIO()
        with mock.patch("sys.stdout", buf_out), mock.patch("sys.stderr", buf_err):
            code_gh = run_cli(
                ["--repo", "acme/bus", "board"],
                runner_factory=lambda _c: FakeGhRunner(
                    lambda _a, _i, _c: CommandResult(1, "", "gh failed")
                ),
            )
        self.assertEqual(code_gh, EXIT_GH_ERROR)


if __name__ == "__main__":
    unittest.main()
