"""Offline unit and stdio subprocess roundtrip tests for the MCP server."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest

from gh_agent_bus.bus import AgentBus
from gh_agent_bus.config import BusConfig
from gh_agent_bus.mcp_server import handle_request
from gh_agent_bus.runner import CommandResult


def _join(*parts: str) -> str:
    return "".join(parts)


class _StubRunner:
    def run(self, args, *, input=None, check=True):
        arg_list = list(args)
        if arg_list == ["--version"]:
            return CommandResult(0, "gh version 2.60.0", "")
        if arg_list == ["auth", "status"]:
            return CommandResult(0, "Authenticated", "")
        if arg_list[:2] == ["repo", "view"]:
            return CommandResult(0, json.dumps({"nameWithOwner": "acme/bus"}), "")
        if arg_list[:2] == ["issue", "view"]:
            return CommandResult(0, json.dumps({"number": 1, "state": "OPEN", "url": "u1", "comments": []}), "")
        if arg_list[:2] == ["label", "list"]:
            labels = [
                {"name": "to:grok-build"},
                {"name": "to:grok-bot"},
                {"name": "to:codex"},
                {"name": "to:claude"},
                {"name": "status:todo"},
                {"name": "status:doing"},
                {"name": "status:done"},
                {"name": "need:human"},
            ]
            return CommandResult(0, json.dumps(labels), "")
        return CommandResult(0, "https://github.com/acme/bus/issues/2", "")


class McpServerTests(unittest.TestCase):
    def _make_factories(self, *, repo: str = "acme/bus", blocked: tuple[str, ...] = ("secret-host.invalid",)):
        cfg = BusConfig(repo=repo, blocked_substrings=blocked)
        bus = AgentBus(cfg, _StubRunner())
        return (lambda: cfg), (lambda: bus)

    def test_initialize_negotiation_ping_and_notification(self) -> None:
        cfg_fn, bus_fn = self._make_factories()
        init_resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26"},
            },
            config_factory=cfg_fn,
            bus_factory=bus_fn,
        )
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")

        notif_resp = handle_request(
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            config_factory=cfg_fn,
            bus_factory=bus_fn,
        )
        self.assertIsNone(notif_resp)

        ping_resp = handle_request(
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            config_factory=cfg_fn,
            bus_factory=bus_fn,
        )
        assert ping_resp is not None
        self.assertEqual(ping_resp["result"], {})

    def test_tools_list_exposes_eight_tools(self) -> None:
        cfg_fn, bus_fn = self._make_factories()
        resp = handle_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            config_factory=cfg_fn,
            bus_factory=bus_fn,
        )
        assert resp is not None
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertEqual(
            names,
            [
                "bus_check_outbound",
                "bus_doctor",
                "bus_inbox",
                "bus_board",
                "bus_dispatch",
                "bus_done",
                "bus_note",
                "bus_escalate",
            ],
        )

    def test_check_outbound_without_repo_still_applies_blocklist(self) -> None:
        cfg_fn, bus_fn = self._make_factories(repo="", blocked=("private-stage.invalid",))
        resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "bus_check_outbound",
                    "arguments": {"fields": {"goal": "Ping PRIVATE-STAGE.invalid"}},
                },
            },
            config_factory=cfg_fn,
            bus_factory=bus_fn,
        )
        assert resp is not None
        sc = resp["result"]["structuredContent"]
        self.assertFalse(sc["ok"])
        self.assertTrue(sc["blocked"])
        self.assertEqual(sc["violations"][0]["redacted_match"], "[CUSTOM_BLOCKLIST]")
        self.assertNotIn("private-stage.invalid", json.dumps(resp).lower())

    def test_bool_as_int_and_unknown_tool_return_invalid_params(self) -> None:
        cfg_fn, bus_fn = self._make_factories()
        bad_int = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "bus_dispatch",
                    "arguments": {
                        "to": "grok-bot",
                        "title": "Test",
                        "goal": "Test",
                        "hop": True,
                    },
                },
            },
            config_factory=cfg_fn,
            bus_factory=bus_fn,
        )
        assert bad_int is not None
        self.assertEqual(bad_int["error"]["code"], -32602)

        unknown = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "bus_nonexistent", "arguments": {}},
            },
            config_factory=cfg_fn,
            bus_factory=bus_fn,
        )
        assert unknown is not None
        self.assertEqual(unknown["error"]["code"], -32602)

    def test_firewall_block_returns_is_error_true_without_leaking(self) -> None:
        cfg_fn, bus_fn = self._make_factories(blocked=("internal-only.invalid",))
        fake_key = _join("xai", "-", "Q" * 24)
        resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "bus_dispatch",
                    "arguments": {
                        "to": "grok-bot",
                        "title": "Launch",
                        "goal": f"Use {fake_key} and internal-only.invalid",
                        "dry_run": True,
                    },
                },
            },
            config_factory=cfg_fn,
            bus_factory=bus_fn,
        )
        assert resp is not None
        result = resp["result"]
        self.assertTrue(result["isError"])
        self.assertEqual(result["structuredContent"]["error_type"], "SecurityBlockError")
        serialized = json.dumps(result)
        self.assertNotIn(fake_key, serialized)
        self.assertNotIn("internal-only.invalid", serialized)

    def test_doctor_and_dry_run_dispatch_via_mcp(self) -> None:
        cfg_fn, bus_fn = self._make_factories()
        doc_resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "bus_doctor", "arguments": {}},
            },
            config_factory=cfg_fn,
            bus_factory=bus_fn,
        )
        assert doc_resp is not None
        self.assertFalse(doc_resp["result"]["isError"])
        self.assertTrue(doc_resp["result"]["structuredContent"]["ok"])

        disp_resp = handle_request(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "bus_dispatch",
                    "arguments": {
                        "to": "grok-bot",
                        "title": "Release post",
                        "goal": "Announce release",
                        "dry_run": True,
                    },
                },
            },
            config_factory=cfg_fn,
            bus_factory=bus_fn,
        )
        assert disp_resp is not None
        self.assertFalse(disp_resp["result"]["isError"])
        self.assertEqual(
            disp_resp["result"]["structuredContent"]["title"],
            "[grok-bot] Release post",
        )

    def test_real_subprocess_binary_stdio_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "bus.json"
            cfg_path.write_text(
                json.dumps({"blocked_substrings": ["hidden-stage.invalid"]}),
                encoding="utf-8",
            )
            payload = (
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                + "\n"
                + json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "bus_check_outbound",
                            "arguments": {"text": "Check hidden-stage.invalid"},
                        },
                    }
                )
                + "\n"
            ).encode("utf-8")

            env = os.environ.copy()
            env["PYTHONUTF8"] = "1"
            repo_root = str(Path(__file__).resolve().parent.parent)
            proc = subprocess.run(
                [sys.executable, "-m", "gh_agent_bus.mcp_server", "--config", str(cfg_path)],
                input=payload,
                capture_output=True,
                cwd=repo_root,
                env=env,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", errors="replace"))
            self.assertNotIn(b"\r\n", proc.stdout)
            lines = [json.loads(line.decode("utf-8")) for line in proc.stdout.splitlines() if line]
            self.assertEqual(len(lines), 3)
            self.assertEqual(lines[0]["id"], 1)
            self.assertEqual(len(lines[1]["result"]["tools"]), 8)
            self.assertTrue(lines[2]["result"]["structuredContent"]["blocked"])


if __name__ == "__main__":
    unittest.main()
