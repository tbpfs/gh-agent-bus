# Changelog

All notable changes to `gh-agent-bus` will be documented in this file.

## [0.1.0] - 2026-12-07

### Added
- Zero-dependency Python 3.10+ package (`gh_agent_bus`) using the GitHub CLI (`gh`) as a serverless GitHub Issues task bus.
- Idempotent bootstrap (`init`, `init-labels`, `init-board`) and readiness diagnostics (`doctor`).
- Core task bus operations (`inbox`, `board`, `dispatch`, `done`, `note`, `escalate`) with `--dry-run`, `--json`, loop-guard (`max_hops`), shared board protection, and `--body-file -` stdin piping.
- Fail-closed outbound security firewall blocking 13 secret/key families (including `ghp_`, `ghs_`, `xai-`, `sk-`, `AIza`, `AKIA`/`ASIA`, Slack, Cloudflare, PEM headers), Windows/WSL/macOS/Linux/container local paths (with URL-safe left boundaries), and union-merged custom blocklists without echoing raw matches.
- Zero-dependency JSON-RPC 2.0 Stdio MCP server (`gh-agent-bus-mcp` / `gh-agent-bus mcp`) exposing 8 tools (`bus_check_outbound`, `bus_doctor`, `bus_inbox`, `bus_board`, `bus_dispatch`, `bus_done`, `bus_note`, `bus_escalate`).
- Grok Bot prompt template, MCP config example, `AGENTS.md`, reusable `SKILL.md`, and cross-platform CI matrix (`ubuntu-latest` & `windows-latest`, Python `3.10` & `3.12`).
