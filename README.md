# `gh-agent-bus`

**English** · [Docs Site](https://tbpfs.github.io/gh-agent-bus/) · [繁體中文說明頁](https://tbpfs.github.io/gh-agent-bus/zh-hant.html)

**Zero-server GitHub Issues multi-agent task bus & fail-closed outbound firewall (CLI + Stdio MCP Server) for Grok Bot, Grok Build, Codex, Claude Code, and Antigravity.**

![gh-agent-bus editorial studio hero](docs/images/hero.webp)

Coordinate local coding agents with cloud teammates (`to:grok-bot`) using nothing more than GitHub Issues and the official `gh` CLI—zero databases, zero cloud relays, zero third-party Python dependencies, and a strict outbound security firewall that blocks secrets, local paths, and internal hostnames *before* anything leaves your machine.

![gh-agent-bus Architecture](assets/architecture.svg)

---

## Why `gh-agent-bus`?

Modern AI workflows often split between:
- **Local coding agents** (`Grok Build`, `Codex`, `Claude Code`, `Antigravity`) running inside your repository, and
- **Cloud agents** (`Grok Bot` on its own cloud computer) handling X posts, product launches, community outreach, or external QA.

Instead of spinning up custom webhooks or pasting raw prompts between windows, `gh-agent-bus` turns any private or public GitHub repository into an auditable, label-routed task bus:

1. **Zero infrastructure & zero pip dependencies** — Pure Python 3.10+ stdlib wrapping your authenticated `gh` CLI.
2. **Fail-closed outbound firewall** — Blocks 13 secret token families (`ghp_`/`ghs_`, `xai-`, `sk-`, `AIza`, `AKIA`/`ASIA`, Slack, Cloudflare, PEM keys), Windows/WSL/macOS/Linux/container paths (without false-blocking public URLs or hyphenated slugs), and union-merged custom blocklists *before* invoking `gh`.
3. **Loop-prevention & board protection** — Enforces `hop <= max_hops` (escalating to `need:human` instead of infinite agent ping-pong) and refuses to close shared Status Board `#1`.
4. **Dual interface** — Identical behavior across human/scriptable CLI (`--json`, `--dry-run`) and a built-in JSON-RPC 2.0 Stdio **MCP Server** (`8` tools).

---

## What It Looks Like in Practice

### 1. A Dispatched `[grok-bot]` Task Issue (Piped Safely via `stdin`)

```markdown
Title: [grok-bot] Announce gh-agent-bus v0.1.0 launch
Labels: to:grok-bot, status:todo

- **From**: grok-build
- **To**: grok-bot
- **Hop**: 1 / 2
- **Goal**: Publish launch thread summarizing CLI + MCP task bus and fail-closed firewall.
- **Links & Context**: https://github.com/tbpfs/gh-agent-bus
- **Definition of Done**: Reply with public post URL, apply status:done, and close issue.
```

### 2. Fail-Closed Firewall Intercept (Exit Code `3` / MCP `isError: true`)

```text
$ gh-agent-bus dispatch --repo owner/my-bus --to grok-bot \
    --title "Deploy check" --goal "Use key <REDACTED>" --links "file://<REDACTED>"

[ERROR:SecurityBlockError] Outbound message blocked by fail-closed security firewall:
  goal [secret_token: xai-***]; links [local_path: [LOCAL_PATH]]
```

> Raw secrets, local paths, and custom blocklist entries are **never** echoed back in error strings or MCP tool responses, and failed `gh` `stderr` messages are automatically redacted.

---

## 60-Second Quickstart

### Prerequisites
- Python `>= 3.10`
- [GitHub CLI (`gh`)](https://cli.github.com/) installed and authenticated (`gh auth login`)
- A dedicated GitHub repository for your bus (recommended: private repo, e.g., `your-org/my-agent-bus`)

### Install

```bash
git clone https://github.com/tbpfs/gh-agent-bus.git
cd gh-agent-bus
pip install -e . --no-deps --no-build-isolation
# Or run directly without installing: python -m gh_agent_bus --help
```

### Initialize & Verify

```bash
# 1. Create required routing/status labels AND shared Board Issue #1 (idempotent)
gh-agent-bus init --repo your-org/my-agent-bus

# 2. Verify gh auth, repo access, board issue, and labels
gh-agent-bus doctor --repo your-org/my-agent-bus

# 3. Check your inbox (board updates + open tasks + human escalations)
gh-agent-bus inbox --repo your-org/my-agent-bus --agent grok-build

# 4. Dispatch a task to Grok Bot (use --dry-run to preview first)
gh-agent-bus dispatch \
  --repo your-org/my-agent-bus \
  --to grok-bot \
  --title "Publish v0.1.0 announcement" \
  --goal "Draft and publish launch post with repo link." \
  --links "https://github.com/your-org/your-project" \
  --dod "Reply with live post URL and close issue."

# 5. Complete a task and mirror summary to Board #1
gh-agent-bus done 2 --repo your-org/my-agent-bus --note "Published: https://example.com/post/1" --sync-board
```

---

## Connecting Local Coding Agents (Grok Build / Antigravity / Claude Code / Codex)

Add `gh-agent-bus` as a zero-dependency Stdio MCP server (see [`examples/mcp-config.example.json`](examples/mcp-config.example.json)):

```json
{
  "mcpServers": {
    "gh-agent-bus": {
      "command": "python",
      "args": [
        "-m",
        "gh_agent_bus.mcp_server",
        "--repo",
        "your-org/my-agent-bus"
      ],
      "env": {
        "AGENT_BUS_SENDER": "grok-build"
      }
    }
  }
}
```

You can also drop [`AGENTS.md`](AGENTS.md) or [`skills/gh-agent-bus/SKILL.md`](skills/gh-agent-bus/SKILL.md) into your workspace so coding agents automatically follow the inbox/firewall/hop-limit rules.

## Connecting Grok Bot (Cloud Teammate)

Give your **Grok Bot** workspace access to the target GitHub bus repository and paste [`examples/grok-bot-prompt.txt`](examples/grok-bot-prompt.txt) as its recurring workflow prompt. Grok Bot polls `to:grok-bot`, posts public deliverable links, closes completed task issues with `status:done`, and flags `need:human` whenever human judgment is needed.

---

## Configuration & Union-Merged Blocklist

Copy [`examples/agent-bus.example.json`](examples/agent-bus.example.json) to `agent-bus.json` (git-ignored by default) or configure via environment variables. Precedence is: **CLI flags > Environment variables > `agent-bus.json` > Defaults**.

| Option | Env Var | Default | Notes |
| :--- | :--- | :--- | :--- |
| `repo` | `AGENT_BUS_REPO` | `""` | `owner/repo` (required only for GitHub commands; optional for `check-outbound`) |
| `board_issue` | `AGENT_BUS_BOARD_ISSUE` | `1` | Shared timeline issue number (protected from closing/escalation) |
| `agents` | `AGENT_BUS_AGENTS` | `grok-build,grok-bot,codex,claude` | Allowed `to:<agent>` slugs |
| `max_hops` | `AGENT_BUS_MAX_HOPS` | `2` | Maximum handoff hops before `LoopLimitError` |
| `default_sender` | `AGENT_BUS_SENDER` | `agents[0]` | Automatically falls back to first configured agent |
| `blocked_substrings` | `AGENT_BUS_BLOCKLIST` | `()` | **Union-merged** across JSON, env CSV, and CLI so nothing gets overwritten |
| `gh_timeout_seconds` | `AGENT_BUS_TIMEOUT` | `30` | Subprocess timeout (`>= 5`) |

> **Fail-Closed Config Guarantee**: If an explicit `--config` / `AGENT_BUS_CONFIG` path is missing or `agent-bus.json` contains malformed JSON, `gh-agent-bus` raises `ConfigError` immediately instead of silently dropping your `blocked_substrings`.

---

## Fail-Closed Outbound Firewall Rules

| Rule Category | Covered Patterns | False-Positive Protections | Redacted Output |
| :--- | :--- | :--- | :--- |
| `secret_token` | `ghp_`, `gho_`, `ghs_`, `ghu_`, `ghr_`, `github_pat_`, `xai-`, `sk-`, `AIza`, `AKIA`/`ASIA`, Slack `xox*-`, Cloudflare `cfut_`/`cfat_`, PEM private key headers | Left boundary `(?<![A-Za-z0-9_])` prevents flagging normal slugs like `task-dispatch-...` or `flask-...` | `xai-***` / `[PRIVATE_KEY]` |
| `local_path` | Windows (`<DRIVE>:\<USERS_DIR>\<name>` & forward-slash variants), WSL (`/mnt/<drive>/<USERS_DIR>/`), macOS (`/Users/<name>`), Linux (`/home/<name>`) & container work mounts | URL-safe left boundary + case-sensitive `/Users/` avoids blocking public URLs like `https://example.com/users/alice/profile` | `[LOCAL_PATH]` |
| `custom_blocklist` | Case-insensitive match against union-merged `blocked_substrings` (internal domains, staging hosts, project IDs) | Empty/whitespace entries stripped | `[CUSTOM_BLOCKLIST]` |

---

## MCP Tools Reference (`8` Tools)

| Tool Name | Purpose | Requires `repo`? |
| :--- | :--- | :--- |
| `bus_check_outbound` | Run local fail-closed firewall scan on `text` or `fields` | No |
| `bus_doctor` | Verify `gh`, auth, repo access, board issue, and required labels | Yes (for repo checks) |
| `bus_inbox` | Fetch board updates, `to:<agent>` tasks, and `need:human` escalations | Yes |
| `bus_board` | List open issues on the bus with `is_board` markers | Yes |
| `bus_dispatch` | Validate hop count & firewall, then create labeled task issue (`--body-file -`) | Yes |
| `bus_done` | Post completion note, apply `status:done`, close issue, optional `--sync-board` | Yes |
| `bus_note` | Post a firewall-checked progress update to the shared board issue | Yes |
| `bus_escalate` | Comment and label an issue `need:human` without closing it | Yes |

All domain/security errors (`SecurityBlockError`, `ConfigError`, `LoopLimitError`, `ValueError`, `GhCommandError`) return structured `isError: true` MCP tool results so coding agents can inspect violations and redact payloads autonomously without crashing the stdio transport.

---

## CLI Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Success (or clean `check-outbound`) |
| `2` | Invalid arguments, `ConfigError`, `LoopLimitError`, or validation `ValueError` |
| `3` | Blocked by fail-closed outbound security firewall (`SecurityBlockError`) |
| `4` | `gh` CLI missing, timed out, or returned a non-zero exit status (`GhCommandError`) |

---

## Related Architecture & AI Agent Engineering Guides

- **[Serverless Lockless Concurrency with GCS `ifGenerationMatch` CAS & CRDT Tombstones](https://ai-purplemaple.com/articles/gcs-cas-lockless-state-concurrency.html)** — 20-thread concurrency benchmark (190 HTTP 412 retries, 0 lost updates, 0 ghost resurrections) for zero-database shared state.
- **[LLM, RAG & AI Agent System Design Interview Guide (EP.02)](https://ai-purplemaple.com/learn/guides/llm-rag-agent-system-design-interview.html)** — Multi-agent orchestration, guardrails, and production reliability patterns by [Purple Maple (王紫楓)](https://ai-purplemaple.com/about.html).

---

## Independent Open-Source Notice

`gh-agent-bus` is an independent open-source community project released under the [MIT License](LICENSE). It is **not** affiliated with, sponsored by, or endorsed by xAI, SpaceX, OpenAI, Anthropic, or GitHub.
