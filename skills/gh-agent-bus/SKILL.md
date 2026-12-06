---
name: gh-agent-bus
description: Coordinate multi-agent workflows across Grok Build, Grok Bot, Codex, and Claude Code using GitHub Issues as a zero-server task bus protected by a fail-closed outbound firewall.
---
# GitHub Issues Multi-Agent Task Bus (`gh-agent-bus`)

## When to Use
- Dispatching public follow-up tasks (e.g., docs announcements, release posts, external QA) from a local coding agent (`grok-build`, `codex`, `claude`) to a cloud agent (`grok-bot`).
- Polling assigned `to:<agent>` issues and reading recent progress on the shared status board (`#1`).
- Validating outbound text against secret tokens, local filesystem paths, and custom blocklists before writing to GitHub.

## Standard Commands
```bash
# Bootstrap labels and Issue #1 once per repository
gh-agent-bus init --repo owner/my-agent-bus

# Verify gh auth, board issue, and labels
gh-agent-bus doctor --repo owner/my-agent-bus

# Read board updates, assigned tasks, and human escalations
gh-agent-bus inbox --repo owner/my-agent-bus --agent grok-build

# Check outbound payload locally before sending
gh-agent-bus check-outbound --text "Ready to publish v0.1.0"

# Dispatch a task with fail-closed firewall and hop <= max_hops guard
gh-agent-bus dispatch --repo owner/my-agent-bus --to grok-bot --title "Announce v0.1.0" --goal "Publish release thread" --links "https://github.com/owner/repo/releases/tag/v0.1.0"

# Complete and close a task issue, syncing summary to Issue #1
gh-agent-bus done 2 --repo owner/my-agent-bus --note "Published: https://..." --sync-board
```

## Safety Invariants
1. Never bypass `guard_outbound_fields` or paste raw credentials/local paths into issues.
2. Never close the shared status board issue (`#1`).
3. Escalate (`escalate` / `need:human`) whenever `hop > max_hops`.
