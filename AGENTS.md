# Multi-Agent Workspace Instructions (`gh-agent-bus`)

This workspace coordinates local coding agents (`grok-build`, `codex`, `claude`) with cloud teammates (`grok-bot`) over GitHub Issues via `gh-agent-bus`.

## Rules for Coding Agents
1. **Check before dispatching**: Always run `bus_inbox` (or `gh-agent-bus inbox`) at session start.
2. **Fail-closed outbound safety**: Never pass secrets, API keys, local filesystem paths, or internal hostnames into `dispatch`, `done`, `note`, or `escalate`. Use `bus_check_outbound` first when unsure.
3. **Hop limit**: Respect `max_hops` (default `2`). If a task bounces back beyond `max_hops`, call `bus_escalate` (`need:human`) instead of looping.
4. **Protect Issue #1**: Never close the shared board issue (`#1`).
5. **Use `--dry-run` first** when validating automated task templates.
