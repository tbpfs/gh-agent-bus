"""Configuration loading and validation for gh-agent-bus."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

DEFAULT_AGENTS: tuple[str, ...] = ("grok-build", "grok-bot", "codex", "claude")
DEFAULT_BOARD_ISSUE = 1
DEFAULT_MAX_HOPS = 2
DEFAULT_GH_TIMEOUT_SECONDS = 30
DEFAULT_CONFIG_FILENAME = "agent-bus.json"

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_AGENT_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_ALLOWED_CONFIG_KEYS = frozenset(
    {
        "$schema",
        "repo",
        "board_issue",
        "agents",
        "max_hops",
        "default_sender",
        "blocked_substrings",
        "gh_timeout_seconds",
    }
)


class ConfigError(ValueError):
    """Raised when gh-agent-bus configuration is missing or invalid."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_int(value: Any, name: str, *, minimum: int) -> int:
    if not _is_strict_int(value) or value < minimum:
        raise ConfigError(f"'{name}' must be an integer >= {minimum}.")
    return int(value)


def _normalize_agents(raw_agents: Sequence[str]) -> tuple[str, ...]:
    if isinstance(raw_agents, (str, bytes)):
        raise ConfigError("'agents' must be a list of agent identifiers, not a string.")
    seen: list[str] = []
    for item in raw_agents:
        if not isinstance(item, str):
            raise ConfigError("Each entry in 'agents' must be a string.")
        slug = item.strip().lower()
        if not slug:
            continue
        if not _AGENT_SLUG_RE.match(slug):
            raise ConfigError(
                f"Invalid agent slug '{slug}': must be lowercase alphanumeric/hyphen/underscore (1-32 chars)."
            )
        if slug not in seen:
            seen.append(slug)
    if not seen:
        raise ConfigError("'agents' must contain at least one valid agent identifier.")
    return tuple(seen)


def _normalize_blocklist(raw_items: Sequence[str]) -> tuple[str, ...]:
    if isinstance(raw_items, (str, bytes)):
        raise ConfigError("'blocked_substrings' must be a sequence of strings.")
    seen: list[str] = []
    seen_lower: set[str] = set()
    for item in raw_items:
        if not isinstance(item, str):
            raise ConfigError("Each entry in 'blocked_substrings' must be a string.")
        cleaned = item.strip()
        if not cleaned:
            continue
        low = cleaned.lower()
        if low not in seen_lower:
            seen_lower.add(low)
            seen.append(cleaned)
    return tuple(seen)


def _parse_csv(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def _parse_env_int(raw: str, name: str) -> int:
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"Environment variable '{name}' must be an integer.") from exc


@dataclass(frozen=True)
class BusConfig:
    """Immutable runtime configuration for AgentBus and MCP/CLI entrypoints."""

    repo: str = ""
    board_issue: int = DEFAULT_BOARD_ISSUE
    agents: tuple[str, ...] = DEFAULT_AGENTS
    max_hops: int = DEFAULT_MAX_HOPS
    default_sender: str = ""
    blocked_substrings: tuple[str, ...] = ()
    gh_timeout_seconds: int = DEFAULT_GH_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        if not isinstance(self.repo, str):
            raise ConfigError("'repo' must be a string.")
        clean_repo = self.repo.strip()
        if clean_repo and not _REPO_RE.match(clean_repo):
            raise ConfigError(
                f"Invalid 'repo' value '{clean_repo}': expected 'owner/repository' format."
            )
        object.__setattr__(self, "repo", clean_repo)

        valid_board = _validate_int(self.board_issue, "board_issue", minimum=1)
        object.__setattr__(self, "board_issue", valid_board)

        valid_hops = _validate_int(self.max_hops, "max_hops", minimum=1)
        object.__setattr__(self, "max_hops", valid_hops)

        valid_timeout = _validate_int(
            self.gh_timeout_seconds, "gh_timeout_seconds", minimum=5
        )
        object.__setattr__(self, "gh_timeout_seconds", valid_timeout)

        norm_agents = _normalize_agents(self.agents)
        object.__setattr__(self, "agents", norm_agents)

        if not isinstance(self.default_sender, str):
            raise ConfigError("'default_sender' must be a string.")
        clean_sender = self.default_sender.strip().lower()
        if not clean_sender:
            clean_sender = norm_agents[0]
        elif not _AGENT_SLUG_RE.match(clean_sender):
            raise ConfigError(
                f"Invalid 'default_sender' slug '{clean_sender}': must match [a-z0-9][a-z0-9_-]{{0,31}}."
            )
        object.__setattr__(self, "default_sender", clean_sender)

        norm_blocklist = _normalize_blocklist(self.blocked_substrings)
        object.__setattr__(self, "blocked_substrings", norm_blocklist)

    def require_repo(self) -> str:
        """Return configured owner/repo or fail closed if unset."""
        if not self.repo:
            raise ConfigError(
                "Missing GitHub repository. Pass --repo owner/name, set AGENT_BUS_REPO, "
                "or configure 'repo' in agent-bus.json."
            )
        return self.repo


def _load_json_config_file(path: Path) -> dict[str, Any]:
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Failed to read config file '{path}': {exc}") from exc
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in config file '{path}': {exc}") from exc
    if not isinstance(parsed, dict):
        raise ConfigError(f"Config file '{path}' must contain a JSON object.")
    unknown_keys = sorted(set(parsed.keys()) - _ALLOWED_CONFIG_KEYS)
    if unknown_keys:
        raise ConfigError(
            f"Unknown key(s) in config file '{path}': {', '.join(unknown_keys)}"
        )
    return parsed


def load_config(
    config_path: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
    repo: str | None = None,
    board_issue: int | None = None,
    agents: Sequence[str] | None = None,
    max_hops: int | None = None,
    default_sender: str | None = None,
    blocked_substrings: Sequence[str] | None = None,
    gh_timeout_seconds: int | None = None,
    require_repo: bool = False,
) -> BusConfig:
    """Load configuration with precedence: CLI flags > env vars > JSON file > defaults.

    `blocked_substrings` is union-merged across JSON config, AGENT_BUS_BLOCKLIST, and CLI
    overrides so environment settings cannot accidentally erase file-level blocklists.
    """
    env_map = os.environ if env is None else env
    file_data: dict[str, Any] = {}

    env_cfg = env_map.get("AGENT_BUS_CONFIG", "").strip()
    if config_path is not None:
        cfg_file = Path(config_path)
        if not cfg_file.is_file():
            raise ConfigError(f"Config file not found: {cfg_file}")
        file_data = _load_json_config_file(cfg_file)
    elif env_cfg:
        cfg_file = Path(env_cfg)
        if not cfg_file.is_file():
            raise ConfigError(f"AGENT_BUS_CONFIG file not found: {cfg_file}")
        file_data = _load_json_config_file(cfg_file)
    else:
        default_file = Path(DEFAULT_CONFIG_FILENAME)
        if default_file.exists():
            if not default_file.is_file():
                raise ConfigError(f"'{default_file}' exists but is not a regular file.")
            file_data = _load_json_config_file(default_file)

    resolved_repo = file_data.get("repo", "")
    if not isinstance(resolved_repo, str):
        raise ConfigError("'repo' in config file must be a string.")
    if env_map.get("AGENT_BUS_REPO", "").strip():
        resolved_repo = env_map["AGENT_BUS_REPO"].strip()
    if repo is not None:
        resolved_repo = repo

    resolved_board = file_data.get("board_issue", DEFAULT_BOARD_ISSUE)
    if env_map.get("AGENT_BUS_BOARD_ISSUE", "").strip():
        resolved_board = _parse_env_int(
            env_map["AGENT_BUS_BOARD_ISSUE"], "AGENT_BUS_BOARD_ISSUE"
        )
    if board_issue is not None:
        resolved_board = board_issue

    resolved_agents: Sequence[str] = file_data.get("agents", DEFAULT_AGENTS)
    if env_map.get("AGENT_BUS_AGENTS", "").strip():
        resolved_agents = _parse_csv(env_map["AGENT_BUS_AGENTS"])
    if agents is not None:
        resolved_agents = agents

    resolved_hops = file_data.get("max_hops", DEFAULT_MAX_HOPS)
    if env_map.get("AGENT_BUS_MAX_HOPS", "").strip():
        resolved_hops = _parse_env_int(env_map["AGENT_BUS_MAX_HOPS"], "AGENT_BUS_MAX_HOPS")
    if max_hops is not None:
        resolved_hops = max_hops

    resolved_sender = file_data.get("default_sender", "")
    if not isinstance(resolved_sender, str):
        raise ConfigError("'default_sender' in config file must be a string.")
    if env_map.get("AGENT_BUS_SENDER", "").strip():
        resolved_sender = env_map["AGENT_BUS_SENDER"].strip()
    if default_sender is not None:
        resolved_sender = default_sender

    resolved_timeout = file_data.get("gh_timeout_seconds", DEFAULT_GH_TIMEOUT_SECONDS)
    if env_map.get("AGENT_BUS_TIMEOUT", "").strip():
        resolved_timeout = _parse_env_int(
            env_map["AGENT_BUS_TIMEOUT"], "AGENT_BUS_TIMEOUT"
        )
    if gh_timeout_seconds is not None:
        resolved_timeout = gh_timeout_seconds

    merged_blocklist: list[str] = []
    file_blocklist = file_data.get("blocked_substrings", ())
    merged_blocklist.extend(_normalize_blocklist(file_blocklist))
    if env_map.get("AGENT_BUS_BLOCKLIST", "").strip():
        merged_blocklist.extend(_parse_csv(env_map["AGENT_BUS_BLOCKLIST"]))
    if blocked_substrings is not None:
        merged_blocklist.extend(_normalize_blocklist(blocked_substrings))

    cfg = BusConfig(
        repo=resolved_repo,
        board_issue=resolved_board,
        agents=tuple(resolved_agents),
        max_hops=resolved_hops,
        default_sender=resolved_sender,
        blocked_substrings=tuple(merged_blocklist),
        gh_timeout_seconds=resolved_timeout,
    )
    if require_repo:
        cfg.require_repo()
    return cfg
