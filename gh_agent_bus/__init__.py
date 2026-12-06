"""gh-agent-bus: Zero-server GitHub Issues multi-agent task bus & fail-closed firewall."""

from __future__ import annotations

from .bus import AgentBus, LoopLimitError
from .config import BusConfig, ConfigError, load_config
from .firewall import (
    FirewallViolation,
    SecurityBlockError,
    guard_outbound_fields,
    redact_text,
    scan_outbound_fields,
)
from .runner import CommandResult, GhCommandError, GhRunner, SubprocessGhRunner

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AgentBus",
    "BusConfig",
    "CommandResult",
    "ConfigError",
    "FirewallViolation",
    "GhCommandError",
    "GhRunner",
    "LoopLimitError",
    "SecurityBlockError",
    "SubprocessGhRunner",
    "guard_outbound_fields",
    "load_config",
    "redact_text",
    "scan_outbound_fields",
]
