"""GitHub CLI (gh) subprocess runner abstraction with timeout and redaction."""

from __future__ import annotations

from dataclasses import dataclass
import subprocess
from typing import Protocol, Sequence

from .firewall import redact_text


@dataclass(frozen=True)
class CommandResult:
    """Captured result from executing a gh CLI command."""

    returncode: int
    stdout: str
    stderr: str


class GhCommandError(RuntimeError):
    """Raised when gh CLI execution fails, times out, or is missing."""


class GhRunner(Protocol):
    """Dependency-injection protocol for executing gh commands."""

    def run(
        self,
        args: Sequence[str],
        *,
        input: str | None = None,
        check: bool = True,
    ) -> CommandResult:
        """Execute a gh CLI subcommand with optional stdin body."""
        ...


class SubprocessGhRunner:
    """Real subprocess runner invoking the GitHub CLI (`gh`) safely."""

    def __init__(
        self,
        timeout_seconds: int = 30,
        blocked_substrings: Sequence[str] = (),
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.blocked_substrings = tuple(blocked_substrings)

    def run(
        self,
        args: Sequence[str],
        *,
        input: str | None = None,
        check: bool = True,
    ) -> CommandResult:
        cmd = ["gh", *args]
        try:
            proc = subprocess.run(
                cmd,
                input=input,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
            )
        except FileNotFoundError as exc:
            raise GhCommandError(
                "GitHub CLI ('gh') is not installed or not found on PATH."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            cmd_head = " ".join(args[:3])
            raise GhCommandError(
                f"gh command timed out after {self.timeout_seconds}s: gh {cmd_head}"
            ) from exc

        result = CommandResult(
            returncode=proc.returncode,
            stdout=(proc.stdout or "").strip(),
            stderr=(proc.stderr or "").strip(),
        )
        if check and result.returncode != 0:
            raw_detail = result.stderr or result.stdout or "no diagnostic output"
            safe_detail = redact_text(raw_detail, self.blocked_substrings)
            raise GhCommandError(
                f"gh command failed (exit {result.returncode}): {safe_detail}"
            )
        return result
