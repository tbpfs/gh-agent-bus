"""Fail-closed outbound security firewall for multi-agent GitHub Issues workflows."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Sequence

_PEM_HEADER_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE " + r"KEY-----"
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "secret_token",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:"
            r"gh[pousr]_[A-Za-z0-9]{20,}"
            r"|github_pat_[A-Za-z0-9_]{20,}"
            r"|xai-[A-Za-z0-9]{20,}"
            r"|sk-[A-Za-z0-9_-]{20,}"
            r"|AIza[0-9A-Za-z_-]{20,}"
            r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
            r"|xox[baprs]-[A-Za-z0-9-]{10,}"
            r"|cf(?:ut|at)_[A-Za-z0-9_]{20,}"
            r")"
        ),
    ),
    ("secret_token", _PEM_HEADER_RE),
)

_LOCAL_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Windows drive user directories (both backslashes and forward slashes)
    re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]+Users[\\/]+", re.IGNORECASE),
    # WSL mounted Windows user directories
    re.compile(r"(?<![A-Za-z0-9._:/-])/mnt/[a-z]/Users/", re.IGNORECASE),
    # macOS home directories (case-sensitive to avoid blocking https://.../users/...)
    re.compile(r"(?<![A-Za-z0-9._:/-])/Users/[A-Za-z0-9._-]+/"),
    # Linux home directories & common container mounts (URL-safe left boundary)
    re.compile(
        r"(?<![A-Za-z0-9._:/-])/(?:home/[A-Za-z0-9._-]+|work"
        + r"space|shared/"
        + r"user)/"
    ),
)


@dataclass(frozen=True)
class FirewallViolation:
    """Single redacted outbound policy violation."""

    field: str
    rule: str
    redacted_match: str


class SecurityBlockError(RuntimeError):
    """Raised when outbound content violates the fail-closed firewall."""

    def __init__(self, violations: Sequence[FirewallViolation]) -> None:
        self.violations: tuple[FirewallViolation, ...] = tuple(violations)
        summary = "; ".join(
            f"{v.field} [{v.rule}: {v.redacted_match}]" for v in self.violations
        )
        super().__init__(
            f"Outbound message blocked by fail-closed security firewall: {summary}"
        )


def _redact_secret(token: str, is_pem: bool = False) -> str:
    if is_pem:
        return "[PRIVATE_KEY]"
    prefix = token[:4] if len(token) >= 4 else token
    return f"{prefix}***"


def _clean_blocklist(blocked_substrings: Sequence[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in blocked_substrings:
        item = raw.strip()
        if not item:
            continue
        low = item.lower()
        if low not in seen:
            seen.add(low)
            cleaned.append(item)
    return cleaned


def scan_outbound_fields(
    fields: Sequence[tuple[str, str]],
    blocked_substrings: Sequence[str] = (),
) -> list[FirewallViolation]:
    """Scan labeled outbound text fields without mutating or leaking raw secrets."""
    violations: list[FirewallViolation] = []
    clean_blocklist = _clean_blocklist(blocked_substrings)

    for label, text in fields:
        if not text:
            continue

        for rule, pattern in _SECRET_PATTERNS:
            is_pem = pattern is _PEM_HEADER_RE
            for match in pattern.finditer(text):
                violations.append(
                    FirewallViolation(
                        field=label,
                        rule=rule,
                        redacted_match=_redact_secret(match.group(0), is_pem=is_pem),
                    )
                )

        for path_re in _LOCAL_PATH_PATTERNS:
            if path_re.search(text):
                violations.append(
                    FirewallViolation(
                        field=label,
                        rule="local_path",
                        redacted_match="[LOCAL_PATH]",
                    )
                )
                break

        lowered = text.lower()
        for needle in clean_blocklist:
            if needle.lower() in lowered:
                violations.append(
                    FirewallViolation(
                        field=label,
                        rule="custom_blocklist",
                        redacted_match="[CUSTOM_BLOCKLIST]",
                    )
                )

    return violations


def guard_outbound_fields(
    fields: Sequence[tuple[str, str]],
    blocked_substrings: Sequence[str] = (),
) -> None:
    """Fail closed by raising SecurityBlockError if any violation is detected."""
    violations = scan_outbound_fields(fields, blocked_substrings=blocked_substrings)
    if violations:
        raise SecurityBlockError(violations)


def redact_text(text: str, blocked_substrings: Sequence[str] = ()) -> str:
    """Redact secrets, local paths, and custom blocklist entries from diagnostic text."""
    if not text:
        return ""
    sanitized = text
    for needle in _clean_blocklist(blocked_substrings):
        sanitized = re.sub(
            re.escape(needle), "[CUSTOM_BLOCKLIST]", sanitized, flags=re.IGNORECASE
        )
    for _, pattern in _SECRET_PATTERNS:
        is_pem = pattern is _PEM_HEADER_RE
        sanitized = pattern.sub(
            lambda m, pem=is_pem: _redact_secret(m.group(0), is_pem=pem),
            sanitized,
        )
    for path_re in _LOCAL_PATH_PATTERNS:
        sanitized = path_re.sub("[LOCAL_PATH]", sanitized)
    return sanitized
