"""Offline unit tests for the fail-closed outbound security firewall."""

from __future__ import annotations

import unittest

from gh_agent_bus.firewall import (
    SecurityBlockError,
    guard_outbound_fields,
    redact_text,
    scan_outbound_fields,
)


def _join(*parts: str) -> str:
    return "".join(parts)


class FirewallTests(unittest.TestCase):
    def test_blocks_all_secret_families_without_echoing_raw_secret(self) -> None:
        samples = [
            _join("ghp", "_", "A" * 24),
            _join("gho", "_", "B" * 24),
            _join("ghs", "_", "C" * 24),
            _join("ghu", "_", "D" * 24),
            _join("ghr", "_", "E" * 24),
            _join("github", "_pat_", "F" * 24),
            _join("xai", "-", "G" * 24),
            _join("sk", "-", "H" * 24),
            _join("AI", "za", "J" * 24),
            _join("AK", "IA", "1234567890ABCDEF"),
            _join("AS", "IA", "1234567890ABCDEF"),
            _join("xoxb", "-", "1234567890-abcdef"),
            _join("cfut", "_", "K" * 24),
            _join("cfat", "_", "L" * 24),
            _join("-----BEGIN ", "RSA ", "PRIVATE ", "KEY-----"),
        ]
        for token in samples:
            with self.subTest(prefix=token[:6]):
                with self.assertRaises(SecurityBlockError) as ctx:
                    guard_outbound_fields([("goal", f"Secret is {token}")])
                self.assertNotIn(token, str(ctx.exception))
                self.assertEqual(ctx.exception.violations[0].rule, "secret_token")

    def test_does_not_false_positive_on_sk_hyphen_slugs(self) -> None:
        benign_text = (
            "Implement task-dispatch-validation-pipeline, "
            "flask-authentication-middleware, disk-usage-monitoring-service, "
            "and mask-sensitive-fields-helper for v0.1.0."
        )
        violations = scan_outbound_fields([("goal", benign_text), ("title", benign_text)])
        self.assertEqual(violations, [])

    def test_blocks_local_paths_across_platforms(self) -> None:
        paths = [
            _join("C:", "\\Users\\", "demo\\repo"),
            _join("C:", "/Users/", "demo/repo"),
            _join("/mnt/", "c/Users/", "demo/repo"),
            _join("/Users/", "alice/", "dev/app"),
            _join("/home/", "bob/", "projects/bus"),
            _join("/work", "space/", "agent/code"),
            _join("/shared/", "user/", "config.json"),
        ]
        for path in paths:
            with self.subTest(path=path):
                violations = scan_outbound_fields([("links", f"Inspect {path}")])
                self.assertTrue(violations, f"Expected violation for {path}")
                self.assertEqual(violations[0].rule, "local_path")
                self.assertEqual(violations[0].redacted_match, "[LOCAL_PATH]")

    def test_does_not_false_positive_on_public_urls(self) -> None:
        urls = (
            "https://example.com/users/alice/profile "
            "https://example.com/Users/alice/profile "
            "https://docs.example.com/" + "work" + "space/setup "
            "https://site.com/home/dashboard/"
        )
        violations = scan_outbound_fields([("links", urls), ("goal", urls)])
        self.assertEqual(violations, [])

    def test_custom_blocklist_redacts_without_leaking_needle(self) -> None:
        secret_host = _join("staging-internal", ".corp.example")
        with self.assertRaises(SecurityBlockError) as ctx:
            guard_outbound_fields(
                [("goal", f"Check https://{secret_host.upper()}/health")],
                blocked_substrings=(secret_host,),
            )
        err_msg = str(ctx.exception)
        self.assertNotIn(secret_host, err_msg.lower())
        self.assertEqual(ctx.exception.violations[0].rule, "custom_blocklist")
        self.assertEqual(ctx.exception.violations[0].redacted_match, "[CUSTOM_BLOCKLIST]")

    def test_redact_text_sanitizes_stderr_payloads(self) -> None:
        fake_key = _join("ghs", "_", "Z" * 24)
        fake_path = _join("/home/", "runner/", "work/repo")
        internal = _join("private-cluster", ".internal")
        raw = f"error calling {internal} with {fake_key} at {fake_path}"
        cleaned = redact_text(raw, blocked_substrings=(internal,))
        self.assertNotIn(fake_key, cleaned)
        self.assertNotIn(fake_path, cleaned)
        self.assertNotIn(internal, cleaned)
        self.assertIn("ghs_***", cleaned)
        self.assertIn("[LOCAL_PATH]", cleaned)
        self.assertIn("[CUSTOM_BLOCKLIST]", cleaned)


if __name__ == "__main__":
    unittest.main()
