"""TDD unit tests for J0 prerequisites (L1-1 agy hardening & L1-5 redact_snippet broadening)."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from sec_audit.llm_runner import build_agy_readonly_settings
from sec_audit.normalize import redact_snippet


def _agy_rule_matches_command(rule: str, cmd: str) -> bool:
    """Simulate Antigravity CLI command(...) rule evaluation (prefix or full-line regex)."""
    if not rule.startswith("command(") or not rule.endswith(")"):
        return False
    inner = rule[len("command(") : -1]
    if inner == "*":
        return True
    if inner.startswith("regex:"):
        pattern = inner[len("regex:") :]
        return re.fullmatch(pattern, cmd) is not None
    # Prefix match on token boundary
    return cmd == inner or cmd.startswith(inner + " ")


def _is_agy_command_allowed(settings_json: str, cmd: str) -> bool:
    """Evaluate Deny > Ask > Allow semantics for an agy command string."""
    perms = json.loads(settings_json)["permissions"]
    for deny_rule in perms.get("deny", []):
        if _agy_rule_matches_command(deny_rule, cmd):
            return False
    for allow_rule in perms.get("allow", []):
        if _agy_rule_matches_command(allow_rule, cmd):
            return True
    return False


class TestL11AgyAllowlistHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.out = self.repo / ".audit-report"
        self.repo.mkdir()
        self.out.mkdir()
        self.settings = build_agy_readonly_settings(self.repo, self.out)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_dangerous_bypasses_are_denied(self) -> None:
        blocked_commands = [
            "find . -delete",
            "find . -name '*.py' -exec cat {} ;",
            "find . -fprint /tmp/out.txt",
            "find . -fprintf /tmp/out.txt '%p'",
            "rg --pre sh secret .",
            "rg --pre=sh secret .",
            "rg --pre-glob '*.txt' foo .",
            "git log --output=/tmp/pwn.txt",
            "git show --output /tmp/pwn.txt HEAD:app.py",
            "git -c core.pager=id log",
            "cat .env",
            "cat config/.env.production",
            "head -n 20 .env",
            "tail .env",
            "rg API_KEY .env",
            "grep -rn SECRET .env.local",
            "rg BEGIN certs/server.pem",
            "grep password terraform.tfstate",
            "rg token .npmrc",
            "rg foo src/ > /tmp/leak.txt",
            "rg $(id) src/",
            "rg -uuu -i password .",
            "rg --unrestricted secret .",
            "rg --no-ignore token .",
            "git log -n 10 --oneline",
            "git log -p --all",
            "git show HEAD:.env",
            "git show HEAD:src/app.py",
        ]
        for cmd in blocked_commands:
            with self.subTest(cmd=cmd):
                self.assertFalse(
                    _is_agy_command_allowed(self.settings, cmd),
                    f"Commande dangereuse autorisée à tort par agy : {cmd!r}",
                )

    def test_safe_readonly_inspection_commands_remain_allowed(self) -> None:
        allowed_commands = [
            "rg -n verify=False src/",
            "rg -c TODO src/",
            "rg -o CWE-[0-9]+ src/",
            "rg --files src/",
            "grep -rn sanitize app/",
            "ls -la src/",
            "wc -l src/app.py",
            "git ls-files",
        ]
        for cmd in allowed_commands:
            with self.subTest(cmd=cmd):
                self.assertTrue(
                    _is_agy_command_allowed(self.settings, cmd),
                    f"Commande lecture seule légitime bloquée à tort : {cmd!r}",
                )


class TestL15RedactSnippetBroadening(unittest.TestCase):
    def test_broadened_secret_patterns_are_redacted(self) -> None:
        cases = [
            ("DB_PASSWORD = 'Pr0d-DB-p4ss!'", "Pr0d-DB-p4ss!"),
            ('dbPassword = "MySecretValue99"', "MySecretValue99"),
            ('{"dbPassword": "JsonSecretValue!"}', "JsonSecretValue!"),
            ('{"api_key": "k_live_987654321"}', "k_live_987654321"),
            ('{"clientSecret": "shhh_secret_val"}', "shhh_secret_val"),
            ("Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaa.bbb", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
            ("Authorization: Basic dXNlcjpzZWNyZXRwYXNz", "dXNlcjpzZWNyZXRwYXNz"),
            ("DB_PASSWORD=Pr0dUnquotedPass123!", "Pr0dUnquotedPass123!"),
            ("export API_TOKEN=tok_unquoted_998877", "tok_unquoted_998877"),
            ("JWT_SECRET=unquoted_jwt_key_42", "unquoted_jwt_key_42"),
        ]
        for raw, secret_sub in cases:
            with self.subTest(raw=raw):
                out = redact_snippet(raw)
                self.assertNotIn(secret_sub, out)
                self.assertIn("[REDACTED]", out)

    def test_safe_code_expressions_are_not_redacted(self) -> None:
        safe_lines = [
            'password = get_env("DB_PASSWORD")',
            'dbPassword = os.environ["DB_PASSWORD"]',
            "DB_PASSWORD=${DB_PASSWORD}",
            "password = None",
            "api_key = config.api_key",
            'headers = {"Authorization": f"Bearer {token}"}',
        ]
        for line in safe_lines:
            with self.subTest(line=line):
                self.assertEqual(redact_snippet(line), line)


if __name__ == "__main__":
    unittest.main()
