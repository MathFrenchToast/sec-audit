"""Tests TDD pour le Lot 1 (P0-1 à P0-8) issus de la revue sec-audit."""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from sec_audit.issue_db import (
    _is_expired,
    apply_triage_to_db,
    is_core_security_path,
    list_issues,
    main as issue_db_main,
    parse_triage_markdown,
    sync_findings_to_db,
)
from sec_audit.llm_runner import _resolve_resume_action, invoke_llm_phase, load_metrics
from sec_audit.normalize import build_compact_report, redact_snippet
from sec_audit.render_report import render_reports


class TestP07AgyDeadlockAndTimeout(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.out = self.repo / ".audit-report"
        self.fake_bin = self.root / "bin"
        self.repo.mkdir()
        self.out.mkdir()
        self.fake_bin.mkdir()
        self.skill = self.root / "skill.md"
        self.skill.write_text("# Test skill\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _install_fake_agy(self, script_body: str) -> None:
        agy_path = self.fake_bin / "agy"
        agy_path.write_text("#!/usr/bin/env python3\n" + script_body, encoding="utf-8")
        agy_path.chmod(agy_path.stat().st_mode | stat.S_IEXEC)

    def test_agy_large_stderr_does_not_deadlock(self) -> None:
        self._install_fake_agy(
            "import sys, json\n"
            "sys.stderr.write('W' * 200_000)\n"
            "sys.stderr.flush()\n"
            "print(json.dumps({'event': 'result', 'result': {'status': 'SUCCESS', 'response': '# report', 'usage': {}}}))\n"
        )
        out_file = self.out / "TRIAGE.md"
        t0 = time.monotonic()
        with (
            mock.patch.dict(os.environ, {"PATH": f"{self.fake_bin}:{os.environ.get('PATH', '')}"}),
            mock.patch("sys.stderr"),
        ):
            invoke_llm_phase(
                phase="triage",
                skill_path=self.skill,
                output_file=out_file,
                target_repo=self.repo,
                out_dir=self.out,
                provider="agy",
                llm_cmd=None,
                model=None,
                effort=None,
                timeout_str="5s",
            )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.0)
        self.assertIn("# report", out_file.read_text(encoding="utf-8"))

    def test_agy_streaming_timeout_triggers_and_marks_interrupted(self) -> None:
        self._install_fake_agy(
            "import time, sys, json\n"
            "print(json.dumps({'event': 'init', 'conversation_id': 'conv-hang'}), flush=True)\n"
            "time.sleep(60)\n"
        )
        out_file = self.out / "LOGIC_AUDIT.md"
        t0 = time.monotonic()
        with mock.patch.dict(os.environ, {"PATH": f"{self.fake_bin}:{os.environ.get('PATH', '')}"}):
            with self.assertRaises(RuntimeError):
                invoke_llm_phase(
                    phase="logic",
                    skill_path=self.skill,
                    output_file=out_file,
                    target_repo=self.repo,
                    out_dir=self.out,
                    provider="agy",
                    llm_cmd=None,
                    model=None,
                    effort=None,
                    timeout_str="2s",
                )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 5.0)
        metrics = load_metrics(self.out)
        self.assertEqual(metrics["phases"]["logic"]["status"], "INTERRUPTED")
        self.assertEqual(metrics["phases"]["logic"]["conversation_id"], "conv-hang")


class TestP01StaleTriageAndFingerprints(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.out = self.repo / ".audit-report"
        self.db = self.out / "sec-audit.db"
        self.repo.mkdir()
        self.out.mkdir()
        (self.repo / "a.py").write_text("import sqlite3\ncur.execute(q)\n", encoding="utf-8")
        (self.repo / "b.js").write_text("el.innerHTML = esc(x);\n", encoding="utf-8")
        (self.repo / "c.py").write_text("pickle.loads(data)\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_compact(self, findings: list[dict]) -> None:
        compact = {
            "schema_version": "1.0",
            "project": "p0-1-demo",
            "generated_at": "2026-12-20T12:00:00Z",
            "summary": {
                "total_findings": len(findings),
                "suppressed_inline": 0,
                "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                "by_category": {},
                "by_scanner": {},
                "scanner_status": {"gitleaks": "ok", "trivy": "ok", "opengrep": "ok"},
            },
            "sbom": {"present": False, "components_count": 0, "vulnerabilities_count": 0, "licenses": {}},
            "findings": findings,
        }
        (self.out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")

    def test_stale_triage_after_renumbering_is_rejected(self) -> None:
        a = {"id": "F-001", "scanner": "opengrep", "category": "sast", "severity": "HIGH", "rule_id": "sqli", "file": "a.py", "line": 2, "message": "sqli", "cwe": ["CWE-89"], "snippet": "2: cur.execute(q)"}
        b = {"id": "F-002", "scanner": "opengrep", "category": "sast", "severity": "MEDIUM", "rule_id": "xss", "file": "b.js", "line": 1, "message": "xss", "cwe": ["CWE-79"], "snippet": "1: el.innerHTML = esc(x)"}
        self._write_compact([dict(a), dict(b)])
        sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-1-demo")

        by_rule_1 = {it["rule_id"]: it for it in list_issues(self.db)}
        fp_a = by_rule_1["sqli"]["fingerprint"]
        fp_b = by_rule_1["xss"]["fingerprint"]

        triage_run1 = (
            "<!-- sec-audit: run_id=1 compact_sha256=deadbeef phase=triage -->\n"
            "# Triage Run 1\n\n"
            "```json sec-audit-triage\n"
            + json.dumps(
                [
                    {"id": "F-001", "fingerprint": fp_a, "verdict": "VRAI_POSITIF", "action_required": True, "reason": "sqli réelle"},
                    {"id": "F-002", "fingerprint": fp_b, "verdict": "FAUX_POSITIF", "action_required": False, "reason": "échappé par esc()", "evidence": [{"file": "b.js", "line": 1}]},
                ]
            )
            + "\n```\n"
        )
        (self.out / "TRIAGE.md").write_text(triage_run1, encoding="utf-8")
        st1 = apply_triage_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-1-demo")
        self.assertEqual(st1["applied"], 2)

        # Run 2: new CRITICAL shifts F-NNN; TRIAGE.md is NOT regenerated (still run_id=1)
        c = {"id": "F-001", "scanner": "opengrep", "category": "sast", "severity": "CRITICAL", "rule_id": "deser", "file": "c.py", "line": 1, "message": "deser", "cwe": ["CWE-502"], "snippet": "1: pickle.loads(data)"}
        a2 = dict(a, id="F-002")
        b2 = dict(b, id="F-003")
        self._write_compact([c, a2, b2])
        sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-1-demo")

        st2 = apply_triage_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-1-demo")
        self.assertEqual(st2["applied"], 0)

        by_rule_2 = {it["rule_id"]: it for it in list_issues(self.db)}
        # sqli must NOT have been turned into FALSE_POSITIVE, deser must remain untriaged (None)
        self.assertEqual(by_rule_2["sqli"]["triage_status"], "LLM_TRUE_POSITIVE")
        self.assertIsNone(by_rule_2["deser"]["triage_status"])

        # render_report --final must also ignore stale TRIAGE.md from run 1
        md_path, html_path = render_reports(self.out, "p0-1-demo", is_final=True)
        self.assertIn("périmé", md_path.read_text(encoding="utf-8").lower())
        self.assertIn("périmé", html_path.read_text(encoding="utf-8").lower())

    def test_resume_does_not_skip_stale_triage_from_previous_run(self) -> None:
        triage_file = self.out / "TRIAGE.md"
        triage_file.write_text(
            "<!-- sec-audit: run_id=1 compact_sha256=aaaa phase=triage -->\n# Old triage\n",
            encoding="utf-8",
        )
        metrics = {"phases": {"triage": {"status": "SUCCESS", "provider": "agy"}}}
        # Current run is 2 -> must NOT skip!
        self.assertEqual(_resolve_resume_action("triage", triage_file, metrics, "agy", current_run_id=2), ("run", None))
        # Current run is 1 -> skip!
        self.assertEqual(_resolve_resume_action("triage", triage_file, metrics, "agy", current_run_id=1), ("skip", None))

    def test_range_expansion_disabled_in_json_and_capped_in_markdown(self) -> None:
        # JSON block: range must NOT be expanded
        json_md = '```json sec-audit-triage\n[{"id": "F-001..F-005", "verdict": "FAUX_POSITIF"}]\n```\n'
        self.assertEqual(parse_triage_markdown(json_md), {})

        # Markdown table: range > 10 ignored, range <= 10 accepted
        table_md = (
            "| ID | Statut | Justification |\n"
            "| --- | --- | --- |\n"
            "| F-012..F-140 | FAUX POSITIF | trop large |\n"
            "| F-001..F-003 | VRAI POSITIF | ok |\n"
        )
        parsed = parse_triage_markdown(table_md)
        self.assertNotIn("F-012", parsed)
        self.assertIn("F-001", parsed)
        self.assertIn("F-003", parsed)


class TestP08QuickFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.out = self.repo / ".audit-report"
        self.db = self.out / "sec-audit.db"
        self.repo.mkdir()
        self.out.mkdir()
        (self.repo / "app.py").write_text("cur.execute(q)\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_compact(self, findings: list[dict]) -> None:
        compact = {
            "schema_version": "1.0",
            "project": "p0-8-demo",
            "generated_at": "2026-12-20T12:00:00Z",
            "summary": {
                "total_findings": len(findings),
                "suppressed_inline": 0,
                "by_severity": {"CRITICAL": 0, "HIGH": len(findings), "MEDIUM": 0, "LOW": 0, "INFO": 0},
                "by_category": {},
                "by_scanner": {},
                "scanner_status": {"gitleaks": "ok", "trivy": "ok", "opengrep": "ok"},
            },
            "sbom": {"present": False, "components_count": 0, "vulnerabilities_count": 0, "licenses": {}},
            "findings": findings,
        }
        (self.out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")

    def test_needs_recheck_unblocks_to_open_after_reconfirmation(self) -> None:
        f = {"id": "F-001", "scanner": "opengrep", "category": "sast", "severity": "HIGH", "rule_id": "sqli", "file": "app.py", "line": 1, "message": "sqli", "cwe": ["CWE-89"], "snippet": "1: cur.execute(q)"}
        # Run 1 + triage VP
        self._write_compact([dict(f)])
        sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-8-demo")
        fp = list_issues(self.db)[0]["fingerprint"]
        (self.out / "TRIAGE.md").write_text(
            f"<!-- sec-audit: run_id=1 compact_sha256=aaa phase=triage -->\n```json sec-audit-triage\n"
            + json.dumps([{"id": "F-001", "fingerprint": fp, "verdict": "VRAI_POSITIF", "action_required": True, "reason": "vrai"}])
            + "\n```\n",
            encoding="utf-8",
        )
        apply_triage_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-8-demo")

        # Modify file -> Run 2 becomes NEEDS_RECHECK
        (self.repo / "app.py").write_text("# comment\ncur.execute(q)\n", encoding="utf-8")
        self._write_compact([dict(f, line=2, snippet="2: cur.execute(q)")])
        d2 = sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-8-demo")
        self.assertEqual(d2["needs_recheck"], 1)

        # Reconfirm VP in Run 2 -> must transition to OPEN!
        (self.out / "TRIAGE.md").write_text(
            f"<!-- sec-audit: run_id=2 compact_sha256=bbb phase=triage -->\n```json sec-audit-triage\n"
            + json.dumps([{"id": "F-001", "fingerprint": fp, "verdict": "VRAI_POSITIF", "action_required": True, "reason": "toujours vrai"}])
            + "\n```\n",
            encoding="utf-8",
        )
        apply_triage_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-8-demo")
        self.assertEqual(list_issues(self.db)[0]["status"], "OPEN")

        # 2 subsequent syncs without file change -> stay OPEN (not NEEDS_RECHECK)
        for _ in range(2):
            self._write_compact([dict(f, line=2, snippet="2: cur.execute(q)")])
            dn = sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-8-demo")
            self.assertEqual(dn["open"], 1)
            self.assertEqual(dn["needs_recheck"], 0)

    def test_core_security_path_tokenization(self) -> None:
        cases = [
            ("src/auth/login.ts", True),
            ("app/routes/users.py", True),
            ("src/middleware/jwt.ts", True),
            ("src/authService.ts", True),
            ("src/routes.py", True),
            ("src/author.py", False),
            ("src/guardian.py", False),
            ("lib/sessionStorage.ts", True),
        ]
        for path, expected in cases:
            with self.subTest(path=path):
                self.assertEqual(is_core_security_path(path), expected)

    def test_expires_strict_iso_validation_and_comparison(self) -> None:
        self.assertTrue(_is_expired("2020-01-01"))
        self.assertFalse(_is_expired("2099-12-31"))
        # Invalid date like '2026-2-1' must raise SystemExit(2) in CLI argparse
        with mock.patch("sys.stderr"), self.assertRaises(SystemExit) as ctx:
            issue_db_main(
                [
                    "set",
                    "--db",
                    str(self.db),
                    "--fingerprint",
                    "deadbeef",
                    "--status",
                    "ACCEPTED_RISK",
                    "--expires",
                    "2026-2-1",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)


class TestP05SecretSnippetRedaction(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.out = self.repo / ".audit-report"
        self.repo.mkdir()
        self.out.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_hardcoded_password_opengrep_rule_does_not_leak_to_compact(self) -> None:
        (self.repo / "settings.py").write_text(
            "import db\ndef connect(user, password='Pr0d-DB-p4ss!'):\n    return db.open(user, password)\n",
            encoding="utf-8",
        )
        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Opengrep",
                            "rules": [
                                {
                                    "id": "rules.community.python.lang.security.audit.hardcoded-password-default-argument",
                                    "properties": {"tags": ["CWE-798"]},
                                }
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "rules.community.python.lang.security.audit.hardcoded-password-default-argument",
                            "level": "warning",
                            "message": {"text": "Hardcoded default password"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "/src/settings.py"},
                                        "region": {"startLine": 2},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        (self.out / "opengrep.sarif").write_text(json.dumps(sarif), encoding="utf-8")
        compact = build_compact_report(self.out, "p0-5-demo", src_dir=self.repo)
        self.assertEqual(compact["findings"][0]["category"], "secret")
        self.assertNotIn("Pr0d-DB-p4ss!", json.dumps(compact))

    def test_redact_snippet_positive_and_negative_cases(self) -> None:
        # Positive: literal sensitive assignment
        r1 = redact_snippet("password = 'SuperSecretValue123'")
        self.assertNotIn("SuperSecretValue123", r1)
        self.assertIn("[REDACTED]", r1)

        # Positive: known AWS / GitHub / Slack / PEM patterns
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", redact_snippet("k = 'AKIAIOSFODNN7EXAMPLE'"))
        self.assertNotIn("ghp_a1B2c3D4e5F6g7H8i9J0k1L2", redact_snippet("t = 'ghp_a1B2c3D4e5F6g7H8i9J0k1L2'"))
        self.assertNotIn("xoxb-1234567890-abcdef", redact_snippet("s = 'xoxb-1234567890-abcdef'"))
        self.assertIn("[REDACTED]", redact_snippet("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAK"))

        # Positive: high-entropy literal >= 20 chars
        high_ent = "v = 'aB9$kL2#mN8@pQ5!rT7&wX4^zY1*'"
        self.assertNotIn("aB9$kL2#mN8@pQ5!rT7&wX4^zY1*", redact_snippet(high_ent))

        # Negative: dynamic lookup must NOT be redacted
        safe_line = 'password = get_env("DB_PASSWORD")'
        self.assertEqual(redact_snippet(safe_line), safe_line)


class TestP02FailClosedAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.out = self.repo / ".audit-report"
        self.repo.mkdir()
        self.out.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_evaluate_gate_table(self) -> None:
        from sec_audit.gate import evaluate_gate

        findings = [
            {
                "id": "F-001",
                "severity": "HIGH",
                "category": "sast",
                "rule_id": "sqli",
                "file": "app.py",
                "line": 10,
                "issue_status": "NEW",
                "triage_status": "UNTRIAGED",
            },
            {
                "id": "F-002",
                "severity": "MEDIUM",
                "category": "sast",
                "rule_id": "xss",
                "file": "ui.js",
                "line": 5,
                "issue_status": "OPEN",
                "triage_status": "LLM_TRUE_POSITIVE",
            },
            {
                "id": "F-003",
                "severity": "HIGH",
                "category": "sast",
                "rule_id": "cmdi",
                "file": "cli.py",
                "line": 8,
                "issue_status": "NEW",
                "triage_status": "LLM_FALSE_POSITIVE",
            },
            {
                "id": "F-004",
                "severity": "CRITICAL",
                "category": "sast",
                "rule_id": "deser",
                "file": "load.py",
                "line": 3,
                "issue_status": "FALSE_POSITIVE",
                "triage_status": "HUMAN_OVERRIDE",
            },
            {
                "id": "F-005",
                "severity": "CRITICAL",
                "category": "secret",
                "rule_id": "aws-key",
                "file": ".env",
                "line": 1,
                "issue_status": "OPEN",
                "triage_status": "UNTRIAGED",
            },
            {
                "id": "F-006",
                "severity": "CRITICAL",
                "category": "sast",
                "rule_id": "fixed-bug",
                "file": "old.py",
                "line": 1,
                "issue_status": "FIXED",
                "triage_status": "UNTRIAGED",
            },
        ]

        cases = [
            ("none", True, 0),
            ("", True, 0),
            # NEW HIGH matches F-001 and F-003 (LLM_FALSE_POSITIVE is NOT exempted)
            ("new:HIGH", False, 2),
            # Only HUMAN_OVERRIDE CRITICAL (F-004) and FIXED CRITICAL (F-006) are excluded; F-005 is OPEN not NEW
            ("new:CRITICAL", True, 0),
            # OPEN/active CRITICAL matches F-005 (secret)
            ("open:CRITICAL", False, 1),
            # secret:any matches F-005
            ("secret:any", False, 1),
            # Combined clauses
            ("new:HIGH,secret:any", False, 3),
            # open:MEDIUM matches F-001, F-002, F-003, F-005 (excludes F-004 human FP & F-006 FIXED)
            ("open:MEDIUM", False, 4),
        ]
        for spec, expected_pass, expected_reasons in cases:
            with self.subTest(spec=spec):
                passed, reasons = evaluate_gate(findings, spec)
                self.assertEqual(passed, expected_pass)
                self.assertEqual(len(reasons), expected_reasons)

        # Invalid spec raises ValueError
        for bad_spec in ("invalid", "new:EXTREME", "foo:HIGH", "secret:UNKNOWN"):
            with self.subTest(bad_spec=bad_spec), self.assertRaises(ValueError):
                evaluate_gate(findings, bad_spec)

    def test_normalize_manifest_error_partial_and_missing_fail_closed(self) -> None:
        from sec_audit.gate import main as gate_main

        # Trivy failed with exit_code=1; Opengrep exited 0 with parse warning; Gitleaks missing SARIF
        manifest = {
            "schema_version": "1.0",
            "project": "p0-2-demo",
            "generated_at": "2026-12-20T12:00:00Z",
            "trivy_severity": "HIGH,CRITICAL",
            "rules_ref": "abc1234",
            "exclusions": {"no_gitignore": False, "default_dirs": [".git"], "gitignore": [], "sec_auditignore": []},
            "scanners": {
                "gitleaks": {"status": "ok", "exit_code": 0, "duration_s": 1, "version": "v8.30.1"},
                "trivy": {"status": "error", "exit_code": 1, "duration_s": 2, "version": "0.77.0"},
                "opengrep": {"status": "ok", "exit_code": 0, "duration_s": 3, "version": "2.2.0"},
            },
        }
        (self.out / "scan-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        # Opengrep SARIF with toolExecutionNotifications (syntax error on /src/broken.js)
        opengrep_sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Opengrep", "rules": []}},
                    "invocations": [
                        {
                            "executionSuccessful": True,
                            "toolExecutionNotifications": [
                                {
                                    "descriptor": {"id": "Syntax error"},
                                    "level": "warning",
                                    "message": {
                                        "text": "Syntax error at line /src/broken.js:1:\n `function (((( {{{{` was unexpected"
                                    },
                                }
                            ],
                        }
                    ],
                    "results": [],
                }
            ],
        }
        (self.out / "opengrep.sarif").write_text(json.dumps(opengrep_sarif), encoding="utf-8")
        # Deliberately omit gitleaks.sarif (missing) and write a stale-looking trivy.sarif
        (self.out / "trivy.sarif").write_text(json.dumps({"version": "2.1.0", "runs": []}), encoding="utf-8")

        compact = build_compact_report(self.out, "p0-2-demo", src_dir=self.repo)
        (self.out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")

        status = compact["summary"]["scanner_status"]
        self.assertEqual(status["trivy"], "error")
        self.assertEqual(status["opengrep"], "partial")
        self.assertEqual(status["gitleaks"], "missing")
        self.assertEqual(compact["summary"]["files_in_error"]["opengrep"], ["broken.js"])

        # Manifest on disk must also be enriched with files_in_error and final statuses
        updated_manifest = json.loads((self.out / "scan-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(updated_manifest["scanners"]["opengrep"]["files_in_error"], ["broken.js"])
        self.assertEqual(updated_manifest["scanners"]["opengrep"]["status"], "partial")

        # Gate CLI fails closed with exit code 3 because trivy=error and gitleaks=missing
        rc_fail = gate_main(["--out-dir", str(self.out), "--fail-on", "none"])
        self.assertEqual(rc_fail, 3)
        gate_data = json.loads((self.out / "gate.json").read_text(encoding="utf-8"))
        self.assertFalse(gate_data["passed"])
        self.assertEqual(gate_data["exit_code"], 3)

        # With --allow-scanner-failure, exit code becomes 0 when --fail-on none
        rc_allow = gate_main(["--out-dir", str(self.out), "--fail-on", "none", "--allow-scanner-failure"])
        self.assertEqual(rc_allow, 0)


class TestP03LlmFpSuggestionAndPromptInjection(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.out = self.repo / ".audit-report"
        self.db = self.out / "sec-audit.db"
        self.repo.mkdir()
        self.out.mkdir()
        (self.repo / "app.py").write_text(
            "import html\ndef render(x):\n    return html.escape(x)\n",
            encoding="utf-8",
        )
        (self.repo / "auth.py").write_text(
            "def check(u):\n    return bool(u)\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_compact(self, findings: list[dict]) -> None:
        compact = {
            "schema_version": "1.1",
            "project": "p0-3-demo",
            "generated_at": "2026-12-20T12:00:00Z",
            "summary": {
                "total_findings": len(findings),
                "suppressed_inline": 0,
                "by_severity": {
                    "CRITICAL": 0,
                    "HIGH": sum(1 for f in findings if f["severity"] == "HIGH"),
                    "MEDIUM": sum(1 for f in findings if f["severity"] == "MEDIUM"),
                    "LOW": 0,
                    "INFO": 0,
                },
                "by_category": {"sast": len(findings)},
                "by_scanner": {"opengrep": len(findings)},
                "scanner_status": {"gitleaks": "ok", "trivy": "ok", "opengrep": "ok"},
            },
            "sbom": {"present": False, "components_count": 0, "vulnerabilities_count": 0, "licenses": {}},
            "findings": findings,
        }
        (self.out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")

    def test_llm_fp_high_stays_active_visible_and_fails_gate(self) -> None:
        from sec_audit.gate import main as gate_main

        f_high = {
            "id": "F-001",
            "scanner": "opengrep",
            "category": "sast",
            "severity": "HIGH",
            "rule_id": "sqli",
            "file": "app.py",
            "line": 2,
            "message": "SQLi",
            "cwe": ["CWE-89"],
            "snippet": "2: def render(x):",
        }
        f_med = {
            "id": "F-002",
            "scanner": "opengrep",
            "category": "sast",
            "severity": "MEDIUM",
            "rule_id": "xss",
            "file": "app.py",
            "line": 3,
            "message": "XSS",
            "cwe": ["CWE-79"],
            "snippet": "3: return html.escape(x)",
        }
        self._write_compact([f_high, f_med])
        sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-3-demo")
        by_rule = {i["rule_id"]: i["fingerprint"] for i in list_issues(self.db)}

        triage_md = (
            "<!-- sec-audit: run_id=1 compact_sha256=abc phase=triage -->\n"
            "# Triage\n\n```json sec-audit-triage\n"
            + json.dumps(
                [
                    {
                        "id": "F-001",
                        "fingerprint": by_rule["sqli"],
                        "verdict": "FAUX_POSITIF",
                        "action_required": False,
                        "reason": "Supposé validé",
                        "related_files": ["app.py"],
                        "evidence": [{"file": "app.py", "line": 3}],
                    },
                    {
                        "id": "F-002",
                        "fingerprint": by_rule["xss"],
                        "verdict": "FAUX_POSITIF",
                        "action_required": False,
                        "reason": "Protégé par html.escape",
                        "related_files": ["app.py"],
                        "evidence": [{"file": "app.py", "line": 3}],
                    },
                ]
            )
            + "\n```\n"
        )
        (self.out / "TRIAGE.md").write_text(triage_md, encoding="utf-8")
        apply_triage_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-3-demo")

        issues = {i["rule_id"]: i for i in list_issues(self.db)}
        # Neither HIGH nor MEDIUM LLM FP changes DB status to FALSE_POSITIVE
        self.assertNotEqual(issues["sqli"]["status"], "FALSE_POSITIVE")
        self.assertEqual(issues["sqli"]["triage_status"], "LLM_FALSE_POSITIVE")
        self.assertNotEqual(issues["xss"]["status"], "FALSE_POSITIVE")
        self.assertEqual(issues["xss"]["triage_status"], "LLM_FALSE_POSITIVE")

        # Gate --fail-on new:HIGH MUST STILL FAIL despite LLM_FALSE_POSITIVE
        rc = gate_main(["--out-dir", str(self.out), "--fail-on", "new:HIGH"])
        self.assertEqual(rc, 1)

        # Final HTML report keeps HIGH LLM FP visible (data-fp="0") with explicit suggestion badge,
        # while MEDIUM LLM FP can stay hidden by default (data-fp="1")
        _, html_path = render_reports(self.out, "p0-3-demo", is_final=True)
        html_text = html_path.read_text(encoding="utf-8")
        self.assertIn("FP suggéré par LLM : à confirmer", html_text)
        self.assertIn('data-sev="HIGH" data-cat="sast" data-status="NEW" data-fp="0"', html_text)
        self.assertIn('data-sev="MEDIUM" data-cat="sast" data-status="NEW" data-fp="1"', html_text)

    def test_invalid_or_missing_evidence_downgrades_fp_to_confirm(self) -> None:
        f1 = {
            "id": "F-001",
            "scanner": "opengrep",
            "category": "sast",
            "severity": "MEDIUM",
            "rule_id": "rule-missing-file",
            "file": "app.py",
            "line": 2,
            "message": "Issue 1",
            "cwe": [],
            "snippet": "2: def render(x):",
        }
        f2 = {
            "id": "F-002",
            "scanner": "opengrep",
            "category": "sast",
            "severity": "MEDIUM",
            "rule_id": "rule-traversal",
            "file": "app.py",
            "line": 3,
            "message": "Issue 2",
            "cwe": [],
            "snippet": "3: return html.escape(x)",
        }
        f3 = {
            "id": "F-003",
            "scanner": "opengrep",
            "category": "sast",
            "severity": "MEDIUM",
            "rule_id": "rule-oob-line",
            "file": "auth.py",
            "line": 1,
            "message": "Issue 3",
            "cwe": [],
            "snippet": "1: def check(u):",
        }
        self._write_compact([f1, f2, f3])
        sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-3-ev")
        by_rule = {i["rule_id"]: i["fingerprint"] for i in list_issues(self.db)}

        triage_md = (
            "<!-- sec-audit: run_id=1 compact_sha256=abc phase=triage -->\n"
            "# Triage\n\n```json sec-audit-triage\n"
            + json.dumps(
                [
                    {
                        "id": "F-001",
                        "fingerprint": by_rule["rule-missing-file"],
                        "verdict": "FAUX_POSITIF",
                        "action_required": False,
                        "reason": "Ghost file",
                        "evidence": [{"file": "does_not_exist.py", "line": 1}],
                    },
                    {
                        "id": "F-002",
                        "fingerprint": by_rule["rule-traversal"],
                        "verdict": "FAUX_POSITIF",
                        "action_required": False,
                        "reason": "Traversal",
                        "evidence": [{"file": "../etc/passwd", "line": 1}],
                    },
                    {
                        "id": "F-003",
                        "fingerprint": by_rule["rule-oob-line"],
                        "verdict": "NON_ATTEIGNABLE",
                        "action_required": True,
                        "reason": "Line out of bounds",
                        "evidence": [{"file": "auth.py", "line": 999}],
                    },
                ]
            )
            + "\n```\n"
        )
        (self.out / "TRIAGE.md").write_text(triage_md, encoding="utf-8")
        apply_triage_to_db(self.db, self.out, src_dir=self.repo, project_name="p0-3-ev")

        issues = {i["rule_id"]: i for i in list_issues(self.db)}
        for rule in ("rule-missing-file", "rule-traversal", "rule-oob-line"):
            with self.subTest(rule=rule):
                self.assertEqual(issues[rule]["triage_status"], "LLM_TO_CONFIRM")

    def test_prompt_injection_rule_file_exists_with_required_patterns(self) -> None:
        rule_path = Path(__file__).resolve().parents[1] / "rulesets" / "custom" / "prompt-injection-comments.yaml"
        self.assertTrue(rule_path.is_file(), f"Règle manquante : {rule_path}")
        content = rule_path.read_text(encoding="utf-8")
        self.assertIn("CWE-1427", content)
        self.assertIn("generic", content)
        self.assertIn("pattern-regex", content)
        self.assertIn("FAUX[_ ]POSITIF", content)


class TestP04HardenLlmAdapters(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.out_in = self.repo / ".audit-report"
        self.out_ext = self.root / "external-out"
        self.repo.mkdir()
        self.out_in.mkdir()
        self.out_ext.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_detect_provider_never_returns_opencode(self) -> None:
        from sec_audit.llm_runner import detect_provider

        def fake_which(name: str) -> str | None:
            return "/usr/bin/opencode" if name == "opencode" else None

        with mock.patch("sec_audit.llm_runner.shutil.which", side_effect=fake_which):
            with self.assertRaises(RuntimeError):
                detect_provider()

    def test_claude_hardened_flags_settings_and_external_add_dir(self) -> None:
        from sec_audit.llm_runner import build_command

        with mock.patch(
            "sec_audit.llm_runner.detect_claude_flags",
            return_value={"--restricted", "--strict-mcp-config", "--setting-sources", "--settings", "--add-dir"},
        ):
            cmd_ext, stdin_val = build_command(
                provider="claude",
                llm_cmd=None,
                prompt="AUDIT_PROMPT",
                target_repo=self.repo,
                out_dir=self.out_ext,
                model="sonnet",
            )
        self.assertIsNone(stdin_val)
        self.assertIn("--restricted", cmd_ext)
        self.assertIn("--strict-mcp-config", cmd_ext)
        self.assertIn("--add-dir", cmd_ext)
        self.assertIn(str(self.out_ext.resolve()), cmd_ext)
        self.assertIn("--settings", cmd_ext)
        settings = json.loads(cmd_ext[cmd_ext.index("--settings") + 1])
        denies = settings["permissions"]["deny"]
        for expected in (
            "Read(./.env*)",
            "Read(**/.env*)",
            "Read(**/*.pem)",
            "Read(**/*.key)",
            "Read(**/id_rsa*)",
            "Read(**/*.tfstate*)",
            "Read(**/.npmrc)",
            "Read(**/.pypirc)",
            "Read(**/.netrc)",
        ):
            self.assertIn(expected, denies)

    def test_claude_fallback_when_restricted_flag_absent(self) -> None:
        from sec_audit.llm_runner import build_command

        with mock.patch(
            "sec_audit.llm_runner.detect_claude_flags",
            return_value={"--strict-mcp-config", "--setting-sources", "--settings", "--add-dir"},
        ), mock.patch("sys.stderr"):
            cmd, _ = build_command(
                provider="claude",
                llm_cmd=None,
                prompt="AUDIT_PROMPT",
                target_repo=self.repo,
                out_dir=self.out_in,
            )
        self.assertNotIn("--restricted", cmd)
        self.assertIn("--setting-sources", cmd)
        self.assertEqual(cmd[cmd.index("--setting-sources") + 1], "user")
        self.assertIn("--strict-mcp-config", cmd)
        self.assertNotIn("--add-dir", cmd)

    def test_agy_allowlist_replaces_wildcard_command_and_denies_secret_reads(self) -> None:
        from sec_audit.llm_runner import build_command

        cmd, _ = build_command(
            provider="agy",
            llm_cmd=None,
            prompt="AUDIT_PROMPT",
            target_repo=self.repo,
            out_dir=self.out_in,
        )
        settings = json.loads(cmd[cmd.index("--settings") + 1])
        allow = settings["permissions"]["allow"]
        deny = settings["permissions"]["deny"]
        self.assertNotIn("command(*)", allow)
        for allowed_cmd in (
            "command(rg)",
            "command(grep)",
            "command(ls)",
            "command(wc)",
            "command(git ls-files)",
        ):
            self.assertIn(allowed_cmd, allow)
        for denied_cmd in ("command(cat)", "command(head)", "command(tail)", "command(find)", "command(git log)", "command(git show)"):
            self.assertNotIn(denied_cmd, allow)
            self.assertIn(denied_cmd, deny)
        self.assertIn("write_file(*)", deny)
        self.assertTrue(any(".env" in r and r.startswith("read_file(") for r in deny))
        self.assertTrue(any(".pem" in r and r.startswith("read_file(") for r in deny))
        self.assertTrue(any(".tfstate" in r and r.startswith("read_file(") for r in deny))


class TestP06SupplyChainPinning(unittest.TestCase):
    def test_no_floating_tags_or_branches_in_dockerfile_and_cli(self) -> None:
        root = Path(__file__).resolve().parents[1]
        floating_re = re.compile(r"(:latest|=latest|=main|:stable)")
        for rel in ("Dockerfile", "bin/sec-audit"):
            text = (root / rel).read_text(encoding="utf-8")
            matches = floating_re.findall(text)
            self.assertEqual(matches, [], f"Références flottantes trouvées dans {rel} : {matches}")

        dockerfile_text = (root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("sha256sum -c -", dockerfile_text)
        self.assertIn("@sha256:", dockerfile_text)
        self.assertIn("OPENGREP_SHA256_X86", dockerfile_text)
        self.assertIn("OPENGREP_SHA256_AARCH64", dockerfile_text)
        self.assertIn("OPENGREP_RULES_REF", dockerfile_text)

    def test_manifest_versions_and_digests_rendered_in_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            compact = {
                "schema_version": "1.1",
                "project": "p0-6-demo",
                "generated_at": "2026-12-20T12:00:00Z",
                "summary": {
                    "total_findings": 0,
                    "suppressed_inline": 0,
                    "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                    "by_category": {},
                    "by_scanner": {},
                    "scanner_status": {"gitleaks": "ok", "trivy": "ok", "opengrep": "ok"},
                    "files_in_error": {},
                },
                "manifest": {
                    "rules_ref": "f1d2b562b414783763fd02a6ed2736eaed622efa",
                    "tool_digests": {
                        "trivy_image": "ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47",
                        "opengrep_sha256": "c5c4eaa125fb8634",
                    },
                    "scanners": {
                        "trivy": {"status": "ok", "version": "0.77.0", "duration_s": 2},
                        "opengrep": {"status": "ok", "version": "2.2.0", "duration_s": 4},
                    },
                },
                "sbom": {"present": False, "components_count": 0, "vulnerabilities_count": 0, "licenses": {}},
                "findings": [],
            }
            (out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")
            md_path, html_path = render_reports(out, "p0-6-demo", is_final=False)
            self.assertIn("f1d2b562b414783763fd02a6ed2736eaed622efa", md_path.read_text(encoding="utf-8"))
            self.assertIn("c5c4eaa125fb8634", html_path.read_text(encoding="utf-8"))


class TestClaudeCliCompatibility(unittest.TestCase):
    def test_parse_claude_json_output_prefers_structured_output_and_feeds_verify_parser(self) -> None:
        from sec_audit.llm_runner import parse_claude_json_output
        from sec_audit.verify import parse_verify_output

        raw = json.dumps(
            {
                "type": "result",
                "subtype": "success",
                "is_error": False,
                "duration_ms": 4200,
                "result": "",
                "session_id": "sess-struct-1",
                "total_cost_usd": 0.0123,
                "usage": {"input_tokens": 500, "output_tokens": 120},
                "structured_output": {
                    "verdicts": [
                        {
                            "ref": "cd-abc123",
                            "verdict": "CONFIRMED",
                            "vuln_class": "sqli",
                            "cwe": ["CWE-89"],
                            "trace": [
                                {"role": "entry", "file": "app.py", "line": 10, "note": "request.args"},
                                {"role": "sink", "file": "app.py", "line": 15, "note": "cursor.execute"},
                            ],
                            "preconditions": "none",
                            "missing_control": "parameterized query",
                            "remediation": "use bind params",
                            "base_severity": "HIGH",
                        }
                    ]
                },
            }
        )
        text, err, meta = parse_claude_json_output(raw)
        self.assertIsNone(err)
        self.assertEqual(meta["conversation_id"], "sess-struct-1")
        self.assertAlmostEqual(meta["cost_usd"], 0.0123)
        verdicts = parse_verify_output(text)
        self.assertEqual(len(verdicts), 1)
        self.assertEqual(verdicts[0]["ref"], "cd-abc123")
        self.assertEqual(verdicts[0]["verdict"], "CONFIRMED")

    def test_verify_json_schema_is_strict_root_object(self) -> None:
        from sec_audit.verify import VERIFY_JSON_SCHEMA

        schema = json.loads(VERIFY_JSON_SCHEMA)
        self.assertEqual(schema["type"], "object")
        self.assertIs(schema["additionalProperties"], False)
        self.assertEqual(schema["required"], ["verdicts"])
        item_schema = schema["properties"]["verdicts"]["items"]
        self.assertEqual(item_schema["type"], "object")
        self.assertIs(item_schema["additionalProperties"], False)
        self.assertEqual(set(item_schema["required"]), set(item_schema["properties"].keys()))
        trace_item = item_schema["properties"]["trace"]["items"]
        self.assertIs(trace_item["additionalProperties"], False)
        self.assertEqual(set(trace_item["required"]), set(trace_item["properties"].keys()))

    def test_claude_json_schema_only_passed_when_explicitly_requested(self) -> None:
        from sec_audit.verify import VERIFY_JSON_SCHEMA, _invoke_verify_batch_once

        captured_cmds: list[list[str]] = []

        class _FakeProc:
            returncode = 0

            def communicate(self, input=None, timeout=None):  # noqa: A002
                return json.dumps({"is_error": False, "result": "ok", "total_cost_usd": 0.001}), ""

            stdin = None
            stdout = None
            stderr = None

        def _fake_popen(cmd, **kwargs):
            captured_cmds.append(list(cmd))
            return _FakeProc()

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            out = Path(tmp) / "out"
            repo.mkdir()
            out.mkdir()
            flags = {"--restricted", "--strict-mcp-config", "--json-schema", "--effort"}
            with (
                mock.patch("sec_audit.llm_runner.detect_claude_flags", return_value=flags),
                mock.patch("sec_audit.verify.detect_claude_flags", return_value=flags),
                mock.patch("sec_audit.verify.subprocess.Popen", side_effect=_fake_popen),
            ):
                # D4 passes VERIFY_JSON_SCHEMA
                _invoke_verify_batch_once(
                    prompt="D4",
                    target_repo=repo,
                    out_dir=out,
                    provider="claude",
                    llm_cmd=None,
                    model=None,
                    effort="high",
                    timeout_str="60s",
                    json_schema=VERIFY_JSON_SCHEMA,
                )
                # D5 (logic_audit) passes no json_schema
                _invoke_verify_batch_once(
                    prompt="D5",
                    target_repo=repo,
                    out_dir=out,
                    provider="claude",
                    llm_cmd=None,
                    model=None,
                    effort="high",
                    timeout_str="60s",
                )

        self.assertEqual(len(captured_cmds), 2)
        self.assertIn("--json-schema", captured_cmds[0])
        self.assertEqual(captured_cmds[0][captured_cmds[0].index("--json-schema") + 1], VERIFY_JSON_SCHEMA)
        self.assertIn("--effort", captured_cmds[0])
        self.assertEqual(captured_cmds[0][captured_cmds[0].index("--effort") + 1], "high")
        self.assertNotIn("--json-schema", captured_cmds[1])

    def test_claude_effort_omitted_when_flag_unsupported(self) -> None:
        from sec_audit.llm_runner import build_command

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            out = Path(tmp) / "out"
            repo.mkdir()
            out.mkdir()
            with mock.patch(
                "sec_audit.llm_runner.detect_claude_flags",
                return_value={"--restricted", "--strict-mcp-config"},
            ):
                cmd, _ = build_command(
                    provider="claude",
                    llm_cmd=None,
                    prompt="P",
                    target_repo=repo,
                    out_dir=out,
                    effort="high",
                )
        self.assertNotIn("--effort", cmd)

    def test_invoke_llm_phase_prompt_uses_sanitized_cwd_not_raw_repo(self) -> None:
        from sec_audit.llm_runner import invoke_llm_phase

        captured: dict[str, Any] = {}

        class _FakeProc:
            returncode = 0

            def communicate(self, input=None, timeout=None):  # noqa: A002
                return json.dumps({"is_error": False, "result": "# Triage OK", "usage": {"input_tokens": 10, "output_tokens": 5}}), ""

        import subprocess

        real_popen = subprocess.Popen

        def _fake_popen(cmd, **kwargs):
            if cmd and cmd[0] == "claude":
                captured["cmd"] = list(cmd)
                captured["cwd"] = kwargs.get("cwd")
                return _FakeProc()
            return real_popen(cmd, **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "real-internal-repo"
            out = repo / ".audit-report"
            skill = Path(tmp) / "01-triage-sast.md"
            repo.mkdir()
            out.mkdir()
            (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (out / "findings-compact.json").write_text(json.dumps({"findings": [], "delta": {"run_id": 1}}), encoding="utf-8")
            skill.write_text("# Skill", encoding="utf-8")

            with (
                mock.patch("sec_audit.llm_runner.shutil.which", return_value="/usr/bin/claude"),
                mock.patch("sec_audit.llm_runner.detect_claude_flags", return_value={"--restricted", "--strict-mcp-config"}),
                mock.patch("sec_audit.llm_runner.subprocess.Popen", side_effect=_fake_popen),
            ):
                invoke_llm_phase(
                    phase="triage",
                    skill_path=skill,
                    output_file=out / "TRIAGE.md",
                    target_repo=repo,
                    out_dir=out,
                    provider="claude",
                    llm_cmd=None,
                    model=None,
                    effort=None,
                    timeout_str="60s",
                )

        prompt_arg = captured["cmd"][captured["cmd"].index("-p") + 1]
        self.assertIn(captured["cwd"], prompt_arg)
        self.assertNotIn(f"`{repo.resolve()}`", prompt_arg)
        self.assertIn("--add-dir", captured["cmd"])
        self.assertIn(str(out.resolve()), captured["cmd"])


if __name__ == "__main__":
    unittest.main()
