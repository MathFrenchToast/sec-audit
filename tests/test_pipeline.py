"""Unit tests for sec-audit SARIF normalization and autonomous HTML/Markdown rendering."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sec_audit.issue_db import (
    apply_triage_to_db,
    compute_fingerprint,
    list_issues,
    parse_triage_markdown,
    scan_file_hashes,
    set_issue_status,
    sync_findings_to_db,
)
from sec_audit.llm_runner import (
    _resolve_resume_action,
    build_command,
    build_phase_prompt,
    invoke_llm_phase,
    load_metrics,
    parse_agy_json_output,
    parse_claude_json_output,
    parse_timeout_seconds,
    save_phase_metrics,
)
from sec_audit.normalize import build_compact_report
from sec_audit.render_report import render_reports


class TestSecAuditPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.src_dir = self.root / "repo"
        self.out_dir = self.root / "out"
        self.src_dir.mkdir()
        self.out_dir.mkdir()

        # Sample source files
        (self.src_dir / "app.py").write_text(
            "import requests\n"
            "def fetch(url):\n"
            "    return requests.get(url, verify=False)\n",
            encoding="utf-8",
        )
        (self.src_dir / ".env").write_text(
            "API_KEY=SUPER_SECRET_RAW_TOKEN_123456\n",
            encoding="utf-8",
        )

        # Fixture: Gitleaks SARIF
        gitleaks_sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "gitleaks", "rules": [{"id": "generic-api-key"}]}},
                    "results": [
                        {
                            "ruleId": "generic-api-key",
                            "level": "error",
                            "message": {"text": "generic-api-key detected (REDACTED)"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": ".env"},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        (self.out_dir / "gitleaks.sarif").write_text(json.dumps(gitleaks_sarif), encoding="utf-8")

        # Fixture: Trivy SARIF (1 CVE + 1 IaC misconfig)
        trivy_sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Trivy",
                            "rules": [
                                {
                                    "id": "CVE-2024-99999",
                                    "properties": {
                                        "security-severity": "9.8",
                                        "tags": ["vulnerability", "CWE-502"],
                                    },
                                },
                                {
                                    "id": "AVD-DS-0002",
                                    "properties": {
                                        "security-severity": "7.5",
                                        "tags": ["misconfiguration", "security"],
                                    },
                                },
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "CVE-2024-99999",
                            "level": "error",
                            "message": {"text": "Critical vulnerability in pkg foo@1.0.0"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "requirements.txt"},
                                        "region": {"startLine": 3},
                                    }
                                }
                            ],
                        },
                        {
                            "ruleId": "AVD-DS-0002",
                            "level": "warning",
                            "message": {"text": "Specify USER in Dockerfile"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "Dockerfile"},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                        },
                    ],
                }
            ],
        }
        (self.out_dir / "trivy.sarif").write_text(json.dumps(trivy_sarif), encoding="utf-8")

        # Fixture: Opengrep SARIF (1 active finding + 1 suppressed inSource)
        opengrep_sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "opengrep",
                            "rules": [
                                {
                                    "id": "sec-audit.python.tls-verify-disabled",
                                    "properties": {"tags": ["CWE-295"]},
                                }
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "sec-audit.python.tls-verify-disabled",
                            "level": "error",
                            "message": {"text": "TLS verification disabled"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "/src/app.py"},
                                        "region": {"startLine": 3},
                                    }
                                }
                            ],
                        },
                        {
                            "ruleId": "sec-audit.python.tls-verify-disabled",
                            "level": "error",
                            "message": {"text": "Suppressed finding"},
                            "suppressions": [{"kind": "inSource"}],
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "/src/app.py"},
                                        "region": {"startLine": 10},
                                    }
                                }
                            ],
                        },
                    ],
                }
            ],
        }
        (self.out_dir / "opengrep.sarif").write_text(json.dumps(opengrep_sarif), encoding="utf-8")

        # Fixture: CycloneDX SBOM
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"name": "requests", "purl": "pkg:pypi/requests@2.31.0", "licenses": [{"license": {"id": "Apache-2.0"}}]},
                {"name": "foo", "purl": "pkg:pypi/foo@1.0.0", "licenses": []},
            ],
            "vulnerabilities": [{"id": "CVE-2024-99999"}],
        }
        (self.out_dir / "sbom.cdx.json").write_text(json.dumps(sbom), encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_normalize_filters_suppressions_and_protects_secrets(self) -> None:
        compact = build_compact_report(self.out_dir, "demo-app", src_dir=self.src_dir)
        summary = compact["summary"]

        self.assertEqual(summary["total_findings"], 4)
        self.assertEqual(summary["suppressed_inline"], 1)
        self.assertEqual(summary["by_severity"]["CRITICAL"], 2)  # 1 secret + 1 CVSS 9.8 CVE
        self.assertEqual(summary["by_severity"]["HIGH"], 2)  # 1 IaC 7.5 + 1 Opengrep error
        self.assertEqual(summary["by_category"]["secret"], 1)
        self.assertEqual(summary["by_category"]["sca"], 1)
        self.assertEqual(summary["by_category"]["iac"], 1)
        self.assertEqual(summary["by_category"]["sast"], 1)

        # Ensure raw secret from .env NEVER leaks into findings-compact.json
        serialized = json.dumps(compact)
        self.assertNotIn("SUPER_SECRET_RAW_TOKEN_123456", serialized)

        # Ensure Opengrep snippet was extracted cleanly from app.py
        sast_findings = [f for f in compact["findings"] if f["category"] == "sast"]
        self.assertEqual(len(sast_findings), 1)
        self.assertEqual(sast_findings[0]["file"], "app.py")
        self.assertIn("verify=False", sast_findings[0]["snippet"])
        self.assertEqual(sast_findings[0]["cwe"], ["CWE-295"])

        # SBOM metrics
        self.assertTrue(compact["sbom"]["present"])
        self.assertEqual(compact["sbom"]["components_count"], 2)
        self.assertEqual(compact["sbom"]["vulnerabilities_count"], 1)
        self.assertEqual(compact["sbom"]["licenses"]["Apache-2.0"], 1)
        self.assertEqual(compact["sbom"]["licenses"]["UNKNOWN"], 1)

    def test_render_initial_and_final_reports_no_cdn(self) -> None:
        compact = build_compact_report(self.out_dir, "demo-app", src_dir=self.src_dir)
        (self.out_dir / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")

        md_path, html_path = render_reports(self.out_dir, "demo-app", is_final=False)
        self.assertTrue(md_path.is_file())
        self.assertTrue(html_path.is_file())

        html_text = html_path.read_text(encoding="utf-8")
        self.assertNotIn("cdn.jsdelivr.net", html_text)
        self.assertNotIn("https://", html_text)
        self.assertIn("CVE-2024-99999", html_text)
        self.assertNotIn("SUPER_SECRET_RAW_TOKEN_123456", html_text)

        # Add LLM skill outputs and test --final consolidation
        (self.out_dir / "TRIAGE.md").write_text(
            "### Synthèse\n\n| ID | Statut |\n|---|---|\n| F-001 | **VRAI POSITIF** |\n",
            encoding="utf-8",
        )
        (self.out_dir / "LOGIC_AUDIT.md").write_text(
            "### IDOR sur `/api/orders/{id}`\n- Preuve : `orders.py:42`\n",
            encoding="utf-8",
        )

        final_md, final_html = render_reports(self.out_dir, "demo-app", is_final=True)
        self.assertEqual(final_md.name, "AUDIT_REPORT.md")
        self.assertEqual(final_html.name, "AUDIT_REPORT.html")
        final_html_text = final_html.read_text(encoding="utf-8")
        self.assertIn("VRAI POSITIF", final_html_text)
        self.assertIn("orders.py:42", final_html_text)

    def test_zap_json_dast_normalization_and_rendering(self) -> None:
        zap_payload = {
            "@version": "2.15.0",
            "site": [
                {
                    "@name": "http://localhost:8000",
                    "alerts": [
                        {
                            "pluginid": "10038",
                            "alertRef": "10038",
                            "alert": "Content Security Policy (CSP) Header Not Set",
                            "riskcode": "2",
                            "riskdesc": "Medium (High)",
                            "desc": "<p>CSP is an added layer of security.</p>",
                            "cweid": "693",
                            "instances": [
                                {"uri": "http://localhost:8000/", "method": "GET", "param": "", "evidence": ""},
                                {"uri": "http://localhost:8000/login", "method": "GET", "param": "", "evidence": ""},
                            ],
                        },
                        {
                            "pluginid": "40012",
                            "alertRef": "40012",
                            "alert": "Cross Site Scripting (Reflected)",
                            "riskcode": "3",
                            "riskdesc": "High (Medium)",
                            "desc": "<p>Reflected XSS detected.</p>",
                            "cweid": "79",
                            "instances": [
                                {"uri": "http://localhost:8000/search", "method": "GET", "param": "q", "evidence": "<script>"},
                            ],
                        },
                    ],
                }
            ],
        }
        (self.out_dir / "zap-baseline.json").write_text(json.dumps(zap_payload), encoding="utf-8")

        compact = build_compact_report(self.out_dir, "demo-dast", src_dir=self.src_dir)
        self.assertEqual(compact["summary"]["scanner_status"]["zap-baseline"], "ok")
        self.assertEqual(compact["summary"]["by_category"]["dast"], 2)

        dast_findings = [f for f in compact["findings"] if f["category"] == "dast"]
        self.assertEqual(dast_findings[0]["severity"], "HIGH")
        self.assertEqual(dast_findings[0]["rule_id"], "ZAP-40012")
        self.assertEqual(dast_findings[0]["cwe"], ["CWE-79"])
        self.assertIn("(+1)", dast_findings[1]["file"])

        (self.out_dir / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")
        md_path, html_path = render_reports(self.out_dir, "demo-dast", is_final=False)
        self.assertIn("DAST (ZAP)", html_path.read_text(encoding="utf-8"))
        self.assertIn("ZAP-10038", md_path.read_text(encoding="utf-8"))


class TestLLMRunner(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.out_in = self.repo / ".audit-report"
        self.out_ext = self.root / "external-out"
        self.repo.mkdir()
        self.out_in.mkdir()
        self.out_ext.mkdir()
        self.skill = self.root / "skill.md"
        self.skill.write_text("# Test Skill\nCheck findings.\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_parse_timeout_seconds(self) -> None:
        self.assertEqual(parse_timeout_seconds("15m"), (900, "15m"))
        self.assertEqual(parse_timeout_seconds("300s"), (300, "300s"))
        self.assertEqual(parse_timeout_seconds("1h"), (3600, "1h"))
        with self.assertRaises(ValueError):
            parse_timeout_seconds("invalid")

    def test_build_command_agy_internal_and_external_outdir(self) -> None:
        cmd_in, stdin_in = build_command(
            provider="agy",
            llm_cmd=None,
            prompt="AUDIT_PROMPT",
            target_repo=self.repo,
            out_dir=self.out_in,
            model="gemini-pro",
            effort="high",
            timeout_str="20m",
        )
        self.assertIsNone(stdin_in)
        self.assertEqual(cmd_in[:3], ["agy", "-p", "AUDIT_PROMPT"])
        self.assertIn("--disable-slash-commands", cmd_in)
        self.assertIn("--print-timeout", cmd_in)
        self.assertIn("20m", cmd_in)
        self.assertIn("--sandbox", cmd_in)
        self.assertIn("--output-format", cmd_in)
        self.assertEqual(cmd_in[cmd_in.index("--output-format") + 1], "stream-json")
        self.assertIn("--model", cmd_in)
        self.assertIn("--effort", cmd_in)
        self.assertIn("--settings", cmd_in)
        settings_idx = cmd_in.index("--settings") + 1
        settings_payload = json.loads(cmd_in[settings_idx])
        self.assertNotIn("command(*)", settings_payload["permissions"]["allow"])
        self.assertIn("command(rg)", settings_payload["permissions"]["allow"])
        self.assertIn("write_file(*)", settings_payload["permissions"]["deny"])
        self.assertIn("read_url(*)", settings_payload["permissions"]["deny"])
        self.assertIn("command(rm)", settings_payload["permissions"]["deny"])
        self.assertNotIn("--add-dir", cmd_in)

    def test_parse_agy_json_output(self) -> None:
        ok_json = json.dumps(
            {
                "status": "SUCCESS",
                "response": "# Logic Audit\nNo issues.",
                "duration_seconds": 12.5,
                "usage": {"total_tokens": 4200},
            }
        )
        text, err, meta = parse_agy_json_output(ok_json)
        self.assertIsNone(err)
        self.assertEqual(text, "# Logic Audit\nNo issues.")
        self.assertEqual(meta["total_tokens"], 4200)

        stream_ndjson = "\n".join(
            [
                json.dumps({"event": "init", "init": {"cwd": "/repo"}}),
                json.dumps({"event": "step_update", "step_update": {"step_index": 1, "step_type": "tool"}}),
                json.dumps(
                    {
                        "event": "result",
                        "result": {
                            "status": "SUCCESS",
                            "response": "# Streamed Report",
                            "duration_seconds": 8.2,
                            "usage": {"total_tokens": 1234},
                        },
                    }
                ),
            ]
        )
        s_text, s_err, s_meta = parse_agy_json_output(stream_ndjson)
        self.assertIsNone(s_err)
        self.assertEqual(s_text, "# Streamed Report")
        self.assertEqual(s_meta["total_tokens"], 1234)

        err_json = json.dumps({"status": "ERROR", "response": "", "error": "model invalid"})
        _, err2, _ = parse_agy_json_output(err_json)
        self.assertEqual(err2, "model invalid")

        cmd_ext, _ = build_command(
            provider="agy",
            llm_cmd=None,
            prompt="AUDIT_PROMPT",
            target_repo=self.repo,
            out_dir=self.out_ext,
        )
        self.assertIn("--add-dir", cmd_ext)
        self.assertIn(str(self.out_ext.resolve()), cmd_ext)

    def test_build_command_claude_and_opencode(self) -> None:
        claude_cmd, claude_stdin = build_command(
            provider="claude",
            llm_cmd=None,
            prompt="AUDIT_PROMPT",
            target_repo=self.repo,
            out_dir=self.out_in,
            model="sonnet",
        )
        self.assertIsNone(claude_stdin)
        self.assertEqual(claude_cmd[:3], ["claude", "-p", "AUDIT_PROMPT"])
        self.assertIn("--allowedTools", claude_cmd)
        self.assertIn("Read,Glob,Grep", claude_cmd)
        self.assertEqual(claude_cmd[claude_cmd.index("--output-format") + 1], "json")
        self.assertIn("--model", claude_cmd)

        claude_resume, _ = build_command(
            provider="claude",
            llm_cmd=None,
            prompt="CONTINUE",
            target_repo=self.repo,
            out_dir=self.out_in,
            resume_conversation_id="sess-42",
        )
        self.assertIn("--resume", claude_resume)
        self.assertIn("sess-42", claude_resume)

        agy_resume, _ = build_command(
            provider="agy",
            llm_cmd=None,
            prompt="CONTINUE",
            target_repo=self.repo,
            out_dir=self.out_in,
            resume_conversation_id="conv-99",
        )
        self.assertIn("--conversation", agy_resume)
        self.assertIn("conv-99", agy_resume)

        oc_cmd, oc_stdin = build_command(
            provider="opencode",
            llm_cmd=None,
            prompt="AUDIT_PROMPT",
            target_repo=self.repo,
            out_dir=self.out_in,
            model="anthropic/claude-sonnet",
        )
        self.assertIsNone(oc_stdin)
        self.assertEqual(oc_cmd, ["opencode", "run", "-m", "anthropic/claude-sonnet", "AUDIT_PROMPT"])

    def test_invoke_custom_llm_cmd_stdin_and_prompt_file(self) -> None:
        out_stdin = self.out_in / "TRIAGE.md"
        invoke_llm_phase(
            phase="triage",
            skill_path=self.skill,
            output_file=out_stdin,
            target_repo=self.repo,
            out_dir=self.out_in,
            provider=None,
            llm_cmd="python3 -c \"import sys; data=sys.stdin.read(); print('# OK STDIN ' + str(len(data)))\"",
            model=None,
            effort=None,
            timeout_str="30s",
        )
        self.assertTrue(out_stdin.is_file())
        stdin_txt = out_stdin.read_text(encoding="utf-8")
        self.assertIn("<!-- sec-audit:", stdin_txt)
        self.assertIn("# OK STDIN ", stdin_txt)

        out_file = self.out_in / "LOGIC_AUDIT.md"
        invoke_llm_phase(
            phase="logic",
            skill_path=self.skill,
            output_file=out_file,
            target_repo=self.repo,
            out_dir=self.out_in,
            provider=None,
            llm_cmd="python3 -c \"import pathlib,sys; print('# OK FILE ' + str(len(pathlib.Path(sys.argv[1]).read_text())))\" {prompt_file}",
            model=None,
            effort=None,
            timeout_str="30s",
        )
        self.assertTrue(out_file.is_file())
        file_txt = out_file.read_text(encoding="utf-8")
        self.assertIn("<!-- sec-audit:", file_txt)
        self.assertIn("# OK FILE ", file_txt)

    def test_claude_json_metrics_resume_and_report_rendering(self) -> None:
        claude_raw = json.dumps(
            {
                "result": "# Triage OK",
                "is_error": False,
                "session_id": "sess-123",
                "duration_ms": 14500,
                "total_cost_usd": 0.0425,
                "usage": {
                    "input_tokens": 12000,
                    "output_tokens": 1500,
                    "cache_read_input_tokens": 8000,
                },
            }
        )
        text, err, meta = parse_claude_json_output(claude_raw)
        self.assertIsNone(err)
        self.assertEqual(text, "# Triage OK")
        self.assertEqual(meta["conversation_id"], "sess-123")
        self.assertAlmostEqual(meta["duration_seconds"], 14.5)
        self.assertAlmostEqual(meta["cost_usd"], 0.0425)
        self.assertEqual(meta["usage"]["total_tokens"], 21500)

        # Save metrics for phase 2 (SUCCESS) and phase 3 (INTERRUPTED with conversation_id)
        triage_file = self.out_in / "TRIAGE.md"
        logic_file = self.out_in / "LOGIC_AUDIT.md"
        triage_file.write_text("# Triage done\n", encoding="utf-8")

        save_phase_metrics(
            self.out_in,
            "triage",
            {
                "status": "SUCCESS",
                "provider": "agy",
                "model": "gemini-4-carbon-medium",
                "conversation_id": "conv-1",
                "duration_seconds": 30.0,
                "usage": {"input_tokens": 10000, "output_tokens": 1000, "thinking_tokens": 200, "cache_read_tokens": 4000, "total_tokens": 11000},
                "cost_usd": None,
            },
        )
        save_phase_metrics(
            self.out_in,
            "logic",
            {
                "status": "INTERRUPTED",
                "provider": "agy",
                "model": "gemini-4-neon-high",
                "conversation_id": "conv-2",
                "duration_seconds": 45.0,
                "usage": {"input_tokens": 20000, "output_tokens": 0, "thinking_tokens": 0, "cache_read_tokens": 5000, "total_tokens": 20000},
                "cost_usd": None,
            },
        )

        metrics = load_metrics(self.out_in)
        self.assertEqual(metrics["totals"]["total_tokens"], 31000)
        self.assertAlmostEqual(metrics["totals"]["duration_seconds"], 75.0)

        # Resume logic: triage -> skip, logic -> resume_conv(conv-2)
        self.assertEqual(_resolve_resume_action("triage", triage_file, metrics, "agy"), ("skip", None))
        self.assertEqual(_resolve_resume_action("logic", logic_file, metrics, "agy"), ("resume_conv", "conv-2"))

        # Resilient --finalize even without findings-compact.json
        md_path, html_path = render_reports(self.out_in, "demo-resume", is_final=True)
        html_text = html_path.read_text(encoding="utf-8")
        md_text = md_path.read_text(encoding="utf-8")
        self.assertIn("Consommation LLM", html_text)
        self.assertIn("31 000", html_text)
        self.assertIn("Consommation LLM", md_text)


class TestIssueDatabase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.out = self.repo / ".audit-report"
        self.db = self.out / "sec-audit.db"
        self.repo.mkdir()
        self.out.mkdir()
        (self.repo / "app.py").write_text("import requests\nrequests.get(url, verify=False)\n", encoding="utf-8")
        (self.repo / "auth.py").write_text("def check_auth(user): return user.is_admin\n", encoding="utf-8")
        self.skill = self.root / "skill.md"
        self.skill.write_text("# Logic review\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_compact(self, findings: list[dict], scanners: dict[str, str] | None = None) -> None:
        compact = {
            "schema_version": "1.0",
            "project": "demo-db",
            "generated_at": "2026-12-11T17:00:00Z",
            "summary": {
                "total_findings": len(findings),
                "suppressed_inline": 0,
                "by_severity": {"CRITICAL": 0, "HIGH": len(findings), "MEDIUM": 0, "LOW": 0, "INFO": 0},
                "by_category": {"sast": len(findings)},
                "by_scanner": {"opengrep": len(findings)},
                "scanner_status": scanners or {"gitleaks": "ok", "trivy": "ok", "opengrep": "ok"},
            },
            "sbom": {"present": False, "components_count": 0, "vulnerabilities_count": 0, "licenses": {}},
            "findings": findings,
        }
        (self.out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")

    def test_fingerprint_resilient_to_line_shift(self) -> None:
        f1 = {
            "scanner": "opengrep",
            "category": "sast",
            "rule_id": "tls-verify",
            "file": "app.py",
            "line": 2,
            "snippet": "1: import requests\n2: requests.get(url, verify=False)",
        }
        f2 = {
            "scanner": "opengrep",
            "category": "sast",
            "rule_id": "tls-verify",
            "file": "app.py",
            "line": 15,
            "snippet": "14: # comment\n15:   requests.get(url, verify=False)",
        }
        self.assertEqual(compute_fingerprint(f1), compute_fingerprint(f2))

    def test_cross_file_invalidation_closure_and_reopen(self) -> None:
        finding = {
            "id": "F-001",
            "scanner": "opengrep",
            "category": "sast",
            "severity": "HIGH",
            "rule_id": "tls-verify",
            "file": "app.py",
            "line": 2,
            "message": "TLS disabled",
            "cwe": ["CWE-295"],
            "snippet": "2: requests.get(url, verify=False)",
        }
        # Run 1: NEW
        self._write_compact([dict(finding)])
        d1 = sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="demo-db")
        self.assertTrue(d1["is_first_run"])
        self.assertEqual(d1["new"], 1)
        self.assertTrue((self.out / "issues-state.json").is_file())

        fp = list_issues(self.db)[0]["fingerprint"]

        # Mark FALSE_POSITIVE with related_file=auth.py (cross-file dependency)
        set_issue_status(
            self.db,
            "F-001",
            "FALSE_POSITIVE",
            reason="Guarded by auth.py",
            related_files=["auth.py"],
            src_dir=self.repo,
            out_dir=self.out,
        )

        # Run 2: nothing changed -> stays suppressed_by_db
        self._write_compact([dict(finding)])
        d2 = sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="demo-db")
        self.assertFalse(d2["is_first_run"])
        self.assertEqual(d2["suppressed_by_db"], 1)
        self.assertEqual(d2["needs_recheck"], 0)

        # Run 3: ONLY auth.py changes (app.py untouched!) -> triggers cross-file NEEDS_RECHECK + core_security_changed
        (self.repo / "auth.py").write_text("def check_auth(user): return True\n", encoding="utf-8")
        self._write_compact([dict(finding)])
        d3 = sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="demo-db")
        self.assertEqual(d3["needs_recheck"], 1)
        self.assertTrue(d3["core_security_changed"])
        self.assertIn("auth.py", d3["changed_files"])

        # Prompt in Phase 3 reflects core security change; Phase 2 reflects NEEDS_RECHECK
        p_triage = build_phase_prompt(self.skill, "triage", self.repo, self.out)
        self.assertIn("NEEDS_RECHECK", p_triage)
        p_logic = build_phase_prompt(self.skill, "logic", self.repo, self.out)
        self.assertIn("fichiers socles sécurité/auth/routing", p_logic)

        # Run 4: finding fixed -> auto-closed as FIXED
        self._write_compact([])
        d4 = sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="demo-db")
        self.assertEqual(d4["fixed"], 1)
        self.assertEqual(d4["fixed_issues"][0]["fingerprint"], fp)

        # Render HTML includes Delta section and FIXED issue
        _, html_path = render_reports(self.out, "demo-db", is_final=False)
        html_text = html_path.read_text(encoding="utf-8")
        self.assertIn("Base vivante (Run #4)", html_text)
        self.assertIn(fp, html_text)

        # Run 5: finding comes back -> REOPENED
        self._write_compact([dict(finding)])
        d5 = sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="demo-db")
        self.assertEqual(d5["reopened"], 1)

    def test_duplicate_identical_lines_in_same_file_no_unique_error(self) -> None:
        dup1 = {
            "id": "F-001",
            "scanner": "opengrep",
            "category": "sast",
            "severity": "MEDIUM",
            "rule_id": "dup-rule",
            "file": "app.py",
            "line": 10,
            "message": "Repeated pattern",
            "cwe": [],
            "snippet": "10: requests.get(url, verify=False)",
        }
        dup2 = dict(dup1, id="F-002", line=42, snippet="42: requests.get(url, verify=False)")
        self._write_compact([dup1, dup2])
        d1 = sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="demo-dup")
        self.assertEqual(d1["new"], 2)
        items = list_issues(self.db)
        self.assertEqual(len(items), 2)
        self.assertNotEqual(items[0]["fingerprint"], items[1]["fingerprint"])

        # Re-run with both lines shifted down -> both stay OPEN (not NEW/FIXED)
        dup1_shifted = dict(dup1, line=20, snippet="20: requests.get(url, verify=False)")
        dup2_shifted = dict(dup2, line=52, snippet="52: requests.get(url, verify=False)")
        self._write_compact([dup1_shifted, dup2_shifted])
        d2 = sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="demo-dup")
        self.assertEqual(d2["open"], 2)
        self.assertEqual(d2["new"], 0)
        self.assertEqual(d2["fixed"], 0)

    def test_sec_auditignore_glob_patterns_and_dev_dist(self) -> None:
        (self.repo / "apps" / "web" / "dev-dist").mkdir(parents=True)
        (self.repo / "apps" / "web" / "dev-dist" / "sw.js").write_text("x", encoding="utf-8")
        (self.repo / "apps" / "web" / "gen").mkdir(parents=True)
        (self.repo / "apps" / "web" / "gen" / "out.ts").write_text("x", encoding="utf-8")
        (self.repo / "apps" / "web" / "src").mkdir(parents=True)
        (self.repo / "apps" / "web" / "src" / "main.ts").write_text("x", encoding="utf-8")
        (self.repo / ".sec-auditignore").write_text("apps/*/gen/\n", encoding="utf-8")

        hashes = scan_file_hashes(self.repo)
        self.assertIn("apps/web/src/main.ts", hashes)
        self.assertNotIn("apps/web/dev-dist/sw.js", hashes)
        self.assertNotIn("apps/web/gen/out.ts", hashes)

    def test_gitignore_respected_by_default_and_disabled_with_no_gitignore(self) -> None:
        (self.repo / "reports").mkdir()
        (self.repo / "reports" / "out.html").write_text("<html>", encoding="utf-8")
        (self.repo / ".gitignore").write_text("reports/\n*.log\n", encoding="utf-8")
        (self.repo / "debug.log").write_text("line", encoding="utf-8")

        hashes_default = scan_file_hashes(self.repo, respect_gitignore=True)
        self.assertNotIn("reports/out.html", hashes_default)
        self.assertNotIn("debug.log", hashes_default)
        self.assertIn("app.py", hashes_default)

        hashes_all = scan_file_hashes(self.repo, respect_gitignore=False)
        self.assertIn("reports/out.html", hashes_all)
        self.assertIn("debug.log", hashes_all)

    def test_apply_triage_distinguishes_hygiene_from_pure_fp_and_respects_human(self) -> None:
        (self.repo / "uv.lock").write_text("name = 'soupsieve'\nversion = '2.10'\n", encoding="utf-8")
        f_tp = {
            "id": "F-001", "scanner": "opengrep", "category": "sast", "severity": "HIGH",
            "rule_id": "sql-inj", "file": "app.py", "line": 2, "message": "SQLi", "cwe": ["CWE-89"], "snippet": "2: db.exec(q)",
        }
        f_hygiene = {
            "id": "F-002", "scanner": "trivy", "category": "sca", "severity": "HIGH",
            "rule_id": "CVE-2025-1111", "file": "uv.lock", "line": 2, "message": "soupsieve 2.10", "cwe": [], "snippet": "",
        }
        f_fp = {
            "id": "F-003", "scanner": "opengrep", "category": "sast", "severity": "MEDIUM",
            "rule_id": "xss-innerhtml", "file": "app.py", "line": 2, "message": "innerHTML", "cwe": ["CWE-79"], "snippet": "2: el.innerHTML = escapeHtml(x)",
        }
        f_human = {
            "id": "F-004", "scanner": "opengrep", "category": "sast", "severity": "HIGH",
            "rule_id": "tls-verify", "file": "auth.py", "line": 1, "message": "TLS", "cwe": [], "snippet": "1: verify=False",
        }
        self._write_compact([f_tp, f_hygiene, f_fp, f_human])
        sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="demo-triage")

        # Set explicit human decision on F-004 -> must NEVER be overwritten by LLM triage
        set_issue_status(self.db, "F-004", "ACCEPTED_RISK", reason="Human decision", src_dir=self.repo, out_dir=self.out)
        fps_by_rule = {it["rule_id"]: it["fingerprint"] for it in list_issues(self.db)}

        triage_md = (
            "<!-- sec-audit: run_id=1 compact_sha256=test phase=triage -->\n"
            "# Triage\n\nSynthèse.\n\n"
            "```json sec-audit-triage\n"
            + json.dumps(
                [
                    {"id": "F-001", "fingerprint": fps_by_rule["sql-inj"], "verdict": "VRAI_POSITIF", "action_required": True, "reason": "Injection réelle", "related_files": ["app.py"]},
                    {"id": "F-002", "fingerprint": fps_by_rule["CVE-2025-1111"], "verdict": "NON_ATTEIGNABLE", "action_required": True, "reason": "soupsieve 2.10 non utilisé en Py3.12 ; purger uv.lock", "related_files": ["uv.lock"], "evidence": [{"file": "uv.lock", "line": 2}]},
                    {"id": "F-003", "fingerprint": fps_by_rule["xss-innerhtml"], "verdict": "FAUX_POSITIF", "action_required": False, "reason": "Protégé par escapeHtml()", "related_files": ["app.py"], "evidence": [{"file": "app.py", "line": 2}]},
                    {"id": "F-004", "fingerprint": fps_by_rule["tls-verify"], "verdict": "FAUX_POSITIF", "action_required": False, "reason": "Should not override human", "related_files": ["auth.py"], "evidence": [{"file": "auth.py", "line": 1}]},
                ]
            )
            + "\n```\n"
        )
        (self.out / "TRIAGE.md").write_text(triage_md, encoding="utf-8")

        st = apply_triage_to_db(self.db, self.out, src_dir=self.repo, project_name="demo-triage")
        self.assertEqual(st["applied"], 3)
        self.assertEqual(st["true_positive"], 1)
        self.assertEqual(st["hygiene_action"], 1)
        self.assertEqual(st["false_positive"], 1)
        self.assertEqual(st["skipped_human"], 1)

        # Verify DB states: F-002 stays OPEN (hygiene), F-003 stays active (P0-3: LLM FP is suggestion), F-004 stays ACCEPTED_RISK
        by_rule = {it["rule_id"]: it for it in list_issues(self.db)}
        self.assertEqual(by_rule["CVE-2025-1111"]["status"], "OPEN")
        self.assertEqual(by_rule["CVE-2025-1111"]["triage_status"], "LLM_HYGIENE_ACTION")
        self.assertNotEqual(by_rule["xss-innerhtml"]["status"], "FALSE_POSITIVE")
        self.assertEqual(by_rule["xss-innerhtml"]["triage_status"], "LLM_FALSE_POSITIVE")
        self.assertEqual(by_rule["tls-verify"]["status"], "ACCEPTED_RISK")
        self.assertEqual(by_rule["tls-verify"]["triage_status"], "HUMAN_OVERRIDE")

        # Render final HTML: Hygiene box visible, pure FP toggle present for 1 MEDIUM LLM FP (not 2!), JSON block stripped from prose
        md_path, html_path = render_reports(self.out, "demo-triage", is_final=True)
        html_text = html_path.read_text(encoding="utf-8")
        self.assertIn("Actions d'hygiène &amp; purge de dépendances recommandées (1)", html_text)
        self.assertIn("HYGIÈNE / PURGE", html_text)
        self.assertIn("Afficher les faux positifs écartés (1)", html_text)
        self.assertNotIn("sec-audit-triage", html_text)
        self.assertIn("Actions d'hygiène & purge de dépendances recommandées (1)", md_path.read_text(encoding="utf-8"))

    def test_parse_triage_markdown_table_fallback(self) -> None:
        legacy_md = (
            "| ID | Catégorie | Sévérité | Statut | Fichier | Justification |\n"
            "| --- | --- | --- | --- | --- | --- |\n"
            "| F-009, F-010 | SCA | HIGH | **NON ATTEIGNABLE** | uv.lock | soupsieve 2.10 inutilisé en Python 3.12 |\n"
            "| F-011..F-012 | SAST | MEDIUM | FAUX POSITIF | app.js | Protégé par escapeHtml() |\n"
        )
        parsed = parse_triage_markdown(legacy_md)
        self.assertEqual(parsed["F-009"]["verdict"], "NON_ATTEIGNABLE")
        self.assertTrue(parsed["F-009"]["action_required"])
        self.assertEqual(parsed["F-010"]["verdict"], "NON_ATTEIGNABLE")
        self.assertEqual(parsed["F-011"]["verdict"], "FAUX_POSITIF")
        self.assertFalse(parsed["F-011"]["action_required"])
        self.assertEqual(parsed["F-012"]["verdict"], "FAUX_POSITIF")


if __name__ == "__main__":
    unittest.main()
