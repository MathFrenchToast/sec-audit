"""TDD tests for Supervisor Priority 1 fixes: R1, R10, R3, and R2."""

from __future__ import annotations

import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "src"))
sys.path.insert(0, str(ROOT_DIR / "bench"))

import score  # noqa: E402
from sec_audit.candidates import build_candidates_report, build_initial_coverage, build_rules_index  # noqa: E402
from sec_audit.reachability import annotate_sca_reachability  # noqa: E402
from sec_audit.render_report import render_reports  # noqa: E402
from sec_audit.verify import parse_verify_output, verify_candidates  # noqa: E402


def _write_script(path: Path, body: str) -> str:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return f"{sys.executable} {path} {{prompt_file}}"


class TestR10ReachabilityNeverMasksCriticalCVEs(unittest.TestCase):
    def test_ejs_view_engine_and_pg_sequelize_never_downgraded_to_info(self) -> None:
        """Exact supervisor reproduction: ejs via app.set('view engine','ejs') & pg via Sequelize."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "package.json").write_text(
                json.dumps(
                    {
                        "name": "repro-r10",
                        "dependencies": {"express": "4.18.2", "ejs": "3.1.6", "pg": "8.7.1", "unused-pkg": "1.0.0"},
                    }
                ),
                encoding="utf-8",
            )
            (src / "server.js").write_text(
                "const express = require('express');\n"
                "const app = express();\n"
                "app.set('view engine', 'ejs');\n",
                encoding="utf-8",
            )
            (src / "db.json").write_text(
                json.dumps({"dialect": "postgres", "host": "localhost"}),
                encoding="utf-8",
            )

            findings = [
                {
                    "id": "F-001",
                    "category": "sca",
                    "severity": "CRITICAL",
                    "rule_id": "CVE-2022-29078",
                    "file": "package-lock.json",
                    "message": "Package: ejs\nInstalled Version: 3.1.6\nFixed Version: 3.1.7",
                },
                {
                    "id": "F-002",
                    "category": "sca",
                    "severity": "HIGH",
                    "rule_id": "CVE-2024-9999",
                    "file": "package-lock.json",
                    "message": "Package: pg\nInstalled Version: 8.7.1\nFixed Version: 8.11.5",
                },
                {
                    "id": "F-003",
                    "category": "sca",
                    "severity": "CRITICAL",
                    "rule_id": "CVE-2024-8888",
                    "file": "package-lock.json",
                    "message": "Package: unused-pkg\nInstalled Version: 1.0.0\nFixed Version: 2.0.0",
                },
            ]
            counts = annotate_sca_reachability(findings, src_dir=src)
            self.assertEqual(counts, {"imported": 0, "not_imported": 1, "unknown": 2})

            # ejs & pg referenced as strings/config -> unknown, NEVER not_imported, severity preserved
            self.assertEqual(findings[0]["reachability"], "unknown")
            self.assertEqual(findings[0]["severity"], "CRITICAL")
            self.assertEqual(findings[1]["reachability"], "unknown")
            self.assertEqual(findings[1]["severity"], "HIGH")

            # Truly unused package -> not_imported indication ONLY, NEVER downgraded below LOW (keeps CRITICAL!)
            self.assertEqual(findings[2]["reachability"], "not_imported")
            self.assertEqual(findings[2]["severity"], "CRITICAL")


class TestR1NoCandidateVanishes(unittest.TestCase):
    def test_taint_error_audit_rule_promoted_to_detect_and_unverified_candidates_rendered(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            comm = tmp / "community" / "javascript" / "lang" / "security" / "audit"
            comm.mkdir(parents=True)
            (comm / "code-string-concat.yaml").write_text(
                "rules:\n"
                "  - id: code-string-concat\n"
                "    mode: taint\n"
                "    severity: ERROR\n"
                "    languages: [javascript]\n"
                "    metadata:\n"
                "      confidence: LOW\n",
                encoding="utf-8",
            )
            (comm / "noisy-search.yaml").write_text(
                "rules:\n"
                "  - id: noisy-search\n"
                "    severity: WARNING\n"
                "    languages: [javascript]\n"
                "    metadata:\n"
                "      confidence: LOW\n",
                encoding="utf-8",
            )

            idx = build_rules_index(tmp / "community")
            self.assertEqual(idx["rules"]["code-string-concat"]["profile"], "detect")
            self.assertEqual(idx["rules"]["noisy-search"]["profile"], "candidate")

            # Build candidates with cap=1 so 1 is kept (reason=no_llm) and 1 is trimmed (reason=cap_exceeded)
            cand_findings = [
                {"rule_id": "noisy-search", "file": "a.js", "line": 10, "cwe": ["CWE-79"], "message": "cand A"},
                {"rule_id": "noisy-search", "file": "b.js", "line": 20, "cwe": ["CWE-79"], "message": "cand B"},
            ]
            c_doc, c_meta = build_candidates_report(cand_findings, [], max_candidates=1)
            self.assertEqual(len(c_doc["trimmed_candidates"]), 1)
            self.assertEqual(c_meta["unverified_count"], 2)
            reasons = {u["reason"] for u in c_meta["unverified"]}
            self.assertEqual(reasons, {"no_llm", "cap_exceeded"})

            # Render report without LLM: both unverified candidates MUST appear in HTML & MD
            out = tmp / "out"
            out.mkdir()
            cov = build_initial_coverage(
                surface_data=None,
                candidates_meta=c_meta,
                manifest_data=None,
                compact_summary={"files_in_error": {}},
            )
            (out / "coverage.json").write_text(json.dumps(cov), encoding="utf-8")
            (out / "findings-compact.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.1",
                        "project": "r1-demo",
                        "generated_at": "2026-12-23T12:00:00Z",
                        "summary": {
                            "total_findings": 0,
                            "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                            "by_category": {},
                            "by_scanner": {},
                            "scanner_status": {"opengrep": "ok"},
                        },
                        "findings": [],
                    }
                ),
                encoding="utf-8",
            )
            md_path, html_path = render_reports(out, "r1-demo", is_final=False)
            self.assertIn("## Candidats non vérifiés (2)", md_path.read_text(encoding="utf-8"))
            self.assertIn("cap_exceeded", md_path.read_text(encoding="utf-8"))
            self.assertIn("no_llm", html_path.read_text(encoding="utf-8"))
            self.assertIn('id="unverified-candidates"', html_path.read_text(encoding="utf-8"))


class TestR3BatchBisectionAndFailureCauses(unittest.TestCase):
    def test_truncated_json_salvage_and_batch_bisection_with_failure_logging(self) -> None:
        # 1. Salvage complete verdict object from a truncated JSON array
        truncated = '```json sec-audit-verify\n[{"ref":"cd-1","verdict":"REFUTED","vuln_class":"xss","cwe":["CWE-79"],"trace":[],"base_severity":"LOW"},{"ref":"cd-2","verdi'
        rescued = parse_verify_output(truncated)
        self.assertEqual(len(rescued), 1)
        self.assertEqual(rescued[0]["ref"], "cd-1")

        # 2. Batch of 4 fails when size > 2 (empty output), succeeds when bisected to <= 2, except cd-bad which fails even at size 1
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            out = tmp / "out"
            repo.mkdir()
            out.mkdir()
            (repo / "app.js").write_text("const a = 1;\nconst b = 2;\nconst c = 3;\nconst d = 4;\n", encoding="utf-8")

            cands = [
                {"candidate_id": f"cd-{i}", "source": "opengrep-audit", "rule_id": "r.test", "file": "app.js", "line": i, "cwe": ["CWE-79"], "snippet": "", "message": f"m{i}", "related_endpoints": [], "related_sinks": []}
                for i in (1, 2, 3, 4)
            ]
            (out / "candidates.json").write_text(json.dumps({"candidates": cands, "trimmed_candidates": []}), encoding="utf-8")
            (out / "findings-compact.json").write_text(
                json.dumps({"schema_version": "1.1", "project": "r3", "summary": {}, "findings": []}),
                encoding="utf-8",
            )

            script = _write_script(
                tmp / "bisect_llm.py",
                """
import json, re, sys
from pathlib import Path
prompt = Path(sys.argv[1]).read_text(encoding="utf-8")
ids = sorted(set(re.findall(r'"candidate_id":\\s*"(cd-\\d+)"', prompt)))
# Fail whenever batch has > 2 items (forces bisection!) or contains cd-4 alone
if len(ids) > 2:
    print("Non-JSON prose response without code fence")
    sys.exit(0)
if "cd-4" in ids and len(ids) == 1:
    sys.stderr.write("simulated provider error on cd-4\\n")
    sys.exit(1)
if "cd-4" in ids:
    print("broken output")
    sys.exit(0)
verdicts = [{"ref": cid, "verdict": "REFUTED", "vuln_class": "xss", "cwe": ["CWE-79"], "trace": [{"role": "mitigation", "file": "app.js", "line": 1, "note": "constant literal"}], "base_severity": "LOW"} for cid in ids]
print("```json sec-audit-verify\\n" + json.dumps(verdicts) + "\\n```")
""",
            )

            summary = verify_candidates(
                target_repo=repo,
                out_dir=out,
                db_path=out / "sec-audit.db",
                skills_dir=ROOT_DIR / "skills",
                llm_cmd=script,
                batch_size=4,
                llm_jobs=1,
                batch_timeout="15s",
            )
            # 3 of 4 rescued by automatic bisection (4 -> 2+2 -> 1+1), only cd-4 failed terminally!
            self.assertEqual(summary["verified"], 3)
            self.assertEqual(summary["unverified"], 1)
            self.assertEqual(summary["failed_batches"], 1)

            cov = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
            self.assertEqual(len(cov["candidates"]["unverified"]), 1)
            self.assertEqual(cov["candidates"]["unverified"][0]["candidate_id"], "cd-4")
            self.assertIn("simulated provider error on cd-4", cov["candidates"]["unverified"][0]["reason"])
            self.assertEqual(len(cov["llm"]["batch_failures"]), 1)
            self.assertEqual(cov["llm"]["batch_failures"][0]["item_ids"], ["cd-4"])


class TestR2StrictBenchAndAdjudication(unittest.TestCase):
    def test_strict_vs_lenient_recall_confirmed_and_adjudication(self) -> None:
        gt = {
            "target": "demo",
            "expected": [
                {"id": "e1", "vuln_class": "idor", "cwe": "CWE-639", "file": "routes/orders.js", "line_range": [20, 22]},
                {"id": "e2", "vuln_class": "ssrf", "cwe": "CWE-918", "file": "routes/fetch.js", "line_range": [10, 12]},
            ],
        }
        findings = [
            # Wrong class (missing_authz instead of idor) + matched only on hop step -> lenient matches, STRICT rejects!
            {
                "id": "F-1",
                "category": "logic",
                "verdict": "CONFIRMED",
                "vuln_class": "missing_authz",
                "cwe": ["CWE-862"],
                "file": "dao/orders-dao.js",
                "line": 80,
                "trace": [
                    {"role": "hop", "file": "routes/orders.js", "line": 21},
                    {"role": "sink", "file": "dao/orders-dao.js", "line": 80},
                ],
            },
            # UNCERTAIN verdict on exact sink -> lenient includes in recall, STRICT & recall@CONFIRMED exclude!
            {
                "id": "F-2",
                "category": "logic",
                "verdict": "UNCERTAIN",
                "vuln_class": "ssrf",
                "cwe": ["CWE-918"],
                "file": "routes/fetch.js",
                "line": 11,
            },
            # Extra real vuln adjudicated as TP outside GT
            {
                "id": "F-3",
                "category": "sast",
                "verdict": "CONFIRMED",
                "vuln_class": "open_redirect",
                "cwe": ["CWE-601"],
                "file": "routes/index.js",
                "line": 72,
            },
            # Extra finding adjudicated as FP
            {
                "id": "F-4",
                "category": "sast",
                "verdict": "CONFIRMED",
                "rule_id": "django-no-csrf",
                "file": "views/home.html",
                "line": 10,
            },
        ]
        adj = {
            "judgments": [
                {"file": "routes/index.js", "line_range": [70, 75], "label": "TP"},
                {"file": "views/home.html", "rule_id": "django-no-csrf", "label": "FP"},
            ]
        }

        both = score.score_both(findings, gt, adjudication=adj)
        self.assertEqual(both["lenient"]["expected_matched"], 2)
        self.assertEqual(both["lenient"]["confirmed_matched"], 1)  # F-2 is UNCERTAIN
        self.assertEqual(both["strict"]["expected_matched"], 0)    # F-1 wrong class/hop, F-2 UNCERTAIN
        self.assertEqual(both["strict"]["confirmed_matched"], 0)
        # Adjudicated precision on strict confirmed pool (F-1 unreviewed, F-3 TP, F-4 FP -> 1 TP / (1 TP + 1 FP) = 0.5)
        self.assertEqual(both["strict"]["adjudicated_tp"], 1)
        self.assertEqual(both["strict"]["adjudicated_fp"], 1)
        self.assertEqual(both["strict"]["adjudicated_precision"], 0.5)


if __name__ == "__main__":
    unittest.main()
