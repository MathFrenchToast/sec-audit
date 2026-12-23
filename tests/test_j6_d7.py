"""Unit tests for Jalon J6 (D7): detection-oriented report & mandatory coverage map."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "src"))

from sec_audit.render_report import group_sca_dependencies, render_reports  # noqa: E402


class TestJ6DetectionReport(unittest.TestCase):
    def test_complete_dataset_rendering_all_d7_sections_and_trace_excerpts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            src = tmp / "repo"
            out = tmp / "out"
            (src / "routes").mkdir(parents=True)
            out.mkdir(parents=True)

            (src / "server.ts").write_text(
                "import express from 'express';\n"
                "const app = express();\n"
                "app.get('/api/orders/:id', orderHandler);\n"
                "app.get('/admin/metrics', authMw, metricsHandler);\n",
                encoding="utf-8",
            )
            (src / "routes" / "orders.ts").write_text(
                "export function orderHandler(req, res) {\n"
                "  const id = req.params.id;\n"
                "  return OrderModel.findOne({ where: { id } });\n"
                "}\n",
                encoding="utf-8",
            )

            compact = {
                "schema_version": "1.0",
                "project": "shop-api",
                "generated_at": "2026-12-21T20:00:00Z",
                "summary": {
                    "total_findings": 4,
                    "suppressed_inline": 0,
                    "by_severity": {"CRITICAL": 2, "HIGH": 2, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                    "by_category": {"logic": 1, "sca": 3},
                    "by_scanner": {"llm-logic": 1, "trivy": 3},
                    "scanner_status": {"gitleaks": "ok", "trivy": "ok", "opengrep": "ok"},
                    "files_in_error": {"opengrep": ["src/legacy/broken.js"]},
                },
                "manifest": {
                    "scanners": {
                        "opengrep": {"status": "ok", "version": "2.2.0", "duration_s": 12},
                        "trivy": {"status": "ok", "version": "0.77.0", "duration_s": 5},
                    },
                    "rules_ref": "f1d2b562b414",
                    "exclusions": ["vendor/", "dist/"],
                },
                "delta": {"run_id": 3, "new": 2, "open": 2, "reopened": 0, "needs_recheck": 0, "fixed": 0, "suppressed_by_db": 0},
                "findings": [
                    {
                        "id": "F-001",
                        "fingerprint": "aaaa1111bbbb2222",
                        "scanner": "llm-logic",
                        "category": "logic",
                        "severity": "CRITICAL",
                        "rule_id": "logic.idor",
                        "file": "routes/orders.ts",
                        "line": 3,
                        "message": "[CONFIRMED] absence de filtre userId",
                        "cwe": ["CWE-639"],
                        "verdict": "CONFIRMED",
                        "vuln_class": "idor",
                        "trace": [
                            {"role": "entry", "file": "server.ts", "line": 3, "note": "GET /api/orders/:id"},
                            {"role": "sink", "file": "routes/orders.ts", "line": 3, "note": "OrderModel.findOne sans userId"},
                        ],
                        "preconditions": "utilisateur non authentifié",
                        "missing_control": "vérifier order.userId === req.user.id",
                        "remediation": "Ajouter le middleware auth et filtrer par req.user.id.",
                        "matched_endpoint_id": "ep-orders-1",
                    },
                    {
                        "id": "F-002",
                        "fingerprint": "sca1",
                        "scanner": "trivy",
                        "category": "sca",
                        "severity": "CRITICAL",
                        "rule_id": "CVE-2025-0001",
                        "file": "package-lock.json",
                        "line": 12,
                        "message": "Package: lodash\nInstalled Version: 4.17.15\nFixed Version: 4.17.21",
                        "cwe": ["CWE-1321"],
                    },
                    {
                        "id": "F-003",
                        "fingerprint": "sca2",
                        "scanner": "trivy",
                        "category": "sca",
                        "severity": "HIGH",
                        "rule_id": "CVE-2025-0002",
                        "file": "package-lock.json",
                        "line": 12,
                        "message": "Package: lodash\nInstalled Version: 4.17.15\nFixed Version: 4.17.21",
                        "cwe": ["CWE-400"],
                    },
                    {
                        "id": "F-004",
                        "fingerprint": "sca3",
                        "scanner": "trivy",
                        "category": "sca",
                        "severity": "HIGH",
                        "rule_id": "CVE-2025-0003",
                        "file": "requirements.txt",
                        "line": 2,
                        "message": "Package: soupsieve\nInstalled Version: 2.1.0\nFixed Version: 2.5.0",
                        "triage_status": "LLM_HYGIENE_ACTION",
                        "triage_reason": "Package inutilisé en Python 3.12 — purger du lockfile.",
                    },
                ],
            }
            (out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")

            surface = {
                "schema_version": "1.0",
                "endpoints": [
                    {"endpoint_id": "ep-orders-1", "method": "GET", "path": "/api/orders/:id", "file": "server.ts", "line": 3, "auth": "absent"},
                    {"endpoint_id": "ep-admin-2", "method": "GET", "path": "/admin/metrics", "file": "server.ts", "line": 4, "auth": "present"},
                ],
                "languages": [{"name": "elixir", "files": 3, "rules_available": 0}],
            }
            (out / "surface.json").write_text(json.dumps(surface), encoding="utf-8")

            coverage = {
                "schema_version": "1.0",
                "endpoints": {"total": 2, "reviewed": 1, "skipped": [{"endpoint_id": "ep-admin-2", "reason": "timeout"}]},
                "candidates": {"total": 12, "verified": 10, "confirmed": 0, "refuted": 9, "uncertain": 1, "dropped_count": 3, "dropped": [{"candidate_id": "cand-99"}]},
                "languages_without_rules": ["elixir"],
                "files_in_error": {"opengrep": ["src/legacy/broken.js"]},
                "excluded_paths": ["vendor/", "dist/"],
                "llm": {"batches": 4, "failed_batches": 1, "duration_s": 42.5, "cost_usd": 0.42},
            }
            (out / "coverage.json").write_text(json.dumps(coverage), encoding="utf-8")

            verified = {
                "schema_version": "1.0",
                "verdicts": [
                    {
                        "ref": "cand-01",
                        "fingerprint": "uncert1111222233",
                        "verdict": "UNCERTAIN",
                        "vuln_class": "ssrf",
                        "cwe": ["CWE-918"],
                        "file": "routes/orders.ts",
                        "line": 2,
                        "contextual_severity": "MEDIUM",
                        "downgrade_reason": "étape sink absente de la trace de preuve",
                    }
                ],
            }
            (out / "verified-candidates.json").write_text(json.dumps(verified), encoding="utf-8")

            logic_doc = {
                "schema_version": "1.0",
                "endpoints": [{"endpoint_id": "ep-orders-1", "status": "reviewed"}],
                "findings": [],
            }
            (out / "logic-audit.json").write_text(json.dumps(logic_doc), encoding="utf-8")

            md_path, html_path = render_reports(out, "shop-api", is_final=True, src_dir=src)
            md_text = md_path.read_text(encoding="utf-8")
            html_text = html_path.read_text(encoding="utf-8")

            # 1. Header: confirmed counts + one-line coverage + duration/cost
            self.assertIn("1/2 endpoints revus, 10/12 candidats vérifiés, 1 langage(s) sans règles, 1 lot(s) LLM en échec", html_text)
            self.assertIn("1/2 endpoints revus, 10/12 candidats vérifiés, 1 langage(s) sans règles, 1 lot(s) LLM en échec", md_text)
            self.assertIn("$0.4200", html_text)

            # 2. Confirmed finding with clickable trace + 3-line excerpt + preconditions/control/remediation
            self.assertIn("OrderModel.findOne({ where: { id } })", html_text)
            self.assertIn("OrderModel.findOne({ where: { id } })", md_text)
            self.assertIn("utilisateur non authentifié", html_text)
            self.assertIn("vérifier order.userId === req.user.id", html_text)
            self.assertIn("Ajouter le middleware auth", html_text)

            # 3. Uncertain finding + downgrade reason
            self.assertIn("À confirmer (1)", html_text)
            self.assertIn("étape sink absente de la trace de preuve", html_text)
            self.assertIn("étape sink absente de la trace de preuve", md_text)

            # 4. Dependency grouping + hygiene
            self.assertIn("lodash", html_text)
            self.assertIn("4.17.15", html_text)
            self.assertIn("4.17.21", html_text)
            self.assertIn("2 CVE", html_text)
            self.assertIn("soupsieve", html_text)
            self.assertIn("HYGIÈNE / PURGE", html_text)

            # 5. Mandatory coverage map (all 6 sub-items)
            self.assertIn("Carte de couverture", html_text)
            self.assertIn("skipped (timeout)", html_text)
            self.assertIn("elixir", html_text)
            self.assertIn("src/legacy/broken.js", html_text)
            self.assertIn("vendor/", html_text)
            self.assertIn("cand-99", html_text)
            self.assertNotIn("https://", html_text)

    def test_mandatory_coverage_map_present_even_when_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            compact = {
                "schema_version": "1.0",
                "project": "empty-app",
                "generated_at": "2026-12-21T20:00:00Z",
                "summary": {
                    "total_findings": 0,
                    "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                    "by_category": {},
                    "by_scanner": {},
                    "scanner_status": {"opengrep": "ok"},
                },
                "findings": [],
            }
            (out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")

            md_path, html_path = render_reports(out, "empty-app", is_final=True)
            html_text = html_path.read_text(encoding="utf-8")
            md_text = md_path.read_text(encoding="utf-8")

            self.assertIn('id="coverage-map"', html_text)
            self.assertIn("Aucun endpoint inventorié.", html_text)
            self.assertIn("## Carte de couverture", md_text)
            self.assertIn("0/0 endpoints revus, 0/0 candidats vérifiés, 0 langage(s) sans règles", md_text)

    def test_strict_html_escaping_against_xss_from_repo_and_llm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            src = tmp / "repo"
            out = tmp / "out"
            src.mkdir()
            out.mkdir()

            payload = '<script>alert("xss")</script>'
            (src / "evil.js").write_text(f"// {payload}\nconst x = 1;\n", encoding="utf-8")
            compact = {
                "schema_version": "1.0",
                "project": f"proj-{payload}",
                "generated_at": "2026-12-21T20:00:00Z",
                "summary": {
                    "total_findings": 1,
                    "by_severity": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                    "by_category": {"logic": 1},
                    "by_scanner": {"llm-logic": 1},
                    "scanner_status": {"opengrep": "ok"},
                },
                "findings": [
                    {
                        "id": "F-001",
                        "fingerprint": "xssfp1234567890a",
                        "scanner": "llm-logic",
                        "category": "logic",
                        "severity": "CRITICAL",
                        "rule_id": f"logic.{payload}",
                        "file": "evil.js",
                        "line": 1,
                        "message": payload,
                        "verdict": "CONFIRMED",
                        "vuln_class": "xss",
                        "trace": [{"role": "sink", "file": "evil.js", "line": 1, "note": payload}],
                        "preconditions": payload,
                        "missing_control": payload,
                        "remediation": payload,
                    }
                ],
            }
            (out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")
            (out / "surface.json").write_text(
                json.dumps(
                    {
                        "endpoints": [
                            {"endpoint_id": "ep-1", "method": "GET", "path": f"/{payload}", "file": "evil.js", "line": 1, "auth": "absent"}
                        ]
                    }
                ),
                encoding="utf-8",
            )

            _, html_path = render_reports(out, f"proj-{payload}", is_final=True, src_dir=src)
            html_text = html_path.read_text(encoding="utf-8")
            self.assertNotIn(payload, html_text)
            self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html_text)

    def test_group_sca_dependencies_aggregates_and_separates_hygiene(self) -> None:
        findings = [
            {
                "category": "sca",
                "severity": "CRITICAL",
                "rule_id": "CVE-1",
                "file": "package-lock.json",
                "message": "Package: axios\nInstalled Version: 0.21.0\nFixed Version: 1.7.0",
            },
            {
                "category": "sca",
                "severity": "HIGH",
                "rule_id": "CVE-2",
                "file": "package-lock.json",
                "message": "Package: axios\nInstalled Version: 0.21.0\nFixed Version: 1.7.0",
            },
            {
                "category": "sca",
                "severity": "HIGH",
                "rule_id": "CVE-3",
                "file": "requirements.txt",
                "message": "Package: unused-lib\nInstalled Version: 1.0.0\nFixed Version: 2.0.0",
                "reachability": "not_imported",
            },
            {
                "category": "sca",
                "severity": "HIGH",
                "rule_id": "CVE-4",
                "file": "requirements.txt",
                "message": "Package: legacy-lib\nInstalled Version: 1.0.0\nFixed Version: 2.0.0",
                "triage_status": "LLM_HYGIENE_ACTION",
            },
        ]
        groups, hygiene = group_sca_dependencies(findings)
        # R10: not_imported stays in upgrade groups as an indication; only LLM_HYGIENE_ACTION moves to hygiene
        self.assertEqual(len(groups), 2)
        by_pkg = {g["package"]: g for g in groups}
        self.assertEqual(by_pkg["axios"]["cve_count"], 2)
        self.assertEqual(by_pkg["axios"]["by_severity"], {"CRITICAL": 1, "HIGH": 1})
        self.assertEqual(by_pkg["unused-lib"]["reachability"], "not_imported")
        self.assertEqual(len(hygiene), 1)
        self.assertEqual(hygiene[0]["rule_id"], "CVE-4")


if __name__ == "__main__":
    unittest.main()
