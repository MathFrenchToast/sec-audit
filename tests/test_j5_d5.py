"""Unit tests for Jalon J5 (D5): inventory-guided business logic review."""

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

from score import jaccard_stability, score_findings  # noqa: E402
from sec_audit.issue_db import extract_llm_output_meta, list_issues, sync_findings_to_db  # noqa: E402
from sec_audit.logic_audit import (  # noqa: E402
    MAX_EXECUTIVE_SUMMARY_LINES,
    compute_logic_fingerprint,
    endpoint_priority_tier,
    group_endpoints_into_batches,
    parse_logic_output,
    prioritize_endpoints,
    resource_prefix,
    run_guided_logic_audit,
)


def _write_fake_llm_script(path: Path, body: str) -> str:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return f"{sys.executable} {path} {{prompt_file}}"


def _make_sample_repo(tmp: Path) -> tuple[Path, Path, dict]:
    repo = tmp / "repo"
    out = tmp / "out"
    (repo / "routes").mkdir(parents=True)
    out.mkdir(parents=True)

    (repo / "server.ts").write_text(
        "\n".join(
            [
                "import express from 'express';",
                "import cors from 'cors';",
                "const app = express();",
                "app.use(cors({ origin: '*', credentials: true }));",
                "app.get('/rest/basket/:id', basketHandler);",
                "app.post('/api/orders', requireAuth, createOrder);",
                "app.get('/api/health', requireAuth, healthCheck);",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "routes" / "basket.ts").write_text(
        "\n".join(
            [
                "export function basketHandler(req, res) {",
                "  const id = req.params.id;",
                "  return BasketModel.findOne({ where: { id } });",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "routes" / "orders.ts").write_text(
        "\n".join(
            [
                "export function createOrder(req, res) {",
                "  return OrderModel.create(req.body);",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    surface = {
        "schema_version": "1.0",
        "frameworks": ["express"],
        "languages": {"typescript": {"files": 3, "rules": 10, "inventory_supported": True}},
        "endpoints": [
            {
                "endpoint_id": "ep-basket-001",
                "framework": "express",
                "method": "GET",
                "path": "/rest/basket/:id",
                "file": "server.ts",
                "line": 5,
                "handler": "basketHandler",
                "auth": "absent",
                "id_params": ["id"],
            },
            {
                "endpoint_id": "ep-orders-002",
                "framework": "express",
                "method": "POST",
                "path": "/api/orders",
                "file": "server.ts",
                "line": 6,
                "handler": "createOrder",
                "auth": "present",
                "id_params": [],
            },
            {
                "endpoint_id": "ep-health-003",
                "framework": "express",
                "method": "GET",
                "path": "/api/health",
                "file": "server.ts",
                "line": 7,
                "handler": "healthCheck",
                "auth": "present",
                "id_params": [],
            },
        ],
        "sinks": [],
        "entrypoints_other": [],
    }
    (out / "surface.json").write_text(json.dumps(surface, indent=2), encoding="utf-8")
    compact = {
        "schema_version": "1.0",
        "project": "demo-app",
        "summary": {
            "total_findings": 0,
            "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "by_category": {},
            "by_scanner": {},
            "scanner_status": {"opengrep": "ok", "trivy": "ok", "gitleaks": "ok"},
        },
        "delta": {"run_id": 7},
        "findings": [],
    }
    (out / "findings-compact.json").write_text(json.dumps(compact, indent=2), encoding="utf-8")
    return repo, out, surface


class TestJ5PrioritizationAndBatching(unittest.TestCase):
    def test_endpoint_priority_tiers_and_ordering(self) -> None:
        eps = [
            {"endpoint_id": "ep-read", "method": "GET", "path": "/api/items", "auth": "present", "id_params": []},
            {"endpoint_id": "ep-write", "method": "POST", "path": "/api/items", "auth": "present", "id_params": []},
            {"endpoint_id": "ep-id", "method": "GET", "path": "/api/orders/:id", "auth": "present", "id_params": ["id"]},
            {"endpoint_id": "ep-noauth", "method": "GET", "path": "/api/public", "auth": "absent", "id_params": []},
        ]
        self.assertEqual(endpoint_priority_tier(eps[3]), 0)
        self.assertEqual(endpoint_priority_tier(eps[2]), 1)
        self.assertEqual(endpoint_priority_tier(eps[1]), 2)
        self.assertEqual(endpoint_priority_tier(eps[0]), 3)

        ordered = prioritize_endpoints(eps)
        self.assertEqual(
            [e["endpoint_id"] for e in ordered],
            ["ep-noauth", "ep-id", "ep-write", "ep-read"],
        )

    def test_resource_prefix_and_batching_respects_cap_and_tier_order(self) -> None:
        self.assertEqual(resource_prefix("/rest/basket/:id"), "basket")
        self.assertEqual(resource_prefix("/api/v2/orders/:orderId/items"), "orders")
        self.assertEqual(resource_prefix("/"), "root")

        eps = []
        # 12 tier-0 endpoints on basket, 3 tier-1 endpoints on orders, 2 tier-3 endpoints on health
        for i in range(12):
            eps.append(
                {
                    "endpoint_id": f"ep-b-{i:02d}",
                    "method": "GET",
                    "path": f"/rest/basket/{i}",
                    "file": "routes/basket.ts",
                    "auth": "absent",
                    "id_params": [],
                }
            )
        for i in range(3):
            eps.append(
                {
                    "endpoint_id": f"ep-o-{i:02d}",
                    "method": "GET",
                    "path": f"/api/orders/:id/{i}",
                    "file": "routes/orders.ts",
                    "auth": "present",
                    "id_params": ["id"],
                }
            )
        for i in range(2):
            eps.append(
                {
                    "endpoint_id": f"ep-h-{i:02d}",
                    "method": "GET",
                    "path": f"/api/health/{i}",
                    "file": "routes/health.ts",
                    "auth": "present",
                    "id_params": [],
                }
            )

        batches = group_endpoints_into_batches(eps, batch_size=10)
        self.assertTrue(all(1 <= len(b) <= 10 for b in batches))
        # Strict tier order: first two batches are tier 0 (10 + 2), third is tier 1 (3), fourth is tier 3 (2)
        self.assertEqual([len(b) for b in batches], [10, 2, 3, 2])
        self.assertTrue(all(endpoint_priority_tier(e) == 0 for e in batches[0]))
        self.assertTrue(all(endpoint_priority_tier(e) == 0 for e in batches[1]))
        self.assertTrue(all(endpoint_priority_tier(e) == 1 for e in batches[2]))
        self.assertTrue(all(endpoint_priority_tier(e) == 3 for e in batches[3]))

    def test_parse_logic_output_fenced_and_raw(self) -> None:
        raw = (
            "Voici le résultat:\n"
            "```json sec-audit-logic\n"
            '{"executive_summary": ["IDOR sur /basket/:id"], "endpoints": [{"endpoint_id": "ep-1"}], "findings": [{"ref": "ep-1"}]}\n'
            "```\n"
        )
        parsed = parse_logic_output(raw)
        self.assertEqual(parsed["executive_summary"], ["IDOR sur /basket/:id"])
        self.assertEqual(len(parsed["endpoints"]), 1)
        self.assertEqual(len(parsed["findings"]), 1)

        self.assertEqual(parse_logic_output(""), {"executive_summary": [], "endpoints": [], "findings": []})


class TestJ5GuidedAuditEngine(unittest.TestCase):
    def test_end_to_end_validation_contextual_severity_and_summary_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, out, _surface = _make_sample_repo(tmp)
            db_path = out / "sec-audit.db"

            script = _write_fake_llm_script(
                tmp / "fake_llm.py",
                """
import json, sys
from pathlib import Path
prompt = Path(sys.argv[1]).read_text(encoding="utf-8")
if '"mode": "global-config"' in prompt:
    resp = {
        "executive_summary": [f"Résumé global ligne {i}" for i in range(1, 8)],
        "endpoints": [],
        "findings": [
            {
                "ref": "global-config",
                "verdict": "CONFIRMED",
                "vuln_class": "other",
                "cwe": ["CWE-942"],
                "trace": [
                    {"role": "sink", "file": "server.ts", "line": 4, "note": "cors({ origin: '*', credentials: true })"}
                ],
                "preconditions": "tout site tiers",
                "missing_control": "CORS wildcard avec credentials activés",
                "remediation": "Restreindre origin à une allowlist explicite.",
                "base_severity": "MEDIUM",
            }
        ],
    }
else:
    resp = {
        "executive_summary": [f"Résumé endpoint ligne {i}" for i in range(1, 9)],
        "endpoints": [
            {
                "endpoint_id": "ep-basket-001",
                "status": "reviewed",
                "checks": {
                    "auth_effective": {"status": "KO", "note": "pas de middleware auth"},
                    "ownership_or_tenant": {"status": "KO", "note": "aucun contrôle userId"},
                    "role_authz": {"status": "OK"},
                    "mass_assignment": {"status": "OK"},
                    "state_transitions": {"status": "OK"},
                    "outbound_ssrf": {"status": "OK"},
                    "bounded_pagination": {"status": "OK"},
                },
            },
            {"endpoint_id": "ep-orders-002", "status": "reviewed", "checks": {}},
            {"endpoint_id": "ep-health-003", "status": "reviewed", "checks": {}},
        ],
        "findings": [],
    }
    if "ep-basket-001" in prompt:
        resp["findings"].append(
            {
                "ref": "ep-basket-001",
                "verdict": "CONFIRMED",
                "vuln_class": "idor",
                "cwe": ["CWE-639"],
                "trace": [
                    {"role": "entry", "file": "server.ts", "line": 5, "note": "GET /rest/basket/:id"},
                    {"role": "sink", "file": "routes/basket.ts", "line": 3, "note": "BasketModel.findOne sans userId"},
                ],
                "preconditions": "requête non authentifiée",
                "missing_control": "absence d'authentification et de contrôle de propriété userId",
                "remediation": "Ajouter auth + filtre UserId.",
                "base_severity": "HIGH",
            }
        )
    if "ep-orders-002" in prompt:
        # Invalid trace (escaping path ..) -> must be downgraded CONFIRMED -> UNCERTAIN
        resp["findings"].append(
            {
                "ref": "ep-orders-002",
                "verdict": "CONFIRMED",
                "vuln_class": "mass_assignment",
                "cwe": ["CWE-915"],
                "trace": [
                    {"role": "entry", "file": "server.ts", "line": 6, "note": "POST /api/orders"},
                    {"role": "sink", "file": "../outside.ts", "line": 2, "note": "traversée interdite"},
                ],
                "preconditions": "utilisateur authentifié",
                "missing_control": "filtrage explicite des champs req.body",
                "remediation": "Utiliser un DTO explicite.",
                "base_severity": "HIGH",
            }
        )
print("```json sec-audit-logic\\n" + json.dumps(resp) + "\\n```")
""",
            )

            summary = run_guided_logic_audit(
                target_repo=repo,
                out_dir=out,
                db_path=db_path,
                skills_dir=ROOT_DIR / "skills",
                llm_cmd=script,
                batch_size=10,
                llm_jobs=2,
                batch_timeout="30s",
            )

            self.assertEqual(summary["endpoints_total"], 3)
            self.assertEqual(summary["endpoints_reviewed"], 3)
            self.assertEqual(summary["endpoints_skipped"], 0)
            self.assertEqual(summary["confirmed"], 2)  # IDOR + global CORS
            self.assertEqual(summary["uncertain"], 1)  # Downgraded mass_assignment
            self.assertEqual(summary["global_config_status"], "reviewed")

            # Verify coverage.json
            cov = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
            self.assertEqual(cov["endpoints"]["total"], 3)
            self.assertEqual(cov["endpoints"]["reviewed"], 3)
            self.assertEqual(cov["endpoints"]["skipped"], [])

            # Verify findings-compact.json merged logic findings with contextual severity
            compact = json.loads((out / "findings-compact.json").read_text(encoding="utf-8"))
            logic_findings = [f for f in compact["findings"] if f["category"] == "logic"]
            self.assertEqual(len(logic_findings), 3)
            idor = next(f for f in logic_findings if f["vuln_class"] == "idor")
            self.assertEqual(idor["verdict"], "CONFIRMED")
            self.assertEqual(idor["file"], "routes/basket.ts")
            self.assertEqual(idor["line"], 3)
            # auth == absent on matched endpoint -> HIGH + 1 = CRITICAL
            self.assertEqual(idor["severity"], "CRITICAL")

            mass = next(f for f in logic_findings if f["vuln_class"] == "mass_assignment")
            self.assertEqual(mass["verdict"], "UNCERTAIN")
            self.assertIn("traversée de répertoire interdite", mass["message"])

            # Verify bench/score.py matches the IDOR expectation on the sink file/line
            gt = {
                "target": "demo",
                "expected": [
                    {
                        "id": "demo-idor",
                        "vuln_class": "idor",
                        "cwe": "CWE-639",
                        "file": "routes/basket.ts",
                        "line_range": [1, 4],
                    }
                ],
            }
            scored = score_findings(compact["findings"], gt)
            self.assertEqual(scored["expected_matched"], 1)
            self.assertEqual(scored["recall"], 1.0)

            # Verify LOGIC_AUDIT.md has run_id metadata header and strictly <= 10 executive summary bullets
            md = (out / "LOGIC_AUDIT.md").read_text(encoding="utf-8")
            meta = extract_llm_output_meta(md)
            self.assertEqual(meta.get("run_id"), "7")
            self.assertEqual(meta.get("phase"), "logic")
            exec_section = md.split("## Synthèse exécutive", 1)[1].split("## Couverture D5", 1)[0]
            bullets = [ln for ln in exec_section.splitlines() if ln.strip().startswith("- ")]
            self.assertEqual(len(bullets), MAX_EXECUTIVE_SUMMARY_LINES)

    def test_timeout_and_time_budget_record_skipped_endpoints_in_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, out, _surface = _make_sample_repo(tmp)
            db_path = out / "sec-audit.db"

            # Fake LLM sleeps 3s on ep-orders-002 (triggering 1s timeout), succeeds fast on others
            script = _write_fake_llm_script(
                tmp / "timeout_llm.py",
                """
import json, sys, time
from pathlib import Path
prompt = Path(sys.argv[1]).read_text(encoding="utf-8")
if "ep-orders-002" in prompt:
    time.sleep(3)
print("```json sec-audit-logic\\n" + json.dumps({"executive_summary": ["OK"], "endpoints": [], "findings": []}) + "\\n```")
""",
            )
            summary = run_guided_logic_audit(
                target_repo=repo,
                out_dir=out,
                db_path=db_path,
                skills_dir=ROOT_DIR / "skills",
                llm_cmd=script,
                batch_size=1,
                llm_jobs=3,
                batch_timeout="1s",
            )
            self.assertEqual(summary["endpoints_reviewed"], 2)
            self.assertEqual(summary["endpoints_skipped"], 1)
            cov = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
            self.assertEqual(cov["endpoints"]["skipped"], [{"endpoint_id": "ep-orders-002", "reason": "timeout"}])

        # Time-budget exhaustion: batch 1 takes 0.4s with time_budget_s=0.25 and workers=1 -> remaining batches skipped
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, out, _surface = _make_sample_repo(tmp)
            db_path = out / "sec-audit.db"

            script = _write_fake_llm_script(
                tmp / "slow_llm.py",
                """
import json, sys, time
time.sleep(0.35)
print("```json sec-audit-logic\\n" + json.dumps({"executive_summary": ["OK"], "endpoints": [], "findings": []}) + "\\n```")
""",
            )
            summary = run_guided_logic_audit(
                target_repo=repo,
                out_dir=out,
                db_path=db_path,
                skills_dir=ROOT_DIR / "skills",
                llm_cmd=script,
                batch_size=1,
                llm_jobs=1,
                batch_timeout="10s",
                time_budget_s=0.25,
            )
            # Tier 0 (ep-basket-001) ran first; tier 2 & tier 3 skipped due to time_budget
            self.assertEqual(summary["endpoints_reviewed"], 1)
            self.assertEqual(summary["endpoints_skipped"], 2)
            cov = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
            self.assertEqual(
                cov["endpoints"]["skipped"],
                [
                    {"endpoint_id": "ep-orders-002", "reason": "time_budget"},
                    {"endpoint_id": "ep-health-003", "reason": "time_budget"},
                ],
            )
            self.assertEqual(summary["global_config_status"], "time_budget")

    def test_sqlite_differential_cache_invalidation_and_jaccard_stability(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, out, _surface = _make_sample_repo(tmp)
            db_path = out / "sec-audit.db"
            counter_file = tmp / "calls.txt"

            script = _write_fake_llm_script(
                tmp / "counting_llm.py",
                f"""
import json, sys
from pathlib import Path
cfile = Path({str(counter_file)!r})
with cfile.open("a", encoding="utf-8") as fh:
    fh.write("call\\n")
prompt = Path(sys.argv[1]).read_text(encoding="utf-8")
findings = []
if "ep-basket-001" in prompt:
    findings.append({{
        "ref": "ep-basket-001",
        "verdict": "CONFIRMED",
        "vuln_class": "idor",
        "cwe": ["CWE-639"],
        "trace": [
            {{"role": "entry", "file": "server.ts", "line": 5, "note": "GET /rest/basket/:id"}},
            {{"role": "sink", "file": "routes/basket.ts", "line": 3, "note": "findOne sans userId"}},
        ],
        "missing_control": "check userId",
        "base_severity": "HIGH",
    }})
print("```json sec-audit-logic\\n" + json.dumps({{"executive_summary": ["OK"], "endpoints": [], "findings": findings}}) + "\\n```")
""",
            )

            # Run 1: populates cache (3 endpoint batches of size 1 + 1 global-config = 4 calls)
            s1 = run_guided_logic_audit(
                target_repo=repo,
                out_dir=out,
                db_path=db_path,
                skills_dir=ROOT_DIR / "skills",
                llm_cmd=script,
                batch_size=1,
                llm_jobs=2,
                batch_timeout="15s",
            )
            self.assertEqual(s1["cached"], 0)
            calls_after_1 = len(counter_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(calls_after_1, 4)
            run1_findings = json.loads((out / "findings-compact.json").read_text(encoding="utf-8"))["findings"]

            # Run 2: unchanged repo -> 0 new LLM calls, 100% cached, Jaccard stability == 1.0
            s2 = run_guided_logic_audit(
                target_repo=repo,
                out_dir=out,
                db_path=db_path,
                skills_dir=ROOT_DIR / "skills",
                llm_cmd=script,
                batch_size=1,
                llm_jobs=2,
                batch_timeout="15s",
            )
            self.assertEqual(s2["cached"], 3)
            self.assertEqual(s2["global_config_status"], "cached")
            calls_after_2 = len(counter_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(calls_after_2, 4)
            run2_findings = json.loads((out / "findings-compact.json").read_text(encoding="utf-8"))["findings"]
            self.assertEqual(jaccard_stability(run1_findings, run2_findings), 1.0)

            # Modify routes/basket.ts (trace file of ep-basket-001) -> only ep-basket-001 re-runs!
            (repo / "routes" / "basket.ts").write_text(
                (repo / "routes" / "basket.ts").read_text(encoding="utf-8") + "// edited\n",
                encoding="utf-8",
            )
            s3 = run_guided_logic_audit(
                target_repo=repo,
                out_dir=out,
                db_path=db_path,
                skills_dir=ROOT_DIR / "skills",
                llm_cmd=script,
                batch_size=1,
                llm_jobs=2,
                batch_timeout="15s",
            )
            self.assertEqual(s3["cached"], 2)  # ep-orders-002 and ep-health-003 still cached
            self.assertEqual(s3["global_config_status"], "cached")
            calls_after_3 = len(counter_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(calls_after_3, 5)  # +1 call only for ep-basket-001

    def test_issue_db_logic_lifecycle_never_auto_closes_and_rechecks_on_trace_change(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, out, _surface = _make_sample_repo(tmp)
            db_path = out / "sec-audit.db"

            fp_logic = compute_logic_fingerprint(
                {
                    "vuln_class": "idor",
                    "matched_endpoint_id": "ep-basket-001",
                    "trace": [{"role": "sink", "file": "routes/basket.ts", "line": 3}],
                },
                {"endpoint_id": "ep-basket-001", "file": "server.ts", "handler": "basketHandler"},
            )
            # Run 1: both a deterministic SAST finding and a logic finding are present
            compact = json.loads((out / "findings-compact.json").read_text(encoding="utf-8"))
            compact["findings"] = [
                {
                    "id": "F-001",
                    "scanner": "opengrep",
                    "category": "sast",
                    "severity": "HIGH",
                    "rule_id": "test.sqli",
                    "file": "routes/orders.ts",
                    "line": 2,
                    "message": "SQLi",
                    "cwe": ["CWE-89"],
                    "snippet": "2: return OrderModel.create(req.body);",
                },
                {
                    "id": "F-002",
                    "fingerprint": fp_logic,
                    "scanner": "llm-logic",
                    "category": "logic",
                    "severity": "CRITICAL",
                    "rule_id": "logic.idor",
                    "file": "routes/basket.ts",
                    "line": 3,
                    "message": "[CONFIRMED] absence de contrôle userId",
                    "cwe": ["CWE-639"],
                    "snippet": "",
                    "trace": [
                        {"role": "entry", "file": "server.ts", "line": 5, "note": "route"},
                        {"role": "sink", "file": "routes/basket.ts", "line": 3, "note": "sink"},
                    ],
                },
            ]
            (out / "findings-compact.json").write_text(json.dumps(compact, indent=2), encoding="utf-8")
            sync_findings_to_db(db_path, out, src_dir=repo, project_name="demo")

            issues_1 = {i["fingerprint"]: i for i in list_issues(db_path)}
            self.assertIn(fp_logic, issues_1)
            self.assertEqual(sorted(issues_1[fp_logic]["related_files"]), ["routes/basket.ts", "server.ts"])

            # Run 2: Phase 1 only (empty findings list, opengrep ok) -> SAST auto-closes to FIXED, logic NEVER auto-closes
            compact["findings"] = []
            (out / "findings-compact.json").write_text(json.dumps(compact, indent=2), encoding="utf-8")
            sync_findings_to_db(db_path, out, src_dir=repo, project_name="demo")

            issues_2 = {i["fingerprint"]: i for i in list_issues(db_path)}
            sast_issue = next(i for i in issues_2.values() if i["category"] == "sast")
            self.assertEqual(sast_issue["status"], "FIXED")
            self.assertEqual(issues_2[fp_logic]["status"], "NEW")  # Preserved, NOT FIXED!

            # Run 3: modify a trace file (server.ts) -> logic issue transitions to NEEDS_RECHECK
            (repo / "server.ts").write_text(
                (repo / "server.ts").read_text(encoding="utf-8") + "// auth middleware added\n",
                encoding="utf-8",
            )
            sync_findings_to_db(db_path, out, src_dir=repo, project_name="demo")
            issues_3 = {i["fingerprint"]: i for i in list_issues(db_path)}
            self.assertEqual(issues_3[fp_logic]["status"], "NEEDS_RECHECK")


if __name__ == "__main__":
    unittest.main()
