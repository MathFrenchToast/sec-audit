"""TDD unit tests for D2 attack-surface cartography (stack auto-detection, surface.json, ID stability, issue_db)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sec_audit.issue_db import sync_findings_to_db
from sec_audit.surface import (
    build_surface_from_opengrep_json,
    compute_endpoint_id,
    compute_sink_id,
    detect_repo_stack,
    extract_path_params,
    select_inventory_rulesets,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_INV = REPO_ROOT / "tests" / "fixtures" / "inventory"
INVENTORY_RULES_DIR = REPO_ROOT / "rulesets" / "inventory"


class TestD2SurfaceCartography(unittest.TestCase):
    def test_auto_detect_repo_stack_and_ruleset_selection(self) -> None:
        # Express TypeScript fixture
        st_exp = detect_repo_stack(FIXTURES_INV / "express")
        langs_exp = {l["name"]: l for l in st_exp["languages"]}
        self.assertIn("typescript", langs_exp)
        self.assertTrue(langs_exp["typescript"]["inventory_supported"])
        self.assertIn("express", st_exp["frameworks_detected"])
        rules_exp = [p.name for p in select_inventory_rulesets(st_exp, INVENTORY_RULES_DIR)]
        self.assertEqual(rules_exp, ["express-nestjs.yaml", "sinks.yaml"])

        # Python Web fixture
        st_py = detect_repo_stack(FIXTURES_INV / "python-web")
        self.assertIn("fastapi", st_py["frameworks_detected"])
        self.assertIn("django", st_py["frameworks_detected"])
        rules_py = [p.name for p in select_inventory_rulesets(st_py, INVENTORY_RULES_DIR)]
        self.assertEqual(rules_py, ["python-web.yaml", "sinks.yaml"])

        # Java Spring fixture
        st_java = detect_repo_stack(FIXTURES_INV / "java-spring")
        self.assertIn("spring", st_java["frameworks_detected"])
        rules_java = [p.name for p in select_inventory_rulesets(st_java, INVENTORY_RULES_DIR)]
        self.assertEqual(rules_java, ["java-spring.yaml", "sinks.yaml"])

        # Unsupported language (Elixir) reported clearly with inventory_supported=False
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / "app.ex").write_text("defmodule A do end\n", encoding="utf-8")
            st_ex = detect_repo_stack(tdir)
            self.assertEqual(st_ex["languages"][0]["name"], "elixir")
            self.assertFalse(st_ex["languages"][0]["inventory_supported"])
            self.assertEqual(select_inventory_rulesets(st_ex, INVENTORY_RULES_DIR), [])

    def test_surface_auth_states_present_absent_unknown_and_id_params(self) -> None:
        stack = detect_repo_stack(FIXTURES_INV / "express")

        # 1. Without global auth: route with authMiddleware -> present, route without -> absent
        og_no_global = {
            "results": [
                {
                    "path": "/src/app.ts",
                    "start": {"line": 4},
                    "extra": {
                        "lines": "app.get('/api/users/:id', authMiddleware, getUser)",
                        "metadata": {"sec-audit-inventory": "endpoint", "framework": "express"},
                        "metavars": {
                            "$METHOD": {"abstract_content": "get"},
                            "$PATH": {"abstract_content": "'/api/users/:id'"},
                            "$...MW": {"abstract_content": "authMiddleware"},
                            "$HANDLER": {"abstract_content": "getUser"},
                        },
                    },
                },
                {
                    "path": "/src/app.ts",
                    "start": {"line": 5},
                    "extra": {
                        "lines": "app.post('/api/public/login', loginUser)",
                        "metadata": {"sec-audit-inventory": "endpoint", "framework": "express"},
                        "metavars": {
                            "$METHOD": {"abstract_content": "post"},
                            "$PATH": {"abstract_content": "'/api/public/login'"},
                            "$...MW": {"abstract_content": ""},
                            "$HANDLER": {"abstract_content": "loginUser"},
                        },
                    },
                },
                {
                    "path": "/src/app.ts",
                    "start": {"line": 9},
                    "extra": {
                        "lines": "return db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)",
                        "metadata": {"sec-audit-inventory": "sink", "kind": "sql_raw"},
                        "metavars": {},
                    },
                },
            ]
        }
        surf1 = build_surface_from_opengrep_json(og_no_global, FIXTURES_INV / "express", stack)
        self.assertEqual(surf1["schema_version"], "1.0")
        by_path = {e["path"]: e for e in surf1["endpoints"]}
        self.assertEqual(by_path["/api/users/:id"]["auth"], "present")
        self.assertEqual(by_path["/api/users/:id"]["id_params"], ["id"])
        self.assertEqual(by_path["/api/public/login"]["auth"], "absent")
        self.assertEqual(by_path["/api/public/login"]["id_params"], [])
        self.assertEqual(len(surf1["sinks"]), 1)
        self.assertEqual(surf1["sinks"][0]["kind"], "sql_raw")
        self.assertEqual(surf1["sinks"][0]["function"], "getUser")

        # 2. With global auth middleware: route without explicit route auth -> unknown (never guessed!)
        og_with_global = {
            "results": og_no_global["results"]
            + [
                {
                    "path": "/src/app.ts",
                    "start": {"line": 3},
                    "extra": {
                        "lines": "app.use(jwtAuth())",
                        "metadata": {"sec-audit-inventory": "global_auth", "framework": "express"},
                        "metavars": {"$MW": {"abstract_content": "jwtAuth()"}},
                    },
                }
            ]
        }
        surf2 = build_surface_from_opengrep_json(og_with_global, FIXTURES_INV / "express", stack)
        by_path2 = {e["path"]: e for e in surf2["endpoints"]}
        self.assertEqual(by_path2["/api/users/:id"]["auth"], "present")
        self.assertEqual(by_path2["/api/public/login"]["auth"], "unknown")

    def test_endpoint_and_sink_ids_are_stable_across_line_shifts(self) -> None:
        stack = {"languages": [], "frameworks_detected": ["express"]}
        r1 = {
            "results": [
                {
                    "path": "/src/routes/users.ts",
                    "start": {"line": 12},
                    "extra": {
                        "lines": "app.get('/api/users/:id', getUser)",
                        "metadata": {"sec-audit-inventory": "endpoint", "framework": "express"},
                        "metavars": {
                            "$METHOD": {"abstract_content": "get"},
                            "$PATH": {"abstract_content": "'/api/users/:id'"},
                            "$HANDLER": {"abstract_content": "getUser"},
                        },
                    },
                },
                {
                    "path": "/src/db.ts",
                    "start": {"line": 40},
                    "extra": {
                        "lines": "db.query(q)",
                        "metadata": {"sec-audit-inventory": "sink", "kind": "sql_raw"},
                        "metavars": {},
                    },
                },
            ]
        }
        # Same route & sink shifted down by +50 blank lines
        r2 = json.loads(json.dumps(r1))
        r2["results"][0]["start"]["line"] = 62
        r2["results"][1]["start"]["line"] = 90

        s1 = build_surface_from_opengrep_json(r1, None, stack)
        s2 = build_surface_from_opengrep_json(r2, None, stack)
        self.assertEqual(s1["endpoints"][0]["endpoint_id"], s2["endpoints"][0]["endpoint_id"])
        self.assertEqual(s1["sinks"][0]["sink_id"], s2["sinks"][0]["sink_id"])
        self.assertTrue(s1["endpoints"][0]["endpoint_id"].startswith("ep-"))
        self.assertEqual(len(s1["endpoints"][0]["endpoint_id"]), len("ep-") + 16)
        self.assertEqual(
            extract_path_params("/api/{tenantId}/orders/:orderId/<int:item_id>"),
            ["tenantId", "orderId", "item_id"],
        )

    def test_issue_db_uses_surface_json_for_core_security_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            out = repo / ".audit-report"
            db = out / "sec-audit.db"
            repo.mkdir()
            out.mkdir()
            # Filename has NO security keyword ('billing.py') but IS listed in surface.json!
            (repo / "billing.py").write_text("def pay(): return 1\n", encoding="utf-8")
            (repo / "readme_notes.py").write_text("x = 1\n", encoding="utf-8")

            compact = {
                "schema_version": "1.1",
                "project": "surface-db-test",
                "generated_at": "2026-12-20T12:00:00Z",
                "summary": {
                    "total_findings": 0,
                    "suppressed_inline": 0,
                    "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                    "by_category": {},
                    "by_scanner": {},
                    "scanner_status": {"gitleaks": "ok", "trivy": "ok", "opengrep": "ok"},
                },
                "sbom": {"present": False, "components_count": 0, "vulnerabilities_count": 0, "licenses": {}},
                "findings": [],
            }
            (out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")
            surface = {
                "schema_version": "1.0",
                "languages": [],
                "frameworks_detected": [],
                "endpoints": [
                    {
                        "endpoint_id": compute_endpoint_id("fastapi", "billing.py", "POST", "/pay"),
                        "framework": "fastapi",
                        "method": "POST",
                        "path": "/pay",
                        "file": "billing.py",
                        "line": 1,
                        "handler": "pay",
                        "middlewares": [],
                        "auth": "absent",
                        "id_params": [],
                    }
                ],
                "sinks": [{"sink_id": compute_sink_id("sql_raw", "billing.py", "pay"), "kind": "sql_raw", "file": "billing.py", "line": 1, "function": "pay"}],
                "entrypoints_other": [],
            }
            (out / "surface.json").write_text(json.dumps(surface), encoding="utf-8")

            # Run 1
            sync_findings_to_db(db, out, src_dir=repo, project_name="surface-db-test")

            # Run 2: change non-surface file -> core_security_changed must be False
            (repo / "readme_notes.py").write_text("x = 2\n", encoding="utf-8")
            d2 = sync_findings_to_db(db, out, src_dir=repo, project_name="surface-db-test")
            self.assertFalse(d2["core_security_changed"])

            # Run 3: change surface file 'billing.py' (not matching old keyword heuristic) -> True!
            (repo / "billing.py").write_text("def pay(): return 2\n", encoding="utf-8")
            d3 = sync_findings_to_db(db, out, src_dir=repo, project_name="surface-db-test")
            self.assertTrue(d3["core_security_changed"])


if __name__ == "__main__":
    unittest.main()
