"""Unit tests for Lot 1 (sink dedup, root-cause grouping, enriched header) and Lot 2 (multi-stack test filtering & D5 controller batching)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "src"))

from sec_audit.candidates import build_candidates_report  # noqa: E402
from sec_audit.logic_audit import group_endpoints_into_batches  # noqa: E402
from sec_audit.path_utils import is_test_path, is_tooling_script_path  # noqa: E402
from sec_audit.render_report import (  # noqa: E402
    _collect_detection_findings,
    group_confirmed_by_root_cause,
    render_reports,
)


class TestMultiStackPathUtils(unittest.TestCase):
    def test_csharp_dotnet_and_vuejs_test_paths_without_false_positives(self) -> None:
        positives = [
            # C# / .NET
            "tests/MyApp.Tests/OrdersControllerTests.cs",
            "MyApp.UnitTests/Services/BillingService.cs",
            "src/Api.IntegrationTests/AuthFlow.cs",
            "OrderApiTests/Helpers/FakeDb.cs",
            "src/Orders/OrderServiceTests.cs",
            "src/Orders/OrderServiceTest.cs",
            "src/Orders/Order.Tests.cs",
            "src/Orders/OrderSpecs.cs",
            # Vue.js / JS / TS / Vitest / Jest / Cypress / Playwright / Storybook
            "frontend/src/components/UserCard.spec.vue",
            "frontend/src/components/UserCard.test.vue",
            "frontend/src/views/Login.spec.ts",
            "frontend/src/stores/__tests__/cart.ts",
            "frontend/cypress/e2e/checkout.cy.ts",
            "frontend/playwright/login.spec.ts",
            "frontend/src/components/Button.stories.ts",
            "frontend/vitest.config.ts",
            # Other stacks (Python, Java/Kotlin, Go, PHP, Ruby, Rust)
            "backend/tests/test_auth.py",
            "backend/app/orders_test.py",
            "backend/conftest.py",
            "src/test/java/com/acme/OrderController.java",
            "src/main/java/com/acme/OrderServiceTest.java",
            "src/OrderSpec.kt",
            "pkg/auth/token_test.go",
            "app/Services/OrderTest.php",
            "spec/models/order_spec.rb",
            "crates/api/src/handler_test.rs",
        ]
        for p in positives:
            self.assertTrue(is_test_path(p), f"Expected test path: {p}")

        negatives = [
            # Tricky production names containing 'test' or 'spec' substrings
            "src/Api/Controllers/ContestController.cs",
            "src/Domain/LatestPriceService.cs",
            "src/Auth/AttestationService.cs",
            "src/Billing/ProtestHandler.cs",
            "src/Orders/OrdersController.cs",
            "src/Catalog/InspectionService.cs",
            "frontend/src/components/ContestModal.vue",
            "frontend/src/stores/latestOrders.ts",
            "apps/api/src/app/modules/actors/actors.controller.ts",
            "backend/app/attestation.py",
            "pkg/contest/handler.go",
        ]
        for p in negatives:
            self.assertFalse(is_test_path(p), f"False positive test path on prod file: {p}")

    def test_tooling_script_path_detection(self) -> None:
        self.assertTrue(is_tooling_script_path("scripts/sentry-notify-deploy.mjs"))
        self.assertTrue(is_tooling_script_path("fix-imports.cjs"))
        self.assertTrue(is_tooling_script_path("mcp-wrapper.js"))
        self.assertTrue(is_tooling_script_path("frontend/vite.config.ts"))
        self.assertFalse(is_tooling_script_path("apps/api/src/orders.service.ts"))
        self.assertFalse(is_tooling_script_path("src/Api/Controllers/OrdersController.cs"))
        self.assertFalse(is_tooling_script_path("frontend/src/views/CheckoutView.vue"))


class TestLot2CandidatesAndControllerBatching(unittest.TestCase):
    def test_candidates_exclude_multistack_tests_dedup_overlap_and_deprioritize_scripts(self) -> None:
        surface = {
            "schema_version": "1.0",
            "endpoints": [
                {
                    "endpoint_id": "ep-orders",
                    "file": "src/Api/OrdersController.cs",
                    "line": 15,
                    "auth": "absent",
                    "path": "/api/orders",
                    "handler": "CreateOrder",
                }
            ],
            "sinks": [
                {"sink_id": "sk-test-cs", "kind": "sql_raw", "file": "MyApp.Tests/OrdersControllerTests.cs", "line": 40, "function": "TestSql"},
                {"sink_id": "sk-test-vue", "kind": "http_outbound", "file": "frontend/src/UserCard.spec.vue", "line": 12, "function": "mount"},
                {"sink_id": "sk-script", "kind": "os_exec", "file": "scripts/deploy.mjs", "line": 10, "function": "run"},
                {"sink_id": "sk-app", "kind": "sql_raw", "file": "src/Api/OrdersService.cs", "line": 50, "function": "Query"},
            ],
            "entrypoints_other": [],
        }
        cand_findings = [
            {"rule_id": "audit.test.vue", "file": "frontend/src/Login.spec.ts", "line": 20, "cwe": ["CWE-79"], "snippet": "a", "message": "test"},
            {"rule_id": "audit.app.1", "file": "src/Api/OrdersController.cs", "line": 22, "cwe": ["CWE-89"], "snippet": "b", "message": "r1"},
            # Overlapping rule on same file within ±2 lines and same CWE -> deduplicated
            {"rule_id": "audit.app.2", "file": "src/Api/OrdersController.cs", "line": 23, "cwe": ["CWE-89"], "snippet": "b", "message": "r2"},
            {"rule_id": "audit.vue.prod", "file": "frontend/src/views/CheckoutView.vue", "line": 30, "cwe": ["CWE-79"], "snippet": "v-html", "message": "vue xss"},
        ]
        doc, meta = build_candidates_report(cand_findings, [], surface_data=surface, max_candidates=20)
        files = [c["file"] for c in doc["candidates"]]

        self.assertEqual(meta["excluded_test_candidates"], 3)
        self.assertNotIn("MyApp.Tests/OrdersControllerTests.cs", files)
        self.assertNotIn("frontend/src/UserCard.spec.vue", files)
        self.assertNotIn("frontend/src/Login.spec.ts", files)
        # Overlapping rule on OrdersController.cs:22 & 23 collapsed to 1
        self.assertEqual(files.count("src/Api/OrdersController.cs"), 1)
        # Priority order: auth:absent (OrdersController.cs) -> app sink (OrdersService.cs) -> app audit (CheckoutView.vue) -> tooling script (scripts/deploy.mjs)
        self.assertEqual(
            files,
            [
                "src/Api/OrdersController.cs",
                "src/Api/OrdersService.cs",
                "frontend/src/views/CheckoutView.vue",
                "scripts/deploy.mjs",
            ],
        )

    def test_d5_batches_keep_single_controller_intact_across_tiers(self) -> None:
        eps = [
            # OrdersController.cs spans tiers 0, 1, 2, 3 -> should stay in ONE batch
            {"endpoint_id": "ep-1", "method": "GET", "path": "/api/orders/public", "file": "Controllers/OrdersController.cs", "auth": "absent", "id_params": []},
            {"endpoint_id": "ep-2", "method": "GET", "path": "/api/orders/{id}", "file": "Controllers/OrdersController.cs", "auth": "present", "id_params": ["id"]},
            {"endpoint_id": "ep-3", "method": "POST", "path": "/api/orders", "file": "Controllers/OrdersController.cs", "auth": "present", "id_params": []},
            {"endpoint_id": "ep-4", "method": "GET", "path": "/api/orders", "file": "Controllers/OrdersController.cs", "auth": "present", "id_params": []},
            # HealthController.cs is strictly tier 3 -> separate lower-priority batch
            {"endpoint_id": "ep-5", "method": "GET", "path": "/api/health", "file": "Controllers/HealthController.cs", "auth": "present", "id_params": []},
        ]
        batches = group_endpoints_into_batches(eps, batch_size=10)
        self.assertEqual(len(batches), 2)
        self.assertEqual([e["endpoint_id"] for e in batches[0]], ["ep-1", "ep-2", "ep-3", "ep-4"])
        self.assertEqual([e["endpoint_id"] for e in batches[1]], ["ep-5"])


class TestLot1DeduplicationRootCauseAndHeader(unittest.TestCase):
    def test_sink_deduplication_and_shared_hop_root_cause_grouping(self) -> None:
        verified = {
            "verdicts": [
                # D4 verify on physical-card-pdf.service.ts:309
                {
                    "ref": "cd-pdf-1",
                    "fingerprint": "fp-ver-pdf",
                    "verdict": "CONFIRMED",
                    "vuln_class": "ssrf",
                    "cwe": ["CWE-918"],
                    "file": "pdf.service.ts",
                    "line": 309,
                    "contextual_severity": "CRITICAL",
                    "trace": [
                        {"role": "entry", "file": "cards.controller.ts", "line": 150, "note": "POST /cards"},
                        {"role": "hop", "file": "cards.service.ts", "line": 582, "note": "pass url"},
                        {"role": "sink", "file": "pdf.service.ts", "line": 309, "note": "fetch(url)"},
                    ],
                    "remediation": "Allowlist URL host.",
                }
            ]
        }
        logic = {
            "findings": [
                # D5 logic hitting the EXACT same sink pdf.service.ts:309 from 2 endpoints -> should collapse into 1
                {
                    "ref": "ep-pdf-1",
                    "fingerprint": "fp-log-pdf-1",
                    "verdict": "CONFIRMED",
                    "vuln_class": "ssrf",
                    "cwe": ["CWE-918"],
                    "file": "pdf.service.ts",
                    "line": 309,
                    "contextual_severity": "CRITICAL",
                    "trace": [
                        {"role": "entry", "file": "cards.controller.ts", "line": 169, "note": "GET /cards/preview"},
                        {"role": "sink", "file": "pdf.service.ts", "line": 309, "note": "fetch(url)"},
                    ],
                },
                {
                    "ref": "ep-pdf-2",
                    "fingerprint": "fp-log-pdf-2",
                    "verdict": "CONFIRMED",
                    "vuln_class": "ssrf",
                    "cwe": ["CWE-918"],
                    "file": "pdf.service.ts",
                    "line": 310,
                    "contextual_severity": "HIGH",
                    "trace": [
                        {"role": "entry", "file": "cards.controller.ts", "line": 180, "note": "GET /cards/export"},
                        {"role": "sink", "file": "pdf.service.ts", "line": 310, "note": "fetch(url)"},
                    ],
                },
                # 2 distinct sinks in different services sharing the same faulty security guard hop -> 1 root cause!
                {
                    "ref": "ep-emp-1",
                    "fingerprint": "fp-idor-1",
                    "verdict": "CONFIRMED",
                    "vuln_class": "idor",
                    "cwe": ["CWE-639"],
                    "file": "employees.service.ts",
                    "line": 31,
                    "contextual_severity": "CRITICAL",
                    "trace": [
                        {"role": "entry", "file": "employees.controller.ts", "line": 26, "note": "POST /employees"},
                        {"role": "hop", "file": "guards/actor-ownership.guard.ts", "line": 50, "note": "ADMIN_TERRITORY bypass"},
                        {"role": "sink", "file": "employees.service.ts", "line": 31, "note": "create"},
                    ],
                },
                {
                    "ref": "ep-emp-2",
                    "fingerprint": "fp-idor-2",
                    "verdict": "CONFIRMED",
                    "vuln_class": "idor",
                    "cwe": ["CWE-639"],
                    "file": "employees.service.ts",
                    "line": 74,
                    "contextual_severity": "CRITICAL",
                    "trace": [
                        {"role": "entry", "file": "employees.controller.ts", "line": 32, "note": "POST /import-csv"},
                        {"role": "hop", "file": "guards/actor-ownership.guard.ts", "line": 50, "note": "ADMIN_TERRITORY bypass"},
                        {"role": "sink", "file": "employees.service.ts", "line": 74, "note": "upsert"},
                    ],
                },
                # Duplicate of employees.service.ts:74 at line 75 -> merged at sink level first
                {
                    "ref": "ep-emp-3",
                    "fingerprint": "fp-idor-3",
                    "verdict": "CONFIRMED",
                    "vuln_class": "idor",
                    "cwe": ["CWE-639"],
                    "file": "employees.service.ts",
                    "line": 75,
                    "contextual_severity": "CRITICAL",
                    "trace": [
                        {"role": "entry", "file": "employees.controller.ts", "line": 30, "note": "POST /import-csv"},
                        {"role": "hop", "file": "guards/actor-ownership.guard.ts", "line": 50, "note": "ADMIN_TERRITORY bypass"},
                        {"role": "sink", "file": "employees.service.ts", "line": 75, "note": "upsert"},
                    ],
                },
            ]
        }
        confirmed, _ = _collect_detection_findings({"findings": []}, verified_data=verified, logic_data=logic)
        # 6 raw findings -> 3 deduplicated sinks (pdf:309 x3, emp:31 x1, emp:74 x2)
        self.assertEqual(len(confirmed), 3)
        pdf_item = next(c for c in confirmed if c["file"] == "pdf.service.ts")
        self.assertEqual(pdf_item["merged_count"], 3)
        self.assertEqual(pdf_item["severity"], "CRITICAL")

        groups = group_confirmed_by_root_cause(confirmed)
        # 3 sinks -> 2 root causes: shared hop actor-ownership.guard.ts:50 (3 occurrences) + pdf.service.ts:309 (3 occurrences)
        self.assertEqual(len(groups), 2)
        idor_grp = next(g for g in groups if g["vuln_class"] == "idor")
        self.assertEqual(idor_grp["root_cause_kind"], "shared_hop")
        self.assertEqual(idor_grp["root_cause_label"], "guards/actor-ownership.guard.ts:50")
        self.assertEqual(idor_grp["total_occurrences"], 3)

    def test_report_header_shows_git_sha_gate_status_and_partial_breakdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            out = repo / ".audit-report"
            repo.mkdir()
            out.mkdir()
            (repo / "app.ts").write_text("console.log('ok');\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@t.local"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            subprocess.run(["git", "add", "app.ts"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)
            sha = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=repo, text=True).strip()

            compact = {
                "schema_version": "1.1",
                "project": "demo-header",
                "generated_at": "2026-12-30T16:00:00Z",
                "summary": {
                    "total_findings": 0,
                    "suppressed_inline": 0,
                    "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                    "by_category": {},
                    "by_scanner": {},
                    "scanner_status": {"gitleaks": "ok", "trivy": "ok", "opengrep": "partial"},
                    "files_in_error": {"opengrep": [".github/workflows/ci.yml", "scripts/dev.sh"]},
                },
                "findings": [],
            }
            (out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")
            (out / "gate.json").write_text(json.dumps({"spec": "none", "passed": True, "violations": []}), encoding="utf-8")

            md_path, html_path = render_reports(out, "demo-header", is_final=True, src_dir=repo)
            md_text = md_path.read_text(encoding="utf-8")
            html_text = html_path.read_text(encoding="utf-8")

            self.assertIn(sha, md_text)
            self.assertIn(sha, html_text)
            self.assertIn("inactif (--fail-on none)", md_text)
            self.assertIn("inactif (--fail-on none)", html_text)
            self.assertIn("0 erreur code applicatif", md_text)
            self.assertIn("0 erreur code applicatif", html_text)


if __name__ == "__main__":
    unittest.main()
