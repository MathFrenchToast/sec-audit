"""Unit tests for Jalon J7 (D6.1-D6.4): CI/CD, supply chain, SCA reachability, and framework misconfigs."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "src"))

from sec_audit.reachability import annotate_sca_reachability  # noqa: E402
from sec_audit.render_report import render_reports  # noqa: E402

D6_RULE_FILES = (
    ROOT_DIR / "rulesets" / "custom" / "cicd-security.yaml",
    ROOT_DIR / "rulesets" / "custom" / "supply-chain.yaml",
    ROOT_DIR / "rulesets" / "custom" / "framework-misconfig.yaml",
)
D6_FIXTURES_DIR = ROOT_DIR / "tests" / "fixtures" / "d6"


def _has_docker_sec_audit_image() -> bool:
    if not shutil.which("docker"):
        return False
    res = subprocess.run(
        ["docker", "image", "inspect", "sec-audit:local"],
        capture_output=True,
        check=False,
    )
    return res.returncode == 0


class TestD63DeterministicSCAReachability(unittest.TestCase):
    def test_npm_and_python_reachability_classification_and_hygiene_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            src = tmp / "repo"
            out = tmp / "out"
            (src / "src").mkdir(parents=True)
            (src / "tests").mkdir(parents=True)
            out.mkdir(parents=True)

            # JS/TS manifests & app code (imports express, does NOT import lodash or dev-only mocha)
            (src / "package.json").write_text(
                json.dumps(
                    {
                        "name": "demo",
                        "dependencies": {"express": "4.18.0", "lodash": "4.17.15"},
                        "devDependencies": {"mocha": "9.0.0"},
                    }
                ),
                encoding="utf-8",
            )
            (src / "src" / "server.js").write_text("const express = require('express');\n", encoding="utf-8")
            # Importing mocha ONLY in tests must NOT count as imported in application code!
            (src / "tests" / "server.test.js").write_text("const mocha = require('mocha');\n", encoding="utf-8")

            # Python manifests & app code (imports bs4 via PyPI alias beautifulsoup4, does NOT import soupsieve)
            (src / "requirements.txt").write_text("beautifulsoup4==4.12.0\nsoupsieve==2.1.0\n", encoding="utf-8")
            (src / "src" / "scraper.py").write_text("from bs4 import BeautifulSoup\n", encoding="utf-8")

            findings = [
                {
                    "id": "F-001",
                    "category": "sca",
                    "severity": "HIGH",
                    "rule_id": "CVE-2024-0001",
                    "file": "package-lock.json",
                    "message": "Package: express\nInstalled Version: 4.18.0\nFixed Version: 4.19.2",
                },
                {
                    "id": "F-002",
                    "category": "sca",
                    "severity": "CRITICAL",
                    "rule_id": "CVE-2024-0002",
                    "file": "package-lock.json",
                    "message": "Package: lodash\nInstalled Version: 4.17.15\nFixed Version: 4.17.21",
                },
                {
                    "id": "F-003",
                    "category": "sca",
                    "severity": "HIGH",
                    "rule_id": "CVE-2024-0003",
                    "file": "package-lock.json",
                    "message": "Package: mocha\nInstalled Version: 9.0.0\nFixed Version: 10.2.0",
                },
                {
                    # Transitive dependency (not in package.json dependencies/devDependencies) -> must stay unknown!
                    "id": "F-004",
                    "category": "sca",
                    "severity": "HIGH",
                    "rule_id": "CVE-2024-0004",
                    "file": "package-lock.json",
                    "message": "Package: minimist\nInstalled Version: 1.2.5\nFixed Version: 1.2.6",
                },
                {
                    # PyPI alias: beautifulsoup4 -> bs4 imported in src/scraper.py
                    "id": "F-005",
                    "category": "sca",
                    "severity": "MEDIUM",
                    "rule_id": "CVE-2024-0005",
                    "file": "requirements.txt",
                    "message": "Package: beautifulsoup4\nInstalled Version: 4.12.0\nFixed Version: 4.12.3",
                },
                {
                    # Direct dep in requirements.txt never imported -> not_imported -> INFO
                    "id": "F-006",
                    "category": "sca",
                    "severity": "HIGH",
                    "rule_id": "CVE-2024-0006",
                    "file": "requirements.txt",
                    "message": "Package: soupsieve\nInstalled Version: 2.1.0\nFixed Version: 2.5.0",
                },
            ]

            counts = annotate_sca_reachability(findings, src_dir=src)
            self.assertEqual(counts, {"imported": 2, "not_imported": 3, "unknown": 1})

            by_id = {f["id"]: f for f in findings}
            self.assertEqual(by_id["F-001"]["reachability"], "imported")
            self.assertEqual(by_id["F-001"]["severity"], "HIGH")
            self.assertEqual(by_id["F-001"]["reachability_files"], ["src/server.js"])

            self.assertEqual(by_id["F-002"]["reachability"], "not_imported")
            self.assertEqual(by_id["F-002"]["severity"], "INFO")
            self.assertEqual(by_id["F-002"]["original_severity"], "CRITICAL")

            self.assertEqual(by_id["F-003"]["reachability"], "not_imported")
            self.assertEqual(by_id["F-003"]["severity"], "INFO")

            self.assertEqual(by_id["F-004"]["reachability"], "unknown")
            self.assertEqual(by_id["F-004"]["severity"], "HIGH")

            self.assertEqual(by_id["F-005"]["reachability"], "imported")
            self.assertEqual(by_id["F-005"]["severity"], "MEDIUM")

            self.assertEqual(by_id["F-006"]["reachability"], "not_imported")
            self.assertEqual(by_id["F-006"]["severity"], "INFO")
            self.assertEqual(by_id["F-006"]["original_severity"], "HIGH")

            # Verify D7 report groups imported/unknown upgrades and places not_imported into Hygiene
            compact = {
                "schema_version": "1.1",
                "project": "reach-demo",
                "generated_at": "2026-12-22T15:00:00Z",
                "summary": {
                    "total_findings": len(findings),
                    "by_severity": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 1, "LOW": 0, "INFO": 3},
                    "by_category": {"sca": len(findings)},
                    "by_scanner": {"trivy": len(findings)},
                    "scanner_status": {"trivy": "ok"},
                    "sca_reachability": counts,
                },
                "findings": findings,
            }
            (out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")
            md_path, html_path = render_reports(out, "reach-demo", is_final=True, src_dir=src)
            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("Actions d'hygiène &amp; purge de dépendances recommandées (3)", html_text)
            self.assertIn("soupsieve", md_path.read_text(encoding="utf-8"))

    def test_go_java_and_csharp_reachability(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "go.mod").write_text(
                "module example.com/app\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgithub.com/unused/lib v0.1.0\n)\n",
                encoding="utf-8",
            )
            (src / "main.go").write_text('package main\nimport (\n\t"github.com/gin-gonic/gin"\n)\n', encoding="utf-8")
            (src / "App.java").write_text("import org.apache.logging.log4j.LogManager;\nclass App {}\n", encoding="utf-8")
            (src / "Program.cs").write_text("using Newtonsoft.Json;\nclass Program {}\n", encoding="utf-8")

            findings = [
                {
                    "id": "G1",
                    "category": "sca",
                    "severity": "HIGH",
                    "file": "go.mod",
                    "message": "Package: github.com/gin-gonic/gin\nInstalled Version: v1.9.0\nFixed Version: v1.9.1",
                },
                {
                    "id": "G2",
                    "category": "sca",
                    "severity": "HIGH",
                    "file": "go.mod",
                    "message": "Package: github.com/unused/lib\nInstalled Version: v0.1.0\nFixed Version: v0.2.0",
                },
                {
                    "id": "J1",
                    "category": "sca",
                    "severity": "CRITICAL",
                    "file": "pom.xml",
                    "message": "Package: org.apache.logging.log4j:log4j-core\nInstalled Version: 2.14.1\nFixed Version: 2.17.1",
                },
                {
                    "id": "C1",
                    "category": "sca",
                    "severity": "HIGH",
                    "file": "app.csproj",
                    "message": "Package: Newtonsoft.Json\nInstalled Version: 12.0.1\nFixed Version: 13.0.1",
                },
            ]
            counts = annotate_sca_reachability(findings, src_dir=src)
            self.assertEqual(counts, {"imported": 3, "not_imported": 1, "unknown": 0})
            self.assertEqual(findings[1]["reachability"], "not_imported")
            self.assertEqual(findings[1]["severity"], "INFO")


class TestD61D62D64OpengrepRulesAndFixtures(unittest.TestCase):
    def test_rules_validate_and_match_positive_negative_fixtures_via_opengrep(self) -> None:
        if not _has_docker_sec_audit_image():
            self.skipTest("Image Docker sec-audit:local non disponible.")

        # 1. opengrep scan --validate on all three D6 rulesets
        for rule_file in D6_RULE_FILES:
            res = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--entrypoint",
                    "opengrep",
                    "-v",
                    f"{ROOT_DIR / 'rulesets' / 'custom'}:/rules:ro",
                    "sec-audit:local",
                    "scan",
                    "--validate",
                    "--config",
                    f"/rules/{rule_file.name}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"Validation Opengrep échouée pour {rule_file.name}:\n{res.stdout}\n{res.stderr}",
            )

        # 2. Scan positive fixtures: every rule in D6.1/D6.2/D6.4 must fire at least once
        expected_rule_ids = {
            "sec-audit.cicd.gha-script-injection",
            "sec-audit.cicd.gha-pull-request-target-checkout",
            "sec-audit.cicd.gha-unpinned-action",
            "sec-audit.cicd.azdo-script-injection",
            "sec-audit.cicd.azdo-unpinned-task",
            "sec-audit.supply-chain.npm-lifecycle-scripts",
            "sec-audit.supply-chain.curl-wget-pipe-shell",
            "sec-audit.supply-chain.dockerfile-unpinned-base-image",
            "sec-audit.supply-chain.alt-package-registry",
            "sec-audit.framework.python-debug-enabled",
            "sec-audit.framework.spring-debug-enabled",
            "sec-audit.framework.js-cors-wildcard-credentials",
            "sec-audit.framework.python-cors-wildcard-credentials",
            "sec-audit.framework.spring-cors-wildcard-credentials",
            "sec-audit.framework.spring-csrf-disabled",
            "sec-audit.framework.django-csrf-exempt",
            "sec-audit.framework.js-insecure-session-cookie",
            "sec-audit.framework.python-insecure-cookie",
            "sec-audit.framework.js-hardcoded-session-jwt-secret",
            "sec-audit.framework.python-hardcoded-secret-key",
            "sec-audit.framework.python-jwt-verify-disabled",
            "sec-audit.framework.java-jwt-unsigned-parse",
            "sec-audit.framework.js-jwt-alg-none",
            "sec-audit.framework.python-jwt-alg-none",
        }

        def _scan_dir(target_dir: Path) -> set[str]:
            res = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--entrypoint",
                    "opengrep",
                    "-v",
                    f"{ROOT_DIR / 'rulesets' / 'custom'}:/rules:ro",
                    "-v",
                    f"{target_dir}:/target:ro",
                    "sec-audit:local",
                    "scan",
                    "--config",
                    "/rules/cicd-security.yaml",
                    "--config",
                    "/rules/supply-chain.yaml",
                    "--config",
                    "/rules/framework-misconfig.yaml",
                    "--no-git-ignore",
                    "--json",
                    "--quiet",
                    "/target",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"Opengrep scan error:\n{res.stderr}")
            data = json.loads(res.stdout)
            matched: set[str] = set()
            for r in data.get("results") or []:
                cid = str(r.get("check_id") or "")
                # Opengrep prefixes check_id with config path (e.g. rules.sec-audit.cicd...)
                for exp in expected_rule_ids:
                    if cid == exp or cid.endswith("." + exp):
                        matched.add(exp)
            return matched

        pos_hits = _scan_dir(D6_FIXTURES_DIR / "positive")
        missing = sorted(expected_rule_ids - pos_hits)
        self.assertEqual(missing, [], f"Règles D6 non déclenchées sur fixtures positives : {missing}")

        neg_hits = _scan_dir(D6_FIXTURES_DIR / "negative")
        self.assertEqual(neg_hits, set(), f"Faux positifs sur fixtures négatives : {sorted(neg_hits)}")


if __name__ == "__main__":
    unittest.main()
