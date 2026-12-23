"""Unit tests for J4: D3 (detect vs candidate separation & prioritization) and D4 (parallel verification, trace checks, contextual severity, SQLite cache)."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

from sec_audit.candidates import build_candidates_report, build_rules_index, classify_finding_profile
from sec_audit.issue_db import sync_findings_to_db
from sec_audit.normalize import build_compact_report
from sec_audit.verify import compute_contextual_severity, validate_trace, verify_candidates


class TestD3RuleClassificationAndCandidates(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.comm_dir = self.root / "community"
        self.cust_dir = self.root / "custom"
        (self.comm_dir / "python" / "lang" / "security").mkdir(parents=True)
        (self.comm_dir / "python" / "lang" / "security" / "audit").mkdir(parents=True)
        self.cust_dir.mkdir(parents=True)

        (self.comm_dir / "python" / "lang" / "security" / "high.yaml").write_text(
            "rules:\n  - id: py-sqli-high\n    languages: [python]\n    metadata:\n      confidence: HIGH\n      cwe: ['CWE-89']\n",
            encoding="utf-8",
        )
        (self.comm_dir / "python" / "lang" / "security" / "low.yaml").write_text(
            "rules:\n  - id: py-low-rule\n    languages: [python]\n    metadata:\n      confidence: LOW\n      cwe: ['CWE-79']\n",
            encoding="utf-8",
        )
        (self.comm_dir / "python" / "lang" / "security" / "audit" / "aud.yaml").write_text(
            "rules:\n  - id: py-audit-rule\n    languages: [python]\n    metadata:\n      confidence: HIGH\n      cwe: ['CWE-918']\n",
            encoding="utf-8",
        )
        (self.cust_dir / "my.yaml").write_text(
            "rules:\n  - id: sec-audit.custom-rule\n    languages: [python]\n    metadata:\n      confidence: LOW\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_rules_index_classifies_detect_vs_candidate(self) -> None:
        idx = build_rules_index(self.comm_dir, self.cust_dir)
        self.assertEqual(idx["summary"]["detect"], 2)  # py-sqli-high + custom
        self.assertEqual(idx["summary"]["candidate"], 2)  # py-low-rule + py-audit-rule

        self.assertEqual(
            classify_finding_profile(
                {"scanner": "opengrep", "category": "sast", "rule_id": "rules.community.python.lang.security.py-sqli-high"},
                idx,
            ),
            "detect",
        )
        self.assertEqual(
            classify_finding_profile(
                {"scanner": "opengrep", "category": "sast", "rule_id": "rules.community.python.lang.security.py-low-rule"},
                idx,
            ),
            "candidate",
        )
        self.assertEqual(
            classify_finding_profile(
                {"scanner": "opengrep", "category": "sast", "rule_id": "rules.community.python.lang.security.audit.py-audit-rule"},
                idx,
            ),
            "candidate",
        )
        # Custom rules & secret category always stay in detect
        self.assertEqual(
            classify_finding_profile(
                {"scanner": "opengrep", "category": "sast", "rule_id": "rules.custom.sec-audit.custom-rule"},
                idx,
            ),
            "detect",
        )
        self.assertEqual(
            classify_finding_profile(
                {"scanner": "opengrep", "category": "secret", "rule_id": "rules.community.python.lang.security.audit.py-audit-rule"},
                idx,
            ),
            "detect",
        )

    def test_candidates_prioritization_sink_inventory_and_cap(self) -> None:
        surface = {
            "schema_version": "1.0",
            "languages": [{"name": "python", "files": 3, "rules_available": 10, "inventory_supported": True}],
            "endpoints": [
                {"endpoint_id": "ep-public", "file": "public.py", "line": 5, "auth": "absent", "path": "/open", "handler": "open_ep"},
                {"endpoint_id": "ep-auth", "file": "priv.py", "line": 5, "auth": "present", "path": "/priv", "handler": "priv_ep"},
            ],
            "sinks": [
                {"sink_id": "sk-ssrf", "kind": "http_outbound", "file": "priv.py", "line": 20, "function": "fetch"},
            ],
            "entrypoints_other": [],
        }
        cand_findings = [
            {"rule_id": "audit.low", "file": "misc.py", "line": 10, "cwe": ["CWE-601"], "snippet": "a", "message": "low"},
            {"rule_id": "audit.pub", "file": "public.py", "line": 12, "cwe": ["CWE-79"], "snippet": "b", "message": "pub"},
        ]
        doc, meta = build_candidates_report(cand_findings, [], surface_data=surface, max_candidates=2)
        self.assertEqual(doc["total_generated"], 3)  # 2 audit + 1 uncovered sink-inventory
        self.assertEqual(len(doc["candidates"]), 2)
        self.assertEqual(doc["trimmed_count"], 1)
        self.assertEqual(meta["trimmed_count"], 1)
        # Priority order: (0) auth:absent endpoint (public.py) -> (1) sink-inventory (priv.py) -> (2) misc.py trimmed!
        self.assertEqual(doc["candidates"][0]["file"], "public.py")
        self.assertEqual(doc["candidates"][1]["source"], "sink-inventory")
        self.assertEqual(doc["candidates"][1]["file"], "priv.py")

    def test_normalize_splits_detect_and_writes_candidates_and_coverage(self) -> None:
        repo = self.root / "repo"
        out = self.root / "out"
        repo.mkdir()
        out.mkdir()
        (repo / "app.py").write_text("x = eval(a)\ny = cur.execute(b)\n", encoding="utf-8")

        idx = build_rules_index(self.comm_dir, self.cust_dir)
        idx_path = self.root / "rules-index.json"
        idx_path.write_text(json.dumps(idx), encoding="utf-8")

        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Opengrep", "rules": []}},
                    "results": [
                        {
                            "ruleId": "rules.community.python.lang.security.py-sqli-high",
                            "level": "error",
                            "message": {"text": "SQLi high"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/src/app.py"}, "region": {"startLine": 2}}}],
                        },
                        {
                            "ruleId": "rules.community.python.lang.security.audit.py-audit-rule",
                            "level": "warning",
                            "message": {"text": "Audit SSRF"},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/src/app.py"}, "region": {"startLine": 1}}}],
                        },
                    ],
                }
            ],
        }
        (out / "opengrep.sarif").write_text(json.dumps(sarif), encoding="utf-8")
        compact = build_compact_report(out, "d3-demo", src_dir=repo, rules_index_path=idx_path)
        self.assertEqual(compact["summary"]["total_findings"], 1)
        self.assertEqual(compact["findings"][0]["rule_id"], "rules.community.python.lang.security.py-sqli-high")
        self.assertTrue((out / "candidates.json").is_file())
        self.assertTrue((out / "coverage.json").is_file())
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
        self.assertEqual(len(cands["candidates"]), 1)
        self.assertEqual(cands["candidates"][0]["rule_id"], "rules.community.python.lang.security.audit.py-audit-rule")


class TestD4VerifyTraceSeverityParallelAndCache(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.out = self.repo / ".audit-report"
        self.db = self.out / "sec-audit.db"
        self.skills = Path(__file__).resolve().parents[1] / "skills"
        self.repo.mkdir()
        self.out.mkdir()

        (self.repo / "routes.py").write_text(
            "def route_a():\n    return svc_a()\n\ndef route_b():\n    return svc_b()\n",
            encoding="utf-8",
        )
        (self.repo / "service.py").write_text(
            "def svc_a(q):\n    return db.execute(q)\n\ndef svc_b(u):\n    return requests.get(u)\n",
            encoding="utf-8",
        )
        (self.root / "outside.txt").write_text("SECRET_OUTSIDE\n", encoding="utf-8")
        os.symlink(self.root / "outside.txt", self.repo / "escape_link.py")

        self.surface = {
            "schema_version": "1.0",
            "languages": [{"name": "python", "files": 2, "rules_available": 10, "inventory_supported": True}],
            "endpoints": [
                {"endpoint_id": "ep-a", "file": "routes.py", "line": 1, "auth": "absent", "path": "/api/a", "handler": "route_a"},
                {"endpoint_id": "ep-b", "file": "routes.py", "line": 4, "auth": "present", "path": "/admin/b", "handler": "route_b"},
            ],
            "sinks": [],
            "entrypoints_other": [],
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_validate_trace_all_cases(self) -> None:
        cand = {"candidate_id": "cd-1", "file": "service.py", "line": 2, "cwe": ["CWE-89"]}

        # 1. Valid trace matching surface endpoint (auth:absent -> HIGH + 1 = CRITICAL)
        v_ok = validate_trace(
            {
                "ref": "cd-1",
                "verdict": "CONFIRMED",
                "vuln_class": "sqli",
                "cwe": ["CWE-89"],
                "base_severity": "HIGH",
                "trace": [
                    {"role": "entry", "file": "routes.py", "line": 1, "note": "entry"},
                    {"role": "sink", "file": "service.py", "line": 2, "note": "sink"},
                ],
            },
            cand,
            self.surface,
            self.repo,
        )
        self.assertEqual(v_ok["verdict"], "CONFIRMED")
        self.assertFalse(v_ok["uninventoried_entry"])
        self.assertEqual(v_ok["contextual_severity"], "CRITICAL")

        # 2. Entry not in surface.json -> stays CONFIRMED with uninventoried_entry=True & no severity boost
        v_uninv = validate_trace(
            {
                "ref": "cd-1",
                "verdict": "CONFIRMED",
                "vuln_class": "sqli",
                "cwe": ["CWE-89"],
                "base_severity": "MEDIUM",
                "trace": [
                    {"role": "entry", "file": "service.py", "line": 1, "note": "unknown entry"},
                    {"role": "sink", "file": "service.py", "line": 2, "note": "sink"},
                ],
            },
            cand,
            self.surface,
            self.repo,
        )
        self.assertEqual(v_uninv["verdict"], "CONFIRMED")
        self.assertTrue(v_uninv["uninventoried_entry"])
        self.assertEqual(v_uninv["contextual_severity"], "MEDIUM")

        # 3. Invalid traces must downgrade CONFIRMED -> UNCERTAIN
        invalid_traces = [
            ("missing_file", [{"role": "sink", "file": "ghost.py", "line": 1, "note": "x"}]),
            ("line_oob", [{"role": "sink", "file": "service.py", "line": 999, "note": "x"}]),
            ("dotdot", [{"role": "sink", "file": "../outside.txt", "line": 1, "note": "x"}]),
            ("escaping_symlink", [{"role": "sink", "file": "escape_link.py", "line": 1, "note": "x"}]),
            ("sink_mismatch", [{"role": "entry", "file": "routes.py", "line": 1, "note": "e"}, {"role": "sink", "file": "routes.py", "line": 2, "note": "wrong file"}]),
        ]
        for label, tr in invalid_traces:
            with self.subTest(case=label):
                v = validate_trace(
                    {"ref": "cd-1", "verdict": "CONFIRMED", "vuln_class": "sqli", "cwe": ["CWE-89"], "base_severity": "HIGH", "trace": tr},
                    cand,
                    self.surface,
                    self.repo,
                )
                self.assertEqual(v["verdict"], "UNCERTAIN")
                self.assertTrue(v["downgrade_reason"])

    def test_contextual_severity_table(self) -> None:
        cases = [
            ("MEDIUM", {"auth": "absent", "path": "/api/items"}, False, ["routes.py"], "HIGH"),
            ("CRITICAL", {"auth": "absent", "path": "/api/items"}, False, ["routes.py"], "CRITICAL"),
            ("HIGH", {"auth": "present", "path": "/admin/users"}, False, ["routes.py"], "MEDIUM"),
            ("HIGH", {"auth": "present", "path": "/internal/sync"}, False, ["routes.py"], "MEDIUM"),
            ("INFO", {"auth": "present", "path": "/admin/users"}, False, ["routes.py"], "INFO"),
            ("HIGH", {"auth": "absent", "path": "/api/items"}, True, ["routes.py"], "HIGH"),
            ("CRITICAL", {"auth": "absent", "path": "/api/items"}, False, ["tests/test_api.py"], "INFO"),
        ]
        for base, ep, uninv, files, expected in cases:
            with self.subTest(base=base, ep=ep, uninv=uninv, files=files):
                self.assertEqual(
                    compute_contextual_severity(base, matched_endpoint=ep, uninventoried_entry=uninv, trace_files=files),
                    expected,
                )

    def test_parallel_batches_with_one_timeout_and_sqlite_cache_reuse(self) -> None:
        # Prepare findings-compact.json (1 detect finding) + surface.json + candidates.json (3 distinct files -> 3 batches with batch_size=1)
        (self.repo / "timeout_mod.py").write_text("def slow():\n    return eval(x)\n", encoding="utf-8")
        compact = {
            "schema_version": "1.1",
            "project": "d4-parallel",
            "generated_at": "2026-12-21T12:00:00Z",
            "summary": {
                "total_findings": 1,
                "suppressed_inline": 0,
                "by_severity": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                "by_category": {"sast": 1},
                "by_scanner": {"opengrep": 1},
                "scanner_status": {"gitleaks": "ok", "trivy": "ok", "opengrep": "ok"},
            },
            "sbom": {"present": False, "components_count": 0, "vulnerabilities_count": 0, "licenses": {}},
            "findings": [
                {
                    "id": "F-001",
                    "scanner": "opengrep",
                    "category": "sast",
                    "severity": "HIGH",
                    "rule_id": "detect.sqli",
                    "file": "routes.py",
                    "line": 1,
                    "message": "Detect finding",
                    "cwe": ["CWE-89"],
                    "snippet": "",
                }
            ],
        }
        (self.out / "findings-compact.json").write_text(json.dumps(compact), encoding="utf-8")
        (self.out / "surface.json").write_text(json.dumps(self.surface), encoding="utf-8")
        sync_findings_to_db(self.db, self.out, src_dir=self.repo, project_name="d4-parallel")

        # Verify PRAGMA user_version migrated to >= 2
        conn = sqlite3.connect(str(self.db))
        try:
            ver = conn.execute("PRAGMA user_version").fetchone()[0]
        finally:
            conn.close()
        self.assertGreaterEqual(ver, 2)

        candidates_doc = {
            "schema_version": "1.0",
            "max_candidates": 400,
            "total_generated": 3,
            "trimmed_count": 0,
            "candidates": [
                {"candidate_id": "cd-ok1", "source": "opengrep-audit", "rule_id": "audit.sqli", "file": "service.py", "line": 2, "cwe": ["CWE-89"], "snippet": "", "message": "sqli", "related_endpoints": ["ep-a"], "related_sinks": []},
                {"candidate_id": "cd-ref", "source": "sink-inventory", "rule_id": "sink.http_outbound", "file": "service.py", "line": 5, "cwe": ["CWE-918"], "snippet": "", "message": "ssrf", "related_endpoints": ["ep-b"], "related_sinks": []},
                {"candidate_id": "cd-slow", "source": "opengrep-audit", "rule_id": "audit.eval", "file": "timeout_mod.py", "line": 2, "cwe": ["CWE-94"], "snippet": "", "message": "eval", "related_endpoints": [], "related_sinks": []},
            ],
        }
        (self.out / "candidates.json").write_text(json.dumps(candidates_doc), encoding="utf-8")

        # Fake provider script: counts invocations, sleeps 10s on cd-slow, returns CONFIRMED on cd-ok1 and REFUTED on cd-ref
        calls_log = self.root / "calls.log"
        fake_llm = self.root / "fake_verify.py"
        fake_llm.write_text(
            f"""#!/usr/bin/env python3
import json, sys, time
from pathlib import Path
prompt = sys.stdin.read()
with open({str(calls_log)!r}, "a", encoding="utf-8") as fh:
    fh.write("CALL\\n")
if "cd-slow" in prompt:
    time.sleep(10)
out = []
if "cd-ok1" in prompt:
    out.append({{
        "ref": "cd-ok1",
        "verdict": "CONFIRMED",
        "vuln_class": "sqli",
        "cwe": ["CWE-89"],
        "trace": [
            {{"role": "entry", "file": "routes.py", "line": 1, "note": "route_a"}},
            {{"role": "sink", "file": "service.py", "line": 2, "note": "db.execute"}}
        ],
        "preconditions": "unauthenticated",
        "missing_control": "parameterized query",
        "remediation": "use placeholders",
        "base_severity": "HIGH"
    }})
if "cd-ref" in prompt:
    out.append({{
        "ref": "cd-ref",
        "verdict": "REFUTED",
        "vuln_class": "ssrf",
        "cwe": ["CWE-918"],
        "trace": [
            {{"role": "mitigation", "file": "service.py", "line": 4, "note": "URL allowlist checked before call"}}
        ],
        "preconditions": "",
        "missing_control": "",
        "remediation": "",
        "base_severity": "MEDIUM"
    }})
print("```json sec-audit-verify\\n" + json.dumps(out) + "\\n```")
""",
            encoding="utf-8",
        )

        # Run 1: 3 batches in parallel (batch_size=1, llm_jobs=3, timeout=1s) -> cd-slow times out, other 2 succeed!
        summary1 = verify_candidates(
            target_repo=self.repo,
            out_dir=self.out,
            db_path=self.db,
            skills_dir=self.skills,
            llm_cmd=f"{sys.executable} {fake_llm}",
            batch_size=1,
            llm_jobs=3,
            batch_timeout="1s",
        )
        self.assertEqual(summary1["confirmed"], 1)
        self.assertEqual(summary1["refuted"], 1)
        self.assertEqual(summary1["failed_batches"], 1)
        self.assertEqual(summary1["cached"], 0)

        cov = json.loads((self.out / "coverage.json").read_text(encoding="utf-8"))
        self.assertEqual(cov["candidates"]["confirmed"], 1)
        self.assertEqual(cov["candidates"]["refuted"], 1)
        self.assertEqual(cov["llm"]["failed_batches"], 1)

        # Detect finding stays intact, CONFIRMED added with contextual_severity=CRITICAL, REFUTED not displayed
        updated_compact = json.loads((self.out / "findings-compact.json").read_text(encoding="utf-8"))
        self.assertEqual(len(updated_compact["findings"]), 2)
        verified_f = [f for f in updated_compact["findings"] if f["scanner"] == "llm-verify"][0]
        self.assertEqual(verified_f["severity"], "CRITICAL")
        self.assertEqual(verified_f["verdict"], "CONFIRMED")

        # Run 2 with only the 2 cached candidates (unchanged files) -> 100% cache HIT, 0 new LLM calls!
        calls_before = len(calls_log.read_text(encoding="utf-8").splitlines())
        candidates_doc["candidates"] = candidates_doc["candidates"][:2]
        (self.out / "candidates.json").write_text(json.dumps(candidates_doc), encoding="utf-8")

        summary2 = verify_candidates(
            target_repo=self.repo,
            out_dir=self.out,
            db_path=self.db,
            skills_dir=self.skills,
            llm_cmd=f"{sys.executable} {fake_llm}",
            batch_size=1,
            llm_jobs=2,
            batch_timeout="2s",
        )
        calls_after = len(calls_log.read_text(encoding="utf-8").splitlines())
        self.assertEqual(summary2["cached"], 2)
        self.assertEqual(calls_after, calls_before)

        # Run 3: modify service.py -> cache invalidated -> LLM called again!
        (self.repo / "service.py").write_text(
            "def svc_a(q):\n    return db.execute(q)  # modified\n\ndef svc_b(u):\n    return requests.get(u)\n",
            encoding="utf-8",
        )
        summary3 = verify_candidates(
            target_repo=self.repo,
            out_dir=self.out,
            db_path=self.db,
            skills_dir=self.skills,
            llm_cmd=f"{sys.executable} {fake_llm}",
            batch_size=1,
            llm_jobs=2,
            batch_timeout="2s",
        )
        self.assertEqual(summary3["cached"], 0)
        self.assertGreater(len(calls_log.read_text(encoding="utf-8").splitlines()), calls_after)


if __name__ == "__main__":
    unittest.main()
