"""Unit tests for bench/score.py (D0 detection benchmark scoring)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parents[1] / "bench"
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import score  # noqa: E402


class TestBenchScore(unittest.TestCase):
    def test_matching_with_cwe_equivalence_and_line_tolerance(self) -> None:
        gt = {
            "target": "demo",
            "commit": "abc123",
            "expected": [
                {
                    "id": "d-01",
                    "vuln_class": "sqli",
                    "cwe": "CWE-89",
                    "file": "routes/login.ts",
                    "line_range": [30, 40],
                },
                {
                    "id": "d-02",
                    "vuln_class": "idor",
                    "cwe": "CWE-639",
                    "file": "routes/basket.ts",
                    "line_range": [15, 25],
                },
                {
                    "id": "d-03",
                    "vuln_class": "ssrf",
                    "cwe": "CWE-918",
                    "file": "routes/upload.ts",
                    "line_range": [20, 28],
                },
            ],
        }
        findings = [
            # Matches d-01 via CWE-89 + tolerance (+8 lines above 40 -> 48 <= 50)
            {
                "id": "F-001",
                "category": "sast",
                "rule_id": "js.sequelize.raw",
                "file": "/src/routes/login.ts",
                "line": 48,
                "cwe": ["CWE-89"],
                "fingerprint": "fp-sqli",
            },
            # Matches d-02 via equivalent CWE-863 (mapped to idor) inside range
            {
                "id": "F-002",
                "category": "logic",
                "rule_id": "llm-logic",
                "file": "routes/basket.ts",
                "line": 18,
                "cwe": ["CWE-863"],
                "fingerprint": "fp-idor",
            },
            # Outside tolerance for d-03 (line 60 vs [20, 28] ±10 -> max 38) -> FP
            {
                "id": "F-003",
                "category": "sast",
                "rule_id": "js.ssrf",
                "file": "routes/upload.ts",
                "line": 60,
                "cwe": ["CWE-918"],
                "fingerprint": "fp-ssrf-far",
            },
            # REFUTED verdict must not count as displayed or TP
            {
                "id": "F-004",
                "category": "logic",
                "rule_id": "llm-logic",
                "file": "routes/upload.ts",
                "line": 24,
                "cwe": ["CWE-918"],
                "verdict": "REFUTED",
                "fingerprint": "fp-refuted",
            },
            # SCA finding counted in displayed_total but excluded from code_findings_total precision
            {
                "id": "F-005",
                "category": "sca",
                "rule_id": "CVE-2024-0001",
                "file": "package-lock.json",
                "line": 10,
                "cwe": [],
                "fingerprint": "fp-sca",
            },
        ]

        res = score.score_findings(findings, gt, tolerance=10)
        self.assertEqual(res["expected_total"], 3)
        self.assertEqual(res["expected_matched"], 2)
        self.assertAlmostEqual(res["recall"], round(2 / 3, 4))
        self.assertEqual(res["recall_by_class"]["sqli"]["matched"], 1)
        self.assertEqual(res["recall_by_class"]["idor"]["matched"], 1)
        self.assertEqual(res["recall_by_class"]["ssrf"]["matched"], 0)
        # 3 code findings (F-001, F-002, F-003), 2 TP -> precision = 2/3
        self.assertEqual(res["code_findings_total"], 3)
        self.assertEqual(res["tp_code_findings"], 2)
        self.assertAlmostEqual(res["precision"], round(2 / 3, 4))
        # 4 displayed total (F-004 REFUTED excluded)
        self.assertEqual(res["displayed_total"], 4)
        self.assertEqual(len(res["missed"]), 1)
        self.assertEqual(res["missed"][0]["expected_id"], "d-03")

    def test_jaccard_stability(self) -> None:
        run1 = [
            {"fingerprint": "aaa", "verdict": "CONFIRMED"},
            {"fingerprint": "bbb", "verdict": "CONFIRMED"},
            {"fingerprint": "ccc", "verdict": "REFUTED"},
        ]
        run2 = [
            {"fingerprint": "aaa", "verdict": "CONFIRMED"},
            {"fingerprint": "ddd", "verdict": "CONFIRMED"},
        ]
        # Confirmed sets: {aaa, bbb} vs {aaa, ddd} -> intersection=1, union=3 -> 0.3333
        self.assertAlmostEqual(score.jaccard_stability(run1, run2), round(1 / 3, 4))
        self.assertEqual(score.jaccard_stability([], []), 1.0)

    def test_matching_via_validated_multifile_trace(self) -> None:
        gt = {
            "target": "nodegoat",
            "expected": [
                {
                    "id": "ng-03",
                    "vuln_class": "idor",
                    "cwe": "CWE-639",
                    "file": "app/routes/allocations.js",
                    "line_range": [15, 30],
                }
            ],
        }
        findings = [
            {
                "id": "F-010",
                "category": "logic",
                "verdict": "CONFIRMED",
                "vuln_class": "idor",
                "cwe": ["CWE-639"],
                "file": "app/data/allocations-dao.js",
                "line": 85,
                "trace": [
                    {"role": "entry", "file": "app/routes/index.js", "line": 63, "note": "route"},
                    {"role": "hop", "file": "app/routes/allocations.js", "line": 18, "note": "req.params.userId"},
                    {"role": "sink", "file": "app/data/allocations-dao.js", "line": 85, "note": "find"},
                ],
            }
        ]
        res = score.score_findings(findings, gt)
        self.assertEqual(res["expected_matched"], 1)
        self.assertEqual(res["recall"], 1.0)


if __name__ == "__main__":
    unittest.main()
