"""Scoring engine for sec-audit detection benchmark (D0, pure Python stdlib).

Matches normalized findings (or structured verified verdicts) against ground-truth
expectations using:
- normalized relative file path equality;
- compatible vuln_class OR CWE via an explicit equivalence table;
- line number within expected line_range ± tolerance (default ±10 lines).

Computes per-class recall, confirmed-finding precision, displayed count, and
run-to-run Jaccard stability.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

LINE_TOLERANCE_DEFAULT = 10

# Canonical vulnerability classes -> equivalent CWE IDs and rule/keyword hints
CLASS_TO_CWES: dict[str, set[str]] = {
    "sqli": {"CWE-89", "CWE-564"},
    "nosqli": {"CWE-943", "CWE-89"},
    "idor": {"CWE-639", "CWE-284", "CWE-285", "CWE-863", "CWE-862"},
    "missing_authz": {"CWE-862", "CWE-863", "CWE-285", "CWE-284", "CWE-306"},
    "mass_assignment": {"CWE-915"},
    "ssrf": {"CWE-918"},
    "path_traversal": {"CWE-22", "CWE-23", "CWE-36", "CWE-73"},
    "xss": {"CWE-79", "CWE-80", "CWE-83"},
    "deserialization": {"CWE-502"},
    "code_injection": {"CWE-94", "CWE-95", "CWE-96", "CWE-1336"},
    "command_injection": {"CWE-78", "CWE-77", "CWE-88"},
    "xxe": {"CWE-611", "CWE-776"},
    "open_redirect": {"CWE-601"},
    "race": {"CWE-362", "CWE-367"},
    "crypto_weak": {"CWE-326", "CWE-327", "CWE-328", "CWE-330", "CWE-347"},
    "secret": {"CWE-798", "CWE-259", "CWE-321"},
}

CWE_TO_CLASSES: dict[str, set[str]] = defaultdict(set)
for _cls, _cwes in CLASS_TO_CWES.items():
    for _cwe in _cwes:
        CWE_TO_CLASSES[_cwe].add(_cls)

# Keyword hints on rule_id/message when CWE metadata is missing
CLASS_RULE_KEYWORDS: dict[str, tuple[str, ...]] = {
    "sqli": ("sql-injection", "sqli", "sequelize", "raw-query", "tainted-sql"),
    "nosqli": ("nosql", "mongodb", "mongo", "$where"),
    "idor": ("idor", "bola", "ownership", "object-level"),
    "missing_authz": ("authz", "bfla", "authorization", "missing-auth"),
    "mass_assignment": ("mass-assignment", "mass_assignment"),
    "ssrf": ("ssrf", "server-side-request"),
    "path_traversal": ("path-traversal", "path-join", "zip-slip", "zipslip", "directory-traversal", "sendfile"),
    "xss": ("xss", "cross-site-scripting", "innerhtml", "dangerouslysetinnerhtml"),
    "deserialization": ("deserial", "pickle", "yaml-load", "unsafe-yaml"),
    "code_injection": ("eval", "code-injection", "vm-runincontext", "ssti", "template-injection"),
    "command_injection": ("command-injection", "os-exec", "runtime-exec", "child-process", "shell-injection"),
    "xxe": ("xxe", "noent", "xml-external", "libxml"),
    "open_redirect": ("open-redirect", "express-open-redirect", "res-redirect"),
    "race": ("race-condition", "toctou"),
    "secret": ("secret", "hardcoded-password", "api-key", "credential"),
}

CWE_EXTRACT_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def normalize_rel_path(path: str) -> str:
    """Normalize a repository-relative path for cross-tool comparison."""
    p = (path or "").strip().replace("\\", "/")
    for prefix in ("file://", "/src/", "./"):
        if p.startswith(prefix):
            p = p[len(prefix) :]
    return p.lstrip("/")


def extract_finding_cwes(finding: dict[str, Any]) -> set[str]:
    """Extract normalized CWE-NNN identifiers from a finding or verdict dict."""
    cwes: set[str] = set()
    raw = finding.get("cwe")
    if isinstance(raw, str):
        cwes.update(m.upper() for m in CWE_EXTRACT_RE.findall(raw))
    elif isinstance(raw, list):
        for item in raw:
            cwes.update(m.upper() for m in CWE_EXTRACT_RE.findall(str(item)))
    return cwes


def infer_finding_classes(finding: dict[str, Any]) -> set[str]:
    """Infer canonical vulnerability classes from vuln_class, CWEs, and rule_id."""
    classes: set[str] = set()
    explicit = str(finding.get("vuln_class") or "").strip().lower()
    if explicit:
        classes.add(explicit)
    for cwe in extract_finding_cwes(finding):
        classes.update(CWE_TO_CLASSES.get(cwe, set()))
    rule_text = f"{finding.get('rule_id', '')} {finding.get('message', '')}".lower()
    for cls, kws in CLASS_RULE_KEYWORDS.items():
        if any(kw in rule_text for kw in kws):
            classes.add(cls)
    return classes


def is_class_or_cwe_compatible(finding: dict[str, Any], expected: dict[str, Any]) -> bool:
    """Return True if finding matches expected vuln_class or CWE via equivalence table."""
    exp_cls = str(expected.get("vuln_class") or "").strip().lower()
    exp_cwe = str(expected.get("cwe") or "").strip().upper()

    finding_cwes = extract_finding_cwes(finding)
    finding_classes = infer_finding_classes(finding)

    if exp_cls and exp_cls in finding_classes:
        return True
    if exp_cwe and exp_cwe in finding_cwes:
        return True
    # Cross-check equivalence set of expected class
    if exp_cls and exp_cls in CLASS_TO_CWES:
        if finding_cwes & CLASS_TO_CWES[exp_cls]:
            return True
    # Cross-check equivalence classes of expected CWE
    if exp_cwe and exp_cwe in CWE_TO_CLASSES:
        if finding_classes & CWE_TO_CLASSES[exp_cwe]:
            return True
    return False


def is_line_in_range(line: int | None, line_range: list[int] | tuple[int, int] | None, tolerance: int = LINE_TOLERANCE_DEFAULT) -> bool:
    """Return True if line falls within [start - tolerance, end + tolerance]."""
    if not line_range or len(line_range) < 2:
        return True
    if line is None:
        return False
    lo = int(line_range[0]) - tolerance
    hi = int(line_range[1]) + tolerance
    return lo <= int(line) <= hi


def matches_expectation(
    finding: dict[str, Any],
    expected: dict[str, Any],
    tolerance: int = LINE_TOLERANCE_DEFAULT,
) -> bool:
    """Return True if a finding (or any step in its validated proof trace) matches an expected vulnerability."""
    if not is_class_or_cwe_compatible(finding, expected):
        return False
    e_path = normalize_rel_path(str(expected.get("file") or ""))
    if not e_path:
        return False
    f_path = normalize_rel_path(str(finding.get("file") or ""))
    if f_path == e_path and is_line_in_range(finding.get("line"), expected.get("line_range"), tolerance=tolerance):
        return True
    for step in finding.get("trace") or []:
        if not isinstance(step, dict):
            continue
        st_path = normalize_rel_path(str(step.get("file") or ""))
        if st_path == e_path and is_line_in_range(step.get("line"), expected.get("line_range"), tolerance=tolerance):
            return True
    return False


def is_confirmed_finding(finding: dict[str, Any]) -> bool:
    """Return True if finding is considered confirmed / displayed (not REFUTED / human FP)."""
    verdict = str(finding.get("verdict") or "").upper()
    if verdict == "REFUTED":
        return False
    lstatus = str(finding.get("lifecycle_status") or finding.get("status") or "").upper()
    if lstatus in ("FALSE_POSITIVE", "FIXED"):
        return False
    return True


def finding_identity_key(finding: dict[str, Any]) -> str:
    """Build a stable comparison key for Jaccard stability between two runs."""
    fp = str(finding.get("fingerprint") or "").strip()
    if fp:
        return fp
    f_path = normalize_rel_path(str(finding.get("file") or ""))
    cls = sorted(infer_finding_classes(finding))
    cls_tok = cls[0] if cls else str(finding.get("rule_id") or "unknown")
    line_bucket = (int(finding["line"]) // 5) if isinstance(finding.get("line"), int) else 0
    return f"{f_path}|{cls_tok}|{line_bucket}"


def jaccard_stability(run_a: Iterable[dict[str, Any]], run_b: Iterable[dict[str, Any]]) -> float:
    """Compute Jaccard similarity index of confirmed findings across two identical runs."""
    set_a = {finding_identity_key(f) for f in run_a if is_confirmed_finding(f)}
    set_b = {finding_identity_key(f) for f in run_b if is_confirmed_finding(f)}
    if not set_a and not set_b:
        return 1.0
    union = set_a | set_b
    return round(len(set_a & set_b) / len(union), 4) if union else 1.0


def score_findings(
    findings: list[dict[str, Any]],
    ground_truth: dict[str, Any],
    tolerance: int = LINE_TOLERANCE_DEFAULT,
    code_only_precision: bool = True,
) -> dict[str, Any]:
    """Score normalized findings against a ground-truth document.

    When code_only_precision=True (default), precision is computed over code/logic
    findings (sast, logic, secret, dast) so SCA/license noise doesn't distort SAST/logic precision,
    while total_displayed still reports all displayed findings.
    """
    expected_list: list[dict[str, Any]] = list(ground_truth.get("expected") or [])
    confirmed = [f for f in findings if is_confirmed_finding(f)]

    matched_expected_ids: set[str] = set()
    matched_finding_indices: set[int] = set()
    matches_detail: list[dict[str, Any]] = []

    for exp in expected_list:
        exp_id = str(exp.get("id") or "")
        hit_indices = [
            idx for idx, f in enumerate(confirmed)
            if matches_expectation(f, exp, tolerance=tolerance)
        ]
        if hit_indices:
            matched_expected_ids.add(exp_id)
            matched_finding_indices.update(hit_indices)
            matches_detail.append(
                {
                    "expected_id": exp_id,
                    "vuln_class": exp.get("vuln_class"),
                    "file": exp.get("file"),
                    "matched_count": len(hit_indices),
                    "matched_rules": sorted({str(confirmed[i].get("rule_id") or "") for i in hit_indices}),
                }
            )

    missed = [
        {
            "expected_id": exp.get("id"),
            "vuln_class": exp.get("vuln_class"),
            "cwe": exp.get("cwe"),
            "file": exp.get("file"),
            "line_range": exp.get("line_range"),
        }
        for exp in expected_list
        if str(exp.get("id") or "") not in matched_expected_ids
    ]

    # Per-class recall
    by_class_total: dict[str, int] = defaultdict(int)
    by_class_hit: dict[str, int] = defaultdict(int)
    for exp in expected_list:
        cls = str(exp.get("vuln_class") or "other").lower()
        by_class_total[cls] += 1
        if str(exp.get("id") or "") in matched_expected_ids:
            by_class_hit[cls] += 1

    recall_by_class = {
        cls: {
            "matched": by_class_hit[cls],
            "total": by_class_total[cls],
            "recall": round(by_class_hit[cls] / by_class_total[cls], 4) if by_class_total[cls] else 0.0,
        }
        for cls in sorted(by_class_total.keys())
    }

    total_expected = len(expected_list)
    total_matched = len(matched_expected_ids)
    overall_recall = round(total_matched / total_expected, 4) if total_expected else 0.0

    # Precision over confirmed code findings (or all confirmed findings if code_only_precision=False)
    if code_only_precision:
        denom_indices = [
            i for i, f in enumerate(confirmed)
            if str(f.get("category") or "sast").lower() in ("sast", "logic", "dast")
        ]
    else:
        denom_indices = list(range(len(confirmed)))

    tp_findings = sum(1 for i in denom_indices if i in matched_finding_indices)
    precision = round(tp_findings / len(denom_indices), 4) if denom_indices else 0.0

    return {
        "target": ground_truth.get("target", "unknown"),
        "commit": ground_truth.get("commit", ""),
        "expected_total": total_expected,
        "expected_matched": total_matched,
        "recall": overall_recall,
        "recall_by_class": recall_by_class,
        "displayed_total": len(confirmed),
        "code_findings_total": len(denom_indices),
        "tp_code_findings": tp_findings,
        "precision": precision,
        "matched": matches_detail,
        "missed": missed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score sec-audit findings-compact.json against ground truth")
    parser.add_argument("--findings", type=Path, required=True, help="Path to findings-compact.json")
    parser.add_argument("--ground-truth", type=Path, required=True, help="Path to ground_truth/<target>.json")
    parser.add_argument("--tolerance", type=int, default=LINE_TOLERANCE_DEFAULT, help="Line tolerance (default: 10)")
    parser.add_argument("--json", action="store_true", help="Print full JSON result")
    args = parser.parse_args(argv)

    compact = json.loads(args.findings.read_text(encoding="utf-8"))
    gt = json.loads(args.ground_truth.read_text(encoding="utf-8"))
    result = score_findings(compact.get("findings") or [], gt, tolerance=args.tolerance)

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(
            f"[score] {result['target']}: rappel={result['expected_matched']}/{result['expected_total']} "
            f"({result['recall']*100:.1f}%) | précision(code)={result['precision']*100:.1f}% "
            f"({result['tp_code_findings']}/{result['code_findings_total']}) | affichés={result['displayed_total']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
