"""Scoring engine for sec-audit detection benchmark (D0 / R2, pure Python stdlib).

Supports two scoring modes (always publishable side-by-side via `score_both()`):
- **Strict mode (`--strict`)**:
  - Line tolerance: ±3 lines (default)
  - Exact vulnerability class (no `idor ≈ missing_authz` conflation)
  - Sink-only matching (`finding["file"]/line` or `role == "sink"` step only)
  - CONFIRMED findings only (`UNCERTAIN` excluded from `recall@CONFIRMED`)
- **Lenient mode (default legacy)**:
  - Line tolerance: ±10 lines
  - Equivalence CWE/class table & multi-file trace step matching
  - Still reports `recall_confirmed` (`recall@CONFIRMED`) separately from `recall`!

Also supports optional TP/FP adjudication files (`bench/adjudication/<target>.json`)
to compute realistic `adjudicated_precision = TP / (TP + FP)` alongside raw
`ground_truth_precision`, plus run-to-run Jaccard stability.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

LINE_TOLERANCE_DEFAULT = 10
LINE_TOLERANCE_STRICT = 3

# Lenient canonical vulnerability classes -> equivalent CWE IDs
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
    "cicd_injection": {"CWE-94", "CWE-77", "CWE-829"},
}

# Strict disjoint per-class CWE sets (no idor ≈ missing_authz, no sqli ≈ nosqli conflation)
STRICT_CLASS_TO_CWES: dict[str, set[str]] = {
    "sqli": {"CWE-89", "CWE-564"},
    "nosqli": {"CWE-943"},
    "idor": {"CWE-639"},
    "missing_authz": {"CWE-862", "CWE-863", "CWE-285", "CWE-306"},
    "mass_assignment": {"CWE-915"},
    "ssrf": {"CWE-918"},
    "path_traversal": {"CWE-22", "CWE-23", "CWE-36"},
    "xss": {"CWE-79", "CWE-80"},
    "deserialization": {"CWE-502"},
    "code_injection": {"CWE-94", "CWE-95", "CWE-96", "CWE-1336"},
    "command_injection": {"CWE-78", "CWE-77"},
    "xxe": {"CWE-611"},
    "open_redirect": {"CWE-601"},
    "race": {"CWE-362", "CWE-367"},
    "crypto_weak": {"CWE-326", "CWE-327", "CWE-328", "CWE-330", "CWE-347"},
    "secret": {"CWE-798", "CWE-259", "CWE-321"},
    "cicd_injection": {"CWE-94", "CWE-829"},
}

CWE_TO_CLASSES: dict[str, set[str]] = defaultdict(set)
for _cls, _cwes in CLASS_TO_CWES.items():
    for _cwe in _cwes:
        CWE_TO_CLASSES[_cwe].add(_cls)

STRICT_CWE_TO_CLASSES: dict[str, set[str]] = defaultdict(set)
for _cls, _cwes in STRICT_CLASS_TO_CWES.items():
    for _cwe in _cwes:
        STRICT_CWE_TO_CLASSES[_cwe].add(_cls)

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
    "cicd_injection": ("gha-script-injection", "azdo-script-injection", "pull-request-target"),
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


def infer_finding_classes(finding: dict[str, Any], *, strict: bool = False) -> set[str]:
    """Infer canonical vulnerability classes from vuln_class, CWEs, and (in lenient mode) rule keywords."""
    classes: set[str] = set()
    explicit = str(finding.get("vuln_class") or "").strip().lower()
    if explicit and explicit != "other":
        classes.add(explicit)
        if strict:
            # In strict mode, an explicit vuln_class takes precedence (do NOT conflate idor <-> missing_authz)
            return classes

    cwe_map = STRICT_CWE_TO_CLASSES if strict else CWE_TO_CLASSES
    for cwe in extract_finding_cwes(finding):
        classes.update(cwe_map.get(cwe, set()))

    if not strict or not classes:
        rule_text = f"{finding.get('rule_id', '')} {finding.get('message', '')}".lower()
        for cls, kws in CLASS_RULE_KEYWORDS.items():
            if any(kw in rule_text for kw in kws):
                classes.add(cls)
    return classes


def is_class_or_cwe_compatible(
    finding: dict[str, Any],
    expected: dict[str, Any],
    *,
    strict: bool = False,
) -> bool:
    """Return True if finding matches expected vuln_class or CWE (disjoint in strict mode)."""
    exp_cls = str(expected.get("vuln_class") or "").strip().lower()
    exp_cwe = str(expected.get("cwe") or "").strip().upper()

    finding_cwes = extract_finding_cwes(finding)
    finding_classes = infer_finding_classes(finding, strict=strict)

    if strict:
        explicit = str(finding.get("vuln_class") or "").strip().lower()
        if explicit and explicit != "other":
            return explicit == exp_cls
        if exp_cls and exp_cls in finding_classes:
            return True
        if exp_cwe and exp_cwe in finding_cwes:
            return True
        if exp_cls and exp_cls in STRICT_CLASS_TO_CWES and (finding_cwes & STRICT_CLASS_TO_CWES[exp_cls]):
            return True
        return False

    if exp_cls and exp_cls in finding_classes:
        return True
    if exp_cwe and exp_cwe in finding_cwes:
        return True
    if exp_cls and exp_cls in CLASS_TO_CWES and (finding_cwes & CLASS_TO_CWES[exp_cls]):
        return True
    if exp_cwe and exp_cwe in CWE_TO_CLASSES and (finding_classes & CWE_TO_CLASSES[exp_cwe]):
        return True
    return False


def is_line_in_range(
    line: int | None,
    line_range: list[int] | tuple[int, int] | None,
    tolerance: int = LINE_TOLERANCE_DEFAULT,
) -> bool:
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
    tolerance: int | None = None,
    *,
    strict: bool = False,
) -> bool:
    """Return True if finding matches an expected vulnerability (sink-only in strict mode)."""
    tol = (LINE_TOLERANCE_STRICT if strict else LINE_TOLERANCE_DEFAULT) if tolerance is None else int(tolerance)
    if not is_class_or_cwe_compatible(finding, expected, strict=strict):
        return False
    e_path = normalize_rel_path(str(expected.get("file") or ""))
    if not e_path:
        return False
    f_path = normalize_rel_path(str(finding.get("file") or ""))
    if f_path == e_path and is_line_in_range(finding.get("line"), expected.get("line_range"), tolerance=tol):
        return True
    for step in finding.get("trace") or []:
        if not isinstance(step, dict):
            continue
        if strict and str(step.get("role") or "").strip().lower() != "sink":
            continue
        st_path = normalize_rel_path(str(step.get("file") or ""))
        if st_path == e_path and is_line_in_range(step.get("line"), expected.get("line_range"), tolerance=tol):
            return True
    return False


def is_displayed_finding(finding: dict[str, Any]) -> bool:
    """Return True if finding is displayed (not REFUTED / human FP / FIXED)."""
    verdict = str(finding.get("verdict") or "").upper()
    if verdict == "REFUTED":
        return False
    lstatus = str(finding.get("lifecycle_status") or finding.get("status") or "").upper()
    if lstatus in ("FALSE_POSITIVE", "FIXED"):
        return False
    return True


def is_strictly_confirmed_finding(finding: dict[str, Any]) -> bool:
    """Return True if finding is CONFIRMED (excludes REFUTED, UNCERTAIN, human FP, FIXED)."""
    if not is_displayed_finding(finding):
        return False
    verdict = str(finding.get("verdict") or "").upper()
    if verdict == "UNCERTAIN":
        return False
    return True


# Backward-compatible alias
is_confirmed_finding = is_displayed_finding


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
    """Compute Jaccard similarity index of strictly confirmed findings across two identical runs."""
    set_a = {finding_identity_key(f) for f in run_a if is_strictly_confirmed_finding(f)}
    set_b = {finding_identity_key(f) for f in run_b if is_strictly_confirmed_finding(f)}
    if not set_a and not set_b:
        return 1.0
    union = set_a | set_b
    return round(len(set_a & set_b) / len(union), 4) if union else 1.0


def _match_adjudication(finding: dict[str, Any], judgments: list[dict[str, Any]]) -> str | None:
    """Return 'TP' or 'FP' if finding matches an adjudication record, else None."""
    fp = str(finding.get("fingerprint") or "").strip()
    f_path = normalize_rel_path(str(finding.get("file") or ""))
    f_rule = str(finding.get("rule_id") or "")
    for j in judgments:
        if j.get("fingerprint") and fp and str(j["fingerprint"]).strip() == fp:
            return str(j.get("label") or "").upper() or None
        j_path = normalize_rel_path(str(j.get("file") or ""))
        if j_path and j_path != f_path:
            continue
        if j.get("rule_id") and str(j["rule_id"]) != f_rule:
            continue
        if j.get("vuln_class") and not is_class_or_cwe_compatible(finding, j, strict=False):
            continue
        if j.get("line_range") and not is_line_in_range(finding.get("line"), j.get("line_range"), tolerance=5):
            continue
        lbl = str(j.get("label") or "").upper()
        if lbl in ("TP", "FP"):
            return lbl
    return None


def score_findings(
    findings: list[dict[str, Any]],
    ground_truth: dict[str, Any],
    tolerance: int | None = None,
    code_only_precision: bool = True,
    *,
    strict: bool = False,
    adjudication: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Score normalized findings against ground truth (supports strict mode, recall@CONFIRMED, and TP/FP adjudication)."""
    tol = (LINE_TOLERANCE_STRICT if strict else LINE_TOLERANCE_DEFAULT) if tolerance is None else int(tolerance)
    expected_list: list[dict[str, Any]] = list(ground_truth.get("expected") or [])
    displayed = [f for f in findings if is_displayed_finding(f)]
    strictly_confirmed = [f for f in displayed if is_strictly_confirmed_finding(f)]

    # Active pool used for main recall: strictly_confirmed when strict=True, displayed when strict=False
    active_pool = strictly_confirmed if strict else displayed

    matched_expected_ids: set[str] = set()
    matched_confirmed_ids: set[str] = set()
    matched_finding_indices: set[int] = set()
    matches_detail: list[dict[str, Any]] = []

    for exp in expected_list:
        exp_id = str(exp.get("id") or "")
        hit_indices = [
            idx for idx, f in enumerate(active_pool) if matches_expectation(f, exp, tolerance=tol, strict=strict)
        ]
        if any(matches_expectation(f, exp, tolerance=tol, strict=strict) for f in strictly_confirmed):
            matched_confirmed_ids.add(exp_id)
        if hit_indices:
            matched_expected_ids.add(exp_id)
            matched_finding_indices.update(hit_indices)
            matches_detail.append(
                {
                    "expected_id": exp_id,
                    "vuln_class": exp.get("vuln_class"),
                    "file": exp.get("file"),
                    "matched_count": len(hit_indices),
                    "matched_rules": sorted({str(active_pool[i].get("rule_id") or "") for i in hit_indices}),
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
    total_confirmed_matched = len(matched_confirmed_ids)
    overall_recall = round(total_matched / total_expected, 4) if total_expected else 0.0
    recall_confirmed = round(total_confirmed_matched / total_expected, 4) if total_expected else 0.0

    if code_only_precision:
        denom_indices = [
            i
            for i, f in enumerate(active_pool)
            if str(f.get("category") or "sast").lower() in ("sast", "logic", "dast")
        ]
    else:
        denom_indices = list(range(len(active_pool)))

    tp_findings = sum(1 for i in denom_indices if i in matched_finding_indices)
    precision = round(tp_findings / len(denom_indices), 4) if denom_indices else 0.0

    # Adjudicated precision (R2): only computed when a HUMAN-validated adjudication file with judgments exists
    judgments = list((adjudication or {}).get("judgments") or [])
    adj_source = str((adjudication or {}).get("adjudication_source") or ("human" if judgments else "")).strip().lower()
    is_human_adj = bool(judgments) and adj_source == "human"
    adj_tp = 0
    adj_fp = 0
    adj_unreviewed = 0
    if is_human_adj:
        for i in denom_indices:
            if i in matched_finding_indices:
                adj_tp += 1
                continue
            lbl = _match_adjudication(active_pool[i], judgments)
            if lbl == "TP":
                adj_tp += 1
            elif lbl == "FP":
                adj_fp += 1
            else:
                adj_unreviewed += 1

    adj_precision = round(adj_tp / (adj_tp + adj_fp), 4) if (is_human_adj and (adj_tp + adj_fp) > 0) else None

    return {
        "mode": "strict" if strict else "lenient",
        "tolerance": tol,
        "target": ground_truth.get("target", "unknown"),
        "commit": ground_truth.get("commit", ""),
        "expected_total": total_expected,
        "expected_matched": total_matched,
        "recall": overall_recall,
        "confirmed_matched": total_confirmed_matched,
        "recall_confirmed": recall_confirmed,
        "recall_by_class": recall_by_class,
        "displayed_total": len(displayed),
        "confirmed_total": len(strictly_confirmed),
        "code_findings_total": len(denom_indices),
        "tp_code_findings": tp_findings,
        "precision": precision,
        "adjudicated_tp": adj_tp,
        "adjudicated_fp": adj_fp,
        "adjudicated_unreviewed": adj_unreviewed,
        "adjudicated_precision": adj_precision,
        "adjudication_source": str((adjudication or {}).get("adjudication_source") or ("human" if judgments else "")),
        "matched": matches_detail,
        "missed": missed,
    }


def score_potential_with_candidates(
    findings: list[dict[str, Any]],
    candidates: list[dict[str, Any]],
    ground_truth: dict[str, Any],
) -> dict[str, Any]:
    """Compute ceiling recall if all unverified/trimmed candidates were verified (R2)."""
    pseudo_findings: list[dict[str, Any]] = list(findings)
    for c in candidates:
        if not isinstance(c, dict):
            continue
        pseudo_findings.append(
            {
                "id": str(c.get("candidate_id") or "cd"),
                "category": "sast",
                "verdict": "CONFIRMED",
                "rule_id": str(c.get("rule_id") or ""),
                "file": str(c.get("file") or ""),
                "line": c.get("line"),
                "cwe": list(c.get("cwe") or []),
                "message": str(c.get("message") or ""),
            }
        )
    sc = score_findings(pseudo_findings, ground_truth, strict=False)
    return {
        "expected_matched": sc["expected_matched"],
        "expected_total": sc["expected_total"],
        "recall": sc["recall"],
        "candidates_considered": len(candidates),
    }


def score_both(
    findings: list[dict[str, Any]],
    ground_truth: dict[str, Any],
    *,
    adjudication: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Compute both strict and lenient scoring reports side-by-side (R2)."""
    return {
        "strict": score_findings(findings, ground_truth, strict=True, adjudication=adjudication),
        "lenient": score_findings(findings, ground_truth, strict=False, adjudication=adjudication),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score sec-audit findings-compact.json against ground truth")
    parser.add_argument("--findings", type=Path, required=True, help="Path to findings-compact.json")
    parser.add_argument("--ground-truth", type=Path, required=True, help="Path to ground_truth/<target>.json")
    parser.add_argument("--adjudication", type=Path, default=None, help="Optional TP/FP adjudication JSON")
    parser.add_argument("--strict", action="store_true", help="Strict scoring (±3 lines, exact class, sink-only, CONFIRMED-only)")
    parser.add_argument("--both", action="store_true", help="Report both strict and lenient scores side-by-side")
    parser.add_argument("--tolerance", type=int, default=None, help="Override line tolerance")
    parser.add_argument("--json", action="store_true", help="Print full JSON result")
    args = parser.parse_args(argv)

    compact = json.loads(args.findings.read_text(encoding="utf-8"))
    gt = json.loads(args.ground_truth.read_text(encoding="utf-8"))
    adj = json.loads(args.adjudication.read_text(encoding="utf-8")) if (args.adjudication and args.adjudication.is_file()) else None
    findings = compact.get("findings") or []

    if args.both:
        res = score_both(findings, gt, adjudication=adj)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            for key in ("strict", "lenient"):
                r = res[key]
                adj_s = (
                    f" | précision(adj)={r['adjudicated_precision']*100:.1f}% ({r['adjudicated_tp']}/{r['adjudicated_tp']+r['adjudicated_fp']})"
                    if r["adjudicated_precision"] is not None
                    else ""
                )
                print(
                    f"[score:{key}] {r['target']}: rappel={r['expected_matched']}/{r['expected_total']} ({r['recall']*100:.1f}%) "
                    f"| recall@CONFIRMED={r['confirmed_matched']}/{r['expected_total']} ({r['recall_confirmed']*100:.1f}%) "
                    f"| précision(gt)={r['precision']*100:.1f}%{adj_s}"
                )
        return 0

    result = score_findings(findings, gt, tolerance=args.tolerance, strict=args.strict, adjudication=adj)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        adj_s = (
            f" | précision(adj)={result['adjudicated_precision']*100:.1f}% ({result['adjudicated_tp']}/{result['adjudicated_tp']+result['adjudicated_fp']})"
            if result["adjudicated_precision"] is not None
            else ""
        )
        print(
            f"[score:{result['mode']}] {result['target']}: rappel={result['expected_matched']}/{result['expected_total']} "
            f"({result['recall']*100:.1f}%) | recall@CONFIRMED={result['confirmed_matched']}/{result['expected_total']} "
            f"({result['recall_confirmed']*100:.1f}%) | précision(gt)={result['precision']*100:.1f}% "
            f"({result['tp_code_findings']}/{result['code_findings_total']}){adj_s} | affichés={result['displayed_total']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
