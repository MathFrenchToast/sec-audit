"""CI security gate evaluation (pure function + CLI) and fail-closed scanner checks (P0-2)."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
VALID_SEVERITIES = frozenset(SEVERITY_RANK.keys())
INACTIVE_STATUSES = frozenset({"FIXED"})
HUMAN_SUPPRESSED_STATUSES = frozenset({"FALSE_POSITIVE", "ACCEPTED_RISK"})
NEW_STATUSES = frozenset({"NEW", "REOPENED"})
FAILING_SCANNER_STATUSES = frozenset({"error", "missing"})


def parse_fail_on_spec(spec: str) -> list[tuple[str, str]]:
    """Parse and validate a --fail-on specification (e.g. 'new:HIGH,secret:any' or 'none')."""
    raw = (spec or "").strip()
    if not raw or raw.lower() == "none":
        return []

    clauses: list[tuple[str, str]] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        if ":" not in token:
            raise ValueError(
                f"Spécification --fail-on invalide : '{token}' (attendu : none, new:<SEV>, open:<SEV> ou secret:any)."
            )
        scope_raw, sev_raw = token.split(":", 1)
        scope = scope_raw.strip().lower()
        sev = sev_raw.strip().upper()
        if scope in ("new", "open"):
            if sev not in VALID_SEVERITIES:
                raise ValueError(
                    f"Sévérité invalide dans --fail-on '{token}' : '{sev_raw}' "
                    f"(attendu : {', '.join(SEVERITY_RANK.keys())})."
                )
            clauses.append((scope, sev))
        elif scope == "secret":
            if sev != "ANY" and sev not in VALID_SEVERITIES:
                raise ValueError(
                    f"Critère secret invalide dans --fail-on '{token}' : '{sev_raw}' "
                    "(attendu : any ou une sévérité)."
                )
            clauses.append((scope, sev))
        else:
            raise ValueError(
                f"Portée invalide dans --fail-on '{token}' : '{scope_raw}' (attendu : new, open ou secret)."
            )
    return clauses


def _is_exempt_from_gate(finding: dict[str, Any]) -> bool:
    """Return True only if finding is FIXED or explicitly suppressed by a HUMAN_OVERRIDE."""
    status = str(finding.get("issue_status") or finding.get("status") or "OPEN").upper()
    triage_status = str(finding.get("triage_status") or "").upper()
    if status in INACTIVE_STATUSES:
        return True
    # Only explicit human decisions exempt an issue from the CI gate (P0-2 / P0-3).
    # LLM_FALSE_POSITIVE never exempts an issue from --fail-on.
    if status in HUMAN_SUPPRESSED_STATUSES and triage_status == "HUMAN_OVERRIDE":
        return True
    return False


def evaluate_gate(findings: list[dict[str, Any]], spec: str) -> tuple[bool, list[str]]:
    """Pure function evaluating findings against a --fail-on spec.

    Returns (passed, reasons). Raises ValueError on invalid spec.
    """
    clauses = parse_fail_on_spec(spec)
    if not clauses:
        return True, []

    reasons: list[str] = []
    seen_matches: set[tuple[str, str]] = set()

    for scope, threshold in clauses:
        min_rank = 0 if threshold == "ANY" else SEVERITY_RANK[threshold]
        for finding in findings:
            if _is_exempt_from_gate(finding):
                continue
            sev = str(finding.get("severity") or "INFO").upper()
            sev_rank = SEVERITY_RANK.get(sev, 0)
            status = str(finding.get("issue_status") or finding.get("status") or "NEW").upper()
            category = str(finding.get("category") or "").lower()
            fid = str(finding.get("id") or finding.get("fingerprint") or "unknown")
            rule_id = str(finding.get("rule_id") or "")
            file_path = str(finding.get("file") or "N/A")
            line = finding.get("line")
            loc = f"{file_path}:{line}" if line else file_path

            matched = False
            if scope == "new" and status in NEW_STATUSES and sev_rank >= min_rank:
                matched = True
            elif scope == "open" and sev_rank >= min_rank:
                matched = True
            elif scope == "secret" and category == "secret" and sev_rank >= min_rank:
                matched = True

            if matched:
                dedup_key = (f"{scope}:{threshold}", fid)
                if dedup_key in seen_matches:
                    continue
                seen_matches.add(dedup_key)
                triage_note = ""
                if str(finding.get("triage_status") or "").upper() == "LLM_FALSE_POSITIVE":
                    triage_note = " [FP suggéré par LLM : non exempté]"
                reasons.append(
                    f"[{scope}:{threshold.lower() if threshold == 'ANY' else threshold}] "
                    f"{fid} {sev} ({status}) {rule_id} @ {loc}{triage_note}"
                )

    return len(reasons) == 0, reasons


def check_scanner_failures(
    compact: dict[str, Any] | None,
    manifest: dict[str, Any] | None = None,
) -> list[str]:
    """Return a list of French failure descriptions for any scanner in error or missing state."""
    failures: list[str] = []
    statuses: dict[str, str] = {}

    if compact and isinstance(compact.get("summary"), dict):
        raw_statuses = compact["summary"].get("scanner_status") or {}
        if isinstance(raw_statuses, dict):
            statuses.update({str(k): str(v) for k, v in raw_statuses.items()})

    if manifest and isinstance(manifest.get("scanners"), dict):
        for name, info in manifest["scanners"].items():
            if isinstance(info, dict) and info.get("status"):
                # Manifest error takes precedence over anything else
                m_status = str(info["status"])
                if m_status in FAILING_SCANNER_STATUSES or name not in statuses:
                    statuses[str(name)] = m_status

    if not statuses:
        failures.append("Aucun statut de scanner trouvé (findings-compact.json ou scan-manifest.json absent).")
        return failures

    for name in sorted(statuses.keys()):
        st = statuses[name]
        if st in FAILING_SCANNER_STATUSES:
            exit_info = ""
            if manifest and isinstance(manifest.get("scanners", {}).get(name), dict):
                rc = manifest["scanners"][name].get("exit_code")
                if rc is not None:
                    exit_info = f" (code de sortie {rc})"
            failures.append(f"Scanner '{name}' en état '{st}'{exit_info}")
    return failures


def _merge_issue_state(findings: list[dict[str, Any]], out_dir: Path) -> list[dict[str, Any]]:
    """Enrich findings with latest status & triage_status from issues-state.json if available."""
    state_path = out_dir / "issues-state.json"
    if not state_path.is_file():
        return findings
    try:
        state_data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return findings

    by_fp: dict[str, dict[str, Any]] = {}
    for item in state_data.get("issues") or []:
        fp = item.get("fingerprint")
        if fp:
            by_fp[str(fp)] = item

    merged: list[dict[str, Any]] = []
    for f in findings:
        copy = dict(f)
        fp = copy.get("fingerprint")
        if fp and str(fp) in by_fp:
            st = by_fp[str(fp)]
            copy["issue_status"] = st.get("status", copy.get("issue_status", "OPEN"))
            copy["triage_status"] = st.get("triage_status", copy.get("triage_status", "UNTRIAGED"))
        merged.append(copy)
    return merged


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Évalue le gate CI et l'état fail-closed des scanners sec-audit")
    parser.add_argument("--out-dir", type=Path, default=None, help="Dossier de sortie (.audit-report)")
    parser.add_argument("--fail-on", type=str, default="none", help="Spécification du gate (ex: new:HIGH,secret:any)")
    parser.add_argument(
        "--allow-scanner-failure",
        action="store_true",
        help="Ne pas échouer avec le code 3 si un scanner est en état error ou missing",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Valide uniquement la syntaxe de --fail-on et sort (0 si valide, 2 sinon)",
    )
    args = parser.parse_args(argv)

    try:
        parse_fail_on_spec(args.fail_on)
    except ValueError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2

    if args.validate:
        return 0

    if args.out_dir is None:
        print("Erreur : --out-dir est requis sans --validate.", file=sys.stderr)
        return 2

    compact_path = args.out_dir / "findings-compact.json"
    manifest_path = args.out_dir / "scan-manifest.json"
    compact: dict[str, Any] | None = None
    manifest: dict[str, Any] | None = None

    if compact_path.is_file():
        try:
            compact = json.loads(compact_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            compact = None

    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            manifest = None

    scanner_failures = check_scanner_failures(compact, manifest)
    findings = list((compact or {}).get("findings") or [])
    findings = _merge_issue_state(findings, args.out_dir)

    gate_passed, reasons = evaluate_gate(findings, args.fail_on)

    if scanner_failures and not args.allow_scanner_failure:
        exit_code = 3
        overall_passed = False
    elif not gate_passed:
        exit_code = 1
        overall_passed = False
    else:
        exit_code = 0
        overall_passed = True

    gate_payload = {
        "schema_version": "1.0",
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "spec": args.fail_on or "none",
        "allow_scanner_failure": bool(args.allow_scanner_failure),
        "passed": overall_passed,
        "exit_code": exit_code,
        "scanner_failures": scanner_failures,
        "matched_count": len(reasons),
        "reasons": reasons,
    }
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "gate.json").write_text(
        json.dumps(gate_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    if exit_code == 3:
        print(
            f"[gate] ÉCHEC SCANNERS (code 3, fail-closed) : {'; '.join(scanner_failures)}"
        )
    elif exit_code == 1:
        preview = "; ".join(reasons[:3])
        more = f" (+{len(reasons) - 3} autres)" if len(reasons) > 3 else ""
        print(
            f"[gate] ÉCHEC (spec={args.fail_on}, {len(reasons)} violation(s)) : {preview}{more}"
        )
    else:
        warn_suffix = ""
        if scanner_failures and args.allow_scanner_failure:
            warn_suffix = f" [avertissement : {len(scanner_failures)} scanner(s) en échec ignoré(s)]"
        print(f"[gate] PASS (spec={args.fail_on}, 0 violation){warn_suffix}")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
