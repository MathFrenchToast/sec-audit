"""Normalize Gitleaks, Trivy, and Opengrep SARIF 2.1.0 outputs + CycloneDX SBOM into findings-compact.json."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
ZAP_RISKCODE_MAP = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)
HTML_TAG_RE = re.compile(r"<[^>]+>")
MAX_SNIPPET_CHARS = 400
MAX_MESSAGE_CHARS = 350


def _clean_path(uri: str, src_dir: Path | None = None) -> str:
    path = uri.strip()
    if path.startswith("file://"):
        path = path[len("file://") :]
    if src_dir is not None:
        src_prefix = str(src_dir.resolve()).rstrip("/") + "/"
        if path.startswith(src_prefix):
            path = path[len(src_prefix) :]
    for prefix in ("/src/", "./"):
        if path.startswith(prefix):
            path = path[len(prefix) :]
    return path or "N/A"


def _parse_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _normalize_severity(
    scanner: str,
    level: str | None,
    result_props: dict[str, Any],
    rule_props: dict[str, Any],
) -> str:
    if scanner == "gitleaks":
        return "CRITICAL"

    for props in (result_props, rule_props):
        score = _parse_float(props.get("security-severity"))
        if score is not None:
            if score >= 9.0:
                return "CRITICAL"
            if score >= 7.0:
                return "HIGH"
            if score >= 4.0:
                return "MEDIUM"
            if score > 0.0:
                return "LOW"
            return "INFO"

        explicit = str(props.get("severity", "")).upper()
        if explicit in SEVERITY_ORDER:
            return explicit

    level_norm = (level or "").lower()
    if level_norm == "error":
        return "HIGH"
    if level_norm == "warning":
        return "MEDIUM"
    if level_norm == "note":
        return "LOW"
    return "INFO"


def _infer_category(scanner: str, rule_id: str, rule_props: dict[str, Any]) -> str:
    if scanner == "gitleaks":
        return "secret"
    if scanner == "opengrep":
        if "secret" in rule_id.lower():
            return "secret"
        return "sast"
    if scanner == "trivy":
        rid = rule_id.upper()
        tags = " ".join(str(t).lower() for t in rule_props.get("tags", []))
        if "license" in tags or "license" in rid.lower():
            return "license"
        if rid.startswith(("CVE-", "GHSA-", "OSV-", "PYSEC-", "RUSTSEC-", "GO-")):
            return "sca"
        if "misconfiguration" in tags or rid.startswith(("AVD-", "DS", "KSV", "KCV", "TF", "AZU", "AWS", "GCP")):
            return "iac"
        if "secret" in tags:
            return "secret"
        return "sca"
    return "other"


def _extract_cwes(rule_props: dict[str, Any], result_props: dict[str, Any]) -> list[str]:
    found: set[str] = set()
    for props in (rule_props, result_props):
        for key in ("tags", "cwe", "CWE"):
            val = props.get(key)
            if isinstance(val, str):
                found.update(m.upper() for m in CWE_PATTERN.findall(val))
            elif isinstance(val, list):
                for item in val:
                    found.update(m.upper() for m in CWE_PATTERN.findall(str(item)))
    return sorted(found)


def _read_code_context(src_dir: Path | None, rel_path: str, start_line: int | None) -> str:
    if src_dir is None or not start_line or start_line < 1 or rel_path in ("", "N/A"):
        return ""
    try:
        src_root = src_dir.resolve()
        candidate = (src_root / rel_path).resolve()
        if not str(candidate).startswith(str(src_root)):
            return ""
        if not candidate.is_file() or candidate.stat().st_size > 2_000_000:
            return ""
        lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
        lo = max(0, start_line - 2)
        hi = min(len(lines), start_line + 2)
        snippet = "\n".join(f"{idx + 1}: {lines[idx]}" for idx in range(lo, hi))
        return snippet[:MAX_SNIPPET_CHARS]
    except OSError:
        return ""


def _truncate(text: str, limit: int) -> str:
    clean = " ".join(text.split())
    if len(clean) <= limit:
        return clean
    return clean[: limit - 1] + "…"


def parse_sarif_file(
    sarif_path: Path,
    scanner: str,
    src_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], int, str]:
    """Parse a SARIF 2.1.0 file and return (findings, suppressed_count, status)."""
    if not sarif_path.is_file():
        return [], 0, "missing"

    try:
        data = json.loads(sarif_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [], 0, "error"

    findings: list[dict[str, Any]] = []
    suppressed_count = 0

    for run in data.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        rules_by_id: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules", []) or []:
            if "id" in rule:
                rules_by_id[rule["id"]] = rule
        for ext in run.get("tool", {}).get("extensions", []) or []:
            for rule in ext.get("rules", []) or []:
                if "id" in rule and rule["id"] not in rules_by_id:
                    rules_by_id[rule["id"]] = rule

        for result in run.get("results", []) or []:
            if result.get("suppressions"):
                suppressed_count += 1
                continue

            rule_id = str(result.get("ruleId") or "unknown-rule")
            rule_meta = rules_by_id.get(rule_id, {})
            rule_props = rule_meta.get("properties") or {}
            result_props = result.get("properties") or {}

            level = result.get("level") or (rule_meta.get("defaultConfiguration") or {}).get("level")
            severity = _normalize_severity(scanner, level, result_props, rule_props)
            category = _infer_category(scanner, rule_id, rule_props)

            locations = result.get("locations") or []
            phys = (locations[0].get("physicalLocation") or {}) if locations else {}
            uri = (phys.get("artifactLocation") or {}).get("uri") or "N/A"
            file_path = _clean_path(uri, src_dir)
            region = phys.get("region") or {}
            start_line = region.get("startLine")
            end_line = region.get("endLine") or start_line

            msg_obj = result.get("message") or {}
            message = msg_obj.get("text") or (rule_meta.get("shortDescription") or {}).get("text") or rule_id
            message = _truncate(str(message), MAX_MESSAGE_CHARS)

            # Never read source lines from disk for secrets (prevent raw secret leakage to LLM)
            if category == "secret":
                snippet = "[REDACTED - secret value intentionally omitted]"
            else:
                sarif_snippet = (region.get("snippet") or {}).get("text") or ""
                if sarif_snippet.strip():
                    snippet = sarif_snippet.strip()[:MAX_SNIPPET_CHARS]
                else:
                    snippet = _read_code_context(src_dir, file_path, start_line)

            cwes = _extract_cwes(rule_props, result_props)
            help_uri = rule_meta.get("helpUri") or ""

            findings.append(
                {
                    "scanner": scanner,
                    "category": category,
                    "severity": severity,
                    "rule_id": rule_id,
                    "file": file_path,
                    "line": start_line if isinstance(start_line, int) else None,
                    "end_line": end_line if isinstance(end_line, int) else None,
                    "message": message,
                    "cwe": cwes,
                    "help_uri": help_uri,
                    "snippet": snippet,
                }
            )

    return findings, suppressed_count, "ok"


def parse_zap_json_file(zap_path: Path, scanner: str) -> tuple[list[dict[str, Any]], str]:
    """Parse OWASP ZAP Traditional JSON report (`-J`) into normalized DAST findings."""
    if not zap_path.is_file():
        return [], "missing"

    try:
        data = json.loads(zap_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [], "error"

    findings: list[dict[str, Any]] = []
    sites = data.get("site") or []
    if isinstance(sites, dict):
        sites = [sites]

    for site in sites:
        site_name = str(site.get("@name") or "target")
        for alert in site.get("alerts") or []:
            plugin_id = str(alert.get("alertRef") or alert.get("pluginid") or "zap-alert")
            rule_id = f"ZAP-{plugin_id}"
            riskcode = str(alert.get("riskcode", "0"))
            severity = ZAP_RISKCODE_MAP.get(riskcode, "INFO")

            name = str(alert.get("alert") or alert.get("name") or rule_id)
            riskdesc = str(alert.get("riskdesc") or "")
            raw_desc = HTML_TAG_RE.sub(" ", str(alert.get("desc") or ""))
            desc_clean = _truncate(raw_desc, 200) if raw_desc.strip() else ""
            message = _truncate(
                f"{name} ({riskdesc}) — {desc_clean}" if riskdesc and desc_clean else f"{name}: {desc_clean or riskdesc}",
                MAX_MESSAGE_CHARS,
            )

            cweid = str(alert.get("cweid") or "").strip()
            cwes = [f"CWE-{cweid}"] if cweid.isdigit() and int(cweid) > 0 else []

            instances = alert.get("instances") or []
            if instances:
                first = instances[0]
                method = str(first.get("method") or "GET")
                uri = str(first.get("uri") or site_name)
                location = f"{method} {uri}"
                extra_count = len(instances) - 1
                if extra_count > 0:
                    location += f" (+{extra_count})"
                param = str(first.get("param") or "").strip()
                evidence = str(first.get("evidence") or "").strip()
                parts = []
                if param:
                    parts.append(f"param={param}")
                if evidence:
                    parts.append(f"evidence={evidence}")
                snippet = _truncate(" | ".join(parts), MAX_SNIPPET_CHARS)
            else:
                location = site_name
                snippet = ""

            findings.append(
                {
                    "scanner": scanner,
                    "category": "dast",
                    "severity": severity,
                    "rule_id": rule_id,
                    "file": location,
                    "line": None,
                    "end_line": None,
                    "message": message,
                    "cwe": cwes,
                    "help_uri": f"https://www.zaproxy.org/docs/alerts/{plugin_id.split('-')[0]}/",
                    "snippet": snippet,
                }
            )

    return findings, "ok"


def parse_cyclonedx_sbom(sbom_path: Path) -> dict[str, Any]:
    """Extract compact SBOM metrics from a CycloneDX JSON file."""
    if not sbom_path.is_file():
        return {"present": False, "components_count": 0, "vulnerabilities_count": 0, "licenses": {}}

    try:
        data = json.loads(sbom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"present": False, "components_count": 0, "vulnerabilities_count": 0, "licenses": {}}

    components = data.get("components") or []
    vulns = data.get("vulnerabilities") or []
    license_counts: Counter[str] = Counter()
    ecosystem_counts: Counter[str] = Counter()

    for comp in components:
        purl = str(comp.get("purl") or "")
        if purl.startswith("pkg:") and "/" in purl:
            eco = purl[4:].split("/", 1)[0]
            ecosystem_counts[eco] += 1
        elif comp.get("type"):
            ecosystem_counts[str(comp["type"])] += 1

        comp_licenses = comp.get("licenses") or []
        if not comp_licenses:
            license_counts["UNKNOWN"] += 1
        else:
            for lic in comp_licenses:
                lic_obj = lic.get("license") or {}
                lic_name = lic_obj.get("id") or lic_obj.get("name") or lic.get("expression") or "UNKNOWN"
                license_counts[str(lic_name)] += 1

    return {
        "present": True,
        "spec_version": data.get("specVersion", ""),
        "components_count": len(components),
        "vulnerabilities_count": len(vulns),
        "ecosystems": dict(ecosystem_counts.most_common(10)),
        "licenses": dict(license_counts.most_common(15)),
    }


def build_compact_report(
    out_dir: Path,
    project_name: str,
    src_dir: Path | None = None,
) -> dict[str, Any]:
    """Combine all SARIF files and CycloneDX SBOM in out_dir into a compact structured dict."""
    scanners = [
        ("gitleaks", out_dir / "gitleaks.sarif"),
        ("trivy", out_dir / "trivy.sarif"),
        ("opengrep", out_dir / "opengrep.sarif"),
    ]

    all_findings: list[dict[str, Any]] = []
    scanner_status: dict[str, str] = {}
    suppressed_total = 0

    for scanner_name, sarif_file in scanners:
        parsed, suppressed, status = parse_sarif_file(sarif_file, scanner_name, src_dir=src_dir)
        all_findings.extend(parsed)
        suppressed_total += suppressed
        scanner_status[scanner_name] = status

    # Optional OWASP ZAP DAST JSON reports
    for zap_name, zap_file in (
        ("zap-baseline", out_dir / "zap-baseline.json"),
        ("zap-api", out_dir / "zap-api.json"),
    ):
        if zap_file.is_file():
            zap_findings, zap_status = parse_zap_json_file(zap_file, zap_name)
            all_findings.extend(zap_findings)
            scanner_status[zap_name] = zap_status

    # Deduplicate on (scanner, rule_id, file, line)
    seen: set[tuple[str, str, str, int | None]] = set()
    deduped: list[dict[str, Any]] = []
    for item in all_findings:
        key = (item["scanner"], item["rule_id"], item["file"], item["line"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)

    deduped.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f["severity"], 99),
            f["category"],
            f["file"],
            f["line"] or 0,
            f["rule_id"],
        )
    )

    for idx, item in enumerate(deduped, start=1):
        item["id"] = f"F-{idx:03d}"

    by_severity = Counter(f["severity"] for f in deduped)
    by_category = Counter(f["category"] for f in deduped)
    by_scanner = Counter(f["scanner"] for f in deduped)

    sbom_summary = parse_cyclonedx_sbom(out_dir / "sbom.cdx.json")

    return {
        "schema_version": "1.0",
        "project": project_name,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "total_findings": len(deduped),
            "suppressed_inline": suppressed_total,
            "by_severity": {sev: by_severity.get(sev, 0) for sev in SEVERITY_ORDER},
            "by_category": dict(by_category),
            "by_scanner": dict(by_scanner),
            "scanner_status": scanner_status,
        },
        "sbom": sbom_summary,
        "findings": deduped,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Normalize SARIF and CycloneDX outputs into findings-compact.json")
    parser.add_argument("--src-dir", type=Path, default=None, help="Source repository root (for context snippets)")
    parser.add_argument("--out-dir", type=Path, required=True, help="Directory containing SARIF and SBOM files")
    parser.add_argument("--project-name", type=str, default="target-project", help="Project display name")
    args = parser.parse_args(argv)

    compact = build_compact_report(
        out_dir=args.out_dir,
        project_name=args.project_name,
        src_dir=args.src_dir,
    )
    out_file = args.out_dir / "findings-compact.json"
    out_file.write_text(json.dumps(compact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"[normalize] {compact['summary']['total_findings']} findings normalisés "
        f"(CRITICAL={compact['summary']['by_severity']['CRITICAL']}, "
        f"HIGH={compact['summary']['by_severity']['HIGH']}, "
        f"MEDIUM={compact['summary']['by_severity']['MEDIUM']}, "
        f"LOW={compact['summary']['by_severity']['LOW']}) -> {out_file}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
