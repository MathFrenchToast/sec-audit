"""Normalize Gitleaks, Trivy, and Opengrep SARIF 2.1.0 outputs + CycloneDX SBOM into findings-compact.json."""

from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sec_audit.candidates import (
    DEFAULT_MAX_CANDIDATES,
    build_candidates_report,
    build_initial_coverage,
    classify_finding_profile,
    is_redundant_sca_json_rule,
)
from sec_audit.reachability import annotate_sca_reachability

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
ZAP_RISKCODE_MAP = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}
CWE_PATTERN = re.compile(r"CWE-\d+", re.IGNORECASE)
HTML_TAG_RE = re.compile(r"<[^>]+>")
SECRET_RULE_ID_RE = re.compile(
    r"(?i)(secret|password|passwd|credential|token|api[-_]?key|private[-_]?key|hmac[-_]?key|hardcoded)"
)
SECRET_CWES = frozenset({"CWE-798", "CWE-259", "CWE-321"})
SENSITIVE_KEY_PART = (
    r"[A-Za-z0-9_]*(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|auth[_-]?key|signing[_-]?key|encryption[_-]?key)"
)
LITERAL_ASSIGN_SECRET_RE = re.compile(
    rf"""(?i)((?:['"])?{SENSITIVE_KEY_PART}(?:['"])?\s*[:=]\s*)(['"])([^'"\n]{{4,}})\2"""
)
BEARER_TOKEN_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
BASIC_AUTH_RE = re.compile(r"(?i)\b(Basic\s+)([A-Za-z0-9+/=]{12,})")
UNQUOTED_ENV_SECRET_RE = re.compile(
    rf"(?im)(^(?:\s*\d+:\s*)?(?:export\s+)?{SENSITIVE_KEY_PART}\s*=\s*)([^\s'\"#()\[\]{{}}$<>|;,`]+)(?=$|\s|#)"
)
SAFE_UNQUOTED_VALUES = frozenset({"none", "null", "true", "false", "undefined", "empty", "redacted", "[redacted]"})
ATTR_ACCESS_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
KNOWN_SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[bpars]-[A-Za-z0-9-]{10,}\b"),
)
QUOTED_LITERAL_RE = re.compile(r"""(['"])([^'"\n]{20,})\1""")
SARIF_NOTIF_AT_LINE_RE = re.compile(r"(?i)\bat\s+line\s+([^\s:]+):\d+")
SARIF_NOTIF_ON_FILE_RE = re.compile(r"(?i)\b(?:on|in|for)\s+(?:file\s+)?([^\s:'\"`]+(?:/[^\s:'\"`]+|\.[A-Za-z0-9]{1,10}))(?::\d+)?")
MAX_SNIPPET_CHARS = 400
MAX_MESSAGE_CHARS = 350


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_snippet(text: str) -> str:
    """Redact literal secrets, JSON keys, Bearer/Basic tokens, unquoted .env values, PEM keys, and high-entropy strings."""
    if not text:
        return text
    redacted = text
    for pat in KNOWN_SECRET_PATTERNS:
        redacted = pat.sub("[REDACTED]", redacted)
    redacted = BEARER_TOKEN_RE.sub(r"\1[REDACTED]", redacted)
    redacted = BASIC_AUTH_RE.sub(r"\1[REDACTED]", redacted)
    redacted = LITERAL_ASSIGN_SECRET_RE.sub(r"\1\2[REDACTED]\2", redacted)

    def _redact_unquoted(match: re.Match[str]) -> str:
        prefix, val = match.group(1), match.group(2)
        if len(val) < 4 or val.lower() in SAFE_UNQUOTED_VALUES or ATTR_ACCESS_RE.match(val):
            return match.group(0)
        return f"{prefix}[REDACTED]"

    redacted = UNQUOTED_ENV_SECRET_RE.sub(_redact_unquoted, redacted)

    def _redact_high_entropy(match: re.Match[str]) -> str:
        quote, inner = match.group(1), match.group(2)
        if "[REDACTED]" in inner or inner.startswith(("http://", "https://", "/")) or " " in inner:
            return match.group(0)
        if _shannon_entropy(inner) > 4.0:
            return f"{quote}[REDACTED]{quote}"
        return match.group(0)

    return QUOTED_LITERAL_RE.sub(_redact_high_entropy, redacted)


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


def _infer_category(scanner: str, rule_id: str, rule_props: dict[str, Any], cwes: list[str] | None = None) -> str:
    if scanner == "gitleaks":
        return "secret"
    cwe_set = set(cwes or [])
    if scanner == "opengrep":
        if SECRET_RULE_ID_RE.search(rule_id) or bool(cwe_set & SECRET_CWES):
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
        if "secret" in tags or bool(cwe_set & SECRET_CWES):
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
        if not candidate.is_relative_to(src_root):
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


def extract_sarif_files_in_error(data: dict[str, Any], src_dir: Path | None = None) -> list[str]:
    """Extract target file paths reported in SARIF invocations[].toolExecutionNotifications[]."""
    files: set[str] = set()
    for run in data.get("runs", []) or []:
        for inv in run.get("invocations", []) or []:
            notifs = inv.get("toolExecutionNotifications") or []
            for notif in notifs:
                if not isinstance(notif, dict):
                    continue
                found_from_loc = False
                for loc in notif.get("locations") or []:
                    phys = (loc or {}).get("physicalLocation") or {}
                    uri = (phys.get("artifactLocation") or {}).get("uri")
                    if uri:
                        cleaned = _clean_path(str(uri), src_dir)
                        if cleaned and cleaned != "N/A":
                            files.add(cleaned)
                            found_from_loc = True
                if found_from_loc:
                    continue
                msg_text = str((notif.get("message") or {}).get("text") or "")
                if not msg_text:
                    continue
                first_line = msg_text.splitlines()[0]
                m = SARIF_NOTIF_AT_LINE_RE.search(first_line)
                if not m:
                    m = SARIF_NOTIF_ON_FILE_RE.search(first_line)
                if m:
                    raw_path = m.group(1).rstrip(":.,;)")
                    cleaned = _clean_path(raw_path, src_dir)
                    if cleaned and cleaned != "N/A":
                        files.add(cleaned)
    return sorted(files)


def _parse_sarif_detailed(
    sarif_path: Path,
    scanner: str,
    src_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], int, str, list[str]]:
    """Parse a SARIF 2.1.0 file and return (findings, suppressed_count, status, files_in_error)."""
    if not sarif_path.is_file():
        return [], 0, "missing", []

    try:
        data = json.loads(sarif_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [], 0, "error", []

    files_in_error = extract_sarif_files_in_error(data, src_dir=src_dir)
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
            cwes = _extract_cwes(rule_props, result_props)
            category = _infer_category(scanner, rule_id, rule_props, cwes=cwes)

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

            # Never read source lines from disk for secrets; redact all other snippets defensively (P0-5)
            if category == "secret":
                snippet = "[REDACTED - secret value intentionally omitted]"
            else:
                sarif_snippet = (region.get("snippet") or {}).get("text") or ""
                if sarif_snippet.strip():
                    snippet = sarif_snippet.strip()[:MAX_SNIPPET_CHARS]
                else:
                    snippet = _read_code_context(src_dir, file_path, start_line)
                snippet = redact_snippet(snippet)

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

    status = "partial" if files_in_error else "ok"
    return findings, suppressed_count, status, files_in_error


def parse_sarif_file(
    sarif_path: Path,
    scanner: str,
    src_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], int, str]:
    """Parse a SARIF 2.1.0 file and return (findings, suppressed_count, status)."""
    findings, suppressed_count, status, _ = _parse_sarif_detailed(sarif_path, scanner, src_dir=src_dir)
    return findings, suppressed_count, status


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


def _resolve_scanner_status(
    scanner_name: str,
    parse_status: str,
    manifest_entry: dict[str, Any] | None,
    files_in_error: list[str],
) -> str:
    """Combine scan-manifest.json execution status with SARIF parse outcome (P0-2)."""
    if manifest_entry:
        m_status = str(manifest_entry.get("status") or "").lower()
        m_exit = manifest_entry.get("exit_code")
        if m_status == "skipped":
            return "skipped"
        if m_status == "error":
            return "error"
        if isinstance(m_exit, int):
            if scanner_name.startswith("zap-"):
                if m_exit >= 3 or m_exit < 0:
                    return "error"
            elif m_exit != 0:
                return "error"
    if parse_status in ("missing", "error"):
        return parse_status
    if files_in_error:
        return "partial"
    return "ok"


def build_compact_report(
    out_dir: Path,
    project_name: str,
    src_dir: Path | None = None,
    rules_index_path: Path | None = None,
    max_candidates: int = DEFAULT_MAX_CANDIDATES,
) -> dict[str, Any]:
    """Combine all SARIF files, scan-manifest.json, surface.json and CycloneDX SBOM into findings-compact.json.

    When rules_index_path (or surface.json) is present (D3), separates Opengrep findings into
    `detect` (kept in findings-compact.json) and `candidate` (written to candidates.json + coverage.json).
    """
    manifest_path = out_dir / "scan-manifest.json"
    manifest: dict[str, Any] | None = None
    if manifest_path.is_file():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                manifest = loaded
        except (OSError, json.JSONDecodeError):
            manifest = None

    manifest_scanners = manifest.get("scanners", {}) if isinstance(manifest, dict) else {}
    if not isinstance(manifest_scanners, dict):
        manifest_scanners = {}

    rules_index: dict[str, Any] | None = None
    if rules_index_path and rules_index_path.is_file():
        try:
            rules_index = json.loads(rules_index_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            rules_index = None

    surface_data: dict[str, Any] | None = None
    surface_path = out_dir / "surface.json"
    if surface_path.is_file():
        try:
            surface_data = json.loads(surface_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            surface_data = None

    scanners = [
        ("gitleaks", out_dir / "gitleaks.sarif"),
        ("trivy", out_dir / "trivy.sarif"),
        ("opengrep", out_dir / "opengrep.sarif"),
    ]

    all_findings: list[dict[str, Any]] = []
    scanner_status: dict[str, str] = {}
    files_in_error_map: dict[str, list[str]] = {}
    suppressed_total = 0

    for scanner_name, sarif_file in scanners:
        m_entry = manifest_scanners.get(scanner_name) if isinstance(manifest_scanners.get(scanner_name), dict) else None
        if m_entry and str(m_entry.get("status") or "").lower() == "skipped":
            scanner_status[scanner_name] = "skipped"
            continue
        parsed, suppressed, parse_status, files_in_error = _parse_sarif_detailed(
            sarif_file, scanner_name, src_dir=src_dir
        )
        final_status = _resolve_scanner_status(scanner_name, parse_status, m_entry, files_in_error)
        scanner_status[scanner_name] = final_status
        if files_in_error:
            files_in_error_map[scanner_name] = files_in_error
        # Do not ingest potentially partial/stale findings if the scanner itself errored
        if final_status != "error":
            all_findings.extend(parsed)
            suppressed_total += suppressed
        if m_entry is not None:
            m_entry["status"] = final_status
            m_entry["files_in_error"] = files_in_error

    # Optional OWASP ZAP DAST JSON reports
    for zap_name, zap_file in (
        ("zap-baseline", out_dir / "zap-baseline.json"),
        ("zap-api", out_dir / "zap-api.json"),
    ):
        m_entry = manifest_scanners.get(zap_name) if isinstance(manifest_scanners.get(zap_name), dict) else None
        if zap_file.is_file() or m_entry is not None:
            zap_findings, zap_parse_status = parse_zap_json_file(zap_file, zap_name)
            final_zap_status = _resolve_scanner_status(zap_name, zap_parse_status, m_entry, [])
            scanner_status[zap_name] = final_zap_status
            if final_zap_status != "error":
                all_findings.extend(zap_findings)
            if m_entry is not None:
                m_entry["status"] = final_zap_status

    # Persist enriched scan-manifest.json (with files_in_error & reconciled statuses)
    if manifest is not None:
        try:
            manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        except OSError:
            pass

    # Deduplicate on (scanner, rule_id, file, line) AND collapse duplicate GHA unpinned-action rules on same (file, line)
    seen: set[tuple[str, str, str, int | None]] = set()
    seen_gha_pin: set[tuple[str, int | None]] = set()
    # Sort so custom sec-audit.cicd.gha-unpinned-action wins over overlapping community rule on same location
    all_findings_ordered = sorted(
        all_findings,
        key=lambda it: (0 if "sec-audit.cicd.gha-unpinned-action" in str(it.get("rule_id") or "") else 1),
    )
    deduped_all: list[dict[str, Any]] = []
    for item in all_findings_ordered:
        if is_redundant_sca_json_rule(item):
            continue
        rid = str(item.get("rule_id") or "")
        key = (item["scanner"], rid, item["file"], item["line"])
        if key in seen:
            continue
        if (
            "sec-audit.cicd.gha-unpinned-action" in rid
            or "third-party-action-not-pinned-to-commit-sha" in rid
        ):
            pin_key = (item["file"], item["line"])
            if pin_key in seen_gha_pin:
                continue
            seen_gha_pin.add(pin_key)
        seen.add(key)
        deduped_all.append(item)

    # D3: split detect vs candidate when rules_index or surface.json is available
    enable_d3 = (rules_index is not None) or (surface_data is not None)
    if enable_d3:
        detect_list: list[dict[str, Any]] = []
        candidate_list: list[dict[str, Any]] = []
        for item in deduped_all:
            if classify_finding_profile(item, rules_index) == "candidate":
                candidate_list.append(item)
            else:
                detect_list.append(item)
        deduped = detect_list
    else:
        deduped = deduped_all
        candidate_list = []

    # D6.3: deterministic SCA reachability before LLM (downgrades not_imported direct/dev deps to INFO)
    sca_reachability_counts = annotate_sca_reachability(deduped, src_dir=src_dir)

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

    summary_block: dict[str, Any] = {
        "total_findings": len(deduped),
        "suppressed_inline": suppressed_total,
        "by_severity": {sev: by_severity.get(sev, 0) for sev in SEVERITY_ORDER},
        "by_category": dict(by_category),
        "by_scanner": dict(by_scanner),
        "scanner_status": scanner_status,
        "files_in_error": files_in_error_map,
        "sca_reachability": sca_reachability_counts,
    }

    if enable_d3:
        candidates_doc, candidates_meta = build_candidates_report(
            candidate_findings=candidate_list,
            detect_findings=deduped,
            surface_data=surface_data,
            max_candidates=max_candidates,
        )
        (out_dir / "candidates.json").write_text(
            json.dumps(candidates_doc, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        coverage_doc = build_initial_coverage(
            surface_data=surface_data,
            candidates_meta=candidates_meta,
            manifest_data=manifest,
            compact_summary=summary_block,
        )
        (out_dir / "coverage.json").write_text(
            json.dumps(coverage_doc, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        summary_block["candidates_count"] = len(candidates_doc["candidates"])
        summary_block["candidates_trimmed"] = candidates_doc["trimmed_count"]

    report: dict[str, Any] = {
        "schema_version": "1.1",
        "project": project_name,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": summary_block,
        "sbom": sbom_summary,
        "findings": deduped,
    }
    if manifest is not None:
        report["manifest"] = manifest
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Normalize SARIF and CycloneDX outputs into findings-compact.json")
    parser.add_argument("--src-dir", type=Path, default=None, help="Source repository root (for context snippets)")
    parser.add_argument("--out-dir", type=Path, required=True, help="Directory containing SARIF and SBOM files")
    parser.add_argument("--project-name", type=str, default="target-project", help="Project display name")
    parser.add_argument("--rules-index", type=Path, default=None, help="Optional rules-index.json for detect/candidate split (D3)")
    parser.add_argument("--max-candidates", type=int, default=DEFAULT_MAX_CANDIDATES, help="Max candidates kept in candidates.json")
    args = parser.parse_args(argv)

    rules_idx = args.rules_index
    if rules_idx is None:
        default_idx = Path("/opt/sec-audit/rules/rules-index.json")
        if default_idx.is_file():
            rules_idx = default_idx

    compact = build_compact_report(
        out_dir=args.out_dir,
        project_name=args.project_name,
        src_dir=args.src_dir,
        rules_index_path=rules_idx,
        max_candidates=args.max_candidates,
    )
    out_file = args.out_dir / "findings-compact.json"
    out_file.write_text(json.dumps(compact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    cand_note = ""
    if "candidates_count" in compact["summary"]:
        cand_note = f", candidats={compact['summary']['candidates_count']}"
    print(
        f"[normalize] {compact['summary']['total_findings']} findings normalisés "
        f"(CRITICAL={compact['summary']['by_severity']['CRITICAL']}, "
        f"HIGH={compact['summary']['by_severity']['HIGH']}, "
        f"MEDIUM={compact['summary']['by_severity']['MEDIUM']}, "
        f"LOW={compact['summary']['by_severity']['LOW']}{cand_note}) -> {out_file}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
