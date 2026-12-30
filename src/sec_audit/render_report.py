"""Render detection-oriented autonomous HTML5 (zero CDN) and Markdown reports (D7).

Structure of AUDIT_REPORT.html and AUDIT_REPORT.md:
1. Header: confirmed findings by contextual severity, duration & cost, one-line coverage.
2. Confirmed findings (sorted by contextual severity then vuln_class) with clickable
   proof trace (file:line + confined, redacted 3-line excerpt), preconditions,
   missing control, and remediation.
3. Uncertain findings (`UNCERTAIN`) with reason of uncertainty.
4. Dependencies: deterministic "upgrade X from a to b fixes N CVEs" grouping + hygiene.
5. Mandatory Coverage Map (rendered even when empty): endpoints table, languages without
   rules, unparsed files, applied exclusions, candidates dropped by cap, failed LLM batches.
6. Appendices: raw deterministic `detect` findings (filterable), scanner traceability,
   SBOM CycloneDX, living DB delta, LLM consumption metrics, and concise Phase 2/3 summaries.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sec_audit.issue_db import extract_llm_output_meta, is_core_security_path
from sec_audit.normalize import redact_snippet

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_RANK = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}

INLINE_CODE_RE = re.compile(r"`([^`]+)`")
BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")
TRIAGE_JSON_BLOCK_RE = re.compile(
    r"\n*```(?:json\s+sec-audit-triage|sec-audit-triage)\s*\n.*?\n```\s*",
    re.DOTALL | re.IGNORECASE,
)

# Deterministic Trivy SARIF message parsers for dependency upgrade grouping (D7)
TRIVY_PKG_RE = re.compile(r"(?:Package|PkgName)\s*:\s*([^\s,\n]+)", re.IGNORECASE)
TRIVY_INST_RE = re.compile(r"Installed Version\s*:\s*([^\s,\n]+)", re.IGNORECASE)
TRIVY_FIXED_RE = re.compile(r"Fixed Version\s*:\s*([^\n]+)", re.IGNORECASE)
PKG_AT_VER_RE = re.compile(r"\b(?:pkg|package)\s+([a-zA-Z0-9._/@-]+)@([^\s,)]+)", re.IGNORECASE)

TRIAGE_LABELS = {
    "LLM_TRUE_POSITIVE": ("VRAI POSITIF", "triage-tp"),
    "LLM_HYGIENE_ACTION": ("HYGIÈNE / PURGE", "triage-hygiene"),
    "LLM_FALSE_POSITIVE": ("FAUX POSITIF", "triage-fp"),
    "LLM_TO_CONFIRM": ("À CONFIRMER", "triage-confirm"),
    "HUMAN_OVERRIDE": ("DÉCISION HUMAINE", "triage-human"),
}


PINNING_HYGIENE_RULE_TOKENS = (
    "sec-audit.cicd.gha-unpinned-action",
    "third-party-action-not-pinned-to-commit-sha",
    "sec-audit.cicd.azdo-unpinned-task",
    "sec-audit.supply-chain.dockerfile-unpinned-base-image",
)

NON_APP_STACK_LANGS = frozenset({"html", "yaml", "dockerfile", "sql", "makefile", "terraform"})
NON_APP_ERROR_EXTENSIONS = frozenset({".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".md", ".txt", ""})
SECURITY_HOP_TOKENS = ("guard", "middleware", "auth", "policy", "permission", "role", "tenant", "filter", "interceptor")
SINK_MERGE_LINE_TOLERANCE = 5
HOP_GROUP_LINE_TOLERANCE = 3


def _detect_git_context(src_dir: Path | None) -> dict[str, str] | None:
    """Return {'sha': short_sha, 'branch': branch_name} for src_dir if it is a Git repository."""
    if src_dir is None or not src_dir.is_dir():
        return None
    try:
        sha_res = subprocess.run(
            ["git", "-C", str(src_dir), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if sha_res.returncode != 0 or not sha_res.stdout.strip():
            return None
        br_res = subprocess.run(
            ["git", "-C", str(src_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        branch = br_res.stdout.strip() if br_res.returncode == 0 else ""
        return {"sha": sha_res.stdout.strip(), "branch": branch}
    except (OSError, subprocess.TimeoutExpired):
        return None


def _format_gate_status(gate_data: dict[str, Any] | None) -> tuple[str, str]:
    """Return (label, css_class) describing the CI gate state from gate.json."""
    if not isinstance(gate_data, dict):
        return "inactif (--fail-on none)", "triage-fp"
    spec = str(gate_data.get("spec") or "none").strip()
    if not spec or spec.lower() == "none":
        return "inactif (--fail-on none)", "triage-fp"
    passed = bool(gate_data.get("passed"))
    violations = gate_data.get("violations") or []
    if passed:
        return f"PASSÉ ({spec})", "sev-LOW"
    return f"ÉCHOUÉ ({spec} — {len(violations)} violation(s))", "sev-CRITICAL"


def _format_scanner_status_entry(scanner: str, status: str, files_in_error: dict[str, list[str]]) -> str:
    """Format scanner status with concise non-app vs app error breakdown when status is partial."""
    base = f"`{scanner}`={status}"
    err_files = [str(f) for f in (files_in_error.get(scanner) or []) if f]
    if str(status).lower() != "partial" or not err_files:
        return base
    non_app = 0
    app_err = 0
    exts: set[str] = set()
    for fp in err_files:
        ext = Path(fp).suffix.lower()
        if ext in NON_APP_ERROR_EXTENSIONS or Path(fp).name.lower() in ("gradlew", "dockerfile", "makefile"):
            non_app += 1
            exts.add(ext or "shell")
        else:
            app_err += 1
    if app_err == 0 and non_app > 0:
        ext_list = "/".join(sorted(exts)[:4])
        return f"{base} ({non_app} fichier(s) {ext_list} non parsé(s), 0 erreur code applicatif)"
    return f"{base} ({len(err_files)} fichier(s) non parsé(s) dont {app_err} code applicatif)"


def _is_security_control_hop(rel_path: str) -> bool:
    low = (rel_path or "").replace("\\", "/").lower()
    if not low:
        return False
    if is_core_security_path(low):
        return True
    name = Path(low).name
    return any(tok in name for tok in SECURITY_HOP_TOKENS)


def _extract_entry_label(item: dict[str, Any]) -> str | None:
    for st in item.get("trace") or []:
        if isinstance(st, dict) and str(st.get("role") or "").lower() == "entry" and st.get("file"):
            ln = st.get("line")
            return f"{st['file']}:{ln}" if ln else str(st["file"])
    return item.get("matched_endpoint_id") or item.get("ref") or None


def _merge_confirmed_by_sink(confirmed: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deterministically deduplicate CONFIRMED findings hitting the same (vuln_class, file, line ±5)."""
    merged: list[dict[str, Any]] = []
    for item in confirmed:
        vcls = item["vuln_class"]
        fpath = item["file"]
        line_no = item.get("line")
        target: dict[str, Any] | None = None
        for existing in merged:
            if existing["vuln_class"] != vcls or existing["file"] != fpath:
                continue
            ex_line = existing.get("line")
            if isinstance(line_no, int) and isinstance(ex_line, int):
                if abs(line_no - ex_line) <= SINK_MERGE_LINE_TOLERANCE:
                    target = existing
                    break
            elif line_no is None and ex_line is None:
                target = existing
                break

        entry_lbl = _extract_entry_label(item)
        if target is None:
            copy = dict(item)
            copy["sources"] = [item["source"]]
            copy["merged_count"] = 1
            copy["merged_refs"] = [r for r in [item.get("ref")] if r]
            copy["affected_entries"] = [entry_lbl] if entry_lbl else []
            merged.append(copy)
            continue

        # Merge into existing sink representative
        target["merged_count"] = int(target.get("merged_count") or 1) + 1
        if item["source"] not in target["sources"]:
            target["sources"].append(item["source"])
        if item.get("ref") and item["ref"] not in target["merged_refs"]:
            target["merged_refs"].append(item["ref"])
        if entry_lbl and entry_lbl not in target["affected_entries"]:
            target["affected_entries"].append(entry_lbl)
        for c in item.get("cwe") or []:
            if c not in target["cwe"]:
                target["cwe"].append(c)

        # Keep higher severity and richer proof trace / text
        item_sev_rank = SEVERITY_RANK.get(item["severity"], 99)
        tgt_sev_rank = SEVERITY_RANK.get(target["severity"], 99)
        if item_sev_rank < tgt_sev_rank:
            target["severity"] = item["severity"]
            target["base_severity"] = item["base_severity"]
            if item.get("preconditions"):
                target["preconditions"] = item["preconditions"]
            if item.get("missing_control"):
                target["missing_control"] = item["missing_control"]
            if item.get("remediation"):
                target["remediation"] = item["remediation"]
        else:
            if not target.get("preconditions") and item.get("preconditions"):
                target["preconditions"] = item["preconditions"]
            if not target.get("missing_control") and item.get("missing_control"):
                target["missing_control"] = item["missing_control"]
            if not target.get("remediation") and item.get("remediation"):
                target["remediation"] = item["remediation"]

        if len(item.get("trace") or []) > len(target.get("trace") or []):
            target["trace"] = list(item["trace"])
            if item.get("line") is not None:
                target["line"] = item["line"]
        if not item.get("uninventoried_entry"):
            target["uninventoried_entry"] = False
    return merged


def group_confirmed_by_root_cause(confirmed: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group sink-deduplicated CONFIRMED findings by shared security-control hop or shared (vuln_class, file)."""
    if not confirmed:
        return []

    # 1. Detect security-control hops shared by >= 2 findings of the same vuln_class
    hop_clusters: list[dict[str, Any]] = []
    for idx, item in enumerate(confirmed):
        vcls = item["vuln_class"]
        sec_hops = [
            st
            for st in (item.get("trace") or [])
            if isinstance(st, dict)
            and str(st.get("role") or "").lower() == "hop"
            and st.get("file")
            and _is_security_control_hop(str(st["file"]))
        ]
        for hop in sec_hops:
            hf = str(hop["file"])
            hl = hop.get("line") if isinstance(hop.get("line"), int) else 0
            matched_cluster = None
            for cl in hop_clusters:
                if cl["vuln_class"] == vcls and cl["file"] == hf and abs(cl["line"] - hl) <= HOP_GROUP_LINE_TOLERANCE:
                    matched_cluster = cl
                    break
            if matched_cluster is None:
                hop_clusters.append({"vuln_class": vcls, "file": hf, "line": hl, "member_idxs": {idx}})
            else:
                matched_cluster["member_idxs"].add(idx)

    # Sort shared hop clusters by size descending so the strongest shared root cause wins
    shared_hops = [cl for cl in hop_clusters if len(cl["member_idxs"]) >= 2]
    shared_hops.sort(key=lambda cl: (-len(cl["member_idxs"]), cl["file"], cl["line"]))

    assigned: set[int] = set()
    groups: list[dict[str, Any]] = []

    for cl in shared_hops:
        members_idx = sorted(i for i in cl["member_idxs"] if i not in assigned)
        if len(members_idx) < 2:
            continue
        assigned.update(members_idx)
        members = [confirmed[i] for i in members_idx]
        anchor = f"{cl['file']}:{cl['line']}" if cl["line"] else cl["file"]
        groups.append(_build_root_cause_group(members, root_cause_kind="shared_hop", root_cause_label=anchor))

    # 2. Group remaining findings that share the exact same (vuln_class, file)
    by_file_class: dict[tuple[str, str], list[int]] = defaultdict(list)
    for idx, item in enumerate(confirmed):
        if idx not in assigned:
            by_file_class[(item["vuln_class"], item["file"])].append(idx)

    for (vcls, fpath), idxs in by_file_class.items():
        members = [confirmed[i] for i in idxs]
        if len(members) >= 2:
            groups.append(_build_root_cause_group(members, root_cause_kind="same_file", root_cause_label=fpath))
        else:
            m = members[0]
            loc = f"{m['file']}:{m['line']}" if m.get("line") else m["file"]
            groups.append(_build_root_cause_group(members, root_cause_kind="single", root_cause_label=loc))

    groups.sort(
        key=lambda g: (
            SEVERITY_RANK.get(g["severity"], 99),
            -int(g["total_occurrences"]),
            g["vuln_class"],
            g["root_cause_label"],
        )
    )
    return groups


def _build_root_cause_group(
    members: list[dict[str, Any]],
    *,
    root_cause_kind: str,
    root_cause_label: str,
) -> dict[str, Any]:
    ordered = sorted(
        members,
        key=lambda x: (
            SEVERITY_RANK.get(x["severity"], 99),
            -len(x.get("trace") or []),
            x["file"],
            int(x.get("line") or 0),
        ),
    )
    primary = ordered[0]
    cwes: list[str] = []
    for m in ordered:
        for c in m.get("cwe") or []:
            if c not in cwes:
                cwes.append(c)
    total_occ = sum(int(m.get("merged_count") or 1) for m in ordered)
    return {
        "root_cause_kind": root_cause_kind,
        "root_cause_label": root_cause_label,
        "severity": primary["severity"],
        "vuln_class": primary["vuln_class"],
        "cwe": cwes,
        "primary": primary,
        "members": ordered,
        "total_occurrences": total_occ,
    }


def is_pinning_hygiene_finding(finding: dict[str, Any]) -> bool:
    rid = str(finding.get("rule_id") or "")
    return any(tok in rid for tok in PINNING_HYGIENE_RULE_TOKENS)


def group_pinning_hygiene(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group CI/CD and Dockerfile pinning findings per file in Hygiene (R11)."""
    by_file: dict[tuple[str, str], dict[str, Any]] = {}
    for f in findings:
        if not is_pinning_hygiene_finding(f):
            continue
        fp = str(f.get("file") or "N/A")
        rid = str(f.get("rule_id") or "")
        short_rule = rid.split("sec-audit.")[-1] if "sec-audit." in rid else rid
        key = (fp, short_rule)
        entry = by_file.get(key)
        if entry is None:
            entry = {"file": fp, "rule": short_rule, "count": 0, "lines": []}
            by_file[key] = entry
        entry["count"] += 1
        if isinstance(f.get("line"), int):
            entry["lines"].append(int(f["line"]))
    return sorted(by_file.values(), key=lambda x: (-x["count"], x["file"], x["rule"]))


def _detect_uncovered_app_stacks(surface: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Return application programming languages in surface.json with inventory_supported == False (R7)."""
    if not isinstance(surface, dict):
        return []
    langs = surface.get("languages")
    if not isinstance(langs, list):
        return []
    uncovered: list[dict[str, Any]] = []
    for item in langs:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip().lower()
        if not name or name in NON_APP_STACK_LANGS:
            continue
        if item.get("inventory_supported") is False and int(item.get("files") or 0) > 0:
            uncovered.append({"name": name, "files": int(item.get("files") or 0), "pct": float(item.get("pct") or 0.0)})
    return uncovered


def _strip_triage_json_block(md_text: str) -> str:
    return TRIAGE_JSON_BLOCK_RE.sub("\n", md_text).strip()


def _is_pure_false_positive(finding: dict[str, Any]) -> bool:
    tstatus = str(finding.get("triage_status") or "")
    lstatus = str(finding.get("lifecycle_status") or "")
    sev = str(finding.get("severity") or "").upper()
    if tstatus == "LLM_HYGIENE_ACTION":
        return False
    if lstatus == "FALSE_POSITIVE":
        return True
    if tstatus == "LLM_FALSE_POSITIVE":
        return sev not in ("CRITICAL", "HIGH")
    return False


def _format_inline_md(text: str) -> str:
    escaped = html.escape(text, quote=True)
    escaped = INLINE_CODE_RE.sub(lambda m: f"<code>{m.group(1)}</code>", escaped)
    escaped = BOLD_RE.sub(lambda m: f"<strong>{m.group(1)}</strong>", escaped)
    return escaped


def markdown_to_safe_html(md_text: str) -> str:
    """Lightweight stdlib Markdown-to-HTML renderer with strict HTML escaping."""
    lines = md_text.splitlines()
    out: list[str] = []
    in_code = False
    in_list = False
    in_table = False

    def close_list() -> None:
        nonlocal in_list
        if in_list:
            out.append("</ul>")
            in_list = False

    def close_table() -> None:
        nonlocal in_table
        if in_table:
            out.append("</tbody></table></div>")
            in_table = False

    for line in lines:
        stripped = line.strip()

        if stripped.startswith("```"):
            close_list()
            close_table()
            if not in_code:
                out.append("<pre><code>")
                in_code = True
            else:
                out.append("</code></pre>")
                in_code = False
            continue

        if in_code:
            out.append(html.escape(line, quote=True))
            continue

        if not stripped:
            close_list()
            close_table()
            continue

        if stripped.startswith("|") and stripped.endswith("|"):
            close_list()
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if all(set(c) <= {"-", ":", " "} for c in cells):
                continue
            if not in_table:
                out.append('<div class="table-wrap"><table class="md-table"><thead><tr>')
                for cell in cells:
                    out.append(f"<th>{_format_inline_md(cell)}</th>")
                out.append("</tr></thead><tbody>")
                in_table = True
            else:
                out.append("<tr>")
                for cell in cells:
                    out.append(f"<td>{_format_inline_md(cell)}</td>")
                out.append("</tr>")
            continue

        close_table()

        if stripped.startswith("### "):
            close_list()
            out.append(f"<h4>{_format_inline_md(stripped[4:])}</h4>")
        elif stripped.startswith("## "):
            close_list()
            out.append(f"<h3>{_format_inline_md(stripped[3:])}</h3>")
        elif stripped.startswith("# "):
            close_list()
            out.append(f"<h2>{_format_inline_md(stripped[2:])}</h2>")
        elif stripped.startswith(("- ", "* ")):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{_format_inline_md(stripped[2:])}</li>")
        else:
            close_list()
            out.append(f"<p>{_format_inline_md(stripped)}</p>")

    if in_code:
        out.append("</code></pre>")
    close_list()
    close_table()
    return "\n".join(out)


def _format_int(val: Any) -> str:
    if isinstance(val, (int, float)):
        return f"{int(val):,}".replace(",", " ")
    return "0"


def _safe_read_trace_excerpt(src_dir: Path | None, rel_file: str, line: int | None) -> str:
    """Safely read a redacted 3-line excerpt around (rel_file, line) strictly inside src_dir."""
    if src_dir is None or not rel_file or not isinstance(line, int) or line < 1:
        return ""
    clean = str(rel_file).strip().replace("\\", "/")
    if clean.startswith("/"):
        return ""
    rel_path = Path(clean)
    if ".." in rel_path.parts:
        return ""
    try:
        src_root = src_dir.resolve()
        target = (src_root / rel_path).resolve()
        if not target.is_relative_to(src_root) or not target.is_file():
            return ""
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if not lines or line > len(lines):
        return ""
    start = max(1, line - 1)
    end = min(len(lines), line + 1)
    snippet_lines = []
    for idx in range(start, end + 1):
        marker = ">" if idx == line else " "
        snippet_lines.append(f"{marker} {idx}: {lines[idx - 1][:220]}")
    return redact_snippet("\n".join(snippet_lines))


def _collect_detection_findings(
    data: dict[str, Any],
    verified_data: dict[str, Any] | None = None,
    logic_data: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Collect deduplicated CONFIRMED and UNCERTAIN detection findings with full trace metadata."""
    by_key: dict[str, dict[str, Any]] = {}

    def _ingest(item: dict[str, Any], default_source: str) -> None:
        verdict = str(item.get("verdict") or "").strip().upper()
        if verdict not in ("CONFIRMED", "UNCERTAIN"):
            return
        fp = str(item.get("fingerprint") or "").strip()
        trace = item.get("trace") if isinstance(item.get("trace"), list) else []
        file_loc = str(item.get("file") or "")
        line_no = item.get("line")
        if not file_loc and trace:
            for st in trace:
                if isinstance(st, dict) and str(st.get("role") or "").lower() == "sink" and st.get("file"):
                    file_loc = str(st["file"])
                    line_no = st.get("line")
                    break
            if not file_loc and isinstance(trace[0], dict):
                file_loc = str(trace[0].get("file") or "N/A")
                line_no = trace[0].get("line")
        file_loc = file_loc or "N/A"
        sev = str(item.get("contextual_severity") or item.get("severity") or item.get("base_severity") or "MEDIUM").upper()
        if sev not in SEVERITY_RANK:
            sev = "MEDIUM"
        vcls = str(item.get("vuln_class") or "other").strip().lower()
        key = fp or f"{default_source}|{vcls}|{file_loc}|{line_no}|{item.get('ref', '')}"

        normalized = {
            "fingerprint": fp,
            "id": str(item.get("id") or item.get("ref") or fp[:8] or "DET"),
            "source": str(item.get("scanner") or default_source),
            "verdict": verdict,
            "severity": sev,
            "base_severity": str(item.get("base_severity") or sev).upper(),
            "vuln_class": vcls,
            "cwe": list(item.get("cwe") or []),
            "file": file_loc,
            "line": line_no if isinstance(line_no, int) else None,
            "trace": [st for st in trace if isinstance(st, dict)],
            "preconditions": str(item.get("preconditions") or "").strip(),
            "missing_control": str(item.get("missing_control") or "").strip(),
            "remediation": str(item.get("remediation") or "").strip(),
            "downgrade_reason": str(item.get("downgrade_reason") or "").strip(),
            "uninventoried_entry": bool(item.get("uninventoried_entry")),
            "matched_endpoint_id": item.get("matched_endpoint_id") or None,
            "ref": str(item.get("ref") or ""),
        }
        prev = by_key.get(key)
        if prev is None or (len(normalized["trace"]) > len(prev["trace"])) or (
            normalized["downgrade_reason"] and not prev["downgrade_reason"]
        ):
            # Preserve display ID from findings-compact when available
            if prev and prev.get("id", "").startswith("F-") and not normalized["id"].startswith("F-"):
                normalized["id"] = prev["id"]
            by_key[key] = normalized

    for f in data.get("findings") or []:
        _ingest(f, str(f.get("scanner") or "detect"))
    for v in (verified_data or {}).get("verdicts") or []:
        _ingest(v, "llm-verify")
    for f in (logic_data or {}).get("findings") or []:
        _ingest(f, "llm-logic")

    def _sort_key(item: dict[str, Any]) -> tuple[int, str, str, int, str]:
        return (
            SEVERITY_RANK.get(item["severity"], 99),
            item["vuln_class"],
            item["file"],
            int(item["line"] or 0),
            item["fingerprint"],
        )

    confirmed_raw = sorted((x for x in by_key.values() if x["verdict"] == "CONFIRMED"), key=_sort_key)
    confirmed = sorted(_merge_confirmed_by_sink(confirmed_raw), key=_sort_key)
    uncertain = sorted((x for x in by_key.values() if x["verdict"] == "UNCERTAIN"), key=_sort_key)
    return confirmed, uncertain


def group_sca_dependencies(findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Deterministically group SCA CVEs into actionable upgrade recommendations + hygiene items (D7 / R10)."""
    upgrade_groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    hygiene_items: list[dict[str, Any]] = []

    for f in findings:
        if str(f.get("triage_status") or "") == "LLM_HYGIENE_ACTION":
            hygiene_items.append(f)
            if str(f.get("category") or "") == "sca":
                continue

        if str(f.get("category") or "") != "sca":
            continue

        msg = str(f.get("message") or "")
        pkg = str(f.get("package") or "").strip()
        inst = str(f.get("installed_version") or "").strip()
        fixed = str(f.get("fixed_version") or "").strip()

        if not pkg:
            m_pkg = TRIVY_PKG_RE.search(msg)
            if m_pkg:
                pkg = m_pkg.group(1).strip()
        if not inst:
            m_inst = TRIVY_INST_RE.search(msg)
            if m_inst:
                inst = m_inst.group(1).strip()
        if not pkg:
            m_at = PKG_AT_VER_RE.search(msg)
            if m_at:
                pkg = m_at.group(1).strip()
                inst = inst or m_at.group(2).strip()
        if not fixed:
            m_fix = TRIVY_FIXED_RE.search(msg)
            if m_fix:
                fixed = m_fix.group(1).strip().split(",")[0].strip()

        pkg = pkg or str(f.get("file") or "dépendance")
        inst = inst or "?"
        fixed = fixed or "dernière version corrigée"

        gkey = (pkg, inst, fixed)
        grp = upgrade_groups.get(gkey)
        if grp is None:
            grp = {
                "package": pkg,
                "installed_version": inst,
                "fixed_version": fixed,
                "cves": [],
                "by_severity": defaultdict(int),
                "files": set(),
                "reachability": set(),
            }
            upgrade_groups[gkey] = grp

        cve_id = str(f.get("rule_id") or f.get("id") or "")
        if cve_id and cve_id not in grp["cves"]:
            grp["cves"].append(cve_id)
        sev = str(f.get("severity") or "MEDIUM").upper()
        grp["by_severity"][sev] += 1
        if f.get("file"):
            grp["files"].add(str(f["file"]))
        if f.get("reachability"):
            grp["reachability"].add(str(f["reachability"]))

    grouped_list: list[dict[str, Any]] = []
    for grp in upgrade_groups.values():
        by_sev = dict(grp["by_severity"])
        reach_set = grp["reachability"]
        reach_label = "imported" if "imported" in reach_set else ("not_imported" if reach_set == {"not_imported"} else "unknown")
        grouped_list.append(
            {
                "package": grp["package"],
                "installed_version": grp["installed_version"],
                "fixed_version": grp["fixed_version"],
                "cve_count": len(grp["cves"]) or sum(by_sev.values()),
                "cves": sorted(grp["cves"]),
                "by_severity": by_sev,
                "files": sorted(grp["files"]),
                "reachability": reach_label,
            }
        )

    grouped_list.sort(
        key=lambda g: (
            -int(g["by_severity"].get("CRITICAL", 0)),
            -int(g["by_severity"].get("HIGH", 0)),
            -int(g["cve_count"]),
            g["package"],
        )
    )
    return grouped_list, hygiene_items


def _compute_duration_and_cost(
    data: dict[str, Any],
    llm_metrics: dict[str, Any] | None,
    coverage: dict[str, Any] | None,
) -> tuple[float, float | None, int]:
    """Compute (total_duration_s, total_cost_usd_or_None, total_tokens)."""
    dur = 0.0
    manifest = data.get("manifest") or {}
    if isinstance(manifest, dict) and isinstance(manifest.get("scanners"), dict):
        for sc_info in manifest["scanners"].values():
            if isinstance(sc_info, dict) and isinstance(sc_info.get("duration_s"), (int, float)):
                dur += float(sc_info["duration_s"])

    llm_dur = 0.0
    cost_sum = 0.0
    has_cost = False
    total_tokens = 0

    if isinstance(llm_metrics, dict):
        totals = llm_metrics.get("totals") or {}
        if isinstance(totals.get("duration_seconds"), (int, float)):
            llm_dur = max(llm_dur, float(totals["duration_seconds"]))
        if isinstance(totals.get("cost_usd"), (int, float)):
            cost_sum = float(totals["cost_usd"])
            has_cost = True
        if isinstance(totals.get("total_tokens"), (int, float)):
            total_tokens = int(totals["total_tokens"])

    llm_cov = (coverage or {}).get("llm") if isinstance(coverage, dict) else None
    if isinstance(llm_cov, dict):
        if isinstance(llm_cov.get("duration_s"), (int, float)):
            llm_dur = max(llm_dur, float(llm_cov["duration_s"]))
        if isinstance(llm_cov.get("cost_usd"), (int, float)) and not has_cost:
            cost_sum = float(llm_cov["cost_usd"])
            has_cost = True

    return round(dur + llm_dur, 1), (round(cost_sum, 4) if has_cost else None), total_tokens


def _build_coverage_summary_data(
    data: dict[str, Any],
    coverage: dict[str, Any] | None,
    surface: dict[str, Any] | None,
    logic_data: dict[str, Any] | None,
    confirmed: list[dict[str, Any]],
    uncertain: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assemble complete coverage view for Header + mandatory Coverage Map (D7)."""
    cov = coverage if isinstance(coverage, dict) else {}
    surf = surface if isinstance(surface, dict) else {}
    logic = logic_data if isinstance(logic_data, dict) else {}

    endpoints_surf = list(surf.get("endpoints") or [])
    ep_cov = cov.get("endpoints") if isinstance(cov.get("endpoints"), dict) else {}
    ep_total = int(ep_cov.get("total") or len(endpoints_surf))
    ep_reviewed = int(ep_cov.get("reviewed") or len(logic.get("endpoints") or []))
    skipped_raw = ep_cov.get("skipped") if isinstance(ep_cov.get("skipped"), list) else []
    skipped_by_id = {
        str(s.get("endpoint_id") or ""): str(s.get("reason") or "skipped")
        for s in skipped_raw
        if isinstance(s, dict) and s.get("endpoint_id")
    }
    reviewed_ids = {
        str(e.get("endpoint_id") or "")
        for e in (logic.get("endpoints") or [])
        if isinstance(e, dict) and e.get("endpoint_id")
    }

    # Map findings per endpoint_id
    findings_by_ep: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in confirmed + uncertain:
        ep_id = str(item.get("matched_endpoint_id") or item.get("ref") or "")
        if ep_id:
            findings_by_ep[ep_id].append(item)

    endpoint_rows: list[dict[str, Any]] = []
    seen_ep_ids: set[str] = set()
    for ep in endpoints_surf:
        ep_id = str(ep.get("endpoint_id") or "")
        if ep_id:
            seen_ep_ids.add(ep_id)
        if ep_id in skipped_by_id:
            review_status = f"skipped ({skipped_by_id[ep_id]})"
        elif ep_id in reviewed_ids:
            review_status = "reviewed"
        elif ep_reviewed >= ep_total and ep_total > 0 and not skipped_by_id:
            review_status = "reviewed"
        else:
            review_status = "non revu"

        ep_findings = findings_by_ep.get(ep_id, [])
        endpoint_rows.append(
            {
                "endpoint_id": ep_id,
                "method": str(ep.get("method") or "ANY").upper(),
                "path": str(ep.get("path") or "/"),
                "file": str(ep.get("file") or ""),
                "line": ep.get("line"),
                "auth": str(ep.get("auth") or "unknown"),
                "review_status": review_status,
                "findings": ep_findings,
            }
        )

    # Also include any endpoints only present in logic_data if surface.json wasn't provided
    for ep in logic.get("endpoints") or []:
        if not isinstance(ep, dict):
            continue
        ep_id = str(ep.get("endpoint_id") or "")
        if ep_id and ep_id not in seen_ep_ids:
            seen_ep_ids.add(ep_id)
            endpoint_rows.append(
                {
                    "endpoint_id": ep_id,
                    "method": str(ep.get("method") or "ANY").upper(),
                    "path": str(ep.get("path") or "/"),
                    "file": str(ep.get("file") or ""),
                    "line": ep.get("line"),
                    "auth": str(ep.get("auth") or "unknown"),
                    "review_status": str(ep.get("status") or "reviewed"),
                    "findings": findings_by_ep.get(ep_id, []),
                }
            )

    cand_cov = cov.get("candidates") if isinstance(cov.get("candidates"), dict) else {}
    cand_total = int(cand_cov.get("total") or 0)
    cand_verified = int(cand_cov.get("verified") or 0)
    cand_dropped_list = cand_cov.get("dropped") if isinstance(cand_cov.get("dropped"), list) else []
    cand_dropped_count = int(cand_cov.get("dropped_count") or cand_cov.get("trimmed_count") or len(cand_dropped_list))
    cand_unverified_list = cand_cov.get("unverified") if isinstance(cand_cov.get("unverified"), list) else []
    cand_unverified_count = int(cand_cov.get("unverified_count") or len(cand_unverified_list))

    langs_without_rules = list(cov.get("languages_without_rules") or [])
    if not langs_without_rules and isinstance(surf.get("languages"), list):
        langs_without_rules = [
            str(lang.get("name"))
            for lang in surf["languages"]
            if isinstance(lang, dict) and lang.get("name") and int(lang.get("rules_available") or 0) == 0
        ]

    files_in_error: dict[str, list[str]] = {}
    raw_err = cov.get("files_in_error") or (data.get("summary") or {}).get("files_in_error") or {}
    if isinstance(raw_err, dict):
        for sc, flist in raw_err.items():
            if isinstance(flist, list) and flist:
                files_in_error[str(sc)] = [str(x) for x in flist]

    excluded_paths = list(cov.get("excluded_paths") or [])
    if not excluded_paths:
        manifest_excl = (data.get("manifest") or {}).get("exclusions")
        if isinstance(manifest_excl, list):
            excluded_paths = [str(x) for x in manifest_excl]

    llm_cov = cov.get("llm") if isinstance(cov.get("llm"), dict) else {}
    llm_batches = int(llm_cov.get("batches") or 0)
    llm_failed_batches = int(llm_cov.get("failed_batches") or 0)
    llm_batch_failures = llm_cov.get("batch_failures") if isinstance(llm_cov.get("batch_failures"), list) else []

    one_line = (
        f"{ep_reviewed}/{ep_total} endpoints revus, "
        f"{cand_verified}/{cand_total} candidats vérifiés"
        + (f" ({cand_unverified_count} non vérifié(s))" if cand_unverified_count > 0 else "")
        + f", {len(langs_without_rules)} langage(s) sans règles"
    )
    if llm_failed_batches > 0:
        one_line += f", {llm_failed_batches} lot(s) LLM en échec"

    return {
        "one_line": one_line,
        "endpoints_total": ep_total,
        "endpoints_reviewed": ep_reviewed,
        "endpoints_skipped": skipped_raw,
        "endpoint_rows": endpoint_rows,
        "candidates_total": cand_total,
        "candidates_verified": cand_verified,
        "candidates_dropped_count": cand_dropped_count,
        "candidates_dropped": cand_dropped_list,
        "candidates_unverified_count": cand_unverified_count,
        "candidates_unverified": cand_unverified_list,
        "languages_without_rules": langs_without_rules,
        "files_in_error": files_in_error,
        "excluded_paths": excluded_paths,
        "llm_batches": llm_batches,
        "llm_failed_batches": llm_failed_batches,
        "llm_batch_failures": llm_batch_failures,
    }


def _render_llm_metrics_md(llm_metrics: dict[str, Any] | None) -> list[str]:
    if not llm_metrics or not llm_metrics.get("phases"):
        return []
    phases = llm_metrics.get("phases") or {}
    totals = llm_metrics.get("totals") or {}
    lines = [
        "### Consommation LLM (Tokens, Durée & Coût)",
        "",
        "| Phase | Statut | Provider / Modèle | Durée | Input | Output | Cache | Total tokens | Coût USD |",
        "| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        "| Phase 1 (Scanners Docker) | SUCCESS | déterministe | — | 0 | 0 | 0 | **0** | $0.00 |",
    ]
    for pname, label in (("triage", "Phase 2 (Triage SAST)"), ("logic", "Phase 3 (Logique métier)")):
        p = phases.get(pname)
        if not isinstance(p, dict):
            continue
        usage = p.get("usage") or {}
        prov = str(p.get("provider") or "custom")
        if p.get("model"):
            prov += f" / `{p['model']}`"
        dur = f"{float(p.get('duration_seconds') or 0):.1f}s"
        cost = f"${float(p['cost_usd']):.4f}" if isinstance(p.get("cost_usd"), (int, float)) else "N/A"
        lines.append(
            f"| {label} | {p.get('status', 'N/A')} | {prov} | {dur} | "
            f"{_format_int(usage.get('input_tokens'))} | {_format_int(usage.get('output_tokens'))} | "
            f"{_format_int(usage.get('cache_read_tokens'))} | **{_format_int(usage.get('total_tokens'))}** | {cost} |"
        )
    tot_cost = f"${float(totals['cost_usd']):.4f}" if isinstance(totals.get("cost_usd"), (int, float)) else "N/A"
    lines.append(
        f"| **Total LLM** | — | — | **{float(totals.get('duration_seconds') or 0):.1f}s** | "
        f"**{_format_int(totals.get('input_tokens'))}** | **{_format_int(totals.get('output_tokens'))}** | "
        f"**{_format_int(totals.get('cache_read_tokens'))}** | **{_format_int(totals.get('total_tokens'))}** | **{tot_cost}** |"
    )
    lines.append("")
    return lines


def _render_llm_metrics_html(llm_metrics: dict[str, Any] | None) -> str:
    if not llm_metrics or not llm_metrics.get("phases"):
        return ""
    phases = llm_metrics.get("phases") or {}
    totals = llm_metrics.get("totals") or {}
    rows = [
        '<tr><td>Phase 1 (Scanners Docker)</td><td><span class="tag">SUCCESS</span></td>'
        "<td>déterministe</td><td>—</td><td>0</td><td>0</td><td>0</td><td><strong>0</strong></td><td>$0.00</td></tr>"
    ]
    for pname, label in (("triage", "Phase 2 (Triage SAST)"), ("logic", "Phase 3 (Logique métier)")):
        p = phases.get(pname)
        if not isinstance(p, dict):
            continue
        usage = p.get("usage") or {}
        prov = html.escape(str(p.get("provider") or "custom"), quote=True)
        if p.get("model"):
            prov += f" / <code>{html.escape(str(p['model']), quote=True)}</code>"
        dur = f"{float(p.get('duration_seconds') or 0):.1f}s"
        cost = f"${float(p['cost_usd']):.4f}" if isinstance(p.get("cost_usd"), (int, float)) else "N/A"
        rows.append(
            f'<tr><td>{label}</td><td><span class="tag">{html.escape(str(p.get("status", "N/A")), quote=True)}</span></td>'
            f"<td>{prov}</td><td>{dur}</td>"
            f"<td>{_format_int(usage.get('input_tokens'))}</td>"
            f"<td>{_format_int(usage.get('output_tokens'))}</td>"
            f"<td>{_format_int(usage.get('cache_read_tokens'))}</td>"
            f"<td><strong>{_format_int(usage.get('total_tokens'))}</strong></td>"
            f"<td>{cost}</td></tr>"
        )
    tot_cost = f"${float(totals['cost_usd']):.4f}" if isinstance(totals.get("cost_usd"), (int, float)) else "N/A"
    rows.append(
        f"<tr><td><strong>Total LLM</strong></td><td>—</td><td>—</td>"
        f"<td><strong>{float(totals.get('duration_seconds') or 0):.1f}s</strong></td>"
        f"<td><strong>{_format_int(totals.get('input_tokens'))}</strong></td>"
        f"<td><strong>{_format_int(totals.get('output_tokens'))}</strong></td>"
        f"<td><strong>{_format_int(totals.get('cache_read_tokens'))}</strong></td>"
        f"<td><strong>{_format_int(totals.get('total_tokens'))}</strong></td>"
        f"<td><strong>{tot_cost}</strong></td></tr>"
    )
    return f"""
        <section class="panel">
            <h2>Consommation LLM (Tokens, Durée &amp; Coût)</h2>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr><th>Phase</th><th>Statut</th><th>Provider / Modèle</th><th>Durée</th><th>Input</th><th>Output</th><th>Cache</th><th>Total tokens</th><th>Coût USD</th></tr>
                    </thead>
                    <tbody>
                        {"".join(rows)}
                    </tbody>
                </table>
            </div>
        </section>
    """


def render_markdown_summary(
    data: dict[str, Any],
    triage_md: str | None = None,
    logic_md: str | None = None,
    llm_metrics: dict[str, Any] | None = None,
    is_final: bool = False,
    *,
    coverage: dict[str, Any] | None = None,
    surface: dict[str, Any] | None = None,
    verified_data: dict[str, Any] | None = None,
    logic_data: dict[str, Any] | None = None,
    src_dir: Path | None = None,
    gate_data: dict[str, Any] | None = None,
) -> str:
    summary = data.get("summary", {})
    sev = summary.get("by_severity", {})
    cat = summary.get("by_category", {})
    sbom = data.get("sbom", {})
    delta = data.get("delta") or {}
    findings = data.get("findings", [])

    confirmed, uncertain = _collect_detection_findings(data, verified_data=verified_data, logic_data=logic_data)
    root_groups = group_confirmed_by_root_cause(confirmed)
    confirmed_by_sev = {s: sum(1 for g in root_groups if g["severity"] == s) for s in SEVERITY_ORDER}
    total_confirmed_occ = sum(int(g["total_occurrences"]) for g in root_groups)
    total_dur, total_cost, total_tokens = _compute_duration_and_cost(data, llm_metrics, coverage)
    cov_view = _build_coverage_summary_data(data, coverage, surface, logic_data, confirmed, uncertain)
    dep_groups, hygiene_findings = group_sca_dependencies(findings)
    pinning_groups = group_pinning_hygiene(findings)
    uncovered_stacks = _detect_uncovered_app_stacks(surface)
    git_ctx = _detect_git_context(src_dir)
    gate_label, _gate_cls = _format_gate_status(gate_data)
    files_in_error_map = cov_view.get("files_in_error") or summary.get("files_in_error") or {}

    title = f"# Rapport d'audit de sécurité — {data.get('project', 'Projet')}"
    if not is_final:
        title += " (Synthèse déterministe)"

    cost_display = f"${total_cost:.4f}" if total_cost is not None else ("$0.00" if total_tokens == 0 else "N/A")
    confirmed_occ_suffix = (
        f" ({total_confirmed_occ} occurrences dédupliquées)" if total_confirmed_occ > len(root_groups) else ""
    )
    lines = [
        title,
        "",
        f"- **Date (UTC)** : `{data.get('generated_at', 'N/A')}`"
        + (
            f" | **Commit audité** : `{git_ctx['sha']}`"
            + (f" (`{git_ctx['branch']}`)" if git_ctx.get("branch") else "")
            if git_ctx
            else ""
        ),
        f"- **Durée & coût** : **{total_dur:.1f}s** | Coût LLM : **{cost_display}**"
        + (f" ({_format_int(total_tokens)} tokens)" if total_tokens else ""),
        f"- **Couverture** : {cov_view['one_line']}",
        f"- **Gate CI** : {gate_label}",
        f"- **Failles confirmées (causes racines, sévérité en contexte)** : **{len(root_groups)}**{confirmed_occ_suffix} "
        f"(CRITICAL={confirmed_by_sev['CRITICAL']}, HIGH={confirmed_by_sev['HIGH']}, "
        f"MEDIUM={confirmed_by_sev['MEDIUM']}, LOW={confirmed_by_sev['LOW']}, INFO={confirmed_by_sev['INFO']})",
        f"- **Findings bruts actifs** : **{summary.get('total_findings', 0)}** "
        f"(supprimés inline : {summary.get('suppressed_inline', 0)})",
        f"- **Statut scanners** : "
        + ", ".join(
            _format_scanner_status_entry(k, str(v), files_in_error_map)
            for k, v in (summary.get("scanner_status") or {}).items()
        ),
        "",
    ]

    if uncovered_stacks:
        stack_desc = ", ".join(f"`{s['name']}` ({s['files']} fichier(s), {s['pct']:.1f} %)" for s in uncovered_stacks)
        lines.extend(
            [
                f"> **Attention — Stack(s) non couverte(s) par l'inventaire d'endpoints (R7)** : {stack_desc}. "
                "Les scanners Phase 1 (Trivy/Gitleaks/Opengrep) s'exécutent normalement, mais la cartographie `surface.json` et la revue guidée D5 peuvent être partielles sur ces langages.",
                "",
            ]
        )

    # 2. Failles confirmées (regroupées par cause racine)
    conf_heading = (
        f"## Failles confirmées ({len(root_groups)} causes racines / {total_confirmed_occ} occurrences)"
        if total_confirmed_occ > len(root_groups)
        else f"## Failles confirmées ({len(root_groups)})"
    )
    lines.extend([conf_heading, ""])
    if not root_groups:
        lines.append("_Aucune faille confirmée avec chemin de preuve vérifié sur ce run._")
        lines.append("")
    else:
        for idx, grp in enumerate(root_groups, start=1):
            item = grp["primary"]
            cwe_str = f" ({', '.join(grp['cwe'])})" if grp.get("cwe") else ""
            uninv = " — _entrée non inventoriée_" if item.get("uninventoried_entry") else ""
            occ_tag = f" — **{grp['total_occurrences']} occurrences**" if grp["total_occurrences"] > 1 else ""
            if grp["root_cause_kind"] == "shared_hop":
                anchor = f"cause racine `{grp['root_cause_label']}`"
            elif grp["root_cause_kind"] == "same_file":
                anchor = f"`{grp['root_cause_label']}`"
            else:
                anchor = f"`{item['file']}:{item['line']}`" if item.get("line") else f"`{item['file']}`"
            lines.append(
                f"### {idx}. [{grp['severity']}] `{grp['vuln_class']}`{cwe_str} — {anchor}{occ_tag}{uninv}"
            )
            lines.append("")
            if item.get("preconditions"):
                lines.append(f"- **Préconditions** : {item['preconditions']}")
            if item.get("missing_control"):
                lines.append(f"- **Contrôle manquant** : {item['missing_control']}")
            if item.get("remediation"):
                lines.append(f"- **Remédiation** : {item['remediation']}")
            if item.get("trace"):
                lines.append("- **Chemin de preuve principal** :")
                for st in item["trace"]:
                    st_loc = f"{st.get('file', 'N/A')}:{st.get('line', '?')}"
                    note = f" — {st.get('note')}" if st.get("note") else ""
                    lines.append(f"  - `[{(st.get('role') or 'hop').upper()}]` `{st_loc}`{note}")
                    excerpt = _safe_read_trace_excerpt(src_dir, str(st.get("file") or ""), st.get("line"))
                    if excerpt:
                        lines.append("    ```text")
                        for ex_ln in excerpt.splitlines():
                            lines.append(f"    {ex_ln}")
                        lines.append("    ```")
            if len(grp["members"]) > 1 or int(item.get("merged_count") or 1) > 1:
                lines.append("- **Localisations / endpoints affectés** :")
                for m in grp["members"]:
                    mloc = f"{m['file']}:{m['line']}" if m.get("line") else m["file"]
                    entries = m.get("affected_entries") or []
                    ent_part = f" (entrées : {', '.join(f'`{e}`' for e in entries[:6])})" if entries else ""
                    mc = int(m.get("merged_count") or 1)
                    mc_part = f" ×{mc}" if mc > 1 else ""
                    lines.append(f"  - `[{m['severity']}]` `{mloc}`{mc_part}{ent_part}")
            lines.append("")

    # 3. À confirmer (UNCERTAIN)
    lines.extend([f"## À confirmer ({len(uncertain)})", ""])
    if not uncertain:
        lines.append("_Aucun constat incertain (`UNCERTAIN`)._")
        lines.append("")
    else:
        lines.append("| Sévérité | Classe | Localisation | Raison de l'incertitude |")
        lines.append("| :---: | :--- | :--- | :--- |")
        for item in uncertain:
            loc = f"{item['file']}:{item['line']}" if item.get("line") else item["file"]
            reason = (item.get("downgrade_reason") or item.get("missing_control") or "Preuve incomplète à vérifier").replace("|", "\\|")
            lines.append(f"| **{item['severity']}** | `{item['vuln_class']}` | `{loc}` | {reason} |")
        lines.append("")

    # 3b. Candidats non vérifiés (R1: aucun candidat ne disparaît)
    unverified_cands = cov_view["candidates_unverified"]
    lines.extend([f"## Candidats non vérifiés ({len(unverified_cands)})", ""])
    if not unverified_cands:
        lines.append("_Tous les candidats générés ont été vérifiés._")
        lines.append("")
    else:
        lines.append("_Relancez avec `sec-audit --resume-verify --llm <provider> <repo>` pour vérifier les candidats restants._")
        lines.append("")
        lines.append("| ID | Règle | Fichier:Ligne | CWE | Raison | Message |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for uc in unverified_cands:
            if not isinstance(uc, dict):
                continue
            loc = f"{uc.get('file', 'N/A')}:{uc['line']}" if uc.get("line") else str(uc.get("file", "N/A"))
            cwes = ", ".join(uc.get("cwe") or []) or "—"
            reason = str(uc.get("reason") or "no_llm").replace("|", "\\|")
            msg = str(uc.get("message") or "").replace("|", "\\|")[:140]
            lines.append(
                f"| `{uc.get('candidate_id', '')}` | `{uc.get('rule_id', '')}` | `{loc}` | {cwes} | `{reason}` | {msg} |"
            )
        lines.append("")

    # 4. Dépendances (regroupement + hygiène)
    lines.extend(["## Dépendances", ""])
    if dep_groups:
        lines.append("### Mises à jour recommandées")
        lines.append("")
        for g in dep_groups:
            sev_parts = [
                f"{g['by_severity'][s]} {s}"
                for s in SEVERITY_ORDER
                if g["by_severity"].get(s, 0) > 0
            ]
            sev_detail = f" (dont {', '.join(sev_parts)})" if sev_parts else ""
            reach_hint = " — _indication : non importé directement_" if g.get("reachability") == "not_imported" else ""
            lines.append(
                f"- Mettre à jour **`{g['package']}`** de `{g['installed_version']}` vers `{g['fixed_version']}` "
                f"corrige **{g['cve_count']} CVE**{sev_detail}{reach_hint} : {', '.join(f'`{c}`' for c in g['cves'][:8])}"
            )
        lines.append("")
    else:
        lines.append("_Aucune mise à jour de dépendance vulnérable active._")
        lines.append("")

    if hygiene_findings:
        lines.extend(
            [
                f"### Actions d'hygiène & purge de dépendances recommandées ({len(hygiene_findings)})",
                "",
                "_Ces alertes ne sont pas immédiatement exploitables (`NON ATTEIGNABLE` / `not_imported`), mais un nettoyage/purge reste recommandé :_",
                "",
            ]
        )
        for hf in hygiene_findings:
            loc = f"{hf.get('file', 'N/A')}:{hf['line']}" if hf.get("line") else str(hf.get("file", "N/A"))
            reason = hf.get("triage_reason") or hf.get("message") or ""
            lines.append(f"- `{hf.get('id', '')}` (**{hf.get('severity', '')}**) `{hf.get('rule_id', '')}` (`{loc}`) — {reason}")
        lines.append("")

    if pinning_groups:
        lines.extend(
            [
                f"### Hygiène d'épinglage CI/CD & Docker par fichier ({sum(p['count'] for p in pinning_groups)} occurrence(s) sur {len(pinning_groups)} fichier(s))",
                "",
            ]
        )
        for pg in pinning_groups:
            ln_preview = ", ".join(str(x) for x in sorted(set(pg["lines"]))[:8])
            lines.append(
                f"- `{pg['file']}` (`{pg['rule']}`) : **{pg['count']}** élément(s) non épinglé(s)"
                + (f" (lignes {ln_preview})" if ln_preview else "")
            )
        lines.append("")

    # 5. Carte de couverture (OBLIGATOIRE même vide)
    lines.extend(
        [
            "## Carte de couverture",
            "",
            f"- **Synthèse** : {cov_view['one_line']}",
            f"- **Langages sans règles** : "
            + (", ".join(f"`{l}`" for l in cov_view["languages_without_rules"]) if cov_view["languages_without_rules"] else "Aucun"),
            f"- **Fichiers non parsés** : "
            + (
                "; ".join(
                    f"`{sc}` ({len(fl)} : {', '.join(f'`{p}`' for p in fl[:8])})"
                    for sc, fl in cov_view["files_in_error"].items()
                )
                if cov_view["files_in_error"]
                else "Aucun"
            ),
            f"- **Exclusions appliquées** : "
            + (
                ", ".join(f"`{p}`" for p in cov_view["excluded_paths"][:15])
                + (f" (+{len(cov_view['excluded_paths']) - 15})" if len(cov_view["excluded_paths"]) > 15 else "")
                if cov_view["excluded_paths"]
                else "Aucune"
            ),
            f"- **Candidats coupés par le plafond** : **{cov_view['candidates_dropped_count']}**",
            f"- **Candidats non vérifiés** : **{cov_view['candidates_unverified_count']}**",
            f"- **Lots LLM en échec** : **{cov_view['llm_failed_batches']}** / {cov_view['llm_batches']} lot(s)",
        ]
    )
    if cov_view["llm_batch_failures"]:
        for bf in cov_view["llm_batch_failures"][:10]:
            if isinstance(bf, dict):
                lines.append(
                    f"  - Lot `{bf.get('phase', 'llm')}` ({bf.get('batch_size', '?')} élément(s)) : `{bf.get('reason', 'erreur')}`"
                )
    lines.extend(
        [
            "",
            "### Endpoints inventoriés",
            "",
            "| Méthode | Chemin | Auth | Statut de revue | Constats |",
            "| :---: | :--- | :---: | :--- | :--- |",
        ]
    )
    if not cov_view["endpoint_rows"]:
        lines.append("| — | _Aucun endpoint inventorié_ | — | — | — |")
    else:
        for ep in cov_view["endpoint_rows"]:
            f_str = (
                ", ".join(f"`{x['verdict']}:{x['vuln_class']}`" for x in ep["findings"])
                if ep["findings"]
                else "0"
            )
            lines.append(
                f"| `{ep['method']}` | `{ep['path']}` | `{ep['auth']}` | `{ep['review_status']}` | {f_str} |"
            )
    lines.append("")

    # 6. Annexes (findings detect bruts, traçabilité, delta, SBOM, phases 2/3)
    lines.extend(
        [
            "---",
            "",
            "## Annexes",
            "",
            "### Vue par sévérité (brut)",
            "",
            "| CRITICAL | HIGH | MEDIUM | LOW | INFO |",
            "| :---: | :---: | :---: | :---: | :---: |",
            f"| {sev.get('CRITICAL', 0)} | {sev.get('HIGH', 0)} | {sev.get('MEDIUM', 0)} | {sev.get('LOW', 0)} | {sev.get('INFO', 0)} |",
            "",
            "### Vue par catégorie (brut)",
            "",
            "| Secrets | SCA (CVE) | SAST | Logique | IaC | DAST (ZAP) | Licences |",
            "| :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
            f"| {cat.get('secret', 0)} | {cat.get('sca', 0)} | {cat.get('sast', 0)} | {cat.get('logic', 0)} | {cat.get('iac', 0)} | {cat.get('dast', 0)} | {cat.get('license', 0)} |",
            "",
        ]
    )

    manifest = data.get("manifest") or {}
    manifest_scanners = manifest.get("scanners") if isinstance(manifest, dict) else None
    if isinstance(manifest_scanners, dict) and manifest_scanners:
        lines.append("### Traçabilité & versions des scanners")
        lines.append("")
        ver_parts = [
            f"`{name}`={info.get('version', '?')} ({info.get('status', '?')}, {info.get('duration_s', 0)}s)"
            for name, info in manifest_scanners.items()
            if isinstance(info, dict)
        ]
        if ver_parts:
            lines.append(f"- **Versions scanners** : {', '.join(ver_parts)}")
        rules_ref = manifest.get("rules_ref")
        if rules_ref and rules_ref != "unknown":
            lines.append(f"- **Réf. règles Opengrep** : `{rules_ref}`")
        digests = manifest.get("tool_digests") or {}
        if any(digests.values()):
            dig_parts = [f"{k}=`{v}`" for k, v in digests.items() if v]
            lines.append(f"- **Digests épinglés** : {', '.join(dig_parts)}")
        lines.append("")

    if delta:
        lines.extend(
            [
                f"### Suivi & Delta (Base vivante — Run #{delta.get('run_id', '?')})",
                "",
                "| Nouvelles (`NEW`) | Réouvertes (`REOPENED`) | À revérifier (`NEEDS_RECHECK`) | Corrigées (`FIXED`) | Ouvertes (`OPEN`) | Mémorisées (FP / Risque accepté) |",
                "| :---: | :---: | :---: | :---: | :---: | :---: |",
                f"| **{delta.get('new', 0)}** | **{delta.get('reopened', 0)}** | **{delta.get('needs_recheck', 0)}** | "
                f"**{delta.get('fixed', 0)}** | {delta.get('open', 0)} | {delta.get('suppressed_by_db', 0)} |",
                "",
            ]
        )
        fixed_list = delta.get("fixed_issues") or []
        if fixed_list:
            lines.append("**Issues auto-clôturées (`FIXED`) sur cette session :**")
            for fx in fixed_list:
                loc = f"{fx.get('file', 'N/A')}:{fx['line']}" if fx.get("line") else str(fx.get("file", "N/A"))
                lines.append(f"- `{fx.get('fingerprint', '')}` ({fx.get('severity', '')}) `{fx.get('rule_id', '')}` — `{loc}`")
            lines.append("")

    if sbom.get("present"):
        top_lic = ", ".join(f"{k} ({v})" for k, v in list((sbom.get("licenses") or {}).items())[:6]) or "N/A"
        lines.extend(
            [
                "### Inventaire SBOM (CycloneDX / CRA)",
                "",
                f"- **Composants inventoriés** : {sbom.get('components_count', 0)}",
                f"- **Vulnérabilités référencées** : {sbom.get('vulnerabilities_count', 0)}",
                f"- **Principales licences** : {top_lic}",
                "",
            ]
        )

    if is_final:
        lines.extend(_render_llm_metrics_md(llm_metrics))
        lines.extend(
            [
                "### Phase 2 — Triage SAST & Supply Chain (LLM)",
                "",
                _strip_triage_json_block(triage_md) if triage_md else "_Non exécuté (`TRIAGE.md` absent)._",
                "",
                "### Phase 3 — Synthèse logique métier (D5)",
                "",
                logic_md.strip() if logic_md else "_Non exécuté (`LOGIC_AUDIT.md` absent)._",
                "",
            ]
        )

    lines.extend(
        [
            "### Détail des alertes déterministes (`detect`)",
            "",
            "| ID | Statut | Sévérité | Catégorie | Scanner | Règle | Fichier:Ligne | Message |",
            "| :--- | :---: | :---: | :---: | :---: | :--- | :--- | :--- |",
        ]
    )

    if not findings:
        lines.append("| — | — | — | — | — | — | — | Aucune alerte détectée |")
    else:
        for f in findings:
            loc = f"{f.get('file', 'N/A')}:{f['line']}" if f.get("line") else str(f.get("file", "N/A"))
            msg = str(f.get("message", "")).replace("|", "\\|")
            lstatus = str(f.get("lifecycle_status") or "NEW")
            fp = f" (`{f['fingerprint'][:8]}`)" if f.get("fingerprint") else ""
            lines.append(
                f"| `{f.get('id', '')}`{fp} | `{lstatus}` | **{f.get('severity', 'INFO')}** | {f.get('category', '')} | "
                f"{f.get('scanner', '')} | `{f.get('rule_id', '')}` | `{loc}` | {msg} |"
            )

    lines.append("")
    return "\n".join(lines)


def _render_confirmed_cards_html(root_groups: list[dict[str, Any]], src_dir: Path | None) -> str:
    if not root_groups:
        return '<p class="muted">Aucune faille confirmée avec chemin de preuve vérifié sur ce run.</p>'
    cards: list[str] = []
    for grp in root_groups:
        item = grp["primary"]
        sev = html.escape(grp["severity"], quote=True)
        vcls = html.escape(grp["vuln_class"], quote=True)
        if grp["root_cause_kind"] == "shared_hop":
            loc_raw = f"cause racine : {grp['root_cause_label']}"
        elif grp["root_cause_kind"] == "same_file":
            loc_raw = grp["root_cause_label"]
        else:
            loc_raw = f"{item['file']}:{item['line']}" if item.get("line") else item["file"]
        loc = html.escape(loc_raw, quote=True)
        cwe_tags = "".join(
            f'<span class="tag">{html.escape(str(c), quote=True)}</span>' for c in (grp.get("cwe") or [])
        )
        occ_badge = (
            f'<span class="tag">{int(grp["total_occurrences"])} occurrences regroupées</span>'
            if int(grp["total_occurrences"]) > 1
            else ""
        )
        uninv_badge = (
            '<span class="badge triage-confirm">entrée non inventoriée</span>'
            if item.get("uninventoried_entry")
            else ""
        )

        trace_steps_html: list[str] = []
        for idx, st in enumerate(item.get("trace") or [], start=1):
            role = html.escape(str(st.get("role") or "hop").upper(), quote=True)
            st_file = str(st.get("file") or "N/A")
            st_line = st.get("line")
            st_loc = html.escape(f"{st_file}:{st_line}" if st_line else st_file, quote=True)
            note = html.escape(str(st.get("note") or ""), quote=True)
            excerpt = _safe_read_trace_excerpt(src_dir, st_file, st_line if isinstance(st_line, int) else None)
            excerpt_html = f"<pre><code>{html.escape(excerpt, quote=True)}</code></pre>" if excerpt else ""
            note_part = f" — {note}" if note else ""
            trace_steps_html.append(
                f'<details class="trace-step" open>'
                f'<summary><span class="tag">{idx}. {role}</span> <code>{st_loc}</code>{note_part}</summary>'
                f"{excerpt_html}"
                f"</details>"
            )

        members_html = ""
        members = grp.get("members") or []
        if len(members) > 1 or int(item.get("merged_count") or 1) > 1:
            m_items: list[str] = []
            for m in members:
                mloc = html.escape(f"{m['file']}:{m['line']}" if m.get("line") else m["file"], quote=True)
                msev = html.escape(str(m["severity"]), quote=True)
                mc = int(m.get("merged_count") or 1)
                mc_part = f" <span class=\"tag\">×{mc}</span>" if mc > 1 else ""
                entries = m.get("affected_entries") or []
                ent_part = (
                    " — entrées : " + ", ".join(f"<code>{html.escape(str(e), quote=True)}</code>" for e in entries[:6])
                    if entries
                    else ""
                )
                m_items.append(
                    f'<li><span class="badge sev-{msev}">{msev}</span> <code>{mloc}</code>{mc_part}{ent_part}</li>'
                )
            members_html = (
                f'<details class="trace-step">'
                f"<summary><strong>Localisations &amp; endpoints affectés ({int(grp['total_occurrences'])})</strong></summary>"
                f"<ul>{''.join(m_items)}</ul>"
                f"</details>"
            )

        pre_html = (
            f'<div><strong>Préconditions :</strong> {html.escape(item["preconditions"], quote=True)}</div>'
            if item.get("preconditions")
            else ""
        )
        ctrl_html = (
            f'<div><strong>Contrôle manquant :</strong> {html.escape(item["missing_control"], quote=True)}</div>'
            if item.get("missing_control")
            else ""
        )
        rem_html = (
            f'<div><strong>Remédiation :</strong> {html.escape(item["remediation"], quote=True)}</div>'
            if item.get("remediation")
            else ""
        )
        trace_block = (
            f'<div class="trace-list"><strong>Chemin de preuve :</strong>{"".join(trace_steps_html)}</div>'
            if trace_steps_html
            else ""
        )

        cards.append(
            f'<article class="finding-card sev-border-{sev}">'
            f'<div class="finding-head">'
            f'<span class="badge sev-{sev}">{sev}</span> '
            f'<code>{vcls}</code> '
            f'<code>{loc}</code> '
            f"{occ_badge} {cwe_tags} {uninv_badge}"
            f"</div>"
            f'<div class="finding-body">{pre_html}{ctrl_html}{rem_html}{trace_block}{members_html}</div>'
            f"</article>"
        )
    return "".join(cards)


def _render_uncertain_html(uncertain: list[dict[str, Any]]) -> str:
    if not uncertain:
        return '<p class="muted">Aucun constat incertain (<code>UNCERTAIN</code>).</p>'
    rows: list[str] = []
    for item in uncertain:
        sev = html.escape(item["severity"], quote=True)
        vcls = html.escape(item["vuln_class"], quote=True)
        loc_raw = f"{item['file']}:{item['line']}" if item.get("line") else item["file"]
        loc = html.escape(loc_raw, quote=True)
        reason = html.escape(
            item.get("downgrade_reason") or item.get("missing_control") or "Preuve incomplète à vérifier",
            quote=True,
        )
        rows.append(
            f"<tr>"
            f'<td><span class="badge sev-{sev}">{sev}</span></td>'
            f"<td><code>{vcls}</code></td>"
            f"<td><code>{loc}</code></td>"
            f"<td>{reason}</td>"
            f"</tr>"
        )
    return (
        '<div class="table-wrap"><table><thead>'
        "<tr><th>Sévérité</th><th>Classe</th><th>Localisation</th><th>Raison de l'incertitude</th></tr>"
        f"</thead><tbody>{''.join(rows)}</tbody></table></div>"
    )


def _render_dependencies_html(
    dep_groups: list[dict[str, Any]],
    hygiene_findings: list[dict[str, Any]],
    pinning_groups: list[dict[str, Any]] | None = None,
) -> str:
    parts: list[str] = []
    if dep_groups:
        items = []
        for g in dep_groups:
            sev_badges = " ".join(
                f'<span class="badge sev-{s}">{g["by_severity"][s]} {s}</span>'
                for s in SEVERITY_ORDER
                if g["by_severity"].get(s, 0) > 0
            )
            cves = ", ".join(f"<code>{html.escape(c, quote=True)}</code>" for c in g["cves"][:8])
            reach_badge = (
                ' <span class="tag">indication : non importé directement</span>'
                if g.get("reachability") == "not_imported"
                else ""
            )
            items.append(
                f"<li>Mettre à jour <code>{html.escape(g['package'], quote=True)}</code> "
                f"de <code>{html.escape(g['installed_version'], quote=True)}</code> "
                f"vers <code>{html.escape(g['fixed_version'], quote=True)}</code> "
                f"corrige <strong>{int(g['cve_count'])} CVE</strong> {sev_badges}{reach_badge}"
                f"{f' — {cves}' if cves else ''}</li>"
            )
        parts.append(f"<h3>Mises à jour recommandées</h3><ul>{''.join(items)}</ul>")
    else:
        parts.append('<p class="muted">Aucune mise à jour de dépendance vulnérable active.</p>')

    if hygiene_findings:
        hygiene_items = "".join(
            f"<li><code>{html.escape(str(hf.get('id', '')), quote=True)}</code> "
            f'<span class="badge triage-hygiene">HYGIÈNE / PURGE</span> '
            f"<code>{html.escape(str(hf.get('rule_id', '')), quote=True)}</code> "
            f"(<code>{html.escape(str(hf.get('file', 'N/A')), quote=True)}</code>) — "
            f"{html.escape(str(hf.get('triage_reason') or hf.get('message') or ''), quote=True)}</li>"
            for hf in hygiene_findings
        )
        parts.append(
            f'<div class="hygiene-box">'
            f"<h3>Actions d'hygiène &amp; purge de dépendances recommandées ({len(hygiene_findings)})</h3>"
            f'<p class="subtitle" style="margin-bottom:8px">Alertes non exploitables en l\'état (<code>NON ATTEIGNABLE</code> / <code>not_imported</code>), conservées visibles pour nettoyage.</p>'
            f"<ul>{hygiene_items}</ul>"
            f"</div>"
        )
    if pinning_groups:
        pin_items = "".join(
            f"<li><code>{html.escape(str(pg['file']), quote=True)}</code> "
            f'<span class="tag">{html.escape(str(pg["rule"]), quote=True)}</span> — '
            f"<strong>{int(pg['count'])}</strong> élément(s) non épinglé(s)</li>"
            for pg in pinning_groups
        )
        parts.append(
            f'<div class="hygiene-box">'
            f"<h3>Hygiène d'épinglage CI/CD &amp; Docker par fichier ({sum(p['count'] for p in pinning_groups)} occurrence(s))</h3>"
            f"<ul>{pin_items}</ul>"
            f"</div>"
        )
    return "".join(parts)


def _render_unverified_candidates_html(unverified: list[dict[str, Any]]) -> str:
    """Render R1 'Candidats non vérifiés' section so zero candidate ever vanishes."""
    if not unverified:
        return '<p class="muted">Tous les candidats générés ont été vérifiés.</p>'
    rows: list[str] = []
    for uc in unverified:
        if not isinstance(uc, dict):
            continue
        cid = html.escape(str(uc.get("candidate_id") or ""), quote=True)
        rid = html.escape(str(uc.get("rule_id") or ""), quote=True)
        loc_raw = f"{uc.get('file', 'N/A')}:{uc['line']}" if uc.get("line") else str(uc.get("file", "N/A"))
        loc = html.escape(loc_raw, quote=True)
        cwes = html.escape(", ".join(uc.get("cwe") or []) or "—", quote=True)
        reason = html.escape(str(uc.get("reason") or "no_llm"), quote=True)
        msg = html.escape(str(uc.get("message") or "")[:180], quote=True)
        rows.append(
            f"<tr>"
            f"<td><code>{cid}</code></td>"
            f"<td><code>{rid}</code></td>"
            f"<td><code>{loc}</code></td>"
            f"<td><span class=\"tag\">{cwes}</span></td>"
            f"<td><span class=\"badge triage-confirm\">{reason}</span></td>"
            f"<td>{msg}</td>"
            f"</tr>"
        )
    return (
        '<p class="subtitle" style="margin-bottom:10px">Utilisez <code>sec-audit --resume-verify --llm &lt;provider&gt; &lt;repo&gt;</code> '
        "pour vérifier uniquement les candidats restants (cache SQLite conservé).</p>"
        '<div class="table-wrap"><table><thead>'
        "<tr><th>ID</th><th>Règle</th><th>Fichier:Ligne</th><th>CWE</th><th>Raison</th><th>Message</th></tr>"
        f"</thead><tbody>{''.join(rows)}</tbody></table></div>"
    )


def _render_coverage_map_html(cov_view: dict[str, Any]) -> str:
    """Render mandatory Coverage Map (D7) — always present even when empty."""
    langs_html = (
        " ".join(f'<span class="tag">{html.escape(str(l), quote=True)}</span>' for l in cov_view["languages_without_rules"])
        if cov_view["languages_without_rules"]
        else '<span class="muted" style="padding:0">Aucun</span>'
    )

    if cov_view["files_in_error"]:
        err_items = "".join(
            f"<li><code>{html.escape(str(sc), quote=True)}</code> ({len(fl)}) : "
            + ", ".join(f"<code>{html.escape(str(fp), quote=True)}</code>" for fp in fl[:10])
            + "</li>"
            for sc, fl in cov_view["files_in_error"].items()
        )
        err_html = f"<ul>{err_items}</ul>"
    else:
        err_html = '<span class="muted" style="padding:0">Aucun fichier non parsé</span>'

    excl_list = cov_view["excluded_paths"]
    if excl_list:
        excl_html = " ".join(f'<span class="tag">{html.escape(str(p), quote=True)}</span>' for p in excl_list[:20])
        if len(excl_list) > 20:
            excl_html += f' <span class="tag">+{len(excl_list) - 20} autres</span>'
    else:
        excl_html = '<span class="muted" style="padding:0">Aucune exclusion enregistrée</span>'

    dropped_cnt = int(cov_view["candidates_dropped_count"])
    dropped_detail = ""
    if dropped_cnt > 0 and cov_view["candidates_dropped"]:
        d_items = "".join(
            f"<li><code>{html.escape(str(d.get('candidate_id') or d.get('rule_id') or d), quote=True)}</code></li>"
            if isinstance(d, dict)
            else f"<li><code>{html.escape(str(d), quote=True)}</code></li>"
            for d in cov_view["candidates_dropped"][:15]
        )
        dropped_detail = f"<details><summary>Voir les candidats coupés ({dropped_cnt})</summary><ul>{d_items}</ul></details>"

    ep_rows_html: list[str] = []
    for ep in cov_view["endpoint_rows"]:
        f_badges = (
            " ".join(
                f'<span class="badge sev-{html.escape(x["severity"], quote=True)}">'
                f'{html.escape(x["verdict"], quote=True)}:{html.escape(x["vuln_class"], quote=True)}</span>'
                for x in ep["findings"]
            )
            if ep["findings"]
            else '<span class="muted" style="padding:0">0</span>'
        )
        ep_rows_html.append(
            f"<tr>"
            f'<td><code>{html.escape(ep["method"], quote=True)}</code></td>'
            f'<td><code>{html.escape(ep["path"], quote=True)}</code></td>'
            f'<td><span class="tag">{html.escape(ep["auth"], quote=True)}</span></td>'
            f'<td><span class="tag">{html.escape(ep["review_status"], quote=True)}</span></td>'
            f"<td>{f_badges}</td>"
            f"</tr>"
        )
    if not ep_rows_html:
        ep_rows_html.append('<tr><td colspan="5" class="empty">Aucun endpoint inventorié.</td></tr>')

    failed_b = int(cov_view["llm_failed_batches"])
    total_b = int(cov_view["llm_batches"])
    failed_cls = "c-crit" if failed_b > 0 else "c-low"
    fail_details_html = ""
    if cov_view["llm_batch_failures"]:
        f_items = "".join(
            f"<li><code>{html.escape(str(bf.get('phase', 'llm')), quote=True)}</code> "
            f"({int(bf.get('batch_size') or 0)} élément(s)) : "
            f"<strong>{html.escape(str(bf.get('reason', 'erreur')), quote=True)}</strong>"
            + (
                f" — <code>{html.escape(str(bf['raw_excerpt'])[:120], quote=True)}</code>"
                if bf.get("raw_excerpt")
                else ""
            )
            + "</li>"
            for bf in cov_view["llm_batch_failures"][:15]
            if isinstance(bf, dict)
        )
        fail_details_html = f"<details style=\"margin-top:8px\"><summary>Causes des lots LLM en échec ({len(cov_view['llm_batch_failures'])})</summary><ul>{f_items}</ul></details>"

    return f"""
  <section class="panel" id="coverage-map">
    <h2>Carte de couverture (obligatoire)</h2>
    <p class="subtitle" style="margin-bottom:14px">{html.escape(cov_view["one_line"], quote=True)}</p>
    <div class="meta-row">
      <div><strong>Candidats coupés par le plafond :</strong> {dropped_cnt}</div>
      <div><strong>Candidats non vérifiés :</strong> {int(cov_view["candidates_unverified_count"])}</div>
      <div><strong>Lots LLM en échec :</strong> <span class="{failed_cls}">{failed_b}</span> / {total_b}</div>
    </div>
    {dropped_detail}
    {fail_details_html}
    <div class="cov-grid">
      <div><strong>Langages sans règles :</strong> <div class="tags" style="margin-top:6px">{langs_html}</div></div>
      <div><strong>Exclusions appliquées :</strong> <div class="tags" style="margin-top:6px">{excl_html}</div></div>
      <div><strong>Fichiers non parsés :</strong> <div style="margin-top:6px">{err_html}</div></div>
    </div>
    <h3 style="margin-top:16px">Endpoints inventoriés ({int(cov_view["endpoints_reviewed"])} / {int(cov_view["endpoints_total"])} revus)</h3>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Méthode</th><th>Chemin</th><th>Auth</th><th>Statut de revue</th><th>Constats</th></tr>
        </thead>
        <tbody>
          {"".join(ep_rows_html)}
        </tbody>
      </table>
    </div>
  </section>
    """


def render_autonomous_html(
    data: dict[str, Any],
    triage_md: str | None = None,
    logic_md: str | None = None,
    llm_metrics: dict[str, Any] | None = None,
    is_final: bool = False,
    *,
    coverage: dict[str, Any] | None = None,
    surface: dict[str, Any] | None = None,
    verified_data: dict[str, Any] | None = None,
    logic_data: dict[str, Any] | None = None,
    src_dir: Path | None = None,
    gate_data: dict[str, Any] | None = None,
) -> str:
    project = html.escape(str(data.get("project", "Projet")), quote=True)
    generated_at = html.escape(str(data.get("generated_at", "")), quote=True)
    summary = data.get("summary", {})
    sev = summary.get("by_severity", {})
    cat = summary.get("by_category", {})
    sbom = data.get("sbom", {})
    delta = data.get("delta") or {}
    findings = data.get("findings", [])

    confirmed, uncertain = _collect_detection_findings(data, verified_data=verified_data, logic_data=logic_data)
    root_groups = group_confirmed_by_root_cause(confirmed)
    confirmed_by_sev = {s: sum(1 for g in root_groups if g["severity"] == s) for s in SEVERITY_ORDER}
    total_confirmed_occ = sum(int(g["total_occurrences"]) for g in root_groups)
    total_dur, total_cost, total_tokens = _compute_duration_and_cost(data, llm_metrics, coverage)
    cov_view = _build_coverage_summary_data(data, coverage, surface, logic_data, confirmed, uncertain)
    dep_groups, hygiene_findings = group_sca_dependencies(findings)
    pinning_groups = group_pinning_hygiene(findings)
    uncovered_stacks = _detect_uncovered_app_stacks(surface)
    git_ctx = _detect_git_context(src_dir)
    gate_label, gate_cls = _format_gate_status(gate_data)
    files_in_error_map = cov_view.get("files_in_error") or summary.get("files_in_error") or {}

    rows_html: list[str] = []
    pure_fp_count = 0
    for f in findings:
        sev_val = str(f.get("severity", "INFO"))
        cat_val = str(f.get("category", "other"))
        lstatus = str(f.get("lifecycle_status") or "NEW")
        tstatus = str(f.get("triage_status") or "")
        is_fp = _is_pure_false_positive(f)
        if is_fp:
            pure_fp_count += 1

        triage_badge = ""
        if tstatus == "LLM_FALSE_POSITIVE" and sev_val.upper() in ("CRITICAL", "HIGH"):
            triage_badge = (
                '<br><span class="badge triage-confirm" style="margin-top:4px">'
                "FP suggéré par LLM : à confirmer</span>"
            )
        elif tstatus == "LLM_FALSE_POSITIVE":
            triage_badge = (
                '<br><span class="badge triage-fp" style="margin-top:4px">'
                "FP suggéré par LLM</span>"
            )
        elif tstatus in TRIAGE_LABELS:
            tlabel, tcls = TRIAGE_LABELS[tstatus]
            triage_badge = f'<br><span class="badge {tcls}" style="margin-top:4px">{html.escape(tlabel, quote=True)}</span>'

        fp_short = html.escape(str(f.get("fingerprint") or "")[:8], quote=True)
        fp_badge = f'<br><span class="muted" style="padding:0;font-size:0.72rem">{fp_short}</span>' if fp_short else ""
        scanner_val = str(f.get("scanner", ""))
        fid = html.escape(str(f.get("id", "")), quote=True)
        rule_id = html.escape(str(f.get("rule_id", "")), quote=True)
        file_loc = html.escape(f"{f.get('file', 'N/A')}:{f['line']}" if f.get("line") else str(f.get("file", "N/A")), quote=True)
        msg = html.escape(str(f.get("message", "")), quote=True)
        treason = str(f.get("triage_reason") or "").strip()
        treason_html = f'<div class="triage-note"><strong>Triage :</strong> {html.escape(treason, quote=True)}</div>' if treason else ""
        cwes = html.escape(", ".join(f.get("cwe") or []), quote=True)
        snippet = html.escape(str(f.get("snippet", "")), quote=True)
        snippet_block = f"<details><summary>Extrait</summary><pre><code>{snippet}</code></pre></details>" if snippet else ""
        cwe_badge = f'<span class="tag">{cwes}</span>' if cwes else ""

        rows_html.append(
            f'<tr data-sev="{html.escape(sev_val, quote=True)}" data-cat="{html.escape(cat_val, quote=True)}" '
            f'data-status="{html.escape(lstatus, quote=True)}" data-fp="{"1" if is_fp else "0"}">'
            f"<td><code>{fid}</code>{fp_badge}</td>"
            f'<td><span class="tag">{html.escape(lstatus, quote=True)}</span>{triage_badge}</td>'
            f'<td><span class="badge sev-{html.escape(sev_val, quote=True)}">{html.escape(sev_val, quote=True)}</span></td>'
            f'<td><span class="tag">{html.escape(cat_val, quote=True)}</span></td>'
            f"<td>{html.escape(scanner_val, quote=True)}</td>"
            f"<td><code>{rule_id}</code> {cwe_badge}</td>"
            f"<td><code>{file_loc}</code></td>"
            f"<td>{msg}{treason_html}{snippet_block}</td>"
            f"</tr>"
        )

    if not rows_html:
        rows_html.append('<tr><td colspan="8" class="empty">Aucune alerte détectée par les scanners déterministes.</td></tr>')

    delta_section = ""
    if delta:
        fixed_items = delta.get("fixed_issues") or []
        fixed_html = ""
        if fixed_items:
            li_items = "".join(
                f"<li><code>{html.escape(str(fx.get('fingerprint', '')), quote=True)}</code> "
                f"<strong>{html.escape(str(fx.get('severity', '')), quote=True)}</strong> "
                f"<code>{html.escape(str(fx.get('rule_id', '')), quote=True)}</code> — "
                f"<code>{html.escape(str(fx.get('file', 'N/A')), quote=True)}</code></li>"
                for fx in fixed_items
            )
            fixed_html = f'<details style="margin-top:10px"><summary>Issues auto-clôturées (FIXED : {len(fixed_items)})</summary><ul>{li_items}</ul></details>'
        delta_section = f"""
        <section class="panel">
            <h2>Suivi &amp; Delta — Base vivante (Run #{int(delta.get('run_id', 0))})</h2>
            <div class="meta-row">
                <div><strong>Nouvelles (NEW) :</strong> <span class="c-crit">{int(delta.get('new', 0))}</span></div>
                <div><strong>Réouvertes (REOPENED) :</strong> <span class="c-high">{int(delta.get('reopened', 0))}</span></div>
                <div><strong>À revérifier (NEEDS_RECHECK) :</strong> <span class="c-med">{int(delta.get('needs_recheck', 0))}</span></div>
                <div><strong>Corrigées (FIXED) :</strong> <span class="c-low">{int(delta.get('fixed', 0))}</span></div>
                <div><strong>Ouvertes (OPEN) :</strong> {int(delta.get('open', 0))}</div>
                <div><strong>Mémorisées (FP / Risque accepté) :</strong> {int(delta.get('suppressed_by_db', 0))}</div>
            </div>
            {fixed_html}
        </section>
        """

    manifest = data.get("manifest") or {}
    manifest_section = ""
    if isinstance(manifest, dict) and isinstance(manifest.get("scanners"), dict) and manifest["scanners"]:
        sc_tags = []
        for sc_name, sc_info in manifest["scanners"].items():
            if not isinstance(sc_info, dict):
                continue
            sc_tags.append(
                f'<span class="tag"><strong>{html.escape(str(sc_name), quote=True)}</strong> '
                f'{html.escape(str(sc_info.get("version", "?")), quote=True)} '
                f'({html.escape(str(sc_info.get("status", "?")), quote=True)}, {int(sc_info.get("duration_s", 0))}s)</span>'
            )
        rules_ref = str(manifest.get("rules_ref") or "")
        if rules_ref and rules_ref != "unknown":
            sc_tags.append(f'<span class="tag">rules_ref=<code>{html.escape(rules_ref[:12], quote=True)}</code></span>')
        digests = manifest.get("tool_digests") or {}
        for dk, dv in digests.items():
            if dv:
                sc_tags.append(f'<span class="tag">{html.escape(str(dk), quote=True)}=<code>{html.escape(str(dv), quote=True)}</code></span>')
        manifest_section = f"""
        <section class="panel">
            <h2>Traçabilité &amp; versions des scanners</h2>
            <div class="tags">{"".join(sc_tags)}</div>
        </section>
        """

    sbom_section = ""
    if sbom.get("present"):
        lic_items = "".join(
            f'<span class="tag">{html.escape(str(k), quote=True)}: {int(v)}</span>'
            for k, v in list((sbom.get("licenses") or {}).items())[:12]
        )
        sbom_section = f"""
        <section class="panel">
            <h2>Inventaire SBOM (CycloneDX — Conformité CRA)</h2>
            <div class="meta-row">
                <div><strong>Composants :</strong> {int(sbom.get('components_count', 0))}</div>
                <div><strong>Vulnérabilités SBOM :</strong> {int(sbom.get('vulnerabilities_count', 0))}</div>
                <div><strong>Spec :</strong> CycloneDX {html.escape(str(sbom.get('spec_version', '')), quote=True)}</div>
            </div>
            <div class="tags">{lic_items or '<span class="muted">Aucune licence détectée</span>'}</div>
        </section>
        """

    llm_sections = ""
    if is_final:
        metrics_html = _render_llm_metrics_html(llm_metrics)
        triage_html = (
            markdown_to_safe_html(_strip_triage_json_block(triage_md))
            if triage_md
            else '<p class="muted">Non exécuté (<code>TRIAGE.md</code> absent).</p>'
        )
        logic_html = (
            markdown_to_safe_html(logic_md)
            if logic_md
            else '<p class="muted">Non exécuté (<code>LOGIC_AUDIT.md</code> absent).</p>'
        )
        llm_sections = f"""
        {metrics_html}
        <section class="panel md-content">
            <h2>Phase 2 — Triage SAST &amp; Supply Chain (LLM)</h2>
            {triage_html}
        </section>
        <section class="panel md-content">
            <h2>Phase 3 — Synthèse logique métier (D5)</h2>
            {logic_html}
        </section>
        """

    report_badge = "RAPPORT ORIENTÉ DÉTECTION (FINAL)" if is_final else "SCAN DÉTERMINISTE (PHASE 1)"
    cost_display = f"${total_cost:.4f}" if total_cost is not None else ("$0.00" if total_tokens == 0 else "N/A")
    confirmed_html = _render_confirmed_cards_html(root_groups, src_dir=src_dir)
    confirmed_section_title = (
        f"Failles confirmées ({len(root_groups)} causes racines / {total_confirmed_occ} occurrences)"
        if total_confirmed_occ > len(root_groups)
        else f"Failles confirmées ({len(root_groups)})"
    )
    git_meta_html = ""
    if git_ctx:
        br_part = f" ({html.escape(git_ctx['branch'], quote=True)})" if git_ctx.get("branch") else ""
        git_meta_html = f" • Commit <code>{html.escape(git_ctx['sha'], quote=True)}</code>{br_part}"
    scanner_summary_html = ", ".join(
        html.escape(
            _format_scanner_status_entry(k, str(v), files_in_error_map).replace("`", ""),
            quote=True,
        )
        for k, v in (summary.get("scanner_status") or {}).items()
    )
    uncertain_html = _render_uncertain_html(uncertain)
    unverified_html = _render_unverified_candidates_html(cov_view["candidates_unverified"])
    deps_html = _render_dependencies_html(dep_groups, hygiene_findings, pinning_groups=pinning_groups)
    coverage_html = _render_coverage_map_html(cov_view)
    uncovered_banner_html = ""
    if uncovered_stacks:
        st_tags = ", ".join(
            f"<code>{html.escape(s['name'], quote=True)}</code> ({int(s['files'])} fichier(s), {s['pct']:.1f} %)"
            for s in uncovered_stacks
        )
        uncovered_banner_html = (
            '<div class="hygiene-box" id="uncovered-stack-banner" style="margin-top:0;margin-bottom:18px">'
            f"<strong>Stack(s) non couverte(s) par l'inventaire d'endpoints (R7) :</strong> {st_tags}. "
            "La cartographie <code>surface.json</code> et la revue guidée D5 peuvent être partielles sur ces langages."
            "</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>sec-audit — {project}</title>
<style>
  :root {{
    --bg: #0f172a; --surface: #111827; --card: #1e293b; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8;
    --crit: #ef4444; --high: #f97316; --med: #eab308; --low: #22c55e; --info: #60a5fa;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 24px; background: var(--bg); color: var(--text);
    font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; line-height: 1.5;
  }}
  .container {{ max-width: 1360px; margin: 0 auto; }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 12px; padding-bottom: 18px; border-bottom: 1px solid var(--border); margin-bottom: 20px;
  }}
  h1 {{ margin: 0; font-size: 1.75rem; }}
  h2 {{ margin: 0 0 14px 0; font-size: 1.25rem; color: #f8fafc; }}
  h3 {{ margin: 12px 0 8px 0; font-size: 1.02rem; color: #e2e8f0; }}
  .subtitle {{ color: var(--muted); font-size: 0.9rem; }}
  .cov-bar {{
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    padding: 12px 16px; margin-bottom: 18px; display: flex; flex-wrap: wrap;
    justify-content: space-between; gap: 10px; font-size: 0.92rem;
  }}
  .pill {{
    background: #0c4a6e; color: #bae6fd; padding: 6px 12px; border-radius: 999px;
    font-size: 0.78rem; font-weight: 700; letter-spacing: 0.04em;
  }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr)); gap: 12px; margin-bottom: 22px; }}
  .card {{
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    padding: 14px; text-align: center;
  }}
  .card .val {{ font-size: 1.85rem; font-weight: 800; }}
  .card .lbl {{ font-size: 0.76rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .c-crit {{ color: var(--crit); }} .c-high {{ color: var(--high); }}
  .c-med {{ color: var(--med); }} .c-low {{ color: var(--low); }} .c-info {{ color: var(--info); }}
  .panel {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 20px; margin-bottom: 22px;
  }}
  .finding-card {{
    background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--accent);
    border-radius: 10px; padding: 14px 16px; margin-bottom: 14px;
  }}
  .sev-border-CRITICAL {{ border-left-color: var(--crit); }}
  .sev-border-HIGH {{ border-left-color: var(--high); }}
  .sev-border-MEDIUM {{ border-left-color: var(--med); }}
  .sev-border-LOW {{ border-left-color: var(--low); }}
  .sev-border-INFO {{ border-left-color: var(--info); }}
  .finding-head {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 10px; }}
  .finding-body {{ display: flex; flex-direction: column; gap: 6px; font-size: 0.9rem; }}
  .trace-list {{ margin-top: 6px; }}
  .trace-step {{ margin-top: 6px; padding-left: 8px; border-left: 2px solid var(--border); }}
  .cov-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; margin-top: 10px; }}
  .hygiene-box {{
    margin-top: 14px; padding: 14px; border-radius: 10px;
    border: 1px solid rgba(234,179,8,.5); background: rgba(234,179,8,.05);
  }}
  .meta-row {{ display: flex; flex-wrap: wrap; gap: 20px; margin-bottom: 12px; font-size: 0.95rem; }}
  .tags {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .tag {{
    display: inline-block; background: #1e293b; border: 1px solid var(--border);
    color: #cbd5e1; border-radius: 6px; padding: 2px 8px; font-size: 0.78rem;
  }}
  .badge {{
    display: inline-block; padding: 3px 8px; border-radius: 6px; font-weight: 700; font-size: 0.75rem;
  }}
  .sev-CRITICAL {{ background: rgba(239,68,68,.2); color: #fca5a5; border: 1px solid var(--crit); }}
  .sev-HIGH {{ background: rgba(249,115,22,.2); color: #fdba74; border: 1px solid var(--high); }}
  .sev-MEDIUM {{ background: rgba(234,179,8,.2); color: #fde047; border: 1px solid var(--med); }}
  .sev-LOW {{ background: rgba(34,197,94,.2); color: #86efac; border: 1px solid var(--low); }}
  .sev-INFO {{ background: rgba(96,165,250,.2); color: #93c5fd; border: 1px solid var(--info); }}
  .triage-tp {{ background: rgba(239,68,68,.2); color: #fca5a5; border: 1px solid var(--crit); }}
  .triage-hygiene {{ background: rgba(234,179,8,.18); color: #fde047; border: 1px solid var(--med); }}
  .triage-fp {{ background: rgba(148,163,184,.15); color: #94a3b8; border: 1px solid #475569; }}
  .triage-confirm {{ background: rgba(96,165,250,.18); color: #93c5fd; border: 1px solid var(--info); }}
  .triage-human {{ background: rgba(56,189,248,.18); color: #7dd3fc; border: 1px solid var(--accent); }}
  .triage-note {{ margin-top: 6px; font-size: 0.82rem; color: #cbd5e1; }}
  .toggle-fp {{ display: inline-flex; align-items: center; gap: 6px; font-size: 0.88rem; color: var(--muted); cursor: pointer; padding: 6px 10px; border: 1px solid var(--border); border-radius: 8px; background: var(--card); }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }}
  .controls select, .controls input {{
    background: var(--card); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 12px; font-size: 0.9rem;
  }}
  .controls input {{ flex: 1; min-width: 220px; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: var(--card); color: #cbd5e1; font-size: 0.78rem; text-transform: uppercase; }}
  tr:hover {{ background: rgba(56, 189, 248, 0.05); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.83rem; color: #7dd3fc; }}
  pre {{
    background: #020617; border: 1px solid var(--border); border-radius: 8px;
    padding: 10px; overflow-x: auto; margin: 8px 0 0 0; font-size: 0.8rem;
  }}
  pre code {{ color: #e2e8f0; }}
  details summary {{ cursor: pointer; color: var(--accent); font-size: 0.84rem; margin-top: 4px; }}
  .empty, .muted {{ color: var(--muted); text-align: center; padding: 16px; }}
  .md-content p, .md-content li {{ color: #cbd5e1; }}
  footer {{ text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 28px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>sec-audit — {project}</h1>
      <div class="subtitle">Généré le {generated_at}{git_meta_html} • Rapport 100 % autonome (zéro dépendance externe)</div>
    </div>
    <span class="pill">{report_badge}</span>
  </header>

  <div class="cov-bar">
    <div><strong>Couverture :</strong> {html.escape(cov_view["one_line"], quote=True)}</div>
    <div><strong>Durée :</strong> {total_dur:.1f}s &nbsp;|&nbsp; <strong>Coût LLM :</strong> {html.escape(cost_display, quote=True)}{f" ({_format_int(total_tokens)} tok)" if total_tokens else ""} &nbsp;|&nbsp; <strong>Gate CI :</strong> <span class="badge {gate_cls}">{html.escape(gate_label, quote=True)}</span></div>
    {f'<div style="flex-basis:100%;font-size:0.84rem;color:var(--muted)"><strong>Scanners :</strong> {scanner_summary_html}</div>' if scanner_summary_html else ''}
  </div>
  {uncovered_banner_html}

  <div class="grid">
    <div class="card"><div class="val c-crit">{confirmed_by_sev['CRITICAL']}</div><div class="lbl">Causes Critical</div></div>
    <div class="card"><div class="val c-high">{confirmed_by_sev['HIGH']}</div><div class="lbl">Causes High</div></div>
    <div class="card"><div class="val c-med">{confirmed_by_sev['MEDIUM']}</div><div class="lbl">Causes Medium</div></div>
    <div class="card"><div class="val c-low">{confirmed_by_sev['LOW']}</div><div class="lbl">Causes Low</div></div>
    <div class="card"><div class="val c-info">{len(uncertain)}</div><div class="lbl">À confirmer</div></div>
    <div class="card"><div class="val c-info">{int(cat.get('secret', 0))}</div><div class="lbl">Secrets</div></div>
    <div class="card"><div class="val">{int(cat.get('sca', 0))}</div><div class="lbl">CVE (SCA)</div></div>
    <div class="card"><div class="val">{int(cat.get('sast', 0))}</div><div class="lbl">SAST</div></div>
    <div class="card"><div class="val">{int(cat.get('logic', 0))}</div><div class="lbl">Logique</div></div>
    <div class="card"><div class="val">{int(cat.get('dast', 0))}</div><div class="lbl">DAST (ZAP)</div></div>
  </div>

  <section class="panel" id="confirmed-findings">
    <h2>{confirmed_section_title}</h2>
    {confirmed_html}
  </section>

  <section class="panel" id="uncertain-findings">
    <h2>À confirmer ({len(uncertain)})</h2>
    {uncertain_html}
  </section>

  <section class="panel" id="unverified-candidates">
    <h2>Candidats non vérifiés ({int(cov_view["candidates_unverified_count"])})</h2>
    {unverified_html}
  </section>

  <section class="panel" id="dependencies">
    <h2>Dépendances &amp; Hygiène</h2>
    {deps_html}
  </section>

  {coverage_html}

  {delta_section}
  {manifest_section}
  {sbom_section}
  {llm_sections}

  <section class="panel" id="raw-findings">
    <h2>Annexes — Alertes déterministes &amp; brutes (<span id="visible-count">{len(findings) - (pure_fp_count if is_final else 0)}</span> / {len(findings)})</h2>
    <div class="controls">
      <select id="filter-status">
        <option value="">Tous statuts</option>
        <option value="NEW">NEW</option>
        <option value="REOPENED">REOPENED</option>
        <option value="NEEDS_RECHECK">NEEDS_RECHECK</option>
        <option value="OPEN">OPEN</option>
        <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
        <option value="ACCEPTED_RISK">ACCEPTED_RISK</option>
      </select>
      <select id="filter-sev">
        <option value="">Toutes sévérités</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="LOW">LOW</option>
        <option value="INFO">INFO</option>
      </select>
      <select id="filter-cat">
        <option value="">Toutes catégories</option>
        <option value="secret">Secrets</option>
        <option value="sca">SCA (CVE)</option>
        <option value="sast">SAST</option>
        <option value="logic">Logique métier</option>
        <option value="iac">IaC</option>
        <option value="dast">DAST (ZAP)</option>
        <option value="license">Licences</option>
      </select>
      <input id="filter-search" type="search" placeholder="Filtrer par fichier, règle, CWE ou message..." />
      {f'<label class="toggle-fp"><input id="toggle-fp" type="checkbox" {"" if is_final else "checked"} /> Afficher les faux positifs écartés ({pure_fp_count})</label>' if pure_fp_count > 0 else ''}
    </div>
    <div class="table-wrap">
      <table id="findings-table">
        <thead>
          <tr>
            <th>ID / FP</th><th>Statut</th><th>Sévérité</th><th>Catégorie</th><th>Scanner</th><th>Règle</th><th>Fichier:Ligne</th><th>Détail</th>
          </tr>
        </thead>
        <tbody>
          {"".join(rows_html)}
        </tbody>
      </table>
    </div>
  </section>

  <footer>sec-audit • Gitleaks + Trivy (SARIF &amp; CycloneDX) + Opengrep + Cartographie, Vérification D4 &amp; Revue Logique D5</footer>
</div>
<script>
(function() {{
  const stSel = document.getElementById('filter-status');
  const sevSel = document.getElementById('filter-sev');
  const catSel = document.getElementById('filter-cat');
  const searchInp = document.getElementById('filter-search');
  const fpChk = document.getElementById('toggle-fp');
  const rows = Array.from(document.querySelectorAll('#findings-table tbody tr[data-sev]'));
  const counter = document.getElementById('visible-count');
  function applyFilters() {{
    const st = stSel.value;
    const s = sevSel.value;
    const c = catSel.value;
    const q = searchInp.value.toLowerCase().trim();
    const showFp = !fpChk || fpChk.checked || st === 'FALSE_POSITIVE';
    let shown = 0;
    for (const r of rows) {{
      const okFp = showFp || r.dataset.fp !== '1';
      const okSt = !st || r.dataset.status === st;
      const okSev = !s || r.dataset.sev === s;
      const okCat = !c || r.dataset.cat === c;
      const okQ = !q || r.textContent.toLowerCase().includes(q);
      const visible = okFp && okSt && okSev && okCat && okQ;
      r.style.display = visible ? '' : 'none';
      if (visible) shown++;
    }}
    counter.textContent = String(shown);
  }}
  stSel.addEventListener('change', applyFilters);
  sevSel.addEventListener('change', applyFilters);
  catSel.addEventListener('change', applyFilters);
  searchInp.addEventListener('input', applyFilters);
  if (fpChk) fpChk.addEventListener('change', applyFilters);
  applyFilters();
}})();
</script>
</body>
</html>
"""


def _empty_compact_data(project_name: str) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "project": project_name,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": {
            "total_findings": 0,
            "suppressed_inline": 0,
            "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "by_category": {},
            "by_scanner": {},
            "scanner_status": {"gitleaks": "skipped", "trivy": "skipped", "opengrep": "skipped"},
        },
        "sbom": {"present": False, "components_count": 0, "vulnerabilities_count": 0, "licenses": {}},
        "findings": [],
    }


def _load_optional_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def render_reports(
    out_dir: Path,
    project_name: str | None = None,
    is_final: bool = False,
    src_dir: Path | None = None,
) -> tuple[Path, Path]:
    compact_path = out_dir / "findings-compact.json"
    if compact_path.is_file():
        data = json.loads(compact_path.read_text(encoding="utf-8"))
        if project_name:
            data["project"] = project_name
    elif is_final:
        data = _empty_compact_data(project_name or out_dir.parent.name or "target-project")
    else:
        raise FileNotFoundError(f"Fichier introuvable : {compact_path}. Lancez d'abord le scan déterministe.")

    resolved_src = src_dir
    if resolved_src is None and out_dir.name == ".audit-report" and out_dir.parent.is_dir():
        resolved_src = out_dir.parent

    coverage = _load_optional_json(out_dir / "coverage.json")
    surface = _load_optional_json(out_dir / "surface.json")
    verified_data = _load_optional_json(out_dir / "verified-candidates.json")
    logic_data = _load_optional_json(out_dir / "logic-audit.json")
    gate_data = _load_optional_json(out_dir / "gate.json")

    triage_md = None
    logic_md = None
    llm_metrics = None
    current_run_id = (data.get("delta") or {}).get("run_id")
    if is_final:
        triage_file = out_dir / "TRIAGE.md"
        logic_file = out_dir / "LOGIC_AUDIT.md"
        if triage_file.is_file():
            raw_triage = triage_file.read_text(encoding="utf-8")
            t_run = extract_llm_output_meta(raw_triage).get("run_id")
            if current_run_id is not None and t_run is not None and str(t_run) != str(current_run_id):
                print(
                    f"[WARN][render] TRIAGE.md périmé ignoré (run_id={t_run} != run courant {current_run_id}).",
                    file=sys.stderr,
                )
                triage_md = f"_Rapport `TRIAGE.md` périmé ignoré (`run_id={t_run}` ≠ run courant `{current_run_id}`)._"
            else:
                triage_md = raw_triage
        if logic_file.is_file():
            raw_logic = logic_file.read_text(encoding="utf-8")
            l_run = extract_llm_output_meta(raw_logic).get("run_id")
            if current_run_id is not None and l_run is not None and str(l_run) != str(current_run_id):
                print(
                    f"[WARN][render] LOGIC_AUDIT.md périmé ignoré (run_id={l_run} != run courant {current_run_id}).",
                    file=sys.stderr,
                )
                logic_md = f"_Rapport `LOGIC_AUDIT.md` périmé ignoré (`run_id={l_run}` ≠ run courant `{current_run_id}`)._"
            else:
                logic_md = raw_logic
        llm_metrics = _load_optional_json(out_dir / "llm-metrics.json")

    md_content = render_markdown_summary(
        data,
        triage_md=triage_md,
        logic_md=logic_md,
        llm_metrics=llm_metrics,
        is_final=is_final,
        coverage=coverage,
        surface=surface,
        verified_data=verified_data,
        logic_data=logic_data,
        src_dir=resolved_src,
        gate_data=gate_data,
    )
    html_content = render_autonomous_html(
        data,
        triage_md=triage_md,
        logic_md=logic_md,
        llm_metrics=llm_metrics,
        is_final=is_final,
        coverage=coverage,
        surface=surface,
        verified_data=verified_data,
        logic_data=logic_data,
        src_dir=resolved_src,
        gate_data=gate_data,
    )

    if is_final:
        md_path = out_dir / "AUDIT_REPORT.md"
        html_path = out_dir / "AUDIT_REPORT.html"
    else:
        md_path = out_dir / "SUMMARY.md"
        html_path = out_dir / "audit-report.html"

    md_path.write_text(md_content, encoding="utf-8")
    html_path.write_text(html_content, encoding="utf-8")
    return md_path, html_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate detection-oriented autonomous HTML and Markdown reports")
    parser.add_argument("--out-dir", type=Path, required=True, help="Directory containing findings-compact.json")
    parser.add_argument("--src-dir", type=Path, default=None, help="Optional target repository path for 3-line trace excerpts")
    parser.add_argument("--project-name", type=str, default=None, help="Override project display name")
    parser.add_argument(
        "--final",
        action="store_true",
        help="Consolidate detection verdicts, coverage map, TRIAGE.md and LOGIC_AUDIT.md into AUDIT_REPORT.html/.md",
    )
    args = parser.parse_args(argv)

    md_path, html_path = render_reports(
        out_dir=args.out_dir,
        project_name=args.project_name,
        is_final=args.final,
        src_dir=args.src_dir,
    )
    print(f"[render] Rapports générés : {md_path} et {html_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
