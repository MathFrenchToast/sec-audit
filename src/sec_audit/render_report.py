"""Render autonomous HTML5 (zero CDN) and Markdown reports from findings-compact.json + optional LLM audits."""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sec_audit.issue_db import extract_llm_output_meta

INLINE_CODE_RE = re.compile(r"`([^`]+)`")
BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")
TRIAGE_JSON_BLOCK_RE = re.compile(
    r"\n*```(?:json\s+sec-audit-triage|sec-audit-triage)\s*\n.*?\n```\s*",
    re.DOTALL | re.IGNORECASE,
)

TRIAGE_LABELS = {
    "LLM_TRUE_POSITIVE": ("VRAI POSITIF", "triage-tp"),
    "LLM_HYGIENE_ACTION": ("HYGIÈNE / PURGE", "triage-hygiene"),
    "LLM_FALSE_POSITIVE": ("FAUX POSITIF", "triage-fp"),
    "LLM_TO_CONFIRM": ("À CONFIRMER", "triage-confirm"),
    "HUMAN_OVERRIDE": ("DÉCISION HUMAINE", "triage-human"),
}


def _strip_triage_json_block(md_text: str) -> str:
    return TRIAGE_JSON_BLOCK_RE.sub("\n", md_text).strip()


def _is_pure_false_positive(finding: dict[str, Any]) -> bool:
    tstatus = str(finding.get("triage_status") or "")
    lstatus = str(finding.get("lifecycle_status") or "")
    sev = str(finding.get("severity") or "").upper()
    if tstatus == "LLM_HYGIENE_ACTION":
        return False
    # Explicit human FALSE_POSITIVE decision can be hidden by default
    if lstatus == "FALSE_POSITIVE":
        return True
    # P0-3: LLM_FALSE_POSITIVE is hidden by default ONLY for severity < HIGH.
    # HIGH and CRITICAL LLM FP suggestions remain visible by default for human confirmation.
    if tstatus == "LLM_FALSE_POSITIVE":
        return sev not in ("CRITICAL", "HIGH")
    return False


def _format_inline_md(text: str) -> str:
    escaped = html.escape(text)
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
    table_header_done = False

    def close_list() -> None:
        nonlocal in_list
        if in_list:
            out.append("</ul>")
            in_list = False

    def close_table() -> None:
        nonlocal in_table, table_header_done
        if in_table:
            out.append("</tbody></table></div>")
            in_table = False
            table_header_done = False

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
            out.append(html.escape(line))
            continue

        if not stripped:
            close_list()
            close_table()
            continue

        # Markdown table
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
                table_header_done = True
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


def _render_llm_metrics_md(llm_metrics: dict[str, Any] | None) -> list[str]:
    if not llm_metrics or not llm_metrics.get("phases"):
        return []
    phases = llm_metrics.get("phases") or {}
    totals = llm_metrics.get("totals") or {}
    lines = [
        "## Consommation LLM (Tokens, Durée & Coût)",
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
        "<tr><td>Phase 1 (Scanners Docker)</td><td><span class=\"tag\">SUCCESS</span></td>"
        "<td>déterministe</td><td>—</td><td>0</td><td>0</td><td>0</td><td><strong>0</strong></td><td>$0.00</td></tr>"
    ]
    for pname, label in (("triage", "Phase 2 (Triage SAST)"), ("logic", "Phase 3 (Logique métier)")):
        p = phases.get(pname)
        if not isinstance(p, dict):
            continue
        usage = p.get("usage") or {}
        prov = html.escape(str(p.get("provider") or "custom"))
        if p.get("model"):
            prov += f" / <code>{html.escape(str(p['model']))}</code>"
        dur = f"{float(p.get('duration_seconds') or 0):.1f}s"
        cost = f"${float(p['cost_usd']):.4f}" if isinstance(p.get("cost_usd"), (int, float)) else "N/A"
        rows.append(
            f"<tr><td>{label}</td><td><span class=\"tag\">{html.escape(str(p.get('status', 'N/A')))}</span></td>"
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
) -> str:
    summary = data.get("summary", {})
    sev = summary.get("by_severity", {})
    cat = summary.get("by_category", {})
    sbom = data.get("sbom", {})
    delta = data.get("delta") or {}
    findings = data.get("findings", [])

    title = f"# Rapport d'audit de sécurité — {data.get('project', 'Projet')}"
    if not is_final:
        title += " (Synthèse déterministe)"

    lines = [
        title,
        "",
        f"- **Date (UTC)** : `{data.get('generated_at', 'N/A')}`",
        f"- **Findings actifs** : **{summary.get('total_findings', 0)}** "
        f"(supprimés inline : {summary.get('suppressed_inline', 0)})",
        f"- **Statut scanners** : "
        + ", ".join(f"`{k}`={v}" for k, v in (summary.get("scanner_status") or {}).items()),
        "",
        "## Vue par sévérité",
        "",
        "| CRITICAL | HIGH | MEDIUM | LOW | INFO |",
        "| :---: | :---: | :---: | :---: | :---: |",
        f"| {sev.get('CRITICAL', 0)} | {sev.get('HIGH', 0)} | {sev.get('MEDIUM', 0)} | {sev.get('LOW', 0)} | {sev.get('INFO', 0)} |",
        "",
        "## Vue par catégorie",
        "",
        "| Secrets | SCA (CVE) | SAST | IaC | DAST (ZAP) | Licences |",
        "| :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| {cat.get('secret', 0)} | {cat.get('sca', 0)} | {cat.get('sast', 0)} | {cat.get('iac', 0)} | {cat.get('dast', 0)} | {cat.get('license', 0)} |",
        "",
    ]

    manifest = data.get("manifest") or {}
    manifest_scanners = manifest.get("scanners") if isinstance(manifest, dict) else None
    if isinstance(manifest_scanners, dict) and manifest_scanners:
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
        files_in_error = summary.get("files_in_error") or {}
        if files_in_error:
            err_parts = [f"`{sc}` ({len(flist)} fichier(s) : {', '.join(flist[:5])})" for sc, flist in files_in_error.items() if flist]
            if err_parts:
                lines.append(f"- **Fichiers en erreur de parsing (partiel)** : {'; '.join(err_parts)}")
        lines.append("")

    if delta:
        lines.extend(
            [
                f"## Suivi & Delta (Base vivante — Run #{delta.get('run_id', '?')})",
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
                "## Inventaire SBOM (CycloneDX / CRA)",
                "",
                f"- **Composants inventoriés** : {sbom.get('components_count', 0)}",
                f"- **Vulnérabilités référencées** : {sbom.get('vulnerabilities_count', 0)}",
                f"- **Principales licences** : {top_lic}",
                "",
            ]
        )

    if is_final:
        lines.extend(_render_llm_metrics_md(llm_metrics))
        lines.append("---")
        lines.append("")
        lines.append("## Phase 2 — Triage SAST & Supply Chain (LLM)")
        lines.append("")
        lines.append(_strip_triage_json_block(triage_md) if triage_md else "_Non exécuté (`TRIAGE.md` absent)._")
        lines.append("")

    hygiene_findings = [f for f in findings if f.get("triage_status") == "LLM_HYGIENE_ACTION"]
    if hygiene_findings:
        lines.extend(
            [
                f"## Actions d'hygiène & purge de dépendances recommandées ({len(hygiene_findings)})",
                "",
                "_Ces alertes ne sont pas immédiatement exploitables (`NON ATTEIGNABLE`), mais une action de nettoyage/purge (ex. resserrer `requires-python`, supprimer un package inutilisé, régénérer le lockfile) reste recommandée :_",
                "",
            ]
        )
        for hf in hygiene_findings:
            loc = f"{hf.get('file', 'N/A')}:{hf['line']}" if hf.get("line") else str(hf.get("file", "N/A"))
            reason = hf.get("triage_reason") or hf.get("message") or ""
            lines.append(f"- `{hf.get('id', '')}` (**{hf.get('severity', '')}**) `{hf.get('rule_id', '')}` (`{loc}`) — {reason}")
        lines.append("")

    if is_final:
        lines.append("---")
        lines.append("")
        lines.append("## Phase 3 — Audit de logique métier (Hors-SAST)")
        lines.append("")
        lines.append(logic_md.strip() if logic_md else "_Non exécuté (`LOGIC_AUDIT.md` absent)._")
        lines.append("")
        lines.append("---")
        lines.append("")

    lines.extend(
        [
            "## Détail des alertes déterministes",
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


def render_autonomous_html(
    data: dict[str, Any],
    triage_md: str | None = None,
    logic_md: str | None = None,
    llm_metrics: dict[str, Any] | None = None,
    is_final: bool = False,
) -> str:
    project = html.escape(str(data.get("project", "Projet")))
    generated_at = html.escape(str(data.get("generated_at", "")))
    summary = data.get("summary", {})
    sev = summary.get("by_severity", {})
    cat = summary.get("by_category", {})
    sbom = data.get("sbom", {})
    delta = data.get("delta") or {}
    findings = data.get("findings", [])

    rows_html: list[str] = []
    pure_fp_count = 0
    hygiene_findings: list[dict[str, Any]] = []
    for f in findings:
        sev_val = str(f.get("severity", "INFO"))
        cat_val = str(f.get("category", "other"))
        lstatus = str(f.get("lifecycle_status") or "NEW")
        tstatus = str(f.get("triage_status") or "")
        is_fp = _is_pure_false_positive(f)
        if is_fp:
            pure_fp_count += 1
        if tstatus == "LLM_HYGIENE_ACTION":
            hygiene_findings.append(f)

        triage_badge = ""
        if tstatus == "LLM_FALSE_POSITIVE" and sev_val.upper() in ("CRITICAL", "HIGH"):
            triage_badge = (
                '<br><span class="badge triage-confirm" style="margin-top:4px">'
                'FP suggéré par LLM : à confirmer</span>'
            )
        elif tstatus == "LLM_FALSE_POSITIVE":
            triage_badge = (
                '<br><span class="badge triage-fp" style="margin-top:4px">'
                'FP suggéré par LLM</span>'
            )
        elif tstatus in TRIAGE_LABELS:
            tlabel, tcls = TRIAGE_LABELS[tstatus]
            triage_badge = f'<br><span class="badge {tcls}" style="margin-top:4px">{html.escape(tlabel)}</span>'

        fp_short = html.escape(str(f.get("fingerprint") or "")[:8])
        fp_badge = f'<br><span class="muted" style="padding:0;font-size:0.72rem">{fp_short}</span>' if fp_short else ""
        scanner_val = str(f.get("scanner", ""))
        fid = html.escape(str(f.get("id", "")))
        rule_id = html.escape(str(f.get("rule_id", "")))
        file_loc = html.escape(f"{f.get('file', 'N/A')}:{f['line']}" if f.get("line") else str(f.get("file", "N/A")))
        msg = html.escape(str(f.get("message", "")))
        treason = str(f.get("triage_reason") or "").strip()
        treason_html = f'<div class="triage-note"><strong>Triage :</strong> {html.escape(treason)}</div>' if treason else ""
        cwes = html.escape(", ".join(f.get("cwe") or []))
        snippet = html.escape(str(f.get("snippet", "")))
        snippet_block = f"<details><summary>Extrait</summary><pre><code>{snippet}</code></pre></details>" if snippet else ""
        cwe_badge = f'<span class="tag">{cwes}</span>' if cwes else ""

        rows_html.append(
            f'<tr data-sev="{html.escape(sev_val)}" data-cat="{html.escape(cat_val)}" '
            f'data-status="{html.escape(lstatus)}" data-fp="{"1" if is_fp else "0"}">'
            f"<td><code>{fid}</code>{fp_badge}</td>"
            f'<td><span class="tag">{html.escape(lstatus)}</span>{triage_badge}</td>'
            f'<td><span class="badge sev-{html.escape(sev_val)}">{html.escape(sev_val)}</span></td>'
            f'<td><span class="tag">{html.escape(cat_val)}</span></td>'
            f"<td>{html.escape(scanner_val)}</td>"
            f"<td><code>{rule_id}</code> {cwe_badge}</td>"
            f"<td><code>{file_loc}</code></td>"
            f"<td>{msg}{treason_html}{snippet_block}</td>"
            f"</tr>"
        )

    if not rows_html:
        rows_html.append('<tr><td colspan="8" class="empty">Aucune alerte détectée par les scanners déterministes.</td></tr>')

    hygiene_section = ""
    if hygiene_findings:
        hygiene_items = "".join(
            f"<li><code>{html.escape(str(hf.get('id', '')))}</code> "
            f'<span class="badge triage-hygiene">HYGIÈNE / PURGE</span> '
            f"<code>{html.escape(str(hf.get('rule_id', '')))}</code> "
            f"(<code>{html.escape(str(hf.get('file', 'N/A')))}</code>) — "
            f"{html.escape(str(hf.get('triage_reason') or hf.get('message') or ''))}</li>"
            for hf in hygiene_findings
        )
        hygiene_section = f"""
        <section class="panel hygiene-panel">
            <h2>Actions d'hygiène &amp; purge de dépendances recommandées ({len(hygiene_findings)})</h2>
            <p class="subtitle" style="margin-bottom:10px">Alertes non exploitables en l'état (<code>NON ATTEIGNABLE</code>), mais conservées visibles car un nettoyage des dépendances / lockfiles est recommandé.</p>
            <ul>{hygiene_items}</ul>
        </section>
        """

    delta_section = ""
    if delta:
        fixed_items = delta.get("fixed_issues") or []
        fixed_html = ""
        if fixed_items:
            li_items = "".join(
                f"<li><code>{html.escape(str(fx.get('fingerprint', '')))}</code> "
                f"<strong>{html.escape(str(fx.get('severity', '')))}</strong> "
                f"<code>{html.escape(str(fx.get('rule_id', '')))}</code> — "
                f"<code>{html.escape(str(fx.get('file', 'N/A')))}</code></li>"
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
                f'<span class="tag"><strong>{html.escape(str(sc_name))}</strong> '
                f'{html.escape(str(sc_info.get("version", "?")))} '
                f'({html.escape(str(sc_info.get("status", "?")))}, {int(sc_info.get("duration_s", 0))}s)</span>'
            )
        rules_ref = str(manifest.get("rules_ref") or "")
        if rules_ref and rules_ref != "unknown":
            sc_tags.append(f'<span class="tag">rules_ref=<code>{html.escape(rules_ref[:12])}</code></span>')
        digests = manifest.get("tool_digests") or {}
        for dk, dv in digests.items():
            if dv:
                sc_tags.append(f'<span class="tag">{html.escape(str(dk))}=<code>{html.escape(str(dv))}</code></span>')
        files_in_error = summary.get("files_in_error") or {}
        err_note = ""
        if files_in_error:
            err_items = "".join(
                f"<li><code>{html.escape(str(sc))}</code> : "
                + ", ".join(f"<code>{html.escape(str(fp))}</code>" for fp in flist[:10])
                + "</li>"
                for sc, flist in files_in_error.items()
                if flist
            )
            if err_items:
                err_note = f'<div class="triage-note"><strong>Fichiers en erreur (analyse partielle) :</strong><ul>{err_items}</ul></div>'
        manifest_section = f"""
        <section class="panel">
            <h2>Traçabilité &amp; versions des scanners</h2>
            <div class="tags">{"".join(sc_tags)}</div>
            {err_note}
        </section>
        """

    sbom_section = ""

    if sbom.get("present"):
        lic_items = "".join(
            f'<span class="tag">{html.escape(str(k))}: {int(v)}</span>'
            for k, v in list((sbom.get("licenses") or {}).items())[:12]
        )
        sbom_section = f"""
        <section class="panel">
            <h2>Inventaire SBOM (CycloneDX — Conformité CRA)</h2>
            <div class="meta-row">
                <div><strong>Composants :</strong> {int(sbom.get('components_count', 0))}</div>
                <div><strong>Vulnérabilités SBOM :</strong> {int(sbom.get('vulnerabilities_count', 0))}</div>
                <div><strong>Spec :</strong> CycloneDX {html.escape(str(sbom.get('spec_version', '')))}</div>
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
            <h2>Phase 3 — Audit de logique métier (Hors-SAST)</h2>
            {logic_html}
        </section>
        """

    report_badge = "RAPPORT FINAL CONSOLIDÉ" if is_final else "SCAN DÉTERMINISTE (PHASE 1)"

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
    gap: 12px; padding-bottom: 18px; border-bottom: 1px solid var(--border); margin-bottom: 24px;
  }}
  h1 {{ margin: 0; font-size: 1.75rem; }}
  h2 {{ margin: 0 0 14px 0; font-size: 1.25rem; color: #f8fafc; }}
  .subtitle {{ color: var(--muted); font-size: 0.9rem; }}
  .pill {{
    background: #0c4a6e; color: #bae6fd; padding: 6px 12px; border-radius: 999px;
    font-size: 0.78rem; font-weight: 700; letter-spacing: 0.04em;
  }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 14px; margin-bottom: 24px; }}
  .card {{
    background: var(--card); border: 1px solid var(--border); border-radius: 10px;
    padding: 16px; text-align: center;
  }}
  .card .val {{ font-size: 2rem; font-weight: 800; }}
  .card .lbl {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .c-crit {{ color: var(--crit); }} .c-high {{ color: var(--high); }}
  .c-med {{ color: var(--med); }} .c-low {{ color: var(--low); }} .c-info {{ color: var(--info); }}
  .panel {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 20px; margin-bottom: 22px;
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
  .hygiene-panel {{ border-color: rgba(234,179,8,.5); background: rgba(234,179,8,.05); }}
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
  details summary {{ cursor: pointer; color: var(--accent); font-size: 0.8rem; margin-top: 4px; }}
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
      <div class="subtitle">Généré le {generated_at} • Rapport 100 % autonome (zéro dépendance externe)</div>
    </div>
    <span class="pill">{report_badge}</span>
  </header>

  <div class="grid">
    <div class="card"><div class="val c-crit">{int(sev.get('CRITICAL', 0))}</div><div class="lbl">Critical</div></div>
    <div class="card"><div class="val c-high">{int(sev.get('HIGH', 0))}</div><div class="lbl">High</div></div>
    <div class="card"><div class="val c-med">{int(sev.get('MEDIUM', 0))}</div><div class="lbl">Medium</div></div>
    <div class="card"><div class="val c-low">{int(sev.get('LOW', 0))}</div><div class="lbl">Low</div></div>
    <div class="card"><div class="val c-info">{int(cat.get('secret', 0))}</div><div class="lbl">Secrets</div></div>
    <div class="card"><div class="val">{int(cat.get('sca', 0))}</div><div class="lbl">CVE (SCA)</div></div>
    <div class="card"><div class="val">{int(cat.get('sast', 0))}</div><div class="lbl">SAST</div></div>
    <div class="card"><div class="val">{int(cat.get('iac', 0))}</div><div class="lbl">IaC</div></div>
    <div class="card"><div class="val">{int(cat.get('dast', 0))}</div><div class="lbl">DAST (ZAP)</div></div>
  </div>

  {delta_section}
  {manifest_section}
  {hygiene_section}
  {sbom_section}
  {llm_sections}

  <section class="panel">
    <h2>Alertes déterministes (<span id="visible-count">{len(findings) - (pure_fp_count if is_final else 0)}</span> / {len(findings)})</h2>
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

  <footer>sec-audit • Gitleaks + Trivy (SARIF &amp; CycloneDX) + Opengrep + Triage &amp; Audit Logique LLM</footer>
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


def render_reports(out_dir: Path, project_name: str | None = None, is_final: bool = False) -> tuple[Path, Path]:
    compact_path = out_dir / "findings-compact.json"
    if compact_path.is_file():
        data = json.loads(compact_path.read_text(encoding="utf-8"))
        if project_name:
            data["project"] = project_name
    elif is_final:
        data = _empty_compact_data(project_name or out_dir.parent.name or "target-project")
    else:
        raise FileNotFoundError(f"Fichier introuvable : {compact_path}. Lancez d'abord le scan déterministe.")

    triage_md = None
    logic_md = None
    llm_metrics = None
    current_run_id = (data.get("delta") or {}).get("run_id")
    if is_final:
        triage_file = out_dir / "TRIAGE.md"
        logic_file = out_dir / "LOGIC_AUDIT.md"
        metrics_file = out_dir / "llm-metrics.json"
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
        if metrics_file.is_file():
            try:
                llm_metrics = json.loads(metrics_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                llm_metrics = None

    md_content = render_markdown_summary(
        data, triage_md=triage_md, logic_md=logic_md, llm_metrics=llm_metrics, is_final=is_final
    )
    html_content = render_autonomous_html(
        data, triage_md=triage_md, logic_md=logic_md, llm_metrics=llm_metrics, is_final=is_final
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
    parser = argparse.ArgumentParser(description="Generate autonomous HTML and Markdown security reports")
    parser.add_argument("--out-dir", type=Path, required=True, help="Directory containing findings-compact.json")
    parser.add_argument("--project-name", type=str, default=None, help="Override project display name")
    parser.add_argument(
        "--final",
        action="store_true",
        help="Consolidate TRIAGE.md and LOGIC_AUDIT.md into AUDIT_REPORT.html and AUDIT_REPORT.md",
    )
    args = parser.parse_args(argv)

    md_path, html_path = render_reports(
        out_dir=args.out_dir,
        project_name=args.project_name,
        is_final=args.final,
    )
    print(f"[render] Rapports générés : {md_path} et {html_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
