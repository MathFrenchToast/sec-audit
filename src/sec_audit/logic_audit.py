"""Inventory-guided business logic review (D5, pure Python stdlib).

Drives Phase 3 directly from `surface.json` instead of ad-hoc repo exploration:
- Prioritizes endpoints strictly:
  1. `auth == "absent"`
  2. non-empty `id_params`
  3. write methods (`POST`, `PUT`, `PATCH`, `DELETE`)
  4. remaining endpoints
- Groups endpoints by `(resource_prefix, file)` into batches of at most 10 endpoints.
- Runs parallel read-only LLM invocations (`--llm-jobs`, 1 retry per failed batch) with
  optional `--time-budget-s`, plus one short transverse `global-config` pass.
- Reuses SQLite `verify_cache` (differential per endpoint + trace file hashes) and
  deterministic `validate_trace()` + `compute_contextual_severity()` from D4.
- Produces `logic-audit.json`, updates `coverage.json` and `findings-compact.json`
  (`category="logic"`, `scanner="llm-logic"`), and emits a concise `LOGIC_AUDIT.md`
  with an executive summary capped at 10 lines.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import re
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sec_audit.issue_db import is_core_security_path, scan_file_hashes
from sec_audit.llm_runner import USAGE_KEYS, _read_current_run_meta, save_phase_metrics
from sec_audit.sanitize_workspace import sanitized_llm_workspace
from sec_audit.verify import (
    DEFAULT_LLM_JOBS,
    _invoke_verify_batch_once,
    lookup_verify_cache,
    make_verify_cache_key,
    save_verify_cache,
    validate_trace,
)

DEFAULT_LOGIC_BATCH_SIZE = 10
MAX_EXECUTIVE_SUMMARY_LINES = 10
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

LOGIC_CHECKS = (
    "auth_effective",
    "ownership_or_tenant",
    "role_authz",
    "mass_assignment",
    "state_transitions",
    "outbound_ssrf",
    "bounded_pagination",
)

LOGIC_JSON_BLOCK_RE = re.compile(
    r"```(?:json\s+sec-audit-logic|sec-audit-logic|json)\s*\n(.*?)\n```",
    re.DOTALL | re.IGNORECASE,
)
API_PREFIX_SEG_RE = re.compile(r"^(?:api|rest|graphql|v\d+(?:\.\d+)?)$", re.IGNORECASE)
PARAM_SEG_RE = re.compile(r"^[:{<*]")

GLOBAL_CONFIG_FILENAMES = frozenset(
    {
        "server.ts",
        "server.js",
        "app.ts",
        "app.js",
        "index.ts",
        "index.js",
        "main.ts",
        "main.py",
        "app.py",
        "settings.py",
        "security.py",
        "application.yml",
        "application.yaml",
        "application.properties",
        "websecurityconfig.java",
        "securityconfig.java",
        "program.cs",
        "startup.cs",
    }
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resource_prefix(path: str | None) -> str:
    """Extract a normalized resource group name from an endpoint path."""
    cleaned = str(path or "").strip().split("?", 1)[0].strip("/")
    if not cleaned:
        return "root"
    segments = [seg for seg in cleaned.split("/") if seg]
    non_param: list[str] = []
    for seg in segments:
        if PARAM_SEG_RE.match(seg):
            break
        non_param.append(seg.lower())
    while len(non_param) > 1 and API_PREFIX_SEG_RE.match(non_param[0]):
        non_param.pop(0)
    return non_param[0] if non_param else "root"


def endpoint_priority_tier(endpoint: dict[str, Any]) -> int:
    """Return strict D5 priority tier (0=highest, 3=lowest)."""
    auth = str(endpoint.get("auth") or "unknown").strip().lower()
    if auth == "absent":
        return 0
    id_params = endpoint.get("id_params") or []
    if isinstance(id_params, list) and len(id_params) > 0:
        return 1
    method = str(endpoint.get("method") or "").strip().upper()
    if method in WRITE_METHODS:
        return 2
    return 3


def prioritize_endpoints(endpoints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sort endpoints deterministically by D5 priority tier, resource prefix, file, and ID."""
    return sorted(
        endpoints,
        key=lambda ep: (
            endpoint_priority_tier(ep),
            resource_prefix(ep.get("path")),
            str(ep.get("file") or ""),
            str(ep.get("method") or "").upper(),
            str(ep.get("path") or ""),
            str(ep.get("endpoint_id") or ""),
        ),
    )


def group_endpoints_into_batches(
    endpoints: list[dict[str, Any]],
    batch_size: int = DEFAULT_LOGIC_BATCH_SIZE,
) -> list[list[dict[str, Any]]]:
    """Group endpoints by controller file (ordered by the file's highest-priority tier) into batches of <= batch_size.

    Keeping all routes of a single controller (NestJS, ASP.NET Core, Spring, Express) in the same batch avoids
    repeated LLM reads of the same controller/guards/services across multiple tiers while preserving strict
    priority-tier ordering across files.
    """
    size = max(1, min(10, int(batch_size)))
    ordered = prioritize_endpoints(endpoints)

    by_file: dict[str, list[dict[str, Any]]] = {}
    for ep in ordered:
        fkey = str(ep.get("file") or "")
        by_file.setdefault(fkey, []).append(ep)

    tier_buckets: dict[int, list[tuple[tuple[str, str], list[dict[str, Any]]]]] = {}
    for fkey, items in by_file.items():
        min_tier = min(endpoint_priority_tier(ep) for ep in items)
        primary_res = resource_prefix(items[0].get("path"))
        tier_buckets.setdefault(min_tier, []).append(((primary_res, fkey), items))

    batches: list[list[dict[str, Any]]] = []
    for tier in sorted(tier_buckets.keys()):
        groups = sorted(tier_buckets[tier], key=lambda kv: kv[0])
        current: list[dict[str, Any]] = []
        for _grp_key, items in groups:
            if current and len(items) <= size and len(current) + len(items) > size:
                batches.append(current)
                current = []
            for item in items:
                current.append(item)
                if len(current) >= size:
                    batches.append(current)
                    current = []
        if current:
            batches.append(current)
    return batches


def parse_logic_output(raw_text: str) -> dict[str, Any]:
    """Extract structured D5 JSON object `{executive_summary, endpoints, findings}` from LLM output."""
    empty: dict[str, Any] = {"executive_summary": [], "endpoints": [], "findings": []}
    text = (raw_text or "").strip()
    if not text:
        return empty

    def _coerce(obj: Any) -> dict[str, Any] | None:
        if isinstance(obj, dict):
            raw_sum = obj.get("executive_summary")
            if isinstance(raw_sum, str):
                summary_lines = [ln.strip("-*• \t") for ln in raw_sum.splitlines() if ln.strip()]
            elif isinstance(raw_sum, list):
                summary_lines = [str(x).strip() for x in raw_sum if str(x).strip()]
            else:
                summary_lines = []
            raw_eps = obj.get("endpoints")
            eps = [e for e in raw_eps if isinstance(e, dict)] if isinstance(raw_eps, list) else []
            raw_f = obj.get("findings")
            if not isinstance(raw_f, list) and isinstance(obj.get("verdicts"), list):
                raw_f = obj["verdicts"]
            findings = [f for f in raw_f if isinstance(f, dict)] if isinstance(raw_f, list) else []
            return {
                "executive_summary": summary_lines,
                "endpoints": eps,
                "findings": findings,
            }
        if isinstance(obj, list):
            return {
                "executive_summary": [],
                "endpoints": [],
                "findings": [f for f in obj if isinstance(f, dict)],
            }
        return None

    m = LOGIC_JSON_BLOCK_RE.search(text)
    candidate_json = m.group(1).strip() if m else text
    try:
        coerced = _coerce(json.loads(candidate_json))
        if coerced is not None:
            return coerced
    except json.JSONDecodeError:
        pass

    lo, hi = text.find("{"), text.rfind("}")
    if lo != -1 and hi > lo:
        try:
            coerced = _coerce(json.loads(text[lo : hi + 1]))
            if coerced is not None:
                return coerced
        except json.JSONDecodeError:
            pass
    return empty


def compute_logic_fingerprint(
    verdict_obj: dict[str, Any],
    endpoint: dict[str, Any] | None = None,
) -> str:
    """Stable line-independent fingerprint per ADR-013: SHA-256(logic, vuln_class, file, function, endpoint_id|scope)."""
    vuln_class = str(verdict_obj.get("vuln_class") or "other").strip().lower()
    sink_file = ""
    for st in verdict_obj.get("trace") or []:
        if isinstance(st, dict) and str(st.get("role") or "").lower() == "sink" and st.get("file"):
            sink_file = str(st["file"])
            break
    if not sink_file:
        for st in verdict_obj.get("trace") or []:
            if isinstance(st, dict) and st.get("file"):
                sink_file = str(st["file"])
                break
    file_path = sink_file or str((endpoint or {}).get("file") or "global-config")
    fn_token = str((endpoint or {}).get("handler") or verdict_obj.get("ref") or "global-config").strip()
    anchor = (
        str(verdict_obj.get("matched_endpoint_id") or "")
        or str((endpoint or {}).get("endpoint_id") or "")
        or str(verdict_obj.get("ref") or "global-config")
    )
    raw = f"logic|{vuln_class}|{file_path}|{fn_token}|{anchor}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _normalize_endpoint_checks(raw_checks: Any) -> dict[str, dict[str, Any]]:
    checks_in = raw_checks if isinstance(raw_checks, dict) else {}
    out: dict[str, dict[str, Any]] = {}
    for chk in LOGIC_CHECKS:
        val = checks_in.get(chk)
        if isinstance(val, dict):
            st = str(val.get("status") or "NON_DÉTERMINÉ").strip().upper()
            if st not in ("OK", "KO", "NON_DÉTERMINÉ"):
                st = "NON_DÉTERMINÉ"
            entry: dict[str, Any] = {"status": st}
            if val.get("note"):
                entry["note"] = str(val["note"]).strip()
            if val.get("reason"):
                entry["reason"] = str(val["reason"]).strip()
            out[chk] = entry
        elif isinstance(val, str) and val.strip():
            st = val.strip().upper()
            out[chk] = {"status": st if st in ("OK", "KO", "NON_DÉTERMINÉ") else "NON_DÉTERMINÉ"}
        else:
            out[chk] = {"status": "NON_DÉTERMINÉ", "reason": "non renseigné par le lot"}
    return out


def _select_global_config_files(
    surface_data: dict[str, Any],
    current_hashes: dict[str, str],
) -> list[str]:
    """Identify key global security/config files for the single transverse pass and cache tracking."""
    chosen: list[str] = []
    seen: set[str] = set()

    def _add(fp: str) -> None:
        if fp and fp in current_hashes and fp not in seen:
            seen.add(fp)
            chosen.append(fp)

    # 1. Known entry/config filenames at repo root or shallow paths
    for fp in sorted(current_hashes.keys()):
        parts = fp.split("/")
        if len(parts) <= 3 and parts[-1].lower() in GLOBAL_CONFIG_FILENAMES:
            _add(fp)
        if len(chosen) >= 12:
            break

    # 2. Core security files referenced in surface.json
    for key in ("endpoints", "entrypoints_other"):
        for item in surface_data.get(key) or []:
            fp = str(item.get("file") or "").strip()
            if fp and is_core_security_path(fp):
                _add(fp)
            if len(chosen) >= 16:
                break

    # 3. Fallback: first few surface files so cache always has a hash anchor
    if not chosen:
        for ep in (surface_data.get("endpoints") or [])[:5]:
            _add(str(ep.get("file") or "").strip())

    return chosen[:16]


def _build_endpoint_batch_prompt(
    batch: list[dict[str, Any]],
    surface_data: dict[str, Any],
    skill_text: str,
) -> str:
    batch_files = {str(ep.get("file") or "") for ep in batch if ep.get("file")}
    related_sinks = [
        sk for sk in (surface_data.get("sinks") or []) if str(sk.get("file") or "") in batch_files
    ][:30]
    payload = {
        "mode": "endpoints",
        "frameworks": surface_data.get("frameworks_detected") or surface_data.get("frameworks") or [],
        "endpoints": batch,
        "related_sinks": related_sinks,
    }
    return (
        f"{skill_text.strip()}\n\n"
        "--- LOT D'ENDPOINTS À AUDITER (D5) ---\n\n"
        f"```json\n{json.dumps(payload, indent=2, ensure_ascii=False)}\n```\n"
    )


def _build_global_config_prompt(
    surface_data: dict[str, Any],
    config_files: list[str],
    skill_text: str,
) -> str:
    payload = {
        "mode": "global-config",
        "frameworks": surface_data.get("frameworks_detected") or surface_data.get("frameworks") or [],
        "languages": surface_data.get("languages") or [],
        "config_files": config_files,
        "endpoints_count": len(surface_data.get("endpoints") or []),
        "auth_summary": {
            "present": sum(1 for e in (surface_data.get("endpoints") or []) if e.get("auth") == "present"),
            "absent": sum(1 for e in (surface_data.get("endpoints") or []) if e.get("auth") == "absent"),
            "unknown": sum(1 for e in (surface_data.get("endpoints") or []) if e.get("auth") not in ("present", "absent")),
        },
    }
    return (
        f"{skill_text.strip()}\n\n"
        "--- PASSE TRANSVERSE CONFIGURATION GLOBALE (mode: global-config) ---\n\n"
        f"```json\n{json.dumps(payload, indent=2, ensure_ascii=False)}\n```\n"
    )


def _extract_primary_location(
    verdict: dict[str, Any],
    endpoint: dict[str, Any] | None = None,
) -> tuple[str, int | None]:
    """Return (file, line) preferring the validated sink step so D0/benchmark matches the vulnerable code."""
    for st in verdict.get("trace") or []:
        if isinstance(st, dict) and str(st.get("role") or "").lower() == "sink" and st.get("file"):
            return str(st["file"]), int(st["line"]) if isinstance(st.get("line"), int) else None
    for st in verdict.get("trace") or []:
        if isinstance(st, dict) and st.get("file"):
            return str(st["file"]), int(st["line"]) if isinstance(st.get("line"), int) else None
    if endpoint:
        return str(endpoint.get("file") or "N/A"), (
            int(endpoint["line"]) if isinstance(endpoint.get("line"), int) else None
        )
    return "N/A", None


def _render_concise_logic_markdown(
    *,
    run_id: int | None,
    compact_hash: str,
    executive_summary: list[str],
    total_endpoints: int,
    reviewed_count: int,
    skipped_list: list[dict[str, str]],
    global_status: str,
    findings: list[dict[str, Any]],
) -> str:
    """Render concise LOGIC_AUDIT.md with a hard cap of 10 executive summary lines (ADR-013 / A3)."""
    run_tag = str(run_id) if run_id is not None else "0"
    lines: list[str] = [
        f"<!-- sec-audit: run_id={run_tag} compact_sha256={compact_hash} phase=logic -->",
        "# Revue de logique métier guidée par l'inventaire (D5)",
        "",
        "## Synthèse exécutive",
    ]
    capped_summary = [ln.strip() for ln in executive_summary if ln.strip()][:MAX_EXECUTIVE_SUMMARY_LINES]
    if not capped_summary:
        confirmed_n = sum(1 for f in findings if f.get("verdict") == "CONFIRMED")
        uncertain_n = sum(1 for f in findings if f.get("verdict") == "UNCERTAIN")
        capped_summary = [
            f"{reviewed_count}/{total_endpoints} endpoints revus ({len(skipped_list)} ignoré(s)) ; "
            f"{confirmed_n} faille(s) logique(s) confirmée(s), {uncertain_n} à confirmer."
        ]
    for bullet in capped_summary:
        clean_b = bullet.lstrip("-*• ").strip()
        lines.append(f"- {clean_b}")

    lines.extend(
        [
            "",
            "## Couverture D5",
            f"- Endpoints revus : **{reviewed_count}/{total_endpoints}** | Ignorés : **{len(skipped_list)}** | Passe `global-config` : **{global_status}**",
            "",
        ]
    )

    display_findings = [f for f in findings if f.get("verdict") in ("CONFIRMED", "UNCERTAIN")]
    lines.append("## Constats structurés")
    if not display_findings:
        lines.append("Aucun constat logique `CONFIRMED` ou `UNCERTAIN` sur le périmètre revu.")
    else:
        lines.append("| Verdict | Sévérité | Classe | Localisation | Contrôle manquant |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in display_findings:
            loc = f"`{f.get('file', 'N/A')}:{f.get('line') or '?'}`"
            sev = str(f.get("contextual_severity") or f.get("base_severity") or "MEDIUM")
            vcls = str(f.get("vuln_class") or "other")
            ctrl = str(f.get("missing_control") or f.get("downgrade_reason") or "").replace("|", "\\|")[:140]
            lines.append(f"| `{f.get('verdict')}` | **{sev}** | `{vcls}` | {loc} | {ctrl} |")

    lines.append("")
    return "\n".join(lines)


def run_guided_logic_audit(
    *,
    target_repo: Path,
    out_dir: Path,
    db_path: Path,
    skills_dir: Path,
    provider: str | None = None,
    llm_cmd: str | None = None,
    model: str | None = None,
    effort: str | None = None,
    batch_size: int = DEFAULT_LOGIC_BATCH_SIZE,
    llm_jobs: int = DEFAULT_LLM_JOBS,
    batch_timeout: str = "5m",
    time_budget_s: float | None = None,
    respect_gitignore: bool = True,
    force_full: bool = False,
) -> dict[str, Any]:
    """Run D5 inventory-guided business logic review over `surface.json`."""
    surface_path = out_dir / "surface.json"
    if not surface_path.is_file():
        return {
            "endpoints_total": 0,
            "endpoints_reviewed": 0,
            "endpoints_skipped": 0,
            "confirmed": 0,
            "uncertain": 0,
            "cached": 0,
            "batches": 0,
            "failed_batches": 0,
        }

    surface_data = json.loads(surface_path.read_text(encoding="utf-8"))
    endpoints: list[dict[str, Any]] = list(surface_data.get("endpoints") or [])
    if not endpoints:
        return {
            "endpoints_total": 0,
            "endpoints_reviewed": 0,
            "endpoints_skipped": 0,
            "confirmed": 0,
            "uncertain": 0,
            "cached": 0,
            "batches": 0,
            "failed_batches": 0,
        }

    skill_path = skills_dir / "02-business-logic.md"
    skill_text = (
        skill_path.read_text(encoding="utf-8")
        if skill_path.is_file()
        else "Audite la logique métier des endpoints fournis et retourne un JSON sec-audit-logic."
    )

    current_hashes = scan_file_hashes(target_repo, respect_gitignore=respect_gitignore)
    ep_by_id = {str(ep["endpoint_id"]): ep for ep in endpoints if ep.get("endpoint_id")}

    # 1. Check SQLite differential cache per endpoint (unless --full)
    endpoint_reviews: dict[str, dict[str, Any]] = {}
    findings_by_fp: dict[str, dict[str, Any]] = {}
    summary_lines: list[str] = []
    uncached_endpoints: list[dict[str, Any]] = []
    cached_count = 0

    for ep in prioritize_endpoints(endpoints):
        ep_id = str(ep.get("endpoint_id") or "")
        if not ep_id:
            continue
        ckey = make_verify_cache_key(f"logic:{ep_id}", provider=provider, model=model, skill_text=skill_text)
        cached = None if force_full else lookup_verify_cache(db_path, ckey, current_hashes)
        if isinstance(cached, dict) and isinstance(cached.get("endpoint"), dict):
            endpoint_reviews[ep_id] = cached["endpoint"]
            for f in cached.get("findings") or []:
                if isinstance(f, dict) and f.get("fingerprint"):
                    findings_by_fp[str(f["fingerprint"])] = f
            for ln in cached.get("summary_lines") or []:
                if isinstance(ln, str) and ln.strip():
                    summary_lines.append(ln.strip())
            cached_count += 1
        else:
            uncached_endpoints.append(ep)

    # 2. Execute uncached endpoint batches in priority order with bounded parallelism and optional time budget
    batches = group_endpoints_into_batches(uncached_endpoints, batch_size=batch_size)
    t_start = time.monotonic()
    deadline = (t_start + float(time_budget_s)) if (time_budget_s is not None and time_budget_s > 0) else None

    failed_batches = 0
    executed_batches = 0
    total_cost = 0.0
    has_cost = False
    skipped_by_id: dict[str, str] = {}

    def _run_endpoint_batch(
        batch_items: list[dict[str, Any]],
        llm_cwd: Path,
    ) -> tuple[dict[str, Any] | None, float | None, str | None]:
        if deadline is not None and time.monotonic() >= deadline:
            return None, None, "time_budget"
        prompt = _build_endpoint_batch_prompt(batch_items, surface_data, skill_text)
        last_err: str | None = None
        cost_acc: float | None = None
        for _attempt in range(2):  # Initial attempt + 1 automatic retry
            if deadline is not None and time.monotonic() >= deadline:
                return None, cost_acc, "time_budget"
            text, _dur, cost, err = _invoke_verify_batch_once(
                prompt=prompt,
                target_repo=llm_cwd,
                out_dir=out_dir,
                provider=provider,
                llm_cmd=llm_cmd,
                model=model,
                effort=effort,
                timeout_str=batch_timeout,
            )
            if cost is not None:
                cost_acc = (cost_acc or 0.0) + cost
            if err is None:
                parsed = parse_logic_output(text)
                if parsed["endpoints"] or parsed["findings"] or parsed["executive_summary"]:
                    return parsed, cost_acc, None
                last_err = "sortie JSON sec-audit-logic vide ou illisible"
            else:
                last_err = err
        return None, cost_acc, last_err

    db_lock = threading.Lock()
    global_config_files = _select_global_config_files(surface_data, current_hashes)
    global_ckey = make_verify_cache_key("logic:global-config", provider=provider, model=model, skill_text=skill_text)
    cached_global = None if force_full else lookup_verify_cache(db_path, global_ckey, current_hashes)
    need_global_call = not (isinstance(cached_global, dict) and cached_global.get("status") == "reviewed")

    with sanitized_llm_workspace(target_repo, out_dir=out_dir, respect_gitignore=respect_gitignore) as llm_cwd:
        if batches:
            workers = max(1, min(int(llm_jobs), len(batches)))
            next_idx = 0
            in_flight: dict[concurrent.futures.Future[tuple[dict[str, Any] | None, float | None, str | None]], list[dict[str, Any]]] = {}

            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                while next_idx < len(batches) or in_flight:
                    while next_idx < len(batches) and len(in_flight) < workers:
                        if deadline is not None and time.monotonic() >= deadline:
                            for remaining_batch in batches[next_idx:]:
                                for ep in remaining_batch:
                                    skipped_by_id[str(ep["endpoint_id"])] = "time_budget"
                            next_idx = len(batches)
                            break
                        b = batches[next_idx]
                        next_idx += 1
                        executed_batches += 1
                        in_flight[pool.submit(_run_endpoint_batch, b, llm_cwd)] = b

                    if not in_flight:
                        break

                    done, _pending = concurrent.futures.wait(
                        in_flight.keys(),
                        return_when=concurrent.futures.FIRST_COMPLETED,
                    )
                    for fut in done:
                        batch_items = in_flight.pop(fut)
                        try:
                            parsed, b_cost, b_err = fut.result()
                        except Exception as exc:
                            parsed, b_cost, b_err = None, None, str(exc)

                        if b_cost is not None:
                            total_cost += b_cost
                            has_cost = True

                        if b_err is not None or parsed is None:
                            if b_err == "time_budget":
                                reason = "time_budget"
                            elif b_err and "timeout" in b_err.lower():
                                reason = "timeout"
                                failed_batches += 1
                            else:
                                reason = "batch_failed"
                                failed_batches += 1
                            for ep in batch_items:
                                skipped_by_id[str(ep["endpoint_id"])] = reason
                            if reason != "time_budget":
                                print(
                                    f"[WARN][logic] Lot de {len(batch_items)} endpoint(s) en échec ({reason}) : {b_err}",
                                    file=sys.stderr,
                                )
                            continue

                        batch_sum_lines = [ln for ln in parsed.get("executive_summary") or [] if ln]
                        summary_lines.extend(batch_sum_lines)

                        ep_findings_map: dict[str, list[dict[str, Any]]] = {
                            str(ep["endpoint_id"]): [] for ep in batch_items if ep.get("endpoint_id")
                        }
                        batch_ep_ids = set(ep_findings_map.keys())
                        for raw_f in parsed.get("findings") or []:
                            ref_id = str(raw_f.get("ref") or "").strip()
                            ep_obj = ep_by_id.get(ref_id)
                            anchor = (
                                {
                                    "candidate_id": ref_id,
                                    "file": ep_obj.get("file", ""),
                                    "line": ep_obj.get("line"),
                                }
                                if ep_obj
                                else {"candidate_id": ref_id or "logic"}
                            )
                            validated = validate_trace(
                                raw_f,
                                anchor,
                                surface_data,
                                target_repo,
                                require_candidate_sink_match=False,
                            )
                            if ep_obj is None and validated.get("matched_endpoint_id"):
                                ep_obj = ep_by_id.get(str(validated["matched_endpoint_id"]))
                            fp = compute_logic_fingerprint(validated, ep_obj)
                            loc_file, loc_line = _extract_primary_location(validated, ep_obj)
                            validated["fingerprint"] = fp
                            validated["file"] = loc_file
                            validated["line"] = loc_line
                            validated["scope"] = "endpoint"
                            findings_by_fp[fp] = validated

                            owner_ep_id = (
                                ref_id
                                if ref_id in batch_ep_ids
                                else str(validated.get("matched_endpoint_id") or "")
                            )
                            if owner_ep_id in ep_findings_map:
                                ep_findings_map[owner_ep_id].append(validated)

                        parsed_ep_by_id = {
                            str(e.get("endpoint_id") or ""): e for e in parsed.get("endpoints") or [] if e.get("endpoint_id")
                        }
                        for ep in batch_items:
                            ep_id = str(ep["endpoint_id"])
                            raw_ep = parsed_ep_by_id.get(ep_id) or {}
                            ep_status = str(raw_ep.get("status") or "reviewed").strip().lower()
                            if ep_status == "skipped":
                                skipped_by_id[ep_id] = str(raw_ep.get("reason") or "skipped_by_llm")
                                continue

                            ep_record = {
                                "endpoint_id": ep_id,
                                "method": ep.get("method"),
                                "path": ep.get("path"),
                                "file": ep.get("file"),
                                "line": ep.get("line"),
                                "auth": ep.get("auth"),
                                "status": "reviewed",
                                "checks": _normalize_endpoint_checks(raw_ep.get("checks")),
                            }
                            endpoint_reviews[ep_id] = ep_record

                            ep_findings = ep_findings_map.get(ep_id) or []
                            synthetic_trace = [
                                st for f in ep_findings for st in (f.get("trace") or []) if isinstance(st, dict)
                            ]
                            cache_payload = {
                                "endpoint": ep_record,
                                "findings": ep_findings,
                                "summary_lines": batch_sum_lines[:3],
                                "trace": synthetic_trace,
                            }
                            ckey = make_verify_cache_key(f"logic:{ep_id}", provider=provider, model=model, skill_text=skill_text)
                            with db_lock:
                                save_verify_cache(
                                    db_path,
                                    ckey,
                                    cache_payload,
                                    str(ep.get("file") or ""),
                                    current_hashes,
                                )

        # 3. Single short transverse pass on global security configuration (`global-config`)
        global_status = "skipped"
        global_findings: list[dict[str, Any]] = []

        if not need_global_call and isinstance(cached_global, dict):
            global_status = "cached"
            for f in cached_global.get("findings") or []:
                if isinstance(f, dict) and f.get("fingerprint"):
                    findings_by_fp[str(f["fingerprint"])] = f
                    global_findings.append(f)
            for ln in cached_global.get("summary_lines") or []:
                if isinstance(ln, str) and ln.strip():
                    summary_lines.append(ln.strip())
        elif deadline is not None and time.monotonic() >= deadline:
            global_status = "time_budget"
        else:
            executed_batches += 1
            g_prompt = _build_global_config_prompt(surface_data, global_config_files, skill_text)
            g_parsed: dict[str, Any] | None = None
            g_err: str | None = None
            for _attempt in range(2):
                text, _dur, cost, err = _invoke_verify_batch_once(
                    prompt=g_prompt,
                    target_repo=llm_cwd,
                    out_dir=out_dir,
                    provider=provider,
                    llm_cmd=llm_cmd,
                    model=model,
                    effort=effort,
                    timeout_str=batch_timeout,
                )
                if cost is not None:
                    total_cost += cost
                    has_cost = True
                if err is None:
                    g_parsed = parse_logic_output(text)
                    g_err = None
                    break
                g_err = err

            if g_err is not None or g_parsed is None:
                failed_batches += 1
                global_status = "timeout" if (g_err and "timeout" in g_err.lower()) else "failed"
                print(f"[WARN][logic] Passe transverse global-config en échec ({global_status}) : {g_err}", file=sys.stderr)
            else:
                global_status = "reviewed"
                g_sum = [ln for ln in g_parsed.get("executive_summary") or [] if ln]
                summary_lines.extend(g_sum)
                for raw_f in g_parsed.get("findings") or []:
                    validated = validate_trace(
                        raw_f,
                        {"candidate_id": "global-config", "file": global_config_files[0] if global_config_files else ""},
                        surface_data,
                        target_repo,
                        require_candidate_sink_match=False,
                    )
                    fp = compute_logic_fingerprint(validated, None)
                    loc_file, loc_line = _extract_primary_location(validated, None)
                    validated["fingerprint"] = fp
                    validated["file"] = loc_file
                    validated["line"] = loc_line
                    validated["scope"] = "global-config"
                    findings_by_fp[fp] = validated
                    global_findings.append(validated)

                anchor_trace = [{"file": fp} for fp in global_config_files] + [
                    st for f in global_findings for st in (f.get("trace") or []) if isinstance(st, dict)
                ]
                anchor_file = global_config_files[0] if global_config_files else ""
                save_verify_cache(
                    db_path,
                    global_ckey,
                    {
                        "status": "reviewed",
                        "findings": global_findings,
                        "summary_lines": g_sum[:2],
                        "trace": anchor_trace,
                    },
                    anchor_file,
                    current_hashes,
                )

    total_dur = round(time.monotonic() - t_start, 2)

    # 4. Deterministic ordering & executive summary capping (<= 10 lines)
    all_findings = sorted(
        findings_by_fp.values(),
        key=lambda f: (
            str(f.get("file") or ""),
            int(f.get("line") or 0),
            str(f.get("vuln_class") or ""),
            str(f.get("fingerprint") or ""),
        ),
    )
    dedup_summary = list(dict.fromkeys(ln.strip() for ln in summary_lines if ln.strip()))[:MAX_EXECUTIVE_SUMMARY_LINES]

    reviewed_list = [endpoint_reviews[ep["endpoint_id"]] for ep in prioritize_endpoints(endpoints) if ep["endpoint_id"] in endpoint_reviews]
    skipped_list = [
        {"endpoint_id": ep["endpoint_id"], "reason": skipped_by_id[ep["endpoint_id"]]}
        for ep in prioritize_endpoints(endpoints)
        if ep["endpoint_id"] in skipped_by_id and ep["endpoint_id"] not in endpoint_reviews
    ]

    confirmed_cnt = sum(1 for f in all_findings if f.get("verdict") == "CONFIRMED")
    uncertain_cnt = sum(1 for f in all_findings if f.get("verdict") == "UNCERTAIN")
    refuted_cnt = sum(1 for f in all_findings if f.get("verdict") == "REFUTED")

    # 5. Persist logic-audit.json
    logic_doc = {
        "schema_version": "1.0",
        "generated_at": _utc_now(),
        "summary": {
            "endpoints_total": len(endpoints),
            "endpoints_reviewed": len(reviewed_list),
            "endpoints_skipped": len(skipped_list),
            "cached": cached_count,
            "global_config_status": global_status,
            "confirmed": confirmed_cnt,
            "uncertain": uncertain_cnt,
            "refuted": refuted_cnt,
            "batches": executed_batches,
            "failed_batches": failed_batches,
            "duration_s": total_dur,
            "cost_usd": round(total_cost, 6) if has_cost else None,
        },
        "executive_summary": dedup_summary,
        "endpoints": reviewed_list,
        "skipped_endpoints": skipped_list,
        "global_config": {
            "status": global_status,
            "config_files": global_config_files,
            "findings_count": len(global_findings),
        },
        "findings": all_findings,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "logic-audit.json").write_text(
        json.dumps(logic_doc, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # 6. Update coverage.json
    coverage_path = out_dir / "coverage.json"
    coverage = (
        json.loads(coverage_path.read_text(encoding="utf-8"))
        if coverage_path.is_file()
        else {
            "schema_version": "1.0",
            "endpoints": {"total": 0, "reviewed": 0, "skipped": []},
            "candidates": {},
            "languages_without_rules": [],
            "files_in_error": {},
            "excluded_paths": [],
            "llm": {},
        }
    )
    coverage["endpoints"] = {
        "total": len(endpoints),
        "reviewed": len(reviewed_list),
        "skipped": skipped_list,
    }
    llm_cov = coverage.setdefault("llm", {})
    llm_cov["batches"] = int(llm_cov.get("batches") or 0) + executed_batches
    llm_cov["failed_batches"] = int(llm_cov.get("failed_batches") or 0) + failed_batches
    llm_cov["duration_s"] = round(float(llm_cov.get("duration_s") or 0.0) + total_dur, 2)
    if has_cost:
        llm_cov["cost_usd"] = round(float(llm_cov.get("cost_usd") or 0.0) + total_cost, 6)
    coverage_path.write_text(json.dumps(coverage, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # 7. Merge CONFIRMED and UNCERTAIN logic findings into findings-compact.json
    compact_path = out_dir / "findings-compact.json"
    if compact_path.is_file():
        compact = json.loads(compact_path.read_text(encoding="utf-8"))
        findings = list(compact.get("findings") or [])
        existing_fps = {str(f.get("fingerprint") or "") for f in findings if f.get("fingerprint")}
        next_idx = len(findings) + 1

        for f in all_findings:
            if f.get("verdict") not in ("CONFIRMED", "UNCERTAIN"):
                continue
            fp = str(f.get("fingerprint") or "")
            if fp and fp in existing_fps:
                continue
            sev = str(f.get("contextual_severity") or f.get("base_severity") or "MEDIUM")
            note_extra = f" ({f['downgrade_reason']})" if f.get("downgrade_reason") else ""
            msg = str(f.get("missing_control") or f.get("vuln_class") or "Constat logique")
            findings.append(
                {
                    "id": f"F-{next_idx:03d}",
                    "fingerprint": fp,
                    "scanner": "llm-logic",
                    "category": "logic",
                    "severity": sev,
                    "rule_id": f"logic.{f.get('vuln_class') or 'other'}",
                    "file": str(f.get("file") or "N/A"),
                    "line": f.get("line"),
                    "end_line": f.get("line"),
                    "message": f"[{f['verdict']}] {msg}{note_extra}",
                    "cwe": list(f.get("cwe") or []),
                    "help_uri": "",
                    "snippet": "",
                    "verdict": f["verdict"],
                    "vuln_class": f.get("vuln_class"),
                    "trace": f.get("trace") or [],
                    "preconditions": f.get("preconditions") or "",
                    "missing_control": f.get("missing_control") or "",
                    "remediation": f.get("remediation") or "",
                    "uninventoried_entry": bool(f.get("uninventoried_entry")),
                    "matched_endpoint_id": f.get("matched_endpoint_id"),
                }
            )
            if fp:
                existing_fps.add(fp)
            next_idx += 1

        compact["findings"] = findings
        summary = compact.setdefault("summary", {})
        summary["total_findings"] = len(findings)
        by_sev = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
        by_cat: dict[str, int] = {}
        by_sc: dict[str, int] = {}
        for item in findings:
            by_sev[item["severity"]] = by_sev.get(item["severity"], 0) + 1
            by_cat[item["category"]] = by_cat.get(item["category"], 0) + 1
            by_sc[item["scanner"]] = by_sc.get(item["scanner"], 0) + 1
        summary["by_severity"] = by_sev
        summary["by_category"] = by_cat
        summary["by_scanner"] = by_sc
        compact_path.write_text(json.dumps(compact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # 8. Write concise LOGIC_AUDIT.md (with run_id header and <= 10-line executive summary)
    run_id, compact_hash = _read_current_run_meta(out_dir)
    md_content = _render_concise_logic_markdown(
        run_id=run_id,
        compact_hash=compact_hash,
        executive_summary=dedup_summary,
        total_endpoints=len(endpoints),
        reviewed_count=len(reviewed_list),
        skipped_list=skipped_list,
        global_status=global_status,
        findings=all_findings,
    )
    (out_dir / "LOGIC_AUDIT.md").write_text(md_content, encoding="utf-8")

    # 9. Record Phase 3 metrics in llm-metrics.json
    save_phase_metrics(
        out_dir,
        "logic",
        {
            "status": "SUCCESS" if failed_batches == 0 else "PARTIAL",
            "provider": provider or ("custom" if llm_cmd else "auto"),
            "model": model,
            "effort": effort,
            "conversation_id": None,
            "duration_seconds": total_dur,
            "steps_count": executed_batches,
            "usage": {k: 0 for k in USAGE_KEYS},
            "cost_usd": round(total_cost, 6) if has_cost else None,
            "output_file": "LOGIC_AUDIT.md",
        },
    )

    print(
        f"[logic] {len(reviewed_list)}/{len(endpoints)} endpoints revus "
        f"(ignorés={len(skipped_list)}, cache={cached_count}, global={global_status}, "
        f"CONFIRMED={confirmed_cnt}, UNCERTAIN={uncertain_cnt}, lots_échoués={failed_batches}, durée={total_dur}s)"
    )
    return logic_doc["summary"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inventory-guided business logic review (D5)")
    parser.add_argument("--target-repo", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--skills-dir", type=Path, required=True)
    parser.add_argument("--provider", type=str, default=None)
    parser.add_argument("--llm-cmd", type=str, default=None)
    parser.add_argument("--model", type=str, default=None)
    parser.add_argument("--effort", type=str, default=None)
    parser.add_argument("--batch-size", type=int, default=DEFAULT_LOGIC_BATCH_SIZE)
    parser.add_argument("--llm-jobs", type=int, default=DEFAULT_LLM_JOBS)
    parser.add_argument("--batch-timeout", type=str, default="5m")
    parser.add_argument("--time-budget-s", type=float, default=None)
    parser.add_argument("--no-gitignore", action="store_true")
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args(argv)

    run_guided_logic_audit(
        target_repo=args.target_repo,
        out_dir=args.out_dir,
        db_path=args.db,
        skills_dir=args.skills_dir,
        provider=args.provider,
        llm_cmd=args.llm_cmd,
        model=args.model,
        effort=args.effort,
        batch_size=args.batch_size,
        llm_jobs=args.llm_jobs,
        batch_timeout=args.batch_timeout,
        time_budget_s=args.time_budget_s,
        respect_gitignore=not args.no_gitignore,
        force_full=args.full,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
