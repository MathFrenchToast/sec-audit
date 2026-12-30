#!/usr/bin/env python3
"""Detection benchmark runner for sec-audit (D0, pure Python stdlib).

Clones pinned targets read-only into a temporary/cache directory (NEVER executes target code),
runs sec-audit in --phase1-only or --full mode, scores against bench/ground_truth/, and
appends structured results to bench/RESULTS.md.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
sys.path.insert(0, str(BENCH_DIR))
import score  # noqa: E402


def _git_head_short() -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return "unknown"


def clone_pinned_target(repo_url: str, commit: str, dst: Path) -> Path:
    """Shallow-clone a target repository at an exact pinned commit SHA (never executed)."""
    if (dst / ".git").is_dir():
        try:
            head = subprocess.check_output(
                ["git", "-C", str(dst), "rev-parse", "HEAD"],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            if head == commit:
                return dst
        except Exception:
            pass
        shutil.rmtree(dst, ignore_errors=True)

    dst.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(dst), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(dst), "remote", "add", "origin", repo_url], check=True)
    subprocess.run(["git", "-C", str(dst), "fetch", "--depth", "1", "origin", commit], check=True)
    subprocess.run(["git", "-C", str(dst), "checkout", "-q", "--detach", "FETCH_HEAD"], check=True)
    return dst


def run_sec_audit_on_target(
    target_dir: Path,
    out_dir: Path,
    *,
    mode: str,
    llm_provider: str | None = None,
    llm_model: str | None = None,
    llm_timeout: str = "15m",
    time_budget: str | None = None,
    offline: bool = True,
) -> dict[str, Any]:
    """Invoke bin/sec-audit against target_dir with output isolated in out_dir."""
    sec_audit_bin = REPO_ROOT / "bin" / "sec-audit"
    cmd = [str(sec_audit_bin), "--out", str(out_dir), "--allow-scanner-failure"]
    if offline:
        cmd.append("--offline")
    if mode == "full" and llm_provider:
        cmd.extend(["--llm", llm_provider, "--llm-timeout", llm_timeout])
        if llm_model:
            cmd.extend(["--llm-model", llm_model])
        if time_budget:
            cmd.extend(["--time-budget", time_budget])
    cmd.append(str(target_dir))

    t0 = time.monotonic()
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    elapsed = round(time.monotonic() - t0, 1)

    def _read_json(path: Path) -> dict[str, Any]:
        if not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    manifest = _read_json(out_dir / "scan-manifest.json")
    llm_metrics = _read_json(out_dir / "llm-metrics.json")
    verify_doc = _read_json(out_dir / "verified-candidates.json")
    logic_doc = _read_json(out_dir / "logic-audit.json")

    inv_dur = float((manifest.get("inventory") or {}).get("duration_s") or 0.0)
    scanners_dur = sum(
        float((s or {}).get("duration_s") or 0.0)
        for s in (manifest.get("scanners") or {}).values()
        if isinstance(s, dict)
    )
    verify_sum = verify_doc.get("summary") or {}
    logic_sum = logic_doc.get("summary") or {}
    phases_meta = llm_metrics.get("phases") or {}
    triage_dur = float(((phases_meta.get("triage") or {}).get("duration_seconds")) or 0.0)
    logic_dur = float(logic_sum.get("duration_s") or ((phases_meta.get("logic") or {}).get("duration_seconds")) or 0.0)
    verify_dur = float(verify_sum.get("duration_s") or 0.0)

    return {
        "exit_code": res.returncode,
        "duration_s": elapsed,
        "time_budget": time_budget,
        "manifest": manifest,
        "llm_metrics": llm_metrics,
        "phase_durations": {
            "phase1_s": round(inv_dur + scanners_dur, 1),
            "verify_s": round(verify_dur, 1),
            "triage_s": round(triage_dur, 1),
            "logic_s": round(logic_dur, 1),
        },
        "verify_summary": verify_sum,
        "logic_summary": logic_sum,
        "stderr_tail": (res.stderr or "")[-600:],
    }


def format_results_markdown(
    *,
    commit_sha: str,
    mode: str,
    rows: list[dict[str, Any]],
    note: str = "",
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"## Run {now} — commit `{commit_sha}` (`{mode}`)",
        "",
    ]
    if note:
        lines.extend([f"_{note}_", ""])

    lines.extend(
        [
            "| Cible | Rappel strict (`@CONFIRMED`, ±3) | Rappel souple | Rappel si tout vérifié | Précision (GT / Adjudiquée) | Jaccard | Findings affichés | Durée | Coût LLM | Détail strict par classe |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
        ]
    )
    tot_s_hit = 0
    tot_l_hit = 0
    tot_pot_hit = 0
    tot_exp = 0
    tot_tp = 0
    tot_code = 0
    tot_disp = 0
    tot_dur = 0.0

    for r in rows:
        sc_s = r["score_strict"]
        sc_l = r["score"]
        sc_pot = r.get("score_potential") or sc_l
        run = r["run"]
        tot_s_hit += sc_s["confirmed_matched"]
        tot_l_hit += sc_l["expected_matched"]
        tot_pot_hit += sc_pot["expected_matched"]
        tot_exp += sc_l["expected_total"]
        tot_tp += sc_l["tp_code_findings"]
        tot_code += sc_l["code_findings_total"]
        tot_disp += sc_l["displayed_total"]
        tot_dur += run["duration_s"]

        cost = (run.get("llm_metrics") or {}).get("totals", {}).get("cost_usd")
        tokens = (run.get("llm_metrics") or {}).get("totals", {}).get("total_tokens")
        if cost is not None:
            cost_str = f"${cost:.3f}"
        elif tokens:
            cost_str = f"{tokens:,} tok".replace(",", " ")
        else:
            cost_str = "0 (Phase 1)"

        adj_p = sc_l.get("adjudicated_precision")
        adj_src = sc_l.get("adjudication_source") or ""
        adj_tag = "pré-adj. agent" if "agent" in adj_src else "adj. humaine"
        prec_str = f"{sc_l['precision']*100:.1f}% ({sc_l['tp_code_findings']}/{sc_l['code_findings_total']})"
        if adj_p is not None:
            prec_str += f" / **{adj_p*100:.1f}%** ({sc_l['adjudicated_tp']}/{sc_l['adjudicated_tp']+sc_l['adjudicated_fp']}, {adj_tag})"

        jacc = r.get("jaccard")
        jacc_str = f"{jacc:.4f}" if isinstance(jacc, (int, float)) else "—"

        cls_parts = [
            f"`{c}` {v['matched']}/{v['total']}"
            for c, v in sc_s["recall_by_class"].items()
        ]
        lines.append(
            f"| `{sc_l['target']}` | **{sc_s['confirmed_matched']}/{sc_s['expected_total']}** ({sc_s['recall_confirmed']*100:.1f}%) "
            f"| {sc_l['expected_matched']}/{sc_l['expected_total']} ({sc_l['recall']*100:.1f}%) "
            f"| {sc_pot['expected_matched']}/{sc_pot['expected_total']} ({sc_pot['recall']*100:.1f}%) "
            f"| {prec_str} | {jacc_str} "
            f"| {sc_l['displayed_total']} | {run['duration_s']:.1f}s | {cost_str} | {', '.join(cls_parts)} |"
        )

    glob_s_rec = (tot_s_hit / tot_exp * 100.0) if tot_exp else 0.0
    glob_l_rec = (tot_l_hit / tot_exp * 100.0) if tot_exp else 0.0
    glob_pot_rec = (tot_pot_hit / tot_exp * 100.0) if tot_exp else 0.0
    glob_prec = (tot_tp / tot_code * 100.0) if tot_code else 0.0
    lines.append(
        f"| **TOTAL** | **{tot_s_hit}/{tot_exp}** ({glob_s_rec:.1f}%) "
        f"| {tot_l_hit}/{tot_exp} ({glob_l_rec:.1f}%) "
        f"| {tot_pot_hit}/{tot_exp} ({glob_pot_rec:.1f}%) "
        f"| **{glob_prec:.1f}%** ({tot_tp}/{tot_code}) | — | {tot_disp} | {tot_dur:.1f}s | — | — |"
    )
    lines.append("")

    # Per-target missed expectations (high signal for prioritizing D2..D6)
    lines.append("### Failles manquées (baseline)")
    lines.append("")
    for r in rows:
        sc = r["score"]
        missed = sc.get("missed") or []
        if not missed:
            lines.append(f"- **`{sc['target']}`** : aucune faille manquée.")
        else:
            items = ", ".join(f"`{m['expected_id']}` ({m['vuln_class']}, `{m['file']}`)" for m in missed)
            lines.append(f"- **`{sc['target']}`** ({len(missed)} manquées) : {items}")
    lines.append("")
    lines.append("### Santé LLM, Durées par phase & Budget (R1 / R3 / R4 / R5)")
    lines.append("")
    has_llm_cov = False
    for r in rows:
        cov = r.get("coverage") or {}
        run = r.get("run") or {}
        pdur = run.get("phase_durations") or {}
        cands = cov.get("candidates") or {}
        eps = cov.get("endpoints") or {}
        llm_info = cov.get("llm") or {}
        logic_sum = run.get("logic_summary") or {}
        if cands or llm_info or pdur:
            has_llm_cov = True
            total_b = int(llm_info.get("batches") or llm_info.get("batches_total") or 0)
            failed_b = int(llm_info.get("failed_batches") or 0)
            fail_pct = (failed_b * 100.0 / total_b) if total_b else 0.0
            gen_cands = int(cands.get("total_generated") or cands.get("total") or 0)
            unver_reasons = Counter(
                str(u.get("reason") or "unknown").split(":")[0]
                for u in (cands.get("unverified") or [])
                if isinstance(u, dict)
            )
            unver_str = (
                ", ".join(f"{k}={v}" for k, v in unver_reasons.most_common())
                if unver_reasons
                else "aucun"
            )
            ep_total = int(eps.get("total") or 0)
            ep_rev = int(eps.get("reviewed") or 0)
            ep_skip_list = list(eps.get("skipped") or [])
            ep_skip_reasons = Counter(
                str(s.get("reason") or "unknown").split(":")[0]
                for s in ep_skip_list
                if isinstance(s, dict)
            )
            ep_skip_str = (
                ", ".join(f"{k}={v}" for k, v in ep_skip_reasons.most_common())
                if ep_skip_reasons
                else "aucun"
            )
            dur_str = (
                f"Phase1={pdur.get('phase1_s', 0)}s, D4={pdur.get('verify_s', 0)}s, "
                f"Phase2={pdur.get('triage_s', 0)}s, D5={pdur.get('logic_s', 0)}s"
                + (f" (budget={run['time_budget']})" if run.get("time_budget") else "")
            )
            d5_cur = (
                f"D5 C/U/R={logic_sum.get('confirmed', 0)}/{logic_sum.get('uncertain', 0)}/{logic_sum.get('refuted', 0)}"
                if logic_sum
                else "D5=—"
            )
            lines.append(
                f"- **`{r['score']['target']}`** : durées [{dur_str}] | "
                f"D4 candidats={gen_cands} (vérifiés={cands.get('verified', 0)}, non vérifiés={cands.get('unverified_count', 0)} [{unver_str}], "
                f"C/U/R={cands.get('confirmed', 0)}/{cands.get('uncertain', 0)}/{cands.get('refuted', 0)}) | "
                f"D5 endpoints={ep_rev}/{ep_total} (non traités={len(ep_skip_list)} [{ep_skip_str}], {d5_cur}) | "
                f"lots LLM en échec={failed_b}/{total_b} ({fail_pct:.1f}%)"
            )
    if not has_llm_cov:
        lines.append("_Aucune donnée `coverage.json` disponible._")
    lines.append("")
    lines.append("### Comptes par règle (top 10 code/CI/CD — R11)")
    lines.append("")
    for r in rows:
        top_r = r.get("top_rules") or []
        if top_r:
            r_str = ", ".join(f"`{rid}`={cnt}" for rid, cnt in top_r[:10])
            lines.append(f"- **`{r['score']['target']}`** : {r_str}")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run sec-audit detection benchmark (D0)")
    mode_grp = parser.add_mutually_exclusive_group()
    mode_grp.add_argument("--phase1-only", action="store_true", help="Phase 1 déterministe uniquement (0 token)")
    mode_grp.add_argument("--full", action="store_true", help="Phase 1 + phases LLM")
    parser.add_argument("--targets", type=str, default=None, help="Noms de cibles séparés par des virgules (défaut: cibles actives)")
    parser.add_argument("--llm", type=str, default="auto", help="Provider LLM pour --full (défaut: auto)")
    parser.add_argument("--llm-model", type=str, default=None, help="Modèle LLM optionnel")
    parser.add_argument("--llm-timeout", type=str, default="15m", help="Timeout par phase LLM")
    parser.add_argument("--time-budget", type=str, default=None, help="Budget de temps global transmis à bin/sec-audit (ex: 45m)")
    parser.add_argument("--cache-dir", type=Path, default=None, help="Dossier de cache temporaire pour les clones (jamais exécutés)")
    parser.add_argument("--repeat", type=int, default=1, help="Nombre de runs identiques par cible (2 -> calcule l'indice de Jaccard)")
    parser.add_argument("--append-results", action="store_true", help="Ajoute le tableau à bench/RESULTS.md")
    parser.add_argument("--note", type=str, default="", help="Note libre ajoutée à l'entrée RESULTS.md")
    args = parser.parse_args(argv)

    mode = "full" if args.full else "phase1-only"
    targets_cfg = json.loads((BENCH_DIR / "targets.json").read_text(encoding="utf-8"))
    all_targets = targets_cfg.get("targets") or []

    if args.targets:
        wanted = {t.strip() for t in args.targets.split(",") if t.strip()}
        selected = [t for t in all_targets if t["name"] in wanted]
    else:
        selected = [t for t in all_targets if t.get("enabled_default")]

    if not selected:
        print("Erreur : aucune cible sélectionnée.", file=sys.stderr)
        return 2

    tmp_ctx = tempfile.TemporaryDirectory(prefix="sec-audit-bench-") if args.cache_dir is None else None
    work_root = Path(tmp_ctx.name) if tmp_ctx is not None else args.cache_dir
    assert work_root is not None
    work_root.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, Any]] = []
    try:
        for t in selected:
            name = t["name"]
            gt_rel = t.get("ground_truth")
            if not gt_rel:
                print(f"[bench] Cible '{name}' sans ground_truth JSON direct — ignorée.")
                continue
            gt_path = BENCH_DIR / gt_rel
            gt_data = json.loads(gt_path.read_text(encoding="utf-8"))

            adj_path = BENCH_DIR / "adjudication" / f"{name}.json"
            adj_data = json.loads(adj_path.read_text(encoding="utf-8")) if adj_path.is_file() else None

            print(f"[bench] Préparation de '{name}' @ {t['commit'][:10]}...")
            if t.get("local_path"):
                clone_dir = (BENCH_DIR / t["local_path"]).resolve()
            else:
                clone_dir = clone_pinned_target(t["repo"], t["commit"], work_root / "repos" / name)
            runs_findings: list[list[dict[str, Any]]] = []
            first_candidates: list[dict[str, Any]] = []
            first_coverage: dict[str, Any] = {}
            run_info: dict[str, Any] = {}
            repeat_n = max(1, int(args.repeat))
            for rep in range(repeat_n):
                out_dir = work_root / "outputs" / (f"{name}-{mode}" if rep == 0 else f"{name}-{mode}-r{rep+1}")
                if out_dir.exists():
                    shutil.rmtree(out_dir)
                out_dir.mkdir(parents=True, exist_ok=True)
                print(f"[bench] Exécution sec-audit ({mode}, run {rep+1}/{repeat_n}) sur '{name}'...")
                run_info = run_sec_audit_on_target(
                    clone_dir,
                    out_dir,
                    mode=mode,
                    llm_provider=args.llm if mode == "full" else None,
                    llm_model=args.llm_model,
                    llm_timeout=args.llm_timeout,
                    time_budget=args.time_budget,
                )
                compact_path = out_dir / "findings-compact.json"
                f_list = json.loads(compact_path.read_text(encoding="utf-8")).get("findings") or [] if compact_path.is_file() else []
                runs_findings.append(f_list)
                if rep == 0:
                    cand_path = out_dir / "candidates.json"
                    if cand_path.is_file():
                        cdoc = json.loads(cand_path.read_text(encoding="utf-8"))
                        first_candidates = list(cdoc.get("candidates") or []) + list(cdoc.get("trimmed_candidates") or [])
                    cov_path = out_dir / "coverage.json"
                    if cov_path.is_file():
                        first_coverage = json.loads(cov_path.read_text(encoding="utf-8"))

            findings = runs_findings[0]
            jacc = score.jaccard_stability(runs_findings[0], runs_findings[1]) if len(runs_findings) >= 2 else None
            both = score.score_both(findings, gt_data, adjudication=adj_data)
            sc_s = both["strict"]
            sc = both["lenient"]
            sc_pot = score.score_potential_with_candidates(findings, first_candidates, gt_data)
            print(
                f"[bench] {name}: strict={sc_s['confirmed_matched']}/{sc_s['expected_total']} ({sc_s['recall_confirmed']*100:.1f}%) "
                f"| souple={sc['expected_matched']}/{sc['expected_total']} ({sc['recall']*100:.1f}%) "
                f"| plafond={sc_pot['expected_matched']}/{sc_pot['expected_total']} ({sc_pot['recall']*100:.1f}%) "
                f"| précision(gt)={sc['precision']*100:.1f}% "
                + (f"| jaccard={jacc:.4f} " if jacc is not None else "")
                + f"| affichés={sc['displayed_total']} | durée={run_info['duration_s']}s"
            )
            code_rule_counts = Counter(
                str(f.get("rule_id") or "")
                for f in findings
                if str(f.get("category") or "") in ("sast", "logic", "dast")
            )
            rows.append(
                {
                    "target": t,
                    "run": run_info,
                    "score": sc,
                    "score_strict": sc_s,
                    "score_potential": sc_pot,
                    "coverage": first_coverage,
                    "jaccard": jacc,
                    "top_rules": code_rule_counts.most_common(10),
                }
            )
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    md_block = format_results_markdown(
        commit_sha=_git_head_short(),
        mode=mode,
        rows=rows,
        note=args.note,
    )
    print("\n" + md_block)

    if args.append_results:
        results_file = BENCH_DIR / "RESULTS.md"
        if not results_file.is_file():
            header = "# Historique des mesures — Banc de détection `sec-audit` (D0)\n\n"
            results_file.write_text(header + md_block, encoding="utf-8")
        else:
            existing = results_file.read_text(encoding="utf-8").rstrip() + "\n\n---\n\n"
            results_file.write_text(existing + md_block, encoding="utf-8")
        print(f"[bench] Résultats ajoutés dans {results_file}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
