"""Headless LLM CLI runner for sec-audit phases 2 (Triage) and 3 (Business Logic Audit).

Supports:
- agy      : Antigravity CLI (`agy -p ... --sandbox --output-format stream-json --settings ...`)
- claude   : Claude Code (`claude -p ... --allowedTools Read,Glob,Grep --output-format json`)
- opencode : OpenCode CLI (`opencode run ...`)
- auto     : Auto-detects the first installed provider (agy -> claude -> opencode)
- custom   : Arbitrary CLI template via --llm-cmd (reads prompt from stdin or {prompt_file})

Tracks per-phase and cumulative token/cost/duration metrics in `<out_dir>/llm-metrics.json`
and supports `--resume` (phase checkpointing + intra-phase conversation resume for agy/claude).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from sec_audit.issue_db import extract_llm_output_meta
from sec_audit.sanitize_workspace import sanitized_llm_workspace

PROVIDERS = ("agy", "claude", "opencode")
AUTO_PROVIDERS = ("agy", "claude")  # P0-4: opencode is never auto-selected (no verified read-only sandbox)
DURATION_RE = re.compile(r"^(\d+)(s|m|h)?$", re.IGNORECASE)
USAGE_KEYS = ("input_tokens", "output_tokens", "thinking_tokens", "cache_read_tokens", "total_tokens")

AGY_ALLOWED_COMMANDS = (
    "command(rg)",
    "command(grep)",
    "command(ls)",
    "command(wc)",
    "command(git ls-files)",
)

AGY_DENIED_RULES = (
    "write_file(*)",
    "read_url(*)",
    "execute_url(*)",
    "download_url(*)",
    # Deny direct reads of common secret / credential files (P0-4)
    "read_file(.env)",
    "read_file(.env.*)",
    "read_file(**/.env)",
    "read_file(**/.env.*)",
    "read_file(**/*.pem)",
    "read_file(**/*.key)",
    "read_file(**/id_rsa*)",
    "read_file(**/*.tfstate*)",
    "read_file(**/.npmrc)",
    "read_file(**/.pypirc)",
    "read_file(**/.netrc)",
    # L1-1: deny raw file readers & find (use read_file / rg --files / git ls-files instead)
    "command(cat)",
    "command(head)",
    "command(tail)",
    "command(find)",
    # L1-1 / R6: full-line RE2-compatible regex denies (no \b before '-', blocks flags, unrestricted rg & secret file args)
    "command(git log)",
    "command(git show)",
    "command(regex:.*(?:^|\\s)-(?:delete|exec|execdir|ok|okdir|fprint|fprint0|fprintf|fls)(?:\\s|$|=).*)",
    "command(regex:.*(?:^|\\s)(?:--pre(?:-glob)?|--unrestricted|--no-ignore|-u+)(?:\\s|$|=).*)",
    "command(regex:.*(?:^|\\s)git\\s+.*(?:-c(?:\\s|$)|--config-env(?:\\s|$|=)|--output(?:\\s|$|=)|--ext-diff(?:\\s|$)|--textconv(?:\\s|$)).*)",
    "command(regex:.*[><].*)",
    "command(regex:.*\\$\\(.*)",
    "command(regex:.*`.*)",
    "command(regex:(?i).*(?:^|[\\s/'\"=])(?:\\.env(?:\\.[^\\s/'\"=]*)?|[^\\s/'\"]+\\.(?:pem|key|tfstate(?:\\.[^\\s/'\"=]*)?)|id_rsa[^\\s/'\"=]*|\\.npmrc|\\.pypirc|\\.netrc)(?:$|[\\s'\"=:,]).*)",
    # Defense-in-depth command denies
    "command(rm)",
    "command(mv)",
    "command(cp)",
    "command(chmod)",
    "command(chown)",
    "command(sudo)",
    "command(su)",
    "command(curl)",
    "command(wget)",
    "command(git push)",
    "command(git commit)",
    "command(git reset)",
    "command(git checkout)",
    "command(git clean)",
    "command(git rebase)",
    "command(npm install)",
    "command(pip install)",
    "command(docker)",
    "command(dd)",
    "command(mkfs)",
    "command(tee)",
    "command(truncate)",
)

CLAUDE_SECRET_DENY_RULES = (
    "Read(./.env*)",
    "Read(**/.env*)",
    "Read(**/*.pem)",
    "Read(**/*.key)",
    "Read(**/id_rsa*)",
    "Read(**/*.tfstate*)",
    "Read(**/.npmrc)",
    "Read(**/.pypirc)",
    "Read(**/.netrc)",
)

OPENCODE_BEST_EFFORT_CONFIG = json.dumps(
    {
        "permission": {
            "bash": {"*": "deny"},
            "edit": "deny",
            "webfetch": "deny",
        },
        "permissions": [
            {"action": "shell", "resource": "*", "effect": "deny"},
            {"action": "edit", "resource": "*", "effect": "deny"},
            {"action": "webfetch", "resource": "*", "effect": "deny"},
        ],
    },
    separators=(",", ":"),
)

RESUME_CONTINUATION_PROMPT = (
    "La session précédente d'analyse défensive a été interrompue avant la production finale. "
    "Reprends directement à partir des fichiers déjà lus (évite de relire ce qui est déjà connu) "
    "et produis uniquement le rapport Markdown complet et structuré demandé initialement, "
    "en posture strictement défensive (constats factuels + correctifs, sans payload offensif)."
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timeout_seconds(value: str) -> tuple[int, str]:
    """Parse a human duration like '15m', '900s', '1h', or '900' into (seconds, go_duration)."""
    match = DURATION_RE.match(value.strip())
    if not match:
        raise ValueError(f"Durée de timeout invalide : {value!r} (exemples valides : 600s, 15m, 1h)")
    amount = int(match.group(1))
    unit = (match.group(2) or "s").lower()
    if amount <= 0:
        raise ValueError("Le timeout doit être strictement positif.")
    multiplier = {"s": 1, "m": 60, "h": 3600}[unit]
    return amount * multiplier, f"{amount}{unit}"


def detect_provider() -> str:
    """Return the first available sandboxed LLM CLI binary among AUTO_PROVIDERS (never opencode)."""
    for candidate in AUTO_PROVIDERS:
        if shutil.which(candidate):
            return candidate
    raise RuntimeError(
        "Aucune CLI LLM avec restriction lecture seule détectée dans le PATH (recherché : agy, claude). "
        "Installez agy ou claude, ou spécifiez explicitement --llm opencode / --llm-cmd."
    )


def _normalize_usage(raw_usage: dict[str, Any] | None) -> dict[str, int]:
    """Normalize token usage across agy and claude JSON schemas."""
    if not isinstance(raw_usage, dict):
        return {k: 0 for k in USAGE_KEYS}

    input_toks = int(raw_usage.get("input_tokens") or 0)
    output_toks = int(raw_usage.get("output_tokens") or 0)
    thinking_toks = int(raw_usage.get("thinking_tokens") or 0)
    cache_read = int(
        raw_usage.get("cache_read_tokens")
        or raw_usage.get("cache_read_input_tokens")
        or 0
    )
    cache_create = int(raw_usage.get("cache_creation_input_tokens") or 0)
    total_toks = int(raw_usage.get("total_tokens") or 0)
    if total_toks == 0 and (input_toks or output_toks or cache_read or cache_create):
        total_toks = input_toks + output_toks + cache_read + cache_create

    return {
        "input_tokens": input_toks,
        "output_tokens": output_toks,
        "thinking_tokens": thinking_toks,
        "cache_read_tokens": cache_read,
        "total_tokens": total_toks,
    }


def load_metrics(out_dir: Path) -> dict[str, Any]:
    """Load existing llm-metrics.json or return an empty template."""
    metrics_path = out_dir / "llm-metrics.json"
    if metrics_path.is_file():
        try:
            data = json.loads(metrics_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("phases"), dict):
                return data
        except (OSError, json.JSONDecodeError):
            pass
    return {
        "schema_version": "1.0",
        "updated_at": _utc_now(),
        "phases": {},
        "totals": {
            "duration_seconds": 0.0,
            **{k: 0 for k in USAGE_KEYS},
            "cost_usd": None,
        },
    }


def recompute_totals(metrics: dict[str, Any]) -> dict[str, Any]:
    """Recompute cumulative totals across all recorded phases."""
    phases = metrics.get("phases") or {}
    total_dur = 0.0
    usage_totals = {k: 0 for k in USAGE_KEYS}
    cost_sum = 0.0
    has_cost = False

    for pdata in phases.values():
        if not isinstance(pdata, dict):
            continue
        dur = pdata.get("duration_seconds")
        if isinstance(dur, (int, float)):
            total_dur += float(dur)
        usage = pdata.get("usage") or {}
        for k in USAGE_KEYS:
            val = usage.get(k)
            if isinstance(val, (int, float)):
                usage_totals[k] += int(val)
        cost = pdata.get("cost_usd")
        if isinstance(cost, (int, float)):
            cost_sum += float(cost)
            has_cost = True

    metrics["updated_at"] = _utc_now()
    metrics["totals"] = {
        "duration_seconds": round(total_dur, 2),
        **usage_totals,
        "cost_usd": round(cost_sum, 6) if has_cost else None,
    }
    return metrics


def save_phase_metrics(out_dir: Path, phase: str, entry: dict[str, Any]) -> dict[str, Any]:
    """Update a single phase entry in `<out_dir>/llm-metrics.json` atomically."""
    metrics = load_metrics(out_dir)
    entry = dict(entry)
    entry["updated_at"] = _utc_now()
    metrics.setdefault("phases", {})[phase] = entry
    recompute_totals(metrics)

    out_dir.mkdir(parents=True, exist_ok=True)
    metrics_path = out_dir / "llm-metrics.json"
    metrics_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return metrics


def _build_delta_context(phase: str, out_dir: Path, full_audit: bool = False) -> str:
    """Build incremental delta guidance from findings-compact.json if a previous DB run exists."""
    compact_path = out_dir / "findings-compact.json"
    if not compact_path.is_file():
        return ""
    try:
        compact = json.loads(compact_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""

    delta = compact.get("delta")
    if not isinstance(delta, dict) or delta.get("is_first_run", True):
        return ""

    run_id = delta.get("run_id")
    if phase == "triage":
        return (
            f"\nContexte incrémental (Base vivante — Run #{run_id}) :\n"
            f"- Nouvelles alertes (`NEW`) : {delta.get('new', 0)} | Réouvertes (`REOPENED`) : {delta.get('reopened', 0)} | "
            f"À revérifier suite à changement de fichier lié (`NEEDS_RECHECK`) : {delta.get('needs_recheck', 0)}\n"
            f"- Déjà ouvertes (`OPEN`) : {delta.get('open', 0)} | Clôturées (`FIXED`) : {delta.get('fixed', 0)} | "
            f"Mémorisées (décisions humaines `FALSE_POSITIVE` / `ACCEPTED_RISK` inchangées) : {delta.get('suppressed_by_db', 0)}\n"
            "- Priorise en premier les findings `NEW`, `REOPENED` et `NEEDS_RECHECK`. "
            "Ne ré-analyse pas les findings ayant déjà une **décision humaine** (`HUMAN_OVERRIDE` : `FALSE_POSITIVE` ou `ACCEPTED_RISK`) dont les fichiers liés n'ont pas changé (rappelle-les simplement en 1 ligne si pertinent). "
            "En revanche, les simples suggestions `LLM_FALSE_POSITIVE` restent actives tant qu'un humain ne les a pas confirmées.\n"
        )

    if phase == "logic" and not full_audit:
        changed = delta.get("changed_files") or []
        if delta.get("core_security_changed"):
            return (
                f"\nContexte incrémental (Run #{run_id}) : des fichiers socles sécurité/auth/routing ont changé "
                f"({len(changed)} fichier(s) modifié(s)) → effectue une revue défensive complète.\n"
            )
        if changed:
            listed = "\n".join(f"  - `{p}`" for p in changed[:40])
            return (
                f"\nContexte incrémental (Base vivante — Run #{run_id}) :\n"
                f"{len(changed)} fichier(s) ont changé depuis la dernière session :\n{listed}\n"
                "Utilise ces fichiers modifiés comme **points d'entrée** et trace les parcours multi-fichiers "
                "complets (middlewares, appelants, services, ORM) qui les touchent, sans ré-auditer les parties totalement inchangées.\n"
            )

    return ""


def build_phase_prompt(
    skill_path: Path,
    phase: str,
    target_repo: Path,
    out_dir: Path,
    full_audit: bool = False,
) -> str:
    """Wrap a skill Markdown file with explicit defensive framing and stdout-only output contract."""
    if not skill_path.is_file():
        raise FileNotFoundError(f"Skill introuvable : {skill_path}")
    skill_text = skill_path.read_text(encoding="utf-8").strip()

    compact_file = out_dir / "findings-compact.json"
    sbom_file = out_dir / "sbom.cdx.json"
    delta_ctx = _build_delta_context(phase, out_dir, full_audit=full_audit)

    header = (
        "Contexte : revue de code défensive et durcissement applicatif (hardening & compliance) "
        f"sur le dépôt interne autorisé `{target_repo}`.\n"
        f"Dossier des rapports d'analyse : `{out_dir}`.\n"
        f"- Synthèse des alertes statiques (entrée principale) : `{compact_file}`\n"
        f"- Inventaire SBOM CycloneDX : `{sbom_file}`\n"
        f"{delta_ctx}\n"
        "Cadre d'exécution (mode non-interactif lecture seule) :\n"
        "- Opère en lecture seule : ne modifie et ne crée aucun fichier dans le dépôt.\n"
        "- Utilise des chemins relatifs au répertoire courant pour lire le code source (via `read_file` ou `Read`/`Glob`/`Grep` selon ton outil) et le chemin absolu du dossier des rapports pour lire `findings-compact.json` et `sbom.cdx.json` ; n'utilise que des commandes d'inspection en lecture seule autorisées (`rg`, `grep`, `ls`, `wc`, `git ls-files`).\n"
        "- Base ton analyse directement sur le code local du dépôt et les rapports générés (évite les recherches web superflues afin de garder un temps d'exécution court).\n"
        "- Adopte une posture strictement défensive orientée remédiation : ne génère jamais de payload offensif, "
        "de requête d'exploitation concrète ni de secret en clair.\n"
        "- Retourne directement le rapport Markdown complet dans ta réponse finale (sans préambule inutile) ; "
        f"il sera enregistré automatiquement dans `{out_dir / ('TRIAGE.md' if phase == 'triage' else 'LOGIC_AUDIT.md')}`.\n\n"
        "--- GUIDE DE REVUE ---\n\n"
    )
    return header + skill_text + "\n"


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def build_agy_readonly_settings(target_repo: Path, out_dir: Path) -> str:
    """Build an ephemeral read-only Antigravity CLI --settings JSON payload (Deny > Ask > Allow)."""
    allow_rules = [
        f"read_file({target_repo.resolve()})",
        f"read_file({out_dir.resolve()})",
        *AGY_ALLOWED_COMMANDS,
    ]
    payload = {
        "permissions": {
            "allow": allow_rules,
            "deny": list(AGY_DENIED_RULES),
        }
    }
    return json.dumps(payload, separators=(",", ":"))


def build_claude_readonly_settings() -> str:
    """Build an ephemeral Claude Code --settings JSON payload denying secret file reads (P0-4)."""
    payload = {
        "permissions": {
            "deny": list(CLAUDE_SECRET_DENY_RULES),
        }
    }
    return json.dumps(payload, separators=(",", ":"))


def detect_claude_flags(binary: str = "claude") -> set[str]:
    """Inspect `claude --help` to detect supported hardening flags (e.g. --restricted)."""
    if not shutil.which(binary):
        return set()
    try:
        res = subprocess.run(
            [binary, "--help"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        help_text = (res.stdout or "") + "\n" + (res.stderr or "")
        return set(re.findall(r"--[a-z][a-z0-9-]*", help_text))
    except (OSError, subprocess.TimeoutExpired):
        return set()


def parse_agy_json_output(raw_stdout: str) -> tuple[str, str | None, dict[str, Any]]:
    """Parse agy --output-format json or stream-json stdout into (response_text, error_msg, metadata)."""
    text = raw_stdout.strip()
    if not text:
        return "", "Sortie JSON vide d'agy.", {}
    for line in reversed(text.splitlines()):
        candidate = line.strip()
        if candidate.startswith("{") and candidate.endswith("}"):
            try:
                payload = json.loads(candidate)
            except json.JSONDecodeError:
                continue
            if payload.get("event") == "result" and isinstance(payload.get("result"), dict):
                payload = payload["result"]
            elif "event" in payload and payload.get("event") != "result":
                continue
            status = str(payload.get("status", ""))
            response = str(payload.get("response") or "")
            error = payload.get("error")
            usage = _normalize_usage(payload.get("usage"))
            meta: dict[str, Any] = {
                "status": status,
                "conversation_id": payload.get("conversation_id"),
                "duration_seconds": payload.get("duration_seconds"),
                "usage": usage,
                "total_tokens": usage["total_tokens"],
                "cost_usd": None,
            }
            if status and status != "SUCCESS":
                return response, str(error or f"Statut agy non-succès : {status}"), meta
            return response, None, meta
    return text, None, {}


def parse_claude_json_output(raw_stdout: str) -> tuple[str, str | None, dict[str, Any]]:
    """Parse `claude -p --output-format json` stdout into (response_text, error_msg, metadata)."""
    text = raw_stdout.strip()
    if not text:
        return "", "Sortie JSON vide de claude.", {}
    for line in reversed(text.splitlines()):
        candidate = line.strip()
        if candidate.startswith("{") and candidate.endswith("}"):
            try:
                payload = json.loads(candidate)
            except json.JSONDecodeError:
                continue
            is_error = bool(payload.get("is_error"))
            structured = payload.get("structured_output")
            raw_result = payload.get("result")
            if structured is not None and not is_error:
                response = structured if isinstance(structured, str) else json.dumps(structured, ensure_ascii=False)
            else:
                response = str(raw_result or "")
            duration_ms = payload.get("duration_ms")
            duration_seconds = round(float(duration_ms) / 1000.0, 2) if isinstance(duration_ms, (int, float)) else None
            usage = _normalize_usage(payload.get("usage"))
            cost_usd = payload.get("total_cost_usd")
            meta: dict[str, Any] = {
                "status": "ERROR" if is_error else "SUCCESS",
                "conversation_id": payload.get("session_id"),
                "duration_seconds": duration_seconds,
                "usage": usage,
                "total_tokens": usage["total_tokens"],
                "cost_usd": float(cost_usd) if isinstance(cost_usd, (int, float)) else None,
            }
            if is_error:
                return response, str(response or "Erreur retournée par Claude Code."), meta
            return response, None, meta
    return text, None, {}


def build_command(
    provider: str | None,
    llm_cmd: str | None,
    prompt: str,
    target_repo: Path,
    out_dir: Path,
    model: str | None = None,
    effort: str | None = None,
    timeout_str: str = "15m",
    prompt_file: Path | None = None,
    resume_conversation_id: str | None = None,
) -> tuple[list[str], str | None]:
    """Build (argv, stdin_text) for the selected LLM CLI."""
    if llm_cmd:
        tokens = shlex.split(llm_cmd)
        if not tokens:
            raise ValueError("--llm-cmd est vide.")
        uses_file = any("{prompt_file}" in tok for tok in tokens)
        if uses_file:
            if prompt_file is None:
                raise ValueError("prompt_file requis lorsque {prompt_file} est utilisé dans --llm-cmd.")
            cmd = [tok.replace("{prompt_file}", str(prompt_file)) for tok in tokens]
            return cmd, None
        return tokens, prompt

    if provider == "auto":
        provider = detect_provider()

    if provider == "agy":
        cmd = [
            "agy",
            "-p",
            prompt,
            "--sandbox",
            "--output-format",
            "stream-json",
            "--disable-slash-commands",
            "--print-timeout",
            timeout_str,
            "--settings",
            build_agy_readonly_settings(target_repo, out_dir),
        ]
        if resume_conversation_id:
            cmd.extend(["--conversation", resume_conversation_id])
        if not _is_within(out_dir, target_repo):
            cmd.extend(["--add-dir", str(out_dir.resolve())])
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--effort", effort])
        return cmd, None

    if provider == "claude":
        claude_flags = detect_claude_flags("claude")
        cmd = [
            "claude",
            "-p",
            prompt,
            "--allowedTools",
            "Read,Glob,Grep",
            "--output-format",
            "json",
        ]
        if "--restricted" in claude_flags:
            cmd.extend(["--restricted", "--strict-mcp-config"])
        else:
            print(
                "[WARN][llm] Flag '--restricted' indisponible dans cette version de claude ; "
                "repli sur '--setting-sources user --strict-mcp-config'.",
                file=sys.stderr,
            )
            cmd.extend(["--setting-sources", "user", "--strict-mcp-config"])
        cmd.extend(["--settings", build_claude_readonly_settings()])
        if not _is_within(out_dir, target_repo):
            cmd.extend(["--add-dir", str(out_dir.resolve())])
        if resume_conversation_id:
            cmd.extend(["--resume", resume_conversation_id])
        if model:
            cmd.extend(["--model", model])
        if effort and "--effort" in claude_flags:
            cmd.extend(["--effort", effort])
        return cmd, None

    if provider == "opencode":
        print(
            "[WARN][llm] OpenCode (--llm opencode) ne garantit pas un mode lecture seule isolé "
            "(des permissions de dépôt ou commandes locales peuvent être chargées). "
            "Injection best-effort de OPENCODE_CONFIG_CONTENT ; privilégiez 'claude' ou 'agy' sur un dépôt non fiable.",
            file=sys.stderr,
        )
        cmd = ["opencode", "run"]
        if model:
            cmd.extend(["-m", model])
        cmd.append(prompt)
        return cmd, None

    raise ValueError(f"Provider LLM non supporté : {provider!r} (valeurs attendues : agy, claude, opencode, auto)")


def _terminate_process_group(proc: subprocess.Popen[str], grace_seconds: float = 5.0) -> None:
    """Terminate an entire process group (SIGTERM then SIGKILL after grace_seconds)."""
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=grace_seconds)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def invoke_llm_phase(
    *,
    phase: str,
    skill_path: Path,
    output_file: Path,
    target_repo: Path,
    out_dir: Path,
    provider: str | None,
    llm_cmd: str | None,
    model: str | None,
    effort: str | None,
    timeout_str: str,
    dry_run: bool = False,
    resume_conversation_id: str | None = None,
    full_audit: bool = False,
) -> Path:
    """Execute one LLM audit phase, persist token/duration metrics, and write Markdown to output_file."""
    timeout_sec, normalized_duration = parse_timeout_seconds(timeout_str)
    resolved_provider = detect_provider() if (provider == "auto" and not llm_cmd) else provider

    with (
        sanitized_llm_workspace(target_repo, out_dir=out_dir) as llm_cwd,
        tempfile.NamedTemporaryFile("w", prefix=f"sec-audit-{phase}-", suffix=".md", encoding="utf-8", delete=True) as tf,
    ):
        if resume_conversation_id and resolved_provider in ("agy", "claude"):
            prompt = RESUME_CONTINUATION_PROMPT
        else:
            prompt = build_phase_prompt(skill_path, phase, llm_cwd, out_dir, full_audit=full_audit)
            resume_conversation_id = None

        tf.write(prompt)
        tf.flush()
        prompt_path = Path(tf.name)

        cmd, stdin_data = build_command(
            provider=resolved_provider,
            llm_cmd=llm_cmd,
            prompt=prompt,
            target_repo=llm_cwd,
            out_dir=out_dir,
            model=model,
            effort=effort,
            timeout_str=normalized_duration,
            prompt_file=prompt_path,
            resume_conversation_id=resume_conversation_id,
        )

        # Redact full prompt and verbose settings JSON in logs for readability
        display_cmd: list[str] = []
        skip_next = False
        for idx, arg in enumerate(cmd):
            if skip_next:
                skip_next = False
                continue
            if arg == prompt:
                display_cmd.append(f"<PROMPT:{len(arg)} chars>")
            elif arg == "--settings" and idx + 1 < len(cmd):
                display_cmd.extend(["--settings", "<READONLY_PERMISSIONS_JSON>"])
                skip_next = True
            else:
                display_cmd.append(arg)
        print(f"[llm:{phase}] Commande : {' '.join(shlex.quote(x) for x in display_cmd)}")
        print(f"[llm:{phase}] CWD      : {target_repo}")
        print(f"[llm:{phase}] Sortie   : {output_file}")
        if resume_conversation_id:
            print(f"[llm:{phase}] Reprise  : session/conversation {resume_conversation_id}")

        if dry_run:
            print(f"[llm:{phase}] --dry-run-llm actif : exécution ignorée.")
            return output_file

        binary = cmd[0]
        if not shutil.which(binary):
            raise FileNotFoundError(
                f"Exécutable LLM introuvable dans le PATH : {binary!r}. "
                "Vérifiez son installation ou utilisez --llm / --llm-cmd."
            )

        started_at = time.monotonic()
        active_conv_id = resume_conversation_id
        steps_count = 0

        phase_record: dict[str, Any] = {
            "status": "IN_PROGRESS",
            "provider": resolved_provider or "custom",
            "model": model,
            "effort": effort,
            "conversation_id": active_conv_id,
            "duration_seconds": 0.0,
            "steps_count": 0,
            "usage": {k: 0 for k in USAGE_KEYS},
            "cost_usd": None,
            "output_file": output_file.name,
        }
        save_phase_metrics(out_dir, phase, phase_record)

        is_agy_stream = binary == "agy" and "--output-format" in cmd and "stream-json" in cmd
        is_claude_json = binary == "claude" and "--output-format" in cmd and "json" in cmd

        if is_agy_stream:
            stdout_lines: list[str] = []
            stderr_chunks: list[str] = []
            timed_out = threading.Event()

            proc_p = subprocess.Popen(
                cmd,
                cwd=str(llm_cwd),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            assert proc_p.stdout is not None
            assert proc_p.stderr is not None

            def _drain_stderr() -> None:
                try:
                    for chunk in iter(lambda: proc_p.stderr.read(8192), ""):
                        stderr_chunks.append(chunk)
                except (OSError, ValueError):
                    pass

            def _on_timeout() -> None:
                timed_out.set()
                _terminate_process_group(proc_p, grace_seconds=2.0)

            stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
            stderr_thread.start()
            timer = threading.Timer(timeout_sec, _on_timeout)
            timer.daemon = True
            timer.start()

            try:
                for raw_line in proc_p.stdout:
                    stdout_lines.append(raw_line)
                    stripped = raw_line.strip()
                    if stripped.startswith("{") and stripped.endswith("}"):
                        try:
                            ev = json.loads(stripped)
                        except json.JSONDecodeError:
                            continue
                        ev_type = ev.get("event")
                        if ev_type == "init" and ev.get("conversation_id"):
                            active_conv_id = str(ev["conversation_id"])
                            phase_record["conversation_id"] = active_conv_id
                            save_phase_metrics(out_dir, phase, phase_record)
                        elif ev_type == "step_update":
                            su = ev.get("step_update") or {}
                            if su.get("step_type") == "tool" and su.get("state") == "ACTIVE":
                                steps_count += 1
                                print(
                                    f"[llm:{phase}] étape {su.get('step_index')} : {su.get('tool_name')}",
                                    flush=True,
                                )
                remaining = max(0.5, timeout_sec - (time.monotonic() - started_at))
                returncode = proc_p.wait(timeout=remaining)
            except KeyboardInterrupt:
                timer.cancel()
                _terminate_process_group(proc_p, grace_seconds=5.0)
                stderr_thread.join(timeout=2.0)
                phase_record["status"] = "INTERRUPTED"
                phase_record["conversation_id"] = active_conv_id
                phase_record["steps_count"] = steps_count
                phase_record["duration_seconds"] = round(time.monotonic() - started_at, 2)
                save_phase_metrics(out_dir, phase, phase_record)
                raise
            except subprocess.TimeoutExpired:
                timed_out.set()
                _terminate_process_group(proc_p, grace_seconds=2.0)
                returncode = proc_p.poll() if proc_p.poll() is not None else -9
            finally:
                timer.cancel()
                stderr_thread.join(timeout=2.0)
                for stream in (proc_p.stdout, proc_p.stderr):
                    try:
                        if stream is not None:
                            stream.close()
                    except OSError:
                        pass

            stderr_text = "".join(stderr_chunks)
            if timed_out.is_set():
                phase_record["status"] = "INTERRUPTED"
                phase_record["conversation_id"] = active_conv_id
                phase_record["steps_count"] = steps_count
                phase_record["duration_seconds"] = round(time.monotonic() - started_at, 2)
                save_phase_metrics(out_dir, phase, phase_record)
                raise RuntimeError(f"La phase LLM '{phase}' (agy) a dépassé le timeout de {normalized_duration}.")

            if stderr_text.strip():
                print(stderr_text.strip(), file=sys.stderr)

            response_text, agy_error, meta = parse_agy_json_output("".join(stdout_lines))
            elapsed = round(float(meta.get("duration_seconds") or (time.monotonic() - started_at)), 2)
            phase_record["conversation_id"] = meta.get("conversation_id") or active_conv_id
            phase_record["duration_seconds"] = elapsed
            phase_record["steps_count"] = steps_count
            phase_record["usage"] = meta.get("usage") or {k: 0 for k in USAGE_KEYS}

            if returncode != 0 or agy_error:
                detail = agy_error or f"code de sortie {returncode}"
                phase_record["status"] = "INTERRUPTED" if "timeout" in detail.lower() else "ERROR"
                phase_record["error"] = detail
                save_phase_metrics(out_dir, phase, phase_record)
                raise RuntimeError(f"La phase LLM '{phase}' (agy) a échoué : {detail}")

            content = response_text.strip()
        else:
            child_env: dict[str, str] | None = None
            if resolved_provider == "opencode":
                child_env = dict(os.environ)
                child_env.setdefault("OPENCODE_CONFIG_CONTENT", OPENCODE_BEST_EFFORT_CONFIG)
            proc_ns = subprocess.Popen(
                cmd,
                cwd=str(llm_cwd),
                env=child_env,
                stdin=subprocess.PIPE if stdin_data is not None else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                proc_stdout, proc_stderr = proc_ns.communicate(input=stdin_data, timeout=timeout_sec)
                proc_rc = proc_ns.returncode
            except KeyboardInterrupt:
                _terminate_process_group(proc_ns, grace_seconds=5.0)
                phase_record["status"] = "INTERRUPTED"
                phase_record["duration_seconds"] = round(time.monotonic() - started_at, 2)
                save_phase_metrics(out_dir, phase, phase_record)
                raise
            except subprocess.TimeoutExpired:
                _terminate_process_group(proc_ns, grace_seconds=2.0)
                phase_record["status"] = "INTERRUPTED"
                phase_record["duration_seconds"] = round(time.monotonic() - started_at, 2)
                save_phase_metrics(out_dir, phase, phase_record)
                raise RuntimeError(f"La phase LLM '{phase}' ({binary}) a dépassé le timeout de {normalized_duration}.")

            if proc_stderr.strip():
                print(proc_stderr.strip(), file=sys.stderr)

            elapsed = round(time.monotonic() - started_at, 2)
            if is_claude_json:
                response_text, claude_err, meta = parse_claude_json_output(proc_stdout)
                phase_record["conversation_id"] = meta.get("conversation_id") or active_conv_id
                phase_record["duration_seconds"] = meta.get("duration_seconds") or elapsed
                phase_record["usage"] = meta.get("usage") or {k: 0 for k in USAGE_KEYS}
                phase_record["cost_usd"] = meta.get("cost_usd")
                if proc_rc != 0 or claude_err:
                    detail = claude_err or f"code de sortie {proc_rc}"
                    phase_record["status"] = "ERROR"
                    phase_record["error"] = detail
                    save_phase_metrics(out_dir, phase, phase_record)
                    raise RuntimeError(f"La phase LLM '{phase}' (claude) a échoué : {detail}")
                content = response_text.strip()
            else:
                phase_record["duration_seconds"] = elapsed
                if proc_rc != 0:
                    phase_record["status"] = "ERROR"
                    phase_record["error"] = f"code de sortie {proc_rc}"
                    save_phase_metrics(out_dir, phase, phase_record)
                    raise RuntimeError(
                        f"La phase LLM '{phase}' ({binary}) a échoué avec le code {proc_rc}."
                    )
                content = proc_stdout.strip()

        if not content:
            phase_record["status"] = "ERROR"
            phase_record["error"] = "Sortie vide."
            save_phase_metrics(out_dir, phase, phase_record)
            raise RuntimeError(
                f"La phase LLM '{phase}' ({binary}) s'est terminée sans produire de contenu exploitable."
            )

        output_file.parent.mkdir(parents=True, exist_ok=True)
        run_id, compact_hash = _read_current_run_meta(out_dir)
        run_tag = str(run_id) if run_id is not None else "0"
        meta_header = f"<!-- sec-audit: run_id={run_tag} compact_sha256={compact_hash} phase={phase} -->\n"
        output_file.write_text(meta_header + content + "\n", encoding="utf-8")

        phase_record["status"] = "SUCCESS"
        phase_record.pop("error", None)
        save_phase_metrics(out_dir, phase, phase_record)

        usage = phase_record["usage"]
        cost_part = f", coût=${phase_record['cost_usd']:.4f}" if isinstance(phase_record.get("cost_usd"), (int, float)) else ""
        print(
            f"[llm:{phase}] Métriques : durée={phase_record['duration_seconds']:.1f}s, "
            f"tokens={usage['total_tokens']} (in={usage['input_tokens']}, out={usage['output_tokens']}, "
            f"cache={usage['cache_read_tokens']}){cost_part}"
        )
        print(f"[llm:{phase}] Rapport écrit : {output_file} ({len(content)} caractères)")
        return output_file


def _read_current_run_meta(out_dir: Path) -> tuple[int | None, str]:
    """Return (run_id, compact_sha256_prefix) from `<out_dir>/findings-compact.json` if present."""
    compact_path = out_dir / "findings-compact.json"
    if not compact_path.is_file():
        return None, "none"
    try:
        raw = compact_path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()[:16]
        data = json.loads(raw.decode("utf-8"))
        run_id = (data.get("delta") or {}).get("run_id")
        return (int(run_id) if isinstance(run_id, int) else None), digest
    except (OSError, ValueError, json.JSONDecodeError):
        return None, "none"


def _resolve_resume_action(
    phase: str,
    output_file: Path,
    metrics: dict[str, Any],
    provider: str | None,
    current_run_id: int | None = None,
) -> tuple[str, str | None]:
    """Return ('skip', None) | ('resume_conv', conv_id) | ('run', None)."""
    saved = (metrics.get("phases") or {}).get(phase) or {}
    saved_status = str(saved.get("status") or "")
    saved_conv = saved.get("conversation_id")
    saved_provider = saved.get("provider")

    if output_file.is_file() and output_file.stat().st_size > 0 and saved_status != "INTERRUPTED":
        if current_run_id is not None:
            meta = extract_llm_output_meta(output_file.read_text(encoding="utf-8", errors="ignore"))
            file_run_id = meta.get("run_id")
            if file_run_id is not None and str(file_run_id) != str(current_run_id):
                return "run", None
            if file_run_id is None and int(current_run_id) > 1:
                return "run", None
        return "skip", None
    if saved_status == "INTERRUPTED" and saved_conv and (not provider or provider == "auto" or saved_provider == provider):
        return "resume_conv", str(saved_conv)
    return "run", None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exécute les phases LLM (triage SAST + logique métier) via agy, claude -p, opencode ou --llm-cmd."
    )
    parser.add_argument("--target-repo", type=Path, required=True, help="Chemin du dépôt audité")
    parser.add_argument("--out-dir", type=Path, required=True, help="Dossier .audit-report")
    parser.add_argument("--skills-dir", type=Path, required=True, help="Dossier contenant les fichiers skills/*.md")
    parser.add_argument("--provider", choices=("agy", "claude", "opencode", "auto"), default=None)
    parser.add_argument("--llm-cmd", type=str, default=None, help="Commande CLI LLM personnalisée")
    parser.add_argument("--model", type=str, default=None, help="Modèle LLM optionnel")
    parser.add_argument("--effort", type=str, default=None, help="Niveau d'effort (agy : low|medium|high|max)")
    parser.add_argument("--timeout", type=str, default="15m", help="Timeout par phase (défaut: 15m)")
    parser.add_argument("--skip-triage", action="store_true", help="Ignorer la phase 2 (01-triage-sast)")
    parser.add_argument("--skip-logic", action="store_true", help="Ignorer la phase 3 (02-business-logic)")
    parser.add_argument("--resume", action="store_true", help="Reprendre les phases manquantes ou interrompues")
    parser.add_argument("--full", action="store_true", help="Forcer une revue complète (ignore le mode incrémental)")
    parser.add_argument("--dry-run", action="store_true", help="Affiche les commandes sans appeler le LLM")
    args = parser.parse_args(argv)

    if not args.provider and not args.llm_cmd:
        parser.error("Spécifiez --provider (agy|claude|opencode|auto) ou --llm-cmd.")

    target_repo = args.target_repo.resolve()
    out_dir = args.out_dir.resolve()
    skills_dir = args.skills_dir.resolve()
    existing_metrics = load_metrics(out_dir) if args.resume else {}
    current_run_id, _ = _read_current_run_meta(out_dir)

    failed_phases: list[str] = []

    phases_plan = [
        ("triage", "Phase 2 : Triage SAST & Supply Chain (LLM)", skills_dir / "01-triage-sast.md", out_dir / "TRIAGE.md", args.skip_triage),
        ("logic", "Phase 3 : Audit de logique métier (LLM)", skills_dir / "02-business-logic.md", out_dir / "LOGIC_AUDIT.md", args.skip_logic),
    ]

    for phase, banner, skill_file, output_file, skipped in phases_plan:
        if skipped:
            continue

        resume_conv_id: str | None = None
        if args.resume:
            action, resume_conv_id = _resolve_resume_action(
                phase, output_file, existing_metrics, args.provider, current_run_id=current_run_id
            )
            if action == "skip":
                print(f"[llm:{phase}] --resume : {output_file.name} déjà complet, phase ignorée.")
                continue

        if phase == "triage":
            compact_path = out_dir / "findings-compact.json"
            if not compact_path.is_file() and not args.dry_run:
                print(
                    f"[ERREUR] {compact_path} introuvable. Exécutez d'abord la phase déterministe (sans --llm-only).",
                    file=sys.stderr,
                )
                return 1

        print("============================================================")
        print(f" sec-audit — {banner}")
        print("============================================================")
        try:
            invoke_llm_phase(
                phase=phase,
                skill_path=skill_file,
                output_file=output_file,
                target_repo=target_repo,
                out_dir=out_dir,
                provider=args.provider,
                llm_cmd=args.llm_cmd,
                model=args.model,
                effort=args.effort,
                timeout_str=args.timeout,
                dry_run=args.dry_run,
                resume_conversation_id=resume_conv_id,
                full_audit=args.full,
            )
        except KeyboardInterrupt:
            saved_after = load_metrics(out_dir).get("phases", {}).get(phase, {})
            conv_hint = saved_after.get("conversation_id")
            print(
                f"\n[llm:{phase}] Interrompu par l'utilisateur (Ctrl+C). "
                f"État sauvegardé dans {out_dir / 'llm-metrics.json'}"
                + (f" (conversation_id={conv_hint})." if conv_hint else "."),
                file=sys.stderr,
            )
            print(
                f"[CONSEIL] Pour reprendre exactement là où l'audit s'est arrêté : "
                f"sec-audit --resume --llm {args.provider or 'auto'} {target_repo}",
                file=sys.stderr,
            )
            return 130
        except Exception as exc:
            failed_phases.append(phase)
            print(f"[ERREUR][llm:{phase}] {exc}", file=sys.stderr)
            if "content safety filters" in str(exc).lower():
                print(
                    "[CONSEIL] Faux positif du filtre de sécurité détecté. "
                    "Relancez avec --resume et un autre modèle (--llm-model claude-sonnet-5-5-medium ou --llm claude).",
                    file=sys.stderr,
                )

    final_metrics = load_metrics(out_dir)
    totals = final_metrics.get("totals") or {}
    if not args.dry_run and totals.get("total_tokens"):
        cost_str = f", coût total=${totals['cost_usd']:.4f}" if isinstance(totals.get("cost_usd"), (int, float)) else ""
        print(
            f"[llm:total] Cumul phases LLM : durée={totals.get('duration_seconds', 0):.1f}s, "
            f"tokens={totals.get('total_tokens', 0)} (in={totals.get('input_tokens', 0)}, "
            f"out={totals.get('output_tokens', 0)}, cache={totals.get('cache_read_tokens', 0)}){cost_str}"
        )

    return 1 if failed_phases else 0


if __name__ == "__main__":
    raise SystemExit(main())
