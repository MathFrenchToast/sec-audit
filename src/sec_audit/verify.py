"""Parallel LLM candidate verification with deterministic trace validation, contextual severity, and SQLite cache (D4)."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sec_audit.issue_db import _connect, scan_file_hashes
from sec_audit.normalize import redact_snippet
from sec_audit.sanitize_workspace import sanitized_llm_workspace
from sec_audit.llm_runner import (
    OPENCODE_BEST_EFFORT_CONFIG,
    _terminate_process_group,
    build_command,
    detect_claude_flags,
    detect_provider,
    parse_agy_json_output,
    parse_claude_json_output,
    parse_timeout_seconds,
)

SEVERITY_LEVELS = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_TO_INDEX = {s: i for i, s in enumerate(SEVERITY_LEVELS)}
VALID_VERDICTS = frozenset({"CONFIRMED", "REFUTED", "UNCERTAIN"})
VALID_TRACE_ROLES = frozenset({"entry", "hop", "sink", "mitigation"})
DEFAULT_BATCH_SIZE = 5
DEFAULT_LLM_JOBS = 4
TRACE_LINE_TOLERANCE = 5

VERIFY_JSON_BLOCK_RE = re.compile(
    r"```(?:json\s+sec-audit-verify|sec-audit-verify|json)\s*\n(.*?)(?:\n```|$)",
    re.DOTALL | re.IGNORECASE,
)

TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|fixtures?|mocks?)(?:/|$)|(?:\.test\.|\.spec\.|_test\.|^test_)",
    re.IGNORECASE,
)

VERIFY_JSON_SCHEMA = json.dumps(
    {
        "type": "object",
        "required": ["verdicts"],
        "additionalProperties": False,
        "properties": {
            "verdicts": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": [
                        "ref",
                        "verdict",
                        "vuln_class",
                        "cwe",
                        "trace",
                        "preconditions",
                        "missing_control",
                        "remediation",
                        "base_severity",
                    ],
                    "additionalProperties": False,
                    "properties": {
                        "ref": {"type": "string"},
                        "verdict": {"type": "string", "enum": ["CONFIRMED", "REFUTED", "UNCERTAIN"]},
                        "vuln_class": {"type": "string"},
                        "cwe": {"type": "array", "items": {"type": "string"}},
                        "trace": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["role", "file", "line", "note"],
                                "additionalProperties": False,
                                "properties": {
                                    "role": {"type": "string", "enum": ["entry", "hop", "sink", "mitigation"]},
                                    "file": {"type": "string"},
                                    "line": {"type": "integer"},
                                    "note": {"type": "string"},
                                },
                            },
                        },
                        "preconditions": {"type": "string"},
                        "missing_control": {"type": "string"},
                        "remediation": {"type": "string"},
                        "base_severity": {"type": "string", "enum": list(SEVERITY_LEVELS)},
                    },
                },
            }
        },
    },
    separators=(",", ":"),
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_test_path(rel_path: str) -> bool:
    return bool(TEST_PATH_RE.search((rel_path or "").replace("\\", "/")))


def compute_contextual_severity(
    base_severity: str,
    *,
    matched_endpoint: dict[str, Any] | None = None,
    uninventoried_entry: bool = False,
    trace_files: list[str] | None = None,
) -> str:
    """Pure function computing contextual severity bounded in [INFO, CRITICAL] (D4.5)."""
    sev = str(base_severity or "MEDIUM").upper()
    if sev not in SEVERITY_TO_INDEX:
        sev = "MEDIUM"
    idx = SEVERITY_TO_INDEX[sev]

    # Reachable only from test code -> INFO
    files = [f for f in (trace_files or []) if f]
    if files and all(is_test_path(f) for f in files):
        return "INFO"

    # Uninventoried entry or no matched endpoint -> no adjustment
    if uninventoried_entry or not matched_endpoint:
        return SEVERITY_LEVELS[idx]

    auth = str(matched_endpoint.get("auth") or "unknown").lower()
    ep_path = str(matched_endpoint.get("path") or "").lower()

    if auth == "absent":
        idx = min(len(SEVERITY_LEVELS) - 1, idx + 1)
    elif auth == "present" and (
        ep_path.startswith("/admin")
        or ep_path.startswith("/internal")
        or "/admin/" in ep_path
        or "/internal/" in ep_path
    ):
        idx = max(0, idx - 1)

    return SEVERITY_LEVELS[idx]


def _validate_single_file_line(
    raw_file: Any,
    raw_line: Any,
    src_root: Path,
    line_count_cache: dict[Path, int],
) -> tuple[bool, str, str]:
    """Validate that (file, line) exists strictly inside src_root (no .., no absolute, no escaping symlink)."""
    if not isinstance(raw_file, str) or not raw_file.strip():
        return False, "", "champ trace.file manquant"
    if isinstance(raw_line, bool) or not isinstance(raw_line, int) or raw_line < 1:
        return False, "", f"champ trace.line invalide ({raw_line!r})"

    rel_str = raw_file.strip().replace("\\", "/")
    if rel_str.startswith("/"):
        return False, "", f"chemin absolu interdit dans trace ({rel_str!r})"
    rel_path = Path(rel_str)
    if ".." in rel_path.parts:
        return False, "", f"traversée de répertoire interdite dans trace ({rel_str!r})"

    joined = src_root / rel_path
    try:
        resolved = joined.resolve()
    except OSError:
        return False, "", f"chemin invalide dans trace ({rel_str!r})"

    if not resolved.is_relative_to(src_root):
        return False, "", f"lien symbolique ou chemin sortant du dépôt ({rel_str!r})"
    if not resolved.is_file():
        return False, "", f"fichier introuvable dans trace ({rel_str!r})"

    if resolved not in line_count_cache:
        try:
            line_count_cache[resolved] = len(resolved.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            return False, "", f"fichier illisible ({rel_str!r})"

    n_lines = max(1, line_count_cache[resolved])
    if raw_line > n_lines:
        return False, "", f"ligne {raw_line} hors bornes dans {rel_str!r} ({n_lines} lignes)"

    return True, rel_str, ""


NON_CODE_MITIGATION_EXTS = frozenset(
    {
        ".md",
        ".markdown",
        ".txt",
        ".rst",
        ".adoc",
        ".pdf",
        ".lock",
        ".svg",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".map",
        ".csv",
        ".tsv",
    }
)

NON_CODE_MITIGATION_NAMES = frozenset(
    {
        "readme",
        "license",
        "copying",
        "changelog",
        "contributing",
        "authors",
        "notice",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "cargo.lock",
        "go.sum",
    }
)

PURE_COMMENT_LINE_RE = re.compile(r"^\s*(?://|#|/\*|\*|\*/|--|<!--|-->)")
CODE_TOKEN_RE = re.compile(r"[(\[\]{}=:;.@<>!|&+-]|\b(?:if|return|const|let|var|def|class|public|private|protected|using|import|require|await|async|try|catch|throw|new)\b")


def _validate_mitigation_evidence(rel_file: str, line_no: int, src_root: Path) -> tuple[bool, str]:
    """Ensure a REFUTED `mitigation` step points to a real executable/config code line, not docs/comments/tests (R5)."""
    p = Path(rel_file)
    name_low = p.name.lower()
    stem_low = p.stem.lower()
    if name_low in NON_CODE_MITIGATION_NAMES or stem_low in NON_CODE_MITIGATION_NAMES:
        return False, f"fichier de documentation/lockfile interdit comme mitigation ({rel_file!r})"
    if p.suffix.lower() in NON_CODE_MITIGATION_EXTS:
        return False, f"extension non-code interdite comme mitigation ({rel_file!r})"
    if is_test_path(rel_file):
        return False, f"fichier de test interdit comme mitigation ({rel_file!r})"

    try:
        lines = (src_root / rel_file).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False, f"impossible de lire le fichier de mitigation ({rel_file!r})"
    if line_no < 1 or line_no > len(lines):
        return False, f"ligne {line_no} hors bornes dans {rel_file!r}"

    target_line = lines[line_no - 1].strip()
    if not target_line:
        return False, f"ligne de mitigation vide ({rel_file}:{line_no})"
    if PURE_COMMENT_LINE_RE.match(target_line):
        return False, f"ligne de mitigation est un simple commentaire ({rel_file}:{line_no})"
    if not CODE_TOKEN_RE.search(target_line):
        return False, f"ligne de mitigation sans instruction de code/configuration ({rel_file}:{line_no})"
    return True, ""


def _match_entry_in_surface(
    entry_file: str,
    entry_line: int,
    surface_data: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if not surface_data:
        return None
    for ep in surface_data.get("endpoints") or []:
        if ep.get("file") == entry_file and isinstance(ep.get("line"), int):
            if abs(int(ep["line"]) - entry_line) <= TRACE_LINE_TOLERANCE:
                return ep
    for other in surface_data.get("entrypoints_other") or []:
        if other.get("file") == entry_file and isinstance(other.get("line"), int):
            if abs(int(other["line"]) - entry_line) <= TRACE_LINE_TOLERANCE:
                return {"endpoint_id": "", "path": str(other.get("detail") or ""), "auth": "unknown", **other}
    return None


def validate_trace(
    verdict_obj: dict[str, Any],
    candidate: dict[str, Any],
    surface_data: dict[str, Any] | None,
    src_dir: Path,
    *,
    require_candidate_sink_match: bool = True,
) -> dict[str, Any]:
    """Deterministically validate a verification verdict's proof trace on disk (D4.4).

    Downgrades CONFIRMED -> UNCERTAIN with `downgrade_reason` if any trace step fails validation
    or if the sink does not match the candidate within ±5 lines.
    """
    out = dict(verdict_obj)
    raw_verdict = str(out.get("verdict") or "UNCERTAIN").upper().strip()
    if raw_verdict not in VALID_VERDICTS:
        raw_verdict = "UNCERTAIN"
    out["verdict"] = raw_verdict
    out["ref"] = str(out.get("ref") or candidate.get("candidate_id") or "")
    out["vuln_class"] = str(out.get("vuln_class") or "other").strip().lower()
    raw_cwe = out.get("cwe")
    if isinstance(raw_cwe, str):
        out["cwe"] = [raw_cwe] if raw_cwe else []
    elif isinstance(raw_cwe, list):
        out["cwe"] = [str(c) for c in raw_cwe if c]
    else:
        out["cwe"] = list(candidate.get("cwe") or [])
    out["base_severity"] = str(out.get("base_severity") or "MEDIUM").upper()
    if out["base_severity"] not in SEVERITY_TO_INDEX:
        out["base_severity"] = "MEDIUM"
    out["uninventoried_entry"] = False
    out["matched_endpoint_id"] = None
    out["downgrade_reason"] = None

    raw_trace = out.get("trace")
    trace_list = raw_trace if isinstance(raw_trace, list) else []
    src_root = src_dir.resolve()
    line_cache: dict[Path, int] = {}

    if raw_verdict == "REFUTED":
        # R5: REFUTED must cite a validated protective control (`role: mitigation`) on disk, else UNCERTAIN
        if not trace_list:
            out["verdict"] = "UNCERTAIN"
            out["downgrade_reason"] = "REFUTED sans étape 'mitigation' valide sur disque"
            out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
            return out
        mit_validated: list[dict[str, Any]] = []
        has_mitigation = False
        for step in trace_list:
            if not isinstance(step, dict):
                out["verdict"] = "UNCERTAIN"
                out["downgrade_reason"] = "étape de trace malformée pour REFUTED"
                out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
                return out
            role = str(step.get("role") or "").strip().lower()
            if role not in VALID_TRACE_ROLES:
                out["verdict"] = "UNCERTAIN"
                out["downgrade_reason"] = f"rôle de trace invalide ({role!r})"
                out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
                return out
            ok, rel_file, err = _validate_single_file_line(step.get("file"), step.get("line"), src_root, line_cache)
            if not ok:
                out["verdict"] = "UNCERTAIN"
                out["downgrade_reason"] = f"mitigation invalide : {err}"
                out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
                return out
            clean_step = {
                "role": role,
                "file": rel_file,
                "line": int(step["line"]),
                "note": str(step.get("note") or "").strip(),
            }
            if role == "mitigation":
                mit_ok, mit_err = _validate_mitigation_evidence(rel_file, int(step["line"]), src_root)
                if not mit_ok:
                    out["verdict"] = "UNCERTAIN"
                    out["downgrade_reason"] = f"mitigation rejetée : {mit_err}"
                    out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
                    return out
                has_mitigation = True
            mit_validated.append(clean_step)
        if not has_mitigation:
            out["verdict"] = "UNCERTAIN"
            out["downgrade_reason"] = "REFUTED sans étape 'mitigation' citant le contrôle protecteur"
            out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
            return out
        out["trace"] = mit_validated
        out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
        return out

    if raw_verdict != "CONFIRMED":
        out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
        return out

    if not trace_list:
        out["verdict"] = "UNCERTAIN"
        out["downgrade_reason"] = "trace de preuve absente ou vide"
        out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
        return out

    validated_steps: list[dict[str, Any]] = []
    entry_steps: list[dict[str, Any]] = []
    sink_steps: list[dict[str, Any]] = []

    for step in trace_list:
        if not isinstance(step, dict):
            out["verdict"] = "UNCERTAIN"
            out["downgrade_reason"] = "étape de trace malformée (objet attendu)"
            out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
            return out
        role = str(step.get("role") or "").strip().lower()
        if role not in VALID_TRACE_ROLES:
            out["verdict"] = "UNCERTAIN"
            out["downgrade_reason"] = f"rôle de trace invalide ({role!r})"
            out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
            return out

        ok, rel_file, err = _validate_single_file_line(step.get("file"), step.get("line"), src_root, line_cache)
        if not ok:
            out["verdict"] = "UNCERTAIN"
            out["downgrade_reason"] = err
            out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
            return out

        clean_step = {
            "role": role,
            "file": rel_file,
            "line": int(step["line"]),
            "note": str(step.get("note") or "").strip(),
        }
        validated_steps.append(clean_step)
        if role == "entry":
            entry_steps.append(clean_step)
        elif role == "sink":
            sink_steps.append(clean_step)

    # Sink step validation: always require at least one valid sink step;
    # when require_candidate_sink_match=True (D4), also enforce matching candidate (file, line ±5).
    cand_file = str(candidate.get("file") or "").strip().replace("\\", "/")
    cand_line = candidate.get("line")
    if require_candidate_sink_match:
        sink_ok = False
        for st in sink_steps:
            if st["file"] == cand_file:
                if not isinstance(cand_line, int) or cand_line <= 0 or abs(st["line"] - cand_line) <= TRACE_LINE_TOLERANCE:
                    sink_ok = True
                    break
        if not sink_ok:
            out["verdict"] = "UNCERTAIN"
            out["downgrade_reason"] = (
                f"étape sink absente ou incohérente avec le candidat ({cand_file}:{cand_line} ±{TRACE_LINE_TOLERANCE})"
            )
            out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
            return out
    elif not sink_steps:
        out["verdict"] = "UNCERTAIN"
        out["downgrade_reason"] = "étape sink absente de la trace de preuve"
        out["contextual_severity"] = compute_contextual_severity(out["base_severity"])
        return out

    # Check entry step against surface.json (±5 lines); if not found, mark uninventoried_entry (no downgrade)
    matched_ep: dict[str, Any] | None = None
    if entry_steps:
        for est in entry_steps:
            matched_ep = _match_entry_in_surface(est["file"], est["line"], surface_data)
            if matched_ep is not None:
                break
    if matched_ep is None:
        out["uninventoried_entry"] = True
        out["entry_note"] = "entrée non inventoriée"
    else:
        out["matched_endpoint_id"] = matched_ep.get("endpoint_id") or None

    out["trace"] = validated_steps
    trace_files = list(dict.fromkeys(s["file"] for s in validated_steps))
    out["contextual_severity"] = compute_contextual_severity(
        out["base_severity"],
        matched_endpoint=matched_ep,
        uninventoried_entry=out["uninventoried_entry"],
        trace_files=trace_files,
    )
    return out


def compute_verified_fingerprint(verdict_obj: dict[str, Any], candidate: dict[str, Any]) -> str:
    """Stable line-independent fingerprint per ADR-013: SHA-256(vuln_class, file, function, endpoint_id|sink_id)."""
    vuln_class = str(verdict_obj.get("vuln_class") or "other").lower()
    file_path = str(candidate.get("file") or "N/A")
    anchor = (
        str(verdict_obj.get("matched_endpoint_id") or "")
        or (str((candidate.get("related_endpoints") or [""])[0]))
        or (str((candidate.get("related_sinks") or [""])[0]))
        or str(candidate.get("candidate_id") or "")
    )
    fn_token = str(candidate.get("rule_id") or "logic")
    raw = f"verified|{vuln_class}|{file_path}|{fn_token}|{anchor}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def group_candidates_into_batches(
    candidates: list[dict[str, Any]],
    batch_size: int = DEFAULT_BATCH_SIZE,
) -> list[list[dict[str, Any]]]:
    """Group candidates by primary endpoint or file into batches of at most batch_size (5..10)."""
    size = max(1, min(20, int(batch_size)))
    grouped: dict[str, list[dict[str, Any]]] = {}
    for c in candidates:
        eps = c.get("related_endpoints") or []
        key = str(eps[0]) if eps else str(c.get("file") or "misc")
        grouped.setdefault(key, []).append(c)

    batches: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    for key in sorted(grouped.keys()):
        items = grouped[key]
        for item in items:
            current.append(item)
            if len(current) >= size:
                batches.append(current)
                current = []
    if current:
        batches.append(current)
    return batches


def _salvage_json_objects(text: str) -> list[dict[str, Any]]:
    """Salvage complete JSON verdict objects from a truncated JSON array/text (R3)."""
    decoder = json.JSONDecoder()
    rescued: list[dict[str, Any]] = []
    idx = 0
    n = len(text)
    while idx < n:
        pos = text.find("{", idx)
        if pos == -1:
            break
        try:
            obj, end_idx = decoder.raw_decode(text, pos)
            if isinstance(obj, dict) and ("ref" in obj or "verdict" in obj):
                rescued.append(obj)
            idx = max(pos + 1, end_idx)
        except json.JSONDecodeError:
            idx = pos + 1
    return rescued


def parse_verify_output(raw_text: str) -> list[dict[str, Any]]:
    """Extract structured verdict list from LLM response (fenced JSON block, raw JSON, or salvaged objects)."""
    text = (raw_text or "").strip()
    if not text:
        return []
    m = VERIFY_JSON_BLOCK_RE.search(text)
    candidate_json = m.group(1).strip() if m else text
    try:
        parsed = json.loads(candidate_json)
        if isinstance(parsed, list):
            return [x for x in parsed if isinstance(x, dict)]
        if isinstance(parsed, dict):
            if isinstance(parsed.get("verdicts"), list):
                return [x for x in parsed["verdicts"] if isinstance(x, dict)]
            return [parsed]
    except json.JSONDecodeError:
        pass
    # Fallback 1: locate first '[' .. last ']'
    lo, hi = text.find("["), text.rfind("]")
    if lo != -1 and hi > lo:
        try:
            parsed = json.loads(text[lo : hi + 1])
            if isinstance(parsed, list):
                return [x for x in parsed if isinstance(x, dict)]
        except json.JSONDecodeError:
            pass
    # Fallback 2 (R3): salvage complete JSON verdict objects from truncated output
    return _salvage_json_objects(candidate_json if m else text)


def make_verify_cache_key(
    item_id: str,
    *,
    provider: str | None = None,
    model: str | None = None,
    skill_text: str = "",
) -> str:
    """Build composite cache key including skill hash, provider, and model (R5)."""
    skill_hash = hashlib.sha256(skill_text.encode("utf-8")).hexdigest()[:12]
    prov = (provider or "custom").strip().lower()
    mod = (model or "default").strip().lower()
    return f"{item_id}::{prov}::{mod}::{skill_hash}"


def _collect_prompt_injection_files(out_dir: Path) -> set[str]:
    """Return set of files flagged by CWE-1427 / prompt-injection-comments (R5)."""
    flagged: set[str] = set()
    compact_path = out_dir / "findings-compact.json"
    if compact_path.is_file():
        try:
            compact = json.loads(compact_path.read_text(encoding="utf-8"))
            for f in compact.get("findings") or []:
                rid = str(f.get("rule_id") or "").lower()
                cwes = {str(c).upper() for c in (f.get("cwe") or [])}
                if "prompt-injection" in rid or "CWE-1427" in cwes:
                    fp = str(f.get("file") or "").strip()
                    if fp and fp != "N/A":
                        flagged.add(fp)
        except (OSError, json.JSONDecodeError):
            pass
    return flagged


def lookup_verify_cache(
    db_path: Path,
    candidate_id: str,
    current_hashes: dict[str, str],
) -> dict[str, Any] | None:
    """Return cached verdict iff all trace+candidate files still match their recorded SHA-256 hashes."""
    if not db_path.is_file():
        return None
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT trace_hashes_json, verdict_json FROM verify_cache WHERE candidate_id = ?",
            (candidate_id,),
        ).fetchone()
        if row is None:
            return None
        try:
            saved_hashes = json.loads(row["trace_hashes_json"] or "{}")
            verdict = json.loads(row["verdict_json"] or "{}")
        except json.JSONDecodeError:
            return None
        if not saved_hashes or not isinstance(verdict, dict):
            return None
        for fpath, expected_hash in saved_hashes.items():
            if current_hashes.get(fpath) != expected_hash:
                return None
        return verdict


def save_verify_cache(
    db_path: Path,
    candidate_id: str,
    verdict: dict[str, Any],
    candidate_file: str,
    current_hashes: dict[str, str],
) -> None:
    """Persist a verified verdict in SQLite verify_cache keyed by (candidate_id, trace file hashes)."""
    files = {candidate_file}
    for st in verdict.get("trace") or []:
        if isinstance(st, dict) and st.get("file"):
            files.add(str(st["file"]))
    trace_hashes = {fp: current_hashes[fp] for fp in sorted(files) if fp in current_hashes}
    if not trace_hashes:
        return
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO verify_cache (candidate_id, trace_hashes_json, verdict_json, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(candidate_id) DO UPDATE SET
                trace_hashes_json = excluded.trace_hashes_json,
                verdict_json = excluded.verdict_json,
                updated_at = excluded.updated_at
            """,
            (
                candidate_id,
                json.dumps(trace_hashes, sort_keys=True),
                json.dumps(verdict, ensure_ascii=False),
                _utc_now(),
            ),
        )


def _build_batch_prompt(
    batch: list[dict[str, Any]],
    surface_data: dict[str, Any] | None,
    skill_text: str,
) -> str:
    ep_by_id = {str(e.get("endpoint_id") or ""): e for e in ((surface_data or {}).get("endpoints") or [])}
    related_eps = []
    seen_ep: set[str] = set()
    for c in batch:
        for ep_id in c.get("related_endpoints") or []:
            if ep_id in ep_by_id and ep_id not in seen_ep:
                seen_ep.add(ep_id)
                related_eps.append(ep_by_id[ep_id])

    payload = {
        "candidates": batch,
        "related_endpoints": related_eps,
    }
    return (
        f"{skill_text.strip()}\n\n"
        "--- LOT DE CANDIDATS À VÉRIFIER ---\n\n"
        f"```json\n{json.dumps(payload, indent=2, ensure_ascii=False)}\n```\n"
    )


def _invoke_verify_batch_once(
    *,
    prompt: str,
    target_repo: Path,
    out_dir: Path,
    provider: str | None,
    llm_cmd: str | None,
    model: str | None,
    effort: str | None,
    timeout_str: str,
    json_schema: str | None = None,
) -> tuple[str, float, float | None, str | None]:
    """Execute one verification batch via hardened read-only LLM adapter.

    Returns (response_text, duration_s, cost_usd, error_msg).
    """
    timeout_sec, norm_dur = parse_timeout_seconds(timeout_str)
    resolved_provider = detect_provider() if (provider == "auto" and not llm_cmd) else provider

    with tempfile.NamedTemporaryFile("w", prefix="sec-audit-verify-", suffix=".md", encoding="utf-8", delete=True) as tf:
        tf.write(prompt)
        tf.flush()
        prompt_path = Path(tf.name)

        cmd, stdin_data = build_command(
            provider=resolved_provider,
            llm_cmd=llm_cmd,
            prompt=prompt,
            target_repo=target_repo,
            out_dir=out_dir,
            model=model,
            effort=effort,
            timeout_str=norm_dur,
            prompt_file=prompt_path,
        )
        # Use --json-schema on claude only when explicitly supplied by caller (D4, never D5)
        if json_schema and resolved_provider == "claude" and "--json-schema" in detect_claude_flags("claude"):
            cmd.extend(["--json-schema", json_schema])

        t0 = time.monotonic()
        binary = cmd[0]
        is_agy_stream = binary == "agy" and "--output-format" in cmd and "stream-json" in cmd
        is_claude_json = binary == "claude" and "--output-format" in cmd and "json" in cmd

        child_env: dict[str, str] | None = None
        if resolved_provider == "opencode":
            child_env = dict(os.environ)
            child_env.setdefault("OPENCODE_CONFIG_CONTENT", OPENCODE_BEST_EFFORT_CONFIG)

        if is_agy_stream:
            stdout_lines: list[str] = []
            stderr_chunks: list[str] = []
            timed_out = threading.Event()
            proc = subprocess.Popen(
                cmd,
                cwd=str(target_repo),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            assert proc.stdout is not None and proc.stderr is not None

            def _drain() -> None:
                try:
                    for ch in iter(lambda: proc.stderr.read(8192), ""):
                        stderr_chunks.append(ch)
                except (OSError, ValueError):
                    pass

            def _kill() -> None:
                timed_out.set()
                _terminate_process_group(proc, grace_seconds=2.0)

            t_err = threading.Thread(target=_drain, daemon=True)
            t_err.start()
            timer = threading.Timer(timeout_sec, _kill)
            timer.daemon = True
            timer.start()
            try:
                for line in proc.stdout:
                    stdout_lines.append(line)
                rc = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _kill()
                rc = proc.returncode or -1
            finally:
                timer.cancel()
                t_err.join(timeout=2.0)
                for st in (proc.stdout, proc.stderr):
                    try:
                        st.close()
                    except OSError:
                        pass
            dur = round(time.monotonic() - t0, 2)
            if timed_out.is_set():
                return "", dur, None, f"timeout ({norm_dur})"
            text, err, _meta = parse_agy_json_output("".join(stdout_lines))
            if rc != 0 or err:
                return "", dur, None, err or f"code de sortie {rc}"
            return text, dur, None, None

        proc_ns = subprocess.Popen(
            cmd,
            cwd=str(target_repo),
            env=child_env,
            stdin=subprocess.PIPE if stdin_data is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            out_s, err_s = proc_ns.communicate(input=stdin_data, timeout=timeout_sec)
            rc = proc_ns.returncode
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc_ns, grace_seconds=2.0)
            return "", round(time.monotonic() - t0, 2), None, f"timeout ({norm_dur})"
        finally:
            for st in (proc_ns.stdin, proc_ns.stdout, proc_ns.stderr):
                if st is not None:
                    try:
                        st.close()
                    except OSError:
                        pass

        dur = round(time.monotonic() - t0, 2)
        if is_claude_json:
            text, err, meta = parse_claude_json_output(out_s)
            if rc != 0 or err:
                return "", dur, meta.get("cost_usd"), err or f"code de sortie {rc}"
            return text, dur, meta.get("cost_usd"), None

        if rc != 0:
            return "", dur, None, (err_s.strip() or f"code de sortie {rc}")
        return out_s, dur, None, None


def verify_candidates(
    *,
    target_repo: Path,
    out_dir: Path,
    db_path: Path,
    skills_dir: Path,
    provider: str | None = None,
    llm_cmd: str | None = None,
    model: str | None = None,
    effort: str | None = None,
    batch_size: int = DEFAULT_BATCH_SIZE,
    llm_jobs: int = DEFAULT_LLM_JOBS,
    batch_timeout: str = "5m",
    time_budget_s: float | None = None,
    respect_gitignore: bool = True,
) -> dict[str, Any]:
    """Run parallel LLM verification over candidates.json with bisection retry (R3), SQLite cache, and full unverified tracking (R1)."""
    candidates_path = out_dir / "candidates.json"
    if not candidates_path.is_file():
        return {"verified": 0, "confirmed": 0, "refuted": 0, "uncertain": 0, "cached": 0, "failed_batches": 0, "unverified": 0}

    candidates_doc = json.loads(candidates_path.read_text(encoding="utf-8"))
    candidates: list[dict[str, Any]] = list(candidates_doc.get("candidates") or [])
    trimmed_candidates: list[dict[str, Any]] = list(candidates_doc.get("trimmed_candidates") or [])
    if not candidates:
        return {"verified": 0, "confirmed": 0, "refuted": 0, "uncertain": 0, "cached": 0, "failed_batches": 0, "unverified": len(trimmed_candidates)}

    surface_data: dict[str, Any] | None = None
    surface_path = out_dir / "surface.json"
    if surface_path.is_file():
        try:
            surface_data = json.loads(surface_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            surface_data = None

    skill_path = skills_dir / "03-verify-candidates.md"
    skill_text = skill_path.read_text(encoding="utf-8") if skill_path.is_file() else "Vérifie chaque candidat en JSON."

    current_hashes = scan_file_hashes(target_repo, respect_gitignore=respect_gitignore)
    cand_by_id = {str(c["candidate_id"]): c for c in candidates if c.get("candidate_id")}
    prompt_injection_files = _collect_prompt_injection_files(out_dir)

    # 1. Check SQLite differential cache first (keyed by item + provider + model + skill_sha256, R5)
    results_by_id: dict[str, dict[str, Any]] = {}
    to_verify: list[dict[str, Any]] = []
    cached_count = 0
    for c in candidates:
        cid = str(c["candidate_id"])
        ckey = make_verify_cache_key(cid, provider=provider, model=model, skill_text=skill_text)
        cached = lookup_verify_cache(db_path, ckey, current_hashes)
        if cached is not None:
            if cached.get("verdict") == "REFUTED" and str(c.get("file") or "") in prompt_injection_files:
                cached = dict(cached)
                cached["verdict"] = "UNCERTAIN"
                cached["downgrade_reason"] = "fichier signalé pour injection de prompt (CWE-1427) : verdict REFUTED interdit"
            results_by_id[cid] = cached
            cached_count += 1
        else:
            to_verify.append(c)

    # 2. Execute uncached batches in parallel with automatic bisection on failure (R3) and optional time budget (R4)
    batches = group_candidates_into_batches(to_verify, batch_size=batch_size)
    failed_batches = 0
    executed_batches = 0
    batch_failures: list[dict[str, Any]] = []
    unverified_reasons: dict[str, str] = {}
    total_cost = 0.0
    has_cost = False
    t_start = time.monotonic()
    deadline = (t_start + float(time_budget_s)) if (time_budget_s is not None and time_budget_s > 0) else None
    metrics_lock = threading.Lock()
    db_lock = threading.Lock()

    def _run_batch_with_bisection(
        batch_items: list[dict[str, Any]],
        depth: int = 0,
    ) -> tuple[list[dict[str, Any]], float | None, list[dict[str, Any]], dict[str, str]]:
        """Run a batch; on failure/empty JSON split in half (R3) until size 1, recording exact failure reasons."""
        nonlocal executed_batches
        if not batch_items:
            return [], None, [], {}

        if deadline is not None and time.monotonic() >= deadline:
            return [], None, [], {str(c["candidate_id"]): "time_budget" for c in batch_items}

        prompt = _build_batch_prompt(batch_items, surface_data, skill_text)
        cost_acc: float | None = None
        max_attempts = 2 if len(batch_items) == 1 else 1
        last_err: str | None = None
        last_raw = ""

        for _attempt in range(max_attempts):
            if deadline is not None and time.monotonic() >= deadline:
                return [], cost_acc, [], {str(c["candidate_id"]): "time_budget" for c in batch_items}
            with metrics_lock:
                executed_batches += 1
            text, _dur, cost, err = _invoke_verify_batch_once(
                prompt=prompt,
                target_repo=llm_cwd,
                out_dir=out_dir,
                provider=provider,
                llm_cmd=llm_cmd,
                model=model,
                effort=effort,
                timeout_str=batch_timeout,
                json_schema=VERIFY_JSON_SCHEMA,
            )
            if cost is not None:
                cost_acc = (cost_acc or 0.0) + cost
            last_raw = text or ""

            if err is None:
                parsed = parse_verify_output(text)
                batch_ids = {str(c["candidate_id"]) for c in batch_items}
                matched = [v for v in parsed if str(v.get("ref") or "").strip() in batch_ids]
                if matched:
                    matched_ids = {str(v.get("ref") or "").strip() for v in matched}
                    missing_items = [c for c in batch_items if str(c["candidate_id"]) not in matched_ids]
                    if not missing_items:
                        return matched, cost_acc, [], {}
                    # Partial response: retry missing candidates as a smaller follow-up batch (R3)
                    if depth < 2:
                        sub_parsed, sub_cost, sub_fails, sub_reasons = _run_batch_with_bisection(
                            missing_items, depth=depth + 1
                        )
                        if sub_cost is not None:
                            cost_acc = (cost_acc or 0.0) + sub_cost
                        return matched + sub_parsed, cost_acc, sub_fails, sub_reasons
                    return (
                        matched,
                        cost_acc,
                        [],
                        {str(c["candidate_id"]): "omitted_by_llm" for c in missing_items},
                    )
                last_err = "sortie JSON vide ou illisible"
            else:
                last_err = err

        # Batch failed: bisect in half when size > 1 and depth < 3 (R3: 8 -> 4+4 -> 2+2 -> 1+1)
        if len(batch_items) > 1 and depth < 3:
            mid = len(batch_items) // 2
            left_p, left_c, left_f, left_r = _run_batch_with_bisection(batch_items[:mid], depth=depth + 1)
            right_p, right_c, right_f, right_r = _run_batch_with_bisection(batch_items[mid:], depth=depth + 1)
            for cval in (left_c, right_c):
                if cval is not None:
                    cost_acc = (cost_acc or 0.0) + cval
            merged_reasons = dict(left_r)
            merged_reasons.update(right_r)
            return left_p + right_p, cost_acc, left_f + right_f, merged_reasons

        # Terminal failure on singleton (or max depth reached): record exact cause & redacted excerpt
        err_text = last_err or "erreur inconnue"
        reason_tag = "timeout" if "timeout" in err_text.lower() else f"batch_failed:{err_text[:120]}"
        excerpt = redact_snippet(" ".join(last_raw.split())[:200]) if last_raw else ""
        fail_entry = {
            "phase": "verify",
            "batch_size": len(batch_items),
            "item_ids": [str(c["candidate_id"]) for c in batch_items],
            "reason": err_text[:240],
            "raw_excerpt": excerpt,
        }
        return [], cost_acc, [fail_entry], {str(c["candidate_id"]): reason_tag for c in batch_items}

    if batches:
        with sanitized_llm_workspace(target_repo, out_dir=out_dir, respect_gitignore=respect_gitignore) as llm_cwd:
            workers = max(1, min(int(llm_jobs), len(batches)))
            next_idx = 0
            in_flight: dict[concurrent.futures.Future[Any], list[dict[str, Any]]] = {}

            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                while next_idx < len(batches) or in_flight:
                    while next_idx < len(batches) and len(in_flight) < workers:
                        if deadline is not None and time.monotonic() >= deadline:
                            for rem in batches[next_idx:]:
                                for c in rem:
                                    unverified_reasons[str(c["candidate_id"])] = "time_budget"
                            next_idx = len(batches)
                            break
                        b = batches[next_idx]
                        next_idx += 1
                        in_flight[pool.submit(_run_batch_with_bisection, b, 0)] = b

                    if not in_flight:
                        break

                    done, _ = concurrent.futures.wait(in_flight.keys(), return_when=concurrent.futures.FIRST_COMPLETED)
                    for fut in done:
                        batch_items = in_flight.pop(fut)
                        try:
                            parsed_list, b_cost, b_fails, b_reasons = fut.result()
                        except Exception as exc:
                            parsed_list = []
                            b_cost = None
                            b_fails = [
                                {
                                    "phase": "verify",
                                    "batch_size": len(batch_items),
                                    "item_ids": [str(c["candidate_id"]) for c in batch_items],
                                    "reason": str(exc)[:240],
                                    "raw_excerpt": "",
                                }
                            ]
                            b_reasons = {str(c["candidate_id"]): f"batch_failed:{str(exc)[:120]}" for c in batch_items}

                        if b_cost is not None:
                            total_cost += b_cost
                            has_cost = True
                        if b_fails:
                            failed_batches += len(b_fails)
                            batch_failures.extend(b_fails)
                            for fe in b_fails:
                                print(
                                    f"[WARN][verify] Lot de {fe['batch_size']} candidat(s) en échec après bissection/relance : {fe['reason']}",
                                    file=sys.stderr,
                                )
                        unverified_reasons.update(b_reasons)

                        for raw_v in parsed_list:
                            ref_id = str(raw_v.get("ref") or "").strip()
                            if ref_id not in cand_by_id:
                                continue
                            cand = cand_by_id[ref_id]
                            # R6: validate proof traces against the REAL target_repo
                            validated = validate_trace(raw_v, cand, surface_data, target_repo)
                            # R5: never allow REFUTED in a file flagged for prompt-injection (CWE-1427)
                            trace_files_v = {str(cand.get("file") or "")} | {
                                str(st.get("file") or "") for st in (validated.get("trace") or []) if isinstance(st, dict)
                            }
                            if validated.get("verdict") == "REFUTED" and (trace_files_v & prompt_injection_files):
                                validated["verdict"] = "UNCERTAIN"
                                validated["downgrade_reason"] = (
                                    "fichier signalé pour injection de prompt (CWE-1427) : verdict REFUTED interdit"
                                )
                            validated["fingerprint"] = compute_verified_fingerprint(validated, cand)
                            results_by_id[ref_id] = validated
                            unverified_reasons.pop(ref_id, None)
                            ckey = make_verify_cache_key(ref_id, provider=provider, model=model, skill_text=skill_text)
                            with db_lock:
                                save_verify_cache(db_path, ckey, validated, str(cand.get("file") or ""), current_hashes)

    total_dur = round(time.monotonic() - t_start, 2)

    # Build exhaustive unverified candidates list (R1: zero candidate ever vanishes)
    unverified_list: list[dict[str, Any]] = []
    for c in candidates:
        cid = str(c["candidate_id"])
        if cid in results_by_id:
            continue
        unverified_list.append(
            {
                "candidate_id": cid,
                "rule_id": str(c.get("rule_id") or ""),
                "file": str(c.get("file") or "N/A"),
                "line": c.get("line"),
                "cwe": list(c.get("cwe") or []),
                "message": str(c.get("message") or ""),
                "reason": unverified_reasons.get(cid, "omitted_by_llm"),
            }
        )
    for tc in trimmed_candidates:
        if isinstance(tc, dict):
            unverified_list.append(
                {
                    "candidate_id": str(tc.get("candidate_id") or ""),
                    "rule_id": str(tc.get("rule_id") or ""),
                    "file": str(tc.get("file") or "N/A"),
                    "line": tc.get("line"),
                    "cwe": list(tc.get("cwe") or []),
                    "message": str(tc.get("message") or ""),
                    "reason": str(tc.get("reason") or "cap_exceeded"),
                }
            )

    # 3. Persist verified-candidates.json
    verdicts_list = [results_by_id[c["candidate_id"]] for c in candidates if c["candidate_id"] in results_by_id]
    confirmed_cnt = sum(1 for v in verdicts_list if v.get("verdict") == "CONFIRMED")
    refuted_cnt = sum(1 for v in verdicts_list if v.get("verdict") == "REFUTED")
    uncertain_cnt = sum(1 for v in verdicts_list if v.get("verdict") == "UNCERTAIN")

    verified_doc = {
        "schema_version": "1.0",
        "generated_at": _utc_now(),
        "summary": {
            "total_candidates": len(candidates),
            "verified": len(verdicts_list),
            "unverified": len(unverified_list),
            "cached": cached_count,
            "confirmed": confirmed_cnt,
            "refuted": refuted_cnt,
            "uncertain": uncertain_cnt,
            "batches": executed_batches,
            "failed_batches": failed_batches,
            "duration_s": total_dur,
            "cost_usd": round(total_cost, 6) if has_cost else None,
        },
        "verdicts": verdicts_list,
        "unverified": unverified_list,
    }
    (out_dir / "verified-candidates.json").write_text(
        json.dumps(verified_doc, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    # 4. Update coverage.json (R1 + R3)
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
    cand_cov = coverage.setdefault("candidates", {})
    cand_cov["total"] = len(candidates)
    cand_cov["verified"] = len(verdicts_list)
    cand_cov["confirmed"] = confirmed_cnt
    cand_cov["refuted"] = refuted_cnt
    cand_cov["uncertain"] = uncertain_cnt
    cand_cov["unverified_count"] = len(unverified_list)
    cand_cov["unverified"] = unverified_list
    llm_cov = coverage.setdefault("llm", {})
    llm_cov["batches"] = int(llm_cov.get("batches") or 0) + executed_batches
    llm_cov["failed_batches"] = int(llm_cov.get("failed_batches") or 0) + failed_batches
    existing_fails = llm_cov.get("batch_failures") if isinstance(llm_cov.get("batch_failures"), list) else []
    llm_cov["batch_failures"] = existing_fails + batch_failures
    llm_cov["duration_s"] = round(float(llm_cov.get("duration_s") or 0.0) + total_dur, 2)
    if has_cost:
        llm_cov["cost_usd"] = round(float(llm_cov.get("cost_usd") or 0.0) + total_cost, 6)
    coverage_path.write_text(json.dumps(coverage, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # 5. Merge CONFIRMED and UNCERTAIN verdicts into findings-compact.json (REFUTED never displayed / never removes detect)
    compact_path = out_dir / "findings-compact.json"
    if compact_path.is_file():
        compact = json.loads(compact_path.read_text(encoding="utf-8"))
        findings = list(compact.get("findings") or [])
        existing_fps = {str(f.get("fingerprint") or "") for f in findings if f.get("fingerprint")}
        next_idx = len(findings) + 1

        for v in verdicts_list:
            if v.get("verdict") not in ("CONFIRMED", "UNCERTAIN"):
                continue
            fp = str(v.get("fingerprint") or "")
            if fp and fp in existing_fps:
                continue
            cand = cand_by_id.get(str(v.get("ref") or ""), {})
            finding_cat = "logic" if cand.get("source") == "sink-inventory" else "sast"
            sev = str(v.get("contextual_severity") or v.get("base_severity") or "MEDIUM")
            note_extra = f" ({v['downgrade_reason']})" if v.get("downgrade_reason") else ""
            msg = str(v.get("missing_control") or cand.get("message") or v.get("vuln_class") or "Constat vérifié")
            findings.append(
                {
                    "id": f"F-{next_idx:03d}",
                    "fingerprint": fp,
                    "scanner": "llm-verify",
                    "category": finding_cat,
                    "severity": sev,
                    "rule_id": str(cand.get("rule_id") or f"verify.{v.get('vuln_class', 'other')}"),
                    "file": str(cand.get("file") or "N/A"),
                    "line": cand.get("line"),
                    "end_line": cand.get("line"),
                    "message": f"[{v['verdict']}] {msg}{note_extra}",
                    "cwe": list(v.get("cwe") or []),
                    "help_uri": "",
                    "snippet": str(cand.get("snippet") or ""),
                    "verdict": v["verdict"],
                    "vuln_class": v.get("vuln_class"),
                    "trace": v.get("trace") or [],
                    "preconditions": v.get("preconditions") or "",
                    "missing_control": v.get("missing_control") or "",
                    "remediation": v.get("remediation") or "",
                    "uninventoried_entry": bool(v.get("uninventoried_entry")),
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
        for f in findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
            by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
            by_sc[f["scanner"]] = by_sc.get(f["scanner"], 0) + 1
        summary["by_severity"] = by_sev
        summary["by_category"] = by_cat
        summary["by_scanner"] = by_sc
        compact_path.write_text(json.dumps(compact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(
        f"[verify] {len(verdicts_list)}/{len(candidates)} candidats vérifiés "
        f"(CONFIRMED={confirmed_cnt}, UNCERTAIN={uncertain_cnt}, REFUTED={refuted_cnt}, "
        f"cache={cached_count}, lots_échoués={failed_batches}, durée={total_dur}s)"
    )
    return verified_doc["summary"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parallel LLM candidate verification with trace checks (D4)")
    parser.add_argument("--target-repo", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--skills-dir", type=Path, required=True)
    parser.add_argument("--provider", type=str, default=None)
    parser.add_argument("--llm-cmd", type=str, default=None)
    parser.add_argument("--model", type=str, default=None)
    parser.add_argument("--effort", type=str, default=None)
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    parser.add_argument("--llm-jobs", type=int, default=DEFAULT_LLM_JOBS)
    parser.add_argument("--batch-timeout", type=str, default="5m")
    parser.add_argument("--time-budget-s", type=float, default=None)
    parser.add_argument("--no-gitignore", action="store_true")
    args = parser.parse_args(argv)

    verify_candidates(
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
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
