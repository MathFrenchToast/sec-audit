"""Lightweight SQLite + JSON living issue tracker for sec-audit.

Provides:
- Stable SHA-256 fingerprints resilient to line shifts
- Per-file SHA-256 tracking and multi-file invalidation (`related_files`)
- Issue lifecycle transitions: NEW, OPEN, REOPENED, NEEDS_RECHECK, FIXED, FALSE_POSITIVE, ACCEPTED_RISK
- Auto-closure of fixed issues (only for scanners that ran cleanly in the current run)
- Deterministic JSON snapshot (`issues-state.json`) alongside SQLite (`sec-audit.db`)
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import re
import sqlite3
import subprocess
import sys
from collections import Counter
from contextlib import contextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Sequence

VALID_STATUSES = (
    "NEW",
    "OPEN",
    "REOPENED",
    "NEEDS_RECHECK",
    "FIXED",
    "FALSE_POSITIVE",
    "ACCEPTED_RISK",
)
ACTIVE_STATUSES = ("NEW", "OPEN", "REOPENED", "NEEDS_RECHECK")
SUPPRESSED_STATUSES = ("FALSE_POSITIVE", "ACCEPTED_RISK")

DEFAULT_HASH_SKIP_DIRS = {
    ".git",
    ".audit-report",
    "node_modules",
    "vendor",
    "dist",
    "dev-dist",
    "build",
    "target",
    "out",
    "coverage",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".pytest_cache",
    ".next",
    ".nuxt",
    "bin",
    "obj",
}

CORE_SECURITY_KEYWORDS = frozenset(
    {
        "security",
        "auth",
        "authentication",
        "authorization",
        "middleware",
        "middlewares",
        "route",
        "routes",
        "router",
        "routing",
        "firewall",
        "guard",
        "guards",
        "rbac",
        "acl",
        "permission",
        "permissions",
        "jwt",
        "session",
        "sessions",
        "oauth",
        "oidc",
        "csrf",
        "cors",
    }
)
CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
SEGMENT_TOKEN_SPLIT_RE = re.compile(r"[._\-/]+")


def is_core_security_path(rel_path: str) -> bool:
    """Detect security/auth/routing paths by tokenizing path segments (with camelCase splitting).

    Note: `lib/sessionStorage.ts` tokenizes to `session` + `storage` and intentionally returns True.
    """
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
    if not parts:
        return False
    # Strip final file extension only on the filename segment
    last = parts[-1]
    if "." in last and not last.startswith("."):
        parts[-1] = last.rsplit(".", 1)[0]

    tokens: set[str] = set()
    for part in parts:
        for sub in SEGMENT_TOKEN_SPLIT_RE.split(part):
            if not sub:
                continue
            camel = CAMEL_SPLIT_RE.sub(r"\1 \2", sub)
            for tok in camel.split():
                tokens.add(tok.lower())
    return bool(tokens & CORE_SECURITY_KEYWORDS)

LINE_PREFIX_RE = re.compile(r"^\s*\d+\s*:\s*")
DAST_COUNT_SUFFIX_RE = re.compile(r"\s*\(\+\d+\)$")
TRIAGE_JSON_BLOCK_RE = re.compile(
    r"```(?:json\s+sec-audit-triage|sec-audit-triage)\s*\n(.*?)\n```",
    re.DOTALL | re.IGNORECASE,
)
FINDING_ID_RANGE_RE = re.compile(r"F-(\d+)\s*(?:\.\.|–|-|à)\s*F?-?(\d+)", re.IGNORECASE)
FINDING_ID_SINGLE_RE = re.compile(r"\bF-(\d+)\b", re.IGNORECASE)
EXACT_SINGLE_ID_RE = re.compile(r"^F-(\d+)$", re.IGNORECASE)
LLM_META_HEADER_RE = re.compile(r"<!--\s*sec-audit:\s*([^>]+?)\s*-->")
MAX_MARKDOWN_RANGE_EXPANSION = 10
MAX_HASH_FILE_BYTES = 2_000_000


def extract_llm_output_meta(text: str) -> dict[str, str]:
    """Parse `<!-- sec-audit: key=value ... -->` metadata header from an LLM output Markdown file."""
    for line in text.splitlines()[:5]:
        m = LLM_META_HEADER_RE.search(line)
        if m:
            meta: dict[str, str] = {}
            for token in m.group(1).split():
                if "=" in token:
                    k, v = token.split("=", 1)
                    meta[k.strip()] = v.strip()
            return meta
    return {}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _today_utc() -> date:
    return datetime.now(timezone.utc).date()


def parse_iso_date(value: str) -> str:
    """Validate strict ISO-8601 date YYYY-MM-DD (rejects e.g. '2026-2-1')."""
    text = value.strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        raise argparse.ArgumentTypeError(
            f"Date d'expiration invalide : {value!r} (format ISO strict attendu : YYYY-MM-DD)."
        )
    try:
        parsed = date.fromisoformat(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Date d'expiration invalide : {value!r} ({exc})."
        ) from exc
    return parsed.isoformat()


def _sha256_file(path: Path) -> str | None:
    try:
        if not path.is_file() or path.stat().st_size > MAX_HASH_FILE_BYTES:
            return None
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _load_ignore_patterns(src_dir: Path, include_gitignore: bool = False) -> tuple[set[str], list[str]]:
    ignored_dirs = set(DEFAULT_HASH_SKIP_DIRS)
    glob_patterns: list[str] = []
    sources: list[Path] = []
    if include_gitignore:
        sources.append(src_dir / ".gitignore")
    sources.append(src_dir / ".sec-auditignore")

    for ignore_file in sources:
        if not ignore_file.is_file():
            continue
        for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = raw.split("#", 1)[0].strip()
            if not clean or clean.startswith("!"):
                continue
            clean = clean.lstrip("/").rstrip("/")
            if not clean:
                continue
            if any(ch in clean for ch in ("*", "?", "[")):
                glob_patterns.append(clean)
            else:
                ignored_dirs.add(clean)
    return ignored_dirs, glob_patterns


def _matches_ignore(rel: str, name: str, skip_dirs: set[str], glob_patterns: list[str]) -> bool:
    if name in skip_dirs or rel in skip_dirs:
        return True
    parts = rel.split("/")
    if any(p in skip_dirs for p in parts):
        return True
    for pat in glob_patterns:
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat):
            return True
        # Match directory prefix globs (e.g. apps/*/gen matching apps/web/gen/file.ts)
        for idx in range(1, len(parts)):
            if fnmatch.fnmatch("/".join(parts[:idx]), pat):
                return True
    return False


def _git_list_non_ignored_files(src_dir: Path) -> list[str] | None:
    """Use `git ls-files` (respecting root + nested .gitignore and submodules) if src_dir is a git work tree."""
    try:
        res = subprocess.run(
            ["git", "-C", str(src_dir), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            capture_output=True,
            timeout=15,
            check=False,
        )
        if res.returncode != 0:
            return None
        return [p for p in res.stdout.decode("utf-8", errors="replace").split("\0") if p]
    except (OSError, subprocess.SubprocessError):
        return None


def scan_file_hashes(src_dir: Path | None, respect_gitignore: bool = True) -> dict[str, str]:
    """Compute SHA-256 hashes for all non-excluded source files under src_dir."""
    if src_dir is None or not src_dir.is_dir():
        return {}
    root = src_dir.resolve()
    hashes: dict[str, str] = {}

    if respect_gitignore:
        git_files = _git_list_non_ignored_files(root)
        if git_files is not None:
            skip_dirs, glob_patterns = _load_ignore_patterns(root, include_gitignore=False)
            for rel in sorted(git_files):
                name = Path(rel).name
                if name.endswith((".min.js", ".min.css", ".bundle.js", ".map")):
                    continue
                if _matches_ignore(rel, name, skip_dirs, glob_patterns):
                    continue
                entry = root / rel
                if entry.is_symlink() or not entry.is_file():
                    continue
                digest = _sha256_file(entry)
                if digest is not None:
                    hashes[rel] = digest
            return hashes

    skip_dirs, glob_patterns = _load_ignore_patterns(root, include_gitignore=respect_gitignore)

    def walk(directory: Path) -> None:
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for entry in entries:
            name = entry.name
            if entry.is_symlink():
                continue
            rel = entry.relative_to(root).as_posix()
            if _matches_ignore(rel, name, skip_dirs, glob_patterns):
                continue
            if entry.is_dir():
                walk(entry)
            elif entry.is_file():
                if name.endswith((".min.js", ".min.css", ".bundle.js", ".map")):
                    continue
                digest = _sha256_file(entry)
                if digest is not None:
                    hashes[rel] = digest

    walk(root)
    return hashes


def _detect_git_commit(src_dir: Path | None) -> str | None:
    if src_dir is None or not src_dir.is_dir():
        return None
    try:
        res = subprocess.run(
            ["git", "-C", str(src_dir), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _extract_normalized_code_line(finding: dict[str, Any]) -> str:
    """Extract a line-shift-resilient code line signature from a finding snippet."""
    snippet = str(finding.get("snippet") or "").strip()
    if not snippet or snippet.startswith("[REDACTED"):
        return ""
    target_line = finding.get("line")
    lines = snippet.splitlines()
    chosen = ""
    if isinstance(target_line, int):
        prefix = f"{target_line}:"
        for ln in lines:
            if ln.strip().startswith(prefix):
                chosen = LINE_PREFIX_RE.sub("", ln)
                break
    if not chosen:
        chosen = LINE_PREFIX_RE.sub("", lines[len(lines) // 2])
    return " ".join(chosen.split())[:160]


def compute_fingerprint(finding: dict[str, Any]) -> str:
    """Compute a stable 16-char SHA-256 fingerprint for a normalized finding."""
    scanner = str(finding.get("scanner") or "")
    category = str(finding.get("category") or "")
    rule_id = str(finding.get("rule_id") or "")
    file_path = str(finding.get("file") or "")

    if category in ("sast", "iac"):
        code_sig = _extract_normalized_code_line(finding)
        if code_sig:
            key = f"{scanner}|{rule_id}|{file_path}|{code_sig}"
        else:
            key = f"{scanner}|{rule_id}|{file_path}|{finding.get('line') or 0}"
    elif category == "secret":
        # Never hash raw secrets (already redacted); use scanner/rule/file/line
        key = f"{scanner}|{rule_id}|{file_path}|{finding.get('line') or 0}"
    elif category in ("sca", "license"):
        msg_sig = " ".join(str(finding.get("message") or "").split())[:80]
        key = f"{scanner}|{rule_id}|{file_path}|{msg_sig}"
    elif category == "dast":
        clean_loc = DAST_COUNT_SUFFIX_RE.sub("", file_path)
        key = f"{scanner}|{rule_id}|{clean_loc}"
    else:
        key = f"{scanner}|{rule_id}|{file_path}|{finding.get('line') or 0}"

    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


@contextmanager
def _connect(db_path: Path) -> Iterator[sqlite3.Connection]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (
                run_id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                project TEXT NOT NULL,
                git_commit TEXT,
                scanners_json TEXT NOT NULL,
                total_findings INTEGER NOT NULL DEFAULT 0,
                new_count INTEGER NOT NULL DEFAULT 0,
                open_count INTEGER NOT NULL DEFAULT 0,
                reopened_count INTEGER NOT NULL DEFAULT 0,
                recheck_count INTEGER NOT NULL DEFAULT 0,
                fixed_count INTEGER NOT NULL DEFAULT 0,
                suppressed_count INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS file_hashes (
                file_path TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                last_run_id INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS issues (
                fingerprint TEXT PRIMARY KEY,
                scanner TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                file TEXT NOT NULL,
                line INTEGER,
                message TEXT NOT NULL,
                cwe_json TEXT NOT NULL,
                snippet TEXT NOT NULL,
                status TEXT NOT NULL,
                triage_status TEXT,
                triage_reason TEXT,
                expires_at TEXT,
                related_files_json TEXT NOT NULL,
                related_hashes_json TEXT NOT NULL,
                first_seen_run_id INTEGER NOT NULL,
                last_seen_run_id INTEGER NOT NULL,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                closed_at TEXT
            );
            """
        )
        # Idempotent schema migration via PRAGMA user_version (D4 / ADR-013)
        user_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if user_ver < 2:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS verify_cache (
                    candidate_id TEXT PRIMARY KEY,
                    trace_hashes_json TEXT NOT NULL,
                    verdict_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                PRAGMA user_version = 2;
                """
            )
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _related_files_changed(
    related_files: list[str],
    saved_hashes: dict[str, str],
    current_hashes: dict[str, str],
) -> bool:
    if not current_hashes:
        return False
    for rf in related_files:
        if not rf or rf == "N/A":
            continue
        old_h = saved_hashes.get(rf)
        new_h = current_hashes.get(rf)
        if old_h is not None and old_h != new_h:
            return True
    return False


def _is_expired(expires_at: str | None) -> bool:
    if not expires_at:
        return False
    text = str(expires_at).strip()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return True
    try:
        return date.fromisoformat(text) < _today_utc()
    except ValueError:
        return True


def export_state_json(conn: sqlite3.Connection, out_path: Path) -> Path:
    """Export deterministic JSON snapshot of runs and issues (Git/CI friendly)."""
    runs = [dict(r) for r in conn.execute("SELECT * FROM runs ORDER BY run_id DESC LIMIT 20").fetchall()]
    issues_rows = conn.execute(
        "SELECT * FROM issues ORDER BY status, severity, file, rule_id, fingerprint"
    ).fetchall()
    issues: list[dict[str, Any]] = []
    for row in issues_rows:
        item = dict(row)
        item["cwe"] = json.loads(item.pop("cwe_json") or "[]")
        item["related_files"] = json.loads(item.pop("related_files_json") or "[]")
        item["related_hashes"] = json.loads(item.pop("related_hashes_json") or "{}")
        issues.append(item)

    payload = {
        "schema_version": "1.0",
        "exported_at": _utc_now(),
        "runs_count": conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0],
        "recent_runs": runs,
        "issues": issues,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out_path


def sync_findings_to_db(
    db_path: Path,
    out_dir: Path,
    src_dir: Path | None = None,
    project_name: str | None = None,
    respect_gitignore: bool = True,
    reuse_run: bool = False,
) -> dict[str, Any]:
    """Synchronize `<out_dir>/findings-compact.json` with SQLite DB, compute delta, and export JSON state."""
    compact_path = out_dir / "findings-compact.json"
    if not compact_path.is_file():
        raise FileNotFoundError(f"{compact_path} introuvable.")

    compact = json.loads(compact_path.read_text(encoding="utf-8"))
    project = project_name or str(compact.get("project") or "target-project")
    findings: list[dict[str, Any]] = compact.get("findings") or []
    scanner_status: dict[str, str] = (compact.get("summary") or {}).get("scanner_status") or {}
    ok_scanners = {k for k, v in scanner_status.items() if v == "ok"}

    now = _utc_now()
    git_commit = _detect_git_commit(src_dir)
    current_hashes = scan_file_hashes(src_dir, respect_gitignore=respect_gitignore)

    with _connect(db_path) as conn:
        prev_run_count = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
        is_first_run = prev_run_count == 0

        # Compute changed files relative to previous file_hashes snapshot
        prev_hashes = {
            row["file_path"]: row["sha256"]
            for row in conn.execute("SELECT file_path, sha256 FROM file_hashes").fetchall()
        }
        changed_files: list[str] = []
        if not is_first_run and current_hashes:
            for fpath, digest in current_hashes.items():
                if prev_hashes.get(fpath) != digest:
                    changed_files.append(fpath)
            for old_path in prev_hashes:
                if old_path not in current_hashes:
                    changed_files.append(old_path)
            changed_files.sort()

        surface_files: set[str] = set()
        surface_path = out_dir / "surface.json"
        if surface_path.is_file():
            try:
                sdata = json.loads(surface_path.read_text(encoding="utf-8"))
                for key in ("endpoints", "sinks", "entrypoints_other"):
                    for item in sdata.get(key) or []:
                        fp_s = str(item.get("file") or "").strip()
                        if fp_s:
                            surface_files.add(fp_s)
            except (OSError, json.JSONDecodeError):
                surface_files = set()

        if surface_files:
            core_security_changed = any(p in surface_files for p in changed_files)
        else:
            core_security_changed = any(is_core_security_path(p) for p in changed_files)

        latest_row = conn.execute("SELECT run_id FROM runs ORDER BY run_id DESC LIMIT 1").fetchone()
        if reuse_run and latest_row is not None:
            run_id = int(latest_row["run_id"])
            conn.execute(
                "UPDATE runs SET total_findings = ?, scanners_json = ? WHERE run_id = ?",
                (len(findings), json.dumps(scanner_status, sort_keys=True), run_id),
            )
        else:
            cur = conn.execute(
                "INSERT INTO runs (created_at, project, git_commit, scanners_json, total_findings) VALUES (?, ?, ?, ?, ?)",
                (now, project, git_commit, json.dumps(scanner_status, sort_keys=True), len(findings)),
            )
            run_id = int(cur.lastrowid)

        # Refresh file_hashes snapshot
        if current_hashes:
            conn.execute("DELETE FROM file_hashes")
            conn.executemany(
                "INSERT INTO file_hashes (file_path, sha256, last_run_id, updated_at) VALUES (?, ?, ?, ?)",
                [(fp, h, run_id, now) for fp, h in current_hashes.items()],
            )

        existing_issues = {
            row["fingerprint"]: dict(row)
            for row in conn.execute("SELECT * FROM issues").fetchall()
        }

        seen_fps: set[str] = set()
        fp_occurrences: Counter[str] = Counter()
        counts = {"new": 0, "open": 0, "reopened": 0, "needs_recheck": 0, "fixed": 0, "suppressed_by_db": 0}

        for f in findings:
            pre_fp = (
                str(f.get("fingerprint") or "").strip()
                if str(f.get("scanner") or "") in ("llm-logic", "llm-verify")
                else ""
            )
            base_fp = pre_fp or compute_fingerprint(f)
            occ = fp_occurrences[base_fp]
            fp_occurrences[base_fp] += 1
            fp = base_fp if occ == 0 else hashlib.sha256(f"{base_fp}#{occ}".encode("utf-8")).hexdigest()[:16]
            while fp in seen_fps:
                occ += 1
                fp = hashlib.sha256(f"{base_fp}#{occ}".encode("utf-8")).hexdigest()[:16]
            f["fingerprint"] = fp
            seen_fps.add(fp)

            file_path = str(f.get("file") or "N/A")
            default_rel_files = [file_path] if file_path in current_hashes else []
            for st in f.get("trace") or []:
                if isinstance(st, dict) and st.get("file"):
                    tf = str(st["file"])
                    if tf in current_hashes and tf not in default_rel_files:
                        default_rel_files.append(tf)
            default_rel_hashes = {rf: current_hashes[rf] for rf in default_rel_files if rf in current_hashes}

            prev = existing_issues.get(fp)
            if prev is None:
                status = "NEW"
                counts["new"] += 1
                triage_status = None
                triage_reason = None
                related_files = default_rel_files
                conn.execute(
                    """
                    INSERT INTO issues (
                        fingerprint, scanner, category, severity, rule_id, file, line, message,
                        cwe_json, snippet, status, triage_status, triage_reason, expires_at,
                        related_files_json, related_hashes_json,
                        first_seen_run_id, last_seen_run_id, first_seen_at, last_seen_at, closed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        fp,
                        str(f.get("scanner") or ""),
                        str(f.get("category") or ""),
                        str(f.get("severity") or "INFO"),
                        str(f.get("rule_id") or ""),
                        file_path,
                        f.get("line"),
                        str(f.get("message") or ""),
                        json.dumps(f.get("cwe") or []),
                        str(f.get("snippet") or ""),
                        status,
                        None,
                        None,
                        None,
                        json.dumps(related_files),
                        json.dumps(default_rel_hashes),
                        run_id,
                        run_id,
                        now,
                        now,
                    ),
                )
            else:
                prev_status = str(prev["status"])
                triage_status = prev["triage_status"]
                triage_reason = prev["triage_reason"]
                related_files = json.loads(prev["related_files_json"] or "[]") or default_rel_files
                saved_hashes = json.loads(prev["related_hashes_json"] or "{}")
                rel_changed = _related_files_changed(related_files, saved_hashes, current_hashes)
                expired = _is_expired(prev["expires_at"])

                if prev_status == "FIXED":
                    status = "REOPENED"
                    counts["reopened"] += 1
                elif prev_status in SUPPRESSED_STATUSES:
                    if expired or rel_changed:
                        status = "NEEDS_RECHECK"
                        counts["needs_recheck"] += 1
                    else:
                        status = prev_status
                        counts["suppressed_by_db"] += 1
                elif prev_status == "NEEDS_RECHECK":
                    status = "NEEDS_RECHECK"
                    counts["needs_recheck"] += 1
                else:
                    if rel_changed and triage_status:
                        status = "NEEDS_RECHECK"
                        counts["needs_recheck"] += 1
                    else:
                        status = "OPEN"
                        counts["open"] += 1

                updated_hashes = {rf: current_hashes[rf] for rf in related_files if rf in current_hashes} or saved_hashes
                conn.execute(
                    """
                    UPDATE issues
                    SET severity = ?, line = ?, message = ?, snippet = ?, status = ?,
                        related_hashes_json = ?, last_seen_run_id = ?, last_seen_at = ?, closed_at = NULL
                    WHERE fingerprint = ?
                    """,
                    (
                        str(f.get("severity") or prev["severity"]),
                        f.get("line"),
                        str(f.get("message") or prev["message"]),
                        str(f.get("snippet") or prev["snippet"]),
                        status,
                        json.dumps(updated_hashes),
                        run_id,
                        now,
                        fp,
                    ),
                )

            f["lifecycle_status"] = status
            f["triage_status"] = triage_status
            f["triage_reason"] = triage_reason
            f["related_files"] = related_files

        # Auto-close issues no longer present, ONLY for deterministic scanners that ran cleanly.
        # LLM logic/verify findings are non-deterministic: never auto-close when absent;
        # mark NEEDS_RECHECK if any file in their evidence/trace chain changed (ADR-013 / D5).
        fixed_issues: list[dict[str, Any]] = []
        for fp, prev in existing_issues.items():
            if fp in seen_fps:
                continue
            if prev["category"] == "logic" or prev["scanner"] in ("llm-logic", "llm-verify"):
                if prev["status"] in ACTIVE_STATUSES or prev["status"] in SUPPRESSED_STATUSES:
                    rel_files_prev = json.loads(prev["related_files_json"] or "[]")
                    saved_hashes_prev = json.loads(prev["related_hashes_json"] or "{}")
                    if _related_files_changed(rel_files_prev, saved_hashes_prev, current_hashes):
                        conn.execute(
                            "UPDATE issues SET status = 'NEEDS_RECHECK', last_seen_at = ? WHERE fingerprint = ?",
                            (now, fp),
                        )
                        counts["needs_recheck"] += 1
                continue
            if prev["status"] not in ACTIVE_STATUSES:
                continue
            if prev["scanner"] not in ok_scanners:
                continue
            conn.execute(
                "UPDATE issues SET status = 'FIXED', closed_at = ?, last_seen_at = ? WHERE fingerprint = ?",
                (now, now, fp),
            )
            counts["fixed"] += 1
            fixed_issues.append(
                {
                    "fingerprint": fp,
                    "scanner": prev["scanner"],
                    "category": prev["category"],
                    "severity": prev["severity"],
                    "rule_id": prev["rule_id"],
                    "file": prev["file"],
                    "line": prev["line"],
                }
            )

        conn.execute(
            """
            UPDATE runs
            SET new_count = ?, open_count = ?, reopened_count = ?, recheck_count = ?, fixed_count = ?, suppressed_count = ?
            WHERE run_id = ?
            """,
            (
                counts["new"],
                counts["open"],
                counts["reopened"],
                counts["needs_recheck"],
                counts["fixed"],
                counts["suppressed_by_db"],
                run_id,
            ),
        )

        state_json = export_state_json(conn, out_dir / "issues-state.json")

    delta = {
        "run_id": run_id,
        "is_first_run": is_first_run,
        "git_commit": git_commit,
        "db_path": str(db_path),
        "state_json": str(state_json),
        "new": counts["new"],
        "open": counts["open"],
        "reopened": counts["reopened"],
        "needs_recheck": counts["needs_recheck"],
        "fixed": counts["fixed"],
        "suppressed_by_db": counts["suppressed_by_db"],
        "changed_files_count": len(changed_files),
        "changed_files": changed_files[:100],
        "core_security_changed": core_security_changed,
        "fixed_issues": fixed_issues,
    }
    compact["delta"] = delta
    compact_path.write_text(json.dumps(compact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return delta


def list_issues(db_path: Path, statuses: Sequence[str] | None = None) -> list[dict[str, Any]]:
    """Return issues from SQLite filtered optionally by status."""
    if not db_path.is_file():
        return []
    with _connect(db_path) as conn:
        if statuses:
            placeholders = ",".join("?" for _ in statuses)
            rows = conn.execute(
                f"SELECT * FROM issues WHERE status IN ({placeholders}) ORDER BY status, severity, file, rule_id",
                tuple(statuses),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM issues ORDER BY status, severity, file, rule_id"
            ).fetchall()
    result: list[dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        item["cwe"] = json.loads(item.pop("cwe_json") or "[]")
        item["related_files"] = json.loads(item.pop("related_files_json") or "[]")
        item["related_hashes"] = json.loads(item.pop("related_hashes_json") or "{}")
        result.append(item)
    return result


def set_issue_status(
    db_path: Path,
    identifier: str,
    status: str,
    reason: str | None = None,
    expires_at: str | None = None,
    related_files: Sequence[str] | None = None,
    src_dir: Path | None = None,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    """Update an issue's status/decision (supports fingerprint prefix or F-NNN ID from findings-compact.json)."""
    status_up = status.upper()
    if status_up not in VALID_STATUSES:
        raise ValueError(f"Statut invalide : {status!r} (attendus : {', '.join(VALID_STATUSES)})")

    if expires_at is not None:
        try:
            expires_at = parse_iso_date(expires_at)
        except argparse.ArgumentTypeError as exc:
            raise ValueError(str(exc)) from exc

    if not db_path.is_file():
        raise FileNotFoundError(f"Base SQLite introuvable : {db_path}. Lancez d'abord un scan.")

    target_fp = identifier.strip()
    if out_dir and re.match(r"^F-\d+$", target_fp, re.IGNORECASE):
        compact_path = out_dir / "findings-compact.json"
        if compact_path.is_file():
            compact = json.loads(compact_path.read_text(encoding="utf-8"))
            for f in compact.get("findings") or []:
                if str(f.get("id", "")).upper() == target_fp.upper() and f.get("fingerprint"):
                    target_fp = str(f["fingerprint"])
                    break

    now = _utc_now()
    current_hashes = scan_file_hashes(src_dir)

    with _connect(db_path) as conn:
        matches = conn.execute(
            "SELECT * FROM issues WHERE fingerprint LIKE ?",
            (f"{target_fp}%",),
        ).fetchall()
        if not matches:
            raise KeyError(f"Aucune issue trouvée pour l'identifiant {identifier!r}.")
        if len(matches) > 1:
            fps = ", ".join(m["fingerprint"] for m in matches[:5])
            raise ValueError(f"Préfixe ambigu {identifier!r} ({len(matches)} correspondances : {fps}).")

        row = dict(matches[0])
        fp = row["fingerprint"]
        rel_files = list(dict.fromkeys(json.loads(row["related_files_json"] or "[]") + list(related_files or [])))
        if row["file"] and row["file"] not in rel_files and (not current_hashes or row["file"] in current_hashes):
            rel_files.insert(0, row["file"])

        saved_hashes = json.loads(row["related_hashes_json"] or "{}")
        for rf in rel_files:
            if rf in current_hashes:
                saved_hashes[rf] = current_hashes[rf]

        closed_at = now if status_up == "FIXED" else None
        conn.execute(
            """
            UPDATE issues
            SET status = ?, triage_status = 'HUMAN_OVERRIDE', triage_reason = ?, expires_at = ?,
                related_files_json = ?, related_hashes_json = ?, closed_at = ?, last_seen_at = ?
            WHERE fingerprint = ?
            """,
            (
                status_up,
                reason if reason is not None else row["triage_reason"],
                expires_at if expires_at is not None else row["expires_at"],
                json.dumps(rel_files),
                json.dumps(saved_hashes),
                closed_at,
                now,
                fp,
            ),
        )
        if out_dir:
            export_state_json(conn, out_dir / "issues-state.json")

        updated = dict(conn.execute("SELECT * FROM issues WHERE fingerprint = ?", (fp,)).fetchone())
        updated["related_files"] = rel_files
        return updated


def _expand_finding_ids(raw_id_expr: str, max_range: int = MAX_MARKDOWN_RANGE_EXPANSION) -> list[str]:
    """Expand Markdown table finding ID expressions (ranges capped at max_range items)."""
    ids: list[str] = []
    consumed = raw_id_expr
    for m in FINDING_ID_RANGE_RE.finditer(raw_id_expr):
        start, end = int(m.group(1)), int(m.group(2))
        span = end - start + 1
        if 0 < start <= end:
            if span > max_range:
                print(
                    f"[WARN][db] Plage d'IDs trop large ignorée dans TRIAGE.md ({m.group(0)} : {span} éléments > max {max_range}).",
                    file=sys.stderr,
                )
            else:
                width = max(3, len(m.group(1)))
                for num in range(start, end + 1):
                    ids.append(f"F-{num:0{width}d}")
        consumed = consumed.replace(m.group(0), " ")
    for m in FINDING_ID_SINGLE_RE.finditer(consumed):
        num = int(m.group(1))
        width = max(3, len(m.group(1)))
        ids.append(f"F-{num:0{width}d}")
    return list(dict.fromkeys(ids))


def _normalize_verdict(raw_verdict: str, action_required: bool | None = None) -> tuple[str, bool]:
    """Normalize a raw triage verdict string into (canonical_verdict, action_required)."""
    v = raw_verdict.upper().replace("_", " ").strip()
    if "NON ATTEIGNABLE" in v or "UNREACHABLE" in v or "PURGE" in v or "HYGIENE" in v or "HYGIÈNE" in v:
        return "NON_ATTEIGNABLE", True if action_required is None else bool(action_required)
    if "FAUX POSITIF" in v or "FALSE POSITIVE" in v:
        req = False if action_required is None else bool(action_required)
        return "FAUX_POSITIF", req
    if "VRAI POSITIF" in v or "TRUE POSITIVE" in v:
        return "VRAI_POSITIF", True
    if "CONFIRMER" in v or "CONFIRM" in v or "VERIFIER" in v or "VÉRIFIER" in v:
        return "A_CONFIRMER", True
    return "A_CONFIRMER", True


def parse_triage_markdown(triage_text: str) -> dict[str, dict[str, Any]]:
    """Extract per-finding triage verdicts from TRIAGE.md.

    Preferred: structured ```json sec-audit-triage``` block keyed by `fingerprint` (or single exact `F-NNN`,
    never range expansion). Fallback: Markdown table rows (ranges capped at 10 items).
    """
    entries: dict[str, dict[str, Any]] = {}

    # 1. Preferred: structured ```json sec-audit-triage``` block (no range expansion: 1 entry = 1 finding)
    block_match = TRIAGE_JSON_BLOCK_RE.search(triage_text)
    if block_match:
        try:
            parsed = json.loads(block_match.group(1).strip())
            if isinstance(parsed, list):
                for item in parsed:
                    if not isinstance(item, dict):
                        continue
                    fp = str(item.get("fingerprint") or "").strip()
                    raw_id = str(item.get("id") or "").strip()
                    key = ""
                    if fp:
                        key = fp
                    elif EXACT_SINGLE_ID_RE.match(raw_id):
                        num = int(EXACT_SINGLE_ID_RE.match(raw_id).group(1))  # type: ignore[union-attr]
                        key = f"F-{num:03d}"
                    else:
                        if raw_id:
                            print(
                                f"[WARN][db] Entrée JSON sec-audit-triage ignorée (pas de fingerprint et ID non unitaire : {raw_id!r}).",
                                file=sys.stderr,
                            )
                        continue
                    raw_action = item.get("action_required")
                    verdict, action_req = _normalize_verdict(
                        str(item.get("verdict") or ""),
                        raw_action if isinstance(raw_action, bool) else None,
                    )
                    reason = str(item.get("reason") or "").strip()
                    rel_files = [
                        str(p).strip()
                        for p in (item.get("related_files") or [])
                        if isinstance(p, str) and p.strip()
                    ]
                    raw_ev = item.get("evidence")
                    evidence = raw_ev if isinstance(raw_ev, list) else []
                    entries[key] = {
                        "fingerprint": fp or None,
                        "id": raw_id or None,
                        "verdict": verdict,
                        "action_required": action_req,
                        "reason": reason,
                        "related_files": rel_files,
                        "evidence": evidence,
                    }
                return entries
        except json.JSONDecodeError:
            pass

    # 2. Fallback: Markdown table rows (| F-001 | ... | FAUX POSITIF | ... | Justification |)
    for line in triage_text.splitlines():
        stripped = line.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 3 or all(set(c) <= {"-", ":", " "} for c in cells):
            continue
        ids = _expand_finding_ids(cells[0], max_range=MAX_MARKDOWN_RANGE_EXPANSION)
        if not ids:
            continue
        verdict_cell = ""
        for cell in cells[1:]:
            up = cell.upper()
            if any(
                tok in up
                for tok in ("VRAI POSITIF", "FAUX POSITIF", "NON ATTEIGNABLE", "CONFIRMER", "TRUE POSITIVE", "FALSE POSITIVE")
            ):
                verdict_cell = cell
                break
        if not verdict_cell:
            continue
        verdict, action_req = _normalize_verdict(verdict_cell)
        reason = cells[-1].replace("**", "").strip() if cells[-1] != verdict_cell else ""
        if verdict == "FAUX_POSITIF" and any(
            kw in (verdict_cell + " " + reason).lower()
            for kw in ("non atteignable", "purge", "lockfile", "requires-python", "package inutilis")
        ):
            verdict = "NON_ATTEIGNABLE"
            action_req = True
        for fid in ids:
            entries[fid] = {
                "fingerprint": None,
                "id": fid,
                "verdict": verdict,
                "action_required": action_req,
                "reason": reason[:300],
                "related_files": [],
                "evidence": [],
            }
    return entries


def validate_triage_evidence(
    evidence: Any,
    src_dir: Path | None = None,
) -> tuple[bool, str, list[str]]:
    """Deterministically validate LLM triage evidence citations: [{"file": "...", "line": N}].

    Every entry must reference a relative path without '..' inside src_dir with a line number in bounds.
    """
    if not isinstance(evidence, list) or not evidence:
        return False, "champ evidence absent ou vide", []

    verified_files: list[str] = []
    src_root = src_dir.resolve() if src_dir is not None else None

    for item in evidence:
        if not isinstance(item, dict):
            return False, "entrée evidence non structurée (objet attendu)", []
        raw_file = item.get("file")
        raw_line = item.get("line")
        if not isinstance(raw_file, str) or not raw_file.strip():
            return False, "champ evidence.file manquant", []
        if isinstance(raw_line, bool) or not isinstance(raw_line, int) or raw_line < 1:
            return False, f"champ evidence.line invalide ({raw_line!r})", []

        rel_str = raw_file.strip().replace("\\", "/")
        if rel_str.startswith("/"):
            return False, f"chemin absolu interdit dans evidence ({rel_str!r})", []
        rel_path = Path(rel_str)
        if ".." in rel_path.parts:
            return False, f"traversée de répertoire interdite dans evidence ({rel_str!r})", []

        if src_root is not None:
            try:
                candidate = (src_root / rel_path).resolve()
            except OSError:
                return False, f"chemin invalide ({rel_str!r})", []
            if not candidate.is_relative_to(src_root):
                return False, f"chemin hors du dépôt ({rel_str!r})", []
            if not candidate.is_file():
                return False, f"fichier introuvable ({rel_str!r})", []
            try:
                line_count = len(candidate.read_text(encoding="utf-8", errors="replace").splitlines())
            except OSError:
                return False, f"fichier illisible ({rel_str!r})", []
            if raw_line > max(1, line_count):
                return False, f"ligne {raw_line} hors bornes dans {rel_str!r} ({line_count} lignes)", []

        verified_files.append(rel_str)

    return True, "", list(dict.fromkeys(verified_files))


def apply_triage_to_db(
    db_path: Path,
    out_dir: Path,
    src_dir: Path | None = None,
    project_name: str | None = None,
    respect_gitignore: bool = True,
) -> dict[str, int]:
    """Apply Phase 2 TRIAGE.md verdicts into SQLite DB, issues-state.json, and findings-compact.json."""
    triage_path = out_dir / "TRIAGE.md"
    compact_path = out_dir / "findings-compact.json"
    stats = {
        "applied": 0,
        "true_positive": 0,
        "hygiene_action": 0,
        "false_positive": 0,
        "to_confirm": 0,
        "skipped_human": 0,
        "stale": 0,
    }
    if not triage_path.is_file() or not compact_path.is_file():
        return stats

    triage_text = triage_path.read_text(encoding="utf-8")
    triage_meta = extract_llm_output_meta(triage_text)
    triage_entries = parse_triage_markdown(triage_text)
    if not triage_entries:
        return stats

    if not db_path.is_file():
        sync_findings_to_db(
            db_path=db_path,
            out_dir=out_dir,
            src_dir=src_dir,
            project_name=project_name,
            respect_gitignore=respect_gitignore,
        )

    compact = json.loads(compact_path.read_text(encoding="utf-8"))
    current_run_id = (compact.get("delta") or {}).get("run_id")

    # Reject stale TRIAGE.md bound to a previous run_id
    triage_run_id = triage_meta.get("run_id")
    if current_run_id is not None and triage_run_id is not None:
        if str(triage_run_id) != str(current_run_id):
            print(
                f"[WARN][db] TRIAGE.md périmé ignoré (run_id={triage_run_id} != run courant {current_run_id}).",
                file=sys.stderr,
            )
            stats["stale"] = 1
            return stats
    elif current_run_id is not None and int(current_run_id) > 1 and triage_run_id is None:
        has_fingerprints = any(e.get("fingerprint") for e in triage_entries.values())
        if not has_fingerprints:
            print(
                f"[WARN][db] TRIAGE.md sans métadonnées de run_id ni fingerprint ignoré au run #{current_run_id} (risque de renumérotation F-NNN).",
                file=sys.stderr,
            )
            stats["stale"] = 1
            return stats

    findings: list[dict[str, Any]] = compact.get("findings") or []
    current_hashes = scan_file_hashes(src_dir, respect_gitignore=respect_gitignore)
    now = _utc_now()

    with _connect(db_path) as conn:
        for f in findings:
            fid = str(f.get("id") or "")
            fp = str(f.get("fingerprint") or "")
            if not fp:
                continue
            # Prefer matching by stable fingerprint; fallback to ID only when entry has no fingerprint
            t_info = triage_entries.get(fp)
            if t_info is None and fid in triage_entries and not triage_entries[fid].get("fingerprint"):
                t_info = triage_entries[fid]
            if t_info is None:
                continue

            row_obj = conn.execute("SELECT * FROM issues WHERE fingerprint = ?", (fp,)).fetchone()
            if row_obj is None:
                continue
            row = dict(row_obj)

            # Never overwrite an explicit human decision
            if row.get("triage_status") == "HUMAN_OVERRIDE":
                stats["skipped_human"] += 1
                continue

            verdict = t_info["verdict"]
            action_req = bool(t_info["action_required"])
            reason = t_info["reason"] or row.get("triage_reason") or ""
            evidence_items = t_info.get("evidence")
            verified_ev_files: list[str] = []

            # P0-3: require verifiable evidence on disk for FAUX_POSITIF and NON_ATTEIGNABLE
            if verdict in ("FAUX_POSITIF", "NON_ATTEIGNABLE"):
                ev_ok, ev_err, verified_ev_files = validate_triage_evidence(evidence_items, src_dir=src_dir)
                if not ev_ok:
                    print(
                        f"[WARN][db] Verdict {verdict} sur {fid or fp} rétrogradé en A_CONFIRMER : {ev_err}",
                        file=sys.stderr,
                    )
                    verdict = "A_CONFIRMER"
                    action_req = True
                    note = f"[Preuve evidence invalide : {ev_err} — rétrogradé À CONFIRMER]"
                    reason = f"{reason} {note}".strip()

            if verdict == "FAUX_POSITIF" and not action_req:
                # P0-3: LLM FP is only a suggestion; NEVER overwrite status to FALSE_POSITIVE.
                # Only explicit human decisions (`sec-audit issues set ... --status FALSE_POSITIVE`) suppress an issue.
                new_triage_status = "LLM_FALSE_POSITIVE"
                new_status = "OPEN" if row["status"] == "NEEDS_RECHECK" else (row["status"] if row["status"] in ACTIVE_STATUSES else "OPEN")
                stats["false_positive"] += 1
            elif verdict == "NON_ATTEIGNABLE" or (verdict == "FAUX_POSITIF" and action_req):
                # Keep active so purge/hygiene recommendation is NEVER hidden as a pure FP
                new_triage_status = "LLM_HYGIENE_ACTION"
                new_status = "OPEN" if row["status"] in ("NEW", "OPEN", "NEEDS_RECHECK") else row["status"]
                stats["hygiene_action"] += 1
            elif verdict == "VRAI_POSITIF":
                new_triage_status = "LLM_TRUE_POSITIVE"
                # P0-8.1: NEEDS_RECHECK reconfirmed by LLM unblocks cleanly to OPEN
                new_status = "OPEN" if row["status"] == "NEEDS_RECHECK" else (row["status"] if row["status"] in ACTIVE_STATUSES else "OPEN")
                stats["true_positive"] += 1
            else:
                new_triage_status = "LLM_TO_CONFIRM"
                new_status = "OPEN" if row["status"] == "NEEDS_RECHECK" else (row["status"] if row["status"] in ACTIVE_STATUSES else "OPEN")
                stats["to_confirm"] += 1

            rel_files = list(
                dict.fromkeys(
                    json.loads(row.get("related_files_json") or "[]")
                    + list(t_info.get("related_files") or [])
                    + verified_ev_files
                )
            )
            saved_hashes = json.loads(row.get("related_hashes_json") or "{}")
            for rf in rel_files:
                if rf in current_hashes:
                    saved_hashes[rf] = current_hashes[rf]

            conn.execute(
                """
                UPDATE issues
                SET status = ?, triage_status = ?, triage_reason = ?,
                    related_files_json = ?, related_hashes_json = ?, last_seen_at = ?
                WHERE fingerprint = ?
                """,
                (
                    new_status,
                    new_triage_status,
                    reason,
                    json.dumps(rel_files),
                    json.dumps(saved_hashes),
                    now,
                    fp,
                ),
            )

            f["lifecycle_status"] = new_status
            f["triage_status"] = new_triage_status
            f["triage_reason"] = reason
            f["triage_action_required"] = new_triage_status != "LLM_FALSE_POSITIVE"
            f["related_files"] = rel_files
            stats["applied"] += 1

        export_state_json(conn, out_dir / "issues-state.json")

    compact_path.write_text(json.dumps(compact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return stats


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage sec-audit local SQLite + JSON issue database.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_sync = sub.add_parser("sync", help="Synchronize findings-compact.json into SQLite DB and compute delta")
    p_sync.add_argument("--db", type=Path, required=True)
    p_sync.add_argument("--out-dir", type=Path, required=True)
    p_sync.add_argument("--src-dir", type=Path, default=None)
    p_sync.add_argument("--project-name", type=str, default=None)
    p_sync.add_argument("--no-gitignore", action="store_true", help="Do not exclude .gitignore files from hashing")
    p_sync.add_argument("--same-run", action="store_true", help="Update the latest run_id in place instead of creating a new run")

    p_list = sub.add_parser("list", help="List tracked issues in SQLite DB")
    p_list.add_argument("--db", type=Path, required=True)
    p_list.add_argument("--status", type=str, default=None, help="Comma-separated statuses filter")
    p_list.add_argument("--format", choices=("table", "json"), default="table")

    p_set = sub.add_parser("set", help="Set status/decision for a tracked issue")
    p_set.add_argument("--db", type=Path, required=True)
    p_set.add_argument("--fingerprint", type=str, required=True, help="Fingerprint (or prefix) or F-NNN ID")
    p_set.add_argument("--status", type=str, required=True, choices=VALID_STATUSES)
    p_set.add_argument("--reason", type=str, default=None)
    p_set.add_argument("--expires", type=parse_iso_date, default=None, help="Expiration date YYYY-MM-DD (for ACCEPTED_RISK)")
    p_set.add_argument("--related-file", action="append", default=[], help="Additional file in evidence chain")
    p_set.add_argument("--src-dir", type=Path, default=None)
    p_set.add_argument("--out-dir", type=Path, default=None)

    p_triage = sub.add_parser("apply-triage", help="Apply Phase 2 TRIAGE.md verdicts into SQLite DB and findings-compact.json")
    p_triage.add_argument("--db", type=Path, required=True)
    p_triage.add_argument("--out-dir", type=Path, required=True)
    p_triage.add_argument("--src-dir", type=Path, default=None)
    p_triage.add_argument("--project-name", type=str, default=None)
    p_triage.add_argument("--no-gitignore", action="store_true")

    args = parser.parse_args(argv)

    if args.command == "sync":
        delta = sync_findings_to_db(
            db_path=args.db,
            out_dir=args.out_dir,
            src_dir=args.src_dir,
            project_name=args.project_name,
            respect_gitignore=not args.no_gitignore,
            reuse_run=args.same_run,
        )
        print(
            f"[db] Run #{delta['run_id']} synchronisé ({delta['db_path']}) : "
            f"NEW={delta['new']}, REOPENED={delta['reopened']}, NEEDS_RECHECK={delta['needs_recheck']}, "
            f"OPEN={delta['open']}, FIXED={delta['fixed']}, SUPPRESSED={delta['suppressed_by_db']}"
        )
        return 0

    if args.command == "list":
        statuses = [s.strip().upper() for s in args.status.split(",") if s.strip()] if args.status else None
        items = list_issues(args.db, statuses=statuses)
        if args.format == "json":
            print(json.dumps(items, indent=2, ensure_ascii=False))
            return 0
        if not items:
            print("Aucune issue correspondante.")
            return 0
        print(f"{'FINGERPRINT':<18} {'STATUS':<15} {'SEV':<9} {'CAT':<8} {'RULE':<30} {'FILE:LINE'}")
        print("-" * 105)
        for it in items:
            loc = f"{it['file']}:{it['line']}" if it.get("line") else str(it["file"])
            rule = str(it["rule_id"])[:29]
            print(f"{it['fingerprint']:<18} {it['status']:<15} {it['severity']:<9} {it['category']:<8} {rule:<30} {loc}")
        return 0

    if args.command == "set":
        updated = set_issue_status(
            db_path=args.db,
            identifier=args.fingerprint,
            status=args.status,
            reason=args.reason,
            expires_at=args.expires,
            related_files=args.related_file,
            src_dir=args.src_dir,
            out_dir=args.out_dir,
        )
        print(
            f"[db] Issue {updated['fingerprint']} -> {updated['status']} "
            f"(fichiers liés: {', '.join(updated['related_files']) or 'aucun'})"
        )
        return 0

    if args.command == "apply-triage":
        st = apply_triage_to_db(
            db_path=args.db,
            out_dir=args.out_dir,
            src_dir=args.src_dir,
            project_name=args.project_name,
            respect_gitignore=not args.no_gitignore,
        )
        print(
            f"[db] Triage appliqué ({st['applied']} finding(s)) : "
            f"VRAI_POSITIF={st['true_positive']}, HYGIENE_PURGE={st['hygiene_action']}, "
            f"FAUX_POSITIF={st['false_positive']}, A_CONFIRMER={st['to_confirm']}, "
            f"PROTEGES_HUMAIN={st['skipped_human']}"
        )
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
