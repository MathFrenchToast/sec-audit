"""Sanitized temporary workspace builder for LLM phases (R6, pure Python stdlib).

Prevents the LLM from reading `.git/` history (`git show HEAD:.env`, `git log -p`),
secret files (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `.npmrc`, etc.), or raw Gitleaks
secret values while preserving 1:1 line numbering so proof traces validate cleanly
against the real repository.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from sec_audit.issue_db import scan_file_hashes
from sec_audit.normalize import _clean_path, redact_snippet

SENSITIVE_FILENAME_RE = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\.[^/]+)?|id_rsa[^/]*|id_ed25519[^/]*|\.npmrc|\.pypirc|\.netrc|"
    r"credentials\.json|service[-_]?account[^/]*\.json|[^/]+\.(?:pem|key|p12|pfx|jks|keystore|tfstate(?:\.[^/]+)?))$"
)


def is_sensitive_secret_path(rel_path: str) -> bool:
    """Return True if rel_path is a known secret/credential file that must never be copied to LLM workspace."""
    norm = (rel_path or "").strip().replace("\\", "/")
    if not norm:
        return True
    parts = norm.split("/")
    if ".git" in parts:
        return True
    return bool(SENSITIVE_FILENAME_RE.search(norm))


def _collect_secret_lines(out_dir: Path | None, src_dir: Path) -> dict[str, set[int]]:
    """Collect 1-based line numbers containing secrets from gitleaks.sarif and findings-compact.json."""
    secret_lines: dict[str, set[int]] = defaultdict(set)
    if out_dir is None:
        return secret_lines

    gl_path = out_dir / "gitleaks.sarif"
    if gl_path.is_file():
        try:
            data = json.loads(gl_path.read_text(encoding="utf-8"))
            for run in data.get("runs") or []:
                for res in run.get("results") or []:
                    for loc in res.get("locations") or []:
                        phys = (loc or {}).get("physicalLocation") or {}
                        uri = (phys.get("artifactLocation") or {}).get("uri")
                        line = (phys.get("region") or {}).get("startLine")
                        if uri:
                            rel = _clean_path(str(uri), src_dir)
                            if isinstance(line, int) and line >= 1:
                                secret_lines[rel].add(line)
                            else:
                                secret_lines[rel].add(0)  # Mark file for full redact_snippet pass
        except (OSError, json.JSONDecodeError):
            pass

    compact_path = out_dir / "findings-compact.json"
    if compact_path.is_file():
        try:
            compact = json.loads(compact_path.read_text(encoding="utf-8"))
            for f in compact.get("findings") or []:
                if str(f.get("category") or "") == "secret":
                    rel = _clean_path(str(f.get("file") or ""), src_dir)
                    line = f.get("line")
                    if rel and rel != "N/A":
                        if isinstance(line, int) and line >= 1:
                            secret_lines[rel].add(line)
                        else:
                            secret_lines[rel].add(0)
        except (OSError, json.JSONDecodeError):
            pass

    return secret_lines


def _write_redacted_copy(src_file: Path, dst_file: Path, flagged_lines: set[int]) -> None:
    """Write a line-number-preserving redacted copy of src_file to dst_file."""
    raw = src_file.read_text(encoding="utf-8", errors="replace")
    lines = raw.splitlines(keepends=True)
    out_lines: list[str] = []
    for idx, line in enumerate(lines, start=1):
        eol = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
        body = line[: -len(eol)] if eol else line
        if idx in flagged_lines:
            out_lines.append("[REDACTED_BY_SEC_AUDIT]" + eol)
        else:
            out_lines.append(redact_snippet(body) + eol)
    dst_file.write_text("".join(out_lines), encoding="utf-8")


def build_sanitized_workspace(
    target_repo: Path,
    dest_dir: Path,
    out_dir: Path | None = None,
    *,
    respect_gitignore: bool = True,
) -> Path:
    """Populate dest_dir with a sanitized copy of target_repo (no .git, no secret files, secrets redacted).

    Uses hardlinks (`os.link`) for clean non-secret files for near-zero I/O overhead,
    falling back to `shutil.copy2` across filesystems. Preserves exact line numbers.
    """
    src_root = target_repo.resolve()
    dst_root = dest_dir.resolve()
    dst_root.mkdir(parents=True, exist_ok=True)

    rel_files = sorted(scan_file_hashes(src_root, respect_gitignore=respect_gitignore).keys())
    secret_lines_map = _collect_secret_lines(out_dir, src_root)

    for rel in rel_files:
        if is_sensitive_secret_path(rel):
            continue
        src_file = src_root / rel
        if src_file.is_symlink() or not src_file.is_file():
            continue
        dst_file = dst_root / rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)

        flagged = secret_lines_map.get(rel)
        if flagged:
            _write_redacted_copy(src_file, dst_file, flagged)
        else:
            try:
                os.link(src_file, dst_file)
            except OSError:
                shutil.copy2(src_file, dst_file)

    return dst_root


@contextmanager
def sanitized_llm_workspace(
    target_repo: Path,
    out_dir: Path | None = None,
    *,
    respect_gitignore: bool = True,
) -> Iterator[Path]:
    """Context manager yielding a temporary sanitized workspace copy for LLM inspection (R6)."""
    with tempfile.TemporaryDirectory(prefix="sec-audit-sanitized-") as tmp_dir:
        yield build_sanitized_workspace(
            target_repo=target_repo,
            dest_dir=Path(tmp_dir) / (target_repo.name or "repo"),
            out_dir=out_dir,
            respect_gitignore=respect_gitignore,
        )
