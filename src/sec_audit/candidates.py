"""Rule profiling (detect vs candidate) and prioritized candidate generation (D3 / ADR-013, pure stdlib)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from sec_audit.path_utils import is_test_path, is_tooling_script_path

DEFAULT_MAX_CANDIDATES = 400

SINK_KIND_TO_CWES: dict[str, list[str]] = {
    "sql_raw": ["CWE-89"],
    "os_exec": ["CWE-78"],
    "eval": ["CWE-94"],
    "deserialize": ["CWE-502"],
    "file_path": ["CWE-22"],
    "http_outbound": ["CWE-918"],
    "redirect": ["CWE-601"],
    "template_unescaped": ["CWE-94"],
    "xml_parse": ["CWE-611"],
    "crypto_weak": ["CWE-327"],
}

# Lower number = higher priority when capping candidates
CWE_PRIORITY_RANK: dict[str, int] = {
    "CWE-78": 1,
    "CWE-94": 2,
    "CWE-502": 3,
    "CWE-89": 4,
    "CWE-918": 5,
    "CWE-611": 6,
    "CWE-22": 7,
    "CWE-639": 8,
    "CWE-862": 9,
    "CWE-863": 10,
    "CWE-285": 11,
    "CWE-943": 12,
    "CWE-79": 15,
    "CWE-601": 18,
    "CWE-327": 25,
}

RULE_ID_RE = re.compile(r"(?m)^\s*-\s+id:\s*['\"]?([^\s'\"#]+)['\"]?")
CONFIDENCE_RE = re.compile(r"(?m)^\s*confidence:\s*['\"]?([A-Za-z]+)['\"]?")
SEVERITY_RE = re.compile(r"(?m)^\s*severity:\s*['\"]?([A-Za-z]+)['\"]?")
MODE_RE = re.compile(r"(?m)^\s*mode:\s*['\"]?([A-Za-z]+)['\"]?")
CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
LANG_BLOCK_RE = re.compile(r"(?ms)^\s*languages:\s*(?:\[([^\]]+)\]|((?:\n\s*-\s*[^\n]+)+))")


def _short_hash(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _extract_languages_from_rule_chunk(chunk: str) -> list[str]:
    m = LANG_BLOCK_RE.search(chunk)
    if not m:
        return []
    if m.group(1):
        return [tok.strip().strip("'\"") for tok in m.group(1).split(",") if tok.strip()]
    if m.group(2):
        langs: list[str] = []
        for line in m.group(2).splitlines():
            s = line.strip()
            if s.startswith("-"):
                val = s[1:].strip().strip("'\"")
                if val:
                    langs.append(val)
        return langs
    return []


def build_rules_index(
    community_dir: Path | None,
    custom_dir: Path | None = None,
) -> dict[str, Any]:
    """Index Opengrep rule metadata into detect vs candidate profiles without external YAML deps."""
    rules: dict[str, dict[str, Any]] = {}
    counts: Counter[str] = Counter()

    def _scan_dir(base_dir: Path, prefix: str, is_custom: bool) -> None:
        if not base_dir.is_dir():
            return
        for path in sorted(base_dir.rglob("*")):
            if not path.is_file() or path.suffix not in (".yaml", ".yml"):
                continue
            rel = path.relative_to(base_dir)
            rel_posix = rel.as_posix()
            is_audit = (not is_custom) and ("/audit/" in f"/{rel_posix}")
            text = path.read_text(encoding="utf-8", errors="ignore")
            matches = list(RULE_ID_RE.finditer(text))
            if not matches:
                continue

            dotted_dir = ".".join(rel.parent.parts)
            for idx, m in enumerate(matches):
                rid = m.group(1).strip()
                start = m.start()
                end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
                chunk = text[start:end]

                cm = CONFIDENCE_RE.search(chunk)
                conf = cm.group(1).upper() if cm else "UNKNOWN"
                sm = SEVERITY_RE.search(chunk)
                rule_sev = sm.group(1).upper() if sm else "UNKNOWN"
                mm = MODE_RE.search(chunk)
                rule_mode = mm.group(1).lower() if mm else "search"
                cwes = sorted({c.upper() for c in CWE_RE.findall(chunk)})
                langs = _extract_languages_from_rule_chunk(chunk)

                if is_custom:
                    profile = "detect"
                elif rule_mode == "taint" and rule_sev == "ERROR":
                    # R1: flow-verified taint ERROR rules stay in detect even under /audit/ (e.g. eval(req.body))
                    profile = "detect"
                elif (not is_audit) and conf in ("HIGH", "MEDIUM"):
                    profile = "detect"
                else:
                    profile = "candidate"

                entry = {
                    "id": rid,
                    "profile": profile,
                    "confidence": conf,
                    "severity": rule_sev,
                    "mode": rule_mode,
                    "is_audit": is_audit,
                    "cwe": cwes,
                    "languages": langs,
                }
                full_key = f"{prefix}.{dotted_dir}.{rid}" if dotted_dir else f"{prefix}.{rid}"
                rules[full_key] = entry
                if rid not in rules:
                    rules[rid] = entry
                counts[profile] += 1

    if community_dir is not None:
        _scan_dir(community_dir, "rules.community", is_custom=False)
    if custom_dir is not None:
        _scan_dir(custom_dir, "rules.custom", is_custom=True)

    return {
        "schema_version": "1.0",
        "summary": {
            "detect": counts.get("detect", 0),
            "candidate": counts.get("candidate", 0),
            "total": counts.get("detect", 0) + counts.get("candidate", 0),
        },
        "rules": rules,
    }


REDUNDANT_SCA_JSON_RULE_RE = re.compile(
    r"(?i)(?:package-dependencies-check|"
    r"(?:^|\.)json\.(?:npm|yarn|pnpm|composer|pip|poetry|cargo|maven|gradle|nuget)\.[^.]*\."
    r"(?:.*(?:dependenc|lockfile|package-version|vulnerable-package)))"
)


def is_redundant_sca_json_rule(finding: dict[str, Any]) -> bool:
    """Return True for Opengrep JSON rules that duplicate Trivy SCA on dependency manifests (Prop 1)."""
    if str(finding.get("scanner") or "").lower() != "opengrep":
        return False
    rid = str(finding.get("rule_id") or "")
    if REDUNDANT_SCA_JSON_RULE_RE.search(rid):
        return True
    fpath = str(finding.get("file") or "").lower()
    if fpath.endswith(("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.json", "composer.lock")):
        if ".json." in rid.lower() and ("dependenc" in rid.lower() or "npm.security" in rid.lower()):
            return True
    return False


def classify_finding_profile(finding: dict[str, Any], rules_index: dict[str, Any] | None) -> str:
    """Return 'detect' or 'candidate' for a normalized finding (D3)."""
    if str(finding.get("scanner") or "") != "opengrep":
        return "detect"
    if str(finding.get("category") or "") == "secret":
        return "detect"

    rule_id = str(finding.get("rule_id") or "")
    if ".custom." in rule_id or rule_id.startswith(("rules.custom.", "sec-audit.")):
        return "detect"

    rules_map = (rules_index or {}).get("rules") or {}
    if rule_id in rules_map:
        return str(rules_map[rule_id].get("profile") or "detect")

    # Handle Opengrep prefixes like 'opt.sec-audit.rules.community...' or 'rules.community...'
    for marker in ("rules.community.", "community."):
        if marker in rule_id:
            suffix = "rules.community." + rule_id.split(marker, 1)[1]
            if suffix in rules_map:
                return str(rules_map[suffix].get("profile") or "detect")

    short_id = rule_id.rsplit(".", 1)[-1]
    if short_id in rules_map:
        return str(rules_map[short_id].get("profile") or "detect")

    # Safe fallback when rule isn't indexed
    if ".audit." in rule_id:
        return "candidate"
    return "detect"


def _cwe_rank(cwes: list[str]) -> int:
    if not cwes:
        return 50
    return min(CWE_PRIORITY_RANK.get(c.upper(), 40) for c in cwes)


def _match_related_endpoints(file_path: str, endpoints: list[dict[str, Any]]) -> list[str]:
    """Match endpoints on the same file or whose handler references the file's stem."""
    matched: list[str] = []
    stem = Path(file_path).stem.lower()
    for ep in endpoints:
        ep_id = str(ep.get("endpoint_id") or "")
        if not ep_id:
            continue
        if ep.get("file") == file_path:
            matched.append(ep_id)
        elif len(stem) >= 4 and stem in str(ep.get("handler") or "").lower():
            matched.append(ep_id)
    return list(dict.fromkeys(matched))


def _match_related_sinks(file_path: str, line: int | None, sinks: list[dict[str, Any]]) -> list[str]:
    near: list[str] = []
    same_file: list[str] = []
    for sk in sinks:
        sk_id = str(sk.get("sink_id") or "")
        if not sk_id or sk.get("file") != file_path:
            continue
        same_file.append(sk_id)
        sk_line = sk.get("line")
        if line is not None and isinstance(sk_line, int) and abs(sk_line - line) <= 15:
            near.append(sk_id)
    return list(dict.fromkeys(near if near else same_file))


def build_candidates_report(
    candidate_findings: list[dict[str, Any]],
    detect_findings: list[dict[str, Any]],
    surface_data: dict[str, Any] | None = None,
    max_candidates: int = DEFAULT_MAX_CANDIDATES,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build candidates.json payload + coverage metadata with deterministic prioritization and cap."""
    endpoints = list((surface_data or {}).get("endpoints") or [])
    sinks = list((surface_data or {}).get("sinks") or [])
    ep_auth_by_id = {str(e.get("endpoint_id") or ""): str(e.get("auth") or "unknown") for e in endpoints}

    raw_candidates: list[dict[str, Any]] = []
    occ_counter: Counter[tuple[str, str, str]] = Counter()
    excluded_test_candidates = 0

    # 1. Candidates from Opengrep audit / LOW-confidence rules (skip multi-stack test suites)
    for f in candidate_findings:
        file_path = str(f.get("file") or "N/A")
        if is_test_path(file_path):
            excluded_test_candidates += 1
            continue
        rule_id = str(f.get("rule_id") or "unknown")
        line = f.get("line")
        occ_key = ("opengrep-audit", rule_id, file_path)
        occ = occ_counter[occ_key]
        occ_counter[occ_key] += 1
        cid = f"cd-{_short_hash(f'opengrep-audit|{rule_id}|{file_path}|{occ}')}"

        rel_eps = _match_related_endpoints(file_path, endpoints)
        rel_sinks = _match_related_sinks(file_path, line, sinks)

        raw_candidates.append(
            {
                "candidate_id": cid,
                "source": "opengrep-audit",
                "rule_id": rule_id,
                "file": file_path,
                "line": line if isinstance(line, int) else 0,
                "cwe": list(f.get("cwe") or []),
                "snippet": str(f.get("snippet") or ""),
                "message": str(f.get("message") or ""),
                "related_endpoints": rel_eps,
                "related_sinks": rel_sinks,
            }
        )

    # 2. Uncovered sinks from surface.json become sink-inventory candidates (skip multi-stack test suites)
    covered_locations: list[tuple[str, int]] = []
    for item in candidate_findings + detect_findings:
        if item.get("file") and isinstance(item.get("line"), int):
            covered_locations.append((str(item["file"]), int(item["line"])))

    for sk in sinks:
        sk_file = str(sk.get("file") or "")
        sk_line = sk.get("line")
        sk_id = str(sk.get("sink_id") or "")
        sk_kind = str(sk.get("kind") or "other")
        if not sk_file or not isinstance(sk_line, int):
            continue
        if is_test_path(sk_file):
            excluded_test_candidates += 1
            continue
        already_covered = any(
            cf == sk_file and abs(cl - sk_line) <= 5
            for cf, cl in covered_locations
        )
        if already_covered:
            continue

        rel_eps = _match_related_endpoints(sk_file, endpoints)
        cid = f"cd-{_short_hash(f'sink-inventory|{sk_id}')}"
        raw_candidates.append(
            {
                "candidate_id": cid,
                "source": "sink-inventory",
                "rule_id": f"sink.{sk_kind}",
                "file": sk_file,
                "line": sk_line,
                "cwe": list(SINK_KIND_TO_CWES.get(sk_kind, [])),
                "snippet": "",
                "message": f"Fonction dangereuse '{sk_kind}' dans {sk.get('function', 'module')}()",
                "related_endpoints": rel_eps,
                "related_sinks": [sk_id] if sk_id else [],
            }
        )

    # 2b. Deduplicate overlapping candidates on the same (file, line ±2, CWE set)
    deduped_candidates: list[dict[str, Any]] = []
    for c in raw_candidates:
        c_cwes = tuple(sorted(str(x).upper() for x in (c.get("cwe") or [])))
        c_line = int(c.get("line") or 0)
        duplicate = False
        if c_cwes:
            for existing in deduped_candidates:
                if existing["file"] != c["file"]:
                    continue
                ex_cwes = tuple(sorted(str(x).upper() for x in (existing.get("cwe") or [])))
                if ex_cwes == c_cwes and abs(int(existing.get("line") or 0) - c_line) <= 2:
                    duplicate = True
                    break
        if not duplicate:
            deduped_candidates.append(c)
    raw_candidates = deduped_candidates

    # 3. Prioritize: (0) auth:absent endpoint -> (1) linked to sink (app code) -> (2) other app code -> (3) unlinked tooling scripts
    def _priority_key(c: dict[str, Any]) -> tuple[int, int, str, int, str]:
        has_unauth_ep = any(ep_auth_by_id.get(ep_id) == "absent" for ep_id in c["related_endpoints"])
        has_sink = bool(c["related_sinks"]) or c["source"] == "sink-inventory"
        is_unlinked_tooling = (not c["related_endpoints"]) and is_tooling_script_path(c["file"])
        if has_unauth_ep:
            tier = 0
        elif is_unlinked_tooling:
            tier = 3
        elif has_sink:
            tier = 1
        else:
            tier = 2
        return (tier, _cwe_rank(c["cwe"]), c["file"], int(c["line"] or 0), c["candidate_id"])

    raw_candidates.sort(key=_priority_key)

    total_generated = len(raw_candidates)
    cap = max(0, int(max_candidates))
    kept = raw_candidates[:cap]
    trimmed = raw_candidates[cap:]

    trimmed_entries = [
        {
            "candidate_id": c["candidate_id"],
            "rule_id": c["rule_id"],
            "file": c["file"],
            "line": c["line"],
            "cwe": list(c.get("cwe") or []),
            "message": str(c.get("message") or ""),
            "reason": "cap_exceeded",
        }
        for c in trimmed
    ]
    unverified_initial = [
        {
            "candidate_id": c["candidate_id"],
            "rule_id": c["rule_id"],
            "file": c["file"],
            "line": c["line"],
            "cwe": list(c.get("cwe") or []),
            "message": str(c.get("message") or ""),
            "reason": "no_llm",
        }
        for c in kept
    ] + list(trimmed_entries)

    candidates_doc = {
        "schema_version": "1.0",
        "max_candidates": cap,
        "total_generated": total_generated,
        "trimmed_count": len(trimmed),
        "trimmed_candidates": trimmed_entries,
        "candidates": kept,
    }
    coverage_meta = {
        "total": len(kept),
        "total_generated": total_generated,
        "excluded_test_candidates": excluded_test_candidates,
        "trimmed_count": len(trimmed),
        "trimmed_ids": [c["candidate_id"] for c in trimmed],
        "dropped_count": len(trimmed),
        "dropped": trimmed_entries,
        "unverified_count": len(unverified_initial),
        "unverified": unverified_initial,
        "verified": 0,
        "confirmed": 0,
        "refuted": 0,
        "uncertain": 0,
    }
    return candidates_doc, coverage_meta


def build_initial_coverage(
    *,
    surface_data: dict[str, Any] | None,
    candidates_meta: dict[str, Any],
    manifest_data: dict[str, Any] | None,
    compact_summary: dict[str, Any],
) -> dict[str, Any]:
    """Build initial coverage.json (schema_version 1.0) after Phase 1 / D2 / D3."""
    endpoints = list((surface_data or {}).get("endpoints") or [])
    langs = list((surface_data or {}).get("languages") or [])
    langs_without_rules = sorted(
        {
            str(l["name"])
            for l in langs
            if l.get("files", 0) > 0 and int(l.get("rules_available", 0)) == 0
        }
    )
    excl = (manifest_data or {}).get("exclusions") or {}
    excluded_paths = list(
        dict.fromkeys(
            list(excl.get("default_dirs") or [])
            + list(excl.get("gitignore") or [])
            + list(excl.get("sec_auditignore") or [])
        )
    )
    return {
        "schema_version": "1.0",
        "endpoints": {
            "total": len(endpoints),
            "reviewed": 0,
            "skipped": [],
        },
        "candidates": candidates_meta,
        "languages_without_rules": langs_without_rules,
        "files_in_error": dict(compact_summary.get("files_in_error") or {}),
        "excluded_paths": excluded_paths,
        "llm": {
            "batches": 0,
            "failed_batches": 0,
            "batch_failures": [],
            "duration_s": 0.0,
            "cost_usd": None,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Opengrep rules-index.json (detect vs candidate)")
    parser.add_argument("--build-index", action="store_true", help="Build rules-index.json from rules dirs")
    parser.add_argument("--community-dir", type=Path, default=None)
    parser.add_argument("--custom-dir", type=Path, default=None)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    if args.build_index:
        idx = build_rules_index(args.community_dir, args.custom_dir)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(idx, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(
            f"[rules-index] {idx['summary']['total']} règles indexées "
            f"(detect={idx['summary']['detect']}, candidate={idx['summary']['candidate']}) -> {args.output}"
        )
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
