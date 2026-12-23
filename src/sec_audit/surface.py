"""Deterministic attack-surface cartography (D2 / ADR-013, pure Python stdlib).

1. Auto-detects repository languages (GitHub Linguist-style extension census) and
   web frameworks from repository manifests (package.json, pyproject.toml, pom.xml,
   *.csproj, composer.json, go.mod, etc.) without executing any target code.
2. Selects matching Opengrep inventory rulesets dynamically.
3. Parses Opengrep `--json` output (including `extra.metavars`) into `surface.json`
   with stable, line-independent `endpoint_id` and `sink_id` identifiers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from sec_audit.issue_db import scan_file_hashes
from sec_audit.normalize import _clean_path

# Linguist-style extension -> canonical language name
EXT_TO_LANGUAGE: dict[str, str] = {
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".py": "python",
    ".pyw": "python",
    ".java": "java",
    ".go": "go",
    ".cs": "csharp",
    ".php": "php",
    ".rb": "ruby",
    ".rs": "rust",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".swift": "swift",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".scala": "scala",
    ".ex": "elixir",
    ".exs": "elixir",
    ".tf": "terraform",
    ".tfvars": "terraform",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".sh": "bash",
    ".bash": "bash",
    ".html": "html",
    ".htm": "html",
    ".sql": "sql",
}

FILENAME_TO_LANGUAGE: dict[str, str] = {
    "dockerfile": "dockerfile",
    "makefile": "makefile",
}

INVENTORY_SUPPORTED_LANGUAGES = frozenset({"javascript", "typescript", "python", "java", "csharp"})

LANGUAGE_TO_RULESETS: dict[str, tuple[str, ...]] = {
    "javascript": ("express-nestjs.yaml", "sinks.yaml"),
    "typescript": ("express-nestjs.yaml", "sinks.yaml"),
    "python": ("python-web.yaml", "sinks.yaml"),
    "java": ("java-spring.yaml", "sinks.yaml"),
    "csharp": ("dotnet-aspnet.yaml", "sinks.yaml"),
    "go": ("sinks.yaml",),
}

SPRING_ANN_TO_METHOD: dict[str, str] = {
    "GetMapping": "GET",
    "PostMapping": "POST",
    "PutMapping": "PUT",
    "PatchMapping": "PATCH",
    "DeleteMapping": "DELETE",
    "RequestMapping": "ALL",
    "HttpGet": "GET",
    "HttpPost": "POST",
    "HttpPut": "PUT",
    "HttpPatch": "PATCH",
    "HttpDelete": "DELETE",
    "MapGet": "GET",
    "MapPost": "POST",
    "MapPut": "PUT",
    "MapPatch": "PATCH",
    "MapDelete": "DELETE",
}

AUTH_HINT_RE = re.compile(
    r"(?i)(auth|jwt|passport|guard|protect|isauthorized|isaccounting|denyall|"
    r"login_required|permission|preauthorize|secured|rolesallowed|require_auth|"
    r"current_user|verify_token|appenduserid|rbac|acl|session)"
)

PATH_PARAM_RE = re.compile(
    r"(?:(?<=^)|(?<=/)):([A-Za-z_][A-Za-z0-9_]*)"
    r"|\{([A-Za-z_][A-Za-z0-9_]*)(?::[^}]+)?\}"
    r"|<(?:[A-Za-z_]+:)?([A-Za-z_][A-Za-z0-9_]*)>"
)

STRING_LITERAL_RE = re.compile(r"""['"`]([^'"`]+)['"`]""")

FUNC_DEF_PATTERNS = (
    re.compile(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\("),
    re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>"),
    re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*(?:public|private|protected)\s+(?:static\s+)?[\w<>\[\]?,\s]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\("),
)


def _short_hash(payload: str) -> str:
    """8-byte (16 hex chars) SHA-256 prefix for stable, line-independent IDs."""
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def compute_endpoint_id(framework: str, file_path: str, method: str, path: str) -> str:
    return f"ep-{_short_hash(f'{framework}|{file_path}|{method.upper()}|{path}')}"


def compute_sink_id(kind: str, file_path: str, function_name: str, rank: int = 0) -> str:
    base = f"{kind}|{file_path}|{function_name}"
    if rank > 0:
        base = f"{base}#{rank}"
    return f"sk-{_short_hash(base)}"


def extract_path_params(route_path: str) -> list[str]:
    """Extract dynamic path parameters in URL order (e.g. :id, {carId}, <int:order_id>)."""
    params: list[str] = []
    for m in PATH_PARAM_RE.finditer(route_path):
        name = m.group(1) or m.group(2) or m.group(3)
        if name and name not in params:
            params.append(name)
    return params


def _count_community_rules_by_language(community_rules_dir: Path | None) -> dict[str, int]:
    counts: Counter[str] = Counter()
    if community_rules_dir is None or not community_rules_dir.is_dir():
        return {}
    for p in community_rules_dir.rglob("*.yaml"):
        rel = p.relative_to(community_rules_dir)
        if rel.parts:
            counts[rel.parts[0].lower()] += 1
    for p in community_rules_dir.rglob("*.yml"):
        rel = p.relative_to(community_rules_dir)
        if rel.parts:
            counts[rel.parts[0].lower()] += 1
    return dict(counts)


def _detect_frameworks_from_manifests(src_dir: Path, rel_files: list[str]) -> list[str]:
    """Detect web/API frameworks from dependency manifests without executing target code."""
    detected: set[str] = set()

    for rel in rel_files:
        name = Path(rel).name.lower()
        full = src_dir / rel
        if not full.is_file():
            continue
        try:
            if full.stat().st_size > 1_000_000:
                continue
        except OSError:
            continue

        if name == "package.json":
            try:
                pkg = json.loads(full.read_text(encoding="utf-8", errors="ignore"))
                deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
                dep_names = {k.lower() for k in deps.keys()}
                if "express" in dep_names:
                    detected.add("express")
                if any(d.startswith("@nestjs/") for d in dep_names):
                    detected.add("nestjs")
                if "fastify" in dep_names:
                    detected.add("fastify")
                if "koa" in dep_names:
                    detected.add("koa")
                if "next" in dep_names:
                    detected.add("nextjs")
            except (OSError, json.JSONDecodeError, AttributeError):
                pass
        elif name in ("pyproject.toml", "pipfile", "setup.py") or (name.startswith("requirements") and name.endswith(".txt")):
            txt = full.read_text(encoding="utf-8", errors="ignore").lower()
            if "fastapi" in txt:
                detected.add("fastapi")
            if "django" in txt:
                detected.add("django")
            if "flask" in txt:
                detected.add("flask")
        elif name in ("pom.xml", "build.gradle", "build.gradle.kts"):
            txt = full.read_text(encoding="utf-8", errors="ignore").lower()
            if "spring-boot" in txt or "spring-web" in txt or "springframework" in txt:
                detected.add("spring")
            if "quarkus" in txt:
                detected.add("quarkus")
        elif name.endswith(".csproj"):
            txt = full.read_text(encoding="utf-8", errors="ignore").lower()
            if "aspnetcore" in txt or "microsoft.net.sdk.web" in txt:
                detected.add("aspnet")
        elif name == "composer.json":
            txt = full.read_text(encoding="utf-8", errors="ignore").lower()
            if "symfony/" in txt:
                detected.add("symfony")
            if "laravel/framework" in txt:
                detected.add("laravel")
        elif name == "go.mod":
            txt = full.read_text(encoding="utf-8", errors="ignore").lower()
            if "gin-gonic/gin" in txt:
                detected.add("gin")
            if "labstack/echo" in txt:
                detected.add("echo")
            if "gofiber/fiber" in txt:
                detected.add("fiber")

    return sorted(detected)


def detect_repo_stack(
    src_dir: Path,
    *,
    community_rules_dir: Path | None = None,
    respect_gitignore: bool = True,
) -> dict[str, Any]:
    """Detect languages (Linguist-style file census) and frameworks from repo contents."""
    hashes = scan_file_hashes(src_dir, respect_gitignore=respect_gitignore)
    rel_files = sorted(hashes.keys())
    lang_counts: Counter[str] = Counter()

    for rel in rel_files:
        p = Path(rel)
        fname_lower = p.name.lower()
        if fname_lower in FILENAME_TO_LANGUAGE:
            lang_counts[FILENAME_TO_LANGUAGE[fname_lower]] += 1
            continue
        ext = p.suffix.lower()
        if ext in EXT_TO_LANGUAGE:
            lang_counts[EXT_TO_LANGUAGE[ext]] += 1

    total_classified = sum(lang_counts.values()) or 1
    rules_by_lang = _count_community_rules_by_language(community_rules_dir)
    frameworks = _detect_frameworks_from_manifests(src_dir, rel_files)

    languages: list[dict[str, Any]] = []
    for lang, count in lang_counts.most_common():
        rules_cnt = rules_by_lang.get(lang, 0)
        if lang == "typescript" and rules_cnt == 0:
            rules_cnt = rules_by_lang.get("javascript", 0)
        languages.append(
            {
                "name": lang,
                "files": count,
                "pct": round(count * 100.0 / total_classified, 1),
                "rules_available": rules_cnt,
                "inventory_supported": lang in INVENTORY_SUPPORTED_LANGUAGES,
            }
        )

    return {
        "languages": languages,
        "frameworks_detected": frameworks,
        "total_files": len(rel_files),
    }


def select_inventory_rulesets(stack_info: dict[str, Any], inventory_rules_dir: Path) -> list[Path]:
    """Select inventory YAML rulesets matching the detected repository languages."""
    if not inventory_rules_dir.is_dir():
        return []
    detected_langs = {item["name"] for item in (stack_info.get("languages") or []) if item.get("files", 0) > 0}
    selected_names: set[str] = set()
    for lang in detected_langs:
        for fname in LANGUAGE_TO_RULESETS.get(lang, ()):
            selected_names.add(fname)

    selected_paths: list[Path] = []
    for fname in sorted(selected_names):
        candidate = inventory_rules_dir / fname
        if candidate.is_file():
            selected_paths.append(candidate)
    return selected_paths


def _strip_quotes(raw: str) -> str:
    s = (raw or "").strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"', "`"):
        return s[1:-1]
    if len(s) >= 3 and s[0] in ("r", "R") and s[1] == s[-1] and s[1] in ("'", '"'):
        return s[2:-1]
    return s


def _expand_route_paths(raw_path: str) -> list[str]:
    """Expand single quoted path or array of quoted paths (e.g. `['/a', '/b']`)."""
    s = (raw_path or "").strip()
    if s.startswith("[") and s.endswith("]"):
        found = STRING_LITERAL_RE.findall(s)
        return found if found else [_strip_quotes(s)]
    return [_strip_quotes(s)]


def _parse_middleware_tokens(raw_mw: str) -> list[str]:
    text = (raw_mw or "").strip()
    if not text:
        return []
    # Split on commas at top-level or whitespace between metavariable ellipsis items
    tokens: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in text:
        if ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch in ",\n" and depth == 0:
            tok = "".join(buf).strip()
            if tok:
                tokens.append(tok)
            buf = []
        else:
            buf.append(ch)
    last = "".join(buf).strip()
    if last:
        # Opengrep $...MW joins ellipsis elements with spaces when multiple args exist
        if depth == 0 and "," not in text and " " in last:
            parts = _split_top_level_spaces(last)
            tokens.extend(parts)
        else:
            tokens.append(last)
    return [t[:80] for t in tokens if t]


def _split_top_level_spaces(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_quote: str | None = None
    for ch in text:
        if in_quote:
            buf.append(ch)
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch.isspace() and depth == 0:
            tok = "".join(buf).strip()
            if tok:
                parts.append(tok)
            buf = []
        else:
            buf.append(ch)
    tok = "".join(buf).strip()
    if tok:
        parts.append(tok)
    return parts


def _infer_enclosing_function(
    src_dir: Path | None,
    rel_path: str,
    line_no: int | None,
    file_cache: dict[str, list[str]],
) -> str:
    """Scan upwards from line_no in rel_path to find the enclosing function/method name."""
    if src_dir is None or not line_no or line_no < 1:
        return "module"
    if rel_path not in file_cache:
        try:
            candidate = (src_dir.resolve() / rel_path).resolve()
            if not candidate.is_relative_to(src_dir.resolve()) or not candidate.is_file():
                file_cache[rel_path] = []
            else:
                file_cache[rel_path] = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            file_cache[rel_path] = []
    lines = file_cache[rel_path]
    if not lines:
        return "module"
    idx = min(line_no, len(lines)) - 1
    for cur in range(idx, max(-1, idx - 120), -1):
        text = lines[cur]
        for pat in FUNC_DEF_PATTERNS:
            m = pat.match(text)
            if m:
                return m.group(1)
    return "module"


def _has_route_level_auth(
    *,
    middlewares: list[str],
    handler: str,
    file_path: str,
    line: int,
    route_path: str,
    auth_decorators_by_file: dict[str, list[tuple[int, str, str]]],
    scoped_auth_prefixes: list[tuple[str, str]],
    extra_lines: str = "",
) -> bool:
    for mw in middlewares:
        if AUTH_HINT_RE.search(mw):
            return True
    if AUTH_HINT_RE.search(extra_lines):
        return True
    # Match auth decorator on same handler name OR immediately above endpoint (0..3 lines above)
    for dec_line, _dec_name, dec_handler in auth_decorators_by_file.get(file_path, []):
        if dec_handler and handler and dec_handler == handler:
            return True
        if not dec_handler and 0 <= (line - dec_line) <= 3:
            return True
    # Check path-scoped Express auth middlewares (e.g. app.use('/rest/basket', security.isAuthorized()))
    norm_route = route_path.rstrip("/") or "/"
    for prefix, _mw_name in scoped_auth_prefixes:
        norm_pref = prefix.rstrip("/") or "/"
        if norm_route == norm_pref or norm_route.startswith(norm_pref + "/"):
            return True
    return False


def _join_route_paths(prefix: str, sub: str, *, force_prepend: bool = False) -> str:
    """Join a controller/group prefix with a sub-route cleanly.

    For MVC `[Route]`, a leading `/` or `~/` on the action overrides the controller prefix.
    For Minimal API `MapGroup`, `force_prepend=True` always prepends the group prefix.
    """
    p = (prefix or "").strip()
    s = (sub or "").strip()
    if not force_prepend:
        if s.startswith("~/"):
            return s[1:]
        if s.startswith("/"):
            return s
    p_clean = p.strip("/")
    s_clean = s.strip("/")
    if p_clean and s_clean:
        return f"/{p_clean}/{s_clean}"
    if p_clean:
        return f"/{p_clean}"
    if s_clean:
        return f"/{s_clean}"
    return "/"


def _resolve_aspnet_controller_prefix(raw_prefix: str, class_name: str) -> str:
    """Replace ASP.NET `[controller]` token with lowercase controller stem."""
    pref = _strip_quotes(raw_prefix)
    stem = class_name.strip()
    if stem.lower().endswith("controller") and len(stem) > len("controller"):
        stem = stem[: -len("controller")]
    return re.sub(r"(?i)\[controller\]", stem.lower(), pref)


def build_surface_from_opengrep_json(
    opengrep_data: dict[str, Any] | None,
    src_dir: Path | None,
    stack_info: dict[str, Any],
) -> dict[str, Any]:
    """Transform Opengrep `--json` inventory results + repo stack info into `surface.json`."""
    results = (opengrep_data or {}).get("results") or []

    # First pass: collect global auth, path-scoped auth middlewares, auth decorators,
    # class-level auth spans, controller [Route] prefixes, MapGroup definitions, and explicit allow_anonymous
    has_global_auth = False
    auth_decorators_by_file: dict[str, list[tuple[int, str, str]]] = {}
    class_auth_ranges_by_file: dict[str, list[tuple[int, int]]] = {}
    controller_routes_by_file: dict[str, list[tuple[int, int, str]]] = {}
    route_groups_by_file: dict[str, dict[str, dict[str, Any]]] = {}
    allow_anonymous_by_file: dict[str, set[str]] = {}
    scoped_auth_prefixes: list[tuple[str, str]] = []

    raw_endpoints: list[dict[str, Any]] = []
    raw_sinks: list[dict[str, Any]] = []
    entrypoints_other: list[dict[str, Any]] = []

    for r in results:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        inv_type = str(meta.get("sec-audit-inventory") or "").strip().lower()
        if not inv_type:
            continue

        rel_file = _clean_path(str(r.get("path") or ""), src_dir=src_dir)
        start_line = int((r.get("start") or {}).get("line") or 0)
        end_line = int((r.get("end") or {}).get("line") or start_line)
        metavars = {
            k: str((v or {}).get("abstract_content") or "")
            for k, v in (extra.get("metavars") or {}).items()
            if isinstance(v, dict)
        }
        lines_text = str(extra.get("lines") or "")

        if inv_type == "global_auth":
            has_global_auth = True
        elif inv_type == "controller_route":
            cls_name = (metavars.get("$CLASS") or "").strip()
            pref = _resolve_aspnet_controller_prefix(metavars.get("$PREFIX", ""), cls_name)
            if pref:
                controller_routes_by_file.setdefault(rel_file, []).append((start_line, end_line, pref))
        elif inv_type == "route_group":
            grp_var = (metavars.get("$GRP") or "").strip()
            if grp_var:
                entry = route_groups_by_file.setdefault(rel_file, {}).setdefault(
                    grp_var, {"prefix": "", "auth": None}
                )
                raw_pref = metavars.get("$PREFIX", "")
                if raw_pref:
                    entry["prefix"] = _strip_quotes(raw_pref)
                if ".RequireAuthorization(" in lines_text:
                    entry["auth"] = "present"
                elif ".AllowAnonymous(" in lines_text:
                    entry["auth"] = "absent"
        elif inv_type == "auth_decorator":
            dec_name = metavars.get("$DEC") or metavars.get("$ANN") or metavars.get("$...GUARD") or "auth"
            dec_handler = (metavars.get("$HANDLER") or "").strip()
            if str(meta.get("scope") or "").lower() == "class":
                class_auth_ranges_by_file.setdefault(rel_file, []).append((start_line, end_line))
            else:
                auth_decorators_by_file.setdefault(rel_file, []).append((start_line, dec_name, dec_handler))
        elif inv_type == "allow_anonymous":
            anon_handler = (metavars.get("$HANDLER") or "").strip()
            if anon_handler:
                allow_anonymous_by_file.setdefault(rel_file, set()).add(anon_handler)
        elif inv_type == "middleware":
            mw_tokens = _parse_middleware_tokens(metavars.get("$...MW", ""))
            if any(AUTH_HINT_RE.search(t) for t in mw_tokens):
                for p in _expand_route_paths(metavars.get("$PATH", "")):
                    if p:
                        scoped_auth_prefixes.append((p, ",".join(mw_tokens)))
        elif inv_type == "endpoint":
            raw_endpoints.append(
                {
                    "framework": str(meta.get("framework") or "unknown"),
                    "file": rel_file,
                    "line": start_line,
                    "metavars": metavars,
                    "lines": lines_text,
                }
            )
        elif inv_type == "sink":
            raw_sinks.append(
                {
                    "kind": str(meta.get("kind") or "other"),
                    "file": rel_file,
                    "line": start_line,
                    "lines": lines_text,
                }
            )
        elif inv_type == "entrypoint_other":
            entrypoints_other.append(
                {
                    "kind": str(meta.get("kind") or "message_consumer"),
                    "file": rel_file,
                    "line": start_line,
                    "detail": _strip_quotes(metavars.get("$EVENT") or metavars.get("$HANDLER") or ""),
                }
            )

    # Second pass: build normalized endpoints with stable IDs and auth classification
    endpoints: list[dict[str, Any]] = []
    seen_ep_ids: set[str] = set()

    for item in raw_endpoints:
        fw = item["framework"]
        mv = item["metavars"]
        rel_file = item["file"]
        line = item["line"]

        raw_method = SPRING_ANN_TO_METHOD.get(mv.get("$METHOD", ""), "") or mv.get("$METHOD") or SPRING_ANN_TO_METHOD.get(mv.get("$ANN", ""), "ALL")
        method = raw_method.upper()
        if method == "API_ROUTE":
            method = "ALL"

        raw_path = mv.get("$PATH", "")
        handler = (mv.get("$HANDLER") or "").strip()[:100]
        middlewares = _parse_middleware_tokens(mv.get("$...MW", ""))

        # Resolve enclosing ASP.NET controller [Route(...)] or MapGroup prefix
        enclosing_prefix = ""
        is_route_group = False
        group_auth_state: str | None = None
        if fw == "aspnet":
            app_var = (mv.get("$APP") or "").strip()
            grp_info = route_groups_by_file.get(rel_file, {}).get(app_var) if app_var else None
            if grp_info:
                enclosing_prefix = str(grp_info.get("prefix") or "")
                is_route_group = True
                group_auth_state = grp_info.get("auth")
            else:
                for c_start, c_end, c_pref in controller_routes_by_file.get(rel_file, []):
                    if c_start <= line <= c_end:
                        enclosing_prefix = c_pref
                        break

        if raw_path:
            raw_paths = _expand_route_paths(raw_path)
            paths = [
                _join_route_paths(enclosing_prefix, p, force_prepend=is_route_group) if enclosing_prefix else p
                for p in raw_paths
            ]
        elif enclosing_prefix:
            paths = [_join_route_paths(enclosing_prefix, "", force_prepend=is_route_group)]
        else:
            paths = [f"/{handler}"]

        in_class_auth = any(
            c_start <= line <= c_end for c_start, c_end in class_auth_ranges_by_file.get(rel_file, [])
        )

        for route_path in paths:
            if not route_path:
                route_path = "/"
            ep_id = compute_endpoint_id(fw, rel_file, method, route_path)
            if ep_id in seen_ep_ids:
                continue
            seen_ep_ids.add(ep_id)

            explicit_anon = (
                (handler and handler in allow_anonymous_by_file.get(rel_file, set()))
                or ".AllowAnonymous(" in item["lines"]
                or (group_auth_state == "absent" and ".RequireAuthorization(" not in item["lines"])
            )
            route_auth = (not explicit_anon) and (
                in_class_auth
                or group_auth_state == "present"
                or _has_route_level_auth(
                    middlewares=middlewares,
                    handler=handler,
                    file_path=rel_file,
                    line=line,
                    route_path=route_path,
                    auth_decorators_by_file=auth_decorators_by_file,
                    scoped_auth_prefixes=scoped_auth_prefixes,
                    extra_lines=item["lines"],
                )
            )
            if explicit_anon:
                auth_state = "absent"
            elif route_auth:
                auth_state = "present"
            elif has_global_auth:
                auth_state = "unknown"
            else:
                auth_state = "absent"

            endpoints.append(
                {
                    "endpoint_id": ep_id,
                    "framework": fw,
                    "method": method,
                    "path": route_path,
                    "file": rel_file,
                    "line": line,
                    "handler": handler,
                    "middlewares": middlewares,
                    "auth": auth_state,
                    "id_params": extract_path_params(route_path),
                }
            )

    endpoints.sort(key=lambda e: (e["file"], e["line"], e["method"], e["path"]))

    # Third pass: build normalized sinks with inferred enclosing function and line-independent IDs
    file_cache: dict[str, list[str]] = {}
    sinks: list[dict[str, Any]] = []
    sink_rank_counter: Counter[tuple[str, str, str]] = Counter()
    seen_sink_locs: set[tuple[str, str, int]] = set()

    for s in sorted(raw_sinks, key=lambda x: (x["file"], x["line"], x["kind"])):
        loc_key = (s["kind"], s["file"], s["line"])
        if loc_key in seen_sink_locs:
            continue
        seen_sink_locs.add(loc_key)
        fn_name = _infer_enclosing_function(src_dir, s["file"], s["line"], file_cache)
        rank_key = (s["kind"], s["file"], fn_name)
        rank = sink_rank_counter[rank_key]
        sink_rank_counter[rank_key] += 1
        sinks.append(
            {
                "sink_id": compute_sink_id(s["kind"], s["file"], fn_name, rank=rank),
                "kind": s["kind"],
                "file": s["file"],
                "line": s["line"],
                "function": fn_name,
            }
        )

    entrypoints_other.sort(key=lambda e: (e["file"], e["line"], e["kind"]))

    return {
        "schema_version": "1.0",
        "languages": stack_info.get("languages") or [],
        "frameworks_detected": stack_info.get("frameworks_detected") or [],
        "endpoints": endpoints,
        "sinks": sinks,
        "entrypoints_other": entrypoints_other,
    }


def load_surface_files(out_dir: Path | None) -> set[str]:
    """Return the set of repository-relative files belonging to surface.json if present."""
    if out_dir is None:
        return set()
    surface_path = out_dir / "surface.json"
    if not surface_path.is_file():
        return set()
    try:
        data = json.loads(surface_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    files: set[str] = set()
    for key in ("endpoints", "sinks", "entrypoints_other"):
        for item in data.get(key) or []:
            fp = str(item.get("file") or "").strip()
            if fp:
                files.add(fp)
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Auto-detect repo stack and build surface.json (D2)")
    parser.add_argument("--src-dir", type=Path, required=True, help="Target repository root")
    parser.add_argument("--out-dir", type=Path, default=None, help="Output directory for surface.json")
    parser.add_argument("--inventory-json", type=Path, default=None, help="Opengrep --json inventory output")
    parser.add_argument("--inventory-rules-dir", type=Path, default=None, help="Directory of inventory YAML rulesets")
    parser.add_argument("--community-rules-dir", type=Path, default=None, help="Community rules dir (for rules_available count)")
    parser.add_argument("--no-gitignore", action="store_true", help="Do not exclude .gitignore paths")
    parser.add_argument(
        "--detect-only",
        action="store_true",
        help="Only print selected inventory ruleset paths matching the detected stack (one per line)",
    )
    args = parser.parse_args(argv)

    stack_info = detect_repo_stack(
        args.src_dir,
        community_rules_dir=args.community_rules_dir,
        respect_gitignore=not args.no_gitignore,
    )

    if args.detect_only:
        if args.inventory_rules_dir:
            for rp in select_inventory_rulesets(stack_info, args.inventory_rules_dir):
                print(str(rp))
        return 0

    if args.out_dir is None:
        raise SystemExit("Erreur : --out-dir est requis sans --detect-only.")

    opengrep_data: dict[str, Any] | None = None
    if args.inventory_json and args.inventory_json.is_file():
        try:
            opengrep_data = json.loads(args.inventory_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            opengrep_data = None

    surface = build_surface_from_opengrep_json(opengrep_data, args.src_dir, stack_info)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    out_file = args.out_dir / "surface.json"
    out_file.write_text(json.dumps(surface, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    top_langs = ", ".join(f"{l['name']}({l['pct']}%)" for l in surface["languages"][:4]) or "aucun"
    fws = ", ".join(surface["frameworks_detected"]) or "aucun manifeste détecté"
    print(
        f"[surface] Stack={top_langs} | Frameworks={fws} | "
        f"endpoints={len(surface['endpoints'])}, sinks={len(surface['sinks'])}, "
        f"autres={len(surface['entrypoints_other'])} -> {out_file}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
