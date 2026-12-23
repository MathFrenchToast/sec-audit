"""Deterministic SCA reachability analysis before LLM (D6.3 / R10, pure Python stdlib).

For each vulnerable dependency reported by Trivy (`category == "sca"`), inspects
application source files and configuration files (excluding tests and lockfiles)
to classify reachability as:
- `imported`     : package is explicitly imported in non-test application code;
- `unknown`      : package is referenced as a string in code/config (e.g. template
                   engines like `ejs`, ORM drivers like `pg` via `postgres`), is a
                   transitive dependency, or cannot be confirmed unused;
- `not_imported` : dev-only or direct manifest dependency with zero import and zero
                   string/config reference in non-test files.

R10 safety invariant: `not_imported` is an **indication only** and NEVER downgrades
a CVE below `LOW` (original severity is preserved so CRITICAL/HIGH CVEs can never
be silently masked).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from sec_audit.issue_db import scan_file_hashes

TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|fixtures?|mocks?)(?:/|$)|(?:\.test\.|\.spec\.|_test\.|^test_)",
    re.IGNORECASE,
)


def is_test_path(rel_path: str) -> bool:
    return bool(TEST_PATH_RE.search((rel_path or "").replace("\\", "/")))

# Common PyPI distribution name -> Python import module name mappings
PYPI_MODULE_ALIASES: dict[str, tuple[str, ...]] = {
    "beautifulsoup4": ("bs4",),
    "pyyaml": ("yaml",),
    "pillow": ("pil",),
    "scikit-learn": ("sklearn",),
    "python-jose": ("jose",),
    "pyjwt": ("jwt",),
    "python-dotenv": ("dotenv",),
    "python-dateutil": ("dateutil",),
    "python-multipart": ("multipart",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "mysqlclient": ("mysqldb",),
    "psycopg2-binary": ("psycopg2",),
    "django-cors-headers": ("corsheaders",),
    "djangorestframework": ("rest_framework",),
    "pycryptodome": ("crypto",),
    "pycryptodomex": ("cryptodome",),
    "attrs": ("attr", "attrs"),
    "pyopenssl": ("openssl",),
    "ruamel.yaml": ("ruamel",),
}

# Packages frequently loaded dynamically by frameworks/ORMs via string/config tokens (R10)
DYNAMIC_STRING_ALIASES: dict[str, tuple[str, ...]] = {
    "pg": ("pg", "postgres", "postgresql"),
    "pg-hstore": ("postgres", "postgresql"),
    "pg-native": ("postgres", "postgresql"),
    "mysql": ("mysql",),
    "mysql2": ("mysql", "mysql2"),
    "mariadb": ("mariadb",),
    "sqlite3": ("sqlite", "sqlite3"),
    "better-sqlite3": ("sqlite", "better-sqlite3"),
    "tedious": ("mssql", "tedious"),
    "oracledb": ("oracle", "oracledb"),
    "ejs": ("ejs",),
    "pug": ("pug",),
    "jade": ("jade",),
    "hbs": ("hbs", "handlebars"),
    "handlebars": ("handlebars", "hbs"),
    "swig": ("swig",),
    "nunjucks": ("nunjucks",),
    "mustache": ("mustache",),
    "psycopg2": ("postgres", "postgresql", "psycopg2"),
    "psycopg2-binary": ("postgres", "postgresql", "psycopg2"),
    "psycopg": ("postgres", "postgresql", "psycopg"),
    "pymysql": ("mysql", "pymysql"),
    "aiomysql": ("mysql", "aiomysql"),
    "asyncpg": ("postgres", "postgresql", "asyncpg"),
    "jinja2": ("jinja2", "jinja"),
}

MANIFEST_AND_LOCK_NAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "npm-shrinkwrap.json",
        "pyproject.toml",
        "poetry.lock",
        "pipfile",
        "pipfile.lock",
        "uv.lock",
        "go.mod",
        "go.sum",
        "pom.xml",
        "gradle.lockfile",
        "packages.lock.json",
        "packages.config",
    }
)

CONFIG_AND_CODE_SUFFIXES = frozenset(
    {
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".py",
        ".java",
        ".kt",
        ".go",
        ".cs",
        ".php",
        ".rb",
        ".json",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".properties",
        ".xml",
        ".config",
    }
)

TRIVY_PKG_RE = re.compile(r"(?:Package|PkgName)\s*:\s*([^\s,\n]+)", re.IGNORECASE)
TRIVY_INST_RE = re.compile(r"Installed Version\s*:\s*([^\s,\n]+)", re.IGNORECASE)
TRIVY_FIXED_RE = re.compile(r"Fixed Version\s*:\s*([^\n]+)", re.IGNORECASE)
PKG_AT_VER_RE = re.compile(r"\b(?:pkg|package)\s+([a-zA-Z0-9._/@-]+)@([^\s,)]+)", re.IGNORECASE)

JS_IMPORT_RE = re.compile(
    r"""(?m)(?:\bfrom\s+|\bimport\s+|\brequire\s*\(\s*|\bimport\s*\(\s*)['"]([^'"\n]+)['"]"""
)
PY_IMPORT_RE = re.compile(r"(?m)^\s*import\s+([A-Za-z0-9_.,\s]+)")
PY_FROM_RE = re.compile(r"(?m)^\s*from\s+([A-Za-z_][A-Za-z0-9_.]*)\s+import\b")
JAVA_IMPORT_RE = re.compile(r"(?m)^\s*import\s+(?:static\s+)?([A-Za-z0-9_.]+)\s*;?")
CS_USING_RE = re.compile(r"(?m)^\s*using\s+(?:static\s+)?([A-Za-z0-9_.]+)\s*;")
GO_SINGLE_IMPORT_RE = re.compile(r'(?m)^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"')
GO_BLOCK_IMPORT_RE = re.compile(r"(?s)\bimport\s*\((.*?)\)")
GO_QUOTED_PATH_RE = re.compile(r'"([^"]+)"')
REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
PYPROJECT_DEP_RE = re.compile(r"""['"]([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?(?:\s*[<>=!~;]|['"])""")
GO_MOD_REQ_RE = re.compile(r"(?m)^\s*(?:require\s+)?([a-zA-Z0-9._/-]+)\s+v[0-9][^\s]*(.*)$")

# Quoted string literals or YAML/properties key values in code & config (R10)
STRING_LITERAL_RE = re.compile(r"""['"]([A-Za-z0-9@._/:+-]{2,80})['"]""")
CONFIG_TOKEN_RE = re.compile(r"""(?m)^\s*[A-Za-z0-9_.-]+\s*[:=]\s*['"]?([A-Za-z0-9@._/:+-]{2,80})['"]?""")


def extract_sca_package_meta(finding: dict[str, Any]) -> tuple[str, str, str]:
    """Extract (package, installed_version, fixed_version) from an SCA finding."""
    msg = str(finding.get("message") or "")
    pkg = str(finding.get("package") or "").strip()
    inst = str(finding.get("installed_version") or "").strip()
    fixed = str(finding.get("fixed_version") or "").strip()

    if not pkg:
        m = TRIVY_PKG_RE.search(msg)
        if m:
            pkg = m.group(1).strip()
    if not inst:
        m = TRIVY_INST_RE.search(msg)
        if m:
            inst = m.group(1).strip()
    if not pkg:
        m = PKG_AT_VER_RE.search(msg)
        if m:
            pkg = m.group(1).strip()
            inst = inst or m.group(2).strip()
    if not fixed:
        m = TRIVY_FIXED_RE.search(msg)
        if m:
            fixed = m.group(1).strip().split(",")[0].strip()

    return pkg, inst, fixed


def infer_ecosystem_from_file(rel_file: str) -> str | None:
    name = Path(str(rel_file or "").replace("\\", "/")).name.lower()
    if name in ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json"):
        return "npm"
    if (
        name.startswith("requirements") and name.endswith(".txt")
        or name in ("pyproject.toml", "poetry.lock", "pipfile.lock", "uv.lock", "setup.py", "pipfile")
    ):
        return "pypi"
    if name in ("pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile"):
        return "maven"
    if name in ("go.mod", "go.sum"):
        return "go"
    if name.endswith(".csproj") or name in ("packages.lock.json", "packages.config"):
        return "nuget"
    return None


def _normalize_npm_specifier(spec: str) -> str | None:
    s = spec.strip()
    if not s or s.startswith((".", "/", "node:", "http:", "https:")):
        return None
    if s.startswith("@"):
        parts = s.split("/")
        return f"{parts[0]}/{parts[1]}".lower() if len(parts) >= 2 else None
    return s.split("/", 1)[0].lower()


def _normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name.strip().lower())


def _pypi_candidate_modules(pkg: str) -> set[str]:
    low = pkg.strip().lower()
    norm = _normalize_pypi_name(low)
    cands = {low, norm, low.replace("-", "_")}
    for alias in PYPI_MODULE_ALIASES.get(low, ()):
        cands.add(alias.lower())
    for alias in PYPI_MODULE_ALIASES.get(low.replace("_", "-"), ()):
        cands.add(alias.lower())
    return cands


def _string_candidate_tokens(pkg: str) -> set[str]:
    low = pkg.strip().lower()
    tokens = {low}
    if ":" in low:
        tokens.add(low.split(":", 1)[1])
    if "/" in low and not low.startswith("@"):
        tokens.add(low.rsplit("/", 1)[-1])
    for alias in DYNAMIC_STRING_ALIASES.get(low, ()):
        tokens.add(alias.lower())
    for alias in PYPI_MODULE_ALIASES.get(low, ()):
        tokens.add(alias.lower())
    return {t for t in tokens if len(t) >= 2}


def _parse_manifest_deps(src_root: Path, rel_files: list[str]) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Collect direct_deps and dev_only_deps per ecosystem from manifests present in the repository."""
    direct: dict[str, set[str]] = defaultdict(set)
    dev_all: dict[str, set[str]] = defaultdict(set)

    for rel in rel_files:
        name = Path(rel).name.lower()
        fp = src_root / rel
        if not fp.is_file():
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if name == "package.json":
            try:
                pj = json.loads(text)
            except json.JSONDecodeError:
                continue
            for dep in (pj.get("dependencies") or {}).keys():
                direct["npm"].add(str(dep).lower())
            for dep in (pj.get("peerDependencies") or {}).keys():
                direct["npm"].add(str(dep).lower())
            for dep in (pj.get("devDependencies") or {}).keys():
                dev_all["npm"].add(str(dep).lower())
        elif name == "package-lock.json":
            try:
                pl = json.loads(text)
            except json.JSONDecodeError:
                continue
            root_pkg = (pl.get("packages") or {}).get("") if isinstance(pl.get("packages"), dict) else None
            if isinstance(root_pkg, dict):
                for dep in (root_pkg.get("dependencies") or {}).keys():
                    direct["npm"].add(str(dep).lower())
                for dep in (root_pkg.get("devDependencies") or {}).keys():
                    dev_all["npm"].add(str(dep).lower())
        elif name.startswith("requirements") and name.endswith(".txt"):
            is_dev_req = any(tok in name for tok in ("dev", "test", "lint"))
            for ln in text.splitlines():
                clean = ln.split("#", 1)[0].strip()
                if not clean or clean.startswith("-"):
                    continue
                m = REQ_LINE_RE.match(clean)
                if m:
                    norm = _normalize_pypi_name(m.group(1))
                    if is_dev_req:
                        dev_all["pypi"].add(norm)
                    else:
                        direct["pypi"].add(norm)
        elif name == "pyproject.toml":
            for m in PYPROJECT_DEP_RE.finditer(text):
                direct["pypi"].add(_normalize_pypi_name(m.group(1)))
        elif name == "go.mod":
            for m in GO_MOD_REQ_RE.finditer(text):
                mod = m.group(1).strip().lower()
                trailing = m.group(2) or ""
                if "// indirect" not in trailing:
                    direct["go"].add(mod)

    dev_only: dict[str, set[str]] = {}
    for eco, dset in dev_all.items():
        dev_only[eco] = dset - direct.get(eco, set())
    return direct, dev_only


def _index_string_tokens(text: str, rel: str, string_refs: dict[str, list[str]]) -> None:
    """Index quoted strings & config values (including URL schemes like postgres://) for R10 dynamic loading."""
    found: set[str] = set()
    for m in STRING_LITERAL_RE.finditer(text):
        raw = m.group(1).strip().lower()
        found.add(raw)
        if "://" in raw:
            found.add(raw.split("://", 1)[0])
    for m in CONFIG_TOKEN_RE.finditer(text):
        raw = m.group(1).strip().lower()
        found.add(raw)
        if "://" in raw:
            found.add(raw.split("://", 1)[0])
    for tok in found:
        files = string_refs[tok]
        if len(files) < 5 and rel not in files:
            files.append(rel)


def collect_repo_imports(src_dir: Path, respect_gitignore: bool = True) -> dict[str, Any]:
    """Scan non-test source & config files under src_dir and index imports + string references per ecosystem."""
    src_root = src_dir.resolve()
    all_files = sorted(scan_file_hashes(src_root, respect_gitignore=respect_gitignore).keys())

    imports_by_eco: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    scanned_files_by_eco: dict[str, int] = defaultdict(int)
    string_refs: dict[str, list[str]] = defaultdict(list)

    for rel in all_files:
        if is_test_path(rel):
            continue
        p_rel = Path(rel)
        name_low = p_rel.name.lower()
        suffix = p_rel.suffix.lower()
        fp = src_root / rel
        if not fp.is_file():
            continue

        is_manifest_or_lock = (
            name_low in MANIFEST_AND_LOCK_NAMES
            or (name_low.startswith("requirements") and name_low.endswith(".txt"))
            or name_low.endswith(".csproj")
        )
        should_read = suffix in CONFIG_AND_CODE_SUFFIXES or name_low.startswith(".env")
        if not should_read:
            continue

        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if not is_manifest_or_lock:
            _index_string_tokens(text, rel, string_refs)

        if suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            scanned_files_by_eco["npm"] += 1
            for m in JS_IMPORT_RE.finditer(text):
                pkg = _normalize_npm_specifier(m.group(1))
                if pkg and rel not in imports_by_eco["npm"][pkg]:
                    imports_by_eco["npm"][pkg].append(rel)

        elif suffix == ".py":
            scanned_files_by_eco["pypi"] += 1
            for m in PY_IMPORT_RE.finditer(text):
                for part in m.group(1).split(","):
                    mod = part.strip().split(" ", 1)[0].split(".", 1)[0].strip().lower()
                    if mod and rel not in imports_by_eco["pypi"][mod]:
                        imports_by_eco["pypi"][mod].append(rel)
            for m in PY_FROM_RE.finditer(text):
                mod = m.group(1).split(".", 1)[0].strip().lower()
                if mod and rel not in imports_by_eco["pypi"][mod]:
                    imports_by_eco["pypi"][mod].append(rel)

        elif suffix in (".java", ".kt"):
            scanned_files_by_eco["maven"] += 1
            for m in JAVA_IMPORT_RE.finditer(text):
                imp = m.group(1).strip().lower()
                if imp and rel not in imports_by_eco["maven"][imp]:
                    imports_by_eco["maven"][imp].append(rel)

        elif suffix == ".go":
            scanned_files_by_eco["go"] += 1
            for m in GO_SINGLE_IMPORT_RE.finditer(text):
                imp = m.group(1).strip().lower()
                if imp and rel not in imports_by_eco["go"][imp]:
                    imports_by_eco["go"][imp].append(rel)
            for blk in GO_BLOCK_IMPORT_RE.finditer(text):
                for qm in GO_QUOTED_PATH_RE.finditer(blk.group(1)):
                    imp = qm.group(1).strip().lower()
                    if imp and rel not in imports_by_eco["go"][imp]:
                        imports_by_eco["go"][imp].append(rel)

        elif suffix == ".cs":
            scanned_files_by_eco["nuget"] += 1
            for m in CS_USING_RE.finditer(text):
                ns = m.group(1).strip().lower()
                if ns and rel not in imports_by_eco["nuget"][ns]:
                    imports_by_eco["nuget"][ns].append(rel)

    direct_deps, dev_only_deps = _parse_manifest_deps(src_root, all_files)
    return {
        "imports_by_eco": imports_by_eco,
        "string_refs": string_refs,
        "scanned_files_by_eco": dict(scanned_files_by_eco),
        "direct_deps_by_eco": direct_deps,
        "dev_only_deps_by_eco": dev_only_deps,
    }


def _match_package_in_imports(eco: str, pkg: str, eco_imports: dict[str, list[str]]) -> list[str]:
    low = pkg.strip().lower()
    if not low or not eco_imports:
        return []

    if eco == "npm":
        return list(eco_imports.get(low) or [])

    if eco == "pypi":
        matched: list[str] = []
        for cand in _pypi_candidate_modules(low):
            for f in eco_imports.get(cand) or []:
                if f not in matched:
                    matched.append(f)
        return matched

    if eco == "go":
        matched = []
        for imp_path, files in eco_imports.items():
            if imp_path == low or imp_path.startswith(low + "/"):
                for f in files:
                    if f not in matched:
                        matched.append(f)
        return matched

    if eco == "maven":
        parts = low.split(":", 1)
        group_tok = parts[0]
        art_tok = parts[1].replace("-", "") if len(parts) == 2 else ""
        matched = []
        for imp_path, files in eco_imports.items():
            if imp_path.startswith(group_tok) or (art_tok and art_tok in imp_path.replace(".", "")):
                for f in files:
                    if f not in matched:
                        matched.append(f)
        return matched

    if eco == "nuget":
        matched = []
        for ns, files in eco_imports.items():
            if ns == low or ns.startswith(low + ".") or low.startswith(ns + "."):
                for f in files:
                    if f not in matched:
                        matched.append(f)
        return matched

    return []


def _match_package_in_strings(pkg: str, string_refs: dict[str, list[str]]) -> list[str]:
    matched: list[str] = []
    for tok in _string_candidate_tokens(pkg):
        for f in string_refs.get(tok) or []:
            if f not in matched:
                matched.append(f)
    return matched[:5]


def annotate_sca_reachability(
    findings: list[dict[str, Any]],
    src_dir: Path | None,
    *,
    respect_gitignore: bool = True,
) -> dict[str, int]:
    """Annotate SCA findings with `reachability` (`imported` / `not_imported` / `unknown`).

    Per R10:
    - Searches explicit imports AND string/config references (dynamic loaders such as `ejs`, `pg`).
    - When in doubt (string/config match or transitive dep), classifies as `unknown`.
    - `not_imported` is an **indication only**: NEVER downgrades severity below `LOW`
      (preserves original severity so CRITICAL/HIGH CVEs are never silently masked).
    """
    counts = {"imported": 0, "not_imported": 0, "unknown": 0}
    sca_findings = [f for f in findings if str(f.get("category") or "") == "sca"]
    if not sca_findings:
        return counts

    repo_index = (
        collect_repo_imports(src_dir, respect_gitignore=respect_gitignore)
        if (src_dir and src_dir.is_dir())
        else None
    )

    for f in sca_findings:
        pkg, inst, fixed = extract_sca_package_meta(f)
        if pkg:
            f["package"] = pkg
        if inst:
            f["installed_version"] = inst
        if fixed:
            f["fixed_version"] = fixed

        eco = infer_ecosystem_from_file(str(f.get("file") or ""))
        if not repo_index or not eco or not pkg:
            f["reachability"] = "unknown"
            counts["unknown"] += 1
            continue

        eco_imports = repo_index["imports_by_eco"].get(eco) or {}
        matched_files = _match_package_in_imports(eco, pkg, eco_imports)
        if matched_files:
            f["reachability"] = "imported"
            f["reachability_files"] = matched_files[:5]
            counts["imported"] += 1
            continue

        # R10: check string/config references (e.g. app.set('view engine', 'ejs'), dialect: 'postgres')
        str_files = _match_package_in_strings(pkg, repo_index.get("string_refs") or {})
        if str_files:
            f["reachability"] = "unknown"
            f["reachability_files"] = str_files
            f["reachability_note"] = (
                f"Référence chaîne/configuration détectée pour '{pkg}' ({', '.join(str_files[:3])}) "
                "— chargement dynamique possible, conservé en statut unknown."
            )
            counts["unknown"] += 1
            continue

        scanned_cnt = int(repo_index["scanned_files_by_eco"].get(eco) or 0)
        if scanned_cnt == 0:
            f["reachability"] = "unknown"
            counts["unknown"] += 1
            continue

        pkg_key = _normalize_pypi_name(pkg) if eco == "pypi" else pkg.strip().lower()
        is_dev_only = pkg_key in (repo_index["dev_only_deps_by_eco"].get(eco) or set())
        is_direct = pkg_key in (repo_index["direct_deps_by_eco"].get(eco) or set())

        if is_dev_only or is_direct:
            # R10: indication only — NEVER downgrade below LOW, preserve original severity!
            f["reachability"] = "not_imported"
            scope_lbl = "dépendance de développement uniquement" if is_dev_only else "dépendance directe non importée"
            f["reachability_note"] = (
                f"Indication : '{pkg}' ({scope_lbl}) sans import ni référence chaîne détectée hors tests "
                "(sévérité conservée — vérification ou purge recommandée)."
            )
            counts["not_imported"] += 1
        else:
            f["reachability"] = "unknown"
            counts["unknown"] += 1

    return counts
