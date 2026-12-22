"""Deterministic SCA reachability analysis before LLM (D6.3, pure Python stdlib).

For each vulnerable dependency reported by Trivy (`category == "sca"`), inspects
application source files (excluding tests) to classify reachability as:
- `imported`     : package is imported directly in non-test application code;
- `not_imported` : package is a dev-only or direct manifest dependency never imported
                   in non-test application code -> downgraded to `INFO` (preserving
                   `original_severity`) and grouped into "Hygiène" in D7 reports;
- `unknown`      : transitive dependency not directly imported, or ecosystem source
                   files absent / package unparsed (keeps original severity safely).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from sec_audit.issue_db import scan_file_hashes
from sec_audit.verify import is_test_path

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


def collect_repo_imports(src_dir: Path, respect_gitignore: bool = True) -> dict[str, Any]:
    """Scan non-test source files under src_dir and index imported packages per ecosystem."""
    src_root = src_dir.resolve()
    all_files = sorted(scan_file_hashes(src_root, respect_gitignore=respect_gitignore).keys())

    imports_by_eco: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    scanned_files_by_eco: dict[str, int] = defaultdict(int)

    for rel in all_files:
        if is_test_path(rel):
            continue
        suffix = Path(rel).suffix.lower()
        fp = src_root / rel
        if not fp.is_file():
            continue

        if suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            scanned_files_by_eco["npm"] += 1
            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for m in JS_IMPORT_RE.finditer(text):
                pkg = _normalize_npm_specifier(m.group(1))
                if pkg and rel not in imports_by_eco["npm"][pkg]:
                    imports_by_eco["npm"][pkg].append(rel)

        elif suffix == ".py":
            scanned_files_by_eco["pypi"] += 1
            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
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
            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for m in JAVA_IMPORT_RE.finditer(text):
                imp = m.group(1).strip().lower()
                if imp and rel not in imports_by_eco["maven"][imp]:
                    imports_by_eco["maven"][imp].append(rel)

        elif suffix == ".go":
            scanned_files_by_eco["go"] += 1
            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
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
            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for m in CS_USING_RE.finditer(text):
                ns = m.group(1).strip().lower()
                if ns and rel not in imports_by_eco["nuget"][ns]:
                    imports_by_eco["nuget"][ns].append(rel)

    direct_deps, dev_only_deps = _parse_manifest_deps(src_root, all_files)
    return {
        "imports_by_eco": imports_by_eco,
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
        # Maven package is typically groupId:artifactId (e.g. org.apache.logging.log4j:log4j-core)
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


def annotate_sca_reachability(
    findings: list[dict[str, Any]],
    src_dir: Path | None,
    *,
    respect_gitignore: bool = True,
) -> dict[str, int]:
    """Annotate SCA findings with `reachability` (`imported` / `not_imported` / `unknown`).

    Downgrades `not_imported` SCA CVEs to `INFO` (preserving `original_severity`) so D7
    groups them under "Hygiène" while keeping transitive/unverifiable CVEs intact.
    """
    counts = {"imported": 0, "not_imported": 0, "unknown": 0}
    sca_findings = [f for f in findings if str(f.get("category") or "") == "sca"]
    if not sca_findings:
        return counts

    repo_index = collect_repo_imports(src_dir, respect_gitignore=respect_gitignore) if (src_dir and src_dir.is_dir()) else None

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

        scanned_cnt = int(repo_index["scanned_files_by_eco"].get(eco) or 0)
        if scanned_cnt == 0:
            f["reachability"] = "unknown"
            counts["unknown"] += 1
            continue

        pkg_key = _normalize_pypi_name(pkg) if eco == "pypi" else pkg.strip().lower()
        is_dev_only = pkg_key in (repo_index["dev_only_deps_by_eco"].get(eco) or set())
        is_direct = pkg_key in (repo_index["direct_deps_by_eco"].get(eco) or set())

        if is_dev_only or is_direct:
            f["reachability"] = "not_imported"
            f["original_severity"] = f.get("severity")
            f["severity"] = "INFO"
            scope_lbl = "dépendance de développement uniquement" if is_dev_only else "dépendance directe non importée"
            f["reachability_note"] = (
                f"Paquet '{pkg}' ({scope_lbl}) non importé dans le code applicatif hors tests "
                "— rétrogradé en INFO (hygiène / purge)."
            )
            counts["not_imported"] += 1
        else:
            # Conservative: transitive dependency in a lockfile may still be called by a direct dependency
            f["reachability"] = "unknown"
            counts["unknown"] += 1

    return counts
