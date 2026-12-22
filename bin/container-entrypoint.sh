#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-scan}"
SRC_DIR="${SEC_AUDIT_SRC:-/src}"
OUT_DIR="${SEC_AUDIT_OUT:-/out}"
PROJECT_NAME="${SEC_AUDIT_PROJECT_NAME:-$(basename "${SRC_DIR}")}"
OFFLINE="${SEC_AUDIT_OFFLINE:-0}"
NO_GITIGNORE="${SEC_AUDIT_NO_GITIGNORE:-0}"
TRIVY_SEVERITY="${SEC_AUDIT_TRIVY_SEVERITY:-HIGH,CRITICAL}"
COMMUNITY_RULES="${SEC_AUDIT_COMMUNITY_RULES:-/opt/sec-audit/rules/community}"
BUILTIN_CUSTOM_RULES="${SEC_AUDIT_BUILTIN_CUSTOM_RULES:-/opt/sec-audit/rules/custom}"
INVENTORY_RULES="${SEC_AUDIT_INVENTORY_RULES:-/opt/sec-audit/rules/inventory}"
RULES_INDEX="${SEC_AUDIT_RULES_INDEX:-/opt/sec-audit/rules/rules-index.json}"
MAX_CANDIDATES="${SEC_AUDIT_MAX_CANDIDATES:-400}"
EXTRA_CUSTOM_RULES="/custom-rules"

# Default non-relevant directories and generated artifacts excluded from static scans
# (Lockfiles are intentionally kept for Trivy SCA & SBOM generation.)
DEFAULT_SKIP_DIRS=(
    ".audit-report"
    ".git"
    "node_modules"
    "vendor"
    "dist"
    "dev-dist"
    "build"
    "target"
    "out"
    "coverage"
    ".venv"
    "venv"
    "__pycache__"
    ".tox"
    ".pytest_cache"
    ".next"
    ".nuxt"
    "bin"
    "obj"
)

DEFAULT_SKIP_FILES=(
    "*.min.js"
    "*.min.css"
    "*.bundle.js"
    "*.map"
)

mkdir -p "${OUT_DIR}"
if [ ! -f "${OUT_DIR}/.gitignore" ]; then
    printf '*\n' > "${OUT_DIR}/.gitignore"
fi

if [ "${MODE}" = "finalize" ]; then
    echo "[sec-audit] Consolidation du rapport final dans ${OUT_DIR}..."
    DB_FILE="${SEC_AUDIT_DB_PATH:-${OUT_DIR}/sec-audit.db}"
    if [ -f "${OUT_DIR}/TRIAGE.md" ] && [ -f "${OUT_DIR}/findings-compact.json" ]; then
        TRIAGE_ARGS=(--db "${DB_FILE}" --out-dir "${OUT_DIR}" --project-name "${PROJECT_NAME}")
        if [ -d "${SRC_DIR}" ]; then
            TRIAGE_ARGS+=(--src-dir "${SRC_DIR}")
        fi
        if [ "${NO_GITIGNORE}" = "1" ]; then
            TRIAGE_ARGS+=(--no-gitignore)
        fi
        python3 -m sec_audit.issue_db apply-triage "${TRIAGE_ARGS[@]}" || true
    fi
    python3 -m sec_audit.render_report \
        --out-dir "${OUT_DIR}" \
        --src-dir "${SRC_DIR}" \
        --project-name "${PROJECT_NAME}" \
        --final
    echo "[sec-audit] Rapport final généré : ${OUT_DIR}/AUDIT_REPORT.html et ${OUT_DIR}/AUDIT_REPORT.md"
    exit 0
fi

if [ "${MODE}" != "scan" ]; then
    echo "Usage: container-entrypoint.sh [scan|finalize]" >&2
    exit 2
fi

if [ ! -d "${SRC_DIR}" ]; then
    echo "[sec-audit] Erreur : dossier source introuvable (${SRC_DIR})." >&2
    exit 1
fi

# Collect exclusions from .gitignore (unless --no-gitignore) and optional .sec-auditignore
GITIGNORE_EXCLUDES=()
if [ "${NO_GITIGNORE}" != "1" ] && [ -f "${SRC_DIR}/.gitignore" ]; then
    while IFS= read -r raw_line || [ -n "${raw_line}" ]; do
        line="${raw_line%%#*}"
        line="$(echo "${line}" | xargs || true)"
        # Skip empty lines and negation rules (!pattern)
        if [ -z "${line}" ] || [[ "${line}" == !* ]]; then
            continue
        fi
        # Strip leading slash (anchored at repo root)
        line="${line#/}"
        if [ -n "${line}" ]; then
            GITIGNORE_EXCLUDES+=("${line}")
        fi
    done < "${SRC_DIR}/.gitignore"
    echo "[sec-audit] .gitignore pris en compte (${#GITIGNORE_EXCLUDES[@]} motif(s))."
fi

EXTRA_EXCLUDES=()
if [ -f "${SRC_DIR}/.sec-auditignore" ]; then
    while IFS= read -r raw_line || [ -n "${raw_line}" ]; do
        line="${raw_line%%#*}"
        line="$(echo "${line}" | xargs || true)"
        if [ -n "${line}" ]; then
            EXTRA_EXCLUDES+=("${line#/}")
        fi
    done < "${SRC_DIR}/.sec-auditignore"
    echo "[sec-audit] .sec-auditignore détecté (${#EXTRA_EXCLUDES[@]} motif(s) supplémentaire(s))."
fi

ALL_CUSTOM_EXCLUDES=("${GITIGNORE_EXCLUDES[@]}" "${EXTRA_EXCLUDES[@]}")

GIT_ENV=()
IS_VALID_GIT=0
if [ -n "${SEC_AUDIT_GIT_DIR:-}" ] && [ -d "${SEC_AUDIT_GIT_DIR}" ]; then
    GIT_ENV=(env "GIT_DIR=${SEC_AUDIT_GIT_DIR}" "GIT_WORK_TREE=${SRC_DIR}")
fi
if "${GIT_ENV[@]}" git -C "${SRC_DIR}" rev-parse --verify HEAD >/dev/null 2>&1; then
    IS_VALID_GIT=1
fi

START_TS="$(date +%s)"
echo "============================================================"
echo " sec-audit — Phase 1 : Analyse déterministe"
echo " Projet  : ${PROJECT_NAME}"
echo " Source  : ${SRC_DIR}"
echo " Sortie  : ${OUT_DIR}"
echo " Offline : ${OFFLINE}"
echo "============================================================"

# Load pinned versions / digests baked at Docker build time if present (P0-6)
VERSIONS_ENV="/opt/sec-audit/versions.env"
if [ -f "${VERSIONS_ENV}" ]; then
    # shellcheck disable=SC1090
    source "${VERSIONS_ENV}"
fi

GL_VERSION="$(gitleaks version 2>/dev/null | head -n 1 || echo "unknown")"
TRIVY_VERSION="$(trivy --version 2>/dev/null | head -n 1 | sed 's/^Version:[[:space:]]*//' || echo "unknown")"
OG_VERSION="$(opengrep --version 2>/dev/null | head -n 1 || echo "unknown")"

GL_STATUS="skipped"; GL_RC=""; GL_DUR=0
TRIVY_STATUS="skipped"; TRIVY_RC=""; SBOM_RC=""; TRIVY_DUR=0
OG_STATUS="skipped"; OG_RC=""; OG_DUR=0

# 1. Secrets (Gitleaks v8.19+ : git ou dir, avec --redact obligatoire)
rm -f "${OUT_DIR}/gitleaks.sarif"
if [ "${SEC_AUDIT_SKIP_GITLEAKS:-0}" != "1" ]; then
    echo "[1/4] Scan des secrets (Gitleaks, valeurs masquées --redact)..."
    GL_START="$(date +%s)"
    GL_RC=0
    if [ "${IS_VALID_GIT}" = "1" ]; then
        "${GIT_ENV[@]}" gitleaks git "${SRC_DIR}" \
            --redact \
            --report-format sarif \
            --report-path "${OUT_DIR}/gitleaks.sarif" \
            --exit-code 0 \
            --no-banner || GL_RC=$?
    else
        echo "[INFO] Dépôt Git absent, sans commit ou gitdir externe non monté : bascule sur gitleaks dir."
        GITLEAKS_TMP_CFG="/tmp/sec-audit.gitleaks.toml"
        {
            echo '[extend]'
            echo 'useDefault = true'
            echo '[allowlist]'
            echo 'description = "sec-audit default and ignore paths"'
            echo 'paths = ['
            for d in "${DEFAULT_SKIP_DIRS[@]}"; do
                esc="${d//./\\.}"
                echo "  '''(^|/)${esc}/''',"
            done
            echo "  '''\\.min\\.(js|css)$''',"
            echo "  '''\\.map$''',"
            for ex in "${ALL_CUSTOM_EXCLUDES[@]}"; do
                clean="${ex%/}"
                esc="${clean//./\\.}"
                esc="${esc//\*/.*}"
                echo "  '''(^|/)${esc}(/|$)''',"
            done
            echo ']'
        } > "${GITLEAKS_TMP_CFG}"

        gitleaks dir "${SRC_DIR}" \
            --config "${GITLEAKS_TMP_CFG}" \
            --redact \
            --report-format sarif \
            --report-path "${OUT_DIR}/gitleaks.sarif" \
            --exit-code 0 \
            --no-banner || GL_RC=$?
    fi
    GL_DUR="$(($(date +%s) - GL_START))"
    if [ "${GL_RC}" -eq 0 ]; then
        GL_STATUS="ok"
    else
        GL_STATUS="error"
        echo "[WARN] Gitleaks a échoué (code ${GL_RC})." >&2
    fi
else
    echo "[1/4] Gitleaks ignoré (SEC_AUDIT_SKIP_GITLEAKS=1)."
fi

# 2. Supply Chain, IaC, Licences & SBOM CycloneDX (Trivy)
rm -f "${OUT_DIR}/trivy.sarif" "${OUT_DIR}/sbom.cdx.json"
if [ "${SEC_AUDIT_SKIP_TRIVY:-0}" != "1" ]; then
    TRIVY_EXTRA_ARGS=()
    if [ "${OFFLINE}" = "1" ]; then
        TRIVY_EXTRA_ARGS+=(--offline-scan --skip-db-update)
    fi
    for d in "${DEFAULT_SKIP_DIRS[@]}"; do
        # Keep node_modules/vendor out of Trivy traversal (lockfiles at root/module level are still scanned)
        TRIVY_EXTRA_ARGS+=(--skip-dirs "**/${d}")
    done
    for f in "${DEFAULT_SKIP_FILES[@]}"; do
        TRIVY_EXTRA_ARGS+=(--skip-files "**/${f}")
    done
    for ex in "${ALL_CUSTOM_EXCLUDES[@]}"; do
        is_explicit_dir=0
        [[ "${ex}" == */ ]] && is_explicit_dir=1
        clean="${ex%/}"
        if [ "${is_explicit_dir}" = "0" ] && [[ "${clean}" == *.* && "${clean}" != */* ]]; then
            TRIVY_EXTRA_ARGS+=(--skip-files "**/${clean}")
        else
            TRIVY_EXTRA_ARGS+=(--skip-dirs "**/${clean}")
        fi
    done

    echo "[2/4] Scan SCA / IaC / Licences + SBOM CycloneDX (Trivy)..."
    TRIVY_START="$(date +%s)"
    TRIVY_RC=0
    trivy fs "${SRC_DIR}" \
        --scanners vuln,misconfig,license \
        --severity "${TRIVY_SEVERITY}" \
        --format sarif \
        --output "${OUT_DIR}/trivy.sarif" \
        --quiet \
        "${TRIVY_EXTRA_ARGS[@]}" || TRIVY_RC=$?

    SBOM_RC=0
    trivy fs "${SRC_DIR}" \
        --scanners vuln \
        --format cyclonedx \
        --output "${OUT_DIR}/sbom.cdx.json" \
        --quiet \
        "${TRIVY_EXTRA_ARGS[@]}" || SBOM_RC=$?

    TRIVY_DUR="$(($(date +%s) - TRIVY_START))"
    if [ "${TRIVY_RC}" -eq 0 ] && [ "${SBOM_RC}" -eq 0 ]; then
        TRIVY_STATUS="ok"
    else
        TRIVY_STATUS="error"
        echo "[WARN] Trivy a échoué (sarif_rc=${TRIVY_RC}, sbom_rc=${SBOM_RC})." >&2
    fi
else
    echo "[2/4] Trivy ignoré (SEC_AUDIT_SKIP_TRIVY=1)."
fi

# Exclusions Opengrep partagées entre le scan SAST [3/4] et l'inventaire [3b/4]
OPENGREP_EXCLUDE_ARGS=()
for d in "${DEFAULT_SKIP_DIRS[@]}"; do
    OPENGREP_EXCLUDE_ARGS+=(--exclude "${d}")
done
for f in "${DEFAULT_SKIP_FILES[@]}"; do
    OPENGREP_EXCLUDE_ARGS+=(--exclude "${f}")
done
if [ "${NO_GITIGNORE}" = "1" ]; then
    OPENGREP_EXCLUDE_ARGS+=(--no-git-ignore)
    for ex in "${EXTRA_EXCLUDES[@]}"; do
        OPENGREP_EXCLUDE_ARGS+=(--exclude "${ex%/}")
    done
elif [ "${IS_VALID_GIT}" = "1" ]; then
    # Native gitignore (including nested .gitignore and submodules via GIT_ENV) + .sec-auditignore
    for ex in "${EXTRA_EXCLUDES[@]}"; do
        OPENGREP_EXCLUDE_ARGS+=(--exclude "${ex%/}")
    done
else
    # Non-Git directory: apply both .gitignore and .sec-auditignore via --exclude
    for ex in "${ALL_CUSTOM_EXCLUDES[@]}"; do
        OPENGREP_EXCLUDE_ARGS+=(--exclude "${ex%/}")
    done
fi

# 3. SAST hors ligne multi-langages (Opengrep + opengrep-rules + custom)
rm -f "${OUT_DIR}/opengrep.sarif"
if [ "${SEC_AUDIT_SKIP_OPENGREP:-0}" != "1" ]; then
    echo "[3/4] Scan SAST hors ligne (Opengrep)..."
    OPENGREP_CONFIG_ARGS=()
    if [ -d "${COMMUNITY_RULES}" ]; then
        OPENGREP_CONFIG_ARGS+=(--config "${COMMUNITY_RULES}")
    fi
    if [ -d "${BUILTIN_CUSTOM_RULES}" ] && [ -n "$(find "${BUILTIN_CUSTOM_RULES}" -maxdepth 2 \( -name '*.yaml' -o -name '*.yml' \) 2>/dev/null)" ]; then
        OPENGREP_CONFIG_ARGS+=(--config "${BUILTIN_CUSTOM_RULES}")
    fi
    if [ -d "${EXTRA_CUSTOM_RULES}" ] && [ -n "$(find "${EXTRA_CUSTOM_RULES}" -maxdepth 3 \( -name '*.yaml' -o -name '*.yml' \) 2>/dev/null)" ]; then
        OPENGREP_CONFIG_ARGS+=(--config "${EXTRA_CUSTOM_RULES}")
    fi

    OPENGREP_TAINT_ARGS=(--taint-intrafile)
    if [ "${SEC_AUDIT_INTERFILE:-1}" != "0" ]; then
        OPENGREP_TAINT_ARGS+=(--enable-interfile "--interfile-timeout=${SEC_AUDIT_INTERFILE_TIMEOUT:-180}")
    fi

    OG_START="$(date +%s)"
    if [ "${#OPENGREP_CONFIG_ARGS[@]}" -gt 0 ]; then
        OG_RC=0
        "${GIT_ENV[@]}" opengrep scan \
            "${OPENGREP_CONFIG_ARGS[@]}" \
            "${OPENGREP_TAINT_ARGS[@]}" \
            --sarif-output="${OUT_DIR}/opengrep.sarif" \
            --quiet \
            "${OPENGREP_EXCLUDE_ARGS[@]}" \
            "${SRC_DIR}" || OG_RC=$?
        OG_DUR="$(($(date +%s) - OG_START))"
        if [ "${OG_RC}" -eq 0 ]; then
            OG_STATUS="ok"
        else
            OG_STATUS="error"
            echo "[WARN] Opengrep a échoué (code ${OG_RC})." >&2
        fi
    else
        OG_RC=2
        OG_DUR="$(($(date +%s) - OG_START))"
        OG_STATUS="error"
        echo "[WARN] Aucun ruleset Opengrep trouvé." >&2
    fi
else
    echo "[3/4] Opengrep ignoré (SEC_AUDIT_SKIP_OPENGREP=1)."
fi

# 3b. Cartographie déterministe de surface d'attaque (D2 -> surface.json)
rm -f "${OUT_DIR}/surface.json" /tmp/sec-audit-inventory.json
INV_STATUS="skipped"; INV_RC=""; INV_DUR=0
if [ "${SEC_AUDIT_SKIP_INVENTORY:-0}" != "1" ]; then
    echo "[3b/4] Cartographie déterministe de la surface d'attaque (auto-détection stack -> surface.json)..."
    INV_START="$(date +%s)"
    SURFACE_EXTRA_FLAGS=()
    if [ "${NO_GITIGNORE}" = "1" ]; then
        SURFACE_EXTRA_FLAGS+=(--no-gitignore)
    fi
    INV_CONFIG_ARGS=()
    if [ -d "${INVENTORY_RULES}" ]; then
        while IFS= read -r rule_file; do
            if [ -n "${rule_file}" ] && [ -f "${rule_file}" ]; then
                INV_CONFIG_ARGS+=(--config "${rule_file}")
            fi
        done < <(python3 -m sec_audit.surface --detect-only \
            --src-dir "${SRC_DIR}" \
            --inventory-rules-dir "${INVENTORY_RULES}" \
            "${SURFACE_EXTRA_FLAGS[@]}" || true)
    fi

    INV_RC=0
    if [ "${#INV_CONFIG_ARGS[@]}" -gt 0 ]; then
        "${GIT_ENV[@]}" opengrep scan \
            "${INV_CONFIG_ARGS[@]}" \
            --json \
            --output="/tmp/sec-audit-inventory.json" \
            --quiet \
            "${OPENGREP_EXCLUDE_ARGS[@]}" \
            "${SRC_DIR}" || INV_RC=$?
    fi

    python3 -m sec_audit.surface \
        --src-dir "${SRC_DIR}" \
        --inventory-json "/tmp/sec-audit-inventory.json" \
        --out-dir "${OUT_DIR}" \
        --community-rules-dir "${COMMUNITY_RULES}" \
        "${SURFACE_EXTRA_FLAGS[@]}" || INV_RC=$?

    rm -f /tmp/sec-audit-inventory.json
    INV_DUR="$(($(date +%s) - INV_START))"
    if [ "${INV_RC}" -eq 0 ]; then
        INV_STATUS="ok"
    else
        INV_STATUS="error"
        echo "[WARN] L'inventaire de surface a retourné un code non nul (${INV_RC})." >&2
    fi
fi

# Écriture du manifeste d'exécution déterministe (/out/scan-manifest.json, P0-2)
SEC_AUDIT_MANIFEST_OUT="${OUT_DIR}/scan-manifest.json" \
SEC_AUDIT_PROJECT_NAME="${PROJECT_NAME}" \
SEC_AUDIT_OFFLINE="${OFFLINE}" \
SEC_AUDIT_NO_GITIGNORE="${NO_GITIGNORE}" \
SEC_AUDIT_TRIVY_SEVERITY="${TRIVY_SEVERITY}" \
SEC_AUDIT_GL_STATUS="${GL_STATUS}" \
SEC_AUDIT_GL_RC="${GL_RC}" \
SEC_AUDIT_GL_DUR="${GL_DUR}" \
SEC_AUDIT_GL_VER="${GL_VERSION}" \
SEC_AUDIT_TRIVY_STATUS="${TRIVY_STATUS}" \
SEC_AUDIT_TRIVY_RC="${TRIVY_RC}" \
SEC_AUDIT_SBOM_RC="${SBOM_RC}" \
SEC_AUDIT_TRIVY_DUR="${TRIVY_DUR}" \
SEC_AUDIT_TRIVY_VER="${TRIVY_VERSION}" \
SEC_AUDIT_OG_STATUS="${OG_STATUS}" \
SEC_AUDIT_OG_RC="${OG_RC}" \
SEC_AUDIT_OG_DUR="${OG_DUR}" \
SEC_AUDIT_OG_VER="${OG_VERSION}" \
SEC_AUDIT_INV_STATUS="${INV_STATUS}" \
SEC_AUDIT_INV_RC="${INV_RC}" \
SEC_AUDIT_INV_DUR="${INV_DUR}" \
SEC_AUDIT_RULES_REF="${OPENGREP_RULES_REF:-unknown}" \
SEC_AUDIT_TRIVY_DIGEST="${TRIVY_IMAGE_REF:-}" \
SEC_AUDIT_GITLEAKS_DIGEST="${GITLEAKS_IMAGE_REF:-}" \
SEC_AUDIT_OPENGREP_SHA256="${OPENGREP_BINARY_SHA256:-}" \
SEC_AUDIT_DEFAULT_DIRS="$(printf '%s\n' "${DEFAULT_SKIP_DIRS[@]}")" \
SEC_AUDIT_DEFAULT_FILES="$(printf '%s\n' "${DEFAULT_SKIP_FILES[@]}")" \
SEC_AUDIT_GITIGNORE_EXCLUDES="$(printf '%s\n' "${GITIGNORE_EXCLUDES[@]}")" \
SEC_AUDIT_EXTRA_EXCLUDES="$(printf '%s\n' "${EXTRA_EXCLUDES[@]}")" \
python3 - <<'PYEOF'
import json
import os
from datetime import datetime, timezone
from pathlib import Path

def _to_int(val: str):
    return int(val) if val.strip().lstrip("-").isdigit() else None

def _to_list(val: str):
    return [line for line in val.splitlines() if line.strip()]

manifest = {
    "schema_version": "1.0",
    "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "project": os.environ["SEC_AUDIT_PROJECT_NAME"],
    "offline": os.environ.get("SEC_AUDIT_OFFLINE") == "1",
    "trivy_severity": os.environ.get("SEC_AUDIT_TRIVY_SEVERITY", "HIGH,CRITICAL"),
    "rules_ref": os.environ.get("SEC_AUDIT_RULES_REF", "unknown"),
    "tool_digests": {
        "trivy_image": os.environ.get("SEC_AUDIT_TRIVY_DIGEST", ""),
        "gitleaks_image": os.environ.get("SEC_AUDIT_GITLEAKS_DIGEST", ""),
        "opengrep_sha256": os.environ.get("SEC_AUDIT_OPENGREP_SHA256", ""),
    },
    "exclusions": {
        "no_gitignore": os.environ.get("SEC_AUDIT_NO_GITIGNORE") == "1",
        "default_dirs": _to_list(os.environ.get("SEC_AUDIT_DEFAULT_DIRS", "")),
        "default_files": _to_list(os.environ.get("SEC_AUDIT_DEFAULT_FILES", "")),
        "gitignore": _to_list(os.environ.get("SEC_AUDIT_GITIGNORE_EXCLUDES", "")),
        "sec_auditignore": _to_list(os.environ.get("SEC_AUDIT_EXTRA_EXCLUDES", "")),
    },
    "inventory": {
        "status": os.environ.get("SEC_AUDIT_INV_STATUS", "skipped"),
        "exit_code": _to_int(os.environ.get("SEC_AUDIT_INV_RC", "")),
        "duration_s": _to_int(os.environ.get("SEC_AUDIT_INV_DUR", "0")) or 0,
    },
    "scanners": {
        "gitleaks": {
            "status": os.environ.get("SEC_AUDIT_GL_STATUS", "skipped"),
            "exit_code": _to_int(os.environ.get("SEC_AUDIT_GL_RC", "")),
            "duration_s": _to_int(os.environ.get("SEC_AUDIT_GL_DUR", "0")) or 0,
            "version": os.environ.get("SEC_AUDIT_GL_VER", "unknown"),
            "files_in_error": [],
        },
        "trivy": {
            "status": os.environ.get("SEC_AUDIT_TRIVY_STATUS", "skipped"),
            "exit_code": _to_int(os.environ.get("SEC_AUDIT_TRIVY_RC", "")),
            "sbom_exit_code": _to_int(os.environ.get("SEC_AUDIT_SBOM_RC", "")),
            "duration_s": _to_int(os.environ.get("SEC_AUDIT_TRIVY_DUR", "0")) or 0,
            "version": os.environ.get("SEC_AUDIT_TRIVY_VER", "unknown"),
            "files_in_error": [],
        },
        "opengrep": {
            "status": os.environ.get("SEC_AUDIT_OG_STATUS", "skipped"),
            "exit_code": _to_int(os.environ.get("SEC_AUDIT_OG_RC", "")),
            "duration_s": _to_int(os.environ.get("SEC_AUDIT_OG_DUR", "0")) or 0,
            "version": os.environ.get("SEC_AUDIT_OG_VER", "unknown"),
            "rules_ref": os.environ.get("SEC_AUDIT_RULES_REF", "unknown"),
            "files_in_error": [],
        },
    },
}
Path(os.environ["SEC_AUDIT_MANIFEST_OUT"]).write_text(
    json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
)
PYEOF

# 4. Normalisation SARIF -> findings-compact.json + candidates.json + coverage.json & rapport HTML/Markdown immédiat
echo "[4/4] Normalisation SARIF (detect vs candidate) et génération des rapports..."
rm -f "${OUT_DIR}/candidates.json" "${OUT_DIR}/coverage.json"
NORM_EXTRA_ARGS=(--max-candidates "${MAX_CANDIDATES}")
if [ -f "${RULES_INDEX}" ]; then
    NORM_EXTRA_ARGS+=(--rules-index "${RULES_INDEX}")
fi
python3 -m sec_audit.normalize \
    --src-dir "${SRC_DIR}" \
    --out-dir "${OUT_DIR}" \
    --project-name "${PROJECT_NAME}" \
    "${NORM_EXTRA_ARGS[@]}"

python3 -m sec_audit.render_report \
    --out-dir "${OUT_DIR}" \
    --src-dir "${SRC_DIR}" \
    --project-name "${PROJECT_NAME}"

END_TS="$(date +%s)"
ELAPSED="$((END_TS - START_TS))"
echo "============================================================"
echo " Audit déterministe terminé en ${ELAPSED}s."
echo " Livrables :"
echo "  - Rapport HTML : ${OUT_DIR}/audit-report.html"
echo "  - Synthèse MD  : ${OUT_DIR}/SUMMARY.md"
echo "  - Input LLM    : ${OUT_DIR}/findings-compact.json"
echo "  - Surface      : ${OUT_DIR}/surface.json"
echo "  - Candidats    : ${OUT_DIR}/candidates.json"
echo "  - Couverture   : ${OUT_DIR}/coverage.json"
echo "  - Manifeste    : ${OUT_DIR}/scan-manifest.json"
echo "  - SBOM CRA     : ${OUT_DIR}/sbom.cdx.json"
echo "  - SARIF bruts  : ${OUT_DIR}/{gitleaks,trivy,opengrep}.sarif"
echo "============================================================"
