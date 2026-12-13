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

if [ "${MODE}" = "finalize" ]; then
    echo "[sec-audit] Consolidation du rapport final dans ${OUT_DIR}..."
    python3 -m sec_audit.render_report \
        --out-dir "${OUT_DIR}" \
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

# 1. Secrets (Gitleaks v8.19+ : git ou dir, avec --redact obligatoire)
if [ "${SEC_AUDIT_SKIP_GITLEAKS:-0}" != "1" ]; then
    echo "[1/4] Scan des secrets (Gitleaks, valeurs masquées --redact)..."
    if [ "${IS_VALID_GIT}" = "1" ]; then
        "${GIT_ENV[@]}" gitleaks git "${SRC_DIR}" \
            --redact \
            --report-format sarif \
            --report-path "${OUT_DIR}/gitleaks.sarif" \
            --exit-code 0 \
            --no-banner || echo "[WARN] Gitleaks git a retourné un code non nul."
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
            --no-banner || echo "[WARN] Gitleaks dir a retourné un code non nul."
    fi
else
    echo "[1/4] Gitleaks ignoré (SEC_AUDIT_SKIP_GITLEAKS=1)."
fi

# 2. Supply Chain, IaC, Licences & SBOM CycloneDX (Trivy)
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
    trivy fs "${SRC_DIR}" \
        --scanners vuln,misconfig,license \
        --severity "${TRIVY_SEVERITY}" \
        --format sarif \
        --output "${OUT_DIR}/trivy.sarif" \
        --quiet \
        "${TRIVY_EXTRA_ARGS[@]}" || echo "[WARN] Trivy SARIF a retourné un code non nul."

    trivy fs "${SRC_DIR}" \
        --scanners vuln \
        --format cyclonedx \
        --output "${OUT_DIR}/sbom.cdx.json" \
        --quiet \
        "${TRIVY_EXTRA_ARGS[@]}" || echo "[WARN] Trivy SBOM CycloneDX a retourné un code non nul."
else
    echo "[2/4] Trivy ignoré (SEC_AUDIT_SKIP_TRIVY=1)."
fi

# 3. SAST hors ligne multi-langages (Opengrep + opengrep-rules + custom)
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

    OPENGREP_TAINT_ARGS=(--taint-intrafile)
    if [ "${SEC_AUDIT_INTERFILE:-1}" != "0" ]; then
        OPENGREP_TAINT_ARGS+=(--enable-interfile "--interfile-timeout=${SEC_AUDIT_INTERFILE_TIMEOUT:-180}")
    fi

    if [ "${#OPENGREP_CONFIG_ARGS[@]}" -gt 0 ]; then
        "${GIT_ENV[@]}" opengrep scan \
            "${OPENGREP_CONFIG_ARGS[@]}" \
            "${OPENGREP_TAINT_ARGS[@]}" \
            --sarif-output="${OUT_DIR}/opengrep.sarif" \
            --quiet \
            "${OPENGREP_EXCLUDE_ARGS[@]}" \
            "${SRC_DIR}" || echo "[WARN] Opengrep a retourné un code non nul."
    else
        echo "[WARN] Aucun ruleset Opengrep trouvé."
    fi
else
    echo "[3/4] Opengrep ignoré (SEC_AUDIT_SKIP_OPENGREP=1)."
fi

# 4. Normalisation SARIF -> findings-compact.json & rapport HTML/Markdown immédiat
echo "[4/4] Normalisation SARIF et génération des rapports..."
python3 -m sec_audit.normalize \
    --src-dir "${SRC_DIR}" \
    --out-dir "${OUT_DIR}" \
    --project-name "${PROJECT_NAME}"

python3 -m sec_audit.render_report \
    --out-dir "${OUT_DIR}" \
    --project-name "${PROJECT_NAME}"

END_TS="$(date +%s)"
ELAPSED="$((END_TS - START_TS))"
echo "============================================================"
echo " Audit déterministe terminé en ${ELAPSED}s."
echo " Livrables :"
echo "  - Rapport HTML : ${OUT_DIR}/audit-report.html"
echo "  - Synthèse MD  : ${OUT_DIR}/SUMMARY.md"
echo "  - Input LLM    : ${OUT_DIR}/findings-compact.json"
echo "  - SBOM CRA     : ${OUT_DIR}/sbom.cdx.json"
echo "  - SARIF bruts  : ${OUT_DIR}/{gitleaks,trivy,opengrep}.sarif"
echo "============================================================"
