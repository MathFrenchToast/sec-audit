# syntax=docker/dockerfile:1

FROM ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ARG TARGETARCH
ARG TRIVY_IMAGE_REF="ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
ARG GITLEAKS_IMAGE_REF="ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
ARG OPENGREP_VERSION="v2.2.0"
ARG OPENGREP_SHA256_X86="c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"
ARG OPENGREP_SHA256_AARCH64="135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca"
ARG OPENGREP_RULES_REF="f1d2b562b414783763fd02a6ed2736eaed622efa"
ARG PRELOAD_TRIVY_DB="true"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/sec-audit/src \
    TRIVY_CACHE_DIR=/opt/sec-audit/trivy-cache \
    HOME=/tmp

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        git \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*'

# Copy pinned Trivy and Gitleaks binaries from digest-verified official images
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks

# Install pinned Opengrep Linux binary with strict SHA-256 verification (P0-6)
RUN set -eux; \
    if [ "${TARGETARCH}" = "arm64" ]; then \
        ARCH_SUFFIX="aarch64"; \
        EXPECTED_SHA256="${OPENGREP_SHA256_AARCH64}"; \
    else \
        ARCH_SUFFIX="x86"; \
        EXPECTED_SHA256="${OPENGREP_SHA256_X86}"; \
    fi; \
    BASE_URL="https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}"; \
    curl -fsSL -o /usr/local/bin/opengrep "${BASE_URL}/opengrep_linux_${ARCH_SUFFIX}"; \
    printf '%s  /usr/local/bin/opengrep\n' "${EXPECTED_SHA256}" | sha256sum -c -; \
    chmod +x /usr/local/bin/opengrep; \
    mkdir -p /opt/sec-audit; \
    { \
        printf "TRIVY_IMAGE_REF='%s'\n" "${TRIVY_IMAGE_REF}"; \
        printf "GITLEAKS_IMAGE_REF='%s'\n" "${GITLEAKS_IMAGE_REF}"; \
        printf "OPENGREP_VERSION='%s'\n" "${OPENGREP_VERSION}"; \
        printf "OPENGREP_BINARY_SHA256='%s'\n" "${EXPECTED_SHA256}"; \
        printf "OPENGREP_RULES_REF='%s'\n" "${OPENGREP_RULES_REF}"; \
    } > /opt/sec-audit/versions.env; \
    opengrep --version; \
    trivy --version; \
    gitleaks version

# Fetch opengrep-rules pinned to an exact commit SHA and keep only security YAML rules
RUN <<'EOF'
set -eux
mkdir -p /tmp/opengrep-rules-raw
git -C /tmp/opengrep-rules-raw init
git -C /tmp/opengrep-rules-raw remote add origin https://github.com/opengrep/opengrep-rules.git
git -C /tmp/opengrep-rules-raw fetch --depth 1 origin "${OPENGREP_RULES_REF}"
git -C /tmp/opengrep-rules-raw checkout --detach FETCH_HEAD
python3 - <<'PY'
import pathlib, shutil

src = pathlib.Path("/tmp/opengrep-rules-raw")
dst = pathlib.Path("/opt/sec-audit/rules/community")
dst.mkdir(parents=True, exist_ok=True)
kept = 0
for path in src.rglob("*"):
    if not path.is_file():
        continue
    if path.suffix not in {".yaml", ".yml"}:
        continue
    rel = path.relative_to(src)
    if any(part.startswith(".") for part in rel.parts):
        continue
    if "security" not in rel.parts and not (len(rel.parts) >= 2 and rel.parts[0] == "generic" and rel.parts[1] == "secrets"):
        continue
    if path.name.endswith(".test.yaml") or path.name.endswith(".test.yml") or path.name == "template.yaml":
        continue
    text = path.read_text(encoding="utf-8", errors="ignore")
    if "\nrules:" not in text and not text.lstrip().startswith("rules:"):
        continue
    target = dst / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, target)
    kept += 1
print(f"Kept {kept} Opengrep security rule files.")
assert kept > 0, "No Opengrep security rules were extracted!"
PY
rm -rf /tmp/opengrep-rules-raw
EOF

# Preload Trivy vulnerability database for offline/air-gapped readiness
RUN set -eux; \
    mkdir -p "${TRIVY_CACHE_DIR}"; \
    if [ "${PRELOAD_TRIVY_DB}" = "true" ]; then \
        trivy image --download-db-only --cache-dir "${TRIVY_CACHE_DIR}"; \
    fi; \
    chmod -R 0777 "${TRIVY_CACHE_DIR}"

WORKDIR /opt/sec-audit
COPY src/ /opt/sec-audit/src/
COPY rulesets/custom/ /opt/sec-audit/rules/custom/
COPY rulesets/inventory/ /opt/sec-audit/rules/inventory/
COPY bin/container-entrypoint.sh /opt/sec-audit/bin/container-entrypoint.sh
RUN chmod +x /opt/sec-audit/bin/container-entrypoint.sh \
    && python3 -m sec_audit.candidates --build-index \
        --community-dir /opt/sec-audit/rules/community \
        --custom-dir /opt/sec-audit/rules/custom \
        --output /opt/sec-audit/rules/rules-index.json

ENTRYPOINT ["/opt/sec-audit/bin/container-entrypoint.sh"]
CMD ["scan"]
