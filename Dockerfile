# syntax=docker/dockerfile:1

FROM ghcr.io/aquasecurity/trivy:latest AS trivy
FROM ghcr.io/gitleaks/gitleaks:latest AS gitleaks

FROM python:3.12-slim

ARG TARGETARCH
ARG OPENGREP_VERSION=latest
ARG OPENGREP_RULES_REF=main
ARG PRELOAD_TRIVY_DB=true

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

# Copy verified Trivy and Gitleaks binaries from official images
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks

# Install official Opengrep prebuilt Linux binary (v2.x opengrep_linux_* with v1.x manylinux fallback)
RUN set -eux; \
    if [ "${TARGETARCH}" = "arm64" ]; then \
        ARCH_SUFFIX="aarch64"; \
    else \
        ARCH_SUFFIX="x86"; \
    fi; \
    if [ "${OPENGREP_VERSION}" = "latest" ]; then \
        BASE_URL="https://github.com/opengrep/opengrep/releases/latest/download"; \
    else \
        BASE_URL="https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}"; \
    fi; \
    curl -fsSL -o /usr/local/bin/opengrep "${BASE_URL}/opengrep_linux_${ARCH_SUFFIX}" \
        || curl -fsSL -o /usr/local/bin/opengrep "${BASE_URL}/opengrep_manylinux_${ARCH_SUFFIX}"; \
    chmod +x /usr/local/bin/opengrep; \
    opengrep --version; \
    trivy --version; \
    gitleaks version

# Clone opengrep-rules and keep only security YAML rules (high signal, no test/meta files)
RUN <<'EOF'
set -eux
git clone --depth 1 --branch "${OPENGREP_RULES_REF}" \
    https://github.com/opengrep/opengrep-rules.git /tmp/opengrep-rules-raw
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
COPY bin/container-entrypoint.sh /opt/sec-audit/bin/container-entrypoint.sh
RUN chmod +x /opt/sec-audit/bin/container-entrypoint.sh

ENTRYPOINT ["/opt/sec-audit/bin/container-entrypoint.sh"]
CMD ["scan"]
