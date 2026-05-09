FROM python:3.12-slim

ARG TRIVY_VERSION=0.70.0
ARG GITLEAKS_VERSION=8.21.2
ARG OSV_SCANNER_VERSION=2.3.8
ARG SYFT_VERSION=1.44.0
ARG GRYPE_VERSION=0.112.0

LABEL org.opencontainers.image.title="Repo Safety Scanner" \
      org.opencontainers.image.description="Self-hosted FastAPI scanner for public GitHub repositories" \
      org.opencontainers.image.source="https://github.com/YOUR_DOCKERHUB_USER/repo-safety-scanner" \
      org.opencontainers.image.licenses="UNLICENSED"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_DATA_DIR=/app/data \
    SCAN_TMP_DIR=/tmp/repo-safety-scanner/scans \
    START_WORKER=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates curl tar unzip \
    && rm -rf /var/lib/apt/lists/*

# Scanner CLI installs are intentionally explicit and happen at image build time only.
# Release asset naming differs by project, so keep each mapping separate and verify
# the archive exists before piping it into tar/unzip.
RUN set -eux; \
    deb_arch="$(dpkg --print-architecture)"; \
    case "${deb_arch}" in \
      amd64) trivy_arch="Linux-64bit"; gitleaks_arch="linux_x64"; osv_arch="linux_amd64"; syft_arch="linux_amd64"; grype_arch="linux_amd64" ;; \
      arm64) trivy_arch="Linux-ARM64"; gitleaks_arch="linux_arm64"; osv_arch="linux_arm64"; syft_arch="linux_arm64"; grype_arch="linux_arm64" ;; \
      *) echo "Unsupported architecture: ${deb_arch}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${trivy_arch}.tar.gz" | tar -xz -C /usr/local/bin trivy; \
    curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${gitleaks_arch}.tar.gz" | tar -xz -C /usr/local/bin gitleaks; \
    curl -fsSL -o /usr/local/bin/osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_${osv_arch}"; \
    chmod 0755 /usr/local/bin/osv-scanner; \
    curl -fsSL "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_${syft_arch}.tar.gz" | tar -xz -C /usr/local/bin syft; \
    curl -fsSL "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_${grype_arch}.tar.gz" | tar -xz -C /usr/local/bin grype; \
    trivy --version; gitleaks version; osv-scanner --version; syft version; grype version

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . semgrep

RUN useradd --system --create-home --home-dir /home/scanner scanner \
    && mkdir -p /app/data /tmp/repo-safety-scanner/scans \
    && chown -R scanner:scanner /app /tmp/repo-safety-scanner /home/scanner

USER scanner
EXPOSE 8080
CMD ["uvicorn", "repo_safety_scanner.app:get_app", "--factory", "--host", "0.0.0.0", "--port", "8080"]
