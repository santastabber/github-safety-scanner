#!/usr/bin/env bash
set -euo pipefail

IMAGE_NAME="${IMAGE_NAME:-repo-safety-scanner:local}"
DOCKERHUB_IMAGE="${DOCKERHUB_IMAGE:-your-dockerhub-user/repo-safety-scanner:latest}"

if [[ "${DOCKERHUB_IMAGE}" == your-dockerhub-user/* ]]; then
  echo "Using placeholder Docker Hub image: ${DOCKERHUB_IMAGE}"
  echo "Set DOCKERHUB_IMAGE=your-namespace/repo-safety-scanner:tag before publishing."
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required" >&2
  exit 1
fi

compose_config() {
  if docker compose version >/dev/null 2>&1; then
    docker compose config >/dev/null
  elif command -v docker-compose >/dev/null 2>&1; then
    docker-compose config >/dev/null
  else
    echo "docker compose plugin or docker-compose is required" >&2
    exit 1
  fi
}

if command -v uv >/dev/null 2>&1; then
  uv run python -m pytest -v
  if uv run python -m ruff --version >/dev/null 2>&1; then
    uv run python -m ruff check .
  else
    echo "ruff is not installed in the uv environment; skipping ruff check."
  fi
elif command -v python >/dev/null 2>&1; then
  python -m pytest -v
  if python -m ruff --version >/dev/null 2>&1; then
    python -m ruff check .
  else
    echo "ruff is not installed in the Python environment; skipping ruff check."
  fi
else
  echo "python or uv is required" >&2
  exit 1
fi

compose_config
docker build -t "${IMAGE_NAME}" .
docker tag "${IMAGE_NAME}" "${DOCKERHUB_IMAGE}"

cat <<EOF
Prepared Docker Hub candidate locally.

Built image: ${IMAGE_NAME}
Tagged image: ${DOCKERHUB_IMAGE}

No docker login or docker push was run. After explicit approval and namespace choice, run manually:
  # docker login
  # docker push ${DOCKERHUB_IMAGE}
EOF
