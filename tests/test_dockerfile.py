from pathlib import Path


DOCKERFILE = Path("Dockerfile").read_text()


def test_dockerfile_uses_project_specific_release_asset_names():
    assert "trivy_${TRIVY_VERSION}_${trivy_arch}.tar.gz" in DOCKERFILE
    assert 'trivy_arch="Linux-ARM64"' in DOCKERFILE
    assert 'trivy_arch="Linux-64bit"' in DOCKERFILE

    assert "gitleaks_${GITLEAKS_VERSION}_${gitleaks_arch}.tar.gz" in DOCKERFILE
    assert 'gitleaks_arch="linux_arm64"' in DOCKERFILE
    assert 'gitleaks_arch="linux_x64"' in DOCKERFILE

    assert "osv-scanner_${osv_arch}" in DOCKERFILE
    assert "osv-scanner_${osv_arch}.zip" not in DOCKERFILE


def test_dockerfile_rejects_unknown_architectures():
    assert "Unsupported architecture" in DOCKERFILE
    assert "exit 1" in DOCKERFILE
