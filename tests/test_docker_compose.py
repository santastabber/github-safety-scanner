from pathlib import Path

import yaml


def test_compose_binds_only_to_localhost_and_has_no_unsafe_mounts():
    compose = yaml.safe_load(Path("docker-compose.yml").read_text())
    service = compose["services"]["repo-safety-scanner"]

    assert service["ports"] == ["127.0.0.1:8080:8080"]
    assert "/var/run/docker.sock" not in str(service.get("volumes", []))
    assert service["read_only"] is True
    assert "ALL" in service["cap_drop"]
    assert "no-new-privileges:true" in service["security_opt"]


def test_compose_gives_scanner_caches_writable_locations():
    compose = yaml.safe_load(Path("docker-compose.yml").read_text())
    env = compose["services"]["repo-safety-scanner"]["environment"]

    assert env["HOME"] == "/tmp/scanner-home"
    assert env["XDG_CACHE_HOME"] == "/tmp/cache"
    assert env["SEMGREP_LOG_FILE"].startswith("/tmp/semgrep/")
    assert env["SEMGREP_SETTINGS_FILE"].startswith("/tmp/semgrep/")
    assert env["SEMGREP_VERSION_CACHE_PATH"].startswith("/tmp/semgrep/")
    assert env["GRYPE_DB_CACHE_DIR"].startswith("/app/data/cache/grype/")
    assert env["TRIVY_CACHE_DIR"].startswith("/tmp/trivy-cache")
