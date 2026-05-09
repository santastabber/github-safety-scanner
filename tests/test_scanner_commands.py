from pathlib import Path

from repo_safety_scanner.scanner import build_clone_command, build_scanner_commands


def test_clone_command_is_hardened_argv_list():
    command = build_clone_command("https://github.com/owner/repo", Path("/tmp/scan/repo"))

    assert isinstance(command, list)
    assert command == [
        "git",
        "-c",
        "core.symlinks=false",
        "clone",
        "--depth=1",
        "--single-branch",
        "--no-tags",
        "--no-recurse-submodules",
        "https://github.com/owner/repo",
        "/tmp/scan/repo",
    ]


def test_scanner_commands_are_argv_lists_and_write_expected_artifacts(tmp_path):
    repo_dir = tmp_path / "repo"
    artifact_dir = tmp_path / "artifacts"

    commands = build_scanner_commands(repo_dir, artifact_dir)

    assert set(commands) == {"trivy", "gitleaks", "semgrep", "osv", "syft", "grype"}
    for command in commands.values():
        assert isinstance(command, list)
        assert all(isinstance(part, str) for part in command)
    assert str(artifact_dir / "trivy.json") in commands["trivy"]
    assert str(artifact_dir / "gitleaks.json") in commands["gitleaks"]
    assert str(artifact_dir / "semgrep.json") in commands["semgrep"]
    assert str(artifact_dir / "osv-scanner.json") in commands["osv"]
    assert f"syft-json={artifact_dir / 'syft.json'}" in commands["syft"]
    assert f"sbom:{artifact_dir / 'syft.json'}" in commands["grype"]
    assert str(artifact_dir / "grype.json") in commands["grype"]


def test_semgrep_runs_without_network_dependent_auto_config(tmp_path):
    commands = build_scanner_commands(tmp_path / "repo", tmp_path / "artifacts")

    assert "--config" in commands["semgrep"]
    assert "p/default" in commands["semgrep"]
    assert "auto" not in commands["semgrep"]
