from repo_safety_scanner.worker import _has_osv_package_sources


def test_osv_package_source_detection_skips_repos_without_manifests(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("hello", encoding="utf-8")

    assert not _has_osv_package_sources(repo)


def test_osv_package_source_detection_finds_common_manifests(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("fastapi", encoding="utf-8")

    assert _has_osv_package_sources(repo)
