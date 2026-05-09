import pytest

from repo_safety_scanner.validation import GitHubRepo, ValidationError, validate_github_url


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://github.com/owner/repo",
            GitHubRepo(url="https://github.com/owner/repo", owner="owner", repo="repo"),
        ),
        (
            "https://github.com/Owner.Name/repo_name.git",
            GitHubRepo(
                url="https://github.com/Owner.Name/repo_name.git",
                owner="Owner.Name",
                repo="repo_name",
            ),
        ),
    ],
)
def test_accepts_public_github_https_owner_repo_urls(url, expected):
    assert validate_github_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/owner/repo",
        "https://evil.com/owner/repo",
        "https://github.com/owner/repo/issues",
        "https://user:token@github.com/owner/repo",
        "git@github.com:owner/repo.git",
        "https://github.com/owner/repo?x=1",
        "https://github.com/owner/repo#readme",
        "https://github.com:443/owner/repo",
        "https://github.com/owner%2frepo/name",
        "https://github.com/owner/repo%2fextra",
        "https://github.com/owner%5Crepo/name",
        "https://github.com/owner/repo%5Cextra",
        "https://github.com//repo",
        "https://github.com/owner/",
        "https://github.com/owner/repo/",
        "https://github.com/../repo",
        "https://github.com/owner/..",
        "https://github.com/%2e%2e/repo",
        "https://github.com/owner/%2e%2e",
        "https://github.com/owner/%2e",
        "https://github.com/%2e/repo",
    ],
)
def test_rejects_unsafe_or_non_exact_github_urls(url):
    with pytest.raises(ValidationError):
        validate_github_url(url)
