from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote, urlparse


class ValidationError(ValueError):
    """Raised when a repository URL is outside the accepted safety policy."""


@dataclass(frozen=True)
class GitHubRepo:
    url: str
    owner: str
    repo: str


_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")


def validate_github_url(raw_url: str) -> GitHubRepo:
    parsed = urlparse(raw_url)

    if parsed.scheme != "https":
        raise ValidationError("Only https:// GitHub URLs are accepted")
    if parsed.hostname != "github.com" or parsed.netloc != "github.com":
        raise ValidationError("Only github.com URLs without credentials or ports are accepted")
    if parsed.query or parsed.fragment or parsed.params:
        raise ValidationError("Query strings and fragments are not accepted")
    if "%2f" in parsed.path.lower() or "%5c" in parsed.path.lower():
        raise ValidationError("Encoded path separators are not accepted")

    decoded_path = unquote(parsed.path)
    segments = decoded_path.split("/")
    if len(segments) != 3 or segments[0] != "" or not segments[1] or not segments[2]:
        raise ValidationError("URL path must be exactly /owner/repo")

    owner, repo_segment = segments[1], segments[2]
    repo = repo_segment[:-4] if repo_segment.endswith(".git") else repo_segment
    if owner in {".", ".."} or repo in {".", ".."}:
        raise ValidationError("Owner and repository names must not be dot segments")
    if not repo:
        raise ValidationError("Repository name must not be empty")
    if not _SAFE_SEGMENT.fullmatch(owner) or not _SAFE_SEGMENT.fullmatch(repo):
        raise ValidationError("Owner and repository names contain unsupported characters")

    normalized_repo_segment = f"{repo}.git" if repo_segment.endswith(".git") else repo
    return GitHubRepo(
        url=f"https://github.com/{owner}/{normalized_repo_segment}",
        owner=owner,
        repo=repo,
    )
