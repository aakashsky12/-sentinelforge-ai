"""
GitHub integration.

Uses GitHub's public REST API (v3). Works unauthenticated against public
repos (rate-limited to 60 req/hour per IP); an optional token raises that
to 5,000 req/hour and allows access to private repos the token can see.

This module intentionally does NOT persist a GitHub token in our own
database in this phase — see `PHASE2_README.md` for why, and the Phase 11
hardening note about a proper encrypted-at-rest credential store.
"""
import re

import httpx
from fastapi import HTTPException, status
from app.core.config import settings

GITHUB_API_BASE = "https://api.github.com"

_GITHUB_URL_PATTERN = re.compile(
    r"^https?://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(\.git)?/?$"
)


class RepositoryNotAccessible(Exception):
    """Raised when a repo URL is malformed, or GitHub returns 404/403."""


def parse_github_url(url: str) -> tuple[str, str]:
    """Extract (owner, repo) from a GitHub HTTPS URL. Raises ValueError if
    the URL isn't a recognizable GitHub repository URL."""
    match = _GITHUB_URL_PATTERN.match(url.strip())
    if not match or match.group("owner") in {".", ".."} or match.group("repo") in {".", ".."}:
        raise ValueError(
            "Expected a GitHub URL like https://github.com/<owner>/<repo>"
        )
    return match.group("owner"), match.group("repo")


def _headers(access_token: str | None) -> dict:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if access_token:
        headers["Authorization"] = f"Bearer {access_token}"
    return headers


async def fetch_repository_metadata(owner: str, repo: str, access_token: str | None = None) -> dict:
    """Fetch basic repo metadata (used to validate the repo exists/is
    accessible and to discover its default branch)."""
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}"
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False, trust_env=False,
                                    proxy=settings.GITHUB_HTTPS_PROXY or None,
                                    verify=settings.GITHUB_CA_BUNDLE or True) as client:
            response = await client.get(url, headers=_headers(access_token))
            if response.status_code in {403, 404, 429}:
                raise RepositoryNotAccessible("GitHub repository inaccessible or rate limited")
            response.raise_for_status()
            body = response.json()
            if not isinstance(body, dict):
                raise ValueError("Invalid response")
            return body
    except (httpx.HTTPError, ValueError, OSError, ImportError):
        raise RepositoryNotAccessible("GitHub metadata request failed") from None


async def fetch_branches(owner: str, repo: str, access_token: str | None = None) -> list[dict]:
    """Fetch at most 1,000 branches at the known GitHub API origin."""
    branches = []
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/branches"
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False, trust_env=False,
                                    proxy=settings.GITHUB_HTTPS_PROXY or None,
                                    verify=settings.GITHUB_CA_BUNDLE or True) as client:
            for page in range(1, 11):
                response = await client.get(url, headers=_headers(access_token), params={"per_page": 100, "page":page})
                response.raise_for_status()
                batch = response.json()
                if not isinstance(batch, list) or any(not isinstance(b, dict) or not isinstance(b.get("name"),str) for b in batch):
                    raise ValueError("Invalid branches")
                branches.extend(batch)
                if len(batch) < 100 or not response.links.get("next"):
                    return branches
        raise RepositoryNotAccessible("Repository branch limit exceeded")
    except (httpx.HTTPError, ValueError, OSError, ImportError):
        raise RepositoryNotAccessible("GitHub branch request failed") from None


def to_http_exception(exc: RepositoryNotAccessible) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
