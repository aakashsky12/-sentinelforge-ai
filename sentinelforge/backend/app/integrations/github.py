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

GITHUB_API_BASE = "https://api.github.com"

_GITHUB_URL_PATTERN = re.compile(
    r"^https?://github\.com/(?P<owner>[\w.-]+)/(?P<repo>[\w.-]+?)(\.git)?/?$"
)


class RepositoryNotAccessible(Exception):
    """Raised when a repo URL is malformed, or GitHub returns 404/403."""


def parse_github_url(url: str) -> tuple[str, str]:
    """Extract (owner, repo) from a GitHub HTTPS URL. Raises ValueError if
    the URL isn't a recognizable GitHub repository URL."""
    match = _GITHUB_URL_PATTERN.match(url.strip())
    if not match:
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
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(url, headers=_headers(access_token))

    if response.status_code == status.HTTP_404_NOT_FOUND:
        raise RepositoryNotAccessible(f"Repository {owner}/{repo} not found or not accessible")
    if response.status_code == status.HTTP_403_FORBIDDEN:
        raise RepositoryNotAccessible("GitHub API rate limit exceeded or access forbidden")
    response.raise_for_status()
    return response.json()


async def fetch_branches(owner: str, repo: str, access_token: str | None = None) -> list[dict]:
    """Fetch all branches for a repo (paginated, GitHub returns up to 100
    per page; we follow pagination to get the full list)."""
    branches: list[dict] = []
    url = f"{GITHUB_API_BASE}/repos/{owner}/{repo}/branches"
    params = {"per_page": 100}

    async with httpx.AsyncClient(timeout=10.0) as client:
        while url:
            response = await client.get(url, headers=_headers(access_token), params=params)
            if response.status_code == status.HTTP_404_NOT_FOUND:
                raise RepositoryNotAccessible(f"Repository {owner}/{repo} not found or not accessible")
            response.raise_for_status()
            branches.extend(response.json())

            # Follow the `next` relation in the Link header for pagination.
            next_url = response.links.get("next", {}).get("url")
            url = next_url
            params = {}  # subsequent URLs already include query params

    return branches


def to_http_exception(exc: RepositoryNotAccessible) -> HTTPException:
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
