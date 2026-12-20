"""A small GitHub REST client: pagination, rate limits, and the handful of endpoints we need."""

from __future__ import annotations

import logging
import time
from collections.abc import Iterator
from typing import Any
from urllib.parse import quote

import requests

log = logging.getLogger(__name__)

API = "https://api.github.com"


class GitHubError(RuntimeError):
    def __init__(self, status: int, message: str, url: str) -> None:
        super().__init__(f"GitHub API {status} for {url}: {message}")
        self.status = status


class GitHub:
    def __init__(
        self,
        token: str | None,
        base_url: str = API,
        session: requests.Session | None = None,
        max_retries: int = 3,
        sleep: Any = time.sleep,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "ghcomply",
            }
        )
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"
        self.max_retries = max_retries
        self._sleep = sleep

    # -- transport -----------------------------------------------------------

    def _request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        if not url.startswith("http"):
            url = f"{self.base_url}/{url.lstrip('/')}"
        for attempt in range(self.max_retries + 1):
            resp = self.session.request(method, url, timeout=30, **kwargs)
            wait = self._retry_after(resp)
            if wait is None or attempt == self.max_retries:
                return resp
            log.warning("rate limited by GitHub, waiting %.0fs", wait)
            self._sleep(wait)
        return resp  # pragma: no cover - loop always returns

    @staticmethod
    def _retry_after(resp: requests.Response) -> float | None:
        if resp.status_code == 429 or (
            resp.status_code == 403 and resp.headers.get("X-RateLimit-Remaining") == "0"
        ):
            if "Retry-After" in resp.headers:
                return float(resp.headers["Retry-After"])
            reset = resp.headers.get("X-RateLimit-Reset")
            if reset:
                return max(1.0, min(900.0, float(reset) - time.time()))
            return 60.0
        if resp.status_code >= 500:
            return 2.0
        return None

    def get(self, path: str, **params: Any) -> Any:
        resp = self._request("GET", path, params=params or None)
        if resp.status_code >= 400:
            raise GitHubError(resp.status_code, _message(resp), resp.url)
        return resp.json()

    def get_optional(self, path: str, **params: Any) -> tuple[int, Any]:
        """Like ``get`` but returns (status, body) instead of raising on 4xx."""
        resp = self._request("GET", path, params=params or None)
        try:
            body = resp.json()
        except ValueError:
            body = None
        return resp.status_code, body

    def paginate(self, path: str, **params: Any) -> Iterator[Any]:
        params.setdefault("per_page", 100)
        url: str | None = path
        first = True
        while url:
            resp = self._request("GET", url, params=params if first else None)
            first = False
            if resp.status_code >= 400:
                raise GitHubError(resp.status_code, _message(resp), resp.url)
            yield from resp.json()
            url = resp.links.get("next", {}).get("url")

    # -- endpoints -----------------------------------------------------------

    def viewer(self) -> str | None:
        status, body = self.get_optional("user")
        return body.get("login") if status == 200 and isinstance(body, dict) else None

    def list_repos(self, owner: str, include_forks: bool = False) -> list[dict[str, Any]]:
        account = self.get(f"users/{owner}")
        if account.get("type") == "Organization":
            repos = list(self.paginate(f"orgs/{owner}/repos", type="all"))
        elif (self.viewer() or "").lower() == owner.lower():
            # /user/repos is the only listing that includes the caller's private repos.
            repos = list(self.paginate("user/repos", affiliation="owner"))
        else:
            repos = list(self.paginate(f"users/{owner}/repos", type="owner"))
        if not include_forks:
            repos = [r for r in repos if not r.get("fork")]
        return sorted(repos, key=lambda r: r["full_name"].lower())

    def repo(self, full_name: str) -> dict[str, Any]:
        result: dict[str, Any] = self.get(f"repos/{full_name}")
        return result

    def tree(self, full_name: str, ref: str) -> list[dict[str, Any]]:
        status, body = self.get_optional(f"repos/{full_name}/git/trees/{ref}", recursive="1")
        if status == 409:  # empty repository
            return []
        if status >= 400:
            raise GitHubError(status, str(body), f"repos/{full_name}/git/trees/{ref}")
        if body.get("truncated"):
            log.warning("%s: tree truncated by GitHub, some files were not scanned", full_name)
        return [e for e in body.get("tree", []) if e.get("type") == "blob"]

    def file_text(self, full_name: str, path: str, ref: str) -> str | None:
        resp = self._request(
            "GET",
            f"repos/{full_name}/contents/{quote(path)}",
            params={"ref": ref},
            headers={"Accept": "application/vnd.github.raw+json"},
        )
        if resp.status_code != 200:
            return None
        try:
            return resp.content.decode("utf-8")
        except UnicodeDecodeError:
            return None


def _message(resp: requests.Response) -> str:
    try:
        return str(resp.json().get("message", resp.text))
    except ValueError:
        return resp.text[:200]
