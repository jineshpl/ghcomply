"""Runs every check against a GitHub account, a single repo, or a local directory."""

from __future__ import annotations

import logging
import subprocess
import tempfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__, checks
from .deps import Registry, _http_post
from .github import GitHub
from .models import RepoResult, ScanReport
from .sources import GitHubSource, LocalSource, clone

log = logging.getLogger(__name__)


@dataclass
class Options:
    history: bool = False
    registry: bool = True
    osv: bool = True
    include_forks: bool = False
    include_archived: bool = False
    workers: int = 4
    token: str | None = None


def _registry(opts: Options) -> Registry | None:
    return Registry() if opts.registry else None


def scan_repo(
    gh: GitHub, repo: dict[str, Any], opts: Options, registry: Registry | None
) -> RepoResult:
    name = repo["full_name"]
    result = RepoResult(
        name=name,
        default_branch=repo.get("default_branch") or "main",
        private=bool(repo.get("private")),
        archived=bool(repo.get("archived")),
        url=repo.get("html_url", ""),
    )
    log.info("scanning %s", name)
    source = GitHubSource(gh, name, result.default_branch)
    try:
        ignore = checks.load_ignore(source)
        checks.check_secrets(result, source, ignore)
        checks.check_dependencies(result, source, registry, _http_post if opts.osv else None)
        checks.check_governance(result, source)
        checks.check_workflows(result, source)
    except Exception as exc:
        log.warning("%s: file checks failed: %s", name, exc)
        ignore = []
    checks.check_branch_protection(result, gh, repo)
    checks.check_secret_scanning(result, repo)
    if opts.history:
        with tempfile.TemporaryDirectory(prefix="ghcomply-") as tmp:
            dest = Path(tmp) / "repo.git"
            if clone(name, dest, opts.token):
                checks.check_history(result, dest, ignore)
    return result


def scan_github(
    gh: GitHub,
    target: str,
    opts: Options,
    progress: Callable[[str], None] | None = None,
) -> ScanReport:
    if "/" in target:
        repos = [gh.repo(target)]
    else:
        repos = gh.list_repos(target, include_forks=opts.include_forks)
        if not opts.include_archived:
            repos = [r for r in repos if not r.get("archived")]
    registry = _registry(opts)

    def run(repo: dict[str, Any]) -> RepoResult:
        res = scan_repo(gh, repo, opts, registry)
        if progress:
            progress(res.name)
        return res

    with ThreadPoolExecutor(max_workers=max(1, opts.workers)) as pool:
        results = list(pool.map(run, repos))
    return ScanReport(target=target, repos=results, tool_version=__version__, history=opts.history)


def scan_path(path: str | Path, opts: Options) -> ScanReport:
    root = Path(path).resolve()
    result = RepoResult(name=root.name, default_branch=_local_branch(root), private=True)
    source = LocalSource(root)
    ignore = checks.load_ignore(source)
    checks.check_secrets(result, source, ignore)
    checks.check_dependencies(result, source, _registry(opts), _http_post if opts.osv else None)
    checks.check_governance(result, source)
    checks.check_workflows(result, source)
    if opts.history and (root / ".git").exists():
        checks.check_history(result, root, ignore)
    return ScanReport(
        target=str(path), repos=[result], tool_version=__version__, local=True, history=opts.history
    )


def _local_branch(root: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=True,
        )  # fmt: skip
        return out.stdout.strip() or "main"
    except (OSError, subprocess.CalledProcessError):
        return "-"
