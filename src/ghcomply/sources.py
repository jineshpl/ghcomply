"""Where file contents come from: the GitHub API, or a directory on disk."""

from __future__ import annotations

import base64
import logging
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Protocol

from .github import GitHub
from .secrets import MAX_FILE_BYTES

log = logging.getLogger(__name__)


class Source(Protocol):
    def files(self) -> list[str]: ...

    def read(self, path: str) -> str | None: ...


class GitHubSource:
    def __init__(self, gh: GitHub, full_name: str, ref: str) -> None:
        self.gh, self.full_name, self.ref = gh, full_name, ref
        self._sizes: dict[str, int] | None = None

    def files(self) -> list[str]:
        if self._sizes is None:
            self._sizes = {
                e["path"]: int(e.get("size", 0)) for e in self.gh.tree(self.full_name, self.ref)
            }
        return sorted(self._sizes)

    def read(self, path: str) -> str | None:
        if self._sizes is not None and self._sizes.get(path, 0) > MAX_FILE_BYTES:
            return None
        return self.gh.file_text(self.full_name, path, self.ref)


class LocalSource:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()

    def files(self) -> list[str]:
        tracked = self._git_files()
        if tracked is not None:
            return tracked
        out = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", ".venv"}]
            for name in filenames:
                full = Path(dirpath, name)
                if full.is_symlink():
                    continue
                out.append(full.relative_to(self.root).as_posix())
        return sorted(out)

    def _git_files(self) -> list[str] | None:
        """In a git checkout, respect .gitignore: list tracked and untracked-but-not-ignored."""
        if not (self.root / ".git").exists():
            return None
        try:
            proc = subprocess.run(
                ["git", "-C", str(self.root), "ls-files", "-z", "--cached", "--others",
                 "--exclude-standard"],
                capture_output=True, check=True,
            )  # fmt: skip
        except (OSError, subprocess.CalledProcessError):
            return None
        names = proc.stdout.decode("utf-8", "replace").split("\0")
        return sorted({n for n in names if n and (self.root / n).is_file()})

    def read(self, path: str) -> str | None:
        full = (self.root / path).resolve()
        if not full.is_relative_to(self.root) or not full.is_file():
            return None
        if full.stat().st_size > MAX_FILE_BYTES:
            return None
        try:
            return full.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            return None


def git_history(repo_dir: str | Path, max_commits: int = 2000) -> Iterator[tuple[str, str, str]]:
    """Yield (short_sha, path, added_line) for every line ever added on any branch.

    Secrets deleted from HEAD are still leaked if they live in history, which is
    exactly the case a tree-only scan misses.
    """
    cmd = [
        "git", "-C", str(repo_dir), "log", "--all", "-p", "-U0", "--no-color",
        "--no-ext-diff", f"--max-count={max_commits}", "--format=@@commit %h",
    ]  # fmt: skip
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        log.warning("could not read git history in %s: %s", repo_dir, exc)
        return
    sha, path = "", ""
    for line in proc.stdout.splitlines():
        if line.startswith("@@commit "):
            sha = line[len("@@commit ") :]
        elif line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("+") and path:
            yield sha, path, line[1:]


def clone(full_name: str, dest: Path, token: str | None, host: str = "github.com") -> bool:
    """Bare-clone a repo for history scanning. The token goes in a header, never the URL."""
    cmd = ["git", "clone", "--quiet", "--bare"]
    cmd += [f"https://{host}/{full_name}.git", str(dest)]
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    if token:
        # Passed through the environment so it never shows up in `ps` output.
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update(
            GIT_CONFIG_COUNT="1",
            GIT_CONFIG_KEY_0="http.extraHeader",
            GIT_CONFIG_VALUE_0=f"Authorization: Basic {basic}",
        )
    result = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if result.returncode != 0:
        log.warning("clone of %s failed: %s", full_name, result.stderr.strip()[:200])
        return False
    return True
