"""Dependency manifests: parse them, then compare against the public registries."""

from __future__ import annotations

import json
import logging
import re
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

import requests
from packaging.version import InvalidVersion, Version

log = logging.getLogger(__name__)

MANIFESTS = ("requirements.txt", "requirements-dev.txt", "pyproject.toml", "package.json")

_VERSION = re.compile(r"\d+(?:\.\d+){0,3}")
_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)")


@dataclass(frozen=True)
class Dependency:
    name: str
    spec: str  # as written, e.g. "^4.17.1" or "==2.31.0"
    ecosystem: str  # "PyPI" or "npm" (OSV spelling)
    manifest: str

    @property
    def floor(self) -> Version | None:
        """Lowest version the spec allows, which is what an old lockfile would pin."""
        m = _VERSION.search(self.spec)
        if not m:
            return None
        try:
            return Version(m.group(0))
        except InvalidVersion:
            return None

    @property
    def exact(self) -> str | None:
        spec = self.spec.strip()
        if self.ecosystem == "PyPI" and spec.startswith("==") and "*" not in spec:
            return spec[2:].strip()
        if self.ecosystem == "npm" and re.fullmatch(r"\d+\.\d+\.\d+", spec):
            return spec
        return None


def basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def is_manifest(path: str) -> bool:
    return basename(path) in MANIFESTS and "node_modules/" not in path


def _requirement(line: str, manifest: str) -> Dependency | None:
    line = line.strip()
    if not line or line.startswith(("#", "-", "git+", "http")):
        return None
    m = _REQ_LINE.match(line)
    if not m:
        return None
    return Dependency(m.group(1).lower(), m.group(2).strip(), "PyPI", manifest)


def parse_manifest(path: str, text: str) -> list[Dependency]:
    name = basename(path)
    try:
        if name.startswith("requirements"):
            deps = (_requirement(line, path) for line in text.splitlines())
            return [d for d in deps if d]
        if name == "pyproject.toml":
            data = tomllib.loads(text)
            lines: list[str] = list(data.get("project", {}).get("dependencies", []))
            for group in data.get("project", {}).get("optional-dependencies", {}).values():
                lines.extend(group)
            deps = (_requirement(line, path) for line in lines)
            return [d for d in deps if d]
        if name == "package.json":
            data = json.loads(text)
            out = []
            for section in ("dependencies", "devDependencies"):
                for pkg, spec in (data.get(section) or {}).items():
                    if isinstance(spec, str):
                        out.append(Dependency(pkg, spec, "npm", path))
            return out
    except (ValueError, tomllib.TOMLDecodeError) as exc:
        log.warning("could not parse %s: %s", path, exc)
    return []


@dataclass
class Staleness:
    dep: Dependency
    current: Version | None
    latest: Version
    majors_behind: int


Fetch = Callable[[str], Any]


def _http_json(url: str) -> Any:
    resp = requests.get(url, timeout=15, headers={"Accept": "application/json"})
    resp.raise_for_status()
    return resp.json()


@dataclass
class Registry:
    """Looks up the latest stable release, with a per-run cache."""

    fetch: Fetch = _http_json
    _cache: dict[tuple[str, str], Version | None] = field(default_factory=dict)

    def latest(self, ecosystem: str, name: str) -> Version | None:
        key = (ecosystem, name)
        if key not in self._cache:
            self._cache[key] = self._lookup(ecosystem, name)
        return self._cache[key]

    def _lookup(self, ecosystem: str, name: str) -> Version | None:
        try:
            if ecosystem == "PyPI":
                raw = self.fetch(f"https://pypi.org/pypi/{name}/json")["info"]["version"]
            else:
                quoted = name.replace("/", "%2F")
                raw = self.fetch(f"https://registry.npmjs.org/{quoted}/latest")["version"]
            return Version(raw)
        except Exception as exc:  # network, 404, unparsable version
            log.debug("registry lookup failed for %s/%s: %s", ecosystem, name, exc)
            return None


def staleness(dep: Dependency, registry: Registry) -> Staleness | None:
    current = dep.floor
    latest = registry.latest(dep.ecosystem, dep.name)
    if latest is None:
        return None
    if current is None:
        return Staleness(dep, None, latest, 0)
    if current.major == 0 and latest.major == 0:
        behind = 1 if latest.minor - current.minor >= 3 else 0
    else:
        behind = max(0, latest.major - current.major)
    return Staleness(dep, current, latest, behind)


@dataclass(frozen=True)
class Vulnerability:
    dep: Dependency
    ids: tuple[str, ...]


Post = Callable[[str, dict[str, Any]], Any]


def _http_post(url: str, body: dict[str, Any]) -> Any:
    resp = requests.post(url, json=body, timeout=20)
    resp.raise_for_status()
    return resp.json()


def osv_lookup(deps: Iterable[Dependency], post: Post = _http_post) -> list[Vulnerability]:
    """Ask OSV.dev about every exactly pinned dependency in one batch call."""
    pinned = [d for d in deps if d.exact]
    if not pinned:
        return []
    queries = [
        {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.exact} for d in pinned
    ]
    data = post("https://api.osv.dev/v1/querybatch", {"queries": queries})
    out = []
    for dep, result in zip(pinned, data.get("results", []), strict=False):
        ids = tuple(v["id"] for v in result.get("vulns") or [])
        if ids:
            out.append(Vulnerability(dep, ids))
    return out
