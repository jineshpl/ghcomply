"""Baselines: accept the findings a repository has today, and gate only on new ones.

A baseline never hides anything. Known findings stay in every report and still
count against the score; they just don't trip ``--fail-on``.

Secrets are matched by a salted, stretched hash of their value, so a leaked key
that was replaced by another leaked key counts as new even though both look the
same once redacted. The value itself is never written.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from .models import BaselineSummary, Finding, ScanReport, Severity, Status

log = logging.getLogger(__name__)

VERSION = 1
# Makes guessing a weak password from a leaked baseline slow. Well under 0.1 s per secret.
ROUNDS = 100_000


class BaselineError(Exception):
    """The baseline file is missing or can't be used."""


@dataclass(frozen=True)
class Entry:
    repo: str
    check: str
    control: str
    path: str | None
    severity: Severity
    title: str
    fingerprint: str


@dataclass
class Baseline:
    salt: bytes
    entries: list[Entry] = field(default_factory=list)
    history: bool = False


@lru_cache(maxsize=4096)
def _stretch(identity: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", identity.encode(), salt, ROUNDS).hex()


def _repo_key(report: ScanReport, repo: str) -> str:
    # A local checkout is named after its folder, which differs between machines.
    return "." if report.local else repo


def fingerprints(finding: Finding, repo: str, salt: bytes) -> list[str]:
    """Identify a finding across scans, with one fingerprint per part of the problem.

    Line numbers are left out because they move with every edit. A finding with several
    parts (a dependency with three advisories) is known only if every part is, so fixing
    one advisory stays quiet and a new one doesn't.
    """
    out = []
    for identity in finding.identity or ("",):
        part = _stretch(identity, salt) if finding.check.startswith("secrets.") else identity
        material = "\0".join((repo, finding.check, finding.path or "", part))
        out.append(hashlib.sha256(salt + material.encode()).hexdigest()[:32])
    return out


def build(report: ScanReport) -> Baseline:
    """Accept everything in ``report``."""
    salt = secrets.token_bytes(16)
    entries: dict[str, Entry] = {}
    for f in report.findings:
        repo = _repo_key(report, f.repo)
        for fp in fingerprints(f, repo, salt):
            known = entries.get(fp)
            if known is None or f.severity > known.severity:
                entries[fp] = Entry(repo, f.check, f.control, f.path, f.severity, f.title, fp)
    ordered = sorted(entries.values(), key=lambda e: (e.repo, e.check, e.path or "", e.title))
    return Baseline(salt, ordered, report.history)


def compare(report: ScanReport, baseline: Baseline) -> BaselineSummary:
    """Label each finding in ``report`` as new or known, and return the totals.

    A finding that got more severe since the baseline counts as new.
    """
    accepted = {e.fingerprint: e.severity for e in baseline.entries}
    seen: set[str] = set()
    counts = {"new": 0, "known": 0}
    for repo in report.repos:
        labelled = []
        for f in repo.findings:
            fps = fingerprints(f, _repo_key(report, f.repo), baseline.salt)
            seen.update(fps)
            is_known = all(fp in accepted and f.severity <= accepted[fp] for fp in fps)
            state = "known" if is_known else "new"
            counts[state] += 1
            labelled.append(replace(f, baseline=state))
        repo.findings = labelled

    scanned = {_repo_key(report, r.name) for r in report.repos}
    if baseline.entries and not any(e.repo in scanned for e in baseline.entries):
        log.warning(
            "the baseline covers none of the scanned repositories; was it written by the same "
            "command (scan or scan-path)?"
        )
    not_found = _count_not_found(report, baseline, seen)
    report.baseline = BaselineSummary(counts["new"], counts["known"], not_found)
    return report.baseline


def _count_not_found(report: ScanReport, baseline: Baseline, seen: set[str]) -> int:
    """Entries this scan looked for and didn't find. Skipped checks don't count as fixed."""
    looked: dict[str, set[str]] = {}
    for repo in report.repos:
        looked[_repo_key(report, repo.name)] = {
            c.control for c in repo.controls.values() if c.status != Status.UNKNOWN
        }
    # A leak that is only in history is still there when this scan skipped history.
    skipped = "secrets." if baseline.history and not report.history else None
    return sum(
        1
        for e in baseline.entries
        if e.fingerprint not in seen
        and e.control in looked.get(e.repo, ())
        and not (skipped and e.check.startswith(skipped))
    )


def save(baseline: Baseline, path: Path, tool_version: str) -> None:
    data = {
        "version": VERSION,
        "generated_by": f"ghcomply {tool_version}",
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "history": baseline.history,
        "salt": baseline.salt.hex(),
        "findings": [
            {
                "repo": e.repo,
                "check": e.check,
                "control": e.control,
                "path": e.path,
                "severity": e.severity.label,
                "title": e.title,
                "fingerprint": e.fingerprint,
            }
            for e in baseline.entries
        ],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def load(path: Path) -> Baseline:
    try:
        data: Any = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise BaselineError(
            f"no baseline at {path}; create one with --write-baseline {path}"
        ) from exc
    except (OSError, ValueError) as exc:
        raise BaselineError(f"can't read the baseline at {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != VERSION:
        raise BaselineError(f"{path} is not a ghcomply baseline this version can read")
    try:
        entries = [
            Entry(
                repo=str(e["repo"]),
                check=str(e["check"]),
                control=str(e["control"]),
                path=e.get("path"),
                severity=Severity.parse(e["severity"]),
                title=str(e.get("title", "")),
                fingerprint=str(e["fingerprint"]),
            )
            for e in data["findings"]
        ]
        return Baseline(bytes.fromhex(data["salt"]), entries, bool(data.get("history")))
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise BaselineError(f"{path} is damaged: {exc!r}") from exc
