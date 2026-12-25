"""Core data types shared by every check and report writer."""

from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any


class Severity(enum.IntEnum):
    """Finding severity. Ordered so that ``max()`` gives the worst one."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            choices = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from exc

    @property
    def label(self) -> str:
        return self.name.lower()


class Status(enum.StrEnum):
    PASS = "pass"  # noqa: S105
    FAIL = "fail"
    UNKNOWN = "unknown"  # the check could not run (missing permission, API error)


@dataclass(frozen=True)
class Finding:
    """One problem found in one repository."""

    check: str  # e.g. "secrets.aws-access-key"
    control: str  # internal control id, see controls.py
    severity: Severity
    title: str
    detail: str
    repo: str
    path: str | None = None
    line: int | None = None
    remediation: str = ""
    baseline: str | None = None  # "new" or "known" once compared with a baseline
    # What makes this problem the same one in the next scan, e.g. advisory ids or a hash of
    # the secret. Only used to match baselines; never printed or written to a report.
    identity: tuple[str, ...] = field(default=(), repr=False)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        del data["identity"]
        data["severity"] = self.severity.label
        return data


@dataclass
class ControlResult:
    """The outcome of one control for one repository."""

    control: str
    status: Status
    note: str = ""


@dataclass
class RepoResult:
    name: str  # "owner/repo"
    default_branch: str
    private: bool
    archived: bool = False
    url: str = ""
    findings: list[Finding] = field(default_factory=list)
    controls: dict[str, ControlResult] = field(default_factory=dict)

    def set_control(self, control: str, status: Status, note: str = "") -> None:
        current = self.controls.get(control)
        # A failure always wins over pass/unknown from another check on the same control.
        if current is not None and current.status == Status.FAIL and status != Status.FAIL:
            return
        if current is not None and current.status == Status.FAIL and status == Status.FAIL:
            note = "; ".join(n for n in (current.note, note) if n)
        self.controls[control] = ControlResult(control, status, note)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)
        self.set_control(finding.control, Status.FAIL, finding.title)

    @property
    def worst(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    @property
    def score(self) -> int:
        """0-100: share of evaluated controls that passed."""
        evaluated = [c for c in self.controls.values() if c.status != Status.UNKNOWN]
        if not evaluated:
            return 0
        passed = sum(1 for c in evaluated if c.status == Status.PASS)
        return round(100 * passed / len(evaluated))


@dataclass(frozen=True)
class BaselineSummary:
    new: int
    known: int
    not_found: int  # accepted earlier, looked for in this scan, and no longer there


@dataclass
class ScanReport:
    target: str
    repos: list[RepoResult]
    generated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    tool_version: str = ""
    local: bool = False  # a directory on disk rather than a GitHub repository
    history: bool = False  # git history was scanned for secrets too
    baseline: BaselineSummary | None = None

    @property
    def findings(self) -> list[Finding]:
        return [f for r in self.repos for f in r.findings]

    def counts(self) -> dict[str, int]:
        out = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            out[f.severity.label] += 1
        return out

    @property
    def score(self) -> int:
        if not self.repos:
            return 0
        return round(sum(r.score for r in self.repos) / len(self.repos))

    def gating(self) -> Severity | None:
        """The worst finding that ``--fail-on`` looks at: all of them, or the new ones only."""
        return max((f.severity for f in self.findings if f.baseline != "known"), default=None)
