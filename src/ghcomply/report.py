"""Report writers: JSON, Markdown, self-contained HTML, and SARIF 2.1.0."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from importlib import resources
from typing import Any

from jinja2 import Environment, select_autoescape

from .controls import CONTROLS, Control
from .models import ScanReport, Severity, Status

DISCLAIMER = (
    "This is an automated readiness assessment of source-code repositories, mapped to the "
    "AICPA Trust Services Criteria. It is not a SOC 2 report or audit opinion, and it does not "
    "cover people, vendors or infrastructure outside GitHub."
)


@dataclass
class ControlRow:
    control: Control
    passed: int
    failed: int
    unknown: int

    @property
    def status(self) -> str:
        if self.failed:
            return "fail"
        if self.passed:
            return "pass"
        if self.unknown:
            return "unknown"
        return "n/a"  # not evaluated, e.g. GitHub settings during a local scan


def control_matrix(report: ScanReport) -> list[ControlRow]:
    rows = []
    for cid, control in CONTROLS.items():
        counts = {s: 0 for s in Status}
        for repo in report.repos:
            res = repo.controls.get(cid)
            if res is not None:
                counts[res.status] += 1
        rows.append(ControlRow(control, counts[Status.PASS], counts[Status.FAIL],
                               counts[Status.UNKNOWN]))  # fmt: skip
    return rows


def sorted_findings(report: ScanReport) -> list[Any]:
    """Worst first. With a baseline, new findings come before known ones."""
    return sorted(
        report.findings,
        key=lambda f: (f.baseline == "known", -f.severity, f.repo, f.path or "", f.line or 0),
    )


def baseline_text(report: ScanReport) -> str | None:
    b = report.baseline
    if b is None:
        return None
    text = f"{b.new} new, {b.known} known"
    return f"{text}, {b.not_found} no longer found" if b.not_found else text


# -- JSON --------------------------------------------------------------------


def to_json(report: ScanReport) -> str:
    data = {
        "target": report.target,
        "generated_at": report.generated_at.isoformat(),
        "tool_version": report.tool_version,
        "score": report.score,
        "counts": report.counts(),
        "baseline": asdict(report.baseline) if report.baseline else None,
        "controls": [
            {
                "id": row.control.id,
                "name": row.control.name,
                "criteria": list(row.control.criteria),
                "status": row.status,
                "passed": row.passed,
                "failed": row.failed,
                "unknown": row.unknown,
            }
            for row in control_matrix(report)
        ],
        "repositories": [
            {
                "name": r.name,
                "default_branch": r.default_branch,
                "private": r.private,
                "archived": r.archived,
                "score": r.score,
                "controls": {
                    c.control: {"status": c.status.value, "note": c.note}
                    for c in r.controls.values()
                },
                "findings": [f.to_dict() for f in r.findings],
            }
            for r in report.repos
        ],
    }
    return json.dumps(data, indent=2)


# -- Markdown ----------------------------------------------------------------

_ICON = {"pass": "✅", "fail": "❌", "unknown": "❔", "n/a": "➖"}


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(report: ScanReport) -> str:
    counts = report.counts()
    baseline = baseline_text(report)
    lines = [
        f"# Compliance readiness report: `{report.target}`",
        "",
        f"Generated {report.generated_at:%Y-%m-%d %H:%M} UTC by ghcomply {report.tool_version}. "
        f"Scope: {len(report.repos)} repositor{'y' if len(report.repos) == 1 else 'ies'}.",
        "",
        "## Executive summary",
        "",
        f"**Readiness score: {report.score}/100** (share of evaluated controls passing).",
        "",
        "| Critical | High | Medium | Low | Info |",
        "|---:|---:|---:|---:|---:|",
        "| "
        + " | ".join(str(counts[s]) for s in ("critical", "high", "medium", "low", "info"))
        + " |",
        "",
        *([f"**Compared with the baseline:** {baseline}.", ""] if baseline else []),
        "## Control matrix",
        "",
        "| | Control | SOC 2 criteria | Pass | Fail | Unknown |",
        "|---|---|---|---:|---:|---:|",
    ]
    for row in control_matrix(report):
        lines.append(
            f"| {_ICON[row.status]} | **{row.control.id}** {row.control.name} | "
            f"{', '.join(row.control.criteria)} | {row.passed} | {row.failed} | {row.unknown} |"
        )
    lines += ["", "## Repositories", "", "| Repository | Score | Worst finding |", "|---|---:|---|"]
    for r in sorted(report.repos, key=lambda r: r.score):
        worst = r.worst.label if r.worst is not None else "none"
        lines.append(f"| {r.name} | {r.score} | {worst} |")

    lines += ["", "## Findings", ""]
    findings = sorted_findings(report)
    if not findings:
        lines.append("No findings.")
    else:
        lines += [
            "| Severity | Repository | Control | Finding | Location |",
            "|---|---|---|---|---|",
        ]
        for f in findings:
            loc = f"`{f.path}:{f.line}`" if f.line else (f"`{f.path}`" if f.path else "")
            state = f" ({f.baseline})" if f.baseline else ""
            lines.append(
                f"| {f.severity.label}{state} | {f.repo} | {f.control} | "
                f"**{_md_escape(f.title)}**. {_md_escape(f.detail)} | {loc} |"
            )
        lines += ["", "### Remediation", ""]
        seen = set()
        for f in findings:
            if f.check in seen or not f.remediation:
                continue
            seen.add(f.check)
            lines.append(f"- **{f.title.split(' committed')[0]}** ({f.control}): {f.remediation}")
    lines += ["", "## Methodology and limitations", "", DISCLAIMER, ""]
    return "\n".join(lines)


# -- HTML --------------------------------------------------------------------


def to_html(report: ScanReport) -> str:
    env = Environment(autoescape=select_autoescape(default=True), trim_blocks=True,
                      lstrip_blocks=True)  # fmt: skip
    template_text = (
        resources.files("ghcomply").joinpath("templates/report.html.j2").read_text("utf-8")
    )
    template = env.from_string(template_text)
    return template.render(
        report=report,
        counts=report.counts(),
        matrix=control_matrix(report),
        findings=sorted_findings(report),
        repos=sorted(report.repos, key=lambda r: r.score),
        disclaimer=DISCLAIMER,
        baseline=baseline_text(report),
    )


# -- SARIF -------------------------------------------------------------------

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def to_sarif(report: ScanReport) -> str:
    """SARIF for GitHub code scanning. Findings without a file anchor at the repo root."""
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in sorted_findings(report):
        control = CONTROLS[f.control]
        rules.setdefault(
            f.check,
            {
                "id": f.check,
                "name": f.check.replace(".", "_"),
                "shortDescription": {"text": control.name},
                "fullDescription": {"text": control.description},
                "help": {"text": f.remediation or control.description},
                "properties": {"tags": ["security", *control.criteria]},
            },
        )
        location: dict[str, Any] = {"artifactLocation": {"uri": f.path or "README.md"}}
        if f.line:
            location["region"] = {"startLine": f.line}
        result: dict[str, Any] = {
            "ruleId": f.check,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title}. {f.detail}"},
            "locations": [{"physicalLocation": location}],
            "properties": {"repository": f.repo, "control": f.control},
        }
        if f.baseline:
            result["baselineState"] = "new" if f.baseline == "new" else "unchanged"
        results.append(result)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ghcomply",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/jineshpl/ghcomply",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


WRITERS = {"json": to_json, "md": to_markdown, "html": to_html, "sarif": to_sarif}
