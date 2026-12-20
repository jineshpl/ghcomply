from __future__ import annotations

import json
from pathlib import Path

from ghcomply.models import Finding, RepoResult, ScanReport, Severity, Status
from ghcomply.report import control_matrix, to_html, to_json, to_markdown, to_sarif
from ghcomply.scanner import Options, scan_path

from .conftest import fake_secrets


def sample() -> ScanReport:
    r = RepoResult("acme/<script>", "main", private=False)
    r.add(Finding("secrets.github-token", "SEC-01", Severity.CRITICAL, "GitHub token committed",
                  "Found ghp_********(40 chars)", r.name, "a|b.py", 3, "Rotate it."))  # fmt: skip
    r.set_control("GOV-03", Status.PASS)
    r.set_control("SEC-02", Status.UNKNOWN)
    return ScanReport("acme", [r], tool_version="0.0.0")


def test_matrix() -> None:
    rows = {row.control.id: row for row in control_matrix(sample())}
    assert rows["SEC-01"].status == "fail"
    assert rows["GOV-03"].status == "pass"
    assert rows["SEC-02"].status == "unknown"


def test_score() -> None:
    assert sample().repos[0].score == 50  # 1 pass of 2 evaluated, unknown excluded


def test_markdown_escapes_pipes() -> None:
    md = to_markdown(sample())
    assert "Readiness score: 50/100" in md
    assert "`a|b.py:3`" in md and "SOC 2 report or audit opinion" in md


def test_html_is_escaped() -> None:
    html = to_html(sample())
    assert "acme/&lt;script&gt;" in html and "<script>" not in html


def test_json_roundtrip() -> None:
    data = json.loads(to_json(sample()))
    assert data["counts"]["critical"] == 1
    assert data["repositories"][0]["findings"][0]["severity"] == "critical"


def test_sarif_shape() -> None:
    data = json.loads(to_sarif(sample()))
    run = data["runs"][0]
    assert data["version"] == "2.1.0"
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 3
    assert run["tool"]["driver"]["rules"][0]["id"] == "secrets.github-token"


def test_no_report_format_leaks_secrets(vulnerable_repo: Path) -> None:
    report = scan_path(vulnerable_repo, Options(registry=False, osv=False))
    rendered = "".join(w(report) for w in (to_json, to_markdown, to_html, to_sarif))
    for secret in fake_secrets().values():
        if "PRIVATE KEY" not in secret:
            assert secret not in rendered


def test_unevaluated_control_is_na() -> None:
    rows = {row.control.id: row for row in control_matrix(sample())}
    assert rows["CHG-01"].status == "n/a"
