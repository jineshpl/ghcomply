from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from ghcomply import scanner
from ghcomply.deps import Registry
from ghcomply.models import Status
from ghcomply.scanner import Options, scan_path

from .conftest import FakeRegistry, fake_secrets


@pytest.fixture(autouse=True)
def fake_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scanner, "Registry", lambda: Registry(fetch=FakeRegistry()))


def offline_osv() -> Options:
    return Options(osv=False)


def test_vulnerable_repo(vulnerable_repo: Path) -> None:
    report = scan_path(vulnerable_repo, offline_osv())
    repo = report.repos[0]
    checks = {f.check for f in repo.findings}
    assert {"secrets.db-connection-uri", "secrets.stripe-secret-key"} <= checks
    assert "secrets.aws-access-key" not in checks  # it only lives in a .png
    outdated = {f.title.split()[0] for f in repo.findings if f.check == "deps.outdated"}
    assert outdated == {"django", "express"}
    for control in ("SEC-01", "VUL-01", "VUL-02", "GOV-01", "GOV-02", "GOV-03", "CHG-03"):
        assert repo.controls[control].status == Status.FAIL, control
    assert repo.score == 0


def test_clean_repo_passes(clean_repo: Path) -> None:
    repo = scan_path(clean_repo, offline_osv()).repos[0]
    assert repo.findings == []
    assert all(c.status == Status.PASS for c in repo.controls.values())
    assert repo.score == 100


def test_ignore_file(vulnerable_repo: Path) -> None:
    (vulnerable_repo / ".ghcomplyignore").write_text("# test data\nsrc/*\n")
    repo = scan_path(vulnerable_repo, offline_osv()).repos[0]
    assert not [f for f in repo.findings if f.check.startswith("secrets.")]


def test_offline_skips_registry(vulnerable_repo: Path) -> None:
    repo = scan_path(vulnerable_repo, Options(registry=False, osv=False)).repos[0]
    assert "VUL-01" not in repo.controls
    assert not [f for f in repo.findings if f.check == "deps.outdated"]


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def test_history_finds_deleted_secret(clean_repo: Path) -> None:
    token = fake_secrets()["github-token"]
    _git(clean_repo, "init", "-q", "-b", "main")
    _git(clean_repo, "config", "user.email", "t@example.com")
    _git(clean_repo, "config", "user.name", "t")
    (clean_repo / "deploy.sh").write_text(f"export GH_TOKEN={token}\n")
    _git(clean_repo, "add", ".")
    _git(clean_repo, "commit", "-qm", "add deploy")
    (clean_repo / "deploy.sh").unlink()
    _git(clean_repo, "add", "-A")
    _git(clean_repo, "commit", "-qm", "oops, remove token")

    assert scan_path(clean_repo, Options(registry=False, osv=False)).repos[0].findings == []
    repo = scan_path(clean_repo, Options(history=True, registry=False, osv=False)).repos[0]
    [finding] = repo.findings
    assert finding.check == "secrets.github-token"
    assert "in git history" in finding.title and "commit" in finding.detail
    assert token not in finding.detail
    assert repo.controls["SEC-01"].status == Status.FAIL


def test_osv_failure_is_not_fatal(vulnerable_repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(url: str, body: object) -> object:
        raise ConnectionError("blocked")

    monkeypatch.setattr(scanner, "_http_post", boom)
    repo = scan_path(vulnerable_repo, Options()).repos[0]
    assert not [f for f in repo.findings if f.check == "deps.vulnerable"]


def test_osv_findings(vulnerable_repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        scanner, "_http_post", lambda url, body: {"results": [{"vulns": [{"id": "GHSA-xxxx"}]}]}
    )
    repo = scan_path(vulnerable_repo, Options()).repos[0]
    [vuln] = [f for f in repo.findings if f.check == "deps.vulnerable"]
    assert vuln.title == "django 2.2.0 has known vulnerabilities"


def test_gitignored_files_are_skipped(clean_repo: Path) -> None:
    _git(clean_repo, "init", "-q", "-b", "main")
    (clean_repo / ".gitignore").write_text("build/\n")
    (clean_repo / "build").mkdir()
    (clean_repo / "build" / "env.sh").write_text(f"T={fake_secrets()['github-token']}\n")
    (clean_repo / "notes.sh").write_text(f"T={fake_secrets()['github-token']}\n")
    repo = scan_path(clean_repo, Options(registry=False, osv=False)).repos[0]
    assert [f.path for f in repo.findings] == ["notes.sh"]
