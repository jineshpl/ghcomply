from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from ghcomply import baseline as baselines
from ghcomply import scanner
from ghcomply.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main
from ghcomply.models import Finding, RepoResult, ScanReport, Severity, Status
from ghcomply.report import WRITERS, to_html, to_json, to_markdown, to_sarif
from ghcomply.scanner import Options, scan_path

from .conftest import fake_secrets, rand

OFFLINE = Options(registry=False, osv=False)


@pytest.fixture(autouse=True)
def fast_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(baselines, "ROUNDS", 1)
    baselines._stretch.cache_clear()


def states(root: Path, base: baselines.Baseline, opts: Options = OFFLINE) -> dict[str, str | None]:
    report = scan_path(root, opts)
    baselines.compare(report, base)
    return {f"{f.check}:{f.path}": f.baseline for f in report.findings}


def report_with(*findings: Finding, control: str = "VUL-01") -> ScanReport:
    repo = RepoResult("acme/api", "main", private=False)
    for f in findings:
        repo.add(f)
    repo.set_control(control, Status.PASS)
    return ScanReport("acme", [repo], tool_version="0")


def vuln(*ids: str, version: str = "2.2.0", severity: Severity = Severity.HIGH) -> Finding:
    title = f"django {version} is vulnerable"
    ident = tuple(f"django {i}" for i in ids)
    return Finding("deps.vulnerable", "VUL-01", severity, title, "", "acme/api",
                   "requirements.txt", identity=ident)  # fmt: skip


def test_ci_flow(vulnerable_repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = tmp_path / "base.json"
    common = ["scan-path", str(vulnerable_repo), "--offline", "-o", str(tmp_path / "out")]
    assert main([*common, "-q", "--fail-on", "low"]) == EXIT_FINDINGS
    assert main([*common, "-q", "--fail-on", "low", "--write-baseline", str(base)]) == EXIT_OK
    assert main([*common, "--fail-on", "low", "--baseline", str(base)]) == EXIT_OK
    assert "0 new" in capsys.readouterr().out

    (vulnerable_repo / "deploy.sh").write_text(f"T={fake_secrets()['github-token']}\n")
    assert main([*common, "--fail-on", "low", "--baseline", str(base)]) == EXIT_FINDINGS
    out = capsys.readouterr().out
    assert "1 new" in out
    first = next(line for line in out.splitlines() if "[critical]" in line)
    assert "new" in first and "deploy.sh" in first  # new findings are listed first


def test_moving_lines_or_the_checkout_keeps_findings_known(vulnerable_repo: Path) -> None:
    base = baselines.build(scan_path(vulnerable_repo, OFFLINE))
    settings = vulnerable_repo / "src" / "settings.py"
    settings.write_text("# a new comment\n\n" + settings.read_text())
    moved = vulnerable_repo.rename(vulnerable_repo.with_name("another-folder"))
    assert set(states(moved, base).values()) == {"known"}


def test_a_replaced_secret_is_new_even_if_it_looks_the_same(clean_repo: Path) -> None:
    env = clean_repo / "deploy.sh"
    env.write_text("T=" + "gh" + "p_" + rand(36) + "\n")
    before = scan_path(clean_repo, OFFLINE)
    base = baselines.build(before)
    env.write_text("T=" + "gh" + "p_" + rand(36) + "\n")
    after = scan_path(clean_repo, OFFLINE)
    assert before.findings[0].detail == after.findings[0].detail  # same once redacted
    assert states(clean_repo, base) == {"secrets.github-token:deploy.sh": "new"}


def test_a_replaced_private_key_is_new(clean_repo: Path) -> None:
    pem = clean_repo / "server.pem"
    header = fake_secrets()["private-key"]
    pem.write_text(f"{header}\n{rand(64)}\n{rand(64)}\n")
    base = baselines.build(scan_path(clean_repo, OFFLINE))
    assert states(clean_repo, base) == {"secrets.private-key:server.pem": "known"}
    pem.write_text(f"{header}\n{rand(64)}\n{rand(64)}\n")
    assert states(clean_repo, base) == {"secrets.private-key:server.pem": "new"}


def test_new_advisory_is_new_but_a_partial_fix_is_not() -> None:
    base = baselines.build(report_with(vuln("GHSA-1", "GHSA-2")))
    fixed_one = report_with(vuln("GHSA-2", version="2.2.5"))
    summary = baselines.compare(fixed_one, base)
    assert (summary.new, summary.known, summary.not_found) == (0, 1, 1)
    assert baselines.compare(report_with(vuln("GHSA-1", "GHSA-2", "GHSA-3")), base).new == 1


def test_a_finding_that_got_worse_is_new() -> None:
    base = baselines.build(report_with(vuln("GHSA-1", severity=Severity.MEDIUM)))
    worse = report_with(vuln("GHSA-1", severity=Severity.HIGH))
    assert baselines.compare(worse, base).new == 1
    assert worse.gating() == Severity.HIGH
    better = report_with(vuln("GHSA-1", severity=Severity.LOW))
    assert baselines.compare(better, base).new == 0
    assert better.gating() is None


def test_checks_that_did_not_run_are_not_called_fixed() -> None:
    base = baselines.build(report_with(vuln("GHSA-1")))
    skipped = report_with(control="GOV-01")
    assert baselines.compare(skipped, base).not_found == 0
    unreadable = report_with(control="GOV-01")
    unreadable.repos[0].set_control("VUL-01", Status.UNKNOWN)
    assert baselines.compare(unreadable, base).not_found == 0
    assert baselines.compare(report_with(), base).not_found == 1


def test_known_findings_stay_in_reports_and_in_the_score(vulnerable_repo: Path) -> None:
    plain = scan_path(vulnerable_repo, OFFLINE)
    report = scan_path(vulnerable_repo, OFFLINE)
    baselines.compare(report, baselines.build(plain))
    assert report.score == plain.score and report.counts() == plain.counts()
    data = json.loads(to_json(report))
    assert data["baseline"] == {"new": 0, "known": len(plain.findings), "not_found": 0}
    assert {f["baseline"] for r in data["repositories"] for f in r["findings"]} == {"known"}
    assert "critical (known)" in to_markdown(report) and 'class="known"' in to_html(report)
    results = json.loads(to_sarif(report))["runs"][0]["results"]
    assert {r["baselineState"] for r in results} == {"unchanged"}
    assert "baselineState" not in to_sarif(plain) and "with the baseline" not in to_html(plain)


def test_nothing_written_holds_a_secret_or_its_plain_hash(
    vulnerable_repo: Path, tmp_path: Path
) -> None:
    report = scan_path(vulnerable_repo, OFFLINE)
    base = tmp_path / "base.json"
    baselines.save(baselines.build(report), base, "0")
    written = base.read_text() + "".join(w(report) for w in WRITERS.values()) + repr(report)
    hashes = {d for f in report.findings if f.check.startswith("secrets.") for d in f.identity}
    assert len(hashes) == 2
    for value in (*hashes, *(v for k, v in fake_secrets().items() if k != "private-key")):
        assert value not in written


def test_the_baseline_file_does_not_trip_the_scanner(vulnerable_repo: Path) -> None:
    base = vulnerable_repo / ".ghcomply-baseline.json"
    before = scan_path(vulnerable_repo, OFFLINE)
    baselines.save(baselines.build(before), base, "0")
    assert set(states(vulnerable_repo, baselines.load(base)).values()) == {"known"}
    assert len(scan_path(vulnerable_repo, OFFLINE).findings) == len(before.findings)


@pytest.mark.parametrize(
    "text",
    [
        None,
        "not json",
        "[]",
        '{"version": 99}',
        '{"version": 1, "salt": "zz", "findings": []}',
        '{"version": 1, "salt": "00", "findings": [{}]}',
    ],
)
def test_an_unusable_baseline_is_an_error_not_a_pass(
    clean_repo: Path, tmp_path: Path, text: str | None, capsys: pytest.CaptureFixture[str]
) -> None:
    base = tmp_path / "base.json"
    if text is not None:
        base.write_text(text)
    args = ["scan-path", str(clean_repo), "--offline", "-q", "-o", str(tmp_path / "out")]
    assert main([*args, "--baseline", str(base)]) == EXIT_ERROR
    assert "base.json" in capsys.readouterr().err


def test_warns_when_the_baseline_is_for_something_else(
    vulnerable_repo: Path, caplog: pytest.LogCaptureFixture
) -> None:
    base = baselines.build(report_with(vuln("GHSA-1")))
    states(vulnerable_repo, base)
    assert "covers none of the scanned repositories" in caplog.text


def test_history_reports_both_tokens_leaked_in_one_file(clean_repo: Path) -> None:
    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(clean_repo), *args], check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    for _ in range(2):  # leaked, rotated, leaked again
        (clean_repo / "deploy.sh").write_text("T=" + "gh" + "p_" + rand(36) + "\n")
        git("add", ".")
        git("commit", "-qm", "deploy")
    opts = Options(history=True, registry=False, osv=False)
    titles = sorted(f.title for f in scan_path(clean_repo, opts).findings)
    assert titles == ["GitHub token committed", "GitHub token in git history"]
    # Accepted at HEAD, then deleted: still the same known leak when found in history.
    base = baselines.build(scan_path(clean_repo, opts))
    (clean_repo / "deploy.sh").unlink()
    git("commit", "-qam", "remove it")
    assert set(states(clean_repo, base, opts).values()) == {"known"}
    # A scan that skips history can't tell whether they're gone.
    assert baselines.compare(scan_path(clean_repo, OFFLINE), base).not_found == 0


def test_outdated_dependency_stays_known_when_a_new_release_comes_out(
    vulnerable_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ghcomply.deps import Registry

    latest = {"django": "5.1.4", "requests": "2.32.3", "express": "5.0.1"}

    def fetch(url: str) -> dict[str, object]:
        name = next(n for n in latest if f"/{n}/" in url)
        return {"info": {"version": latest[name]}, "version": latest[name]}

    monkeypatch.setattr(scanner, "Registry", lambda: Registry(fetch=fetch))
    opts = Options(osv=False)
    base = baselines.build(scan_path(vulnerable_repo, opts))
    latest["django"] = "6.0.0"
    assert states(vulnerable_repo, base, opts)["deps.outdated:requirements.txt"] == "known"
