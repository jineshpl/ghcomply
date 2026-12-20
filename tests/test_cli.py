from __future__ import annotations

import json
from pathlib import Path

import pytest

from ghcomply.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main


def test_controls(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["controls"]) == EXIT_OK
    assert "CHG-01" in capsys.readouterr().out


def test_scan_path_writes_reports(vulnerable_repo: Path, tmp_path: Path,
                                  capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    out = tmp_path / "out"
    code = main(["scan-path", str(vulnerable_repo), "--offline", "-o", str(out),
                 "-f", "md,html,json,sarif"])  # fmt: skip
    assert code == EXIT_OK
    assert sorted(p.name for p in out.iterdir()) == [
        "report.html", "report.json", "report.md", "report.sarif"]  # fmt: skip
    assert json.loads((out / "report.json").read_text())["counts"]["critical"] >= 2
    stdout = capsys.readouterr().out
    assert "Readiness score" in stdout and "\033[" not in stdout


def test_fail_on(vulnerable_repo: Path, tmp_path: Path, clean_repo: Path) -> None:
    args = ["--offline", "-q", "-o", str(tmp_path), "--fail-on", "high"]
    assert main(["scan-path", str(vulnerable_repo), *args]) == EXIT_FINDINGS
    assert main(["scan-path", str(clean_repo), *args]) == EXIT_OK


def test_bad_path(tmp_path: Path) -> None:
    assert main(["scan-path", str(tmp_path / "nope"), "--offline"]) == EXIT_ERROR


def test_bad_format() -> None:
    with pytest.raises(SystemExit):
        main(["scan-path", ".", "-f", "pdf"])


def test_bad_severity() -> None:
    with pytest.raises(SystemExit):
        main(["scan-path", ".", "--fail-on", "urgent"])


def test_force_color(clean_repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str],
                     monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    monkeypatch.setenv("FORCE_COLOR", "1")
    main(["scan-path", str(clean_repo), "--offline", "-o", str(tmp_path)])
    assert "\033[32m" in capsys.readouterr().out
