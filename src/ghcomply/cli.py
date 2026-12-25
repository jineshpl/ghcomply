"""Command-line entry point: ``ghcomply scan``, ``ghcomply scan-path``, ``ghcomply controls``."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path
from typing import TextIO

from . import __version__
from . import baseline as baselines
from .controls import CONTROLS
from .github import API, GitHub, GitHubError
from .models import ScanReport, Severity
from .report import WRITERS, baseline_text, control_matrix, sorted_findings
from .scanner import Options, scan_github, scan_path

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2

_COLORS = {
    "critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m",
    "info": "\033[90m", "pass": "\033[32m", "fail": "\033[31m", "unknown": "\033[90m",
    "bold": "\033[1m", "dim": "\033[2m", "reset": "\033[0m",
}  # fmt: skip


def _use_color(stream: TextIO) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return bool(os.environ.get("FORCE_COLOR")) or stream.isatty()


def _formats(value: str) -> list[str]:
    out = [v.strip() for v in value.split(",") if v.strip()]
    bad = [v for v in out if v not in WRITERS]
    if bad:
        raise argparse.ArgumentTypeError(f"unknown format(s): {', '.join(bad)}")
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ghcomply",
        description="SOC 2-style compliance checks for GitHub repositories.",
    )
    p.add_argument("--version", action="version", version=f"ghcomply {__version__}")
    p.add_argument("-v", "--verbose", action="count", default=0, help="more logging (-vv: debug)")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "-f",
            "--format",
            type=_formats,
            default=["md", "html", "json"],
            help="comma-separated: md, html, json, sarif (default: md,html,json)",
        )
        sp.add_argument(
            "-o",
            "--output",
            type=Path,
            default=Path("ghcomply-report"),
            help="output directory (default: ./ghcomply-report)",
        )
        sp.add_argument(
            "--history",
            action="store_true",
            help="also scan every commit in git history for secrets",
        )
        sp.add_argument(
            "--offline",
            action="store_true",
            help="skip PyPI/npm/OSV lookups (no outdated or vulnerable deps)",
        )
        sp.add_argument("--no-osv", action="store_true", help="skip OSV.dev vulnerability lookup")
        sp.add_argument(
            "--fail-on",
            type=Severity.parse,
            default=None,
            metavar="SEVERITY",
            help="exit 1 if any finding is at or above this severity",
        )
        sp.add_argument(
            "--baseline",
            type=Path,
            metavar="FILE",
            help="compare with a saved baseline; --fail-on then looks at new findings only",
        )
        sp.add_argument(
            "--write-baseline",
            type=Path,
            metavar="FILE",
            help="accept everything this scan finds, save it to FILE and exit 0",
        )
        sp.add_argument("-q", "--quiet", action="store_true", help="no terminal summary")

    s = sub.add_parser("scan", help="scan a GitHub user, organization, or owner/repo")
    s.add_argument("target", help="user or org login, or owner/repo")
    common(s)
    s.add_argument("--include-forks", action="store_true")
    s.add_argument("--include-archived", action="store_true")
    s.add_argument("--workers", type=int, default=4, help="repositories scanned in parallel")
    s.add_argument(
        "--api-url",
        default=os.environ.get("GITHUB_API_URL", API),
        help="GitHub API base URL (for GitHub Enterprise Server)",
    )

    lp = sub.add_parser("scan-path", help="scan a local directory or git checkout")
    lp.add_argument("path", type=Path)
    common(lp)

    sub.add_parser("controls", help="list the controls and their SOC 2 mapping")
    return p  # fmt: skip


def print_summary(report: ScanReport, written: list[Path], out: TextIO) -> None:
    color = _use_color(out)

    def c(key: str, text: str) -> str:
        return f"{_COLORS[key]}{text}{_COLORS['reset']}" if color else text

    print(c("bold", f"\nghcomply {report.tool_version}  ·  {report.target}  ·  "
                    f"{len(report.repos)} repo(s)"), file=out)  # fmt: skip
    print(c("dim", "─" * 64), file=out)
    for row in control_matrix(report):
        key = "dim" if row.status == "n/a" else row.status
        status = c(key, f"{row.status.upper():<7}")
        crit = c("dim", ", ".join(row.control.criteria))
        print(f"  {status} {row.control.id}  {row.control.name:<32} {crit}", file=out)
    print(c("dim", "─" * 64), file=out)
    findings = sorted_findings(report)
    for f in findings[:15]:
        loc = f"{f.path}:{f.line}" if f.line else (f.path or "")
        tag = c(f.severity.label, f"[{f.severity.label}]".ljust(10))
        state = (
            c("bold" if f.baseline == "new" else "dim", f"{f.baseline:<6}") if f.baseline else ""
        )
        print(f"  {tag} {state}{f.repo}  {f.title}  {c('dim', loc)}", file=out)
        print(f"             {c('dim', f.detail)}", file=out)
    if len(findings) > 15:
        print(c("dim", f"  ... and {len(findings) - 15} more in the report"), file=out)
    counts = "  ".join(c(k, f"{k} {v}") for k, v in report.counts().items() if v)
    print(f"\n  Readiness score {c('bold', str(report.score))}/100   {counts or 'no findings'}",
          file=out)  # fmt: skip
    if baseline := baseline_text(report):
        print(f"  Compared with the baseline: {baseline}", file=out)
    for path in written:
        print(c("dim", f"  wrote {path}"), file=out)
    print(file=out)


def write_reports(report: ScanReport, formats: list[str], outdir: Path) -> list[Path]:
    outdir.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in formats:
        path = outdir / f"report.{fmt}"
        path.write_text(WRITERS[fmt](report), encoding="utf-8")
        written.append(path)
    return written


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    level = [logging.WARNING, logging.INFO, logging.DEBUG][min(args.verbose, 2)]
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")

    if args.command == "controls":
        for c in CONTROLS.values():
            print(f"{c.id:<7} {c.name:<34} {', '.join(c.criteria)}")
        return EXIT_OK

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    opts = Options(
        history=args.history,
        registry=not args.offline,
        osv=not (args.offline or args.no_osv),
        token=token,
    )
    try:
        # Read it before the scan, so a missing file fails right away.
        baseline = baselines.load(args.baseline) if args.baseline else None
        if args.command == "scan":
            opts.include_forks, opts.include_archived = args.include_forks, args.include_archived
            opts.workers = args.workers
            if not token:
                logging.warning("no GITHUB_TOKEN set: private repos and settings are invisible")
            report = scan_github(GitHub(token, args.api_url), args.target, opts)
        else:
            if not args.path.is_dir():
                print(f"ghcomply: {args.path} is not a directory", file=sys.stderr)
                return EXIT_ERROR
            report = scan_path(args.path, opts)
    except (GitHubError, baselines.BaselineError) as exc:
        print(f"ghcomply: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if baseline is not None:
        baselines.compare(report, baseline)
    written = write_reports(report, args.format, args.output)
    if args.write_baseline:
        baselines.save(baselines.build(report), args.write_baseline, __version__)
        written.append(args.write_baseline)
    if not args.quiet:
        print_summary(report, written, sys.stdout)
    if args.write_baseline:
        return EXIT_OK
    worst = report.gating()
    if args.fail_on is not None and worst is not None and worst >= args.fail_on:
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
