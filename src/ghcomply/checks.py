"""The checks. Each one records findings and control outcomes on a RepoResult."""

from __future__ import annotations

import fnmatch
import logging
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from . import deps as deps_mod
from .github import GitHub
from .models import Finding, RepoResult, Severity, Status
from .secrets import scan_text, should_skip
from .sources import Source, git_history
from .workflows import WorkflowError, check_workflow

log = logging.getLogger(__name__)

IGNORE_FILE = ".ghcomplyignore"


def load_ignore(source: Source) -> list[str]:
    text = source.read(IGNORE_FILE) if IGNORE_FILE in source.files() else None
    if not text:
        return []
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]


# -- secrets -----------------------------------------------------------------


def check_secrets(result: RepoResult, source: Source, ignore: Iterable[str] = ()) -> None:
    ignore = list(ignore)
    for path in source.files():
        if should_skip(path, ignore):
            continue
        text = source.read(path)
        if text is None:
            continue
        for m in scan_text(path, text):
            result.add(
                Finding(
                    check=f"secrets.{m.rule.id}",
                    control="SEC-01",
                    severity=m.rule.severity,
                    title=f"{m.rule.name} committed",
                    detail=f"Found {m.redacted}",
                    repo=result.name,
                    path=path,
                    line=m.line,
                    remediation="Revoke and rotate the credential first, then remove it and "
                    "load it from a secret manager or environment variable.",
                    identity=(m.digest,),
                )
            )
    result.set_control("SEC-01", Status.PASS)


def _history_key(check: str, path: str | None, digest: str) -> tuple[str, str | None, str]:
    # History is read one added line at a time, so a private key is only its header there
    # and can't be told apart from another one in the same file.
    return (check, path, "" if check == "secrets.private-key" else digest)


def check_history(result: RepoResult, repo_dir: str | Path, ignore: Iterable[str] = ()) -> None:
    """Report secrets that were ever added in git history (deduplicated)."""
    ignore = list(ignore)
    seen = {_history_key(f.check, f.path, d) for f in result.findings for d in f.identity}
    for sha, path, line in git_history(repo_dir):
        if should_skip(path, ignore):
            continue
        for m in scan_text(path, line):
            key = _history_key(f"secrets.{m.rule.id}", path, m.digest)
            if key in seen:
                continue
            seen.add(key)
            result.add(
                Finding(
                    check=f"secrets.{m.rule.id}",
                    control="SEC-01",
                    severity=m.rule.severity,
                    title=f"{m.rule.name} in git history",
                    detail=f"Found {m.redacted} in commit {sha}",
                    repo=result.name,
                    path=path,
                    remediation="Deleting the file does not remove it from history. Rotate the "
                    "credential, then purge it with git filter-repo and force-push.",
                    identity=(m.digest,),
                )
            )
    result.set_control("SEC-01", Status.PASS)


# -- dependencies ------------------------------------------------------------


def check_dependencies(
    result: RepoResult,
    source: Source,
    registry: deps_mod.Registry | None,
    osv: deps_mod.Post | None = None,
) -> None:
    files = source.files()
    manifests = [p for p in files if deps_mod.is_manifest(p)]
    all_deps: list[deps_mod.Dependency] = []
    for path in manifests:
        text = source.read(path)
        if text:
            all_deps.extend(deps_mod.parse_manifest(path, text))

    if registry is not None and all_deps:
        for dep in all_deps:
            st = deps_mod.staleness(dep, registry)
            if st is None or st.majors_behind == 0:
                continue
            severity = Severity.MEDIUM if st.majors_behind >= 2 else Severity.LOW
            result.add(
                Finding(
                    check="deps.outdated",
                    control="VUL-01",
                    severity=severity,
                    title=f"{dep.name} is {st.majors_behind} major "
                    f"version{'s' if st.majors_behind > 1 else ''} behind",
                    detail=f"{dep.spec or 'unpinned'} declared, latest is {st.latest}",
                    repo=result.name,
                    path=dep.manifest,
                    remediation=f"Upgrade {dep.name} to {st.latest} and run the test suite.",
                    identity=(dep.name,),
                )
            )
        result.set_control("VUL-01", Status.PASS)
    elif not all_deps:
        result.set_control("VUL-01", Status.PASS, "no dependency manifests found")

    if osv is not None and all_deps:
        try:
            vulns = deps_mod.osv_lookup(all_deps, osv)
        except Exception as exc:
            log.warning("OSV lookup failed for %s: %s", result.name, exc)
            vulns = []
        for v in vulns:
            result.add(
                Finding(
                    check="deps.vulnerable",
                    control="VUL-01",
                    severity=Severity.HIGH,
                    title=f"{v.dep.name} {v.dep.exact} has known vulnerabilities",
                    detail=", ".join(v.ids[:5]) + (" and more" if len(v.ids) > 5 else ""),
                    repo=result.name,
                    path=v.dep.manifest,
                    remediation="Upgrade to a release that fixes the listed advisories.",
                    identity=tuple(f"{v.dep.name} {i}" for i in v.ids),
                )
            )

    automated = any(
        p in files
        for p in (".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json",
                  ".github/renovate.json", ".renovaterc", ".renovaterc.json")
    )  # fmt: skip
    if automated:
        result.set_control("VUL-02", Status.PASS)
    elif manifests:
        result.add(
            Finding(
                check="deps.no-automation",
                control="VUL-02",
                severity=Severity.LOW,
                title="No automated dependency updates",
                detail="No Dependabot or Renovate configuration found.",
                repo=result.name,
                remediation="Add .github/dependabot.yml for each package ecosystem.",
            )
        )
    else:
        result.set_control("VUL-02", Status.PASS, "no dependency manifests found")


# -- governance files --------------------------------------------------------


def _has(files: list[str], *globs: str) -> bool:
    lowered = [f.lower() for f in files]
    return any(fnmatch.fnmatch(f, g.lower()) for f in lowered for g in globs)


def check_governance(result: RepoResult, source: Source) -> None:
    files = source.files()
    rules = [
        ("GOV-01", "gov.security-policy",
         ("security.md", ".github/security.md", "docs/security.md"),
         Severity.LOW, "No SECURITY.md", "No private channel to report vulnerabilities.",
         "Add a SECURITY.md with a private disclosure contact."),
        ("GOV-02", "gov.codeowners", ("codeowners", ".github/codeowners", "docs/codeowners"),
         Severity.LOW, "No CODEOWNERS", "No one is automatically asked to review changes.",
         "Add .github/CODEOWNERS so reviews are routed."),
        ("GOV-03", "gov.license", ("license", "license.*", "licence", "licence.*", "copying"),
         Severity.INFO, "No LICENSE", "Usage terms for the code are undefined.",
         "Add a LICENSE file (MIT, Apache-2.0, ...)."),
    ]  # fmt: skip
    for control, check, globs, severity, title, detail, fix in rules:
        if _has(files, *globs):
            result.set_control(control, Status.PASS)
        else:
            result.add(Finding(check, control, severity, title, detail, result.name,
                               remediation=fix))  # fmt: skip

    if _has(files, ".github/workflows/*.yml", ".github/workflows/*.yaml", ".gitlab-ci.yml"):
        result.set_control("CHG-03", Status.PASS, "CI workflow present")
    else:
        result.add(
            Finding("ci.missing", "CHG-03", Severity.MEDIUM, "No CI workflow",
                    "No GitHub Actions workflow runs tests or linters on changes.", result.name,
                    remediation="Add a workflow under .github/workflows that runs on pull_request.")
        )  # fmt: skip


# -- workflows ---------------------------------------------------------------


def check_workflows(result: RepoResult, source: Source) -> None:
    owner = result.name.partition("/")[0] if "/" in result.name else ""
    unread = []
    paths = [
        p for p in source.files() if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", p) is not None
    ]
    for path in paths:
        text = source.read(path)
        try:
            problems = check_workflow(text or "", owner)
        except WorkflowError as exc:
            log.warning("%s: could not read %s: %s", result.name, path, exc)
            unread.append(path)
            continue
        for p in problems:
            result.add(
                Finding(
                    check=f"actions.{p.rule}",
                    control="CHG-04",
                    severity=p.severity,
                    title=p.title,
                    detail=p.detail,
                    repo=result.name,
                    path=path,
                    line=p.line,
                    remediation=p.fix,
                    identity=(p.identity,) if p.identity else (),
                )
            )
    if unread:
        result.set_control("CHG-04", Status.UNKNOWN, f"could not read {', '.join(unread)}")
    elif paths:
        result.set_control("CHG-04", Status.PASS)


# -- GitHub settings ---------------------------------------------------------


def _rules_summary(rules: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {"pr": False, "approvals": 0, "no_force": False, "checks": False}
    for rule in rules:
        kind = rule.get("type")
        params = rule.get("parameters") or {}
        if kind == "pull_request":
            out["pr"] = True
            count = params.get("required_approving_review_count", 0)
            out["approvals"] = max(out["approvals"], count)
        elif kind == "non_fast_forward":
            out["no_force"] = True
        elif kind == "required_status_checks":
            out["checks"] = True
    return out


def check_branch_protection(result: RepoResult, gh: GitHub, repo: dict[str, Any]) -> None:
    name, branch = result.name, result.default_branch
    if repo.get("archived"):
        for c in ("CHG-01", "CHG-02"):
            result.set_control(c, Status.PASS, "repository is archived (read-only)")
        return

    summary = {"pr": False, "approvals": 0, "no_force": False, "checks": False}
    status, rules = gh.get_optional(f"repos/{name}/rules/branches/{branch}")
    if status == 200 and isinstance(rules, list):
        summary = _rules_summary(rules)

    known = status == 200
    status, prot = gh.get_optional(f"repos/{name}/branches/{branch}/protection")
    if status == 200 and isinstance(prot, dict):
        known = True
        reviews = prot.get("required_pull_request_reviews")
        if reviews is not None:
            summary["pr"] = True
            summary["approvals"] = max(
                summary["approvals"], reviews.get("required_approving_review_count", 0)
            )
        if not (prot.get("allow_force_pushes") or {}).get("enabled", False):
            summary["no_force"] = True
        if prot.get("required_status_checks"):
            summary["checks"] = True
    elif status == 404:
        known = True  # 404 here means "not protected" when we can see the repo
    elif not summary["pr"]:
        # 403: private repo on a free plan, or the token lacks admin rights.
        msg = (prot or {}).get("message", "") if isinstance(prot, dict) else ""
        for c in ("CHG-01", "CHG-02"):
            result.set_control(c, Status.UNKNOWN, f"could not read protection ({status}) {msg}")
        return

    if not known:
        return
    if not summary["pr"]:
        result.add(
            Finding("github.branch-unprotected", "CHG-01", Severity.HIGH,
                    f"Default branch '{branch}' is not protected",
                    "Anyone with write access can push directly or force-push to it.", name,
                    remediation="Add a ruleset that requires pull requests and blocks "
                    "force pushes and deletion on the default branch.")
        )  # fmt: skip
    elif not summary["no_force"]:
        result.add(
            Finding("github.force-push", "CHG-01", Severity.MEDIUM,
                    f"Force pushes allowed on '{branch}'",
                    "History on the default branch can be rewritten.", name,
                    remediation="Block force pushes in the branch ruleset.")
        )  # fmt: skip
    else:
        result.set_control("CHG-01", Status.PASS)

    if summary["approvals"] >= 1:
        result.set_control("CHG-02", Status.PASS)
    else:
        result.add(
            Finding("github.no-review", "CHG-02", Severity.MEDIUM,
                    "No approving review required",
                    "Pull requests can be merged without a second person reviewing them.", name,
                    remediation="Require at least one approving review before merge.")
        )  # fmt: skip

    if summary["checks"]:
        result.set_control("CHG-03", Status.PASS)
    elif (chg := result.controls.get("CHG-03")) is None or chg.status != Status.FAIL:
        result.add(
            Finding("github.no-required-checks", "CHG-03", Severity.LOW,
                    "Status checks are not required",
                    "CI exists but a failing build does not block the merge.", name,
                    remediation="Mark the CI job as a required status check.")
        )  # fmt: skip


def check_secret_scanning(result: RepoResult, repo: dict[str, Any]) -> None:
    sa = repo.get("security_and_analysis")
    if not sa:
        result.set_control("SEC-02", Status.UNKNOWN, "needs admin access to read")
        return
    scanning = (sa.get("secret_scanning") or {}).get("status") == "enabled"
    push = (sa.get("secret_scanning_push_protection") or {}).get("status") == "enabled"
    if scanning and push:
        result.set_control("SEC-02", Status.PASS)
        return
    missing = [n for n, on in (("secret scanning", scanning), ("push protection", push)) if not on]
    result.add(
        Finding("github.secret-scanning", "SEC-02", Severity.MEDIUM,
                f"{' and '.join(missing).capitalize()} disabled",
                "New leaks will not be blocked or alerted on.", result.name,
                remediation="Settings > Code security: enable secret scanning and push protection.",
                identity=tuple(missing))
    )  # fmt: skip
