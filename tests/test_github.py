from __future__ import annotations

import base64
from typing import Any

import pytest
import responses

from ghcomply import checks, scanner
from ghcomply.github import API, GitHub, GitHubError
from ghcomply.models import RepoResult, Status
from ghcomply.scanner import Options, scan_github

from .conftest import fake_secrets


def gh() -> GitHub:
    return GitHub("t0ken", sleep=lambda s: None)


def repo_json(name: str = "acme/api", **extra: Any) -> dict[str, Any]:
    return {
        "full_name": name, "default_branch": "main", "private": False, "archived": False,
        "fork": False, "html_url": f"https://github.com/{name}", **extra,
    }  # fmt: skip


@responses.activate
def test_pagination_and_auth_header() -> None:
    responses.get(f"{API}/orgs/acme/repos", json=[{"n": 1}],
                  headers={"Link": f'<{API}/orgs/acme/repos?page=2>; rel="next"'})  # fmt: skip
    responses.get(f"{API}/orgs/acme/repos?page=2", json=[{"n": 2}])
    assert [r["n"] for r in gh().paginate("orgs/acme/repos")] == [1, 2]
    assert responses.calls[0].request.headers["Authorization"] == "Bearer t0ken"


@responses.activate
def test_rate_limit_retry() -> None:
    responses.get(f"{API}/users/x", status=403, headers={"X-RateLimit-Remaining": "0",
                  "Retry-After": "1"}, json={"message": "rate limited"})  # fmt: skip
    responses.get(f"{API}/users/x", json={"login": "x"})
    assert gh().get("users/x") == {"login": "x"}


@responses.activate
def test_error_raises() -> None:
    responses.get(f"{API}/users/ghost", status=404, json={"message": "Not Found"})
    with pytest.raises(GitHubError) as err:
        gh().get("users/ghost")
    assert err.value.status == 404


@responses.activate
def test_list_repos_for_self_uses_user_endpoint() -> None:
    responses.get(f"{API}/users/me", json={"type": "User"})
    responses.get(f"{API}/user", json={"login": "me"})
    responses.get(f"{API}/user/repos", json=[repo_json("me/b"), repo_json("me/a"),
                                             repo_json("me/fork", fork=True)])  # fmt: skip
    assert [r["full_name"] for r in gh().list_repos("me")] == ["me/a", "me/b"]


@responses.activate
def test_list_repos_for_org() -> None:
    responses.get(f"{API}/users/acme", json={"type": "Organization"})
    responses.get(f"{API}/orgs/acme/repos", json=[repo_json()])
    assert len(gh().list_repos("acme")) == 1


def _protection(status: int, body: Any, rules: Any = None, rules_status: int = 200) -> None:
    responses.get(f"{API}/repos/acme/api/rules/branches/main", json=rules or [],
                  status=rules_status)  # fmt: skip
    responses.get(f"{API}/repos/acme/api/branches/main/protection", json=body, status=status)


def _result() -> RepoResult:
    return RepoResult("acme/api", "main", False)


@responses.activate
def test_unprotected_branch() -> None:
    _protection(404, {"message": "Branch not protected"})
    r = _result()
    checks.check_branch_protection(r, gh(), repo_json())
    assert {f.check for f in r.findings} == {
        "github.branch-unprotected", "github.no-review", "github.no-required-checks"}  # fmt: skip
    assert r.controls["CHG-01"].status == Status.FAIL


@responses.activate
def test_classic_protection_passes() -> None:
    _protection(200, {
        "required_pull_request_reviews": {"required_approving_review_count": 1},
        "allow_force_pushes": {"enabled": False},
        "required_status_checks": {"contexts": ["ci"]},
    })  # fmt: skip
    r = _result()
    checks.check_branch_protection(r, gh(), repo_json())
    assert r.findings == []
    assert {r.controls[c].status for c in ("CHG-01", "CHG-02", "CHG-03")} == {Status.PASS}


@responses.activate
def test_ruleset_protection_counts() -> None:
    rules = [
        {"type": "pull_request", "parameters": {"required_approving_review_count": 0}},
        {"type": "non_fast_forward"},
    ]
    _protection(404, {"message": "Branch not protected"}, rules)
    r = _result()
    checks.check_branch_protection(r, gh(), repo_json())
    assert r.controls["CHG-01"].status == Status.PASS
    assert r.controls["CHG-02"].status == Status.FAIL


@responses.activate
def test_force_push_allowed() -> None:
    _protection(200, {"required_pull_request_reviews": {"required_approving_review_count": 2},
                      "allow_force_pushes": {"enabled": True}})  # fmt: skip
    r = _result()
    checks.check_branch_protection(r, gh(), repo_json())
    assert "github.force-push" in {f.check for f in r.findings}


@responses.activate
def test_protection_unreadable_is_unknown() -> None:
    _protection(403, {"message": "Upgrade to GitHub Pro"}, rules_status=403)
    r = _result()
    checks.check_branch_protection(r, gh(), repo_json(private=True))
    assert r.findings == []
    assert r.controls["CHG-01"].status == Status.UNKNOWN


def test_archived_repo_skips_protection() -> None:
    r = _result()
    checks.check_branch_protection(r, gh(), repo_json(archived=True))
    assert r.controls["CHG-01"].status == Status.PASS


@pytest.mark.parametrize(
    ("sa", "status", "finding"),
    [
        (None, Status.UNKNOWN, None),
        ({"secret_scanning": {"status": "enabled"},
          "secret_scanning_push_protection": {"status": "enabled"}}, Status.PASS, None),
        ({"secret_scanning": {"status": "enabled"},
          "secret_scanning_push_protection": {"status": "disabled"}}, Status.FAIL,
         "Push protection disabled"),
    ],
)  # fmt: skip
def test_secret_scanning(sa: Any, status: Status, finding: str | None) -> None:
    r = _result()
    checks.check_secret_scanning(r, repo_json(security_and_analysis=sa))
    assert r.controls["SEC-02"].status == status
    assert [f.title for f in r.findings] == ([finding] if finding else [])


@responses.activate
def test_full_github_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    token = fake_secrets()["github-token"]
    responses.get(f"{API}/repos/acme/api", json=repo_json())
    responses.get(f"{API}/repos/acme/api/git/trees/main", json={"tree": [
        {"path": "deploy.sh", "type": "blob", "size": 40},
        {"path": "LICENSE", "type": "blob", "size": 10},
        {"path": "big.bin.txt", "type": "blob", "size": 10_000_000},
        {"path": "docs", "type": "tree"},
    ]})  # fmt: skip
    responses.get(f"{API}/repos/acme/api/contents/deploy.sh", body=f"TOKEN={token}\n")
    responses.get(f"{API}/repos/acme/api/contents/LICENSE", body="MIT")
    _protection(404, {"message": "Branch not protected"})

    report = scan_github(gh(), "acme/api", Options(registry=False, osv=False))
    [repo] = report.repos
    assert "secrets.github-token" in {f.check for f in repo.findings}
    assert repo.controls["GOV-03"].status == Status.PASS
    assert not any("big.bin.txt" in c.request.url for c in responses.calls)
    assert token not in "".join(f.detail for f in repo.findings)


@responses.activate
def test_empty_repository() -> None:
    responses.get(f"{API}/repos/acme/api/git/trees/main", status=409, json={"message": "empty"})
    assert gh().tree("acme/api", "main") == []


def test_clone_puts_token_in_env_not_argv(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    seen: dict[str, Any] = {}

    class Done:
        returncode = 0
        stderr = ""

    def fake_run(cmd: list[str], **kw: Any) -> Done:
        seen["cmd"], seen["env"] = cmd, kw["env"]
        return Done()

    monkeypatch.setattr(scanner.subprocess, "run", fake_run)
    from ghcomply.sources import clone

    assert clone("acme/api", tmp_path / "r", "s3cr3t")
    assert not any("s3cr3t" in part for part in seen["cmd"])
    header = seen["env"]["GIT_CONFIG_VALUE_0"]
    assert base64.b64decode(header.split()[-1]).decode() == "x-access-token:s3cr3t"
