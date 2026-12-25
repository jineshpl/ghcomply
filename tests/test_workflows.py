from __future__ import annotations

from pathlib import Path

import pytest

from ghcomply import baseline as baselines
from ghcomply.models import Severity, Status
from ghcomply.scanner import Options, scan_path
from ghcomply.workflows import WorkflowError, check_workflow

SHA = "0123456789abcdef0123456789abcdef01234567"


def workflow(steps: str, on: str = "pull_request", permissions: str = "contents: read") -> str:
    body = "\n".join(f"      {line}" for line in steps.strip("\n").splitlines())
    return (
        f"on: {on}\npermissions:\n  {permissions}\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
        f"    steps:\n{body}\n"
    )


def rules(text: str, owner: str = "") -> list[tuple[str, str]]:
    return [(p.rule, p.severity.label) for p in check_workflow(text, owner)]


def test_a_hardened_workflow_is_clean() -> None:
    steps = f"""
- uses: actions/checkout@v4
- uses: someone/tool@{SHA} # v1.2.3
- uses: ./.github/actions/local
- env:
    TITLE: ${{{{ github.event.pull_request.title }}}}
  run: echo "$TITLE" ${{{{ github.sha }}}} ${{{{ github.event.number }}}}
"""
    assert rules(workflow(steps)) == []


@pytest.mark.parametrize(
    "value",
    [
        "github.event.issue.title",
        "github.event.pull_request.body",
        "github.event.comment.body",
        "github.event.review.body",
        "github.head_ref",
        "github.event.pull_request.head.ref",
        "github.event.head_commit.message",
        "github.event.commits[0].author.name",
        "github.event.commits.*.message",
        "github.event.workflow_run.head_branch",
        "github.event['issue']['title']",
        "format('{0}', github.event.issue.title)",
        "github.event.issue.title || 'none'",
    ],
)
def test_untrusted_text_in_a_script(value: str) -> None:
    text = workflow(f'- run: echo "${{{{ {value} }}}}"')
    assert rules(text) == [("script-injection", "medium")]
    text = workflow(f'- run: echo "${{{{ {value} }}}}"', on="[issues, push]")
    assert rules(text) == [("script-injection", "high")]


@pytest.mark.parametrize(
    "value",
    [
        "github.event.issue.number",
        "github.event.pull_request.head.sha",
        "github.event.pull_request.title_length",
        "contains(github.event.issue.title, 'bug')",
        "github.head_ref == 'main'",
        "steps.x.outputs.title",
        "secrets.TOKEN",
    ],
)
def test_values_nobody_outside_can_write(value: str) -> None:
    assert rules(workflow(f'- run: echo "${{{{ {value} }}}}"')) == []


def test_github_script_and_line_numbers() -> None:
    steps = """
- uses: actions/github-script@v7
  with:
    script: |
      const a = 1
      console.log(`${{ github.event.issue.title }}`)
- name: not a script
  uses: actions/github-script@v7
  with:
    note: ${{ github.event.issue.title }}
"""
    text = workflow(steps, on="issues")
    [problem] = check_workflow(text)
    assert problem.rule == "script-injection"
    assert "github.event.issue.title" in text.splitlines()[problem.line - 1]


@pytest.mark.parametrize("trigger", ["pull_request_target", "workflow_run"])
def test_privileged_checkout_of_pull_request_code(trigger: str) -> None:
    ref = {
        "pull_request_target": "${{ github.event.pull_request.head.sha }}",
        "workflow_run": "${{ github.event.workflow_run.head_sha }}",
    }[trigger]
    steps = f"- uses: actions/checkout@v4\n  with:\n    ref: {ref}"
    assert rules(workflow(steps, on=trigger)) == [("untrusted-checkout", "high")]
    assert rules(workflow(steps, on="pull_request")) == []
    assert rules(workflow("- uses: actions/checkout@v4", on=trigger)) == []
    command = workflow("- run: gh pr checkout ${{ github.event.number }}", on=trigger)
    assert rules(command) == [("untrusted-checkout", "high")]


def test_unpinned_actions() -> None:
    steps = """
- uses: someone/tool@v2
- uses: someone/tool@v2
- uses: other/tool/sub@main
- uses: actions/checkout@v4
- uses: github/codeql-action/init@v3
- uses: acme/internal@v1
- uses: docker://alpine:3
"""
    found = check_workflow(workflow(steps), owner="Acme")
    assert [(p.identity, p.severity) for p in found] == [
        ("someone/tool", Severity.LOW),
        ("other/tool/sub", Severity.MEDIUM),
    ]


def test_reusable_workflows_are_actions_too() -> None:
    text = (
        "on: push\npermissions: read-all\njobs:\n  call:\n"
        "    uses: someone/shared/.github/workflows/ci.yml@main\n"
    )
    assert rules(text) == [("unpinned-action", "medium")]


def test_token_permissions() -> None:
    job = "    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
    assert rules(f"on: push\njobs:\n  a:\n{job}") == [("default-token", "low")]
    assert rules(f"on: push\njobs:\n  a:\n    permissions: {{}}\n{job}") == []
    one_missing = f"on: push\njobs:\n  a:\n    permissions: {{}}\n{job}  b:\n{job}"
    assert rules(one_missing) == [("default-token", "low")]
    everything = f"on: push\npermissions: write-all\njobs:\n  a:\n{job}"
    assert rules(everything) == [("write-all-token", "medium")]


@pytest.mark.parametrize("text", ["", "[]", "on: push\n", "a: [", "on: push\njobs: []\n"])
def test_unreadable_workflows_raise(text: str) -> None:
    with pytest.raises(WorkflowError):
        check_workflow(text)


def test_control_status(clean_repo: Path) -> None:
    offline = Options(registry=False, osv=False)
    folder = clean_repo / ".github" / "workflows"
    assert scan_path(clean_repo, offline).repos[0].controls["CHG-04"].status == Status.PASS

    (folder / "broken.yml").write_text("a: [")
    control = scan_path(clean_repo, offline).repos[0].controls["CHG-04"]
    assert control.status == Status.UNKNOWN and "broken.yml" in control.note

    (folder / "bad.yml").write_text(workflow("- run: echo ${{ github.head_ref }}"))
    report = scan_path(clean_repo, offline)
    assert report.repos[0].controls["CHG-04"].status == Status.FAIL
    [finding] = report.findings
    assert (finding.check, finding.line) == ("actions.script-injection", 8)

    for path in folder.iterdir():
        path.unlink()
    (folder / "readme.txt").write_text("nothing here")
    assert "CHG-04" not in scan_path(clean_repo, offline).repos[0].controls


def test_a_second_action_is_new_to_a_baseline(clean_repo: Path) -> None:
    offline = Options(registry=False, osv=False)
    file = clean_repo / ".github" / "workflows" / "ci.yml"
    file.write_text(workflow("- uses: someone/tool@v1"))
    base = baselines.build(scan_path(clean_repo, offline))
    file.write_text(workflow("- run: make\n- uses: someone/tool@v2\n- uses: other/tool@v1"))
    report = scan_path(clean_repo, offline)
    baselines.compare(report, base)
    assert [(f.title.split()[0], f.baseline) for f in report.findings] == [
        ("someone/tool", "known"),
        ("other/tool", "new"),
    ]
