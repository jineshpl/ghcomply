"""Reads GitHub Actions workflows and finds the ways they are commonly attacked.

A workflow runs with a token for the repository and often with secrets, so a mistake in one
is a way in. The rules follow GitHub's "Secure use" guide for Actions. They need no network.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

import yaml

from .models import Severity

# Text anyone can set by opening an issue or a pull request. Pasted into a script it runs.
_UNTRUSTED = re.compile(
    r"\bgithub\.(?:head_ref|event\."
    r"(?:(?:issue|discussion|pull_request)\.(?:title|body)"
    r"|(?:comment|review|review_comment)\.body"
    r"|pull_request\.head\.(?:ref|label|repo\.default_branch)"
    r"|(?:workflow_run\.)?head_commit\.(?:message|author\.(?:name|email))"
    r"|workflow_run\.(?:head_branch|display_title)"
    r"|commits[^ ]*\.(?:message|author\.(?:name|email))"
    r"|pages[^ ]*\.page_name))(?![\w-])"
)
_EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_BRACKETS = re.compile(r"\[\s*'([\w-]+)'\s*\]")
# These give true or false, whatever the text says.
_BOOLEAN_CALL = re.compile(r"\b(?:contains|startsWith|endsWith)\([^()]*\)", re.IGNORECASE)

# Started by outsiders, but run with the repository's own token and secrets.
_PRIVILEGED = frozenset(
    {"pull_request_target", "workflow_run", "issues", "issue_comment", "discussion",
     "discussion_comment"}
)  # fmt: skip
_CHECKS_OUT_PR = re.compile(
    r"github\.event\.pull_request\.head\b|github\.head_ref\b|refs/pull/|"
    r"github\.event\.workflow_run\.(?:head_sha|head_branch|head_commit|head_repository)\b"
)
_PR_CHECKOUT_COMMAND = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+fetch\b[^\n]*\bpull/")

_SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_VERSION_TAG = re.compile(r"v?\d+(?:\.\d+)*(?:[-.+]\w+)*")
# Published by GitHub, which also runs the workflow.
_GITHUB_OWNERS = frozenset({"actions", "github"})


@dataclass(frozen=True)
class Problem:
    rule: str
    severity: Severity
    title: str
    detail: str
    fix: str
    line: int
    identity: str = ""


class WorkflowError(ValueError):
    """The file isn't a workflow this module can read."""


Node = yaml.nodes.Node


def _mapping(node: Node | None) -> dict[str, Node]:
    if not isinstance(node, yaml.MappingNode):
        return {}
    return {k.value: v for k, v in node.value if isinstance(k, yaml.ScalarNode)}


def _items(node: Node | None) -> list[Node]:
    return list(node.value) if isinstance(node, yaml.SequenceNode) else []


def _text(node: Node | None) -> str:
    return node.value if isinstance(node, yaml.ScalarNode) else ""


def _line(node: Node) -> int:
    return int(node.start_mark.line) + 1


def _line_of(node: Node, offset: int) -> int:
    """The line of a position inside a block of text (``run: |``)."""
    first = _line(node) + (1 if getattr(node, "style", None) in ("|", ">") else 0)
    return first + _text(node).count("\n", 0, offset)


def _triggers(root: dict[str, Node]) -> set[str]:
    node = root.get("on")
    if isinstance(node, yaml.ScalarNode):
        return {node.value}
    return set(_mapping(node)) | {_text(n) for n in _items(node)}


def _injections(node: Node | None) -> Iterator[tuple[str, int]]:
    """Untrusted values pasted into a script, with the line each is on."""
    if node is None:
        return
    for m in _EXPRESSION.finditer(_text(node)):
        expression = _BOOLEAN_CALL.sub("", _BRACKETS.sub(r".\1", m.group(1)))
        if re.search(r"[!=]=", expression) and not re.search(r"&&|\|\|", expression):
            continue
        found = _UNTRUSTED.search(expression)
        if found:
            yield found.group(0), _line_of(node, m.start())


def check_workflow(text: str, owner: str = "") -> list[Problem]:
    """Every problem in one workflow file. ``owner`` is who the repository belongs to."""
    try:
        root = _mapping(yaml.compose(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError as exc:
        raise WorkflowError(str(exc).split("\n", 1)[0]) from exc
    jobs = _mapping(root.get("jobs"))
    if not jobs:
        raise WorkflowError("no jobs")
    triggers = _triggers(root)
    privileged = sorted(triggers & _PRIVILEGED)
    problems = list(_permissions(root, jobs))
    seen_actions: set[str] = set()

    for job_node in jobs.values():
        job = _mapping(job_node)
        uses = [job["uses"]] if "uses" in job else []
        for step_node in _items(job.get("steps")):
            step = _mapping(step_node)
            if "uses" in step:
                uses.append(step["uses"])
            inputs = _mapping(step.get("with"))
            is_script = _text(step.get("uses")).startswith("actions/github-script@")
            script = inputs.get("script") if is_script else step.get("run")
            for value, line in _injections(script):
                problems.append(_injection(value, line, privileged))
            if {"pull_request_target", "workflow_run"} & triggers:
                problems.extend(_untrusted_checkout(step, inputs, privileged))
        for node in uses:
            name = _text(node).partition("@")[0]
            if name not in seen_actions:
                seen_actions.add(name)
                problems.extend(_unpinned(node, owner))
    return sorted(problems, key=lambda p: p.line)


def _injection(value: str, line: int, privileged: list[str]) -> Problem:
    reach = (
        f"The workflow runs on {privileged[0]}, with this repository's token and secrets."
        if privileged
        else "Whoever sets it can run commands in the job."
    )
    return Problem(
        "script-injection",
        Severity.HIGH if privileged else Severity.MEDIUM,
        "Untrusted text is pasted into a script",
        f"{value} goes straight into a shell or script step. {reach}",
        "Pass the value through env: and use the variable, quoted, in the script.",
        line,
        value,
    )


def _untrusted_checkout(
    step: dict[str, Node], inputs: dict[str, Node], privileged: list[str]
) -> Iterator[Problem]:
    node = None
    if _text(step.get("uses")).startswith("actions/checkout@"):
        for key in ("ref", "repository"):
            if key in inputs and _CHECKS_OUT_PR.search(_BRACKETS.sub(r".\1", _text(inputs[key]))):
                node = inputs[key]
                break
    elif "run" in step and _PR_CHECKOUT_COMMAND.search(_text(step["run"])):
        node = step["run"]
    if node is not None:
        yield Problem(
            "untrusted-checkout",
            Severity.HIGH,
            "A privileged workflow checks out pull request code",
            f"It runs on {' and '.join(privileged)}, so code from a fork can reach this "
            "repository's token and secrets if anything in it is run.",
            "Build and test pull requests on pull_request. Keep the privileged workflow to steps "
            "that never run the checked-out code.",
            _line(node),
        )


def _unpinned(node: Node, owner: str) -> Iterator[Problem]:
    action, _, ref = _text(node).partition("@")
    publisher = action.split("/", 1)[0].lower()
    if action.startswith(("./", "docker://")) or not ref or _SHA.fullmatch(ref):
        return
    if publisher in _GITHUB_OWNERS or publisher == owner.lower():
        return
    is_tag = _VERSION_TAG.fullmatch(ref) is not None
    yield Problem(
        "unpinned-action",
        Severity.LOW if is_tag else Severity.MEDIUM,
        f"{action} is not pinned to a commit",
        f"@{ref} is a {'tag' if is_tag else 'branch'} its publisher, or anyone who gets into "
        "their account, can point at other code.",
        "Pin it to a full commit SHA with the version in a comment. Dependabot keeps both current.",
        _line(node),
        action,
    )


def _permissions(root: dict[str, Node], jobs: dict[str, Node]) -> Iterator[Problem]:
    fix = "Add permissions: with contents: read at the top, and more only on the job that needs it."
    own = [_mapping(j).get("permissions") for j in jobs.values()]
    for node in (root.get("permissions"), *own):
        if _text(node) == "write-all" and node is not None:
            yield Problem(
                "write-all-token",
                Severity.MEDIUM,
                "The workflow token can write everything",
                "permissions: write-all gives every step full write access.",
                fix,
                _line(node),
            )
    if "permissions" not in root and any(p is None for p in own):
        yield Problem(
            "default-token",
            Severity.LOW,
            "Token permissions are not set",
            "The workflow gets the repository's default, which on older repositories can write.",
            fix,
            1,
        )
