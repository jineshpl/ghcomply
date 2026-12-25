"""Control catalog, mapped to the SOC 2 Trust Services Criteria (2017, rev. 2022).

The mapping is a reasonable engineering interpretation for source-code
repositories. It is not an audit opinion: a SOC 2 report covers people and
process too, and only a licensed CPA firm can issue one.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Control:
    id: str
    name: str
    description: str
    criteria: tuple[str, ...]  # SOC 2 TSC references


CONTROLS: dict[str, Control] = {
    c.id: c
    for c in (
        Control(
            "SEC-01",
            "No secrets in source code",
            "Credentials, API keys and private keys are not committed to the repository.",
            ("CC6.1", "CC6.7"),
        ),
        Control(
            "SEC-02",
            "Secret scanning enabled",
            "GitHub secret scanning and push protection are on, so new leaks are caught.",
            ("CC7.1", "CC6.8"),
        ),
        Control(
            "CHG-01",
            "Default branch is protected",
            "The default branch requires pull requests and cannot be force-pushed or deleted.",
            ("CC8.1", "CC6.1"),
        ),
        Control(
            "CHG-02",
            "Changes are peer reviewed",
            "At least one approving review is required before merging to the default branch.",
            ("CC8.1",),
        ),
        Control(
            "CHG-03",
            "Automated checks gate merges",
            "A CI workflow runs on pull requests and status checks are required to pass.",
            ("CC8.1", "CC7.1"),
        ),
        Control(
            "CHG-04",
            "CI workflows are hardened",
            "GitHub Actions workflows keep untrusted input and code away from the repository's "
            "token and secrets, limit that token, and pin third-party actions.",
            ("CC6.8", "CC8.1"),
        ),
        Control(
            "VUL-01",
            "Dependencies are current",
            "Declared dependencies are no more than one major version behind the latest release.",
            ("CC7.1", "CC9.2"),
        ),
        Control(
            "VUL-02",
            "Automated dependency updates",
            "Dependabot (or Renovate) is configured to open update pull requests.",
            ("CC7.1", "CC9.2"),
        ),
        Control(
            "GOV-01",
            "Security policy published",
            "A SECURITY.md tells reporters how to disclose vulnerabilities.",
            ("CC2.3",),
        ),
        Control(
            "GOV-02",
            "Code ownership defined",
            "A CODEOWNERS file assigns reviewers to every path.",
            ("CC1.3", "CC8.1"),
        ),
        Control(
            "GOV-03",
            "License declared",
            "A LICENSE file states the terms under which the code may be used.",
            ("CC2.3",),
        ),
    )
}


def get(control_id: str) -> Control:
    return CONTROLS[control_id]
