# Changelog

## Unreleased

- Baselines: `--write-baseline` accepts today's findings and `--baseline` makes `--fail-on` look
  at new ones only. Also available as the `baseline` input of the GitHub Action.
- New control CHG-04: GitHub Actions workflows are checked for script injection, privileged
  checkout of pull request code, unset or `write-all` token permissions and unpinned third-party
  actions. Repositories that passed every control before may not now. Adds PyYAML.
- Fixed: with `--history`, two different secrets of the same type leaked in one file were
  reported as one.

## 0.1.0 (2026-12-20)

- Secret detection: 16 provider rules plus entropy-checked generic assignments, with redaction.
- Optional full git-history secret scan (`--history`).
- Branch protection checks covering both classic protection and repository rulesets.
- Secret scanning and push protection status.
- Stale dependency detection for requirements.txt, pyproject.toml and package.json
  via PyPI and npm, plus OSV.dev vulnerability lookup for pinned versions.
- Governance files: SECURITY.md, CODEOWNERS, LICENSE, CI, Dependabot/Renovate.
- Reports in Markdown, HTML, JSON and SARIF, with a SOC 2 Trust Services Criteria control matrix.
- CLI, Docker image and a composite GitHub Action.
