# Changelog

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
