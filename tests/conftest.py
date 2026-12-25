"""Shared fixtures.

Fake credentials are assembled at runtime so that no credential-shaped string is
committed to this repository (GitHub push protection would rightly block it).
"""

from __future__ import annotations

import random
import string
from pathlib import Path
from typing import ClassVar

import pytest

_rng = random.Random(1234)


def rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(_rng.choice(alphabet) for _ in range(n))


def fake_secrets() -> dict[str, str]:
    upper = string.ascii_uppercase + string.digits
    return {
        "aws-access-key": "AK" + "IA" + rand(16, upper),
        "github-token": "gh" + "p_" + rand(36),
        "stripe-secret-key": "sk" + "_live_" + rand(24),
        "slack-token": "xo" + "xb-" + rand(12, string.digits) + "-" + rand(24),
        "google-api-key": "AI" + "za" + rand(35),
        "sendgrid-api-key": "S" + "G." + rand(22) + "." + rand(43),
        "db-connection-uri": "mongodb" + "+srv://admin:" + rand(14) + "@cluster0.mongodb.net/app",
        "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----",
    }


@pytest.fixture
def secrets_map() -> dict[str, str]:
    return fake_secrets()


@pytest.fixture
def vulnerable_repo(tmp_path: Path) -> Path:
    """A small app with a leaked key, an old dependency and no governance files."""
    s = fake_secrets()
    root = tmp_path / "acme-api"
    (root / "src").mkdir(parents=True)
    (root / "src" / "settings.py").write_text(
        f'DATABASE_URL = "{s["db-connection-uri"]}"\nDEBUG = False\n'
    )
    (root / "src" / "billing.js").write_text(
        f'const stripe = require("stripe")("{s["stripe-secret-key"]}");\n'
    )
    (root / "requirements.txt").write_text("django==2.2.0\nrequests>=2.31\n")
    (root / "package.json").write_text('{"dependencies": {"express": "^3.0.0"}}')
    (root / "logo.png").write_bytes(b"\x89PNG" + s["aws-access-key"].encode())
    return root


@pytest.fixture
def clean_repo(tmp_path: Path) -> Path:
    root = tmp_path / "tidy"
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "ci.yml").write_text(
        "on: [pull_request]\npermissions: {contents: read}\n"
        "jobs: {test: {runs-on: ubuntu-latest, steps: [{run: make test}]}}\n"
    )
    (root / ".github" / "dependabot.yml").write_text("version: 2\n")
    (root / ".github" / "CODEOWNERS").write_text("* @someone\n")
    (root / "SECURITY.md").write_text("Email security@example.com\n")
    (root / "LICENSE").write_text("MIT\n")
    (root / "app.py").write_text('import os\nTOKEN = os.environ["TOKEN"]\n')
    (root / "requirements.txt").write_text("requests==2.32.0\n")
    return root


class FakeRegistry:
    """Stands in for PyPI/npm in tests."""

    LATEST: ClassVar[dict[str, str]] = {
        "django": "5.1.4",
        "requests": "2.32.3",
        "express": "5.0.1",
        "flask": "3.1.0",
    }

    def __call__(self, url: str) -> dict[str, object]:
        name = url.rstrip("/").split("/")[-2] if "pypi.org" in url else url.split("/")[-2]
        if name not in self.LATEST:
            raise KeyError(name)
        version = self.LATEST[name]
        return {"info": {"version": version}} if "pypi.org" in url else {"version": version}
