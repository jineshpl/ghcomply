from __future__ import annotations

import pytest

from ghcomply.secrets import redact, scan_text, shannon_entropy, should_skip


def test_every_rule_fires(secrets_map: dict[str, str]) -> None:
    for rule_id, secret in secrets_map.items():
        hits = list(scan_text("f.py", f'value = "{secret}"'))
        assert rule_id in {h.rule.id for h in hits}, rule_id


def test_redaction_never_leaks_the_secret(secrets_map: dict[str, str]) -> None:
    for secret in secrets_map.values():
        for hit in scan_text("f.py", f'x = "{secret}"'):
            assert secret not in hit.redacted
            if len(secret) > 20:
                assert secret[6:] not in hit.redacted


def test_redact_uri_keeps_host_hides_password() -> None:
    assert (
        redact("postgres://app:s3cretpass@db.internal:5432/x")
        == "postgres://app:****@db.internal:5432/x"
    )


def test_redact_short_value() -> None:
    assert redact("abcdefgh") == "ab********(8 chars)"


@pytest.mark.parametrize(
    "line",
    [
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',  # AWS's documented example key
        'password = "changeme"',
        'api_key = "${API_KEY}"',
        'token = "<your-token-here>"',
        "DATABASE_URL = 'postgres://user:password_placeholder@localhost/db'",
        'secret = "aaaaaaaaaaaaaaaa"',  # low entropy
        'client_secret: "process.env.CLIENT_SECRET_VALUE"',
    ],
)
def test_placeholders_and_low_entropy_are_ignored(line: str) -> None:
    assert list(scan_text("f.py", line)) == []


def test_generic_high_entropy_assignment() -> None:
    hits = list(scan_text("config.yml", 'client_secret: "Zx81Kq0pLm2Vb7Nc4Rt9"'))
    assert [h.rule.id for h in hits] == ["generic-secret"]
    assert hits[0].line == 1


def test_specific_rule_suppresses_generic_duplicate(secrets_map: dict[str, str]) -> None:
    hits = list(scan_text("a.py", f'api_key = "{secrets_map["google-api-key"]}"'))
    assert [h.rule.id for h in hits] == ["google-api-key"]


def test_inline_ignore_marker(secrets_map: dict[str, str]) -> None:
    line = f'k = "{secrets_map["github-token"]}"  # ghcomply:ignore'
    assert list(scan_text("a.py", line)) == []


def test_line_numbers(secrets_map: dict[str, str]) -> None:
    text = "a = 1\n\nkey = '" + secrets_map["aws-access-key"] + "'\n"
    assert [h.line for h in scan_text("a.py", text)] == [3]


def test_should_skip() -> None:
    assert should_skip("web/node_modules/x/index.js")
    assert should_skip("assets/logo.PNG".lower())
    assert should_skip("package-lock.json")
    assert should_skip("fixtures/data.txt", ["fixtures/*"])
    assert not should_skip("src/app.py")


def test_entropy() -> None:
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2
