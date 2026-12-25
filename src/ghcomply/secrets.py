"""Secret detection: regex rules plus an entropy check for generic assignments.

Matched values are redacted before they leave this module, so a report can be
shared without spreading the leak further.
"""

from __future__ import annotations

import fnmatch
import hashlib
import math
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from .models import Severity

IGNORE_MARKER = "ghcomply:ignore"

# Files that are never worth scanning: binaries, lockfiles, vendored bundles.
SKIP_GLOBS = (
    "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico", "*.webp", "*.mp4", "*.mov", "*.pdf",
    "*.zip", "*.gz", "*.tgz", "*.jar", "*.woff", "*.woff2", "*.ttf", "*.otf", "*.eot",
    "*.min.js", "*.min.css", "*.map", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Cargo.lock", "go.sum", "*.svg",
    "node_modules/*", "*/node_modules/*", "vendor/*", ".git/*",
)  # fmt: skip

MAX_FILE_BYTES = 512 * 1024

PLACEHOLDER = re.compile(
    r"(?i)^(x+|\*+|\.+|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|%\([^)]*\)s|"
    r".*(example|changeme|change_me|placeholder|your[_-]?|dummy|sample|redacted|fake|test).*)$"
)


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    pattern: re.Pattern[str]
    severity: Severity
    group: int = 0  # regex group holding the secret itself


def _r(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


RULES: tuple[Rule, ...] = (
    Rule("aws-access-key", "AWS access key ID",
         _r(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), Severity.CRITICAL, 1),
    Rule("aws-secret-key", "AWS secret access key",
         _r(r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"]([A-Za-z0-9/+=]{40})['\"]"),
         Severity.CRITICAL, 1),
    Rule("github-token", "GitHub token",
         _r(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
         Severity.CRITICAL, 1),
    Rule("private-key", "Private key block",
         _r(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
         Severity.CRITICAL),
    Rule("stripe-secret-key", "Stripe secret key",
         _r(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,99})\b"), Severity.CRITICAL, 1),
    Rule("slack-token", "Slack token",
         _r(r"\b(xox[abpors]-[0-9A-Za-z-]{10,72})\b"), Severity.HIGH, 1),
    Rule("slack-webhook", "Slack incoming webhook",
         _r(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})"),
         Severity.HIGH, 1),
    Rule("google-api-key", "Google API key",
         _r(r"\b(AIza[0-9A-Za-z_-]{35})\b"), Severity.HIGH, 1),
    Rule("openai-api-key", "OpenAI API key",
         _r(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})\b"),
         Severity.CRITICAL, 1),
    Rule("anthropic-api-key", "Anthropic API key",
         _r(r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})\b"), Severity.CRITICAL, 1),
    Rule("sendgrid-api-key", "SendGrid API key",
         _r(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b"), Severity.HIGH, 1),
    Rule("twilio-api-key", "Twilio API key",
         _r(r"\b(SK[0-9a-fA-F]{32})\b"), Severity.HIGH, 1),
    Rule("db-connection-uri", "Database URI with embedded password",
         _r(r"\b((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|amqps?)://"
            r"[^\s:/@'\"]+:([^\s@'\"]{3,})@[^\s'\"]+)"), Severity.CRITICAL, 1),
    Rule("cloudinary-url", "Cloudinary URL with API secret",
         _r(r"\b(cloudinary://\d+:[A-Za-z0-9_-]{20,}@[A-Za-z0-9_-]+)"), Severity.HIGH, 1),
    Rule("heroku-api-key", "Heroku API key",
         _r(r"(?i)heroku.{0,30}?['\"\s=:]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b"),
         Severity.HIGH, 1),
    Rule("jwt", "JSON Web Token",
         _r(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
         Severity.MEDIUM, 1),
)  # fmt: skip

# key = "value" style assignments; reported only when the value looks random.
GENERIC_ASSIGNMENT = re.compile(
    r"""(?ix)
    (?P<key>[a-z0-9_.-]*(?:secret|passwd|password|pwd|token|api[_-]?key|apikey|access[_-]?key|auth[_-]?key|client[_-]?secret)[a-z0-9_.-]*)
    \s*["']?\s*(?:=|:|=>|:=)\s*
    ["'](?P<value>[^"'\s]{8,200})["']
    """
)
GENERIC_MIN_ENTROPY = 3.5


@dataclass(frozen=True)
class SecretMatch:
    rule: Rule
    path: str
    line: int
    redacted: str
    digest: str = field(default="", repr=False)  # tells two secrets apart; keep it in memory


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {ch: value.count(ch) for ch in set(value)}
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def redact(secret: str) -> str:
    """Keep just enough to recognise the credential type, hide the rest."""
    secret = secret.strip()
    if "://" in secret and "@" in secret:
        scheme, rest = secret.split("://", 1)
        creds, host = rest.rsplit("@", 1)
        user = creds.split(":", 1)[0]
        return f"{scheme}://{user}:****@{host}"
    keep = 4 if len(secret) >= 16 else 2
    return f"{secret[:keep]}{'*' * 8}({len(secret)} chars)"


GENERIC_RULE = Rule(
    "generic-secret", "High-entropy secret assignment", GENERIC_ASSIGNMENT, Severity.HIGH
)


def should_skip(path: str, extra_globs: Iterable[str] = ()) -> bool:
    name = path.rsplit("/", 1)[-1]
    for glob in (*SKIP_GLOBS, *extra_globs):
        if fnmatch.fnmatch(path, glob) or fnmatch.fnmatch(name, glob):
            return True
    return False


def _digest(value: str) -> str:
    return hashlib.sha256(value.strip().encode()).hexdigest()


def scan_text(path: str, text: str) -> Iterator[SecretMatch]:
    """Yield every secret in ``text``. ``path`` is only used for labelling."""
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if IGNORE_MARKER in line or len(line) > 4000:
            continue
        hit_spans: list[tuple[int, int]] = []
        for rule in RULES:
            for m in rule.pattern.finditer(line):
                value = m.group(rule.group)
                if rule.id == "db-connection-uri" and PLACEHOLDER.match(m.group(2)):
                    continue
                if rule.group and PLACEHOLDER.match(value):
                    continue
                hit_spans.append(m.span())
                # Every private key starts with the same header, so include the lines after it.
                body = [line[m.start() :], *lines[lineno : lineno + 3]]
                digest = _digest(value if rule.group else "\n".join(body))
                yield SecretMatch(rule, path, lineno, redact(value), digest)
        for m in GENERIC_ASSIGNMENT.finditer(line):
            if any(s <= m.start("value") < e for s, e in hit_spans):
                continue  # already reported by a specific rule
            value = m.group("value")
            if PLACEHOLDER.match(value) or shannon_entropy(value) < GENERIC_MIN_ENTROPY:
                continue
            if value.startswith(("process.env", "os.environ", "env(", "$")):
                continue
            yield SecretMatch(GENERIC_RULE, path, lineno, redact(value), _digest(value))
