from __future__ import annotations

from typing import Any

from packaging.version import Version

from ghcomply.deps import Dependency, Registry, osv_lookup, parse_manifest, staleness

from .conftest import FakeRegistry


def test_parse_requirements() -> None:
    text = "# comment\nDjango==2.2.0\nrequests[socks]>=2.31 ; python_version>'3'\n-e .\ngit+https://x\n"
    deps = parse_manifest("requirements.txt", text)
    assert [(d.name, d.spec) for d in deps] == [("django", "==2.2.0"), ("requests", ">=2.31")]


def test_parse_pyproject() -> None:
    text = (
        '[project]\ndependencies = ["flask>=1.0"]\n'
        '[project.optional-dependencies]\ndev = ["pytest"]\n'
    )
    deps = parse_manifest("svc/pyproject.toml", text)
    assert [(d.name, d.spec, d.manifest) for d in deps] == [
        ("flask", ">=1.0", "svc/pyproject.toml"),
        ("pytest", "", "svc/pyproject.toml"),
    ]


def test_parse_package_json() -> None:
    text = '{"dependencies": {"express": "^4.17.1"}, "devDependencies": {"jest": "29.0.0"}}'
    deps = parse_manifest("package.json", text)
    assert {(d.name, d.ecosystem) for d in deps} == {("express", "npm"), ("jest", "npm")}


def test_bad_manifest_is_ignored() -> None:
    assert parse_manifest("package.json", "{not json") == []
    assert parse_manifest("pyproject.toml", "[[[") == []


def test_floor_and_exact() -> None:
    assert Dependency("a", "^4.17.1", "npm", "p").floor == Version("4.17.1")
    assert Dependency("a", "latest", "npm", "p").floor is None
    assert Dependency("a", "==2.0.1", "PyPI", "r").exact == "2.0.1"
    assert Dependency("a", ">=2.0", "PyPI", "r").exact is None
    assert Dependency("a", "1.2.3", "npm", "p").exact == "1.2.3"


def test_staleness_majors() -> None:
    reg = Registry(fetch=FakeRegistry())
    st = staleness(Dependency("django", "==2.2.0", "PyPI", "r"), reg)
    assert st is not None and st.majors_behind == 3 and st.latest == Version("5.1.4")
    st = staleness(Dependency("requests", ">=2.31", "PyPI", "r"), reg)
    assert st is not None and st.majors_behind == 0
    assert staleness(Dependency("nope", "1.0", "PyPI", "r"), reg) is None


def test_registry_caches() -> None:
    calls: list[str] = []

    def fetch(url: str) -> Any:
        calls.append(url)
        return {"info": {"version": "1.0.0"}}

    reg = Registry(fetch=fetch)
    reg.latest("PyPI", "x")
    reg.latest("PyPI", "x")
    assert len(calls) == 1


def test_osv_lookup_batches_only_pinned() -> None:
    seen: dict[str, Any] = {}

    def post(url: str, body: dict[str, Any]) -> Any:
        seen["body"] = body
        return {"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "PYSEC-2"}]}]}

    deps = [Dependency("django", "==2.2.0", "PyPI", "r"), Dependency("x", ">=1", "PyPI", "r")]
    vulns = osv_lookup(deps, post)
    assert len(seen["body"]["queries"]) == 1
    assert vulns[0].ids == ("GHSA-1", "PYSEC-2")
    assert osv_lookup([Dependency("x", ">=1", "PyPI", "r")], post) == []
