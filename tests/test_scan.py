import json
from pathlib import Path

import pytest

from dep_risk_scanner import ParseError, lookalike, scan
from dep_risk_scanner.checks import distance, popular
from dep_risk_scanner.cli import main

RISKY = Path(__file__).parent.parent / "examples/risky"


def rules(tmp_path, name, text):
    f = tmp_path / name
    f.write_text(text, encoding="utf-8")
    return [(x.package, x.rule) for x in scan(str(f))[0]]


def test_distance_counts_a_swap_as_one():
    assert distance("reqeusts", "requests") == 1
    assert distance("requests", "requests") == 0
    assert distance("abc", "abcdefg") > 2


@pytest.mark.parametrize("name,real", [
    ("reqeusts", "requests"), ("requets", "requests"), ("djnago", "django"),
    ("scikitlearn", "scikit-learn"), ("python-requests", "requests"), ("tenserflow", "tensorflow"),
])
def test_pypi_typos(name, real):
    assert lookalike(name, "pypi") == (real, "typosquat")


def test_only_a_version_number_differs():
    assert lookalike("beautifulsoup", "pypi") is None


@pytest.mark.parametrize("name", ["expres", "loadsh", "momnet", "cross-evn", "node-lodash"])
def test_npm_typos(name):
    assert lookalike(name, "npm")[1] == "typosquat"


def test_popular_names_never_flag_each_other():
    for eco in ("pypi", "npm"):
        assert [n for n in popular(eco) if lookalike(n, eco)] == []


@pytest.mark.parametrize("name", ["Flask_SQLAlchemy", "ruamel.yaml", "psycopg3", "mypackage", "@acme/react", "pyfiglet"])
def test_ordinary_names_pass(name):
    assert lookalike(name, "npm" if name[0] == "@" else "pypi") is None


def test_homoglyphs():
    assert lookalike("rеquests", "pypi") == ("requests", "homoglyph")  # Cyrillic e
    assert lookalike("co1orama", "pypi")[0] == "colorama"


def test_requirements_forms(tmp_path):
    found = rules(tmp_path, "requirements-dev.txt", """
requests==2.32.0 \\
    --hash=sha256:abc
flask[async]>=3 ; python_version > "3.8"
django  # latest
-r other.txt
rich @ https://example.com/rich.zip
-e git+https://github.com/a/tool@0123456789012345678901234567890123456789#egg=tool
""")
    assert found == [("django", "unpinned"), ("rich", "direct-url"), ("flask", "loose")]


def test_known_bad_needs_the_exact_version(tmp_path):
    assert ("ultralytics", "known-bad") in rules(tmp_path, "requirements.txt", "ultralytics==8.3.41")
    assert rules(tmp_path, "requirements.txt", "ultralytics==8.3.50") == []
    assert ("ctx", "known-bad") in rules(tmp_path, "requirements.txt", "ctx==0.2.2")


def test_pyproject_and_poetry(tmp_path):
    found = rules(tmp_path, "pyproject.toml", """
[project]
dependencies = ["reqeusts==2.0", "httpx~=0.27"]
[tool.poetry.dependencies]
python = "^3.10"
pandas = "*"
thing = { git = "https://github.com/a/thing" }
""")
    assert found == [("reqeusts", "typosquat"), ("pandas", "unpinned"), ("thing", "direct-url")]


def test_lockfile(tmp_path):
    lock = {"lockfileVersion": 3, "packages": {
        "": {"name": "x"},
        "node_modules/debug": {"version": "4.4.2", "resolved": "https://registry.npmjs.org/debug/-/debug-4.4.2.tgz", "integrity": "sha512-x"},
        "node_modules/esbuild": {"version": "0.25.0", "resolved": "https://registry.npmjs.org/e.tgz", "integrity": "sha512-x", "hasInstallScript": True},
        "node_modules/a/node_modules/left": {"version": "1.0.0", "resolved": "http://evil.example/l.tgz"},
    }}
    found = rules(tmp_path, "package-lock.json", json.dumps(lock))
    assert found == [("debug", "known-bad"), ("left", "insecure-url"), ("left", "odd-registry"), ("left", "no-integrity"), ("esbuild", "install-script")]


def test_folder_skips_node_modules(tmp_path):
    (tmp_path / "node_modules/x").mkdir(parents=True)
    (tmp_path / "node_modules/x/package.json").write_text("{}")
    (tmp_path / "package.json").write_text('{"dependencies": {"react": "^19.0.0"}}')
    findings, files, count = scan(str(tmp_path))
    assert (findings, len(files), count) == ([], 1, 1)


def test_bad_input(tmp_path):
    with pytest.raises(ParseError, match="invalid JSON"):
        rules(tmp_path, "package.json", "{oops")
    with pytest.raises(ParseError, match="not a supported"):
        rules(tmp_path, "notes.md", "")


def test_cli(capsys):
    assert main([str(RISKY)]) == 0
    assert main([str(RISKY), "--exit-code", "high"]) == 1
    capsys.readouterr()
    main([str(RISKY), "-f", "json", "--ignore", "flask"])
    data = json.loads(capsys.readouterr().out)
    assert data["dependencies"] == 12 and "flask" not in {f["package"] for f in data["findings"]}
    main([str(RISKY), "-f", "sarif"])
    assert json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert main(["/no/such/path"]) == 2
