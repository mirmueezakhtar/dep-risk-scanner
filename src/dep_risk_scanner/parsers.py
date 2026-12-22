"""Read dependency files into a flat list of Dependency objects."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


class ParseError(Exception):
    pass


@dataclass
class Dependency:
    name: str
    spec: str            # version part as written, "" when missing
    ecosystem: str       # "pypi" or "npm"
    file: str
    line: int = 1
    url: str = ""        # set for git/url/path style dependencies
    locked: str = ""     # exact version from a lockfile
    install_script: bool = False
    integrity: bool = True
    direct: bool = True


@dataclass
class IndexOption:
    """--index-url / --extra-index-url / --trusted-host lines in requirements files."""
    kind: str
    value: str
    file: str
    line: int


REQ = re.compile(r"^([A-Za-z0-9][\w.\-]*|[^\x00-\x7f\s\[=<>!~;@]+[\w.\-]*|[A-Za-z0-9][^\s\[=<>!~;@]*)\s*(\[[^\]]*\])?\s*(.*)$")
URL_REQ = re.compile(r"^(?:-e\s+|--editable[= ]\s*)?((?:git\+|hg\+|svn\+|bzr\+)?(?:https?|ssh|git|file)://\S+)")
EGG = re.compile(r"[#&]egg=([\w.\-]+)")
SKIP_DIRS = {"node_modules", ".venv", "venv", ".git", "site-packages", "dist", "build", ".tox"}


def _line_of(text: str, needle: str) -> int:
    pos = text.find(needle)
    return text.count("\n", 0, pos) + 1 if pos >= 0 else 1


def parse_req_line(row: str, file: str, line: int) -> Dependency | None:
    row = re.sub(r"(^|\s)#.*$", "", row).strip()
    if not row:
        return None
    m = URL_REQ.match(row)
    if m:
        egg = EGG.search(row)
        url = m.group(1)
        name = egg.group(1) if egg else re.sub(r"(\.git)?(@.*)?$", "", url.split("#")[0].rstrip("/").split("/")[-1])
        return Dependency(name, "", "pypi", file, line, url=url)
    if row.startswith("-"):
        return None
    m = REQ.match(row)
    if not m:
        return None
    name, _, rest = m.groups()
    rest = re.sub(r"\s--hash=\S+", "", " " + rest).split(";")[0].strip().strip("()")
    if rest.startswith("@"):
        return Dependency(name, "", "pypi", file, line, url=rest[1:].strip())
    return Dependency(name, rest, "pypi", file, line)


def parse_requirements(text: str, file: str):
    deps, options = [], []
    buffer, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        start = start or n
        if raw.rstrip().endswith("\\"):
            buffer += raw.rstrip()[:-1] + " "
            continue
        row, line = (buffer + raw).strip(), start
        buffer, start = "", 0
        m = re.match(r"(--extra-index-url|--index-url|-i|--trusted-host|--find-links|-f)[= ]\s*(\S+)", row)
        if m:
            kind = {"-i": "--index-url", "-f": "--find-links"}.get(m.group(1), m.group(1))
            options.append(IndexOption(kind, m.group(2), file, line))
            continue
        d = parse_req_line(row, file, line)
        if d:
            deps.append(d)
    return deps, options


def parse_pyproject(text: str, file: str):
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ParseError(f"{file}: invalid TOML: {e}") from None
    deps = []
    project = data.get("project", {})
    rows = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        rows += group
    for group in data.get("dependency-groups", {}).values():
        rows += [r for r in group if isinstance(r, str)]
    rows += data.get("build-system", {}).get("requires", [])
    for row in rows:
        d = parse_req_line(row, file, _line_of(text, row))
        if d:
            deps.append(d)

    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    for table in tables:
        for name, v in table.items():
            if name.lower() == "python":
                continue
            line = _line_of(text, f"\n{name} ") + 1
            if isinstance(v, dict):
                deps.append(Dependency(name, str(v.get("version", "")), "pypi", file, line, url=v.get("git") or v.get("url") or ""))
            else:
                deps.append(Dependency(name, str(v), "pypi", file, line))
    return deps, []


def parse_package_json(text: str, file: str):
    data = _json(text, file)
    deps = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec)
            d = Dependency(name, spec, "npm", file, _line_of(text, f'"{name}"'))
            if spec.startswith("npm:"):  # alias: check the real package
                real, _, ver = spec[4:].rpartition("@")
                d.name, d.spec = (real or ver), (ver if real else "")
            elif re.match(r"(git|https?|ssh)[+:]|github:|gitlab:|bitbucket:", spec) or re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", spec):
                d.url, d.spec = spec, ""
            elif re.match(r"(file|link|workspace|portal|catalog):", spec):
                continue
            deps.append(d)
    return deps, []


def parse_package_lock(text: str, file: str):
    data = _json(text, file)
    deps = []

    def add(name, info):
        resolved = str(info.get("resolved", ""))
        deps.append(Dependency(
            name, "", "npm", file, _line_of(text, f'"node_modules/{name}"') if "packages" in data else _line_of(text, f'"{name}"'),
            url=resolved, locked=str(info.get("version", "")), install_script=bool(info.get("hasInstallScript")),
            integrity=bool(info.get("integrity")) or info.get("inBundle") is True, direct=False))

    if isinstance(data.get("packages"), dict):  # lockfile v2 and v3
        for path, info in data["packages"].items():
            if "node_modules/" in path and not info.get("link"):
                add(info.get("name") or path.split("node_modules/")[-1], info)
    else:
        stack = [data.get("dependencies") or {}]
        while stack:
            for name, info in stack.pop().items():
                add(name, info)
                if info.get("dependencies"):
                    stack.append(info["dependencies"])
    return deps, []


def _json(text, file):
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ParseError(f"{file}:{e.lineno}: invalid JSON: {e.msg}") from None
    if not isinstance(data, dict):
        raise ParseError(f"{file}: expected a JSON object")
    return data


def pick(name: str):
    if name == "package.json":
        return parse_package_json
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        return parse_package_lock
    if name == "pyproject.toml":
        return parse_pyproject
    if re.match(r"(?:.*requirements.*|constraints.*)\.(?:txt|in)$", name):
        return parse_requirements
    return None


def find_files(target: str) -> list[Path]:
    p = Path(target)
    if p.is_file():
        if not pick(p.name):
            raise ParseError(f"{target}: not a supported dependency file")
        return [p]
    if not p.is_dir():
        raise ParseError(f"{target}: no such file or folder")
    out = []
    for f in sorted(p.rglob("*")):
        rel = f.relative_to(p).parts
        if not SKIP_DIRS.intersection(rel) and f.is_file() and pick(f.name):
            out.append(f)
    return out


def read(path: Path):
    return pick(path.name)(path.read_text(encoding="utf-8-sig"), path.as_posix())
