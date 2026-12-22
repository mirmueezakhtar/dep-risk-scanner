"""Risk checks. All of them work offline."""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from functools import lru_cache
from importlib.resources import files
from urllib.parse import urlparse

from .parsers import Dependency, IndexOption

SEVERITIES = ["low", "medium", "high", "critical"]
RULES = {
    "known-bad": ("critical", "Known malicious package or version"),
    "homoglyph": ("critical", "Lookalike characters in the package name"),
    "typosquat": ("high", "Name is very close to a popular package"),
    "insecure-url": ("high", "Downloaded over plain HTTP"),
    "odd-registry": ("high", "Lockfile entry comes from an unusual host"),
    "extra-index": ("medium", "Extra package index allows dependency confusion"),
    "direct-url": ("medium", "Installed straight from a URL or git"),
    "unpinned": ("medium", "No version limit"),
    "no-integrity": ("medium", "Lockfile entry has no integrity hash"),
    "install-script": ("low", "Runs a script during npm install"),
    "loose": ("low", "Version range has no upper limit"),
}
REGISTRIES = {"registry.npmjs.org", "registry.yarnpkg.com", "npm.pkg.github.com"}
# letters that look the same in many fonts
CONFUSABLE = str.maketrans("аеорсухіѕјԁɡո01", "aeopcyxisjdgnol")


@dataclass
class Finding:
    rule: str
    severity: str
    package: str
    message: str
    file: str
    line: int

    def to_dict(self):
        return asdict(self)


@lru_cache
def popular(eco: str) -> frozenset:
    text = files(__package__).joinpath(f"popular_{eco}.txt").read_text(encoding="utf-8")
    return frozenset(text.split())


@lru_cache
def known_bad() -> dict:
    return json.loads(files(__package__).joinpath("known_bad.json").read_text(encoding="utf-8"))


def norm(name: str, eco: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "pypi" else name.lower()


def distance(a: str, b: str, limit: int = 2) -> int:
    """Edit distance where swapping two neighbours counts as one edit."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    before, prev = [], list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        row = [i]
        for j, y in enumerate(b, 1):
            cost = min(prev[j] + 1, row[-1] + 1, prev[j - 1] + (x != y))
            if i > 1 and j > 1 and x == b[j - 2] and a[i - 2] == y:
                cost = min(cost, before[j - 2] + 1)
            row.append(cost)
        if min(row) > limit:
            return limit + 1
        before, prev = prev, row
    return prev[-1]


def lookalike(name: str, eco: str) -> tuple[str, str] | None:
    """(popular name, reason) when the name imitates a popular one."""
    n, top = norm(name, eco), popular(eco)
    if n in top:
        return None
    if eco == "npm" and n.startswith("@"):
        return None  # scopes belong to one owner, distance to them means little
    plain = n.translate(CONFUSABLE)
    if plain != n and plain in top:
        return plain, "homoglyph"
    if not n.isascii():
        return None
    squashed = re.sub(r"[-_.]", "", n)
    if len(squashed) >= 5:
        for t in top:
            if re.sub(r"[-_.]", "", t) == squashed:
                return t, "typosquat"
    # short names collide by accident, so they need to be longer before we compare
    limit = 0 if len(n) < 5 else 1 if len(n) < 10 else 2
    best = None
    for t in top:
        if limit and len(t) >= 5 and not t.startswith("@"):
            d = distance(n, t, limit)
            # two edits only count when the start matches, otherwise it is just another word
            if d <= limit and (d == 1 or n[:3] == t[:3]) and not _just_a_number(n, t):
                if best is None or d < best[0]:
                    best = (d, t)
    if best:
        return best[1], "typosquat"
    for prefix in ("python-", "python3-", "py-") if eco == "pypi" else ("node-", "npm-"):
        if n.startswith(prefix) and n[len(prefix):] in top and len(n) - len(prefix) >= 5:
            return n[len(prefix):], "typosquat"
    return None


def _just_a_number(a: str, b: str) -> bool:
    """psycopg vs psycopg2, vue-loader2: related versions, not typos."""
    return a.rstrip("0123456789-") == b.rstrip("0123456789-")


def check(dep: Dependency) -> list[Finding]:
    out = []

    def add(rule, message):
        out.append(Finding(rule, RULES[rule][0], dep.name, message, dep.file, dep.line))

    bad = known_bad()[dep.ecosystem].get(norm(dep.name, dep.ecosystem))
    if bad:
        exact = dep.locked or (dep.spec.lstrip("=v ") if re.match(r"^(={1,3}\s*|v)?\d[\w.+-]*$", dep.spec) else "")
        if not bad["versions"]:
            add("known-bad", bad["note"])
        elif exact in bad["versions"]:
            add("known-bad", f"{exact}: {bad['note']}")

    if not bad or bad["versions"]:
        look = lookalike(dep.name, dep.ecosystem)
        if look:
            add(look[1], f"did you mean '{look[0]}'?")
        elif not dep.name.isascii():
            add("homoglyph", "name contains non-ASCII characters: " + dep.name.encode("unicode_escape").decode())

    host = urlparse(dep.url.replace("git+", "")).hostname or ""
    if dep.url.startswith(("http://", "git+http://", "git://")):
        add("insecure-url", dep.url)

    if dep.locked:  # lockfile entry
        if host and host not in REGISTRIES:
            add("odd-registry", f"{dep.locked} is downloaded from {host}")
        if not dep.integrity and dep.url.startswith("http"):
            add("no-integrity", f"{dep.locked} can change without npm noticing")
        if dep.install_script:
            add("install-script", f"{dep.locked} has a preinstall/install/postinstall script")
        return out

    if dep.url:
        fixed = re.search(r"[@#][0-9a-f]{40}\b", dep.url)
        if not fixed and not dep.url.startswith("file:"):
            add("direct-url", f"{dep.url} is not fixed to a commit")
    elif dep.spec in ("", "*", "latest", "x", ">=0", ">=0.0.0"):
        add("unpinned", "any version will be installed, including a hijacked one")
    elif re.match(r"^>=?\s*[\w.]+$", dep.spec):
        add("loose", f"'{dep.spec}' accepts every future release")
    return out


def check_option(opt: IndexOption) -> list[Finding]:
    def f(rule, msg):
        return Finding(rule, RULES[rule][0], opt.kind, msg, opt.file, opt.line)
    out = []
    if opt.value.startswith("http://"):
        out.append(f("insecure-url", opt.value))
    if opt.kind == "--extra-index-url":
        out.append(f("extra-index", "pip takes the highest version from any index, so a public package can replace your private one"))
    if opt.kind == "--trusted-host":
        out.append(f("insecure-url", f"TLS checks are off for {opt.value}"))
    return out
