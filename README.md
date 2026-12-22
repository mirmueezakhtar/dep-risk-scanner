# dep-risk-scanner

![tests](https://github.com/mirmueezakhtar/dep-risk-scanner/actions/workflows/tests.yml/badge.svg)

Vulnerability scanners tell you about old bugs in real packages. This one looks for a different problem: packages that should not be in your project at all. A typo like `reqeusts`, a name written with a Cyrillic letter, a release that was hijacked, a dependency pulled straight from someone's git branch.

It works offline and never installs or imports anything.

```
$ dep-risk-scanner examples/risky
CRITICAL examples/risky/package.json:7  chalk
         Known malicious package or version: 5.6.1: compromised release with a crypto address swapper (Sep 2025)
CRITICAL examples/risky/requirements.txt:4  colourama
         Known malicious package or version: typosquat of colorama that stole crypto addresses (2018)
HIGH     examples/risky/requirements.txt:3  reqeusts
         Name is very close to a popular package: did you mean 'requests'?
...
12 dependencies in 2 file(s): 3 critical, 2 high, 5 medium, 1 low
```

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/dep-risk-scanner
```

## Files it reads

- `requirements*.txt`, `constraints*.txt`, `requirements*.in` (hashes, markers, line continuations, git and URL installs)
- `pyproject.toml` (project, optional and group dependencies, build requirements, Poetry tables)
- `package.json`
- `package-lock.json` and `npm-shrinkwrap.json`, version 1 to 3

Folders are searched recursively. `node_modules`, virtualenvs and build folders are skipped.

## What it checks

| Rule | Severity | Meaning |
|---|---|---|
| `known-bad` | critical | name or exact version was malicious (list in `known_bad.json`, with the story behind each one) |
| `homoglyph` | critical | letters from another alphabet that look like a popular name |
| `typosquat` | high | one or two typing mistakes away from a popular package, or `python-` / `node-` added in front |
| `insecure-url` | high | `http://`, `git://` or `--trusted-host` |
| `odd-registry` | high | lockfile entry downloaded from a host that is not the npm registry |
| `extra-index` | medium | `--extra-index-url`, the setting behind dependency confusion |
| `direct-url` | medium | git or URL install that is not fixed to a commit |
| `unpinned` | medium | no version, `*` or `latest` |
| `no-integrity` | medium | lockfile entry without a hash |
| `install-script` | low | package runs a script during `npm install` |
| `loose` | low | `>=1.0` with no upper limit |

## Options

```bash
dep-risk-scanner requirements.txt          # one file
dep-risk-scanner . --exit-code high        # exit 1 in CI for high and critical
dep-risk-scanner . -f sarif > deps.sarif   # GitHub code scanning
dep-risk-scanner . --ignore flask --ignore loose
dep-risk-scanner . --min-severity medium
```

`--ignore` takes a package name or a rule name.

## How the typo check works

Names are normalised first (`Flask_SQLAlchemy` and `flask-sqlalchemy` are the same on PyPI). Then the name is compared with a list of popular packages using edit distance, where swapping two neighbouring letters counts as one mistake. Rules that keep false alarms down:

- names shorter than 5 letters are not compared, they collide by accident
- two mistakes are only allowed for names of 10 letters or more that start the same way
- names that differ only by a number (`psycopg` and `psycopg2`) are treated as related
- npm scopes like `@acme/react` are skipped, since a scope has one owner

## Limitations

- The popular lists have a few hundred names each. A typo of a less known package is not caught.
- The known-bad list only has well documented cases. For a full feed use [OSV](https://osv.dev) or `pip-audit` next to this tool. [Socket](https://socket.dev) looks inside packages, which this does not do.
- A name close to a popular one can be a perfectly good package. Read the message as "check this one".
- `yarn.lock`, `pnpm-lock.yaml` and `poetry.lock` are not supported yet.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

One test checks that no two popular packages are reported as typos of each other.

## License

MIT
