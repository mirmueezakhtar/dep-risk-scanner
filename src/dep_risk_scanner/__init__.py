"""Offline supply-chain checks for Python and npm dependency files."""
from .checks import RULES, SEVERITIES, Finding, check, check_option, lookalike
from .parsers import Dependency, ParseError, find_files, read

__version__ = "1.0.0"
__all__ = ["Dependency", "Finding", "ParseError", "RULES", "SEVERITIES", "check", "lookalike", "scan"]


def scan(target: str, ignore=()):
    """Scan a file or folder. Returns (findings, files, number of dependencies)."""
    findings, count = [], 0
    paths = find_files(target)
    for path in paths:
        deps, options = read(path)
        count += len(deps)
        for d in deps:
            findings += check(d)
        for o in options:
            findings += check_option(o)
    findings = [f for f in findings if f.package not in ignore and f.rule not in ignore]
    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.file, f.line))
    return findings, paths, count
