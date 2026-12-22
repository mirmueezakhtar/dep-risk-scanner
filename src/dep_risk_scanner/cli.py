from __future__ import annotations

import argparse
import json
import sys

from . import RULES, SEVERITIES, ParseError, __version__, scan


def sarif(findings):
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "dep-risk-scanner", "version": __version__,
                                "informationUri": "https://github.com/mirmueezakhtar/dep-risk-scanner",
                                "rules": [{"id": k, "shortDescription": {"text": v[1]}} for k, v in RULES.items()]}},
            "results": [{"ruleId": f.rule, "level": level[f.severity],
                         "message": {"text": f"{f.package}: {f.message}"},
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                             "region": {"startLine": f.line}}}]} for f in findings]}],
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="dep-risk-scanner", description="Find risky packages in your dependency files, offline.")
    ap.add_argument("target", nargs="?", default=".", help="folder or dependency file (default: .)")
    ap.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("--min-severity", choices=SEVERITIES, default="low")
    ap.add_argument("--exit-code", choices=SEVERITIES, metavar="LEVEL", help="exit 1 when something is at this level or above")
    ap.add_argument("--ignore", action="append", default=[], metavar="NAME", help="package or rule to skip, can be repeated")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    try:
        findings, files, count = scan(a.target, set(a.ignore))
    except ParseError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    findings = [f for f in findings if SEVERITIES.index(f.severity) >= SEVERITIES.index(a.min_severity)]
    if a.format == "json":
        print(json.dumps({"files": [str(f) for f in files], "dependencies": count, "findings": [f.to_dict() for f in findings]}, indent=2))
    elif a.format == "sarif":
        print(json.dumps(sarif(findings), indent=2))
    else:
        for f in findings:
            print(f"{f.severity.upper():<8} {f.file}:{f.line}  {f.package}\n         {RULES[f.rule][1]}: {f.message}")
        parts = [f"{n} {s}" for s in reversed(SEVERITIES) if (n := sum(f.severity == s for f in findings))]
        print(f"{'' if not findings else chr(10)}{count} dependencies in {len(files)} file(s): {', '.join(parts) or 'nothing risky found'}")
    if a.exit_code:
        return int(any(SEVERITIES.index(f.severity) >= SEVERITIES.index(a.exit_code) for f in findings))
    return 0
