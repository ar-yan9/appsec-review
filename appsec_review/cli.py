"""Command line entry point.

Output is JSON on stdout, which is what makes the tool usable from a script or
another program today. A human-readable report and SARIF are the next slices
and are tracked as issues in the repository.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, rules, suppressions, threatmodel
from .models import Severity
from .scanner import scan_targets

FAIL_ON_CHOICES = ["none", "info", "low", "medium", "high", "critical"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="appsec-review",
        description="Static security review of Python source. Parses the code, "
        "reports insecure constructs with a CWE id and an OWASP Top 10 category.",
    )
    parser.add_argument(
        "--version", action="version", version=f"appsec-review {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="scan files or directories")
    scan.add_argument("paths", nargs="+", metavar="PATH")
    scan.add_argument(
        "--min-severity",
        default="info",
        metavar="LEVEL",
        help="only report findings at this severity or worse (default: info)",
    )
    scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip paths matching this glob; repeatable",
    )
    scan.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="none",
        help="exit 1 when a finding at this severity or worse is reported",
    )
    scan.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULE[:PATH]",
        help="suppress a rule, everywhere or for matching paths; repeatable",
    )
    scan.add_argument(
        "--config",
        metavar="FILE",
        help=f"read suppressions from this file (default: {suppressions.DEFAULT_CONFIG} "
        "when it exists)",
    )
    scan.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the JSON result to this file instead of stdout",
    )

    subparsers.add_parser("rules", help="list the detector rules")
    threatmodel.add_subparser(subparsers)
    subparsers.add_parser("version", help="print the version")
    return parser


def _emit(payload: str, output: str | None) -> None:
    if output:
        Path(output).write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "version":
        print(f"appsec-review {__version__}")
        return 0

    if args.command == "threat-model":
        return threatmodel.run(args)

    if args.command == "rules":
        payload = {
            "tool": "appsec-review",
            "version": __version__,
            "rules": [info.to_dict() for info in rules.RULE_INFO],
        }
        print(json.dumps(payload, indent=2))
        return 0

    try:
        minimum = Severity.parse(args.min_severity)
    except ValueError as error:
        print(f"appsec-review: {error}", file=sys.stderr)
        return 2

    missing = [path for path in args.paths if not Path(path).exists()]
    if missing:
        for path in missing:
            print(f"appsec-review: no such file or directory: {path}", file=sys.stderr)
        return 2

    try:
        ignores = [suppressions.parse_option(spec) for spec in args.ignore]
        config_path = Path(args.config) if args.config else Path(suppressions.DEFAULT_CONFIG)
        if config_path.exists():
            ignores.extend(suppressions.load_config(config_path))
        elif args.config:
            print(f"appsec-review: no such config file: {config_path}", file=sys.stderr)
            return 2
    except suppressions.SuppressionError as error:
        print(f"appsec-review: {error}", file=sys.stderr)
        return 2

    try:
        result = scan_targets(
            args.paths, exclude=args.exclude, min_severity=minimum, ignores=ignores
        )
    except suppressions.SuppressionError as error:
        print(f"appsec-review: {error}", file=sys.stderr)
        return 2
    payload = json.dumps(result.to_dict(), indent=2)
    _emit(payload, args.output)

    if args.fail_on != "none":
        floor = Severity.parse(args.fail_on)
        blocking = [f for f in result.findings if f.severity.at_least(floor)]
        if blocking:
            print(
                f"appsec-review: {len(blocking)} finding(s) at or above "
                f"{floor.value}",
                file=sys.stderr,
            )
            return 1
    return 0
