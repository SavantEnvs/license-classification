"""The license-classification command-line interface."""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from license_classification import __version__, sourcedata, validate

EXIT_OK = 0
EXIT_INVALID = 1
EXIT_UNAVAILABLE = 2


def _not_implemented(args: argparse.Namespace) -> int:
    print(f"license-classification {args.command}: not implemented yet", file=sys.stderr)
    return EXIT_UNAVAILABLE


def _validate(args: argparse.Namespace) -> int:
    path: Path = args.ruleset
    try:
        found = validate.validate_ruleset(path, sourcedata.open_index)
    except OSError as error:
        print(f"{path}: cannot be read: {error.strerror}", file=sys.stderr)
        return EXIT_INVALID
    except sourcedata.SourceDataUnavailable as error:
        print(f"{path}: cannot check that defaults cover only what no authority answers: {error}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    for problem in found:
        print(f"{path}: {problem}", file=sys.stderr)
    if found:
        return EXIT_INVALID
    print(f"{path}: valid")
    return EXIT_OK


def parser() -> argparse.ArgumentParser:
    """Return the argument parser of the command-line interface."""
    top = argparse.ArgumentParser(
        prog="license-classification",
        description="Extract license evidence from source code and classify it by applying a ruleset.",
    )
    top.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = top.add_subparsers(dest="command", required=True, metavar="COMMAND")

    scan = commands.add_parser("scan", help="write the license evidence of a source tree")
    scan.add_argument("tree", type=Path, help="the source tree to scan")
    scan.add_argument("--commit", required=True, help="the commit the tree was checked out at")
    scan.add_argument("--output", type=Path, default=Path("license-evidence.json"), help="where to write the evidence")
    scan.set_defaults(handler=_not_implemented)

    determine = commands.add_parser("determine", help="apply a ruleset to license evidence")
    determine.add_argument("evidence", type=Path, help="the license evidence file")
    determine.add_argument("--ruleset", type=Path, required=True, help="the ruleset file")
    determine.add_argument("--output", type=Path, default=None, help="where to write the determination")
    determine.set_defaults(handler=_not_implemented)

    review = commands.add_parser("review", help="list what needs a reader and record readings")
    review.add_argument("evidence", type=Path, help="the license evidence file")
    review.set_defaults(handler=_not_implemented)

    check = commands.add_parser("validate", help="check a ruleset")
    check.add_argument("ruleset", type=Path, help="the ruleset file")
    check.set_defaults(handler=_validate)
    return top


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line and return its exit status."""
    args = parser().parse_args(argv)
    status: int = args.handler(args)
    return status
