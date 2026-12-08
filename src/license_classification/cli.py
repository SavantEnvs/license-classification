"""The license-classification command-line interface."""

import argparse
import functools
import sys
from collections.abc import Sequence
from pathlib import Path

from license_classification import __version__, canonical, determine, scan, schema, sourcedata, tree, validate
from license_classification import evidence as ev
from license_classification import ruleset as rs

EXIT_OK = 0
EXIT_INVALID = 1
EXIT_UNAVAILABLE = 2


def _not_implemented(args: argparse.Namespace) -> int:
    print(f"license-classification {args.command}: not implemented yet", file=sys.stderr)
    return EXIT_UNAVAILABLE


def _scan(args: argparse.Namespace) -> int:
    source: Path = args.tree
    try:
        result = scan.scan(source, args.commit, args.repository, args.processes)
    except tree.TreeError as error:
        print(f"license-classification scan: {error}", file=sys.stderr)
        return EXIT_INVALID
    except (scan.ScanError, schema.DocumentError) as error:
        print(f"license-classification scan: {error}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    output: Path = args.output
    result.write(output)
    print(f"{output}: {len(result.files)} files, {len(result.findings)} findings")
    return EXIT_OK


def _validate(args: argparse.Namespace) -> int:
    path: Path = args.ruleset
    try:
        found = validate.validate_ruleset(path, functools.partial(sourcedata.open_index, root=args.cache_dir))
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


def _determine(args: argparse.Namespace) -> int:
    try:
        evidence = ev.read(args.evidence)
        ruleset = rs.read(args.ruleset)
    except OSError as error:
        print(f"{error.filename}: cannot be read: {error.strerror}", file=sys.stderr)
        return EXIT_INVALID
    except (schema.DocumentError, rs.RulesetError) as error:
        for problem in error.problems:
            print(f"{error.source}: {problem}", file=sys.stderr)
        return EXIT_INVALID
    try:
        index = sourcedata.open_index(ruleset, args.cache_dir)
    except sourcedata.SourceDataUnavailable as error:
        print(f"{args.ruleset}: cannot read the data of the ruleset's sources: {error}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    found = validate.coverage_problems(ruleset, index)
    for problem in found:
        print(f"{args.ruleset}: {problem}", file=sys.stderr)
    if found:
        return EXIT_INVALID
    result = determine.determine(evidence, ruleset, index).to_json()
    output: Path | None = args.output
    if output is None:
        sys.stdout.buffer.write(canonical.dumps(result))
    else:
        canonical.write(output, result)
    return EXIT_OK


def _fetch(args: argparse.Namespace) -> int:
    path: Path = args.ruleset
    try:
        ruleset = rs.read(path)
    except OSError as error:
        print(f"{path}: cannot be read: {error.strerror}", file=sys.stderr)
        return EXIT_INVALID
    except (schema.DocumentError, rs.RulesetError) as error:
        for problem in error.problems:
            print(f"{path}: {problem}", file=sys.stderr)
        return EXIT_INVALID
    try:
        fetched = sourcedata.fetch(ruleset, args.cache_dir)
    except (sourcedata.SourceDataUnavailable, OSError) as error:
        print(f"{path}: {error}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    for item in fetched:
        print(f"{item.source}: {item.outcome} {item.url} -> {item.path}")
    return EXIT_OK


def parser() -> argparse.ArgumentParser:
    """Return the argument parser of the command-line interface."""
    top = argparse.ArgumentParser(
        prog="license-classification",
        description="Extract license evidence from source code and classify it by applying a ruleset.",
    )
    top.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    top.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help=f"where the data of rulesets' sources is cached (default: ${sourcedata.CACHE_ENV}, else the user cache)",
    )
    commands = top.add_subparsers(dest="command", required=True, metavar="COMMAND")

    scanner = commands.add_parser("scan", help="write the license evidence of a source tree")
    scanner.add_argument("tree", type=Path, help="the source tree to scan")
    scanner.add_argument("--commit", required=True, help="the commit the tree was checked out at")
    scanner.add_argument(
        "--repository", default=None, help="the repository of the commit (default: the origin remote of a checkout)"
    )
    scanner.add_argument(
        "-o", "--output", type=Path, default=Path("license-evidence.json"), help="where to write the evidence"
    )
    scanner.add_argument(
        "--processes", type=int, default=None, help="the number of ScanCode processes (default: one per CPU)"
    )
    scanner.set_defaults(handler=_scan)

    determine = commands.add_parser("determine", help="apply a ruleset to license evidence")
    determine.add_argument("evidence", type=Path, help="the license evidence file")
    determine.add_argument(
        "--ruleset", type=rs.locate, required=True, help="the ruleset file, or the name of a shipped ruleset"
    )
    determine.add_argument(
        "-o", "--output", type=Path, default=None, help="where to write the determination (default: standard output)"
    )
    determine.set_defaults(handler=_determine)

    review = commands.add_parser("review", help="list what needs a reader and record readings")
    review.add_argument("evidence", type=Path, help="the license evidence file")
    review.set_defaults(handler=_not_implemented)

    check = commands.add_parser("validate", help="check a ruleset")
    check.add_argument("ruleset", type=rs.locate, help="the ruleset file, or the name of a shipped ruleset")
    check.set_defaults(handler=_validate)

    download = commands.add_parser("fetch", help="download the data of a ruleset's sources into the cache")
    download.add_argument("ruleset", type=rs.locate, help="the ruleset file, or the name of a shipped ruleset")
    download.set_defaults(handler=_fetch)
    return top


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line and return its exit status."""
    args = parser().parse_args(argv)
    status: int = args.handler(args)
    return status
