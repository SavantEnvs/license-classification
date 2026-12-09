"""The license-classification command-line interface."""

import argparse
import functools
import sys
from collections.abc import Sequence
from pathlib import Path

from license_classification import __version__, canonical, determine, review, scan, schema, sourcedata, tree, validate
from license_classification import determination as dt
from license_classification import evidence as ev
from license_classification import ruleset as rs

EXIT_OK = 0
EXIT_INVALID = 1
EXIT_UNAVAILABLE = 2
EXIT_INTERNAL = 3
EXIT_USAGE = 2


def _scan(args: argparse.Namespace) -> int:
    source: Path = args.tree
    try:
        result = scan.scan(source, args.commit, args.repository, args.processes)
    except tree.TreeError as error:
        print(f"license-classification scan: {error}", file=sys.stderr)
        return EXIT_INVALID
    except (scan.ScanError, tree.GitUnavailable) as error:
        print(f"license-classification scan: {error}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    except scan.ScannerDefect as error:
        print(f"license-classification scan: internal error: {error}", file=sys.stderr)
        return EXIT_INTERNAL
    output: Path = args.output
    try:
        result.write(output)
    except OSError as error:
        return _write_failed(output, error)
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


def _write_failed(path: Path, error: OSError) -> int:
    print(f"{path}: cannot be written: {error.strerror or error}", file=sys.stderr)
    return EXIT_UNAVAILABLE


def _report(error: OSError | schema.DocumentError | rs.RulesetError) -> int:
    if isinstance(error, OSError):
        print(f"{error.filename}: cannot be read: {error.strerror}", file=sys.stderr)
    else:
        for problem in error.problems:
            print(f"{error.source}: {problem}", file=sys.stderr)
    return EXIT_INVALID


def _apply(evidence: ev.Evidence, path: Path, cache_dir: Path | None) -> dt.Determination | int:
    """Return the determination of evidence under the ruleset at a path, or the exit status of the failure."""
    try:
        ruleset = rs.read(path)
    except (OSError, schema.DocumentError, rs.RulesetError) as error:
        return _report(error)
    try:
        index = sourcedata.open_index(ruleset, cache_dir)
    except sourcedata.SourceDataUnavailable as error:
        print(f"{path}: cannot read the data of the ruleset's sources: {error}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    found = validate.coverage_problems(ruleset, index)
    for problem in found:
        print(f"{path}: {problem}", file=sys.stderr)
    if found:
        return EXIT_INVALID
    return determine.determine(evidence, ruleset, index)


def _determine(args: argparse.Namespace) -> int:
    try:
        evidence = ev.read(args.evidence)
    except (OSError, schema.DocumentError) as error:
        return _report(error)
    determined = _apply(evidence, args.ruleset, args.cache_dir)
    if isinstance(determined, int):
        return determined
    result = determined.to_json()
    output: Path | None = args.output
    if output is None:
        sys.stdout.buffer.write(canonical.dumps(result))
    else:
        try:
            canonical.write(output, result)
        except OSError as error:
            return _write_failed(output, error)
    return EXIT_OK


def _review(args: argparse.Namespace) -> int:
    if args.add_reading is not None:
        if args.ruleset is not None or args.json:
            print("license-classification review: --add-reading takes neither --ruleset nor --json", file=sys.stderr)
            return EXIT_USAGE
        return _add_reading(args)
    if args.output is not None:
        print("license-classification review: -o is only for --add-reading", file=sys.stderr)
        return EXIT_USAGE
    try:
        evidence = ev.read(args.evidence)
    except (OSError, schema.DocumentError) as error:
        return _report(error)
    determination: dt.Determination | None = None
    if args.ruleset is not None:
        determined = _apply(evidence, args.ruleset, args.cache_dir)
        if isinstance(determined, int):
            return determined
        determination = determined
    result = review.review(evidence, determination)
    if args.json:
        sys.stdout.buffer.write(canonical.dumps(result.to_json()))
    else:
        sys.stdout.write(result.render())
    return EXIT_OK


def _add_reading(args: argparse.Namespace) -> int:
    source: Path = args.add_reading
    try:
        evidence = ev.read(args.evidence)
        data = canonical.loads(sys.stdin.buffer.read() if str(source) == "-" else source.read_bytes())
        updated = review.add_reading(evidence, data, str(source))
    except canonical.CanonicalError as error:
        print(f"{source}: {error}", file=sys.stderr)
        return EXIT_INVALID
    except (OSError, schema.DocumentError) as error:
        return _report(error)
    output: Path = args.evidence if args.output is None else args.output
    try:
        updated.write(output)
    except OSError as error:
        return _write_failed(output, error)
    print(f"{output}: added reading {updated.readings[-1].id}")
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
        "--ruleset", type=Path, required=True, help="the ruleset file"
    )
    determine.add_argument(
        "-o", "--output", type=Path, default=None, help="where to write the determination (default: standard output)"
    )
    determine.set_defaults(handler=_determine)

    reviewer = commands.add_parser("review", help="list what needs a reader and record readings")
    reviewer.add_argument("evidence", type=Path, help="the license evidence file")
    reviewer.add_argument(
        "--ruleset",
        type=Path,
        default=None,
        help="also list the open items of the determination under this ruleset that a reading can settle",
    )
    reviewer.add_argument("--json", action="store_true", help="write the list as JSON in canonical form")
    reviewer.add_argument(
        "--add-reading",
        type=Path,
        default=None,
        metavar="READING",
        help="a JSON file holding one reading to append to the evidence, or '-' for standard input",
    )
    reviewer.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="where to write the evidence with the reading added (default: the evidence file, in place)",
    )
    reviewer.set_defaults(handler=_review)

    check = commands.add_parser("validate", help="check that a ruleset is valid")
    check.add_argument("ruleset", type=Path, help="the ruleset file")
    check.set_defaults(handler=_validate)

    download = commands.add_parser("fetch", help="download the data of a ruleset's sources into the cache")
    download.add_argument("ruleset", type=Path, help="the ruleset file")
    download.set_defaults(handler=_fetch)
    return top


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line and return its exit status."""
    args = parser().parse_args(argv)
    status: int = args.handler(args)
    return status
