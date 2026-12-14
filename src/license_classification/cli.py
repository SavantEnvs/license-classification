"""The license-classification command-line interface."""

import argparse
import functools
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path

from license_classification import (
    __version__,
    canonical,
    carry,
    configs,
    determine,
    review,
    scan,
    schema,
    sourcedata,
    tree,
    validate,
)
from license_classification import evidence as ev
from license_classification import ruleset as rs

EXIT_OK = 0
EXIT_INVALID = 1
EXIT_UNAVAILABLE = 2
EXIT_INTERNAL = 3
EXIT_USAGE = 2

_HELP = {
    "ruleset": "the ruleset file",
    "core": "the core config, which decides which files declare the project's license and which are license files",
    "scancode": "ScanCode Toolkit's config",
    "licensee": "licensee's config",
}


def _option(args: argparse.Namespace, name: configs.ConfigName) -> Path | None:
    value: Path | None = getattr(args, name)
    return value


def _report(error: OSError | schema.DocumentError | rs.RulesetError | configs.ConfigNotFound) -> int:
    if isinstance(error, configs.ConfigNotFound):
        print(error, file=sys.stderr)
    elif isinstance(error, OSError):
        print(f"{error.filename}: cannot be read: {error.strerror}", file=sys.stderr)
    else:
        for problem in error.problems:
            print(f"{error.source}: {problem}", file=sys.stderr)
    return EXIT_INVALID


def _write_failed(path: Path, error: OSError) -> int:
    print(f"{path}: cannot be written: {error.strerror or error}", file=sys.stderr)
    return EXIT_UNAVAILABLE


def _scan(args: argparse.Namespace) -> int:
    source: Path = args.tree
    options: dict[configs.ScanConfigName, Path | None] = {n: _option(args, n) for n in configs.SCAN_CONFIG_NAMES}
    try:
        scan_configs = scan.ScanConfigs.load(options)
    except (OSError, schema.DocumentError, configs.ConfigNotFound) as error:
        return _report(error)
    try:
        result = scan.scan(source, args.commit, args.repository, scan_configs, args.processes)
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


def _ruleset(option: Path | None) -> tuple[Path, rs.Ruleset] | int:
    """Return the resolved ruleset and its path, or the exit status of the failure."""
    try:
        path = configs.resolve("ruleset", option)
        return path, rs.read(path)
    except (OSError, schema.DocumentError, rs.RulesetError, configs.ConfigNotFound) as error:
        return _report(error)


def _validate_ruleset(option: Path | None, cache_dir: Path | None) -> int:
    try:
        path = configs.resolve("ruleset", option)
    except configs.ConfigNotFound as error:
        return _report(error)
    try:
        found = validate.validate_ruleset(path, functools.partial(sourcedata.open_index, root=cache_dir))
    except OSError as error:
        return _report(error)
    except sourcedata.SourceDataUnavailable as error:
        print(f"{path}: cannot check that defaults cover only what no authority answers: {error}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    for problem in found:
        print(f"{path}: {problem}", file=sys.stderr)
    if found:
        return EXIT_INVALID
    print(f"{path}: valid")
    return EXIT_OK


def _validate_scan_config(name: configs.ScanConfigName, option: Path | None) -> int:
    try:
        path = configs.resolve(name, option)
        configs.read(name, path)
    except (OSError, schema.DocumentError, configs.ConfigNotFound) as error:
        return _report(error)
    print(f"{path}: valid")
    return EXIT_OK


def _validate(args: argparse.Namespace) -> int:
    given = any(_option(args, name) is not None for name in configs.CONFIG_NAMES)
    statuses: list[int] = []
    if not given or args.ruleset is not None:
        statuses.append(_validate_ruleset(args.ruleset, args.cache_dir))
    for name in configs.SCAN_CONFIG_NAMES:
        if not given or _option(args, name) is not None:
            statuses.append(_validate_scan_config(name, _option(args, name)))
    return EXIT_INVALID if EXIT_INVALID in statuses else max(statuses)


def _court(option: Path | None, cache_dir: Path | None) -> tuple[rs.Ruleset, sourcedata.SourceIndex] | int:
    """Return the resolved ruleset, checked against its source data, and the index of that data, or the exit status
    of the failure."""
    resolved = _ruleset(option)
    if isinstance(resolved, int):
        return resolved
    path, ruleset = resolved
    try:
        index = sourcedata.open_index(ruleset, cache_dir)
    except sourcedata.SourceDataUnavailable as error:
        print(f"{path}: cannot read the data of the ruleset's sources: {error}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    found = validate.source_problems(ruleset, index)
    for problem in found:
        print(f"{path}: {problem}", file=sys.stderr)
    if found:
        return EXIT_INVALID
    return ruleset, index


def _determine(args: argparse.Namespace) -> int:
    try:
        evidence = ev.read(args.evidence)
    except (OSError, schema.DocumentError) as error:
        return _report(error)
    court = _court(args.ruleset, args.cache_dir)
    if isinstance(court, int):
        return court
    ruleset, index = court
    for warning in determine.version_skew(evidence, ruleset):
        print(f"license-classification determine: warning: {warning}", file=sys.stderr)
    result = determine.determine(evidence, ruleset, index).to_json()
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
    if args.add_reading is not None and args.carry_readings is not None:
        print("license-classification review: --add-reading does not take --carry-readings", file=sys.stderr)
        return EXIT_USAGE
    if args.add_reading is not None:
        if args.json:
            print("license-classification review: --add-reading does not take --json", file=sys.stderr)
            return EXIT_USAGE
        return _add_reading(args)
    if args.carry_readings is not None:
        return _carry_readings(args)
    if args.output is not None:
        print("license-classification review: -o is only for --add-reading and --carry-readings", file=sys.stderr)
        return EXIT_USAGE
    try:
        evidence = ev.read(args.evidence)
    except (OSError, schema.DocumentError) as error:
        return _report(error)
    court = _court(args.ruleset, args.cache_dir)
    if isinstance(court, int):
        return court
    result = review.review(evidence, *court)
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
    except canonical.CanonicalError as error:
        print(f"{source}: {error}", file=sys.stderr)
        return EXIT_INVALID
    except (OSError, schema.DocumentError) as error:
        return _report(error)
    court = _court(args.ruleset, args.cache_dir)
    if isinstance(court, int):
        return court
    try:
        updated = review.add_readings(evidence, data, str(source), *court)
    except schema.DocumentError as error:
        return _report(error)
    output: Path = args.evidence if args.output is None else args.output
    try:
        updated.write(output)
    except OSError as error:
        return _write_failed(output, error)
    added = ", ".join(r.id for r in updated.readings[len(evidence.readings) :])
    print(f"{output}: added {'reading' if isinstance(data, dict) else 'readings'} {added}")
    return EXIT_OK


def _carry_readings(args: argparse.Namespace) -> int:
    source: Path = args.carry_readings
    try:
        evidence = ev.read(args.evidence)
        record = ev.read(source)
    except (OSError, schema.DocumentError) as error:
        return _report(error)
    court = _court(args.ruleset, args.cache_dir)
    if isinstance(court, int):
        return court
    carried = carry.carry(record, evidence)
    if args.json:
        sys.stdout.buffer.write(canonical.dumps(carried.to_json()))
    else:
        sys.stdout.write(carried.render())
    sys.stdout.flush()
    updated = evidence
    if carried.readings:
        try:
            updated = carry.add_carried(evidence, carried, str(source), *court)
        except schema.DocumentError as error:
            return _report(error)
    output: Path = args.evidence if args.output is None else args.output
    if carried.readings or args.output is not None:
        try:
            updated.write(output)
        except OSError as error:
            return _write_failed(output, error)
    if not args.json:
        ids = ", ".join(r.id for r in carried.readings)
        print(f"{output}: carried readings {ids}" if ids else f"{output}: carried no reading")
    return EXIT_OK


def _fetch(args: argparse.Namespace) -> int:
    resolved = _ruleset(args.ruleset)
    if isinstance(resolved, int):
        return resolved
    path, ruleset = resolved
    try:
        fetched = sourcedata.fetch(ruleset, args.cache_dir)
    except (sourcedata.SourceDataUnavailable, OSError) as error:
        print(f"{path}: {error}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    for item in fetched:
        print(f"{item.source}: {item.outcome} {item.url} -> {item.path}")
    return EXIT_OK


def _config(args: argparse.Namespace) -> int:
    locations = [configs.locate(name, _option(args, name)) for name in configs.CONFIG_NAMES]
    for location in locations:
        print(location.render())
    for root in sourcedata.roots(args.cache_dir):
        print(root.render())
    return EXIT_OK if all(location.exists for location in locations) else EXIT_INVALID


def _add_config_options(command: argparse.ArgumentParser, names: Sequence[configs.ConfigName]) -> None:
    for name in names:
        command.add_argument(
            f"--{name}",
            type=Path,
            default=None,
            metavar="FILE",
            help=f"{_HELP[name]} (default: {configs.file_name(name)} in the user's or the system's configuration "
            "directory, else the reference config)",
        )


def _processes(text: str) -> int:
    """Return the number of ScanCode processes that an option gives, which is never negative."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a whole number: {text!r}") from None
    if value < 0:
        raise argparse.ArgumentTypeError(f"must be 0 or more, not {value}")
    return value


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
        "--processes",
        type=_processes,
        default=None,
        help="how many files ScanCode scans at the same time, each in a process of its own, or 0 to scan one file at "
        "a time (default: one per CPU)",
    )
    _add_config_options(scanner, configs.SCAN_CONFIG_NAMES)
    scanner.set_defaults(handler=_scan)

    determine = commands.add_parser("determine", help="apply a ruleset to license evidence")
    determine.add_argument("evidence", type=Path, help="the license evidence file")
    _add_config_options(determine, ["ruleset"])
    determine.add_argument(
        "-o", "--output", type=Path, default=None, help="where to write the determination (default: standard output)"
    )
    determine.set_defaults(handler=_determine)

    reviewer = commands.add_parser("review", help="list what needs a reader and record readings")
    reviewer.add_argument("evidence", type=Path, help="the license evidence file")
    _add_config_options(reviewer, ["ruleset"])
    reviewer.add_argument("--json", action="store_true", help="write the list as JSON in canonical form")
    reviewer.add_argument(
        "--add-reading",
        type=Path,
        default=None,
        metavar="READING",
        help="a JSON file holding a reading or a list of readings to append to the evidence, or '-' for standard input",
    )
    reviewer.add_argument(
        "--carry-readings",
        type=Path,
        default=None,
        metavar="RECORD",
        help="earlier evidence of the project whose readings to append to the evidence, each when the files it cites "
        "say the same in both",
    )
    reviewer.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="where to write the evidence with the readings added (default: the evidence file, in place)",
    )
    reviewer.set_defaults(handler=_review)

    check = commands.add_parser(
        "validate", help="check the config files named by the options, or every config file the commands would use"
    )
    _add_config_options(check, configs.CONFIG_NAMES)
    check.set_defaults(handler=_validate)

    download = commands.add_parser("fetch", help="download the data of a ruleset's sources into the cache")
    _add_config_options(download, ["ruleset"])
    download.set_defaults(handler=_fetch)

    where = commands.add_parser("config", help="print where each config file and the source data are found")
    _add_config_options(where, configs.CONFIG_NAMES)
    where.set_defaults(handler=_config)
    return top


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line and return its exit status."""
    args = parser().parse_args(argv)
    try:
        status: int = args.handler(args)
    except Exception as error:
        traceback.print_exc()
        print(f"license-classification {args.command}: internal error: {error!r}", file=sys.stderr)
        return EXIT_INTERNAL
    return status
