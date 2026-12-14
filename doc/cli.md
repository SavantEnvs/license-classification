# The command line, the image, and the GitHub Action

This page is the reference for the `license-classification` command, the container image that carries it, and the
GitHub Action that runs it. The [README](../README.md) shows how to install the tool and walks through a first run.

## Commands

| Command | What it does |
| --- | --- |
| `scan TREE --commit=SHA [--repository=URL] [-o FILE] [--processes=N] [--core=FILE] [--scancode=FILE] [--licensee=FILE]` | Writes the evidence of a source tree's declaring files, by default to `license-evidence.json`. |
| `determine EVIDENCE [--ruleset=FILE] [-o FILE]` | Applies the ruleset to evidence and writes the determination, by default to standard output. |
| `review EVIDENCE [--ruleset=FILE] [--json]` | Lists what in the evidence needs a reader, such as contested detections and license files in which nothing was found, and the open items of the determination under the ruleset in three lists: the items a reading settles, the items the ruleset's owner settles with a default, and the item of a project that declares no license. |
| `review EVIDENCE --add-reading=FILE [--ruleset=FILE] [-o FILE]` | Appends a reading, or a JSON array of readings, from a file or from standard input (`-`), to the evidence, in place unless `-o` is given, and refuses readings that together make a determined project undetermined or change nothing in the determination. |
| `review EVIDENCE --carry-readings=RECORD [--ruleset=FILE] [--json] [-o FILE]` | Appends to the evidence, in place unless `-o` is given, the readings of RECORD, earlier evidence of the project, whose cited files say the same in both, judges them together as `--add-reading` does, and reports for each reading of RECORD whether it carried and, if not, why. |
| `validate [--ruleset=FILE] [--core=FILE] [--scancode=FILE] [--licensee=FILE]` | Checks that the files named by the options are valid, or, with no option, every config file the commands would use. |
| `fetch [--ruleset=FILE]` | Downloads the data of the ruleset's sources that no local copy holds, checking each file against its pinned SHA-256 digest. |
| `config [--ruleset=FILE] [--core=FILE] [--scancode=FILE] [--licensee=FILE]` | Prints where each config file and the source data are found. |

## Configuration

Each component reads its own config file: the ruleset reads `ruleset.json`, the tool's own core reads `core.json`, which
decides which files declare the project's license and of which kind, and the two evidence providers read their own
files, ScanCode Toolkit `scancode.json` and licensee `licensee.json`, each with the provider's options and its rules of
evidence. Each file is found at the first of these locations where it exists:

1. the path given by the option `--ruleset`, `--core`, `--scancode`, or `--licensee`;
2. `~/.config/license-classification/`, or `$XDG_CONFIG_HOME/license-classification/` when that variable is set;
3. `license-classification/` under each directory of `$XDG_CONFIG_DIRS`, which is `/etc/xdg` unless set;
4. the reference configs inside the installed package, in `license_classification/configs/`.

A file found at a location is used even when it is invalid: the command then fails with status 1 instead of falling back
to the next location, and so does an option that names a missing file. The evidence keeps a copy of the core config and
of each provider's config, and the determination records the ruleset's name, version, and digest, so a config taken from
a default location always shows in the result. Both record a config by its content, never by the path at which it was
found, so the same configs give the same bytes on every machine. [specification.md](specification.md#11-configuration)
gives every member of each file and the exact rules.

The reference configs are the reference ruleset, which hears ScanCode and then licensee; a core config whose patterns
match the conventional names of license files, such as `LICENSE`, `COPYING`, and `NOTICE`, and leave out source files
such as `license.py`, and which takes the root's license files, README files, and package manifests as the files that
declare the project's license; `scancode.json` with a minimum license score of 0, a timeout of 600 seconds per file,
and the rules of evidence S1 to S7; and `licensee.json` with a confidence threshold of 70 and the rules of evidence L1
and L2 ([evidence.md](evidence.md#rules-of-evidence)).

`config` shows where each file a command would use is, with the step that found it in parentheses: `option`, `user`,
`system`, or `package`. Its last lines are the places the source data is read from, in order: the cache and then the
data directories. In the image:

```console
$ license-classification config
ruleset: /etc/xdg/license-classification/ruleset.json (system)
core: /etc/xdg/license-classification/core.json (system)
scancode: /etc/xdg/license-classification/scancode.json (system)
licensee: /etc/xdg/license-classification/licensee.json (system)
sources: /tmp/.cache/license-classification/sources (cache)
sources: /usr/local/share/license-classification/sources (data)
sources: /usr/share/license-classification/sources (data)
```

Options that do not change the result, such as `--processes` and `--cache-dir`, are not config and are not recorded.

`scan` accepts a git checkout or a plain directory. A checkout must be clean and hold the tree of the given commit:
`scan` refuses a checkout whose `HEAD` has a different tree, and one with modified, untracked, or ignored files. It
compares trees, not commits, so a checkout at another commit with the same tree passes, and the evidence records the
given commit. A directory inside a git working tree other than its top level is refused; copy the directory out of the
working tree to scan it as a plain directory. The repository defaults to the checkout's `origin` remote, with any
credentials removed from the URL. For a plain directory, the commit must be a full object id, and `--repository` is
required. `scan` reads only the files that declare the project's license, such as `LICENSE`, the README, the license
field of a `package.json`, and the files they refer to, and takes a few seconds whatever the size of the tree
([evidence.md](evidence.md#the-declaring-files)). `scan` always runs ScanCode Toolkit, which the `scan` extra of the
package installs, inside its own process, and it also runs licensee over the declaring files when `licensee` is on the
`PATH`. `--processes=N` sets how many files ScanCode scans at the same time, each in a process of its own, one per CPU
by default; `--processes=0` scans one file at a time, and a negative number is a usage error. ScanCode needs a
package-index cache that it can write; `scan` gives it the directory named by `SCANCODE_PACKAGE_INDEX_CACHE`, or
`license-classification/scancode-package-index` under the user's cache directory when that variable is unset. A file
that ScanCode fails on, takes longer than the timeout on, or crashes on is recorded in the evidence with an error, and
the scan continues; [evidence.md](evidence.md#the-files) says when a failure fails the scan instead and how licensee's
reports on `LICENSES/` are recorded.

`determine` never downloads anything. It reads the data of the ruleset's sources from the cache, which `fetch` fills,
and then from the data directories, `license-classification/sources` under each directory of `$XDG_DATA_DIRS`
(`/usr/local/share` and `/usr/share` unless set), and it uses the first copy of each file that matches its pinned
digest. The global option `--cache-dir`, or the environment variable `LICENSE_CLASSIFICATION_CACHE_DIR`, sets where the
cache is; by default it is `license-classification/sources` in the user's cache directory, `~/.cache` on Linux.
`fetch` writes only to the cache, and only the files that no location already holds.

`determine` warns on standard error when the version of ScanCode Toolkit that wrote the evidence differs from the
version of the ScanCode LicenseDB data that the ruleset pins. The determination still treats as unknown the identifiers
that the evidence marks, while `validate` checks the ruleset's defaults against the identifiers that its own data marks,
so after an upgrade of one and not the other the two can disagree; the warning changes neither the result nor the exit
status.

`review` lists the open items of the determination under the configured ruleset, so it needs the ruleset's source
data, as `determine` does. `review --add-reading` reads the ruleset and its source data too, because it determines
the evidence with and without the new readings. The file holds one reading as a JSON object, or several as a JSON array
of such objects, which are appended in order and judged together: the command compares the determination before the
first with the determination after the last, and records all of them or none. It refuses readings that make a
determined project undetermined, and readings, at least one of them a role or declared reading, that change nothing in
the determination: not its subjects, roles, open items, or concluded license, nor the licenses of any counted file.
Every other change is recorded, also one that settles an open item and raises another. Each reading of an array is
still checked on its own against the schema and the rules of the evidence, and a problem in it is reported under its
position in the array, such as `/1: a second reading with the id 'r1'`.
[specification.md](specification.md#615-adding-a-reading) gives the exact rule.

`review --carry-readings=RECORD` takes the readings of RECORD, earlier evidence of the same project, usually of an
earlier commit, to the evidence of another snapshot. An active reading carries, together with the readings it
supersedes, when every file that they cite is a declaring file of both at the same path, with the same text digest or
the same nonempty set of detection digests, which are the digests of what the providers detected, of every provider and
every verdict. So a reading of a README carries when only lines outside its license statements changed, unless licensee
reported a license in the README: licensee gives its detection the digest of the whole file, as every provider does in a
license file, so such a file carries only when its text is unchanged. A reading of a file that was renamed, removed, or
reworded does not carry. The carried readings are copied as written, their readers included, and judged together by the
check of `--add-reading`, so they are recorded all together or not at all, and when they are refused the command exits
with status 1 and writes nothing. The command does not check that RECORD is of the same repository. It prints one line
for each reading of RECORD:

```text
Readings carried from the stored evidence: 1 of 3
  r1: not carried with r2, which supersedes it
  r2: not carried: README.md has neither the text nor the detections that it has in the stored evidence
  r3: carried
license-evidence.json: carried readings r3
```

A reason names the cited file and the condition that fails: the file is not a declaring file of the stored evidence,
it is not a declaring file of the evidence, or it has neither the text nor the detections that it has in the stored
evidence. When no reading carries, the evidence is left as it is, or copied unchanged to the file that `-o` names, and
the command exits with status 0, since a reading that stays behind is a result for a reader to act on, not an error.
With `--json`, the command writes the same report as one canonical JSON object and leaves out the last line:
`record` holds the `sha256` and the `snapshot` of RECORD, and `readings` holds one object for each of its readings, in
recorded order, with the reading's `id` and `carried`, true or false. An active reading also has `stale`, the cited
paths that kept it from carrying, each with the `reading` that cites it, the `path`, and the `condition`, which is
`unrecorded`, `missing`, or `changed`, in the order of the three reasons above; a superseded reading has instead
`superseded_by`, the active reading that it carries with or stays behind with.
[specification.md](specification.md#616-carrying-readings-to-another-snapshot) gives the exact rule.

All three forms of `review` take the ruleset given with `--ruleset`, and without that option they find it at the
locations above, as the other commands do. `review` reads no other config.

Every command writes its documents in canonical form: UTF-8 JSON with sorted keys, two-space indentation, no
floating-point numbers, and a trailing newline. The same inputs therefore always give the same bytes, and the SHA-256
digest of a document identifies it.

## Exit statuses

All commands share these exit statuses:

| Status | Meaning |
| --- | --- |
| 0 | The command succeeded. For `determine`, this includes an `undetermined` result. |
| 1 | An input is invalid: a document that is not strict JSON or fails its schema or its consistency checks, an input file that cannot be read, a config file that is invalid or that an option names but does not exist, a ruleset that fails validation, a reading that `review --add-reading` refuses, carried readings that `review --carry-readings` refuses, a tree that is not the snapshot it is claimed to be, a directory inside a git working tree other than its top level, or a tree in which a file that the evidence would record has a name that is not UTF-8. |
| 2 | Something the command needs is unavailable: git or ScanCode Toolkit is not installed, ScanCode Toolkit failed other than on single files, licensee failed or reported a file that is not a declaring file, a provider gave an answer in a form that the scan does not read, no local copy of a source's data file matches its pinned digest, or a download, a write to the cache, or the write of the command's output failed. |
| 3 | An internal error, which is a defect of the tool: the evidence that `scan` produced fails its own schema or consistency checks, or would record ScanCode Toolkit's answer about one file under the path of another, or holds a declaring file whose name contains a backslash, which ScanCode Toolkit reads as a separator, or a command failed in a way that the tool does not expect, in which case it prints the Python traceback. `scan` then writes no evidence. |

A usage error on the command line also exits with status 2, as is usual for Python's argument parser. So do options
that do not go together, such as `review --add-reading` with `--json` or with `--carry-readings`.

## The image

The image `ghcr.io/savantenvs/license-classification:<version>` contains the tool, ScanCode Toolkit, licensee, the
reference configs in `/etc/xdg/license-classification/`, and the data of the reference ruleset's sources in
`/usr/share/license-classification/sources`, a data directory, so `scan` and `determine` with the reference ruleset run
in it without network access. It sets `SCANCODE_PACKAGE_INDEX_CACHE` to a directory that every user may write, where
ScanCode's package-index cache is built when the image is built. The data's notices and attributions are at
`/usr/share/doc/license-classification/reference.NOTICE`. Its entry point is `license-classification`. Run it as the
user who owns the checkout, because git refuses to read a repository that another user owns, and mount the working
directory at the same path:

```console
$ docker run --rm --network none --user "$(id -u):$(id -g)" --volume "$PWD:$PWD" --workdir "$PWD" \
    ghcr.io/savantenvs/license-classification:0.1.0 \
    scan --commit="$(git -C cJSON rev-parse HEAD)" --output=cjson.evidence.json cJSON
cjson.evidence.json: 2 files, 4 findings
$ docker run --rm --network none --user "$(id -u):$(id -g)" --volume "$PWD:$PWD" --workdir "$PWD" \
    ghcr.io/savantenvs/license-classification:0.1.0 \
    determine --output=cjson.determination.json cjson.evidence.json
```

A scan in the image and a scan on a host with the same versions of license-classification and of the providers,
and with configs of the same content, write byte-identical evidence, although the image finds its reference configs
under `/etc/xdg/license-classification/` and the host finds them inside the package. The determinations are likewise
byte-identical. To build the image from a clone, run `docker build -t license-classification .`.

## The GitHub Action

The repository is also a GitHub Action. It runs `scan`, `fetch`, and `determine` in the image, and between them
`review --carry-readings` when the input `readings-from` is set, and needs no
credentials. It becomes usable with the first release, when the tag `v0.1.0` and the image are published. This
workflow fails unless the concluded license is determined and permissive:

```yaml
name: Licenses
on: [push, pull_request]
permissions:
  contents: read
jobs:
  licenses:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
        with:
          path: source
          persist-credentials: false
      - id: licenses
        uses: SavantEnvs/license-classification@v0.1.0
        with:
          path: source
      - env:
          STATUS: ${{ steps.licenses.outputs.status }}
          CLASS: ${{ steps.licenses.outputs.class }}
        run: test "$STATUS" = determined && test "$CLASS" = permissive
```

The repository is checked out into `source` so that the output files, and any config files, land beside it, since the
scan refuses a checkout with untracked files. Without config inputs, the action uses the reference configs of the
image. An undetermined license does not fail the action, so the last step checks the status. The action takes these
inputs, none of them required:

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | The top level of the checkout to scan, relative to the workspace. |
| `commit` | `${{ github.sha }}` | The commit the tree is checked out at. |
| `repository` | the URL of the workflow's repository | The repository recorded in the evidence. |
| `ruleset` | the image's reference ruleset | The path of the ruleset file to apply, relative to the workspace. |
| `core` | the image's reference `core.json` | The path of the core config for the scan, relative to the workspace. |
| `scancode` | the image's reference `scancode.json` | The path of ScanCode Toolkit's config, relative to the workspace. |
| `licensee` | the image's reference `licensee.json` | The path of licensee's config, relative to the workspace. |
| `readings-from` | none | The path of earlier evidence of the project, relative to the workspace, whose readings `review --carry-readings` carries into the new evidence before `determine` runs. It must name another file than `evidence`, since the scan overwrites that file, and the action fails before scanning when the two resolve to the same file. |
| `evidence` | `license-evidence.json` | Where to write the evidence, relative to the workspace. |
| `determination` | `license-determination.json` | Where to write the determination, relative to the workspace. |
| `image` | `ghcr.io/savantenvs/license-classification:0.1.0` | The image to run. |

Every path must stay inside the workspace. `path` must be the top level of a checkout, since `scan` refuses any other
directory inside a git working tree, and the checkout must be clean, so the action runs before any step that builds in
it or writes into it, and a config file must not lie inside the scanned tree unless it is committed there.

The action sets five outputs. `evidence` and `determination` are the absolute paths of the two files. `status` is
`determined` or `undetermined`. `expression` and `class` are the concluded SPDX license expression and class, and
both are empty when the status is `undetermined`. The action fails only when a command fails. An undetermined
license is a result, not a failure, so a workflow that requires a determined license checks `status` itself.

The image carries the data of the reference ruleset's sources in a data directory, and the action's `fetch` downloads
only the data of the ruleset's other sources, so a ruleset whose sources are those of the reference ruleset needs no
network access beyond pulling the image.
