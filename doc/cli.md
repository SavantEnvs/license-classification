# The command line, the image, and the GitHub Action

This page is the reference for the `license-classification` command, the container image that carries it, and the
GitHub Action that runs it. The [README](../README.md) shows how to install the tool and walks through a first run.

## Commands

| Command | What it does |
| --- | --- |
| `scan TREE --commit=SHA [--repository=URL] [-o FILE] [--processes=N]` | Writes the evidence of a source tree, by default to `license-evidence.json`. |
| `determine EVIDENCE --ruleset=RULESET [-o FILE]` | Applies a ruleset to evidence and writes the determination, by default to standard output. |
| `review EVIDENCE [--ruleset=RULESET] [--json]` | Lists what in the evidence needs a reader and, with a ruleset, which open items a reading can settle. |
| `review EVIDENCE --add-reading=FILE [-o FILE]` | Appends one reading, from a file or from standard input (`-`), to the evidence, in place unless `-o` is given. |
| `validate RULESET` | Checks that a ruleset is valid. |
| `fetch RULESET` | Downloads the data of a ruleset's sources that the cache lacks, checking each file against its pinned SHA-256 digest. |

A ruleset argument is always the path of a ruleset file; there is no default ruleset and no lookup by name. The
reference ruleset is `src/license_classification/rulesets/reference.json` in a clone of the repository,
`rulesets/reference.json` inside the installed `license_classification` package, and
`/usr/share/license-classification/rulesets/reference.json` in the image.

`scan` accepts a git checkout or a plain directory. A checkout must be clean and at the given commit: scan refuses a
checkout with modified, untracked, or ignored files. The repository defaults to the checkout's `origin` remote, with
any credentials removed from the URL. For a plain directory, the commit must be a full object id, and `--repository`
is required. `scan` always runs ScanCode Toolkit, which the `scan` extra of the package installs, and it also runs
licensee when `licensee` is on the `PATH`. ScanCode prints its progress to standard error. A file that ScanCode fails
on is recorded in the evidence with ScanCode's error, and the scan continues; [evidence.md](evidence.md#the-files)
says when a ScanCode failure fails the scan instead and how licensee's reports on links and on `LICENSES/` are
recorded.

`determine` never downloads anything. It reads the data of the ruleset's sources from the cache, which `fetch` fills.
The global option `--cache-dir`, or the environment variable `LICENSE_CLASSIFICATION_CACHE_DIR`, sets where the cache
is; by default it is the user's cache directory.

Every command writes its documents in canonical form: UTF-8 JSON with sorted keys, two-space indentation, no
floating-point numbers, and a trailing newline. The same inputs therefore always give the same bytes, and the SHA-256
digest of a document identifies it.

## Exit statuses

All commands share these exit statuses:

| Status | Meaning |
| --- | --- |
| 0 | The command succeeded. For `determine`, this includes an `undetermined` result. |
| 1 | An input is invalid: a document that is not strict JSON or fails its schema or its consistency checks, an input file that cannot be read, a ruleset that fails validation, or a tree that is not the snapshot it is claimed to be. |
| 2 | Something the command needs is unavailable: git or ScanCode Toolkit is not installed, ScanCode Toolkit failed other than on single files, licensee failed or reported a file that ScanCode did not scan, a source's data is not in the cache or does not match its pinned digest, or a download, a write to the cache, or the write of the command's output failed. |
| 3 | An internal error: the evidence that `scan` produced fails its own schema or consistency checks, which is a defect of the tool. `scan` then writes no evidence. |

A usage error on the command line also exits with status 2, as is usual for Python's argument parser. So do options
that do not go together, such as `review --add-reading` with `--json`.

## The image

The image `ghcr.io/savantenvs/license-classification:<version>` contains the tool, ScanCode Toolkit, licensee, the
reference ruleset at `/usr/share/license-classification/rulesets/reference.json`, and the data of the reference
ruleset's sources, so `scan` and `determine` with the reference ruleset run in it without network access. The data's
notices and attributions are at `/usr/share/doc/license-classification/reference.NOTICE`. Its entry
point is `license-classification`. Run it as the user who owns the checkout, because git refuses to read a repository
that another user owns, and mount the working directory at the same path:

```console
$ docker run --rm --network none --user "$(id -u):$(id -g)" --volume "$PWD:$PWD" --workdir "$PWD" \
    ghcr.io/savantenvs/license-classification:0.1.0 \
    scan --commit="$(git -C cJSON rev-parse HEAD)" --output=cjson.evidence.json cJSON
cjson.evidence.json: 63 files, 65 findings
$ docker run --rm --network none --user "$(id -u):$(id -g)" --volume "$PWD:$PWD" --workdir "$PWD" \
    ghcr.io/savantenvs/license-classification:0.1.0 \
    determine --ruleset=/usr/share/license-classification/rulesets/reference.json \
    --output=cjson.determination.json cjson.evidence.json
```

A scan in the image and a scan on a host with the same versions of license-classification and of the scanning tools
write byte-identical evidence, and so do the determinations. To build the image from a clone, run
`docker build -t license-classification .`.

## The GitHub Action

The repository is also a GitHub Action. It runs `scan`, `fetch`, and `determine` in the image and needs no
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
      - run: |
          docker run --rm --entrypoint cat ghcr.io/savantenvs/license-classification:0.1.0 \
            /usr/share/license-classification/rulesets/reference.json > reference.json
      - id: licenses
        uses: SavantEnvs/license-classification@v0.1.0
        with:
          path: source
          ruleset: reference.json
      - env:
          STATUS: ${{ steps.licenses.outputs.status }}
          CLASS: ${{ steps.licenses.outputs.class }}
        run: test "$STATUS" = determined && test "$CLASS" = permissive
```

The repository is checked out into `source` so that the ruleset and the output files land beside it, since the scan
refuses a checkout with untracked files. An undetermined license does not fail the action, so the last step checks the
status. The action takes these inputs, of which only `ruleset` is required:

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | The source tree to scan, relative to the workspace. |
| `commit` | `${{ github.sha }}` | The commit the tree is checked out at. |
| `repository` | the URL of the workflow's repository | The repository recorded in the evidence. |
| `ruleset` | none | The path of the ruleset file to apply, relative to the workspace. |
| `evidence` | `license-evidence.json` | Where to write the evidence, relative to the workspace. |
| `determination` | `license-determination.json` | Where to write the determination, relative to the workspace. |
| `image` | `ghcr.io/savantenvs/license-classification:0.1.0` | The image to run. |

Every path must stay inside the workspace. The tree must be a clean checkout, so the action runs before any step that
builds in it or writes into it, and the ruleset file must not lie inside the scanned tree unless it is committed
there.

The action sets five outputs. `evidence` and `determination` are the absolute paths of the two files. `status` is
`determined` or `undetermined`. `expression` and `class` are the concluded SPDX license expression and class, and
both are empty when the status is `undetermined`. The action fails only when a command fails. An undetermined
license is a result, not a failure, so a workflow that requires a determined license checks `status` itself.

The action seeds the cache with the source data that the image carries and downloads only the data of the ruleset's
other sources, so a ruleset whose sources are those of the reference ruleset needs no network access beyond pulling
the image.
