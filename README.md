# license-classification

license-classification is for anyone who must state the license of a source tree they distribute or take in, and
who wants that statement to be auditable and reproducible under a license policy of their own choosing. A typical
user publishes or ingests many repositories and needs to say, for each one, which licenses its code carries and
whether the result is permissive, copyleft, or not open source at all.

The tool scans the files of a source tree at one commit, records what it finds, and then applies a policy file that
asks published authorities, such as the Open Source Initiative (OSI) and the Blue Oak Council, about each license
found. The result is the tree's license as an SPDX expression, such as `MIT` or `Apache-2.0 AND BSD-3-Clause`, and a
class, such as `permissive`. Every answer names the authority and the version of its data that gave it. Anything the
tool cannot settle is not guessed: it is reported as an open question for a person to answer.

The tool looks only at the files of the tree, including third-party code copied into it, and not at the packages the
project depends on. Its output is not legal advice.

**Status: pre-release.** The current version is 0.1.0, and nothing has been released yet: there is no package on
PyPI, no published container image, and no tagged GitHub Action. Until the first release, install it from the branch
named below. The project is developed in the open by SavantEnvs; issues and pull requests go to its GitHub repository.

## Terms

The tool relies on two existing license scanners. [ScanCode Toolkit](https://github.com/aboutcode-org/scancode-toolkit)
detects license texts, notices, and SPDX tags in every file. [licensee](https://github.com/licensee/licensee), the
detector GitHub uses, identifies a project's license files and serves as a second opinion when it is installed.

A **snapshot** is a source tree at one commit. Its **evidence** is a JSON file that records each license-relevant file
of the snapshot, what the scanners found in it, and its role.

A **role** says what part the code covered by a file plays. Only some roles count toward the result: a GPL test
helper does not make a library copyleft, but a GPL library compiled into it does. The scan infers each file's role
from its location; for example, `vendor/` or a git submodule gives `vendored`, and `tests/` gives `test`. The roles
are:

- `project`: the project's own code.
- `vendored`: third-party code compiled or linked into the program.
- `build`: tools and scripts used only to build, generate, or package.
- `test`: tests, test data, and fuzzing corpora.
- `docs`: documentation.
- `example`: examples.
- `optional`: components the program does not need.
- `assets`: fonts, images, sounds, and other data files.
- `unclear`: code whose role the location does not decide, such as a `contrib/` directory, or a directory inside the
  project's code with its own license file, which may be a bundled copy of another project.

A **ruleset** is the policy: one JSON file with a name and a version. It lists its **sources**, the published license
data it consults, each pinned to a version and to the digest of every file, such as version 3.29.0 of the SPDX License
List. Its **authorities** are the **questions** it asks about each license, each one with its allowed **answers**, the
sources that may answer it in order, and how each source's values translate into answers. The ruleset also says which
roles are counted and how answers combine into a class. Its **defaults** are answers that the ruleset's owner, the
person or organization maintaining it, gives where no source has one.

The **reference ruleset** ships with the tool as a reproducible baseline and a starting point for your own; it is not
a recommendation. It asks three questions: `open-source` (`yes` or `no`); for an open-source license, `copyleft`
(`maximal`, `network`, `strong`, `weak`, `none`, or `public-domain`); and for any other license, `kind` (such as
`source-available` or `non-commercial`). It counts the roles `project`, `vendored`, and `assets`. From most to least
restrictive, its classes are:

- `non-open-source`: the license is not open source.
- `maximal`: copyleft that requires sharing in more situations than network copyleft, such as the Parity Public
  License.
- `network`: copyleft that also applies when the program is used over a network, such as the AGPL.
- `strong`: copyleft that covers the whole program the code is part of, such as the GPL.
- `weak`: copyleft that covers only the licensed files or library, such as the LGPL or the MPL.
- `permissive`: no copyleft, as with MIT, or public domain.

Applying a ruleset to evidence gives a **determination**. It is `determined` when nothing is left open, and it
then gives the **concluded** license: the expression and class of the counted files. Otherwise it is `undetermined`
and lists the **open items**. Each open item is a question, such as "What is the role of the code that
src/minizip/LICENSE covers?", with the paths it concerns. The terms follow SPDX 3.0, where the license a project
states about itself is its **declared** license.

Some open items need a person to read the files, for example to say whether a directory is a bundled copy of another
project. What a reader establishes is recorded in the evidence as a **reading**, with the files it rests on, the
reader, and a date. A role reading sets the role of a path. A declared reading states the license of the snapshot or
of a file where the scanners missed it or could not read the file; it can add to what they found but never remove a
license they detected. A note records a remark and has no effect. Other open items ask about a license that no source
classifies. Only the ruleset's owner can answer those, with a default.

## Installation

The tool needs Python 3.11 or later. The `scan` extra installs ScanCode Toolkit:

```console
$ pip install 'license-classification[scan] @ git+https://github.com/SavantEnvs/license-classification@initial-implementation'
$ license-classification --version
license-classification 0.1.0
```

licensee is optional and is used when it is on the `PATH` (`gem install licensee -v 10.1.0`). Without it, the scan
runs ScanCode alone and records that only ScanCode ran. A container image with both scanners and the reference
ruleset's data can be built from a clone with `docker build -t license-classification .`; [doc/cli.md](doc/cli.md)
shows how to run it.

## Commands

- `fetch RULESET` downloads the data of a ruleset's sources into the local cache and checks each file's digest.
- `scan TREE --commit=SHA` writes the evidence of a source tree.
- `determine EVIDENCE --ruleset=RULESET` applies a ruleset to evidence and writes the determination.
- `validate RULESET` checks that a ruleset is well formed and consistent with its sources' data.
- `review EVIDENCE [--ruleset=RULESET]` lists what needs a reader; with `--add-reading=FILE`, it appends a reading to
  the evidence instead.

[doc/cli.md](doc/cli.md) gives every option and exit status.

## A first run

This example classifies [cJSON](https://github.com/DaveGamble/cJSON) with the reference ruleset. A ruleset is always
given as a file path, so the first command finds the path of the reference ruleset inside the installed package. The
second downloads its sources' data, once:

```console
$ RULESET=$(python -c 'import importlib.resources as r; print(r.files("license_classification") / "rulesets/reference.json")')
$ license-classification fetch "$RULESET"
blue-oak-copyleft: downloaded https://web.archive.org/web/20260611041939id_/https://blueoakcouncil.org/copyleft.json -> ...
...
```

`fetch` prints one line per data file; the Blue Oak Council's data comes from a pinned Internet Archive capture,
because its own URL serves changing content. Next, clone the project, scan the checkout, and apply
the ruleset:

```console
$ git clone --quiet https://github.com/DaveGamble/cJSON
$ git -C cJSON checkout --quiet 6d9f2443ab071f86e5d9b43025a40929ec41c46c
$ license-classification scan --commit="$(git -C cJSON rev-parse HEAD)" --output=cjson.evidence.json cJSON
...
cjson.evidence.json: 63 files, 65 findings
$ license-classification determine --ruleset="$RULESET" --output=cjson.determination.json cjson.evidence.json
```

ScanCode prints its progress before the last line. Without licensee, the scan says so and records 63 findings. This
is the determination, trimmed to the members that state the result:

```json
{
  "concluded": {"class": "permissive", "expression": "MIT"},
  "licenses": [
    {
      "answers": {
        "copyleft": {
          "answer": "none",
          "decided_by": {"kind": "source", "map_key": "*", "source": "blue-oak-permissive", "value": "Silver", "version": "16"}
        },
        "open-source": {
          "answer": "yes",
          "decided_by": {"kind": "source", "map_key": "osi-approved", "source": "spdx", "value": "osi-approved", "version": "3.29.0"}
        }
      },
      "class": "permissive",
      "subject": {"kind": "license", "license": "MIT"}
    }
  ],
  "open_items": [],
  "status": "determined"
}
```

For each answer, `decided_by` names the source that gave it, the version of its data, and the `value` the source
gives for the license. `map_key` is the entry of the ruleset's translation table that matched that value, where `*`
matches any value. So MIT is open source because the SPDX License List 3.29.0 marks it as OSI-approved, and it has no
copyleft because version 16 of the Blue Oak Council's list of permissive licenses includes it, rated `Silver`.

`determine` exits with status 0 whether or not the license is determined; a nonzero status means that the command
failed. A script reads the `status` member instead:

```console
$ jq -r .status cjson.determination.json
determined
```

The data cache is in the user's cache directory, `~/.cache/license-classification` on Linux, or wherever
`--cache-dir` or `LICENSE_CLASSIFICATION_CACHE_DIR` points. Only `fetch` uses the network: once it has run, `scan`,
`determine`, `validate`, and `review` work offline.

## Settling open items

[zlib](https://github.com/madler/zlib) 1.3.1 is not determined at first:

```console
$ git clone --quiet https://github.com/madler/zlib
$ git -C zlib checkout --quiet v1.3.1
$ license-classification scan --commit="$(git -C zlib rev-parse HEAD)" --output=zlib.evidence.json zlib
...
$ license-classification determine --ruleset="$RULESET" --output=zlib.determination.json zlib.evidence.json
$ jq '.open_items | length' zlib.determination.json
44
```

`review --ruleset="$RULESET" zlib.evidence.json` lists them. Forty-three ask for the role of files under `contrib/`,
which the scan leaves `unclear`. zlib's README says that this directory holds unsupported third-party contributions,
so a reader records it as `optional`, in `contrib.json`:

```json
{
  "id": "r1",
  "kind": "role",
  "path": "contrib",
  "role": "optional",
  "statement": "The README says that contrib/ holds unsupported third-party contributions; the library is built without them.",
  "files": ["README"],
  "reader": {"kind": "person", "id": "jane@example.com"},
  "date": "2026-12-08",
  "supersedes": []
}
```

```console
$ license-classification review zlib.evidence.json --add-reading=contrib.json
zlib.evidence.json: added reading r1
```

Readings are appended and never edited; a later reading replaces an earlier one by listing its id under `supersedes`.
The determination's list of licenses also shows that ScanCode found `GPL-1.0-or-later` in `FAQ`, where the text asks "Is
zlib under the GNU license?" and answers no. That match raises no question, because the reference ruleset classifies the
GPL, but it would make the result strong copyleft. A second reading, given on standard input, records `FAQ` as
documentation:

```console
$ license-classification review zlib.evidence.json --add-reading=- <<'EOF'
{"id": "r2", "kind": "role", "path": "FAQ", "role": "docs",
 "statement": "FAQ answers questions about zlib; its answer to 'Is zlib under the GNU license?' is no.",
 "files": ["FAQ"], "reader": {"kind": "person", "id": "jane@example.com"}, "date": "2026-12-08", "supersedes": []}
EOF
zlib.evidence.json: added reading r2
```

When `determine` runs again, one item is left. In `inffast.c`, ScanCode reads the phrase "use at your own risk" as
`LicenseRef-scancode-warranty-disclaimer`, which no source of the reference ruleset classifies, and `review` lists it
under "Open items only the ruleset's owner can settle". An owner who decides that such a match is harmless adds
defaults for it to their own ruleset, and under that ruleset zlib is determined as
`LicenseRef-scancode-warranty-disclaimer AND Zlib`, permissive. [doc/review.md](doc/review.md) walks through a whole
review, including a ruleset with defaults.

## How licenses combine

A file's license may itself be a choice. A file tagged `SPDX-License-Identifier: MIT OR GPL-2.0-only` keeps its `OR`
in the concluded expression, and its class is the least restrictive of the choices, here `permissive`, since the
recipient may pick MIT. The licenses of different files are joined with `AND`, and their class is the most
restrictive among them, since all of them apply. A tree with that file and an Apache-2.0 file concludes
`Apache-2.0 AND (GPL-2.0-only OR MIT)`, permissive. The determination also lists each license separately, with its
own answers, class, and files.

## How it works

The tool separates facts from policy. The evidence holds the facts about one snapshot, and the ruleset holds the
policy: whom to ask and how to rank the answers. So several organizations can classify the same evidence under their
own rulesets without scanning again, and the same evidence and ruleset always give the same determination.

For each question, the ruleset's sources are asked in the order it gives, and the first source that has an entry for the
license decides. A source with no entry does not apply, and the next one is asked. This is the first-applicable rule of
XACML 3.0, a standard for evaluating ordered policies. A default may answer only where no source does, and `validate`
rejects a default for a question that a source already answers about the same license, so an owner who disagrees with an
authority must change the order of the sources or the translation of their values, where every reader of the ruleset
sees it.

[doc/specification.md](doc/specification.md) defines the computation precisely, and this package is its reference
implementation. [doc/evidence.md](doc/evidence.md), [doc/ruleset.md](doc/ruleset.md), and
[doc/determination.md](doc/determination.md) describe each format field by field.

## Using it in GitHub Actions

The repository is also a GitHub Action that runs `scan`, `fetch`, and `determine` in the image. It becomes usable with
the first release, when the tag `v0.1.0` and the image are published. This workflow fails unless the concluded
license is determined and permissive:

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
status. [doc/cli.md](doc/cli.md#the-github-action) lists all inputs and outputs.

## Limitations

- **Location does not decide every role.** The scan cannot tell a third-party file copied among the project's own
  files from the project's code, and it leaves directories such as `contrib/` unclear. Only a reader can settle
  these, with role readings.
- **Detection is not exact.** A ScanCode match can be a few words, as in zlib's `FAQ` and `inffast.c` above, and a
  single such match in a counted file changes the result. Before relying on a surprising class, look up which files
  each license comes from in the determination, and the match behind it in the evidence.
- **Large trees take time.** ScanCode reads every file. zlib took about 25 seconds on 20 cores, and the time grows
  with the number and size of files. `scan --processes=N` sets the number of ScanCode processes.
- **One snapshot at a time.** Readings belong to the evidence of one commit. A new commit needs a new scan, and its
  readings must be recorded again.

## Why a new tool?

We needed licenses read from a tree's files rather than from package metadata, classified by published authorities
in an order the user chooses, with the source of every answer recorded and open questions instead of guesses, from a
command that runs in CI without a server.

Existing tools cover parts of this. [ORT](https://oss-review-toolkit.org/) lets users define [license
categories](https://oss-review-toolkit.org/ort/docs/configuration/license-classifications) but "does not enforce any
semantics on categories", and its policy rules are a Kotlin program rather than checkable data.
[Dependency-Track](https://docs.dependencytrack.org/usage/policy-compliance/) evaluates the licenses of SBOM components,
not of a tree's files.
[SonarQube](https://docs.sonarsource.com/sonarqube-server/2025.4/advanced-security/managing-license-profiles-and-policies)
relies on the Blue Oak Council's categories alone. [Syft](https://oss.anchore.com/docs/guides/license/) and
[Trivy](https://trivy.dev/latest/docs/scanner/license/) read licenses mainly from package metadata and apply a fixed
classification. [FOSSology](https://fossology.github.io/) is a server application, and
[ClearlyDefined](https://github.com/clearlydefined/clearlydefined/blob/master/docs/clearly.md) publishes license data
without classifying it.

license-classification reuses their work where it can: ScanCode Toolkit and licensee for detection, AboutCode's
license-expression library for SPDX expressions, the declared and concluded terms of SPDX 3.0 and CycloneDX, the
first-applicable rule of XACML 3.0, and the path-exclude reasons of ORT for its roles.
[doc/prior-art.md](doc/prior-art.md) gives the full comparison, with sources.

## Data licenses

The reference ruleset's data is published by its authors under their own terms: CC-BY-3.0 for the SPDX License List,
MIT for the FSF's license data (spdx/fsf-api), CC0-1.0 for Fedora License Data and the Blue Oak Council's lists, and
CC-BY-4.0 for the checklist data of the Open Source Automation Development Lab (OSADL) and for ScanCode LicenseDB.
`fetch` downloads the data; the package does not include it. The required notices are in
`license_classification/rulesets/reference.NOTICE`, and whoever redistributes the data must keep them with it.

## Documentation

- [doc/cli.md](doc/cli.md): the commands, exit statuses, the image, and the GitHub Action.
- [doc/evidence.md](doc/evidence.md): the evidence format, the roles, and the readings.
- [doc/ruleset.md](doc/ruleset.md): the ruleset format, validation, and the reference ruleset.
- [doc/determination.md](doc/determination.md): the determination format.
- [doc/review.md](doc/review.md): a walk-through from a first scan to a determined license.
- [doc/specification.md](doc/specification.md): the precise specification of a determination.
- [doc/prior-art.md](doc/prior-art.md): how existing tools compare, and what this one reuses.
- [doc/releasing.md](doc/releasing.md): how maintainers cut a release.

## Development

Development uses [uv](https://docs.astral.sh/uv/):

```console
$ uv sync --group dev --extra scan
$ uv run pytest -q
$ uv run mypy
$ uv run pyright
```

## License

license-classification is released under the [MIT License](LICENSE).
