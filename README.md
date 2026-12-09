# license-classification

The license of a repository is often unknown or recorded wrongly. Package metadata may name no license or the wrong
one, and a source tree often bundles third-party code under other licenses. Even when the licenses are known, whether
a license counts as copyleft, or as open source at all, is a judgement that different organizations make
differently.

license-classification is a command-line tool that answers these questions for one source tree in a way anyone can
check. It scans the tree at one commit and records what it finds as **evidence**. It then applies a **ruleset**, a
JSON file that consults published authorities, such as the Open Source Initiative (OSI) and the Blue Oak Council, in
a fixed order, and it classifies the tree's license, for example as permissive or as strong copyleft. Every answer
cites where it came from: a source and the version of its data, or a decision that the ruleset records. What no
authority answers is not guessed: it is left open and stated as a question for a person to settle.

The tool looks at the files of the tree itself, including code bundled into it, and not at the packages the project
depends on. Its output is not legal advice. The result is a JSON **determination** that gives the concluded SPDX
license expression and its class, or lists the questions that are still open.

The current version is 0.1.0. Every document the tool writes carries a `schema_version`, which is 1.

## Installation

The tool needs Python 3.11 or later. Install it with pip, together with ScanCode Toolkit, which the `scan` extra
brings in. It is not on PyPI, so pip installs it from the repository. Until the first pull request is merged, the
code is on the branch `initial-implementation`:

```console
$ pip install 'license-classification[scan] @ git+https://github.com/SavantEnvs/license-classification@initial-implementation'
$ license-classification --version
license-classification 0.1.0
```

After the merge, the same command without `@initial-implementation` installs from the default branch.

The scan also runs [licensee](https://github.com/licensee/licensee) when it is on the `PATH`. licensee is a Ruby gem,
and `gem install licensee -v 10.1.0` installs the version that the image carries. Without licensee, the scan runs
ScanCode alone and records that only ScanCode ran.

The tool is also packaged as a container image, `ghcr.io/savantenvs/license-classification:<version>`, with ScanCode,
licensee, the reference ruleset, and its data inside. The image is published with the first release; until then,
`docker build -t license-classification .` in a clone builds it. [doc/cli.md](doc/cli.md#the-image) shows how to run
it.

## A first run

This example classifies [cJSON](https://github.com/DaveGamble/cJSON) at one commit with the reference ruleset, which
ships inside the package. Every command that applies a ruleset takes the path of a ruleset file, so the first command
finds that path. The second downloads the published data that the ruleset consults into a local cache, once:

```console
$ RULESET=$(python -c 'import importlib.resources as r; print(r.files("license_classification") / "rulesets/reference.json")')
$ license-classification fetch "$RULESET"
blue-oak-copyleft: downloaded https://web.archive.org/web/20260611041939id_/https://blueoakcouncil.org/copyleft.json -> ...
...
spdx: downloaded https://raw.githubusercontent.com/spdx/license-list-data/v3.29.0/json/exceptions.json -> ...
```

Then clone the project, scan the checkout, and apply the ruleset to the evidence:

```console
$ git clone --quiet https://github.com/DaveGamble/cJSON
$ git -C cJSON checkout --quiet 6d9f2443ab071f86e5d9b43025a40929ec41c46c
$ license-classification scan --commit="$(git -C cJSON rev-parse HEAD)" --output=cjson.evidence.json cJSON
...
cjson.evidence.json: 63 files, 65 findings
$ license-classification determine --ruleset="$RULESET" --output=cjson.determination.json cjson.evidence.json
```

The output is trimmed: `fetch` prints one line per data file, and ScanCode prints its progress before the last line
of `scan`. This is the determination, trimmed to the members that state the result:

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

cJSON's license is MIT, and its class is permissive. MIT is open source because version 3.29.0 of the SPDX License
List marks it as approved by the OSI, and it is not copyleft because version 16 of the Blue Oak Council's license list
rates it as permissive (`Silver`).

When something is left open, the status is `undetermined`, and each open item is a question. For a small test
project that bundles a copy of minizip, one of them reads:

```json
{
  "kind": "role",
  "paths": ["src/minizip/LICENSE"],
  "question": "What is the role of the code that src/minizip/LICENSE covers?",
  "subject": "src/minizip/LICENSE",
  "topic": "role"
}
```

[doc/review.md](doc/review.md) follows that project from its first scan to a determined license.

## How it works

### Snapshots and evidence

A license is not a property of a repository but of a **snapshot**, which is the source tree at one commit. The
evidence records what the snapshot contains: each license-relevant file with the SHA-256 digest of its content, what
ScanCode and licensee found in it, and the role of the code it covers. A license is named by its SPDX identifier, or
by `LicenseRef-scancode-<key>` when ScanCode knows it and SPDX does not. A text that looks like a license but matches
no published license is recorded as unknown, by the digest of the text, and is never given an invented name.

The evidence identifies its snapshot by repository, commit, and git tree object id, and it depends only on the
snapshot and on the versions of the scanning tools, never on a ruleset. A snapshot is therefore scanned once, and its
evidence can be classified under any number of rulesets. To keep the evidence true to the commit, `scan` refuses a
checkout with modified, untracked, or ignored files. [doc/evidence.md](doc/evidence.md) describes every field.

### Roles

Not every license in a tree applies to the program built from it. A test helper under the GPL does not make a
permissive library copyleft, but a vendored copy of a GPL library compiled into it does. The scan therefore gives
each file a **role**, inferred from its location: `project`, `vendored`, `build`, `test`, `docs`, `example`,
`optional`, `assets`, or `unclear`. For example, a file under `vendor/` or in a git submodule is `vendored`, and a
file under `tests/` is `test`. A directory inside the project's code that holds its own license file is `unclear`,
because it may be a bundled copy of another project, but the location alone does not show it.

A ruleset names the **counted roles**, the roles whose licenses make up the concluded license. The licenses of the
other roles are recorded but do not count, and a file in the `unclear` role leaves the result open until a role
reading (see below) settles it. The ruleset itself never gives the role of a path: a role is a fact about one project,
so a project's roles are specialized in its own evidence, with role readings.
[doc/evidence.md](doc/evidence.md#roles) lists the rules that assign roles and their limits.

### Rulesets

A ruleset is one JSON file, with a name and a version, that holds everything that turns evidence into a license. Its
parts are:

- **Sources**: the published data it consults, each pinned to a version and to the URL and SHA-256 digest of every
  data file, such as the SPDX License List 3.29.0 or the Blue Oak Council's license list, version 16.
- **Authorities**: the questions asked of each license, such as "Is it open source?" and "How strong is its
  copyleft?". Each question lists its allowed answers, the sources that answer it in order, and how each source's
  values map onto the answers.
- **Combination**: how a license's answers give it a **class**, such as `permissive` or `strong`, how the classes
  rank, how `AND` and `OR` in a license expression combine classes, and which roles are counted.
- **Defaults**: answers chosen by the ruleset's owner, the person or organization that maintains the ruleset, for
  questions that no source answers about a license or an unrecognized text. Each default carries a reason and a
  reference to where the owner stated it.

This is how the tool decides whether a license is copyleft: it does not decide it; the ruleset's authorities do. For
each question, the sources are asked in order, and the first source that has an entry for the license with a value
the ruleset maps decides the answer. A source with no entry for the license does not apply to it, and the walk moves
on to the next. This is the first-applicable algorithm of XACML 3.0, the OASIS standard for access-control
policies. When no source answers, a default may answer. When no default answers either, the question stays open.

A default may only fill a gap. `validate` reads the sources' data and rejects a ruleset in which a default answers a
question that a source already answers for the same license, so an owner who disagrees with an authority must change
the order of the sources or their mappings, where every reader of the ruleset sees it.
[doc/review.md](doc/review.md#the-determination-under-two-rulesets) shows a ruleset of a made-up company, Acme, whose
defaults settle a license text that no authority knows.

The **reference ruleset** ships with the tool as an example and a baseline that anyone can reproduce; it is not a
recommendation. It asks whether a license is open source (the OSI, by way of the SPDX License List, then the Free
Software Foundation, Fedora, and ScanCode LicenseDB), how strong its copyleft is (the Blue Oak Council's copyleft guide
and license list, then the Open Source Automation Development Lab (OSADL), then ScanCode LicenseDB), and, for a license
that is not open source, what kind it is (ScanCode LicenseDB). Its classes rank from most to least restrictive as
`non-open-source`, `maximal`, `network`, `strong`, `weak`, and `permissive`. It counts the roles `project`,
`vendored`, and `assets`, and it has no defaults. To write your own, start from a copy of it.
[doc/ruleset.md](doc/ruleset.md) describes every field and walks through the reference ruleset's choices.

### Determinations

Applying a ruleset to evidence gives a determination. It names the ruleset by name, version, and digest and the
evidence by digest, and for each license in the counted roles it records each answer with the source, version, and
value that decided it. The same evidence and the same ruleset always give a byte-identical determination, on any
machine.

A determination is `determined` when nothing is left open. It then gives the **concluded** license, an SPDX
expression of the licenses of all counted files joined by `AND`, and its class. Otherwise it is `undetermined`, and
it lists the **open items**, each a question with the paths it concerns. The terms follow SPDX 3.0: the license a
project states about itself is its **declared** license, and the license a ruleset concludes for the snapshot is its
concluded license. [doc/determination.md](doc/determination.md) describes every field, and
[doc/specification.md](doc/specification.md) defines the computation precisely enough to implement it independently;
this package is its reference implementation.

### Readings and review

Some open items need someone to read the files: whether a directory is a bundled copy of another project, which
license an unrecognized text stands for, or which license applies where a tool could not read a file. A **reading**
records what a person or an automated reader established, with the files it rests on, the reader, and a date. A role
reading sets the role of a path. A declared reading states the declared license of the snapshot or of a path; it can
complete what the tools found, but never remove a license a tool detected. A note records a statement with no effect.
Readings are added to the evidence and are never edited; a newer reading supersedes an older one.

`review` lists what in the evidence needs a reader, and, given a ruleset, which open items a reading can settle and
which only the ruleset's owner can settle with a default. `review --add-reading` appends a reading to the evidence.
[doc/review.md](doc/review.md) walks through a whole review, and [doc/evidence.md](doc/evidence.md#the-readings)
gives the rules for how readings take effect.

## Using it in GitHub Actions

The repository is also a GitHub Action that runs the scan and the determination in the image. The `ruleset` input is
required and must be a file in the workspace. This workflow checks the repository out into a subdirectory, copies the
reference ruleset out of the image next to it, and fails unless the concluded license is determined and permissive:

```yaml
name: Licenses

on:
  push:
  pull_request:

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
      - name: Copy the reference ruleset out of the image
        run: |
          docker run --rm --entrypoint cat ghcr.io/savantenvs/license-classification:0.1.0 \
            /usr/share/license-classification/rulesets/reference.json > reference.json
      - id: licenses
        uses: SavantEnvs/license-classification@v0.1.0
        with:
          path: source
          ruleset: reference.json
      - uses: actions/upload-artifact@v7
        with:
          name: licenses
          path: |
            ${{ steps.licenses.outputs.evidence }}
            ${{ steps.licenses.outputs.determination }}
      - name: Require a determined, permissive license
        env:
          STATUS: ${{ steps.licenses.outputs.status }}
          EXPRESSION: ${{ steps.licenses.outputs.expression }}
          CLASS: ${{ steps.licenses.outputs.class }}
        run: |
          echo "status=$STATUS expression=$EXPRESSION class=$CLASS"
          test "$STATUS" = determined
          test "$CLASS" = permissive
```

The checkout goes into `source` because the scan refuses a tree with untracked files, and the ruleset and the two
output files are written next to it rather than into it. For the same reason, the action runs before any step that
builds in the checkout. A repository that commits its own ruleset can scan the default path `.` and pass the
ruleset's path in the checkout. An undetermined license does not fail the action; the last step checks the status
itself. The tag `v0.1.0` and the image appear with the first release. [doc/cli.md](doc/cli.md#the-github-action)
lists the action's inputs and outputs.

## Why a new tool?

license-classification was written for an organization that distributes source code to recipients who apply their
own license policies. That use needs evidence read from the source files of one snapshot rather than from package
metadata; for each question, an ordered list of published authorities pinned by version, with the source behind every
answer recorded; owner decisions confined to the gaps the authorities leave; one evidence file reinterpreted under
many rulesets with byte-identical results; and open questions instead of guesses, from a command that runs in a CI
job without a server or credentials.

Existing tools cover parts of this. [ORT](https://oss-review-toolkit.org/) lets users define
[license categories](https://oss-review-toolkit.org/ort/docs/configuration/license-classifications) but "does not
enforce any semantics on categories", and its policy rules are a Kotlin program rather than checkable data.
[Dependency-Track](https://docs.dependencytrack.org/usage/policy-compliance/) evaluates the licenses of SBOM
components, not of a tree's files.
[SonarQube](https://docs.sonarsource.com/sonarqube-server/2025.4/advanced-security/managing-license-profiles-and-policies)
relies on the Blue Oak Council's categories alone. [Syft](https://oss.anchore.com/docs/guides/license/) and
[Trivy](https://trivy.dev/latest/docs/scanner/license/) read licenses mainly from package metadata and apply a fixed
classification. [FOSSology](https://fossology.github.io/) is a server application, and
[ClearlyDefined](https://github.com/clearlydefined/clearlydefined/blob/master/docs/clearly.md) publishes license data
without classifying it.

license-classification reuses their work wherever it can: ScanCode Toolkit and licensee for detection, AboutCode's
license-expression library for SPDX expressions, the declared and concluded terms of SPDX 3.0 and CycloneDX, the
first-applicable algorithm of XACML 3.0, and ORT's path-exclude reasons for its roles.
[doc/prior-art.md](doc/prior-art.md) gives the full comparison, with sources.

## Data licenses and attribution

The data that the reference ruleset reads is published by its authors under their own terms: CC-BY-3.0 for the SPDX
License List, MIT for spdx/fsf-api, CC0-1.0 for Fedora License Data and the Blue Oak Council's lists, and CC-BY-4.0
for OSADL's checklist data and ScanCode LicenseDB. The tool reads from each file only the value it gives for each
license.

The package does not include that data; `fetch` downloads it into the cache. The image does include it, at
`/usr/share/license-classification/sources`, and it carries the notices that the data's licenses require at
`/usr/share/doc/license-classification/reference.NOTICE`. The same notices are in the package, at
`license_classification/rulesets/reference.NOTICE`. Whoever redistributes the cached data must keep those notices
with it.

## Documentation

- [doc/cli.md](doc/cli.md): the commands, their exit statuses, the image, and the GitHub Action's inputs and outputs.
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
$ uv sync --group dev
$ uv run pytest -q
$ uv run mypy
$ uv run pyright
```

CI runs the tests on Python 3.11 and 3.13. To run them on Python 3.11 locally without replacing the development
environment, give uv a separate environment:

```console
$ UV_PROJECT_ENVIRONMENT=/tmp/license-classification-3.11 uv run --python 3.11 --group dev pytest -q
```

Tests marked `network` download the reference ruleset's data and run only when
`LICENSE_CLASSIFICATION_NETWORK_TESTS=1` is set. Tests marked `scancode` run ScanCode Toolkit and are skipped when the
`scan` extra is not installed; CI runs them in the image's `test` stage:

```console
$ docker build --target test -t license-classification:test .
$ docker run --rm --network none license-classification:test
```

The schemas are in `src/license_classification/schemas/`, the reference ruleset in
`src/license_classification/rulesets/`, and the role rules in `src/license_classification/roles.py`.

## License

license-classification is released under the [MIT License](LICENSE).
