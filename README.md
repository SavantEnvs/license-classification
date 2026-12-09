# license-classification

license-classification determines the license of a source tree. It extracts license evidence from the files at one
commit, and it concludes a license by applying a ruleset to that evidence.

## How did you decide which license is copyleft?

We did not decide it. Licenses are detected from the source code at the commit we build, with
[ScanCode Toolkit](https://github.com/aboutcode-org/scancode-toolkit) and
[licensee](https://github.com/licensee/licensee). They are then classified by applying a ruleset. The reference
ruleset, which ships with this tool, consults published authorities in a fixed order: the Open Source Initiative
(OSI), the Free Software Foundation (FSF), Fedora, the Blue Oak Council, the Open Source Automation Development Lab
(OSADL), and ScanCode's LicenseDB. For each question, the first authority that has an answer for a license decides.

Every determination cites the source and the version behind each answer. For example, a determination states that
MIT is open source because version 3.29.0 of the SPDX License List marks it as OSI-approved, and that it is not
copyleft because version 16 of the Blue Oak Council's license list rates it as permissive. Where a later authority
disagrees with the one that decided, the determination records the disagreement next to the answer.

We make no license decisions ourselves. Where the authorities are silent, the owner of the ruleset decides, and the
ruleset records that decision as data, with its reason and a reference to where the owner stated it. Validation
rejects a ruleset in which such a decision overrides an answer that an authority gives.

## The idea

A license is not a property of a repository. It is the result of applying a ruleset to evidence about a snapshot,
which is the source tree at one commit.

The tool keeps these two inputs apart. The **evidence** records what the snapshot contains: which files carry license
text, what ScanCode and licensee found in each, and the role of the code each file covers, such as the project's own
code or a test. It depends only on the snapshot and on the versions of the scanning tools, so it is computed once.
The **ruleset** records everything that turns evidence into a license: the published sources it consults, pinned by
version and checksum; the order in which they answer each question; how the licenses of a project combine; and the
owner's answers where no source answers. Applying a ruleset to evidence gives a **determination**.

Because the evidence does not depend on any ruleset, the same evidence can be reinterpreted under any ruleset without
scanning again, and the result is reproducible: the same evidence and the same ruleset always produce a
byte-identical determination, on any machine. A determination may also be incomplete. When the evidence and the
ruleset leave something open, such as a license text that no authority recognizes, the determination says
`undetermined` and lists each open item as a question that someone can answer.

## Quick start

### The command line

The package needs Python 3.11 or later. Scanning also needs ScanCode Toolkit, which the `scan` extra installs, and it
runs licensee as well when licensee is on the `PATH`. The other commands need neither tool. From a clone of this
repository:

```console
$ uv sync --extra scan
$ uv run license-classification --version
license-classification 0.1.0
```

With pip, `pip install '.[scan]'` installs the same into the active environment. licensee is a Ruby gem, and
`gem install licensee -v 10.1.0` installs the version that the image carries. Without licensee, scan runs ScanCode
alone, and the evidence lists only ScanCode among the tools that ran.

Every command that applies a ruleset takes the path of its file; there is no default ruleset. The reference ruleset
is at `src/license_classification/rulesets/reference.json` in a clone, and at `rulesets/reference.json` inside the installed `license_classification` package. A
ruleset reads the data of its sources from a local cache, which `fetch` fills once:

```console
$ license-classification fetch src/license_classification/rulesets/reference.json
blue-oak-copyleft: downloaded https://web.archive.org/web/20260611041939id_/https://blueoakcouncil.org/copyleft.json -> ...
...
spdx: downloaded https://raw.githubusercontent.com/spdx/license-list-data/v3.29.0/json/exceptions.json -> ...
```

Then scan a clean checkout and apply the reference ruleset to the evidence:

```console
$ git clone --quiet https://github.com/DaveGamble/cJSON
$ git -C cJSON checkout --quiet 6d9f2443ab071f86e5d9b43025a40929ec41c46c
$ license-classification scan --commit="$(git -C cJSON rev-parse HEAD)" --output=cjson.evidence.json cJSON
cjson.evidence.json: 63 files, 65 findings
$ license-classification determine --ruleset=src/license_classification/rulesets/reference.json \
    --output=cjson.determination.json cjson.evidence.json
```

The determination concludes `MIT`, in the class `permissive`, with no open items.

### The image

The image `ghcr.io/savantenvs/license-classification:<version>` contains the tool, ScanCode Toolkit, licensee, the
reference ruleset at `/usr/share/license-classification/rulesets/reference.json`, and the data of its sources, so scan and determine run in it without network access. Run the image
as the user who owns the checkout, because git refuses to read a repository that another user owns:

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

A scan in the image and a scan on a host with the same tool versions write byte-identical evidence, and so do the
determinations.

### The GitHub Action

The repository is also a GitHub Action. It runs scan and determine in the image and needs no credentials:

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
          persist-credentials: false
      # Scan refuses a tree with modified, untracked, or ignored files, so this step runs before any step
      # that builds in or writes into the checkout.
      # The ruleset is a file of the checkout, such as a copy of the reference ruleset.
      - id: licenses
        uses: savantenvs/license-classification@v0.1.0
        with:
          ruleset: licenses/ruleset.json
      - uses: actions/upload-artifact@v7
        with:
          name: licenses
          path: |
            ${{ steps.licenses.outputs.evidence }}
            ${{ steps.licenses.outputs.determination }}
      - name: Require a concluded license that is not copyleft
        env:
          STATUS: ${{ steps.licenses.outputs.status }}
          EXPRESSION: ${{ steps.licenses.outputs.expression }}
          CLASS: ${{ steps.licenses.outputs.class }}
        run: |
          echo "status=$STATUS expression=$EXPRESSION class=$CLASS"
          test "$STATUS" = determined
          test "$CLASS" = permissive
```

The action takes these inputs, of which only `ruleset` is required:

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | The source tree to scan, relative to the workspace. |
| `commit` | `${{ github.sha }}` | The commit the tree is checked out at. |
| `repository` | the URL of the workflow's repository | The repository recorded in the evidence. |
| `ruleset` | none | The path of the ruleset file to apply, relative to the workspace. |
| `evidence` | `license-evidence.json` | Where to write the evidence, relative to the workspace. |
| `determination` | `license-determination.json` | Where to write the determination, relative to the workspace. |
| `image` | `ghcr.io/savantenvs/license-classification:0.1.0` | The image to run. |

It sets five outputs. `evidence` and `determination` are the absolute paths of the two files. `status` is
`determined` or `undetermined`. `expression` and `class` are the concluded SPDX license expression and class, and
both are empty when the status is `undetermined`. The action fails only when a command fails. An undetermined
license is a result, not a failure, so a workflow that requires a determined license checks `status` itself, as the
example does.

The action downloads the data of those of the ruleset's sources that the image does not already carry, so a ruleset
whose sources are those of the reference ruleset needs no network access beyond pulling the image.

## Commands

Every command writes its documents in canonical form: UTF-8 JSON with sorted keys, two-space indentation, no
floating-point numbers, and a trailing newline. The global option `--cache-dir`, or the environment variable
`LICENSE_CLASSIFICATION_CACHE_DIR`, sets where the data of rulesets' sources is cached; by default it is the user's
cache directory. A ruleset argument is always the path of a ruleset file.

| Command | What it does |
| --- | --- |
| `scan TREE --commit=SHA [--repository=URL] [-o FILE] [--processes=N]` | Writes the evidence of a source tree, by default to `license-evidence.json`. |
| `determine EVIDENCE --ruleset=RULESET [-o FILE]` | Applies a ruleset to evidence and writes the determination, by default to standard output. |
| `review EVIDENCE [--ruleset=RULESET] [--json]` | Lists what in the evidence needs a reader and, with a ruleset, which open items a reading can settle. |
| `review EVIDENCE --add-reading=FILE [-o FILE]` | Appends one reading, from a file or from standard input (`-`), to the evidence, in place unless `-o` is given. |
| `validate RULESET` | Checks that a ruleset is valid. |
| `fetch RULESET` | Downloads the data of a ruleset's sources that the cache lacks, checking each file against its pinned SHA-256 digest. |

`scan` accepts a git checkout or a plain directory. A checkout must be clean and at the given commit, and the
repository defaults to its `origin` remote, with any credentials removed from the URL. For a plain directory, the
commit must be a full object id, and `--repository` is required.

All commands share these exit statuses:

| Status | Meaning |
| --- | --- |
| 0 | The command succeeded. For `determine`, this includes an `undetermined` result. |
| 1 | An input is invalid: a document that is not strict JSON or fails its schema or its consistency checks, an input file that cannot be read, a ruleset that fails validation, or a tree that is not the snapshot it is claimed to be. |
| 2 | Something the command needs is unavailable: git or ScanCode Toolkit is not installed, ScanCode Toolkit or licensee failed, a source's data is not in the cache or does not match its pinned digest, or a download, a write to the cache, or the write of the command's output failed. |
| 3 | An internal error: the evidence that `scan` produced fails its own schema or consistency checks, which is a defect of the tool. `scan` then writes no evidence. |

A usage error on the command line also exits with status 2, as is usual for Python's argument parser. So do options
that do not go together, such as `review --add-reading` with `--json`.

## The three documents

Each document has a JSON Schema in `src/license_classification/schemas/`, and the tool checks every document it
reads against its schema and for consistency. The examples below are trimmed from real output, and each one says
what it leaves out.
[doc/specification.md](doc/specification.md) specifies how a determination is computed from the evidence and a
ruleset, precisely enough for an independent implementation to produce byte-identical results; this package is its
reference implementation.

### The evidence

The evidence, `license-evidence.json`, records the snapshot, the tools that ran, every license-relevant file with the
SHA-256 digest of its content and its role, each tool's findings for each file, and the readings that people or
agents have added. A license is named by its SPDX identifier, or by `LicenseRef-scancode-<key>` when ScanCode knows it
and SPDX does not. A text that looks like a license but matches no published one is recorded as `unknown`, by the
SHA-256 digest of the text, and is never given an invented name. A file that a tool could not read is recorded with
the tool's error, and its license stays open until a reader states it.

```json
{
  "files": [
    {
      "path": "cJSON.c",
      "role": "project",
      "role_reason": "at the root of the tree",
      "sha256": "607e756460fa0de37d20a7a9181f2de29c97bfb7ce5a0e6c2f548243836cd852"
    }
  ],
  "findings": [
    {
      "detections": [
        {
          "expression": "MIT",
          "kind": "license",
          "license_flags": ["is_license_text"],
          "scores": {"end_line": 20, "match_coverage": "100.0", "matched_length": 161, "rule_relevance": 100, "score": "100.0", "start_line": 4}
        }
      ],
      "path": "cJSON.c",
      "tool": {"name": "scancode-toolkit", "version": "33.0.0"}
    }
  ],
  "readings": [],
  "schema_version": 1,
  "snapshot": {
    "commit": "6d9f2443ab071f86e5d9b43025a40929ec41c46c",
    "repository": "https://github.com/DaveGamble/cJSON",
    "tree": "43196d72eeaf223f8494df8315f3d0dfba07dd6d"
  },
  "tools": [{"name": "licensee", "version": "10.1.0"}, {"name": "scancode-toolkit", "version": "33.0.0"}]
}
```

The `tree` is the git tree object id of the tree that was scanned, so the evidence identifies its snapshot by content
as well as by commit. The example keeps one of the 63 files and its finding, and leaves out the rest.
[doc/evidence.md](doc/evidence.md) describes every field.

### The ruleset

A ruleset, `ruleset.json`, is one file with a name and a version. Its **sources** are the external data it consults,
each pinned to a version, to the URL and SHA-256 digest of every data file, and to the vocabulary of values the source
uses. Its **authorities** are the questions asked of each license: the answers each question allows, the order in
which sources answer it, and how each source's vocabulary maps onto the answers. Its **combination** rules say how a
license's answers give its class and how the classes of several licenses combine. Its **defaults** are the owner's
answers where no authority answers. This is the reference ruleset's question about copyleft:

```json
"copyleft": {
  "answers": ["maximal", "network", "strong", "weak", "none", "public-domain"],
  "ask_when": {"open-source": ["yes"]},
  "combining": "first-applicable",
  "order": [
    {"source": "blue-oak-copyleft", "map": {"maximal": "maximal", "network": "network", "strong": "strong", "weak": "weak"}},
    {"source": "blue-oak-permissive", "map": {"*": "none"}},
    {"source": "osadl", "map": {"No": "none", "Yes": "strong", "Yes (restricted)": "weak"}},
    {"source": "scancode", "map": {"Copyleft": "strong", "Copyleft Limited": "weak", "Permissive": "none", "Public Domain": "public-domain"}}
  ],
  "prompt": "How strong is the copyleft of {subject}?"
}
```

[doc/ruleset.md](doc/ruleset.md) describes every field and how a ruleset is applied.

### The determination

A determination records the ruleset by name, version, and SHA-256 digest, and the evidence by digest and snapshot, so
it says exactly which inputs produced it. For each license found in the counted roles, it records the answer to each
question, the source and source version that decided it, and the source's own value and the mapping entry used. It
lists the paths in each role, with where each path's role came from. Finally, it gives the status, the concluded
license, and the open items. The example, the determination of cJSON, is trimmed: it leaves out the required members
`schema_version`, `evidence`, and `roles`.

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
      "paths": ["LICENSE", "README.md", "cJSON.c", "cJSON.h", "cJSON_Utils.c", "cJSON_Utils.h", "fuzzing/afl.c", "test.c"],
      "subject": {"kind": "license", "license": "MIT"}
    }
  ],
  "open_items": [],
  "ruleset": {"name": "reference", "sha256": "9fae6ad35f9edcd5fc0d9324f02af805fd76d2be979bb86abaab7bd2ec349725", "version": "1.0.0"},
  "status": "determined"
}
```

The terms follow SPDX 3.0. The license a project states about itself is its **declared** license, which a reader
records in the evidence. The license a ruleset concludes for the snapshot is its **concluded** license.
[doc/determination.md](doc/determination.md) describes every field, with an example that shows a source passed over, a
license exception, and an `OR` expression.

## Roles

Not every license in a source tree applies to the program built from it. A test helper under the GPL does not make a
permissive library copyleft, but a vendored copy of a GPL library compiled into it does. Each file in the evidence
therefore carries the role of the code it covers:

| Role | Meaning | ORT's path-exclude reason |
| --- | --- | --- |
| `project` | The project's own code. | |
| `vendored` | Third-party code compiled or linked into the program. | |
| `build` | Tools and scripts used only to build, generate, or package. | `BUILD_TOOL_OF` |
| `test` | Tests, test data, and fuzzing corpora. | `TEST_OF`, `TEST_TOOL_OF` |
| `docs` | Documentation. | `DOCUMENTATION_OF` |
| `example` | Examples. | `EXAMPLE_OF` |
| `optional` | Components the program does not need. | `OPTIONAL_COMPONENT_OF` |
| `assets` | Fonts, images, sounds, and other data files. | `DATA_FILE_OF` |
| `unclear` | Code whose role the location does not decide. | |

A ruleset chooses which roles count toward the concluded license. The reference ruleset counts `project`,
`vendored`, and `assets`. A file in the `unclear` role leaves the determination undetermined until a reading or a
default settles its role.

The scan assigns roles by location, with one ordered table of rules in `src/license_classification/roles.py`. A file
takes the role of the outermost directory on its path that a rule matches. A git submodule declared in
`.gitmodules` is vendored, and so is a directory named, for example, `third_party` or `vendor`; other names give the
roles test (`tests`, `corpus`), docs (`docs`), example (`examples`), and build (`cmake`). A few names, such as
`scripts` and `ci`, count only at the top of the tree, because a nested directory with such a name often holds code
the project ships. A directory named `contrib`, and a directory that no rule matches but that holds its own license
file, make the code under it `unclear`: a nested license file suggests a bundled copy of another project, but the
location alone does not show it. A file under no matched directory takes a role from its name, such as `configure`
or `CMakeLists.txt` (build) or a font or an image (assets), and is otherwise `project`. Each file's `role_reason`
states the rule that applied, for example `under vendor/, which matches 'vendor': a directory of third-party code`.

Location cannot decide everything. Some projects bundle a single third-party file among their own files, with no
directory or license file to mark it. jq's `src/jv_dtoa.c`, for example, is David M. Gay's `dtoa.c`, copyright Lucent
Technologies, and it sits next to jq's own sources in `src/`, so the scan gives it the `project` role. Its license is
still found and counted, because ScanCode reads the file's header and detects the `dtoa` license, but its role is
wrong for anyone who needs to know which code is bundled, for example in order to remove or replace it. Only someone
who reads the file can tell, and that reader records it in a reading.

## Readings and review

A **reading** records what a reader established from the files where the tools could not. It states what the project
says about itself, in the reader's words; it cites the files it rests on; it names the reader, who is either a person
or an agent; and it carries a date. A reading is never edited or deleted. A newer reading replaces an older one by
listing the older one's id under `supersedes`. There are three kinds:

- A **role** reading states that a path, a file or a directory but never the whole snapshot, holds code of a given
  role. For a file, the role reading with the most specific path that covers it applies, and among readings of the same
  path the newest.
- A **declared** reading states the declared license of a scope, which is either the whole snapshot (`.`) or a path.
  It applies to each file it cites within that scope. It can restate what the tools found, for example that two
  license files are alternatives (`MIT OR Apache-2.0`) rather than both applying; it can name the license that a text
  matching no published license stands for; and it can state the license of a file that a tool could not read. It
  cannot drop a license that a tool found: a declared reading applies to a file only when its expression names every
  license detected in that file.
- A **note** reading records a statement with no structured content.

`review` lists what needs a reader: paths whose role is unclear, files that a tool could not read, texts that match no
published license, files in which the tools found different licenses, and declared readings that do not apply to a
file they cite because they omit a license a tool detected there. Only the newest active declared reading for a file
is tried, so such a reading leaves the file as the tools found it, and an older reading does not take its place. With `--ruleset`, it also splits the
determination's open items into those a reading can settle and those only the ruleset's owner can settle, because
they ask how to classify a license that no authority classifies. Here is the review of a small fixture project:

```console
$ license-classification review --ruleset=src/license_classification/rulesets/reference.json tiny.evidence.json
Evidence of https://github.com/example/tiny.git at d4197ad5bc1f4569c32285621c4f62faf0bf688e

Paths whose role the scan left unclear: 2
  extras/weird/LICENSE: under extras/weird/, which has its own license file 'extras/weird/LICENSE': a nested license file inside project code suggests a bundled copy, but the location does not decide it
  src/minizip/LICENSE: under src/minizip/, which has its own license file 'src/minizip/LICENSE': a nested license file inside project code suggests a bundled copy, but the location does not decide it
...
Open items under the ruleset reference 1.0.0 that a reading can settle: 3
  What is the role of the code that extras/weird/LICENSE covers?
    read: extras/weird/LICENSE
    record: a role reading citing what the files say
...
```

A reader who opens `src/minizip/LICENSE` and finds the zlib license of minizip records a role reading in a file, here
`minizip.json`:

```json
{
  "id": "r1",
  "kind": "role",
  "path": "src/minizip",
  "role": "vendored",
  "statement": "src/minizip is a copy of minizip, which zlib distributes; its LICENSE is the zlib license of that project, and the files under it are compiled into the program.",
  "files": ["src/minizip/LICENSE"],
  "reader": {"kind": "person", "id": "jane@example.com"},
  "date": "2026-12-08",
  "supersedes": []
}
```

```console
$ license-classification review tiny.evidence.json --add-reading=minizip.json
tiny.evidence.json: added reading r1
```

`--add-reading` checks the reading against the schema and against the evidence, so a reading that cites a file the
evidence does not have, or that reuses an id, is refused with exit status 1. Adding a reading changes the evidence,
and with it the evidence digest that later determinations cite. Readings belong to the evidence of one snapshot: a new
scan writes evidence without readings, and the readings for a new snapshot are recorded against its evidence.
[doc/review.md](doc/review.md) walks through the whole fixture, from the first scan to a determined license.

## The reference ruleset

The reference ruleset, `src/license_classification/rulesets/reference.json`, version 1.0.0, which the image carries at `/usr/share/license-classification/rulesets/reference.json`, is an example and a
baseline. It shows how a ruleset is written, and it gives an answer that anyone can reproduce. It is not a
recommendation, and it is not legal advice. Customers bring their own rulesets, which their legal teams write or
translate from their contracts, and those rulesets are not kept in this repository.

It asks up to three questions of each license. For each question, the sources answer in the order listed. The first
source that has an entry for the license, with a value the ruleset maps, decides, and the later sources are not
consulted. A source with no entry for a license does not apply to it, so the walk moves on to the next source. A value
the ruleset does not map is not an answer either, so the walk moves on in that case too.

**Is the license open source?** The answers are `yes` and `no`.

1. OSI, as recorded in the SPDX License List 3.29.0. An OSI-approved license is open source. A license that is listed
   but not OSI-approved gets no answer from this source, because the OSI has not reviewed every license.
2. The FSF's license list, as published by [spdx/fsf-api](https://github.com/spdx/fsf-api) at commit
   `21306f84f7f9`. `libre` is open source, and `non-free` is not.
3. Fedora License Data 1.76. `allowed` is open source, and `not-allowed` is not. The statuses that allow a license
   only for content, documentation, fonts, or firmware are not mapped, because they say nothing about code.
4. ScanCode LicenseDB, as of ScanCode Toolkit 33.0.0. The categories `Permissive`, `Copyleft`, `Copyleft Limited`,
   and `Public Domain` are open source; `Proprietary Free`, `Free Restricted`, `Source-available`, `Non-Commercial`,
   and `Commercial` are not.

**How strong is its copyleft?** This is asked only of an open-source license. The answers are `maximal`, `network`,
`strong`, `weak`, `none`, and `public-domain`.

1. The Blue Oak Council's copyleft guide, version 11, which sorts copyleft licenses into maximal, network, strong, and
   weak families.
2. The Blue Oak Council's license list, version 16, which rates permissive licenses. Any rating means `none`.
3. OSADL's copyleft data of 2026-10-22, from its Open Source License Obligations Checklist. `Yes` is `strong`,
   `Yes (restricted)` is `weak`, and `No` is `none`. `Questionable` is not mapped.
4. ScanCode LicenseDB. `Copyleft` is `strong`, `Copyleft Limited` is `weak`, `Permissive` is `none`, and
   `Public Domain` is `public-domain`.

**What kind of license is it?** This is asked only of a license that is not open source. Only ScanCode LicenseDB
answers it, with its categories, such as `Non-Commercial` or `Source-available`.

The answers then give each license one class. The classes rank from most to least restrictive: `non-open-source`,
`maximal`, `network`, `strong`, `weak`, and `permissive`. A license that is not open source is `non-open-source`.
Otherwise its copyleft answer names its class, and `none` and `public-domain` are both `permissive`.

Licenses combine by their SPDX expression. `A AND B` takes the more restrictive class of the two, and `A OR B` takes
the less restrictive one, since the recipient may choose either. The licenses of all counted files combine as if
joined by `AND`. The roles counted are `project`, `vendored`, and `assets`. The reference ruleset has no defaults,
so whatever the authorities leave open stays open.

A license with an exception, such as `GPL-2.0-only WITH Classpath-exception-2.0`, is asked each question in two
walks. The first walk asks every source in the question's order about the license together with its exception. Only
when no source answers does the second walk ask them all about the license the exception modifies. The exception on
its own is never asked about, because it is a clause added to a license and not a license, so it has no class. An
exception that a tool detects outside a pair, as in `MIT AND Classpath-exception-2.0`, is dropped: it is not
classified, and it does not appear in the concluded license, which is `MIT` here. `GPL-2.0-only WITH Classpath-exception-2.0` is weak copyleft, because OSADL lists that pair as `Yes (restricted)`.
No copyleft source lists `GPL-2.0-or-later WITH Classpath-exception-2.0`, so its copyleft answer is the one for
`GPL-2.0-or-later`, which the Blue Oak Council lists as strong. The determination records for each such answer
whether it came from the pair or from the base license.

These combination rules are choices of the reference ruleset, not rules of the tool. Another ruleset can rank the
classes differently, ask other questions, consult other sources in another order, or count other roles.

## Writing your own ruleset

The simplest way to start is to copy the reference ruleset, give it a new name and version, and change what you need.
A ruleset whose source data the cache lacks needs one `fetch`; `determine` never downloads anything.

`validate` checks a ruleset against its schema, and then it checks what the schema cannot express: that every source,
question, answer, and class the ruleset refers to exists; that every value a mapping lists is in its source's declared
vocabulary; that no question depends on itself; and that the defaults are unique and well formed. Above all, it checks
that **a default covers only what no authority answers**. For each default on a license, `validate` reads the ruleset's
source data and fails if any source in that question's order gives a value the ruleset maps for that license. A default
on a license with an exception is checked against the sources' entries for that pair, and it is consulted right after
them, before the walk that asks about the license the exception modifies. A default can therefore fill a gap in the
published data, but it can never silently override it.

`determine` repeats these checks before it applies a ruleset. When it reads the cached source data, it also checks
each file against its pinned SHA-256 digest, and it fails if a source gives a value that its declared vocabulary does
not list, so a ruleset never applies to data it was not written for.

A default answers one question for one subject, with a reason and a reference to where the owner stated it, such as a
clause of a contract. Its subject is a license, a text that matches no published license (by the SHA-256 digest of
the text), or a location in one repository (for the role of code whose role the location left unclear). This default
says that one unknown license text is not open source:

```json
{
  "id": "harbor-terms-open-source",
  "applies_to": {"text_sha256": "57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0"},
  "question": "open-source",
  "answer": "no",
  "reason": "The notice licenses the file under terms it does not state, so Acme does not treat it as open source.",
  "reference": "Acme open-source policy, section 4.2"
}
```

A default that contradicts an authority is refused:

```console
$ license-classification validate acme-bad.json
acme-bad.json: /defaults/2: default 'mit-copyleft' covers what an authority answers: source 'blue-oak-permissive' answers 'copyleft' for 'MIT' with 'none' (value 'Silver')
acme-bad.json: /defaults/2: default 'mit-copyleft' covers what an authority answers: source 'osadl' answers 'copyleft' for 'MIT' with 'none' (value 'No')
acme-bad.json: /defaults/2: default 'mit-copyleft' covers what an authority answers: source 'scancode' answers 'copyleft' for 'MIT' with 'none' (value 'Permissive')
```

[doc/ruleset.md](doc/ruleset.md) is the full reference for the ruleset format.

## Why a new tool?

We needed five things at once:

1. Evidence read from the source text of one snapshot, including code bundled into it, rather than from package
   metadata.
2. For each question, an ordered list of published authorities pinned by version, with the source and version behind
   every answer recorded.
3. The owner's own decisions confined to the gaps the authorities leave, and checked to stay there.
4. One evidence file reinterpreted under many rulesets, one per customer, with byte-identical results.
5. An incomplete result stated as a list of open questions rather than guessed, from a command that runs in a GitHub
   workflow with no service and no credentials.

Existing tools do much of this well, and we reuse much of their work, but none of them meets all five requirements.

**[OSS Review Toolkit (ORT)](https://oss-review-toolkit.org/)** is the closest prior art. Its
[license classifications](https://oss-review-toolkit.org/ort/docs/configuration/license-classifications) are a
user-defined set of categories with licenses assigned to them, and its documentation states that "ORT does not
enforce any semantics on categories". Its example classification is based on ScanCode's categorization, so it reflects
one authority, and the file has no place for several sources, their precedence, or their versions. Policy is written
as [evaluator rules](https://oss-review-toolkit.org/ort/docs/configuration/evaluator-rules) in a Kotlin-based DSL, so
an ordered walk over authorities with gap-only defaults would be a program, not data that a legal reviewer can read
and that a validator can check. ORT's
[package curations](https://oss-review-toolkit.org/ort/docs/configuration/package-curations) set a concluded license
that overrides the license findings, which is the opposite of a default that may only fill a gap.

**[Dependency-Track](https://docs.dependencytrack.org/usage/policy-compliance/)** evaluates policies over the
components of an SBOM. It comes with pre-configured license groups, such as Copyleft, that users can change, and its
[condition expressions](https://dependencytrack.github.io/docs/next/reference/policies/condition-expressions/) test
SPDX expressions against lists of licenses. It works from the license data of components rather than from the files
of a source tree, and its groups are lists without a source or a version behind each entry.

**[SonarQube](https://docs.sonarsource.com/sonarqube-server/2025.4/advanced-security/managing-license-profiles-and-policies)**
gives each license "a category determined by Sonar based on Blue Oak Council's categorization of licenses". That is
one authority with no fallback, and its default policies do not apply to uncategorized licenses.

**[Syft](https://oss.anchore.com/docs/guides/license/)** and
**[Trivy](https://trivy.dev/latest/docs/scanner/license/)** generate SBOMs and report the licenses of the packages
that package managers install, from those packages' metadata. Trivy can also search files for license text with
`--license-full`, and it sorts licenses into the fixed categories of the Google license classification, such as
forbidden, restricted, reciprocal, and notice. In both, the classification is fixed rather than a ruleset, and it
records no source or version behind each answer.

**[FOSSology](https://fossology.github.io/)** scans source for licenses, copyrights, and export-control notices, and
it is built around a database and a web interface that provide a compliance workflow. It is a server application,
not a command whose result is computed in a workflow from published authorities.

**[ClearlyDefined](https://github.com/clearlydefined/clearlydefined/blob/master/docs/clearly.md)** publishes license
data for package releases: the declared license, and the licenses discovered in the files of each facet, such as
core, dev, docs, examples, and tests. It does not classify licenses as copyleft or apply a policy.

We reuse rather than reinvent the following:

- **Detection.** ScanCode Toolkit and licensee read the license texts. We record their output and add no detection of
  our own.
- **Expressions.** Licenses are SPDX license expressions, parsed with AboutCode's
  [license-expression](https://github.com/aboutcode-org/license-expression) library, and the `AND`, `OR`, and `WITH`
  operators of the SPDX expression grammar carry the combination rules.
- **Terms.** Declared and concluded licenses mean what they mean in SPDX 3.0, whose relationship types include
  [`hasDeclaredLicense` and `hasConcludedLicense`](https://github.com/spdx/spdx-3-model/blob/main/model/Core/Vocabularies/RelationshipType.md),
  and in [CycloneDX](https://cyclonedx.org/use-cases/open-source-licensing), where declared licenses "refer to the
  initial intention of the software authors" and concluded licenses "are the result of a comprehensive analysis of
  the project's codebase".
- **The walk.** Each question is answered with the first-applicable combining algorithm of
  [XACML 3.0](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html): the first source that applies
  decides, and a source with no entry for a license is not applicable. XACML combines only permit and deny decisions,
  so the classes and their ranking are our own; we borrow the algorithm and its terms, not the policy language.
- **Roles.** The roles follow the reasons of ORT's
  [path excludes](https://github.com/oss-review-toolkit/ort/blob/main/model/src/main/kotlin/config/PathExcludeReason.kt),
  as the table under [Roles](#roles) shows, and they resemble ClearlyDefined's facets.
- **Classification.** Every class comes from the published data of OSI, the FSF, Fedora, the Blue Oak Council,
  OSADL, and ScanCode, read as they publish it.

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

Two pytest markers select tests that need more than the development environment:

- `network` tests download the reference ruleset's data, so they are skipped unless
  `LICENSE_CLASSIFICATION_NETWORK_TESTS=1` is set. They run with
  `LICENSE_CLASSIFICATION_NETWORK_TESTS=1 uv run pytest -q -m network`.
- `scancode` tests run ScanCode Toolkit, so they are skipped only when the `scan` extra is not installed, and they
  run with every `pytest` in an environment that has it. To run them alone, use
  `uv run --extra scan --group dev pytest -q -m scancode`, or in the image's `test` stage, as CI runs them:

  ```console
  $ docker build --target test -t license-classification:test .
  $ docker run --rm --network none license-classification:test
  ```

The schemas are in `src/license_classification/schemas/`, the reference ruleset in
`src/license_classification/rulesets/`, and the role rules in `src/license_classification/roles.py`.

## Releasing

A release is a tag. First set the version in `pyproject.toml` and the default of the `image` input in `action.yml` to
the same version, because CI fails when they differ, and merge that change. Then push the tag `v<version>` on the
merged commit. The release workflow checks that the tag names the package version, runs the ScanCode tests in the
image, and pushes the image to `ghcr.io/savantenvs/license-classification` with the tags `<version>` and
`<major>.<minor>`.

GitHub publishes a new package as private, and a package does not inherit the visibility of its repository. After the
first release, make the package public once, under "Change visibility" in the package's settings, so that workflows
can pull the image without credentials. A public package cannot be made private again.

## License

license-classification is released under the [MIT License](LICENSE).
