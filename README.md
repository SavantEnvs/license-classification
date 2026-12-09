# license-classification

license-classification states the license of a source tree at one commit in a form that others can audit and
reproduce, for people who publish or take in source code. It scans the tree's files, including third-party code
copied into it but not the packages the project depends on, with existing license scanners. It then answers questions
about each license found, such as "Is it open source?", from the published data of authorities such as the Open
Source Initiative (OSI) and the Blue Oak Council. The result is an SPDX license expression, such as
`Apache-2.0 AND BSD-3-Clause`, and a class, such as `permissive`, `strong` copyleft, or `non-open-source`, with the
authority and data version behind every answer, or the policy answer of whoever wrote the ruleset where no
authority has one. It is not legal advice.

One idea organizes the tool. The **evidence** holds what the scanners found in the tree, plus **readings**: statements
recorded by people who read its files, about what the scanners could not settle. A **ruleset** holds the policy. A
**determination** is the ruleset applied to the evidence, and the same pair always gives the same determination. A
tree is scanned once and can be classified under any number of rulesets.

A `determined` result means that the ruleset settled every question, not that the license is right: a scanner can
take a mention of a license for the license ([Limitations](#limitations)), so check the files that each license lists
under `paths`. `determine` exits with status 0 either way, so check the `status`.

**Status:** pre-release (version 0.1.0, nothing published yet). The source and the issue tracker are on GitHub at
[SavantEnvs/license-classification](https://github.com/SavantEnvs/license-classification)
([issues](https://github.com/SavantEnvs/license-classification/issues)).

## Installation

The tool needs Python 3.11 or later. Until the first release, install it from the development branch,
`initial-implementation`. The `scan` extra installs [ScanCode Toolkit](https://github.com/aboutcode-org/scancode-toolkit),
the scanner that reads every file:

```console
$ pip install 'license-classification[scan] @ git+https://github.com/SavantEnvs/license-classification@initial-implementation'
$ license-classification --version
license-classification 0.1.0
```

[licensee](https://github.com/licensee/licensee), the detector GitHub uses, is an optional second scanner, used when
it is on the `PATH` (`gem install licensee -v 10.1.0`). In a clone, `docker build -t license-classification .`
builds a container image with both scanners, pinned, and the data of the reference ruleset described below; see
[doc/cli.md](doc/cli.md#the-image).

## A first run

This example classifies [cJSON](https://github.com/DaveGamble/cJSON) with the **reference configs**, which ship with
the tool and apply wherever no other config is installed ([Configuration](#configuration)): the **reference ruleset**,
a core config that recognizes the usual names of license files, and a roles file that gives every file the role
`project`. `fetch` downloads, once, archived copies of the data that
the ruleset consults:

```console
$ license-classification fetch
blue-oak-copyleft: downloaded https://web.archive.org/web/20260611041939id_/https://blueoakcouncil.org/copyleft.json -> ...
...
```

Next, clone the project, scan the checkout, and apply the ruleset:

```console
$ git clone --quiet https://github.com/DaveGamble/cJSON
$ git -C cJSON checkout --quiet 6d9f2443ab071f86e5d9b43025a40929ec41c46c
$ license-classification scan --commit="$(git -C cJSON rev-parse HEAD)" --output=cjson.evidence.json cJSON
...
licensee is not on PATH, so only ScanCode Toolkit scanned the tree
cjson.evidence.json: 63 files, 63 findings
$ license-classification determine --output=cjson.determination.json cjson.evidence.json
$ jq -r .status cjson.determination.json
determined
```

ScanCode prints its progress first (shown as `...`). `--commit` names the commit that the evidence records, and `scan`
refuses a checkout that is not clean or not at that commit. A finding is one scanner's output for one file. The
determination, trimmed to the members that state the result and to one of its two licenses:

```json
{
  "concluded": {"class": "permissive", "expression": "Apache-2.0 AND MIT"},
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
      "paths": ["tests/json-patch-tests/README.md", "tests/json-patch-tests/package.json"],
      "subject": {"kind": "license", "license": "Apache-2.0"}
    }
  ],
  "open_items": [],
  "status": "determined"
}
```

- `status` is `determined` because `open_items`, the questions left open, is empty.
- `concluded` is the result, the **concluded** license in SPDX 3.0's terms: the license expression of the files whose
  role the ruleset counts (see [How licenses combine](#how-licenses-combine)), and its class.
- `licenses` has one entry per license found, with the `paths` of the files it was found in, its `answers` to the
  ruleset's questions, and the `class` they give. The entry left out is MIT's, found in 61 files, from `LICENSE` and
  `cJSON.c` to the test framework under `tests/unity`, with the same answers.
- `decided_by` names the `source` of an answer (one authority's data), the data's `version`, the `value` the source
  gives the license, and `map_key`, the ruleset's translation entry that matched the value (`*` matches any).

So Apache-2.0 is open source because the SPDX License List 3.29.0 records it as OSI-approved, and has no copyleft
because version 16 of the Blue Oak Council's list of permissive licenses rates it `Silver`. It comes from the test
suite in `tests/json-patch-tests`, which cJSON copies from another project. The reference roles file gives every file
the role `project`, so the test suite counts like the library itself. Scanned with the example roles file
[examples/roles/conventional.json](examples/roles/conventional.json), which makes `tests/` a directory of tests that
the reference ruleset ignores, cJSON's concluded license would be MIT alone.

## How it works

### Evidence and roles

`scan` writes the evidence: the repository, commit, and git tree id of the snapshot; each license-relevant file with
its role; each scanner's findings; the versions of the scanners and of license-classification itself, recorded as the
`producer`; and a copy of each config the scan used. What `scan` writes depends only on the snapshot, those versions,
and those configs, never on a ruleset. A file that
ScanCode fails on is recorded with the error and its license is left open, and symbolic links and REUSE `LICENSES/`
files are handled as [doc/evidence.md](doc/evidence.md#symbolic-links-and-licensees-reports) describes.

A **role** says what part the code covered by a file plays: a GPL test helper does not make a library copyleft, but
a compiled-in GPL library does. The roles are `project`, `vendored` (third-party code compiled or linked in),
`build`, `test`, `docs`, `example`, `optional` (not needed by the program), `assets` (fonts, images, and other data),
and `unclear`. The scan assigns them by location, with the rules of a **roles file**: an ordered list of patterns in
the format of a `.gitignore` file, such as `vendor/` or `*.png`, each with a role, where the last rule that matches a
file gives its role. The reference roles file has no rules, so every file is `project`. The repository has an example
to start from, [examples/roles/conventional.json](examples/roles/conventional.json), which recognizes common names:
`vendor/` or a git submodule gives `vendored`, and `tests/` gives `test`. Under it, a `contrib/` directory, or a
directory inside the project's code with its own license file, is `unclear`, since it may be a bundled copy of
another project, and a file that no rule matches is `project`. [doc/evidence.md](doc/evidence.md#roles) explains the
rules, and [examples/roles/README.md](examples/roles/README.md) how to write your own.

Which files are **license files**, such as `LICENSE`, `COPYING`, and `NOTICE`, is decided by the patterns of the
**core config**, the config of the tool's own core. A license file is listed in the evidence even when no scanner
recognizes its text, so a project whose license files have other names, in another language for instance, adds a
pattern to its core config and needs no change to the code.

### Rulesets and their sources

A **ruleset** is one JSON file with a name and a version. Its `sources` are the published data of authorities, each
pinned to a version and to the SHA-256 digest of every file, which `fetch` checks. The reference ruleset has seven:

| Source | Authority and data | Question it answers, and its place in that question's order |
| --- | --- | --- |
| `spdx` | OSI, via the SPDX License List 3.29.0 | `open-source` 1st: yes, if OSI-approved |
| `fsf-api` | Free Software Foundation, via [spdx/fsf-api](https://github.com/spdx/fsf-api) | `open-source` 2nd: free software or not |
| `fedora` | Fedora License Data 1.76 | `open-source` 3rd: allowed in Fedora or not |
| `scancode` | ScanCode LicenseDB 33.0.0 | `open-source` 4th, `copyleft` 4th, `kind` only |
| `blue-oak-copyleft` | Blue Oak Council copyleft guide, version 11 | `copyleft` 1st: copyleft family |
| `blue-oak-permissive` | Blue Oak Council [license list](https://blueoakcouncil.org/list), version 16 | `copyleft` 2nd: none, if listed |
| `osadl` | OSADL license checklist, copyleft data of 2026-10-22 | `copyleft` 3rd: copyleft strength |

### Questions and answers

A ruleset asks **questions** about each license, each with a fixed set of **answers**. The reference ruleset asks
`open-source` (`yes`, `no`); for an open-source license, `copyleft` (`maximal`, `network`, `strong`, `weak`, `none`,
`public-domain`); and for a license that is not open source, `kind` (such as `non-commercial`), which is recorded but
does not affect the class. The sources of `open-source` judge by different criteria: OSI approval, the FSF's
free-software definition, and Fedora's allowed list.

For each question, the ruleset gives the ordered list of sources that answer it, with a table translating each
source's values into answers; in the file this object is named `authorities`. The first source with a translated value
for the license decides. A source with no entry does not apply, and the next is asked: the first-applicable rule of
XACML 3.0, a standard for evaluating ordered policies. So a later source never overrides an earlier one.

### Classes

The answers give each license a **class**. The reference ruleset's classes, most restrictive first:

- `non-open-source`: the `open-source` answer is `no`.
- `maximal`, `network`, `strong`, and `weak`: the copyleft families of the Blue Oak Council's
  [copyleft guide](https://blueoakcouncil.org/copyleft), which defines them. OSADL and ScanCode map to `strong` and
  `weak`.
- `permissive`: the `copyleft` answer is `none` or `public-domain`.

### How licenses combine

The ruleset gives each role a treatment: `count`, `ignore`, or `undetermined`, which leaves the determination
undetermined while any file has that role, until a reading gives the file another role. The reference ruleset counts
`project`, `vendored`, and `assets`, ignores `test`, `build`, `docs`, `example`, and `optional`, and gives `unclear`
the treatment `undetermined`. With the reference roles file, every file is `project`, so the result covers every
license in the tree; with the example roles file, tests and build scripts drop out, and a nested license file needs a
reader. The licenses of counted files are joined with `AND` and take the most restrictive class, since all of
them apply. A choice such as
`MIT OR GPL-2.0-only` takes the least restrictive class, since the recipient may pick either.
[doc/ruleset.md](doc/ruleset.md#combination) has an example and covers exceptions (`WITH`).

### Defaults and the ruleset's owner

A ruleset's **owner** is whoever writes or copies it. The reference ruleset is a reproducible baseline, not a
recommendation, and has no defaults. A **default** is the owner's answer to a question about one license where no
source answers; `validate` rejects one where a source does. An owner who disagrees with an authority changes the
order of the sources or the translation of their values, in plain view.

To make your own ruleset, copy the reference ruleset, give it a new name and version, add defaults, and validate it.
These defaults answer for a match that ScanCode makes on the phrase "use at your own risk":

```console
$ cat defaults.json
[
  {"id": "warranty-disclaimer-open-source", "applies_to": {"license": "LicenseRef-scancode-warranty-disclaimer"},
   "question": "open-source", "answer": "yes",
   "reason": "A warranty disclaimer grants and restricts nothing.", "reference": "Example policy, section 2"},
  {"id": "warranty-disclaimer-copyleft", "applies_to": {"license": "LicenseRef-scancode-warranty-disclaimer"},
   "question": "copyleft", "answer": "none",
   "reason": "A warranty disclaimer grants and restricts nothing.", "reference": "Example policy, section 2"}
]
$ RULESET=$(python -c 'import importlib.resources as r; print(r.files("license_classification") / "configs/ruleset.json")')
$ jq --slurpfile d defaults.json '.name = "example" | .version = "1.0.0" | .defaults = $d[0]' "$RULESET" > my-ruleset.json
$ license-classification validate --ruleset=my-ruleset.json
my-ruleset.json: valid
```

The first command finds the reference ruleset with the Python that the package is installed into. A determination
names its ruleset by name, version, and digest, and cites any default it used.

### Determinations and open items

A determination is `determined` when nothing is left open. Otherwise it is `undetermined`, its `concluded` members
are null, and it lists its **open items**, each a question with the paths it concerns. These are left open: the role of
a file whose role has the treatment `undetermined`, such as `unclear` under the reference ruleset; in a counted file, a question about a license that no source or default answers, a
text that matches no published license, or a file a scanner could not read; and a tree with no license in its
counted roles. A nonzero exit status means that the command failed.

### Readings and review

Some open items need a person to read the files. A reading records the files it rests on, the reader, and a date. A
role reading sets the role of a path. A declared reading states a license that the files themselves declare, the
**declared** license in SPDX 3.0's terms, where the scanners missed it or could not read it. Readings are appended,
never edited.

[zlib](https://github.com/madler/zlib) 1.3.1, scanned with the example roles file from a checkout of this repository,
is undetermined under the reference ruleset:

```console
$ git clone --quiet --branch=initial-implementation https://github.com/SavantEnvs/license-classification
$ ROLES=license-classification/examples/roles/conventional.json
$ git clone --quiet https://github.com/madler/zlib
$ git -C zlib checkout --quiet v1.3.1
$ license-classification scan --roles="$ROLES" --commit="$(git -C zlib rev-parse HEAD)" --output=zlib.evidence.json zlib
...
$ license-classification determine --output=zlib.determination.json zlib.evidence.json
$ jq -r '.status, (.open_items | length)' zlib.determination.json
undetermined
44
```

Forty-three items ask the role of files under `contrib/`; the forty-fourth is about a warranty disclaimer, below. zlib's
README says that it holds unsupported third-party contributions, so a reader records it as `optional`, in
`contrib.json`:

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

A role reading on a directory covers every file under it; `supersedes` lists the readings this one corrects. `review`
appends the reading and then lists what is still open, and who can settle it:

```console
$ license-classification review zlib.evidence.json --add-reading=contrib.json
zlib.evidence.json: added reading r1
$ license-classification review zlib.evidence.json
Evidence of https://github.com/madler/zlib at 51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf

Paths whose role the scan left unclear: 0
Files a tool could not read: 0
Texts that match no published license: 0
Files in which the tools found different licenses: 0
Declared readings that do not apply: 0

Open items under the ruleset reference 1.0.0 that a reading can settle: 0
Open items only the ruleset's owner can settle: 1
  A reading cannot settle these: they ask how to classify a license that no authority of the ruleset classifies, or what applies where no license was found. The ruleset's owner answers them with entries under defaults in the ruleset.
  Is LicenseRef-scancode-warranty-disclaimer an open-source license?
    found in: inffast.c
```

A declared reading does not apply when it omits a license that a tool found, since a reading cannot remove one. The
remaining item is there because ScanCode reports the phrase "use at your own risk" in `inffast.c` as a license,
`LicenseRef-scancode-warranty-disclaimer`, which no source of the reference ruleset classifies; it stays in the
expression below.

Under the reference ruleset, zlib stays undetermined. Under `my-ruleset.json`, whose defaults answer that item, it is
determined, but wrongly, since zlib's license is permissive:

```console
$ license-classification determine --ruleset=my-ruleset.json --output=zlib.mine.json zlib.evidence.json
$ jq -c .concluded zlib.mine.json
{"class":"strong","expression":"GPL-1.0-or-later AND LicenseRef-scancode-warranty-disclaimer AND Zlib"}
```

The GPL comes from a sentence in zlib's `FAQ`, as the first limitation below explains.
[doc/review.md](doc/review.md#zlib-a-mention-that-reads-as-a-license) continues the example to a permissive result by
recording `FAQ` as `docs`, and walks through another project.

## Commands

- `fetch` downloads the data of the ruleset's sources into the cache and checks each file's digest.
- `scan TREE --commit=SHA` writes the evidence of a clean git checkout.
- `determine EVIDENCE` applies the ruleset to evidence and writes the determination.
- `validate` checks that the configs are well formed, and that the ruleset is consistent with its sources' data.
- `review EVIDENCE` lists what needs a reader; with `--add-reading=FILE`, it appends a reading.
- `config` prints where each config file and the source data are found.

Only `fetch` uses the network. [doc/cli.md](doc/cli.md) gives every option, the cache location, and exit statuses.

## Configuration

Each component reads its own config file: the ruleset reads `ruleset.json`, the tool's own core reads `core.json`, the
role assignment of `scan` reads `roles.json`, and the two scanners read `scancode.json` and `licensee.json`. A command
takes each file from its option (`--ruleset`, `--core`, `--roles`, `--scancode`, or `--licensee`), else from
`~/.config/license-classification/`, else from `/etc/xdg/license-classification/`, else from the reference configs
inside the package. The evidence keeps a copy of each config the scan used, and the determination records the name,
version, and digest of the ruleset it applied, so a default never goes unseen. Both record a config by its content,
not by where it was found, so a scan in the container image and one on a host give the same bytes.
`license-classification config` shows which files a command would use. [doc/cli.md](doc/cli.md#configuration) gives
the details.

## Using it in GitHub Actions

After the first release, the repository will be a GitHub Action that runs `fetch`, `scan`, and `determine` in the
container image; [doc/cli.md](doc/cli.md#the-github-action) describes it.

## Limitations

- **A mention of a license is detected as that license.** zlib's `FAQ` asks "Is zlib under the GNU license?" and
  answers no, yet ScanCode detects `GPL-1.0-or-later` in it. The file is at the root, so it is `project` and counts,
  and the GPL is classified, so no open item is raised: unless a reader records `FAQ` as `docs`, the match silently
  changes the result.
- **Location does not see bundled files.** A third-party file among the project's own files, with no directory or
  license file to mark it, is `project` until a role reading corrects it.
- **The scanners can disagree.** `determine` counts every license either found; `review` lists where they differ.
- **Detection is not exact.** A match can be a few words, and a license in a form neither scanner recognizes is
  missed. The tool adds no detection of its own.
- **Readings are trusted as recorded.** The tool checks neither a reading's statement nor its reader.
- **Large trees take time.** ScanCode reads every file; zlib took about 25 seconds on 20 cores (`scan --processes=N`).
- **One snapshot at a time.** A new commit needs a new scan, and its readings must be recorded again.

## Why a new tool?

The requirement was licenses read from a tree's files rather than package metadata, classified by published
authorities in an order the ruleset chooses, with the source of every answer recorded and unanswered questions left
open, from a command that runs in CI without a server. ORT, Dependency-Track, SonarQube, Syft, Trivy, FOSSology, and
ClearlyDefined each cover part of this. license-classification reuses their work: ScanCode Toolkit and licensee for
detection, the SPDX expression grammar, SPDX 3.0's declared and concluded terms, XACML 3.0's first-applicable rule,
and ORT's path-exclude reasons as roles. [doc/prior-art.md](doc/prior-art.md) gives the comparison, with sources.

## Data licenses and attribution

The reference ruleset reads data that others publish under their own terms: CC-BY-3.0 for the SPDX License List, MIT
for the FSF license list as spdx/fsf-api publishes it, CC0-1.0 for Fedora License Data and the Blue Oak Council's
lists, and CC-BY-4.0 for OSADL's copyleft data and ScanCode LicenseDB. Neither this repository nor the Python package
contains any of that data. The test fixtures under `tests/fixtures/sources` are invented entries in the same formats.
Outside the image, `fetch` downloads the data into a local cache.

The container image carries the data under `/usr/share/license-classification/sources`, together with its notices
and attributions at `/usr/share/doc/license-classification/reference.NOTICE`, which is a copy of
`license_classification/configs/ruleset.NOTICE`. Whoever redistributes the data, for example in an image of their
own, must keep those notices with it.

## Documentation

- [doc/cli.md](doc/cli.md): commands, exit statuses, the image, and the GitHub Action.
- [doc/evidence.md](doc/evidence.md): the evidence format, roles, and readings.
- [doc/ruleset.md](doc/ruleset.md): the ruleset format, validation, and the reference ruleset.
- [doc/determination.md](doc/determination.md): the determination format.
- [doc/review.md](doc/review.md): walk-throughs from a first scan to a determined license.
- [doc/specification.md](doc/specification.md): the specification this package implements.
- [doc/prior-art.md](doc/prior-art.md): existing tools, and what this one reuses.
- [doc/releasing.md](doc/releasing.md): cutting a release.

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
