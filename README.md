# license-classification

license-classification states the license that a source tree declares at one commit, in a form that others can audit and
reproduce, for people who publish or take in source code. It reads the files in which the project declares its license,
which are its license files, its README, and the license fields of its package manifests, with existing license
scanners. It then answers questions about each license declared, such as "Is it open source?", from the published data
of authorities such as the Open Source Initiative (OSI) and the Blue Oak Council. The result is an SPDX license
expression, such as `Apache-2.0 AND BSD-3-Clause`, and a class, such as `permissive`, `strong` copyleft, or
`non-open-source`, with the authority and data version behind every answer, or the policy answer of whoever wrote the
ruleset where no authority has one. It is not legal advice.

One idea organizes the tool. The **evidence** holds what the scanners, which the evidence calls its **providers**, found
in those files, as they reported it, plus **readings**: statements recorded by people who read its files, about what the
scanners could not settle. Each scanner's **rules of evidence** mark every detection as admitted, excluded, or
contested, the way a court decides what evidence it hears, and nothing else in the evidence is an interpretation. A
**ruleset** holds the policy. A **determination** is the ruleset applied to the evidence, and the same pair always gives
the same determination. A tree is scanned once and can be classified under any number of rulesets.

A `determined` result means that the ruleset settled every question, not that the license is right: a scanner can
take a mention of a license for the license ([Limitations](#limitations)), so check the files that each license lists
under `paths`. `determine` exits with status 0 either way, so check the `status`.

**Status:** pre-release (version 0.1.0, nothing published yet). The source and the issue tracker are on GitHub at
[SavantEnvs/license-classification](https://github.com/SavantEnvs/license-classification)
([issues](https://github.com/SavantEnvs/license-classification/issues)).

## Installation

The tool needs Python 3.11 or later. Until the first release, install it from the development branch,
`initial-implementation`. The `scan` extra installs [ScanCode Toolkit](https://github.com/aboutcode-org/scancode-toolkit),
the scanner that reads the files:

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
and a core config that recognizes the usual names of license files, READMEs, and package manifests. `fetch`
downloads, once, archived copies of the data that the ruleset consults:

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
licensee is not on PATH, so only ScanCode Toolkit scanned the tree
cjson.evidence.json: 2 files, 2 findings
$ license-classification determine --output=cjson.determination.json cjson.evidence.json
$ jq -r .status cjson.determination.json
determined
```

`--commit` names the commit that the evidence records, and `scan` refuses a checkout that is not clean or whose `HEAD`
has a different tree from that commit. The scan read cJSON's two **declaring files**, the files in which it declares
its license: `LICENSE` and `README.md`. A finding is one scanner's output for one file. The determination, trimmed to the members that state the result:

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
      "paths": ["LICENSE", "README.md"],
      "subject": {"kind": "license", "license": "MIT"}
    }
  ],
  "open_items": [],
  "status": "determined"
}
```

- `status` is `determined` because `open_items`, the questions left open, is empty.
- `concluded` is the result, the **concluded** license in SPDX 3.0's terms: the license expression of the declaring
  files (see [How licenses combine](#how-licenses-combine)), and its class.
- `licenses` has one entry per license declared, with the `paths` of the files it was found in, its `answers` to the
  ruleset's questions, and the `class` they give.
- `decided_by` names the `source` of an answer (one authority's data), the data's `version`, the `value` the source
  gives the license, and `map_key`, the ruleset's translation entry that matched the value (`*` matches any).

So MIT is open source because the SPDX License List 3.29.0 records it as OSI-approved, and has no copyleft because
version 16 of the Blue Oak Council's list of permissive licenses rates it `Silver`. The tree holds more licenses than
cJSON declares: the test suite in `tests/json-patch-tests`, which cJSON copies from another project, is under
Apache-2.0. That is the license of the copied suite, not a declaration of cJSON, so the scan does not read it.

## How it works

### Evidence and the declaring files

The tool is committed to finding the license that a project declares; whether the project's files keep to it is out
of its scope. `scan` writes the evidence: the repository, commit, and git tree id of the snapshot; each declaring
file, with its kind, which says why it declares; each scanner's detections in it, as the scanner reported them, with
the verdict of the scanner's rules of evidence; the versions of the scanners and of license-classification itself,
recorded as the `producer`; and a copy of each config the scan used. What `scan` writes depends only on the snapshot,
those versions, and those configs, never on a ruleset. A file that a scanner fails on is recorded with the error.
Under the reference ruleset, licensee can still decide a file that ScanCode failed on, when licensee read it, and a
counted file's license is left open only when no scanner that the ruleset hears could read it.

The **declaring files** are the license files at the root, such as `LICENSE`, `COPYING`, and the files of a REUSE
`LICENSES/` directory, the root README, the license field of each root package manifest, such as `package.json` or
`Cargo.toml`, and every file that one of these refers to by name, as in "see the file COPYING.GPL". Which names those
are is decided by the patterns of the **core config**, the config of the tool's own core, so a project that declares in
a file of another name, in another language for instance, adds a pattern to its core config and needs no change to the
code. A file or directory that lists the licenses of bundled components, such as `third-party-licenses/` or
`LICENSE-THIRD-PARTY`, is not a declaration, but a `NOTICE` that mixes them with the project's license is.
[doc/evidence.md](doc/evidence.md#the-declaring-files) gives the details.

The **rules of evidence** live in each scanner's own config and are written in its own terms. Under the reference
configs, every license statement that ScanCode finds in a declaring file of the kind `license` or in a manifest's
license field is admitted. In a README, or in another declaring file of the kind `readme` or `reference`, a statement
that ScanCode flags as a license text, a license notice, or a tag such as `License: MIT` is admitted; a mere mention,
such as "see LICENSE" or "we don't support the proprietary PSD format", is excluded, and so is a notice that ScanCode
merged with a mention it could not identify, such as "see the LICENSE file", into an expression that names an unknown
license; and a notice that ScanCode merged with a mention of another license, such as the words "Non Commercial" two
lines below an Apache License notice, is contested and left for a reader. Excluded and contested detections stay in the
evidence, and `review` shows them. [doc/evidence.md](doc/evidence.md#rules-of-evidence) lists the rules.

### Rulesets and their sources

A **ruleset** is one JSON file with a name and a version. It names the scanners whose admitted detections it hears,
in order: the reference ruleset hears ScanCode and falls back to licensee for a file in which ScanCode admits and
contests nothing ([doc/ruleset.md](doc/ruleset.md#providers)). Its `sources` are the published data of authorities,
each pinned to a version and to the SHA-256 digest of every file, which `fetch` checks. The reference ruleset has
seven:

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

The licenses of the declaring files are joined with `AND` and take the most restrictive class, since all of them apply.
A choice such as `MIT OR GPL-2.0-only` takes the least restrictive class, since the recipient may pick either, and it
does so even while one of its options is open, such as a text that no source can classify. So a project that offers that
choice in two files, `LICENSE-MIT` and `LICENSE-GPL`, comes out with the stricter of the two, strong copyleft, until a
reader records the choice ([Readings and review](#readings-and-review)). The ruleset also gives each declaring file's
**role** a treatment, `count`, `ignore`, or `undetermined`. The role says what part the code that a file covers plays,
such as `project`, `vendored`, `docs`, or `assets`. Every declaring file is `project`, which the reference ruleset
counts, unless a role reading gives it another role, as a reader does to set aside a root license file that covers
only the project's fonts.
[doc/ruleset.md](doc/ruleset.md#combination) has an example and covers exceptions (`WITH`).

### Defaults and the ruleset's owner

A ruleset's **owner** is whoever writes or copies it. The reference ruleset is a reproducible baseline, not a
recommendation, and has no defaults. A **default** is the owner's answer to a question about one license where no
source answers; `validate` rejects one where a source does, and one on a `LicenseRef-` name that no source of the
ruleset lists. An owner who disagrees with an authority changes the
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

A determination is `determined` when nothing is left open. Otherwise it is `undetermined`, its `concluded` members are
null, and it lists its **open items**, each a question with the paths it concerns. These are left open: in a declaring
file, a question about a license that no source or default answers, a text that matches no published license, a
contested statement, a counted file that no scanner the ruleset hears could read, or a license file in which those
scanners found nothing; the role of a declaring file that a reading made `unclear`; and a project that declares no
license. Licenses found elsewhere in the tree never fill that last gap. A nonzero exit status means that the command
failed.

### Readings and review

Some results need a person to read the files. A reading records the files it rests on, the reader, and a date. A
role reading sets the role of a path. A declared reading states a license that the files themselves declare, the
**declared** license in SPDX 3.0's terms, where the scanners missed it or could not read it, or where several files
together state a choice. Readings are appended, never edited.

[zlib](https://github.com/madler/zlib) 1.3.1 declares its license in `LICENSE` and `README`:

```console
$ git clone --quiet https://github.com/madler/zlib
$ git -C zlib checkout --quiet v1.3.1
$ license-classification scan --commit="$(git -C zlib rev-parse HEAD)" --output=zlib.evidence.json zlib
licensee is not on PATH, so only ScanCode Toolkit scanned the tree
zlib.evidence.json: 2 files, 2 findings
$ license-classification determine --output=zlib.determination.json zlib.evidence.json
$ jq -c .status,.concluded zlib.determination.json
"determined"
{"class":"permissive","expression":"Zlib"}
```

The scan read no other file. zlib's `FAQ` asks "Is zlib under the GNU license?", which ScanCode reads as the GPL,
`inffast.c` holds the words "use at your own risk", which ScanCode reads as a warranty disclaimer, and `contrib/`
holds third-party contributions under their own terms. None of them is a declaration, so none changes the result.

A project that offers a choice between licenses in separate files does need a reader. Suppose that `LICENSE-GPL` holds
the GPL 3.0, `LICENSE-MIT` the MIT license, and `README.md` says "This project is licensed under either the GPL 3.0 or
the MIT license, at your option." ScanCode flags that sentence only as a reference to the two licenses, so the rule of
evidence for a mere mention excludes it. The reference ruleset joins the two license files with `AND`, the most
conservative reading, so the project concludes `GPL-3.0-only AND MIT`, strong copyleft. A reader records the choice in
`choice.json`:

```json
{
  "id": "r1",
  "kind": "declared",
  "scope": ".",
  "expression": "GPL-3.0-only OR MIT",
  "statement": "The README says that the project may be used under the GPL 3.0 or under the MIT license, at the user's choice.",
  "files": ["LICENSE-GPL", "LICENSE-MIT", "README.md"],
  "reader": {"kind": "person", "id": "jane@example.com"},
  "date": "2026-12-08",
  "supersedes": []
}
```

`license-classification review EVIDENCE --add-reading=choice.json` appends the reading. Its expression replaces the
licenses of the two license files, and the project concludes `GPL-3.0-only OR MIT`, which is permissive, since the
recipient may pick MIT. It changes nothing in `README.md`, whose only detection was excluded, so the README has nothing
to restate; citing it records where the reader found the choice. A reading is taken as written, since the reader signs
it: it replaces whatever the scanners found in the files it restates, and for terms that no one has named it can write
`LicenseRef-sha256-` with the digest of a text that the evidence records, such as the whole text of a file.
`review EVIDENCE` lists what is still open and who can settle it. [doc/review.md](doc/review.md) walks through a
fixture project from its first scan to a determined license, under two rulesets.

## Commands

- `fetch` downloads the data of the ruleset's sources into the cache and checks each file's digest.
- `scan TREE --commit=SHA` writes the evidence of a clean git checkout, from the files that declare its license.
- `determine EVIDENCE` applies the ruleset to evidence and writes the determination.
- `validate` checks that the configs are well formed, and that the ruleset is consistent with its sources' data.
- `review EVIDENCE` lists what needs a reader; with `--add-reading=FILE`, it appends a reading or a list of readings,
  and with `--carry-readings=RECORD`, it carries the readings of earlier evidence whose files say the same.
- `config` prints where each config file and the source data are found.

Only `fetch` uses the network. [doc/cli.md](doc/cli.md) gives every option, the cache location, and exit statuses.

## Configuration

Each component reads its own config file: the ruleset reads `ruleset.json`, the tool's own core reads `core.json`, and
the two scanners read `scancode.json` and `licensee.json`, which hold their rules of evidence. A command takes each
file from its option (`--ruleset`, `--core`, `--scancode`, or `--licensee`), else from
`~/.config/license-classification/`, else from `/etc/xdg/license-classification/`, else from the reference configs
inside the package. The evidence keeps a copy of each config the scan used, and the determination records the name,
version, and digest of the ruleset it applied, so a default never goes unseen. Both record a config by its content, not
by where it was found, so a scan in the container image and one on a host give the same bytes.
`license-classification config` shows which files a command would use. [doc/cli.md](doc/cli.md#configuration) gives
the details.

## Using it in GitHub Actions

After the first release, the repository will be a GitHub Action that runs `fetch`, `scan`, and `determine` in the
container image; [doc/cli.md](doc/cli.md#the-github-action) describes it.

## Limitations

- **The declared license is what the project says.** The tool does not check it against the rest of the tree: code
  bundled under other terms, or a file of the project's own under another license, does not change the result.
- **A README counts only for license texts, notices, and tags.** A README that declares only by a bare mention, such as
  "licensed under the wxWindows Licence", declares nothing, and the project is undetermined unless another file
  declares. A README notice that ScanCode merged with a mention of another license is contested and waits for a
  reader, and one that ScanCode merged with a pointer it could not identify, such as "see the LICENSE file", is
  excluded.
- **A mention of a license in a license file can be detected as that license.** Every statement of a license file
  counts, so a license file that only mentions the GPL can read as the GPL, and since the GPL is classified, no open
  item is raised. Check the files that each license lists under `paths`; a reader records such a file as `docs` with a
  role reading.
- **Bundled licenses in a mixed file count.** A `NOTICE` or a `LICENSE` that appends the notices of bundled
  components declares all of them, since the name cannot tell them apart.
- **A choice between licenses in separate files reads as all of them.** The declarations are joined with `AND` until
  a reader records the choice.
- **Only the files the core config names are read.** A license stated in a file of another name, or below the root,
  is missed until the core config has a pattern for it. A reference to another file is followed only when ScanCode
  recognizes it.
- **The scanners can disagree.** The reference ruleset hears licensee only for a file in which ScanCode admits and
  contests nothing, so licensee's view of the other files does not count. `review` lists the files in which the
  scanners differ.
- **Detection is not exact.** A match can be a few words, and a license in a form neither scanner recognizes is
  missed. The tool adds no detection of its own.
- **Readings are trusted as recorded.** The tool checks neither a reading's statement nor its reader.
- **One snapshot at a time.** A new commit needs a new scan. `review --carry-readings` brings over the readings of an
  earlier commit whose cited files say the same at the same paths, but a reading of a file that was renamed or whose
  license statements changed must be recorded again.

## Why a new tool?

The requirement was the license that a tree declares, read from its own files rather than from a registry's package
metadata, classified by published authorities in an order the ruleset chooses, with the source of every answer recorded
and unanswered questions left open, from a command that runs in CI without a server. ORT, Dependency-Track, SonarQube,
Syft, Trivy, FOSSology, and ClearlyDefined each cover part of this. license-classification reuses their work: ScanCode
Toolkit and licensee for detection, the SPDX expression grammar, SPDX 3.0's declared and concluded terms,
ClearlyDefined's distinction between declared and discovered licenses, XACML 3.0's first-applicable rule, and ORT's
path-exclude reasons as roles. [doc/prior-art.md](doc/prior-art.md) gives the comparison, with sources.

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
- [doc/evidence.md](doc/evidence.md): the evidence format, the rules of evidence, roles, and readings.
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
