# Review: from a first scan to a determined license

This page walks the small fixture project in `tests/fixtures/tiny-project` from its first scan to a determined
license. It shows what the scan reads, what it cannot decide, how two rulesets reach different conclusions from the
same evidence, and what a deep scan adds. Every command and output below is real; the commands run in an empty
directory next to a clone of this repository, with the reference ruleset's data already fetched, licensee on the
`PATH`, and no config installed under `~/.config/license-classification/` or `/etc/xdg/license-classification/`, so
the reference configs apply unless an option names another file.

## The fixture

The fixture is a tree of a few files. The walk-through adds one, `NOTICE`, a copy of `extras/weird/LICENSE`, so that
the project declares terms that match no published license:

| Path | Content |
| --- | --- |
| `LICENSE`, `src/main.c` | The MIT license, and a file tagged `SPDX-License-Identifier: MIT`. |
| `NOTICE`, `extras/weird/LICENSE` | "The Quiet Harbor License", a text that matches no published license. |
| `README.md` | A title and one sentence, with no license. |
| `src/odd.c` | A comment saying that the file "is licensed under the Harbor terms", with no terms. |
| `src/minizip/` | A copy of minizip with its own zlib `LICENSE`. |
| `vendor/bsdlib/`, `lib/zstd/` | BSD-licensed code in a `vendor` directory, and in a directory that `.gitmodules` declares as a submodule. |
| `tests/helper.c` | A test helper under GPL-2.0-or-later. |
| `docs/guide.md` | Documentation without license text. |

`scan` reads a git checkout, so the walk-through first commits the fixture. The fixed dates make the commit id
reproducible:

```console
$ cp -r ../license-classification/tests/fixtures/tiny-project tiny
$ cp tiny/extras/weird/LICENSE tiny/NOTICE
$ git -C tiny init --quiet --initial-branch=main
$ git -C tiny add --all
$ GIT_AUTHOR_DATE=2026-12-08T00:00:00Z GIT_COMMITTER_DATE=2026-12-08T00:00:00Z \
    git -C tiny -c user.name=Example -c user.email=example@example.com commit --quiet --message=initial
$ git -C tiny remote add origin https://github.com/example/tiny.git
```

## The scan

```console
$ license-classification scan --commit="$(git -C tiny rev-parse HEAD)" --output=tiny.evidence.json tiny
tiny.evidence.json: 3 files, 3 findings
```

The scan reads only the three files in which the project declares its license: `LICENSE` and `NOTICE`, which are
license files at the root, and `README.md`, the root README. The rest of the tree is not read. ScanCode finds MIT in
`LICENSE` and nothing in `README.md`, and licensee agrees on `LICENSE`. ScanCode matches nothing at all in `NOTICE`,
so the scan records the whole file as an unknown text, by its SHA-256 digest. The evidence records a copy of the core
config and of each scanning tool's config.

## The first determination

With no ruleset configured, `determine` applies the reference ruleset from the package, and the determination
records its name, version, and digest:

```console
$ license-classification determine --output=tiny.reference.json tiny.evidence.json
```

The result is `undetermined`. `review` explains why, and says who can settle each item:

```console
$ license-classification review tiny.evidence.json
Evidence of https://github.com/example/tiny.git at f4e04ccb8324adaf259b32cf71e176d4f59b2c8a

Files that declare the license: 3
  LICENSE (license_files 'licen[cs]e'): MIT
  NOTICE (license_files 'notice'): unknown text 10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68
  README.md (declaring_files '/readme[-_.]?*'): nothing
Files a tool could not read: 0
Texts that match no published license: 1
  10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68: NOTICE
Files in which the tools found different licenses: 0
Declared readings that do not apply: 0
Discovered findings: none recorded, since the scan was not deep

Open items under the ruleset reference 1.0.0 that a reading can settle: 1
  Is the license text with SHA-256 10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68 an open-source license?
    read: NOTICE
    record: a declared reading citing each of these files, whose expression names every license found in them, or a default for the text in the ruleset
Open items only the ruleset's owner can settle: 0
Open items of a project that declares no license: 0
```

Each declaring file is listed with the member of the core config and the pattern that made it one, and with what the
tools found in it. For a README, it lists what counts, the expressions of the matches whose rules carry a declaring
label, and after `not counted:` the expressions of the matches that do not, such as a mention of a license that
ScanCode labels only a reference. A README whose detection merges a notice of Apache-2.0 with a mention of a
proprietary license is listed as `README.md (declaring_files '/readme[-_.]?*'): Apache-2.0; not counted:
LicenseRef-scancode-proprietary-license`. `review --json` writes the same lists as JSON, for a program that assigns
the items to readers; [the JSON form](#the-json-form) at the end of this page describes its members.

A reading **cites** the files in its `files`, and it is **active** when no other reading supersedes it. A file that an
active reading cites, a note reading included, is left out of the lists of unread files, unknown texts, and files in
which the tools disagree, because a reader has already looked at it. The open items still show what the determination
leaves open, whatever the readings cite.

A reader opens `NOTICE` and finds the Quiet Harbor License, terms written for this project that have no SPDX
identifier and no ScanCode key. `review` lists every open item about a text as one that a reading can settle, because
a text that the scanners did not recognize often turns out to be a published license, which a declared reading then
names. This text is not one: the expression of a reading may name only SPDX identifiers and `LicenseRef-scancode-`
names, and the Quiet Harbor License has neither, so the reader has no reading to record. What remains is the other
course that the hint names, a default for the text in the ruleset. Whether such terms are acceptable is not a fact
about the project; it is a decision, and it belongs to the owner of the ruleset.

## The determination under two rulesets

Acme, a made-up company, answers that question in its own ruleset. Its ruleset is the reference ruleset with a new
name and version and two defaults, kept in `acme-defaults.json`:

```json
[
  {
    "id": "harbor-open-source",
    "applies_to": {"text_sha256": "10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68"},
    "question": "open-source",
    "answer": "no",
    "reason": "The Quiet Harbor License permits no use beyond reading, keeping, and handing on the files.",
    "reference": "Acme open-source policy, section 4.2"
  },
  {
    "id": "harbor-kind",
    "applies_to": {"text_sha256": "10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68"},
    "question": "kind",
    "answer": "free-restricted",
    "reason": "The license lets anyone hold and pass on the files, under restrictions.",
    "reference": "Acme open-source policy, section 4.2"
  }
]
```

```console
$ python3 - <<'EOF'
import json
ruleset = json.load(open("../license-classification/src/license_classification/configs/ruleset.json"))
ruleset["name"] = "acme"
ruleset["version"] = "2026.12.0"
with open("acme-defaults.json") as file:
    ruleset["defaults"] = json.load(file)
with open("acme.json", "w") as file:
    json.dump(ruleset, file, indent=2)
EOF
$ license-classification validate --ruleset=acme.json
acme.json: valid
$ license-classification determine --ruleset=acme.json --output=tiny.acme.json tiny.evidence.json
```

The same evidence is now determined:

```json
"concluded": {
  "class": "non-open-source",
  "expression": "LicenseRef-sha256-10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68 AND MIT"
},
"status": "determined"
```

The concluded expression names the unknown text by its digest, and the determination's entry for the text cites the
defaults that answered it:

```json
{
  "answers": {
    "kind": {
      "answer": "free-restricted",
      "decided_by": {"default": "harbor-kind", "kind": "default", "reference": "Acme open-source policy, section 4.2"}
    },
    "open-source": {
      "answer": "no",
      "decided_by": {"default": "harbor-open-source", "kind": "default", "reference": "Acme open-source policy, section 4.2"}
    }
  },
  "class": "non-open-source",
  "paths": ["NOTICE"],
  "subject": {"kind": "text", "text_sha256": "10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68"}
}
```

Both determinations cite the same evidence digest, and each names its own ruleset by digest. Another owner could
answer the same question differently, or leave it open, without anyone scanning the project again. Running either
`determine` command a second time, on this machine or in the image, writes the same bytes, although the image finds the
reference ruleset under `/etc/xdg/license-classification/` and this machine finds it inside the package.

## A deep scan

A deep scan also reads the rest of the tree and records what it finds there as discovered findings. It gives each
discovered file a role from a roles file; this one uses the example roles file of the repository, which assigns roles
by the names of directories and files:

```console
$ ROLES=../license-classification/examples/roles/conventional.json
$ license-classification scan --deep --roles="$ROLES" --commit="$(git -C tiny rev-parse HEAD)" --output=tiny.deep.json tiny
tiny.deep.json: 10 files, 10 findings
$ license-classification determine --ruleset=acme.json --output=tiny.deep.acme.json tiny.deep.json
```

The determination is the same as before, with another evidence digest: discovered findings never change the concluded
license or its class. `review` lists them, one line for each license and unknown text, with the files it was found in
and their roles:

```console
$ license-classification review --ruleset=acme.json tiny.deep.json
...
Discovered findings, which do not change the determination: 7 files
  BSD-3-Clause: lib/zstd/LICENSE (vendored), vendor/bsdlib/LICENSE (vendored)
  GPL-2.0-or-later: tests/helper.c (test)
  MIT: src/main.c (project)
  Zlib: src/minizip/LICENSE (unclear)
  unknown text 10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68: extras/weird/LICENSE (unclear)
  unknown text 57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0: src/odd.c (project)
...
```

The roles come from the locations: `tests/helper.c` is `test`, `vendor/bsdlib/LICENSE` and `lib/zstd/LICENSE` are
`vendored`, and the two nested license files, `src/minizip/LICENSE` and `extras/weird/LICENSE`, make their
directories `unclear`, because a license file inside a project's own tree suggests a bundled copy of another project,
but the location alone cannot show it. `src/odd.c` names terms that it does not state.

None of this is a declaration of the project, so a reader who wants the roles right for their own purposes, for
example to know which code is bundled, records role readings. A reader opens `src/minizip/LICENSE`, finds the zlib
license of minizip, and records in `minizip.json` that `src/minizip` is vendored code:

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
$ license-classification review tiny.deep.json --add-reading=minizip.json
tiny.deep.json: added reading r1
$ license-classification review tiny.deep.json --add-reading=minizip.json
minizip.json: duplicate reading id 'r1'
```

The second attempt is refused, because the id is taken. `review` now lists `src/minizip/LICENSE` as `vendored`, and
the determination is still the same. A role reading on a declaring file is different: it decides whether the file
counts, as when a README that only mentions a license is recorded as `docs`.

Readings are appended and never edited. If the reader later finds `r1` wrong, a new reading with its own id lists
`"supersedes": ["r1"]`, and from then on only the new reading applies; [evidence.md](evidence.md#the-readings) gives
the rules.

## The JSON form

`review --json` writes the review as one JSON object, in the canonical form in which `determine` writes a
determination: keys sorted, two-space indentation, and a trailing newline. Its members follow the sections of the
text form:

| Member | Section of the text form | Value |
| --- | --- | --- |
| `evidence` | the first line | The evidence reviewed: `sha256`, the digest of its canonical form, and its `snapshot`, with `repository`, `commit`, and `tree`. |
| `declaring_files` | Files that declare the license | One object for each declaring file, sorted by path. |
| `unread_files` | Files a tool could not read | The declaring files that a tool could not read and that no active reading cites, sorted by path, each with its `path` and its `errors`, each error with its `tool`, a `name` and a `version`, and its `message`. |
| `unknown_texts` | Texts that match no published license | The unknown texts found in declaring files that no active reading cites, sorted by digest, each with its `text_sha256` and the `paths` it was found in. |
| `disagreements` | Files in which the tools found different licenses | The declaring files, cited by no active reading, in which the tools found different licenses or texts, sorted by path. Each has its `path` and, under `tools`, what each tool found: its `tool`, the `expressions` it detected, and the digests of the unknown `texts`. |
| `unapplied_readings` | Declared readings that do not apply | For each declaring file whose newest declared reading does not apply, the `reading` by id, the `path`, and the detected licenses the reading `omitted`, sorted by path. |
| `discovered` | Discovered findings | `null` when the scan was not deep, and otherwise what it found outside the declaring files. |
| `determination` | Open items | The open items of the determination under the configured ruleset, split by who can settle them. |

A declaring file has its `path`, its `declaration` as the evidence records it, its `role` after role readings, and two
lists of strings, each a license expression or `unknown text` followed by a digest. `counted` holds what counts in the
file: in a README, the expressions of the matches whose rules carry a declaring label, and in any other declaring file,
every detection except an unknown text whose matches only point to other files, as in "see COPYING"
([evidence.md](evidence.md#the-findings)). `not_counted` holds the rest, such as a detection of licensee or a match that
ScanCode labels only a reference in a README, and an unknown text that only points to other files in any declaring file.
Declared readings change neither list.

`discovered` has `files`, the number of discovered files; `licenses`, one object for each license and then each
unknown text found in them, with its `license` or its `text_sha256` and its `paths`; and `unread`, the discovered files
that a tool could not read. Each path in `licenses` and `unread` is an object with the `path` and the file's `role`.

`determination` names its `ruleset` by `name`, `version`, and `sha256`, and has three lists of open items, each item
with the members it has in the determination (`kind`, `subject`, `topic`, `paths`, and `question`):

- `for_readers` holds the role items, the file items, and the items about unknown texts. Each item has one more
  member, `reading`, the kind of reading that would settle it: `role` for a role item, and `declared` for the others.
- `for_ruleset_owner` holds the items about licenses, which only the ruleset's owner settles.
- `for_new_scan` holds the item of a project that declares no license, whose subject is `NONE`.

Each list is sorted by kind, subject, topic, and question. The first review of this page writes, in part:

```json
{
  "declaring_files": [
    {
      "counted": ["MIT"],
      "declaration": {"by": "license_files", "pattern": "licen[cs]e"},
      "not_counted": [],
      "path": "LICENSE",
      "role": "project"
    },
    ...
  ],
  "determination": {
    "for_new_scan": [],
    "for_readers": [
      {
        "kind": "text",
        "paths": ["NOTICE"],
        "question": "Is the license text with SHA-256 10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68 an open-source license?",
        "reading": "declared",
        "subject": "10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68",
        "topic": "open-source"
      }
    ],
    "for_ruleset_owner": [],
    "ruleset": {"name": "reference", "sha256": "c737706995f5895469803a01baef504bb4221a5c97cc64b1a82be4adc0b573c6", "version": "1.0.0"}
  },
  "discovered": null,
  ...
}
```
