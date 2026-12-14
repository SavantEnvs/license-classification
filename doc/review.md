# Review: from a first scan to a determined license

This page walks the small fixture project in `tests/fixtures/tiny-project` from its first scan to a determined
license. It shows what the scan reads, what it cannot decide, how a reader settles it, and how two rulesets reach
different conclusions from the same evidence. The outputs below are those of real runs of the tool. The commands run
in an empty directory next to a clone of this repository, with the reference ruleset's data already fetched, licensee
on the `PATH`, and no config installed under `~/.config/license-classification/` or `/etc/xdg/license-classification/`,
so the reference configs apply unless an option names another file.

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
| `vendor/bsdlib/` | BSD-licensed code in a `vendor` directory. |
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
tiny.evidence.json: 3 files, 4 findings
```

The scan reads only the three files in which the project declares its license: `LICENSE` and `NOTICE`, which are
license files at the root, and `README.md`, the root README. The rest of the tree is not read. ScanCode finds MIT in
`LICENSE`, which its rule of evidence S2 admits, as it admits every statement of a license file, and licensee agrees.
ScanCode matches nothing at all in `NOTICE` or in `README.md`. The evidence records a copy of the core config and of
each provider's config, with the provider's rules of evidence.

## The first determination

With no ruleset configured, `determine` applies the reference ruleset from the package, and the determination
records its name, version, and digest:

```console
$ license-classification determine --output=tiny.reference.json tiny.evidence.json
```

The result is `undetermined`. `review` explains why, and says who can settle each item:

```console
$ license-classification review tiny.evidence.json
Evidence of https://github.com/example/tiny.git at fc542e17813a9f7e31cd6e2b32d20a0528a086c0

Files that declare the license: 3
  LICENSE (license 'licen[cs]e')
    licensee: MIT, admitted by L1
    scancode-toolkit: MIT, admitted by S2
  NOTICE (license 'notice')
    scancode-toolkit: nothing
  README.md (readme '/readme[-_.]?*')
    scancode-toolkit: nothing
Files no heard provider read: 0
Contested detections: 0
License files in which nothing was found: 1
  NOTICE: text 10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68
Texts that match no published license: 0
Files in which the providers found different licenses: 0
Declared readings that apply: 0

Open items under the ruleset reference 1.0.0 that a reading can settle: 1
  What license does NOTICE carry, since no provider that the ruleset hears found one in it?
    read: NOTICE
    record: a declared reading citing this file
Open items for the ruleset's owner: 0
Open items of a project that declares no license: 0
```

Each declaring file is listed with its kind and the pattern of the core config that made it one, and under it what each
provider that the ruleset hears answered: each detection with its verdict and the rule of evidence that gave it, `nothing` when the provider
read the file and found nothing, and `could not read` when it failed. A provider that did not examine the file is left
out, as licensee is for `README.md` here. A README whose detection merges a notice of Apache-2.0 with the words "Non
Commercial" is listed as `scancode-toolkit: Apache-2.0 AND LicenseRef-scancode-proprietary-license, contested by S7`,
and it appears again under the contested detections, with the lines it covers, so that a reader can find it. Each
declared reading that applies to a file is listed under the declared readings that apply, with the file, the reading's
id and expression, and the licenses that it **replaces**: those that the providers the ruleset hears admitted or
contested in the file and that the reading's expression does not name. A reading of a README in which ScanCode joined
the license it states with a misreading, as `LGPL-2.0-or-later AND LGPL-2.1-or-later`, with the expression
`LGPL-2.1-or-later`, is listed as `README.md: reading r1, LGPL-2.1-or-later, replaces LGPL-2.0-or-later`. A reading is
taken as its reader signs it, so it applies whatever it replaces; this list is how anyone checks what a reader set
aside. `review --json` writes the same lists as JSON, for a program that assigns the items to readers; [the JSON
form](#the-json-form) at the end of this page describes its members.

A reading **cites** the files in its `files`, and it is **active** when no other reading supersedes it. A file that an
active reading cites, a note reading included, is left out of the lists of unread files, contested detections, license
files in which nothing was found, unknown texts, and files in which the providers disagree, because a reader has
already looked at it. The declared readings that apply are listed whatever they cite, and the open items still show
what the determination leaves open.

`review` shows only the providers that the ruleset hears, the providers in the order of its `providers` member
([ruleset.md](ruleset.md)). The answers of any other provider that ran stay in the evidence, but they are left out of
every list: of a declaring file's answers, of the errors of an unread file, of the contested detections, of the unknown
texts, and of the disagreements. To see them, a reader reviews the evidence under a ruleset that hears that provider.

## Reading the notice

A reader opens `NOTICE` and finds "The Quiet Harbor License", terms written for this project that have no SPDX
identifier and no ScanCode key, which is why neither provider found anything. A license file in which no provider
found anything is not a file that declares nothing: it is where the project states its terms, so the determination
waits for a reader. The reader cannot name the terms, so the reading names the text by its digest, which `review`
lists, and states in words what the file holds, in `harbor.json`:

```json
{
  "id": "r1",
  "kind": "declared",
  "scope": ".",
  "expression": "LicenseRef-sha256-10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68",
  "statement": "NOTICE holds the Quiet Harbor License, terms written for this project, which permit reading, keeping, and handing on the files and nothing more.",
  "files": ["NOTICE"],
  "reader": {"kind": "person", "id": "jane@example.com"},
  "date": "2026-12-08",
  "supersedes": []
}
```

```console
$ license-classification review tiny.evidence.json --add-reading=harbor.json
tiny.evidence.json: added reading r1
$ license-classification review tiny.evidence.json --add-reading=harbor.json
harbor.json: a second reading with the id 'r1'
```

The second attempt is refused, because the id is taken. Readings are appended and never edited. If the reader later
finds `r1` wrong, a new reading with its own id lists `"supersedes": ["r1"]`, and from then on only the new reading
applies; [evidence.md](evidence.md#the-readings) gives the rules. `review --add-reading` also determines the evidence
with and without a new reading, and refuses one that makes a determined project undetermined or changes nothing in the
determination ([specification.md](specification.md#615-adding-a-reading)). This reading changes the determination, so
it is recorded.

Sometimes a project needs two readings that are refused one at a time. Suppose a reader finds that a file the evidence
puts among the documentation is in fact a license of vendored code. A role reading that counts the file may leave the
project undetermined, because nothing yet says what the file holds, and a declared reading of the file alone changes
nothing, because the file is not counted. The reader then writes both readings into one file as a JSON array,
`[{"id": "r2", "kind": "role", ...}, {"id": "r3", "kind": "declared", ...}]`, and adds them with one
`review --add-reading`. The command appends them in order and judges them together, comparing the determination
before the first with the determination after the last, and records both as separate readings or neither.

The reading applies to `NOTICE`, so the file now contributes the text, and `review` lists the reading with what it
replaced, which is nothing, since no provider found anything in the file:

```console
$ license-classification review tiny.evidence.json
Evidence of https://github.com/example/tiny.git at fc542e17813a9f7e31cd6e2b32d20a0528a086c0

Files that declare the license: 3
  LICENSE (license 'licen[cs]e')
    licensee: MIT, admitted by L1
    scancode-toolkit: MIT, admitted by S2
  NOTICE (license 'notice')
    scancode-toolkit: nothing
  README.md (readme '/readme[-_.]?*')
    scancode-toolkit: nothing
Files no heard provider read: 0
Contested detections: 0
License files in which nothing was found: 0
Texts that match no published license: 0
Files in which the providers found different licenses: 0
Declared readings that apply: 1
  NOTICE: reading r1, LicenseRef-sha256-10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68, replaces nothing

Open items under the ruleset reference 1.0.0 that a reading can settle: 1
  Is the license text with SHA-256 10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68 an open-source license?
    read: NOTICE
    record: a declared reading naming the license that the text turns out to be, or a default for the text in the ruleset
Open items for the ruleset's owner: 0
Open items of a project that declares no license: 0
```

Under the reference ruleset the determination is still undetermined, with one open item, `Is the license text with
SHA-256 10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68 an open-source license?`. The reading has
moved the question from the reader to the ruleset: a reader has said what `NOTICE` holds, and what is left is whether
those terms are acceptable. Either a reader or the ruleset's owner can settle an item about a text: a reader by a
declared reading that names the published license the text turns out to be, and the owner by a default on its digest.
The Quiet Harbor License has no published name, so no reading can name it, and no source can answer for a text written
for one project. Whether such terms are acceptable is not a fact about the project; it is a decision, and here it
belongs to the owner of the ruleset.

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
$ license-classification determine --output=tiny.reference.json tiny.evidence.json
$ license-classification determine --ruleset=acme.json --output=tiny.acme.json tiny.evidence.json
```

The reference ruleset leaves the evidence undetermined with the question of the text, and under the Acme ruleset the
same evidence is determined:

```json
"concluded": {
  "class": "non-open-source",
  "expression": "LicenseRef-sha256-10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68 AND MIT"
},
"status": "determined"
```

The concluded expression names the text by its digest, and the determination's entry for the text cites the defaults
that answered it:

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

A role reading is the other kind of reading that changes a determination. It gives a declaring file a role, which
decides whether the file counts: a root license file that covers only the project's fonts, for example, is recorded as
`assets` or `docs`, and the ruleset then counts or ignores it by the treatment of that role.

## A later commit

A reading rests on the files it cites, so it still holds at a later commit whose cited files say the same.
`review --carry-readings` copies such readings from the evidence of an earlier commit, the stored record, into the
evidence of a new one, so that a project is reviewed once and not at every commit. Suppose the project's next commit
adds a line to `README.md` about how to build it:

```console
$ printf '\nBuild it with `make`.\n' >> tiny/README.md
$ git -C tiny add README.md
$ GIT_AUTHOR_DATE=2026-12-15T00:00:00Z GIT_COMMITTER_DATE=2026-12-15T00:00:00Z \
    git -C tiny -c user.name=Example -c user.email=example@example.com commit --quiet --message='documents the build'
$ license-classification scan --commit="$(git -C tiny rev-parse HEAD)" --output=tiny-2.evidence.json tiny
tiny-2.evidence.json: 3 files, 4 findings
$ license-classification review tiny-2.evidence.json --carry-readings=tiny.evidence.json
Readings carried from the stored evidence: 1 of 1
  r1: carried
tiny-2.evidence.json: carried readings r1
```

The new scan writes evidence without readings, and the command appends `r1` to it, unchanged, with its reader and its
date, because the only file it cites, `NOTICE`, has the same text at the new commit. A cited file also says the same
when its text changed but the digests of everything the providers detected in it did not, so a reading of a README
survives an edit to the README's other lines. The exception is a file that licensee reports a license in, since licensee
gives its detection the digest of the whole file, as every provider does in a license file: such a file says the same
only when its text is unchanged. The carried readings are judged together by the same check as `review --add-reading`,
and they are recorded all together or not at all. Here `r1` turns the open item about `NOTICE` into the question about
its text, as it did at the first commit, so it is recorded.

When a cited file changes what it says, the reading stays behind. If a later commit respells the license's name in
`NOTICE` as "The Quiet Harbour License", the text has another digest, and no provider detected anything in it whose
digest could stay the same:

```console
$ sed -i 's/Quiet Harbor License/Quiet Harbour License/' tiny/NOTICE
$ git -C tiny add NOTICE
$ GIT_AUTHOR_DATE=2026-12-22T00:00:00Z GIT_COMMITTER_DATE=2026-12-22T00:00:00Z \
    git -C tiny -c user.name=Example -c user.email=example@example.com commit --quiet --message='respells the harbor'
$ license-classification scan --commit="$(git -C tiny rev-parse HEAD)" --output=tiny-3.evidence.json tiny
tiny-3.evidence.json: 3 files, 4 findings
$ license-classification review tiny-3.evidence.json --carry-readings=tiny-2.evidence.json
Readings carried from the stored evidence: 0 of 1
  r1: not carried: NOTICE has neither the text nor the detections that it has in the stored evidence
tiny-3.evidence.json: carried no reading
```

The evidence is left as the scan wrote it, and a reader reads `NOTICE` again and records a new reading against
`tiny-3.evidence.json`. A cited file that was renamed or removed keeps a reading behind in the same way, reported as a
file that is not a declaring file of the evidence.
[specification.md](specification.md#616-carrying-readings-to-another-snapshot) gives the exact rule.

## The JSON form

`review --json` writes the review as one JSON object, in the canonical form in which `determine` writes a
determination: keys sorted, two-space indentation, and a trailing newline. Its members follow the sections of the
text form:

| Member | Section of the text form | Value |
| --- | --- | --- |
| `evidence` | the first line | The evidence reviewed: `sha256`, the digest of its canonical form, and its `snapshot`, with `repository`, `commit`, and `tree`. |
| `declaring_files` | Files that declare the license | One object for each declaring file, sorted by path. |
| `unread_files` | Files no heard provider read | The declaring files that no provider the ruleset hears read, and that no active reading cites, sorted by path: a provider may have failed on the file, not run, or not examined it, as licensee does not examine a file outside the root. Each has its `path` and its `errors`, the errors that the evidence records for the file from the providers the ruleset hears, each with its `provider`, a `name` and a `version`, and its `message`; the list is empty when no provider failed on the file. |
| `contested` | Contested detections | The contested detections that the providers the ruleset hears report in declaring files that no active reading cites, sorted by path, each with the `path`, the `provider` by name, the `expression`, the `rule_of_evidence`, and the `lines` that its own matches cover in the file, `[first, last]`, or null when it has none; a match copied from another file does not count. |
| `silent_files` | License files in which nothing was found | The declaring files of the kind `license`, cited by no active reading, that some provider the ruleset hears read and in which none of those providers admitted or contested anything, sorted by path, each with its `path` and its `text_sha256`. |
| `unknown_texts` | Texts that match no published license | The unknown texts of the admitted detections that the providers the ruleset hears report in declaring files that no active reading cites, sorted by digest, each with its `text_sha256` and the `paths` it was found in. |
| `disagreements` | Files in which the providers found different licenses | The declaring files, cited by no active reading, in which the providers that the ruleset hears and that read them admitted different licenses or texts, sorted by path. Each has its `path` and, under `providers`, what each provider admitted: its `provider`, the `expressions` it admitted, and the digests of the unknown `texts`. |
| `applied_readings` | Declared readings that apply | For each declaring file to which a declared reading applies, the file's candidate ([evidence.md](evidence.md#the-readings)), sorted by path: the `path`, the `reading` by id, its `expression` as written, and `replaced`, the licenses that the reading replaced without naming them, sorted. Those are the licenses of the admitted and contested detections that the providers the ruleset hears report in the file, less those of the reading's expression, compared as exact strings, with each unknown license written as `LicenseRef-sha256-` followed by the digest of its text, as in `unknown_texts`. `replaced` is empty when the reading names everything the providers found, and for a file that they could not read or in which they found nothing. |
| `determination` | Open items | The open items of the determination under the configured ruleset, split by who can settle them. |

A declaring file has its `path`, its `kind`, its `pattern` or its `referenced_by` as the evidence records them, its
`role` after role readings, and `answers`, one object for each provider that the ruleset hears and that answered about
the file, sorted by provider name. An answer has the `provider` by name and either `error`, true when the provider could
not read the file, or `detections`, a list of objects with the `expression`, the `verdict`, and the `rule_of_evidence`,
which is null when no rule applied. Declared readings change none of these.

`determination` names its `ruleset` by `name`, `version`, and `sha256`, and has three lists of open items, each item
with the members it has in the determination (`kind`, `subject`, `topic`, `paths`, and `question`):

- `for_readers` holds the role items, the detection items, the file items, the items about unknown texts, and the
  items about a license that names an unknown identifier of the ruleset, such as
  `LicenseRef-scancode-unknown-license-reference`, which only a declared reading writes and which no default may
  answer ([specification.md](specification.md#53-defaults)). Each item has one more member, `reading`, the kind of
  reading that would settle it: `role` for a role item, and `declared` for the others. The ruleset's owner can also
  settle an item about an unknown text, with a default on its digest, as the walk-through above does.
- `for_ruleset_owner` holds the other items about licenses. The ruleset's owner settles them with a default, and a
  reader can also settle one by reading the files it was found in differently, with a declared reading whose
  expression does not name the license.
- `no_license` holds the item of a project that declares no license, whose subject is `NONE`, which a reading or a new
  scan settles. A declared reading settles it when it applies to a counted file and gives that file a license, and a
  role reading settles it when it gives a role whose treatment is `count` to a declaring file that has a license.
  Either needs a declaring file with something to restate: a file that no provider the ruleset hears read, a license
  file in which they found nothing, or a file with an admitted or a contested detection. When no declaring file has
  one, only a new scan settles it.

Each list is sorted by kind, subject, topic, and question. The first review of this page writes, in part:

```json
{
  "applied_readings": [],
  "declaring_files": [
    {
      "answers": [
        {"detections": [{"expression": "MIT", "rule_of_evidence": "L1", "verdict": "admitted"}], "provider": "licensee"},
        {"detections": [{"expression": "MIT", "rule_of_evidence": "S2", "verdict": "admitted"}], "provider": "scancode-toolkit"}
      ],
      "kind": "license",
      "path": "LICENSE",
      "pattern": "licen[cs]e",
      "role": "project"
    },
    ...
  ],
  "determination": {
    "for_readers": [
      {
        "kind": "file",
        "paths": ["NOTICE"],
        "question": "What license does NOTICE carry, since no provider that the ruleset hears found one in it?",
        "reading": "declared",
        "subject": "NOTICE",
        "topic": "license"
      }
    ],
    "for_ruleset_owner": [],
    "no_license": [],
    "ruleset": {"name": "reference", "sha256": "04ac7b419d85453d1f266a9b0c63d3c2609a32d5fa29722ff2a7921ce0d96aef", "version": "1.0.0"}
  },
  "silent_files": [
    {"path": "NOTICE", "text_sha256": "10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68"}
  ],
  ...
}
```
