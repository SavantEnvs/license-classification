# Review: from a first scan to a determined license

This page has two walk-throughs. The first takes the small fixture project in `tests/fixtures/tiny-project` from
its first scan to a determined license. It shows what the scan cannot decide, how a reader records what the files
say, and how two rulesets reach different conclusions from the same evidence. The second finishes the zlib example of
the [README](../README.md#readings-and-review), where a sentence that only mentions a license changes the result.
Every command and output below is real; the commands run in an empty directory next to a clone of this repository,
with the reference ruleset's data already fetched and no config installed under `~/.config/license-classification/`
or `/etc/xdg/license-classification/`, so the reference configs apply unless an option names another file.

## The fixture

The fixture is a tree of a few files, chosen so that each kind of rule of the conventional roles file and each kind of
open item appears once:

| Path | Content |
| --- | --- |
| `LICENSE`, `src/main.c` | The MIT license, and a file tagged `SPDX-License-Identifier: MIT`. |
| `src/odd.c` | A comment saying that the file "is licensed under the Harbor terms", with no terms. |
| `src/minizip/` | A copy of minizip with its own zlib `LICENSE`. |
| `vendor/bsdlib/`, `lib/zstd/` | BSD-licensed code in a `vendor` directory, and in a directory that `.gitmodules` declares as a submodule. |
| `tests/helper.c` | A test helper under GPL-2.0-or-later. |
| `extras/weird/LICENSE` | A license text that matches no published license. |
| `docs/guide.md` | Documentation without license text. |

`scan` reads a git checkout, so the walk-through first commits the fixture. The fixed dates make the commit id
reproducible:

```console
$ cp -r ../license-classification/tests/fixtures/tiny-project tiny
$ git -C tiny init --quiet --initial-branch=main
$ git -C tiny add --all
$ GIT_AUTHOR_DATE=2026-12-08T00:00:00Z GIT_COMMITTER_DATE=2026-12-08T00:00:00Z \
    git -C tiny -c user.name=Example -c user.email=example@example.com commit --quiet --message=initial
$ git -C tiny remote add origin https://github.com/example/tiny.git
```

## The scan

The reference roles file has no rules and would make every file `project`. This walk-through scans with the
conventional roles file instead, which assigns roles by the names of directories and files:

```console
$ ROLES=../license-classification/src/license_classification/configs/roles/conventional.json
$ license-classification scan --roles="$ROLES" --commit="$(git -C tiny rev-parse HEAD)" --output=tiny.evidence.json tiny
tiny.evidence.json: 8 files, 9 findings
```

The evidence records a copy of the roles file in `roles_file`, with its path and digest, and a copy of each scanning
tool's config.

The scan records eight license-relevant files. `docs/guide.md` holds no license text, so it is not among them, and
neither are `src/minizip/unzip.c` and `vendor/bsdlib/lib.c`, which carry no license notice of their own. The roles
come from the locations: `tests/helper.c` is `test`, `vendor/bsdlib/LICENSE` and `lib/zstd/LICENSE` are `vendored`,
and `LICENSE`, `src/main.c`, and `src/odd.c` are `project`. The two nested license files, `src/minizip/LICENSE` and
`extras/weird/LICENSE`, make their directories `unclear`, because a license file inside a project's own tree
suggests a bundled copy of another project, but the location alone cannot show it.

ScanCode finds MIT, BSD-3-Clause, Zlib, and GPL-2.0-or-later. In `src/odd.c` it finds the start of a license
statement that names no published license, and it matches nothing at all in `extras/weird/LICENSE`. Both are recorded
as unknown texts, by the SHA-256 digest of the text.

## The first determination

With no ruleset configured, `determine` applies the reference ruleset from the package, and the determination
records its path with the origin `package`:

```console
$ license-classification determine --output=tiny.reference.json tiny.evidence.json
```

The result is `undetermined`. `review` explains why, and says who can settle each item:

```console
$ license-classification review tiny.evidence.json
Evidence of https://github.com/example/tiny.git at d4197ad5bc1f4569c32285621c4f62faf0bf688e

Paths whose role the scan left unclear: 2
  extras/weird/LICENSE: under extras/weird/, which has its own license file 'extras/weird/LICENSE': a nested license file inside project code suggests a bundled copy, but the location does not decide it
  src/minizip/LICENSE: under src/minizip/, which has its own license file 'src/minizip/LICENSE': a nested license file inside project code suggests a bundled copy, but the location does not decide it
Files a tool could not read: 0
Texts that match no published license: 2
  10ed24832076234f0002464f021c9a64aa4ebdede88a45c22993ab61bb028a68: extras/weird/LICENSE
  57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0: src/odd.c
Files in which the tools found different licenses: 0
Declared readings that do not apply: 0

Open items under the ruleset reference 1.0.0 that a reading can settle: 3
  What is the role of the code that extras/weird/LICENSE covers?
    read: extras/weird/LICENSE
    record: a role reading citing what the files say
  What is the role of the code that src/minizip/LICENSE covers?
    read: src/minizip/LICENSE
    record: a role reading citing what the files say
  Is the license text with SHA-256 57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0 an open-source license?
    read: src/odd.c
    record: a declared reading citing each of these files, whose expression names every license found in them, or a default for the text in the ruleset
Open items only the ruleset's owner can settle: 0
```

The GPL in `tests/helper.c` raises no question, because the reference ruleset ignores the `test` role. The unknown
text in `extras/weird/LICENSE` raises no question of its own either: its file is in the `unclear` role, whose
treatment in the reference ruleset is `undetermined`, so the file is not counted and the open question there is its
role.

`review --json` writes the same lists as JSON, for a program that assigns the items to readers.

## Readings

A reader opens `src/minizip/LICENSE`, finds the zlib license of minizip, and records that `src/minizip` is vendored
code, in `minizip.json`:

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

The same reader records, in `weird.json`, that nothing under `extras/` is part of the program:

```json
{
  "id": "r2",
  "kind": "role",
  "path": "extras",
  "role": "optional",
  "statement": "Nothing under extras/ is built or installed by the project's build; extras/weird/LICENSE covers files the project ships for readers only.",
  "files": ["extras/weird/LICENSE"],
  "reader": {"kind": "person", "id": "jane@example.com"},
  "date": "2026-12-08",
  "supersedes": []
}
```

Each reading is appended to the evidence:

```console
$ license-classification review tiny.evidence.json --add-reading=minizip.json
tiny.evidence.json: added reading r1
$ license-classification review tiny.evidence.json --add-reading=weird.json
tiny.evidence.json: added reading r2
```

Adding the second reading again is refused, because its id is taken:

```console
$ license-classification review tiny.evidence.json --add-reading=weird.json
weird.json: duplicate reading id 'r2'
```

A role is a fact about one project, so it is always settled this way, in the project's own evidence. A ruleset
applies to every project alike and cannot give the role of a path.

The text in `src/odd.c` is different. The file says that it is licensed under "the Harbor terms", but those terms
have no SPDX identifier and no ScanCode key, so a declared reading has no published name to state. Whether such a
file is acceptable is not a fact about the project; it is a decision, and it belongs to the owner of the ruleset.

## The determination under two rulesets

Under the reference ruleset, the two role questions are settled, and the text in `src/odd.c` remains open:

```console
$ license-classification determine --output=tiny.reference.json tiny.evidence.json
```

```json
"open_items": [
  {
    "kind": "text",
    "paths": ["src/odd.c"],
    "question": "Is the license text with SHA-256 57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0 an open-source license?",
    "subject": "57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0",
    "topic": "open-source"
  }
],
"status": "undetermined"
```

Acme, a made-up company, answers that question in its own ruleset. Its ruleset is the reference ruleset with a new
name and version and two defaults, kept in `acme-defaults.json`:

```json
[
  {
    "id": "unstated-terms-open-source",
    "applies_to": {"text_sha256": "57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0"},
    "question": "open-source",
    "answer": "no",
    "reason": "The notice licenses the file under terms it does not state, so Acme does not treat it as open source.",
    "reference": "Acme open-source policy, section 4.2"
  },
  {
    "id": "unstated-terms-kind",
    "applies_to": {"text_sha256": "57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0"},
    "question": "kind",
    "answer": "unstated",
    "reason": "The notice names terms without stating them.",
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
  "expression": "BSD-3-Clause AND LicenseRef-sha256-57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0 AND MIT AND Zlib"
},
"status": "determined"
```

The concluded expression names the unknown text by its digest, and the determination's entry for the text cites the
defaults that answered it:

```json
{
  "answers": {
    "kind": {
      "answer": "unstated",
      "decided_by": {"default": "unstated-terms-kind", "kind": "default", "reference": "Acme open-source policy, section 4.2"}
    },
    "open-source": {
      "answer": "no",
      "decided_by": {"default": "unstated-terms-open-source", "kind": "default", "reference": "Acme open-source policy, section 4.2"}
    }
  },
  "class": "non-open-source",
  "paths": ["src/odd.c"],
  "subject": {"kind": "text", "text_sha256": "57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0"}
}
```

Both determinations cite the same evidence digest, and each names its own ruleset by digest. Another owner could
answer the same question differently, or leave it open, without anyone scanning the project again. Running either
`determine` command a second time writes the same bytes. In the image, with the directory mounted at the same path,
the `acme` determination is again the same, while the reference determination differs in the ruleset's `path` and
`origin` alone, because the image finds the reference ruleset under `/etc/xdg/license-classification/`.

## zlib: a mention that reads as a license

The README stops with zlib 1.3.1, scanned with the conventional roles file, determined as strong copyleft under
`my-ruleset.json`, the reference ruleset with two defaults that classify `LicenseRef-scancode-warranty-disclaimer`. The evidence already holds the reading `r1`, which
records `contrib/` as `optional`. That result is wrong: zlib is under the zlib license, which is permissive.

The determination's list of licenses shows where each license comes from; this prints each license, its class, and
up to three of its files:

```console
$ jq -c '.licenses[] | [.subject.license, .class, .paths[:3]]' zlib.mine.json
["GPL-1.0-or-later","strong",["FAQ"]]
["LicenseRef-scancode-warranty-disclaimer","permissive",["inffast.c"]]
["Zlib","permissive",["LICENSE","README","adler32.c"]]
```

ScanCode found `GPL-1.0-or-later` in `FAQ`, where the text asks "Is zlib under the GNU license?" and answers no. The
file is at the root of the tree, where no location rule matches, so it has the `project` role and counts. The
reference ruleset classifies the GPL, so the match raises no open item, and `review` does not list it either. Nothing
but a reader can catch it. A second reading, given on standard input, records `FAQ` as documentation:

```console
$ license-classification review zlib.evidence.json --add-reading=- <<'EOF'
{"id": "r2", "kind": "role", "path": "FAQ", "role": "docs",
 "statement": "FAQ answers questions about zlib; its answer to 'Is zlib under the GNU license?' is no.",
 "files": ["FAQ"], "reader": {"kind": "person", "id": "jane@example.com"}, "date": "2026-12-08", "supersedes": []}
EOF
zlib.evidence.json: added reading r2
```

Under `my-ruleset.json`, zlib is now determined as permissive:

```console
$ license-classification determine --ruleset=my-ruleset.json --output=zlib.mine.json zlib.evidence.json
$ jq -c .status,.concluded zlib.mine.json
"determined"
{"class":"permissive","expression":"LicenseRef-scancode-warranty-disclaimer AND Zlib"}
```

The expression keeps `LicenseRef-scancode-warranty-disclaimer`, because the concluded expression names every license
found in the counted files. A default classifies a license; it does not remove it, and neither can a reading. The
match is the phrase "use at your own risk" in a compiler message in `inffast.c`. The determination's entry for it
cites the defaults that answered it:

```json
{
  "copyleft": {
    "answer": "none",
    "decided_by": {"default": "warranty-disclaimer-copyleft", "kind": "default", "reference": "Example policy, section 2"}
  },
  "open-source": {
    "answer": "yes",
    "decided_by": {"default": "warranty-disclaimer-open-source", "kind": "default", "reference": "Example policy, section 2"}
  }
}
```

Under the reference ruleset, which has no defaults, zlib stays undetermined, with that one question open for the
ruleset's owner.

Readings are appended and never edited. If the reader later finds `r1` wrong, a new reading with its own id lists
`"supersedes": ["r1"]`, and from then on only the new reading applies; [evidence.md](evidence.md#the-readings) gives
the rules.
