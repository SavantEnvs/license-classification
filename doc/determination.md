# The determination

A determination is the result of applying one ruleset to one license evidence document. It concludes the license
that the project declares from the [declaring files](evidence.md#the-declaring-files) of the evidence, and from them
only the detections that the providers' [rules of evidence](evidence.md#rules-of-evidence) admitted, of the providers
that the ruleset hears ([ruleset.md](ruleset.md#providers)). `determine` computes it; it is never edited, and it can
always be computed again. The same evidence and the same ruleset always give a
byte-identical determination, because both inputs are identified by digest and the output is written in canonical
form. Its schema is `src/license_classification/schemas/determination.schema.json`. This document explains each
field; [specification.md](specification.md) defines how each is computed and the canonical form of the bytes.

## The top level

| Field | Meaning |
| --- | --- |
| `schema_version` | The version of the determination format, currently 1. |
| `ruleset` | The ruleset applied: its `name`, `version`, and the SHA-256 digest of its canonical form. |
| `evidence` | The evidence it was applied to: the SHA-256 digest of its canonical form and its `snapshot`. |
| `licenses` | The answers and class of each license and unknown text found in the counted declaring files. |
| `roles` | For each role, the ruleset's treatment of it and which declaring files have it. |
| `status` | `determined` or `undetermined`. |
| `concluded` | The concluded license: an SPDX `expression` and its `class`. |
| `open_items` | What the evidence and the ruleset leave open, as questions. |

## The ruleset

`ruleset` identifies the ruleset by its name, version, and digest, so that a ruleset taken from a default location is
never invisible: the digest pins its content, whichever file it was read from.

```json
"ruleset": {
  "name": "reference",
  "sha256": "04ac7b419d85453d1f266a9b0c63d3c2609a32d5fa29722ff2a7921ce0d96aef",
  "version": "1.0.0"
}
```

The determination does not record where the ruleset's file was found, so it depends on nothing but the evidence and
the ruleset. `license-classification config` shows which file a command would read on a given machine
([cli.md](cli.md#configuration)).

## Licenses

`licenses` has one entry for each license, or license with an exception, and for each unknown text found in the admitted
detections of the counted declaring files. An unknown text is a statement that a provider saw but could not identify,
such as "see the file COPYING" when there is no file `COPYING`; it is named by the digest of its text, and the concluded
expression writes it as `LicenseRef-sha256-<digest>`. Each entry names its `subject`, which is `{"kind": "license",
"license": ...}` or `{"kind": "text", "text_sha256": ...}`, lists the `paths` it was found in, gives its `class`, and
gives the `answers` to the ruleset's questions. An exception found on its own, outside `X WITH Y`, is a clause without a
license to modify, so it has no entry, and the concluded expression leaves it out.

Each answer records:

- `answer`, the answer, or `null` when the question is open;
- `decided_by`, which is either a source, with its name, its `version`, the `value` it gives, and the `map_key` that
  mapped that value (the value itself, or `*`), or a default, with its id and `reference`;
- `walk`, only for a license with an exception, `X WITH Y`, and only when the question is answered: `pair` when the
  answer came from asking about `X WITH Y` itself, or from a default on it, and `base` when it came from asking about
  `X`, or from a default on `X`.

Only the questions that are asked are listed. A question is not asked when its `ask_when` condition rules it out, nor
while that condition depends on a question that is still open. Under the reference ruleset, for example, a text whose
`open-source` question is open lists only `open-source`: its `copyleft` and `kind` questions are not ruled out, but
wait on that answer. A question that is listed with a `null` answer but named by no open item did not affect the
class.

The examples that follow are entries for one-line files in a root `LICENSES` directory, each carrying an
`SPDX-License-Identifier` tag, determined under the reference ruleset, which asks the sources about a license together
with its exception first, and about the base license only when no source answers for the pair. The first shows such a
pair. Fedora allows `GPL-2.0-only WITH Classpath-exception-2.0` and OSADL lists it as `Yes (restricted)`, so both
questions are answered by the `pair` walk, and the pair is weak copyleft. The Blue Oak Council lists `GPL-2.0-only` as
strong copyleft, but the `base` walk that would ask it is never taken, so it does not appear:

```json
{
  "answers": {
    "copyleft": {
      "answer": "weak",
      "decided_by": {"kind": "source", "map_key": "Yes (restricted)", "source": "osadl", "value": "Yes (restricted)", "version": "2026-10-22T15:26:00+0000"},
      "walk": "pair"
    },
    "open-source": {
      "answer": "yes",
      "decided_by": {"kind": "source", "map_key": "allowed", "source": "fedora", "value": "allowed", "version": "1.76"},
      "walk": "pair"
    }
  },
  "class": "weak",
  "paths": ["LICENSES/f2.txt"],
  "subject": {"kind": "license", "license": "GPL-2.0-only WITH Classpath-exception-2.0"}
}
```

No copyleft source lists `GPL-2.0-or-later WITH Classpath-exception-2.0`, so its copyleft question falls through to the
`base` walk, and the Blue Oak Council's entry for `GPL-2.0-or-later` decides. Fedora does list the pair, so its
open-source question is still answered by the `pair` walk:

```json
{
  "answers": {
    "copyleft": {
      "answer": "strong",
      "decided_by": {"kind": "source", "map_key": "strong", "source": "blue-oak-copyleft", "value": "strong", "version": "11"},
      "walk": "base"
    },
    "open-source": {
      "answer": "yes",
      "decided_by": {"kind": "source", "map_key": "allowed", "source": "fedora", "value": "allowed", "version": "1.76"},
      "walk": "pair"
    }
  },
  "class": "strong",
  "paths": ["LICENSES/f3.txt"],
  "subject": {"kind": "license", "license": "GPL-2.0-or-later WITH Classpath-exception-2.0"}
}
```

The next example shows the order moving past a source. The SPDX License List lists `CC0-1.0` but does not mark it as
OSI-approved, which the reference ruleset does not map, so the walk moves on, and the FSF decides:

```json
{
  "answers": {
    "copyleft": {
      "answer": "none",
      "decided_by": {"kind": "source", "map_key": "*", "source": "blue-oak-permissive", "value": "Bronze", "version": "16"}
    },
    "open-source": {
      "answer": "yes",
      "decided_by": {"kind": "source", "map_key": "libre", "source": "fsf-api", "value": "libre", "version": "21306f84f7f9e6d1ffbb5934b0d3807015112adf"}
    }
  },
  "class": "permissive",
  "paths": ["LICENSES/f4.txt"],
  "subject": {"kind": "license", "license": "CC0-1.0"}
}
```

A license that is not open source is asked what kind of license it is instead of how strong its copyleft is:

```json
{
  "answers": {
    "kind": {
      "answer": "non-commercial",
      "decided_by": {"kind": "source", "map_key": "Non-Commercial", "source": "scancode", "value": "Non-Commercial", "version": "33.0.0"}
    },
    "open-source": {
      "answer": "no",
      "decided_by": {"kind": "source", "map_key": "non-free", "source": "fsf-api", "value": "non-free", "version": "21306f84f7f9e6d1ffbb5934b0d3807015112adf"}
    }
  },
  "class": "non-open-source",
  "paths": ["LICENSES/f11.txt"],
  "subject": {"kind": "license", "license": "CC-BY-NC-4.0"}
}
```

## Roles

`roles` has an entry for every role, whether or not any declaring file has it. `treatment` is the ruleset's treatment
of the role, `count`, `ignore`, or `undetermined`, and `settled_by` maps each declaring file that has the role to where
the role came from: `scan` for the role `project` that every declaring file has unless a role reading covers it, or a
role reading, by id. A file's role here is its final role, after readings. A file under another role was moved there
by a reading, such as a README whose contested statement a reader found to declare nothing, recorded as `docs`:

```json
"docs": {
  "treatment": "ignore",
  "settled_by": {"README.md": {"kind": "reading", "reading": "r1"}}
},
"project": {
  "treatment": "count",
  "settled_by": {"LICENSE": {"kind": "scan"}}
}
```

## The concluded license

When nothing is open, the status is `determined`. The concluded expression is then the `AND` of the expressions
admitted in the counted declaring files, with each unknown text named `LicenseRef-sha256-<digest>` and each license
stated more than once written once, and the concluded class combines the classes of its licenses by the ruleset's
`and` and `or` rules. Under the reference ruleset, a fixture
with one declaring file under `MIT OR GPL-3.0-or-later` and one under `LGPL-2.1-or-later` concludes:

```json
"concluded": {"class": "weak", "expression": "(GPL-3.0-or-later OR MIT) AND LGPL-2.1-or-later"}
```

The `OR` takes the less restrictive of permissive MIT and strong GPL-3.0-or-later, which is permissive, and the `AND`
then takes the more restrictive of permissive and weak, which is weak. Under the reference ruleset's `or`,
`least-restrictive`, a choice is decided as soon as one of its options is: `GPL-2.0-only OR LicenseRef-sha256-…`, a
choice between the GPL and terms that no source can classify, is strong copyleft, and the text raises no open item,
although the determination still lists it under `licenses`. A conjunction waits for all of its parts.

Every declaration is joined with `AND`, the most conservative reading. A project that offers a choice between two
licenses in two files, `LICENSE-GPL` and `LICENSE-MIT`, therefore concludes `GPL-3.0-only AND MIT`, which is strong
copyleft, the stricter of the two, until a reader records the choice as a declared reading of both files with the
expression `GPL-3.0-only OR MIT` ([evidence.md](evidence.md#the-readings)).

When anything that the concluded license depends on is open, the status is `undetermined`, and both `expression` and
`class` are `null`. An undetermined result is not an error: `determine` exits with status 0, and the open items say
what is missing.

## Open items

Each open item is a question that a reading or a default can answer:

| Field | Meaning |
| --- | --- |
| `kind` | What is open: `license`, `text`, `detection`, `file`, or `role`. |
| `subject` | The license, the text's digest, or the path. |
| `topic` | The question left open: the name of an authority, `class`, `license`, or `role`. |
| `paths` | The files that the item concerns. |
| `question` | The question in words. |

The items arise in these ways:

- A license or text that no source and no default answers for a question that its class needs. The question comes
  from the authority's `prompt`, for example "Is the license text with SHA-256 49a0abdc... an open-source license?". A
  default on the license or text settles it. A declared reading can also settle a text, by naming the license it turns
  out to be, and a role reading that sets aside every counted file in which the license or text was found removes it
  from the determination.
- A license or text whose answers match no class rule, with the topic `class`.
- A counted declaring file with a contested detection, with the kind `detection`: a statement that the rules of
  evidence could neither admit nor exclude, such as a README notice of Apache-2.0 merged with the words "Non
  Commercial". A declared reading of the file settles it when its expression names every license of the file's
  admitted and contested detections and writes only names that a reading may write
  ([evidence.md](evidence.md#the-readings)), so a reader says what the contested statement means; a role reading that
  sets the file aside settles it too.
- A counted declaring file that no provider the ruleset hears could read, with the kind `file`, which the newest
  declared reading that cites the file, with a scope that covers it, settles when it writes only names that a reading
  may write.
- A counted license file in which no provider the ruleset hears admitted or contested anything, also with the kind
  `file`, and settled the same way, by a declared reading of the file.
- A declaring file whose role has the treatment `undetermined`, such as `unclear` under the reference ruleset, with
  the topic `role`, which a role reading settles. The scan makes every declaring file `project`, so under a ruleset
  that counts `project`, as the reference ruleset does, only a role reading raises such an item. A ruleset that gives
  `project` the treatment `undetermined` raises one for every declaring file.
- A project that declares no license, with the subject `NONE` and the topic `license`: the counted declaring files
  hold no license and no unknown text after declared readings, once the exceptions found on their own are left out.
  This happens when no declaring file is counted, when no counted declaring file has a license from an admitted
  detection or from a declared reading that applies to it, as when a README only mentions a license, or when every
  license left in them is an exception on its own, such as `Classpath-exception-2.0`. No
  default settles it. A reading can, when some declaring file is unread, is a silent license file, or has an admitted
  or contested detection: a declared reading that applies to a counted file and names a license besides an exception,
  or a role reading that makes a declaring file with a license count. Otherwise only a new scan settles it: a scan of a
  snapshot that declares a license, or one under a core config that makes the file that declares it a declaring file.

A text that is an open option of a decided choice raises no listed item, since the choice does not wait for it.

`review` lists the open items of the determination under the configured ruleset in three groups: those a reading can
settle, those about licenses, which the ruleset's owner settles with a default, and the item of a project that
declares no license, which a reading settles when some declaring file has something to restate, and a new scan
otherwise.
