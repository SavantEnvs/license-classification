# The determination

A determination is the result of applying one ruleset to one license evidence document. `determine` computes it; it
is never edited, and it can always be computed again. The same evidence and the same ruleset always give a
byte-identical determination, because both inputs are identified by digest and the output is written in canonical
form. Its schema is `src/license_classification/schemas/determination.schema.json`.

## The top level

| Field | Meaning |
| --- | --- |
| `schema_version` | The version of the determination format, currently 1. |
| `ruleset` | The ruleset applied: its `name`, `version`, and the SHA-256 digest of its canonical form. |
| `evidence` | The evidence it was applied to: the SHA-256 digest of its canonical form and its `snapshot`. |
| `licenses` | The answers and class of each license and unknown text found in the counted roles. |
| `roles` | For each role, whether it is counted and which paths have it. |
| `status` | `determined` or `undetermined`. |
| `concluded` | The concluded license: an SPDX `expression` and its `class`. |
| `open_items` | What the evidence and the ruleset leave open, as questions. |

## Licenses

`licenses` has one entry for each license, or license with an exception, and for each unknown text found in the files
of the counted roles. Each entry names its `subject`, which is `{"kind": "license", "license": ...}` or
`{"kind": "text", "text_sha256": ...}`, lists the `paths` it was found in, gives its `class`, and gives the `answers`
to the ruleset's questions.

Each answer records:

- `answer`, the answer, or `null` when the question is open;
- `decided_by`, which is either a source, with its name, its `version`, the `value` it gives, and the `map_key` that
  mapped that value (the value itself, or `*`), or a default, with its id and `reference`;
- `dissent`, each later source in the authority's order whose answer differs from the decided one, with its version,
  its value, and its answer, which is `null` when the ruleset does not map that value.

A question that its `ask_when` condition rules out is not listed. A question that is listed with a `null` answer but
named by no open item did not affect the class.

The examples that follow come from a fixture of one-line C files, each carrying an `SPDX-License-Identifier` tag,
determined under the reference ruleset. The first shows dissent and an exception. The Blue Oak Council's copyleft
guide has no entry for the pair `GPL-2.0-only WITH Classpath-exception-2.0`, so it answers for `GPL-2.0-only`, which
it lists as strong copyleft. OSADL has an entry for the pair itself, `Yes (restricted)`, which maps to weak, and the
determination records that disagreement without changing the answer:

```json
{
  "answers": {
    "copyleft": {
      "answer": "strong",
      "decided_by": {"kind": "source", "map_key": "strong", "source": "blue-oak-copyleft", "value": "strong", "version": "11"},
      "dissent": [{"answer": "weak", "source": "osadl", "value": "Yes (restricted)", "version": "2026-10-22T15:26:00+0000"}]
    },
    "open-source": {
      "answer": "yes",
      "decided_by": {"kind": "source", "map_key": "osi-approved", "source": "spdx", "value": "osi-approved", "version": "3.29.0"},
      "dissent": []
    }
  },
  "class": "strong",
  "paths": ["src/f2.c"],
  "subject": {"kind": "license", "license": "GPL-2.0-only WITH Classpath-exception-2.0"}
}
```

The second shows the walk moving past a source. The SPDX License List lists `CC0-1.0` but does not mark it as
OSI-approved, which the reference ruleset does not map, so the FSF decides. Fedora allows CC0-1.0 only for content,
which the ruleset does not map either, so Fedora appears as dissent with a `null` answer:

```json
{
  "answers": {
    "copyleft": {
      "answer": "none",
      "decided_by": {"kind": "source", "map_key": "*", "source": "blue-oak-permissive", "value": "Bronze", "version": "16"},
      "dissent": [{"answer": "public-domain", "source": "scancode", "value": "Public Domain", "version": "33.0.0"}]
    },
    "open-source": {
      "answer": "yes",
      "decided_by": {"kind": "source", "map_key": "libre", "source": "fsf-api", "value": "libre", "version": "21306f84f7f9e6d1ffbb5934b0d3807015112adf"},
      "dissent": [{"answer": null, "source": "fedora", "value": "allowed-content", "version": "1.76"}]
    }
  },
  "class": "permissive",
  "paths": ["src/f4.c"],
  "subject": {"kind": "license", "license": "CC0-1.0"}
}
```

A license that is not open source is asked what kind of license it is instead of how strong its copyleft is:

```json
{
  "answers": {
    "kind": {
      "answer": "non-commercial",
      "decided_by": {"kind": "source", "map_key": "Non-Commercial", "source": "scancode", "value": "Non-Commercial", "version": "33.0.0"},
      "dissent": []
    },
    "open-source": {
      "answer": "no",
      "decided_by": {"kind": "source", "map_key": "non-free", "source": "fsf-api", "value": "non-free", "version": "21306f84f7f9e6d1ffbb5934b0d3807015112adf"},
      "dissent": []
    }
  },
  "class": "non-open-source",
  "paths": ["src/f11.c"],
  "subject": {"kind": "license", "license": "CC-BY-NC-4.0"}
}
```

## Roles

`roles` has an entry for every role, whether or not any path has it. `counted` says whether the ruleset counts the
role, and `settled_by` maps each path that has the role to where the role came from: the scan, with its reason; a
role reading, by id; or a default, by id, with its reference. A path's role here is its final role, after readings
and defaults, so a path that a reading moved from `unclear` to `vendored` is listed under `vendored`:

```json
"vendored": {
  "counted": true,
  "settled_by": {
    "lib/zstd/LICENSE": {"kind": "scan", "reason": "under lib/zstd/, a git submodule declared in .gitmodules"},
    "src/minizip/LICENSE": {"kind": "reading", "reading": "r1"},
    "vendor/bsdlib/LICENSE": {"kind": "scan", "reason": "under vendor/, which matches 'vendor': a directory of third-party code"}
  }
}
```

## The concluded license

When nothing is open, the status is `determined`. The concluded expression is then the `AND` of the expressions found
in the files of the counted roles, with each unknown text named `LicenseRef-sha256-<digest>`, and the concluded class
combines the classes of its licenses by the ruleset's `and` and `or` rules. Under the reference ruleset, a fixture
with one file under `MIT OR GPL-3.0-or-later` and one under `LGPL-2.1-or-later` concludes:

```json
"concluded": {"class": "weak", "expression": "(GPL-3.0-or-later OR MIT) AND LGPL-2.1-or-later"}
```

The `OR` takes the less restrictive of permissive MIT and strong GPL-3.0-or-later, which is permissive, and the `AND`
then takes the more restrictive of permissive and weak, which is weak.

When anything that the concluded license depends on is open, the status is `undetermined`, and both `expression` and
`class` are `null`. An undetermined result is not an error: `determine` exits with status 0, and the open items say
what is missing.

## Open items

Each open item is a question that a reading or a default can answer:

| Field | Meaning |
| --- | --- |
| `kind` | What is open: `license`, `text`, `role`, or `file`. |
| `subject` | The license, the text's digest, or the path. |
| `topic` | The question left open: the name of an authority, `class`, `license`, or `role`. |
| `paths` | The files that the item concerns. |
| `question` | The question in words. |

The items arise in these ways:

- A license or text that no source and no default answers for a question that its class needs. The question comes
  from the authority's `prompt`, for example "Is the license text with SHA-256 57ae6cd7... an open-source license?". A
  declared reading can settle a text; only a default can settle a license.
- A license or text whose answers match no class rule, with the topic `class`.
- A path in the `unclear` role, with the topic `role`, which a role reading or a default on the location settles.
- A file in a counted role that a tool could not read, with the kind `file`, which a declared reading citing the file
  settles.
- No license found in the counted roles at all, with the subject `NONE` and the topic `license`. A reading cannot
  settle it, so `review` lists it among the items for the ruleset's owner.

`review --ruleset` lists the open items, split into those a reading can settle and those only the ruleset's owner can
settle.
