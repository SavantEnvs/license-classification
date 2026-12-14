# The ruleset

A ruleset is everything that turns license evidence into a determination, kept in one JSON file and versioned as a
whole. It names the evidence providers whose findings it hears, and in which order. It names the published sources it
consults and pins each to a version and to the checksums of its data. It
defines the questions asked of each license and the order in which the sources answer them. It states how the answers
give a license its class and how the classes of several licenses combine. And it records the defaults: the answers
its owner gives where no source answers. Its schema is `src/license_classification/schemas/ruleset.schema.json`.

The reference ruleset, `src/license_classification/configs/ruleset.json`, is the example this document quotes. It is
the ruleset that every command uses when no other is configured: a command takes the ruleset given with `--ruleset`,
else `ruleset.json` in `~/.config/license-classification/`, else in `/etc/xdg/license-classification/`, else the
reference ruleset in the package, as [specification.md](specification.md#112-where-a-configuration-file-is-found)
specifies.
[The reference ruleset](#the-reference-ruleset) explains its choices. This document describes each field; [specification.md](specification.md) defines
precisely how a ruleset is validated and applied.

## The top level

| Field | Meaning |
| --- | --- |
| `schema_version` | The version of the ruleset format, currently 1. |
| `name` | A lowercase name, such as `reference`. |
| `version` | The ruleset's own version, chosen by its owner. |
| `providers` | The evidence providers it hears, in order, and how their findings combine. |
| `sources` | The external sources, by name. |
| `authorities` | The questions asked of each license, by name. |
| `combination` | How answers give classes, and how classes combine. |
| `defaults` | The owner's answers where no authority answers. |

A determination records the ruleset's name, its version, and the SHA-256 digest of its canonical form, so any change
to a ruleset, even one that leaves its version alone, shows in the determinations it produces, and so does a ruleset
picked up from a default location.

## Providers

The evidence holds the findings of every provider that ran, ScanCode Toolkit and licensee, each detection with the
verdict of the provider's rules of evidence ([evidence.md](evidence.md#rules-of-evidence)). The ruleset says whose
admitted detections give a file its licenses, just as an authority says which sources answer a question:

| Field | Meaning |
| --- | --- |
| `order` | The providers heard, by the names that the evidence uses, `scancode-toolkit` and `licensee`, in order, at least one and none twice. |
| `combining` | `all`, under which the admitted detections of every provider heard count, or `first-applicable`, under which the first provider in the order that admits or contests something in a file decides that file. |

A provider that is not in the order is a witness that the ruleset does not hear: its findings stay in the evidence, but
they change no determination, and `review` does not show them. To see what such a provider found, a reader reviews the
evidence under a ruleset that hears it. Under `first-applicable`, a provider that could not read a file, did not examine
it, or found nothing it admitted or contested in it is passed over, and the next provider is asked. These are the
choices a ruleset can make:

| `order` | `combining` | Effect |
| --- | --- | --- |
| `["scancode-toolkit"]` | either | ScanCode alone |
| `["licensee"]` | either | licensee alone, as GitHub reads a repository's license |
| `["scancode-toolkit", "licensee"]` | `all` | the licenses that either provider admits |
| `["scancode-toolkit", "licensee"]` | `first-applicable` | ScanCode, with licensee for the files in which ScanCode admits and contests nothing |
| `["licensee", "scancode-toolkit"]` | `first-applicable` | licensee, with ScanCode as the fallback |

The reference ruleset uses `["scancode-toolkit", "licensee"]` with `first-applicable`. ScanCode reports every license
statement of a file and its rules of evidence judge each of them, so it decides; licensee reports at most one license
per file, and it decides a file only when ScanCode could not read it or found nothing there that it admitted or
contested, as for a license text that ScanCode does not know and licensee's `dice` matcher recognizes. Under `all`,
licensee's mistakes would add licenses, such as the deprecated `GPL-3.0` that it reports for some GPL texts, which is
classified as strong copyleft whatever the project declares. Where the two disagree about a file, `review` lists the
disagreement, and it raises no open item.

## Sources

A source is external data published by someone else, pinned so that it can never change under the ruleset:

| Field | Meaning |
| --- | --- |
| `title` | A human-readable title. |
| `format` | The layout of the data files, which decides how they are read. |
| `version` | The version of the data, as its publisher names it, or a commit or date where it has no version. |
| `data_license` | The license of the data itself, or `NOASSERTION` when the publisher states none. |
| `files` | Each data file, by `url` and `sha256` digest. |
| `vocabulary` | Every value the source can give for a license. |
| `homepage` | Optional: where the publisher serves the data, when `files` point at an immutable copy elsewhere. |

The supported formats are `spdx-license-list` (`licenses.json` and `exceptions.json` of
[spdx/license-list-data](https://github.com/spdx/license-list-data)), `fsf-api` (`licenses-full.json` of
[spdx/fsf-api](https://github.com/spdx/fsf-api)), `fedora-license-data` (the release tarball of [Fedora License
Data](https://forge.fedoraproject.org/legal/fedora-license-data)), `blue-oak-copyleft` and `blue-oak-list` (the Blue Oak
Council's `copyleft.json` and `list.json`), `osadl-copyleft` (OSADL's `copyleft.json`), and `scancode-licensedb`
(`index.json` of [ScanCode LicenseDB](https://github.com/aboutcode-org/scancode-licensedb), and optionally some of its
per-license files `<key>.json`). Each format reads its files into one value per license. For example, the SPDX License
List gives `osi-approved` or `listed` for a license and `exception` for an exception, and Fedora gives a license's
statuses, such as `allowed` or `allowed-content, allowed-documentation`.

When a publisher serves its data at a URL whose content changes, the reference ruleset pins an Internet Archive
capture instead and records the publisher's URL as `homepage`:

```json
"osadl": {
  "data_license": "CC-BY-4.0",
  "files": [
    {
      "sha256": "8205ec4ab1b1bac064e449c0a7288affb3beabfb0aefecee31ff60f26408e60b",
      "url": "https://web.archive.org/web/20261208221421id_/https://www.osadl.org/fileadmin/checklists/copyleft.json"
    }
  ],
  "format": "osadl-copyleft",
  "homepage": "https://www.osadl.org/fileadmin/checklists/copyleft.json",
  "title": "OSADL Open Source License Obligations Checklist, copyleft data",
  "version": "2026-10-22T15:26:00+0000",
  "vocabulary": ["Yes", "Yes (restricted)", "No", "Questionable"]
}
```

A `scancode-licensedb` source can also pin per-license files of LicenseDB, which say whether ScanCode marks a license
as unknown, a license statement whose license it could not identify. Those are the **unknown identifiers** of the
ruleset, and no default may name one ([Defaults](#defaults)). The reference ruleset pins, besides `index.json`, the
per-license files of the 20 keys of ScanCode's category `Unstated License`, the category of every key that ScanCode
marks as unknown, so its unknown identifiers are `LicenseRef-scancode-free-unknown`,
`LicenseRef-scancode-license-file-reference`, `LicenseRef-scancode-no-license`, `LicenseRef-scancode-see-license`,
`LicenseRef-scancode-unknown`, `LicenseRef-scancode-unknown-license-reference`, and `LicenseRef-scancode-unknown-spdx`.

`fetch` downloads every file that neither the cache nor a data directory holds, checks it against its digest, and
stores it in the cache. The data directories are `license-classification/sources` under each directory of
`$XDG_DATA_DIRS`, such as `/usr/share/license-classification/sources`, where the image keeps the data of the reference
ruleset. Every location keeps each file under the source's format and version, so rulesets that pin the same data
share it, and a ruleset that pins a new version adds to the cache without disturbing the old one.

## Authorities

An authority is a question asked of each license, with the sources that answer it:

| Field | Meaning |
| --- | --- |
| `prompt` | The question as asked of the owner, with `{subject}` standing for the license or text. |
| `answers` | The answers the question allows. |
| `combining` | How the sources' answers combine; the only algorithm is `first-applicable`. |
| `order` | The sources in the order they are consulted, each with a `map`. It may be empty, and then only defaults answer the question. |
| `ask_when` | Optional: the question is asked only when each question named here has one of the listed answers. |

Each step in `order` names a `source` and a `map` from the source's values to the question's answers. The key `*`
maps every value. A value that the map does not list gives no answer.

The walk is the first-applicable algorithm of XACML 3.0. For each license, the sources are consulted in order. A
source that has no entry for the license is not applicable, and the walk moves on. A source whose value the map does
not list gives no answer, and the walk also moves on. The first source whose value the map lists decides the answer,
and the later sources are not consulted. To compare what different orders give, determine the same evidence under
rulesets that differ in the order.

When no source answers, a default for the license and question answers instead. When no default answers either, the
question stays open, and the determination asks it, phrased with the `prompt`.

`ask_when` makes one question depend on another. In the reference ruleset, `copyleft` is asked only when
`open-source` is `yes`, and `kind` only when it is `no`. While the question that a condition depends on is open,
the dependent question is open too, and the open item names the first question, since answering it settles whether
the second is asked at all.

## Combination

`combination` turns each license's answers into a class and combines the classes of a snapshot's licenses:

| Field | Meaning |
| --- | --- |
| `classes` | Rules, each with `when` conditions on answers and the `class` they give. The first rule whose conditions all hold gives the class. |
| `ranking` | Every class, most restrictive first. |
| `and` | How `A AND B` combines: `most-restrictive` takes the class ranked first, `least-restrictive` the class ranked last. |
| `or` | How `A OR B` combines, with the same two algorithms. |
| `exceptions` | How a question about a license with an exception, `X WITH Y`, is answered: the `walks` to try, in order, and the `reason` for them. |
| `roles` | The treatment of each of the nine roles: `count`, `ignore`, or `undetermined`. |

These are the reference ruleset's class rules and ranking:

```json
"classes": [
  {"class": "non-open-source", "when": {"open-source": ["no"]}},
  {"class": "maximal", "when": {"copyleft": ["maximal"]}},
  {"class": "network", "when": {"copyleft": ["network"]}},
  {"class": "strong", "when": {"copyleft": ["strong"]}},
  {"class": "weak", "when": {"copyleft": ["weak"]}},
  {"class": "permissive", "when": {"copyleft": ["none", "public-domain"]}}
],
"ranking": ["non-open-source", "maximal", "network", "strong", "weak", "permissive"]
```

The rules are tried in order. A rule is skipped when one of its conditions fails, which happens when the question it
names is decided and the condition does not list the result: the question is answered with an answer that is not
listed, or its `ask_when` rules it out. When the first
rule that is not skipped depends on an open question, the class is open until that question is answered. When every
rule is skipped, the class itself is an open item.

Under the reference ruleset, a root `LICENSE` whose only line is `SPDX-License-Identifier: MIT OR GPL-2.0-only` keeps
its `OR` in the
concluded expression, and its class is the least restrictive of the choices, here `permissive`, since the recipient
may pick MIT. Under `least-restrictive`, a choice also moves forward when some of its options are still open: its class
is picked from the options whose class is known, and it stays open only when every option is open. So `MIT OR
LicenseRef-sha256-…`, a choice between MIT and a text that no source can classify, is `permissive` at once, and the
text raises no open item. An open option could only make the choice less restrictive, so the class picked is never
less restrictive than the truth. Under `most-restrictive`, and for `AND` under either algorithm, any open operand keeps
the class open. The licenses of different files are joined with `AND`, and their class is the most restrictive among
them, since all of them apply. A snapshot with that `LICENSE` and a `LICENSE-APACHE` that holds the Apache License 2.0
concludes
`Apache-2.0 AND (GPL-2.0-only OR MIT)`, permissive. The determination also lists each license separately, with its
own answers, class, and files.

A license with an exception, `X WITH Y`, is answered by walks. A walk goes through a question's authorities in their
order, first-applicable, as for any license, but each walk asks them about a different license. The `pair` walk asks
about `X WITH Y` itself, and the `base` walk asks about `X`, the license the exception modifies. The exception `Y` is
never asked about on its own, because it is a clause added to a license and not a license, so it has no class. When a
tool detects an exception outside a pair, as in `MIT AND Classpath-exception-2.0`, the determination drops it: it is
not a subject and does not appear in the concluded license. Which identifiers are exceptions is described under
validation below. `walks` lists the walks to try, in order, and each is tried only when the ones before it gave no
answer. A ruleset can therefore express four policies:

| `walks` | A question about `X WITH Y` is answered by |
| --- | --- |
| `["pair"]` | the sources' entries for the pair, and nothing else |
| `["base"]` | the sources' entries for `X`, as though the exception were absent |
| `["pair", "base"]` | the entries for the pair, and when no source has one that answers, the entries for `X` |
| `["base", "pair"]` | the entries for `X`, and when no source has one that answers, the entries for the pair |

Each walk ends with the ruleset's defaults on its subject, as [Defaults](#defaults) describes.

The reference ruleset uses `["pair", "base"]`. A source that lists a license together with its exception has judged what
the exception changes, so its entry is preferred. Where no source lists the pair, the base license decides, since SPDX
defines an exception as additional permissions granted on top of the license it modifies. For example, OSADL lists
`GPL-2.0-only WITH Classpath-exception-2.0` as `Yes (restricted)`, so the pair walk answers its copyleft question with
weak, and its class is weak. No source in the copyleft order lists `GPL-2.0-or-later WITH Classpath-exception-2.0`, so
the pair walk gets no answer, the base walk asks about `GPL-2.0-or-later`, and the Blue Oak Council's copyleft guide,
which lists it as strong, decides. A walk answers each question separately: Fedora lists the `GPL-2.0-or-later` pair as
allowed, so its open-source question is answered by the pair walk while its copyleft question falls through to the base
walk. The determination records which walk produced each answer.

The concluded expression is the `AND` of the expressions found in the counted declaring files, with each unknown text
named `LicenseRef-sha256-<digest>`. Every declaration is joined this way, so a project that offers a choice between two
licenses in two files, such as `LICENSE-GPL` and `LICENSE-MIT`, takes the stricter class of the two until a declared
reading records the choice ([evidence.md](evidence.md#the-readings)). Its class is the classes of those licenses and
texts combined with the `and` algorithm, where each `OR` within an expression is first combined with the `or` algorithm.

`roles` says how the declaring files of each role take part, and it must give every role a treatment:

| Treatment | The declaring files of the role |
| --- | --- |
| `count` | are counted: their licenses and texts join the concluded license. |
| `ignore` | are not counted, and the determination lists them under their role as not counted. |
| `undetermined` | are not counted, and each raises an open item asking for its role, so a role with this treatment leaves the determination undetermined until a role reading gives every such file a role that is counted or ignored. |

These are the reference ruleset's treatments:

```json
"roles": {
  "assets": "count",
  "build": "ignore",
  "docs": "ignore",
  "example": "ignore",
  "optional": "ignore",
  "project": "count",
  "test": "ignore",
  "unclear": "undetermined",
  "vendored": "count"
}
```

The roles themselves come from the evidence ([evidence.md](evidence.md#roles)). The scan makes every declaring file
`project`, so under the reference ruleset every declaration counts, and a role reading is what sets one aside, for
example a root license file that covers only the project's fonts, recorded as `assets`.

## Defaults

A default is the owner's answer to one question for one subject:

| Field | Meaning |
| --- | --- |
| `id` | An identifier, unique within the ruleset. |
| `applies_to` | The subject: `{"license": ...}` or `{"text_sha256": ...}`. |
| `question` | The name of an authority. |
| `answer` | One of the question's answers. |
| `reason` | Why the owner gives this answer. |
| `reference` | Where the owner stated it, such as a clause of a contract. |

A default on a license or on a text answers a question that no authority answers for it. A text is an unknown text
of the evidence, identified by its digest, which no published source can ever list, so only a default or a declared
reading can settle it. A provider writes such a text with an unknown identifier, such as
`LicenseRef-scancode-unknown-license-reference`, and a determination names it `LicenseRef-sha256-<digest>`, with the
digest of the text that the provider's matches carrying that identifier cover: the whole file for a license file, and
the lines of those matches otherwise. When several matches carry it, one digest of their digests stands for all of
them, and only when no match carries it, as when the provider writes the identifier in the statement's expression
alone, is the digest that of the whole statement. The
same identifier stands for different texts in different projects, so a default on the identifier would answer for all
of them at once; it is rejected, and the owner writes the default on the digest instead.

A ruleset holds policy, which applies to every project alike, so no default names a project or a path in one. The role
of code in a particular project is a fact about that project, and it is specialized in the project's evidence: a role
reading, added with `review --add-reading`, gives the role of a location, and a declaring file whose role still has the
treatment `undetermined` after the readings is an open item that only another reading settles.

This is the essential property of a ruleset: **a default answers only what no authority answers for its subject.** A
default on a license fails validation when any source in that question's order gives a value the ruleset maps for that
license. The owner can therefore fill the gaps in the published data, but never contradict it. To depart from an
authority, the owner changes the order of the sources or their maps, which every reader of the ruleset sees, rather than
slipping in an exception.

For a license with an exception, `X WITH Y`, each walk ends with the defaults on its own subject: the `pair` walk with
the defaults on `X WITH Y`, and the `base` walk with the defaults on `X`. Under `["pair", "base"]`, a question about `X
WITH Y` is thus answered by the sources' entries for the pair, then a default on the pair, then the entries for `X`, and
then a default on `X`. A default on `X WITH Y` is checked only against the entries for the pair. For example, a default
that makes `GPL-2.0-or-later WITH Classpath-exception-2.0` weak copyleft passes validation under the reference ruleset,
because no copyleft source lists that pair, and it decides before the base walk reaches the Blue Oak Council's strong
for `GPL-2.0-or-later`. A default on `X WITH Y` is invalid in a ruleset without a `pair` walk, since nothing would ever
consult it. A default on `X` stays valid without a `base` walk, because `X` can also be found on its own, but it then
answers only for `X`.

## Validation

`validate --ruleset=FILE` checks a ruleset; without options, `validate` checks every config that the commands would
resolve, the ruleset among them ([cli.md](cli.md#commands)). It checks the ruleset against its schema, which among
other things requires a treatment for each of the nine roles, and then checks that:

- every provider it hears is one that `scan` runs, `scancode-toolkit` or `licensee`;
- every source that an authority names exists, every value a map lists is in that source's vocabulary, and every
  answer a map gives is one of the question's answers;
- every question named by an `ask_when` condition or a class rule exists, the answers listed belong to that question,
  and no question depends on itself through `ask_when`;
- every class that a class rule gives is in the ranking;
- default ids are unique, no two defaults answer the same question for the same subject, each answer is one of the
  question's answers, and each license a default names is a single license name, or two joined as `X WITH Y`, in the
  exact form that the schema checks, with no name that is `AND`, `OR`, or `WITH` in any case;
- every default can be consulted: none names a license exception on its own, such as `Classpath-exception-2.0`, since
  an exception is a clause added to a license and no question is asked about it, and none names `X WITH Y` unless
  `walks` has a `pair` walk. An identifier is an exception when the ruleset's SPDX License List data lists it as one,
  or, for a `LicenseRef-scancode-` name, when its ScanCode LicenseDB data marks it as one. ScanCode's data never makes
  an SPDX identifier an exception, so a ruleset whose only such source is ScanCode LicenseDB treats
  `Classpath-exception-2.0` as a license and `LicenseRef-scancode-classpath-exception-2.0` as an exception. A ruleset
  with neither source cannot tell an exception from a license, so it does not reject such a default, and it classifies
  an exception detected on its own as a license;
- no default names an unknown identifier of the ruleset, on its own or in `X WITH Y`, since in a detection such an
  identifier stands for the text behind it, which a default answers by its digest. Only a declared reading makes such an
  identifier a license, and its open items are then settled by a reading. The ruleset's unknown identifiers are those of
  its own ScanCode LicenseDB data, while a determination uses those that the evidence marks, and `determine` warns when
  the evidence's ScanCode version differs from the version of that data;
- every `LicenseRef-` name that a default names, on its own or in `X WITH Y`, is a name that one of the ruleset's
  sources lists, such as `LicenseRef-scancode-warranty-disclaimer` in ScanCode LicenseDB, so that a misspelled name
  fails validation instead of a default that is never consulted;
- no default on a license covers what an authority answers for that same license, which needs the ruleset's source
  data, from the cache or from a data directory.

`determine` performs the same checks before applying a ruleset, in this order: the checks that need only the ruleset,
which fail with exit status 1; then the source data, which fails with exit status 2 when it is missing or does not
match; and then the checks that need the source data, on exceptions, unknown identifiers, `LicenseRef-` names, and
coverage, which fail with exit status 1. When it opens the source data, it verifies every file against its digest, and
it fails when a source gives a value that the source's declared vocabulary does not list, which would mean the data has
changed shape since the ruleset was written.

For example, a copy of the reference ruleset with a default that makes `MIT` weak copyleft fails validation, because
three sources in the copyleft order answer for `MIT`:

```console
$ license-classification validate --ruleset=acme-bad.json
acme-bad.json: /defaults/0: default 'mit-copyleft' covers what an authority answers: source 'blue-oak-permissive' answers 'copyleft' for 'MIT' with 'none' (value 'Silver')
acme-bad.json: /defaults/0: default 'mit-copyleft' covers what an authority answers: source 'osadl' answers 'copyleft' for 'MIT' with 'none' (value 'No')
acme-bad.json: /defaults/0: default 'mit-copyleft' covers what an authority answers: source 'scancode' answers 'copyleft' for 'MIT' with 'none' (value 'Permissive')
```

## The reference ruleset

The reference ruleset, version 1.0.0, is an example and a baseline. It shows how a ruleset is written, and it gives an
answer that anyone can reproduce. It is not a recommendation, and it is not legal advice. An organization with its
own license policy writes its own ruleset, or translates the policy into one, and keeps it wherever it keeps that
policy.

It hears ScanCode Toolkit and then licensee, `first-applicable`, as [Providers](#providers) describes. It asks up to
three questions of each license. For each question, the sources answer in the order listed. The first
source that has an entry for the license, with a value the ruleset maps, decides, and the later sources are not
consulted.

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
Otherwise its copyleft answer names its class, and `none` and `public-domain` are both `permissive`. `A AND B` takes the
more restrictive class of the two, and `A OR B` takes the less restrictive one, since the recipient may choose either,
even while some of the choices are open.
It counts the roles `project`, `vendored`, and `assets`, ignores `test`, `build`, `docs`, `example`, and `optional`, and
leaves the determination undetermined while any declaring file is `unclear`. A license with an exception is answered by
the walks `["pair", "base"]`, as [Combination](#combination) describes. The reference ruleset has no defaults, so
whatever the authorities leave open stays open.

These are choices of the reference ruleset, not rules of the tool. Another ruleset can hear other providers, rank the
classes differently, ask other questions, consult other sources in another order, or treat the roles differently.

## Writing a ruleset

Start from a copy of the reference ruleset, change `name` and `version`, and edit what you need. This walk-through
adds defaults for an unknown license text that the reference ruleset leaves open. In a copy saved as `acme.json`, with
`name` set to `acme`, the defaults go into the list `defaults`, keyed on the text's digest:

```json
"defaults": [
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

The first default answers whether the text is open source, and the second answers what kind of license it is, the
question that the reference ruleset asks of a license that is not open source. Then validate the copy and apply it:

```console
$ license-classification validate --ruleset=acme.json
acme.json: valid
$ license-classification determine --ruleset=acme.json --output=tiny.acme.json tiny.evidence.json
```

To make a ruleset the one every command uses, install it as `~/.config/license-classification/ruleset.json` for one
user, or as `/etc/xdg/license-classification/ruleset.json` for a machine or an image. `license-classification config`
prints which ruleset a command would use, and every determination records it.

[review.md](review.md) shows the whole example, with the evidence the ruleset is applied to and the determinations
that the reference ruleset and the `acme` ruleset give for the same evidence.
