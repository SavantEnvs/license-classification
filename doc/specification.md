# Specification of a determination

This document specifies how a determination is computed from license evidence and a ruleset, how a scan decides
which files declare the project's license and which are license files and gives files their roles, and where each
component of the tool finds its configuration. It is normative. The Python package in
`src/license_classification/` is its reference implementation, and an independent implementation that follows this
document produces the same determination, byte for byte.

The field-by-field references remain [evidence.md](evidence.md), [ruleset.md](ruleset.md), and
[determination.md](determination.md), together with the JSON Schemas in `src/license_classification/schemas/`. This
document does not repeat what each field means. It states what an implementation computes from the fields.

## Contents

1. [Scope and conformance](#1-scope-and-conformance)
2. [Notation](#2-notation)
3. [Domains](#3-domains)
4. [Source data](#4-source-data)
5. [Validity of a ruleset](#5-validity-of-a-ruleset)
6. [Semantics](#6-semantics)
7. [Output](#7-output)
8. [Properties](#8-properties)
9. [Worked examples](#9-worked-examples)
10. [Declaring files, license files, and roles](#10-declaring-files-license-files-and-roles)
11. [Configuration](#11-configuration)
12. [Appendix: the reference ruleset](#appendix-the-reference-ruleset)

## 1. Scope and conformance

This section says what the specification covers and when an implementation conforms to it.

### 1.1 What is specified

This document specifies five things:

- the **validity** of an evidence document and of a ruleset, which decides whether a determination is computed at all;
- the **determination function** `Det(E, R)`, which maps valid evidence `E` and a valid ruleset `R` to a determination;
- the **canonical form**, which turns a determination into bytes, and the **digests** that identify the inputs;
- the **declaring-file test**, by which `scan` decides which files declare the project's license and what it records
  of each, the **license-file test**, by which it decides which files are license files, and, for a deep scan, the
  **roles file** and the **role assignment** by which it gives each other file a role from its location (section 10);
- the **configuration** of each component: which file each component reads, where it is found, and how the file used
  is recorded (section 11).

It does not specify how the scanning tools are run or how their output becomes findings, how readings are recorded
(`review`), how source data is downloaded (`fetch`), the wording of error messages, or the command line beyond the
options and the `config` command of section 11. Section 1.3 says which observable behavior of the command line
conforms.

### 1.2 Normative language

The key words MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY are to be interpreted as described in RFC 2119 and RFC 8174
when, and only when, they appear in all capitals. Text marked as a note, an example, or a proof is informative.

### 1.3 Conformance

An implementation conforms to this specification when all of the following hold:

1. It accepts exactly the evidence documents that section 3.3 calls valid and exactly the rulesets that section 5 calls
   valid, and it computes no determination for an input that is not valid.
2. It computes no determination when the data of a ruleset's source is missing, does not match its pinned digest, or
   gives a value outside the source's vocabulary (section 4).
3. For every valid `E` and `R` whose source data is available, the bytes it writes are `canon(Det(E, R))`, as defined in
   sections 6 and 7.
4. Its `scan` takes as declaring files exactly the files that section 10.3 calls declaring files under the core
   config in use and records of each what that section says, takes as license files exactly the files that section
   10.2 calls license files, gives every file the role that section 10 gives it, under the roles file in use in a deep
   scan, and records the configuration files it read in the evidence, as section 11.4 says.
5. It resolves every configuration file and the source data as section 11 says, and it computes no evidence and no
   determination under a configuration file that is not valid.

The reference implementation reports an invalid input with exit status 1 and unavailable source data with exit
status 2, and it exits with status 0 after writing a determination, whether that determination is `determined` or
`undetermined`. An implementation SHOULD do the same. Because two checks of a ruleset need its source data (section
5), the checks run in a fixed order, and the first that fails gives the status:

1. the validity of the evidence (section 3.3) and every check of the ruleset that needs only the ruleset, which fail
   with status 1;
2. the availability of the source data (section 4), which fails with status 2;
3. the two checks that need the source data, the typing of a default on an exception identifier (section 5.3) and the
   coverage rule (section 5.5), which fail with status 1.

So a ruleset with an ill-typed default on an exception identifier exits with status 2 when its source data is missing,
and with status 1 when the data is available.

A ruleset file that cannot be read fails at the first of these steps. A core config, a roles file, or a scanner's
configuration file (section 11) that cannot be read or is not valid makes `scan` exit with status 1 before it runs any
tool.

Where this document and the reference implementation disagree, the disagreement is a defect in one of them, and it is
resolved by changing one of them.

## 2. Notation

This section fixes the few symbols that later sections use. Each is also explained in words where it first matters.

**Strings.** A string is a finite sequence of Unicode scalar values. Strings are compared by **code-point order**,
written `<`: lexicographic order on the sequences of code points, where a proper prefix comes first. Code-point order
equals the byte order of the UTF-8 encodings. It is not the order of UTF-16 code units, which differs for characters
outside the Basic Multilingual Plane, and an implementation in a language whose native string comparison is UTF-16
based MUST NOT use that comparison. Tuples are compared lexicographically, component by component. `|s|` is the
number of code points of a string `s`.

**Collections.** `{a, b}` is a set, and `⟨a, b⟩` is a sequence, in which order matters. `xs · ys` concatenates
sequences, as it concatenates strings.

**Absence.** `⊥` (bottom) stands for "no answer" and for "not applicable".

**Or-else.** The operator `▷` (or-else) returns its left operand unless that is `⊥`:

```
a ▷ b  =  a   if a ≠ ⊥
          b   if a = ⊥
```

`▷` is associative, so a chain `a₁ ▷ a₂ ▷ … ▷ aₙ` needs no parentheses. It evaluates to the first operand that is not
`⊥`, or to `⊥` when there is none, and the operands after that one have no effect.

**Selection.** `max_k(S)` is the element of a nonempty finite set `S` with the greatest key `k(x)`. Every use in this
document has keys that are unique within `S`, or states how ties are broken.

## 3. Domains

This section defines the values a determination is computed from: paths, license expressions, evidence, and
rulesets.

### 3.1 Paths and locations

Files are named by paths, and readings name parts of the snapshot by locations. A **path** is a string
naming a file relative to the root of the snapshot's tree, with `/` as the separator, as the schemas' `path` pattern
constrains it: it is nonempty, it neither starts nor ends with `/`, it has no empty, `.`, or `..` component, and it does
not contain U+0000. Any other character, a newline included, may occur in it. A **location** is a path or the string
`.`, which stands for the whole snapshot.

The predicate `covers(l, p)` says that a location covers a path. It holds when `l = .`, when `p = l`, or when `p`
starts with the string `l · "/"`.

### 3.2 License identifiers and expressions

This section defines the licenses that get classified, the expressions that combine them, and how licenses are
compared.

**Identifiers.** A license identifier is a nonempty string over the characters `A–Z a–z 0–9 . + -`. It is an SPDX
short identifier, such as `MIT`, or a `LicenseRef-scancode-<key>` name, which ScanCode uses for a license that SPDX does
not list. The evidence schema allows no other `LicenseRef-`, no `DocumentRef-`, and no `AdditionRef-` names.
ScanCode's LicenseDB gives a few licenses a `LicenseRef-` name of another form, such as
`LicenseRef-Liferay-DXP-EULA-2.0.0-2023-06` for the key `liferay-dxp-eula-2.0.0-2023-06`. The scan records such a
license under its `LicenseRef-scancode-<key>` name, here `LicenseRef-scancode-liferay-dxp-eula-2.0.0-2023-06`.

**Expressions.** An expression is first split into tokens and then read by a grammar. The tokens are `(`, `)`, and
every maximal run of characters other than a space (U+0020) and a parenthesis. Spaces separate tokens, one or more of
them, and no space precedes the first token or follows the last. A parenthesis is a token by itself, so `MIT AND(BSD)`
and `(MIT)AND BSD` split into the same tokens as `MIT AND (BSD)` and `(MIT) AND BSD`. A token that equals `AND`, `OR`,
or `WITH` regardless of case is a keyword, and every other token is an identifier. The grammar is

```
expression  ::=  disjunct ( OR disjunct )*
disjunct    ::=  term ( AND term )*
term        ::=  id WITH id  |  id  |  "(" expression ")"
```

`AND` binds more tightly than `OR`, so `a OR b AND c` is `a OR (b AND c)`. `WITH` binds more tightly than both and
takes exactly one identifier on each side, so `X WITH Y` is a single term: in `MIT AND mit with
Classpath-exception-2.0`, the `AND` joins the two terms `MIT` and `mit with Classpath-exception-2.0`. `a WITH (b)` and
`a WITH b WITH c` are not expressions.

**Licenses and pairs.** Licenses are what gets classified. A **license** is `X`, a single identifier, or
`X WITH Y`, an identifier `X` modified by an exception `Y`. The second kind is a **pair**, and the identifier `X` is its
**base**. The exception `Y` is a clause added to a license, not a license, and it is never classified on its own
(section 6.5).

**Trees.** An expression denotes a tree. A tree is either a leaf `lic(ℓ)`, for a license `ℓ`, or an operation
`op(o, ⟨n₁, …, nₖ⟩)` with an operator `o ∈ {AND, OR}` and `k ≥ 2` operand trees. Two trees are equal when they are
structurally equal, with leaves compared as strings.

**Rendering.** `render(n)` gives the string of a tree:

```
render(lic(ℓ))              =  ℓ
render(op(o, ⟨n₁ … nₖ⟩))   =  r(n₁) · " o " · r(n₂) · … · " o " · r(nₖ)
    where r(nᵢ) = "(" · render(nᵢ) · ")"  if nᵢ is an operation, and render(nᵢ) otherwise
```

**Normal form.** `combine(o, ns)` joins trees with one operator, which is how every tree in this specification is
built:

```
combine(o, ns)  =  the single element of F            if |F| = 1
                   op(o, sort_render(F))              if |F| ≥ 2
    where F = { m | n ∈ ns, n = op(o, ms), m ∈ ms }  ∪  { n | n ∈ ns, n is not an operation with operator o }
```

where `sort_render(F)` is the sequence of the elements of `F` in code-point order of `render`. In words: operands that
are themselves joined by the same operator are flattened into their operands, duplicates are removed, and the remaining
operands are sorted by their rendering. When only one operand remains, `combine` returns it and no operation is
built. This also happens when all operands are equal trees: `combine(AND, ⟨parse("A OR B"), parse("B OR A")⟩)` is the
tree `A OR B`, with no `AND`. The sort key of an operand is `render(n)` of that operand alone, which has no enclosing
parentheses: as an operand, `A OR B` is written `(A OR B)`, but it sorts by `A OR B`. The function is undefined on an
empty `ns`. It does no absorption or distribution: `MIT OR (MIT AND BSD-3-Clause)` keeps both of its operands, because
they are different trees.

`parse(e)` is the tree of an expression `e` in normal form: a term `X` is the leaf `lic(X)`, a term `X WITH Y` is the
leaf `lic(X WITH Y)` respelled with `WITH` in capitals and one space on each side, a parenthesized expression is its
inner tree, and a sequence of terms joined by one operator is `combine` of their trees. For example,
`parse("mit or Apache-2.0")` is `op(OR, ⟨lic(Apache-2.0), lic(mit)⟩)`, which renders as `Apache-2.0 OR mit`, and
`parse("((A OR B) AND C) OR (C AND (B OR A))")` renders as `(A OR B) AND C`, because both disjuncts have the same normal
form.

`leaves(n)` is the set of licenses at the leaves of a tree.

**Matching.** Licenses are compared in two ways, and each place uses exactly one. Anything that consults source data
compares by the lookup key of section 4.2, which ignores case and runs of whitespace: looking a license up in a source
(section 4.5), the coverage rule (section 5.5), and deciding whether an identifier is an exception identifier (section
4.3). Everything else compares exact strings, after `parse` has respelled `WITH`: subjects with each other, a declared
reading's licenses with the detected ones (section 6.3), and a default's subject with a subject (section 6.7). A
default's subject is never parsed; section 3.4 fixes its form, which already spells `WITH` in capitals. For example,
the detection `mit with Classpath-exception-2.0` gives the subject `mit WITH Classpath-exception-2.0`. A default on
`{"license": "mit WITH Classpath-exception-2.0"}` matches it, a default on `MIT WITH Classpath-exception-2.0` does not,
and every source looks both strings up under the same key, `mit with classpath-exception-2.0`.

### 3.3 Evidence

The evidence records the facts about one snapshot. [evidence.md](evidence.md) describes its fields. Abstractly, an
evidence document `E` has:

- a snapshot `E.snap`, with a `repository`, a `commit`, and a `tree`;
- a flag `E.deep`, which says whether the scan was **deep**: whether it read the whole tree, or only the declaring
  files;
- a set of files `E.files`; each file `f` has a path `f.path`, unique within the evidence, a role `f.role` with its
  reason `f.reason`, a **declaration** `f.decl`, which says why the file declares the project's license and is `⊥`
  when the file's `declaration` member is absent, and a sequence of errors `f.errors`, each naming a tool that could
  not read the file, which is empty when the file's `errors` member is absent. Several errors may name the same tool.
  A file with a declaration is a **declaring file** (section 10.3), and any other file, which only a deep scan
  records, is a **discovered** file. `scan` records a regular file of the tree under its own path, never a symbolic
  link, and it records an error when a tool failed on that one file, such as ScanCode on a malformed PDF; an error of
  the scan as a whole writes no evidence ([evidence.md](evidence.md#the-files));
- a producer `E.producer`, with a name, a version, and the **config record** of its core config (section 11.4): the
  program that wrote the evidence by running the scanning tools and turning their output into files and findings.
  `scan` records itself, `license-classification`, with the version of its package and the core config that decided
  which files declare and which are license files (section 10). The producer has no effect on section 6. It records
  which code wrote the evidence, and with which core config, so that evidence written before a change to either can be
  found and scanned again;
- a nonempty set of tools `E.tools`, the scanning tools that ran, each with a name, a version, the **config record**
  of the configuration file it ran with (section 11.4), and optionally the tool's own summary of the license the
  project declares, `declared_expression`, which no part of section 6 reads. A tool that is not in `E.tools` did not
  run, so the absence of its findings says nothing about the files;
- in a deep scan, the config record `E.roles_file` of the roles file whose rules gave the discovered files their roles
  (section 10.5). Like the producer, it has no effect on section 6;
- a set of findings; each finding names a path, a tool, and a sequence of detections, and each detection is either a
  license detection with an expression or an unknown detection with a text digest. An unknown detection is a text that
  looks like a license but matches no published license, named by the SHA-256 digest of the text, 64 lowercase
  hexadecimal digits. A detection of ScanCode also has its sequence of **matches** `x.matches`, each a span of text
  that ScanCode matched to one of its rules, with the rule's identifier `m.rule`, the rule's set of labels `m.labels`,
  the rule's expression `m.expression`, the lines `m.start_line` and `m.end_line` that the match spans, and, in a
  declaring file, the sequence `m.names` of the other regular files of the tree that the match names, in code-point
  order and empty when it names none (section 10.3). A label is
  one of `text`, `notice`, `reference`, `tag`, `intro`, and `clue`, ScanCode's `is_license_*` flags of the rule, and
  a match whose rule ScanCode does not describe has none (section 10.3). A detection without matches, such as every
  detection of licensee, has the empty sequence;
- a sequence of readings `E.readings = ⟨r₀, …, rₘ₋₁⟩`, in recorded order. The **position** `pos(r)` of a reading is
  its index in this sequence. Each reading has an `id`, a `date`, a set `files` of cited paths, and a set
  `supersedes` of reading ids. A role reading also has a path `path`, never `.`, and a `role`; a declared reading
  also has a location `scope` and an expression `expression`; a note reading has nothing more.

The roles are `project`, `vendored`, `build`, `test`, `docs`, `example`, `optional`, `assets`, and `unclear`.

**Validity.** An evidence document is valid when it is strict JSON as section 7.3 reads it, conforms to
`license-evidence.schema.json`, and satisfies the conditions listed after the schema rules below. An invalid document
makes `determine` exit with status 1.

These schema rules are easy to miss:

- No object of the evidence has a member that the schema does not define for it. For a reading, that means a member
  of another kind: a note with a `path`, or a role reading with a `scope`, is invalid.
- `producer`, `tools`, and `deep` are required, and `tools` has at least one item: every file of the evidence is one
  that the scan read, so evidence that no tool produced has nothing to record.
- The `config` of the producer and the `config` of every tool are required. A config record has exactly the members
  `sha256` and `content` (section 11.4). The `content` of the producer's config conforms to `core.schema.json` and the
  `content` of `roles_file` to `roles.schema.json`; the `content` of a tool's config is any JSON object, because each
  scanning tool defines its own configuration.
- A declaration is `{"by": b, "pattern": p}`, where `b` is `license_files`, `declaring_files`, or `manifests`, or
  `{"by": "reference", "referenced_by": ps}`, where `ps` is a nonempty list of paths without repetition (section
  10.3).
- A file's `errors`, when present, has at least one item, so a file that no tool failed to read leaves the member
  out.
- A detection's `matches`, when present, has at least one item, and a match has exactly the members `rule`, `labels`,
  `expression`, `start_line`, and `end_line`. Its `labels`, which may be empty, has no label twice, and its lines are
  integers of at least 1.
- A reading's `files` has at least one path and no path twice, and its `supersedes`, which may be empty, has no id
  twice.
- A reading's `date` has the form `YYYY-MM-DD` and is a real calendar date, so `2026-02-30` is invalid.
- A score of a detection is an integer or a **decimal string**: an optional `-`, then `0` or a digit 1–9 followed by
  any digits, then optionally `.` and one or more digits, and nothing else. So `"0.50"` and `"-0.0"` are decimal
  strings, and `"00.5"`, `".5"`, `"1e2"`, and `"0.50\n"` are not.

The conditions that the schema cannot express are these:

1. No two files have the same path.
2. No two tools have the same name, no tool has the name of the producer, and the tool, by name and version, of every
   file error and every finding is in `tools`. So no finding or file error names the producer.
3. Every finding's path is the path of a file, and no two findings have the same path and tool name.
4. The `labels` of every match are strictly increasing in ScanCode's order, which is `text`, `notice`, `reference`,
   `tag`, `intro`, `clue`, and its `end_line` is not less than its `start_line`. So a repeated label breaks this
   condition as well as the schema. Its `names`, when present, are in code-point order and do not include the path of
   its finding.
5. The expression of every license detection, of every match, and of every declared reading is in the grammar of
   section 3.2.
6. No two readings have the same id, and every id that a reading supersedes is the id of an earlier reading whose date
   is not later than its own. In particular, a reading that supersedes itself makes the evidence invalid, since a
   reading is not earlier than itself.
7. The `sha256` of every config record is `sha256(canon(content))` (section 7.4), the `content` of the producer's
   config is a valid core config (section 10.2), and the `content` of `roles_file` is a valid roles file (section
   10.4).
8. `roles_file` is present exactly when `deep` is true, and when `deep` is false, every file has a declaration.
9. The `pattern` of a declaration is an element of the member `b` of the producer's core config, every path of a
   declaration's `referenced_by` is the path of another file that has a declaration, and every `declared_expression`
   is in the grammar of section 3.2.

Nothing else about readings is a condition of validity. Evidence is valid when a reading cites a path that no file
has, when a reading's path or scope covers no file, or when two readings supersede the same reading. `review
--add-reading` refuses to record such a reading ([evidence.md](evidence.md)), but that refusal is a check of the
command, and section 6 gives such readings a meaning: a cited path without a file and a location that covers no file
affect nothing, and a reading superseded twice is inactive.

### 3.4 Ruleset

A ruleset is everything that turns evidence into a determination. [ruleset.md](ruleset.md) describes its fields.
Abstractly, a ruleset `R` has:

- **sources** `R.sources`, a finite map from names to sources. Each source `s` has a `format`, a `version`, a sequence
  of pinned data `files`, and a `vocabulary`, the set of values it can give;
- **authorities** `R.auth`, a finite map from question names to authorities. Each authority for a question `q` has the
  answers `answers(q)`, a `prompt(q)` containing `{subject}`, a sequence of steps `order(q) = ⟨t₁, …, tₙ⟩`, which may be
  empty, so that only defaults answer `q`, and an
  optional gate `ask_when(q)`, a finite map from question names to nonempty sets of answers. Each step `t` names a
  source `src(t)` and has a map `map(t)`, a finite map from source values, or the wildcard `*`, to answers;
- a **combination**, with a sequence of class rules `classes = ⟨c₁, …, cₖ⟩`, each with conditions `when(c)`, a finite
  map from question names to sets of answers, and a class `class(c)`; a ranking `rank = ⟨k₀, …, kₙ₋₁⟩` of classes,
  most restrictive first; the exception walks `walks`, a nonempty sequence without repetition over `{pair, base}`; the
  algorithms `and` and `or`, each `most-restrictive` or `least-restrictive`; and the **role treatments**
  `treat`, a total map from the nine roles to the treatments `count`, `ignore`, and `undetermined`;
- **defaults** `R.defaults`, a sequence of defaults. Each default `d` has an `id`, a subject `subj(d)`, a question
  `q(d)`, an `answer(d)`, and a `reference(d)`.

**Typed subjects.** The subject of a default has one of three types, read from `applies_to`:

| Type | `applies_to` | Answers |
| --- | --- | --- |
| `license X` | `{"license": "X"}`, where `X` is a single identifier | a question of an authority |
| `pair X WITH Y` | `{"license": "X WITH Y"}` | a question of an authority |
| `text t` | `{"text_sha256": "t"}` | a question of an authority |

A ruleset holds only policy, which applies to every project alike, so no subject names a project or a location in one.
The role of a file is a fact about its project, and only the evidence gives it: the scan gives it (section 10.5), and
role readings replace it (section 6.2). What the ruleset decides is how each role takes part in the determination,
through its treatment:

| Treatment | Effect on a declaring file whose effective role has it |
| --- | --- |
| `count` | The file is counted: its licenses and texts join the concluded license (sections 6.4 and 6.11). |
| `ignore` | The file is not counted. The determination lists it under its role as not counted, and nothing else. |
| `undetermined` | The file is not counted, and it raises a role item, which leaves the determination undetermined until a role reading gives the file a role whose treatment is `count` or `ignore` (section 6.4). |

The reference ruleset counts `project`, `vendored`, and `assets`, ignores `test`, `build`, `docs`, `example`, and
`optional`, and gives `unclear` the treatment `undetermined`. Only declaring files take part in a determination, and
the scan gives every one of them the role `project`, so under the reference ruleset every declaration counts. A role
reading is the one way to set a declaring file aside: a README that mentions a license without declaring it, for
example, is recorded as `docs`. A reading cannot do this by stating the file's license, because a declared reading
never removes a detected license (section 6.3). The roles that a deep scan gives the discovered files take no part in
a determination.

The `license` string has an exact form, which the ruleset schema checks: one name over `A–Z a–z 0–9 . + -`,
optionally followed by ` WITH ` and a second such name, where `WITH` is in capitals with exactly one space on each
side. Neither name may begin with `DocumentRef-` or `AdditionRef-`, or with `LicenseRef-` other than
`LicenseRef-scancode-`, the same exclusions that section 3.2 states for evidence. So `X with Y`, `X  WITH Y`, and
`LicenseRef-mine` fail the schema. The string is not split into tokens; it is the subject as written. Rule 5 of
section 5.3 adds that neither name is a keyword. Two subjects are equal when they have the same type and equal
strings, compared exactly. Section 5.3 says which defaults are well typed.

## 4. Source data

A source contributes one thing to a determination: a lookup function from licenses to values of its vocabulary. This
section defines that function from the pinned data files. Every error this section names makes the source data
**unavailable**, so `determine` computes no determination and, by section 1.3, exits with status 2.

### 4.1 Pinning and integrity

Each data file of a source is pinned by a URL and a SHA-256 digest. An implementation MUST obtain bytes whose SHA-256
digest is the pinned one, and it MUST NOT compute a determination when it cannot. How it obtains them is not specified;
the reference implementation reads the cache that `fetch` fills and the data directories (section 11.3), and
`determine` never downloads. Because the
digest pins the bytes, the lookup function of a source depends only on the ruleset.

### 4.2 Lookup keys

A source is looked up by a **key**, which makes the match insensitive to case and to runs of whitespace:

```
key(ℓ)  =  lower(join(" ", words(ℓ)))
```

where `words` splits a string at runs of characters with the Unicode `White_Space` property and drops empty pieces,
`join` joins them with one space, and `lower` is the full Unicode lowercase mapping (Python's `str.lower`). For example,
`key("GPL-2.0-only WITH Classpath-exception-2.0")` is `gpl-2.0-only with classpath-exception-2.0`. The `White_Space`
characters are U+0009 to U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F, and
U+3000. The information separators U+001C to U+001F are not among them, although Python's `str.split` splits at them,
so `words` keeps `a` U+001C `b` as one piece.

### 4.3 Entries of each format

The reader of a format turns the data files, in the order the ruleset lists them, into a set of **entries**, each a
pair of a license string and a value. An entry is added under the key of its license. Unless a row below says
otherwise, adding a second entry under a key that already has a different value is an error that makes the source
data unavailable; adding the same value again has no effect. A file that is not of the layout its format describes
also makes the data unavailable. A file is not of the layout when it lacks a field the reader uses, or when such a
field has the wrong JSON type: a license name or a value that is not a string, a flag such as `isOsiApproved` that is
not `true` or `false`, a list that is not an array, or a member table that is not an object. Only the rows below
that allow `null` or a choice of types allow them. Names of members and fields are matched with case.

Separately from entries, each record of a source's data is named by a **record key**, and a record key that occurs
twice within its scope, compared as an exact string, is malformed data that makes the source data unavailable. The two
checks differ: a record key is checked within its scope and with case, so `MIT` and `mit` are two record keys, while
entries are compared by lookup key across the whole source, so entries for `MIT` and `mit` with different values
conflict. The record keys, each with its scope,
are: the member names of a JSON object, within that object; for `spdx-license-list`, the `licenseId` of the elements
of `licenses` and, separately, the `licenseExceptionId` of the elements of `exceptions`; for `fedora-license-data`, the
names of the archive files read; for `blue-oak-copyleft`, the `id` of every version, across all families; for
`blue-oak-list`, the `id` of every license, across all ratings; and for `scancode-licensedb`, the `license_key` of
every element. A license string that is not a record key may repeat: in `fsf-api` several members may name the same
SPDX identifier, and in `fedora-license-data` several files may have the same expression. Such repeats follow the rule
for entries above.

| Format | Files | Entries |
| --- | --- | --- |
| `spdx-license-list` | Two JSON files, in either order: one with a `licenses` member (licenses.json) and one with an `exceptions` member (exceptions.json). A file with both members or with neither, and two files with the same member, are not of this layout. | For each element of `licenses`, its `licenseId` with `osi-approved` when its `isOsiApproved` is `true`, and `listed` when it is `false`. Any other `isOsiApproved`, such as the string `"true"`, is not of this layout. For each element of `exceptions`, its `licenseExceptionId` with `exception`. |
| `fsf-api` | One JSON file, licenses-full.json. | For each member of `licenses`, taken in code-point order of their names: when its `tags` contain both `libre` and `non-free`, an error; when they contain `libre`, the value is `libre`; when they contain `non-free`, it is `non-free`; otherwise the member adds nothing. Each string of the member's `identifiers.spdx` gets that value. A member without `tags` has no tags, and a member without `identifiers` or `identifiers.spdx` names no identifier; neither is an error. When present, `tags` and `identifiers.spdx` MUST be lists of strings and `identifiers` an object, in every member, including one that adds nothing; any other shape is not of this layout. |
| `fedora-license-data` | One gzipped tar archive. | For each regular file named `<dir>/data/<name>.toml` whose `license.expression` contains neither ` AND ` nor ` OR `, that expression with the file's statuses `license.status`, joined by `, `. The details follow the table. |
| `blue-oak-copyleft` | One JSON file, copyleft.json. | For each member `kind` of `families`, each family in it, and each element of the family's `versions`, the element's `id` with `kind`. |
| `blue-oak-list` | One JSON file, list.json. | For each element of `ratings` and each element of its `licenses`, the license's `id` with the rating's `name`. |
| `osadl-copyleft` | One JSON file, copyleft.json. | For each member of `copyleft`, its name with its value. |
| `scancode-licensedb` | One JSON file, index.json, an array. | The elements are taken in this order: first those whose `is_deprecated` is false, then those whose `is_deprecated` is true, each group in code-point order of `license_key`. The order is total, since `license_key` is a record key. For each, the names `LicenseRef-scancode-` · `license_key`, `spdx_license_key`, and each of `other_spdx_license_keys`, skipping names that are null or empty, get the element's `category`. Here a key that already has an entry keeps it, so the first element in this order wins, and no conflict is an error. Every element MUST have `is_exception`, which decides exceptions below. |

The `fedora-license-data` archive is read as follows. A regular file of the archive is read when its name has exactly
three `/`-separated components, the second being `data` and the third ending in `.toml`, both compared with case so
that `Data` and `.TOML` are skipped. It is parsed as TOML, and its string `license.expression` is read first. When the
expression contains the substring ` AND ` or ` OR `, compared with case, the file adds nothing, and its other fields
are not read, so a file without `license.status` is then no error. Otherwise the entry is `license.expression` with
the statuses of `license.status` (a string or a list of strings), deduplicated, sorted in code-point order, and joined
by `, `, as in `allowed-content, allowed-documentation`. An empty list joins to the empty string, which then fails the
vocabulary check of section 4.4. Unlike the keywords of section 3.2, the operators here match only in capitals, so
`MIT and BSD` gets an entry, and ` WITH ` does not skip a file, so `Apache-2.0 WITH LLVM-exception` gets one. The
expression is not parsed, so a malformed one such as `X OR` also gets an entry. An archive that adds no entry makes
the source data unavailable.

An entry whose license is neither an identifier nor `X WITH Y` with identifiers `X` and `Y`, such as the Fedora
entries `MIT and BSD` and `X OR`, is allowed. Its key is never the key of a license from the evidence, so it is never
looked up, but it still counts for the conflict rule above and for the vocabulary of section 4.4.

Two formats also name some identifiers as license exceptions rather than licenses. An **exception identifier** of a
ruleset is an identifier `Y` whose key is the key of a name that one of the ruleset's sources marks as an exception:

- A `spdx-license-list` source marks the `licenseExceptionId` of every element of `exceptions`.
- A `scancode-licensedb` source records an exception flag per key, the same way it records categories. It takes the
  elements in the order of the row above, and for each of an element's names that starts with
  `LicenseRef-scancode-`, in exactly that spelling, it records the element's `is_exception` under the key of the name,
  unless that key already has a flag. A name is marked when the flag under its key is true. For example, when elements
  with the `license_key` values `Foo` (`Copyleft`, `is_exception` false) and `foo` (`is_exception` true) are both not
  deprecated, `Foo` comes first, so the key `licenseref-scancode-foo` gets the category `Copyleft` and the flag false,
  and `LicenseRef-scancode-foo` is not an exception identifier.
- No other format marks any name. In particular, the SPDX identifiers that a `scancode-licensedb` element names are
  never marked, so only `spdx-license-list` decides which SPDX identifiers are exceptions. Under a ruleset whose only
  such source is `scancode-licensedb`, `Classpath-exception-2.0` is a license and
  `LicenseRef-scancode-classpath-exception-2.0` is an exception identifier.

The test goes by key, so `classpath-exception-2.0` is an exception identifier when `Classpath-exception-2.0` is, and a
ruleset with no source of either format has no exception identifiers. Marking an identifier as an exception does not
keep a source from giving it a value: under the reference ruleset, `spdx` gives `Classpath-exception-2.0` the value
`exception`, and `scancode` gives it `Copyleft Limited` through its `spdx_license_key` (Appendix).

### 4.4 Vocabulary

After reading, every value of a source's entries MUST be in the source's declared vocabulary. A value outside it makes
the source data unavailable, because it means the data has a shape the ruleset was not written for.

### 4.5 The lookup function

For a source `s` with entries `Eₛ`, the lookup function `Lₛ` maps a license to the value of its entry:

```
Lₛ(ℓ)  =  v    if Eₛ has an entry (ℓ', v) with key(ℓ') = key(ℓ)
          ⊥    otherwise
```

A source with `Lₛ(ℓ) = ⊥` has no entry for `ℓ`.

## 5. Validity of a ruleset

This section lists the checks a ruleset must pass to be valid, and an implementation MUST compute no determination
under an invalid ruleset. Section 1.3 says which two checks need the source data and the order in which the checks
run.

### 5.1 Form

The ruleset is strict JSON as section 7.3 reads it, and it conforms to `ruleset.schema.json`. Among other things, the
schema fixes the names of questions, answers, and classes to lowercase words, requires a treatment for each of the
nine roles and allows no other role, requires every prompt to contain `{subject}`, restricts `combining` to `first-applicable`, forbids two identical steps in one
`order`, and requires the subject of a default to be a license string of the form given in section 3.4 or a text
digest. Because the schema is checked before any source data is read, a license subject
such as `X with Y` gives exit status 1 even when the source data is missing.

### 5.2 References

Every name that a ruleset uses refers to something the ruleset defines.

1. Every step names a source of `R.sources`.
2. Every key of a step's map other than `*` is in the vocabulary of the step's source.
3. Every answer of a step's map is in `answers(q)` of the step's question `q`.
4. Every question named in an `ask_when` gate or in the conditions of a class rule is a question of `R.auth`, and every
   answer listed there is in that question's answers.
5. Every class that a class rule gives is in the ranking.

### 5.3 Defaults

This section requires each default to be unique, to give one of its question's answers, and to have a subject that
some walk asks about.

1. No two defaults have the same id.
2. No two defaults have the same subject and the same question.
3. Every default has a question of `R.auth` and an answer in that question's answers.
4. **Typing.** A default's subject is well typed when some walk of section 6.7 asks about it, and a default whose
   subject is ill typed makes the ruleset invalid:

   | Subject type | Well typed when |
   | --- | --- |
   | `license X` | `X` is not an exception identifier (section 4.3). An exception identifier on its own is dropped before classification (section 6.5), while any other plain license can occur on its own in the evidence. |
   | `pair X WITH Y` | `pair ∈ walks`. Without a `pair` walk, no walk asks about the pair. |
   | `text t` | always |

   Typing looks only at walks. A well-typed default may still never take effect: its gate may always rule its question
   out, or its subject may never occur in any evidence. Such defaults are valid.
5. **Names.** In a default whose `applies_to` is `{"license": s}`, every name in `s` is an identifier in the sense of
   section 3.2, so none equals `AND`, `OR`, or `WITH` regardless of case. A default on `{"license": "AND"}` or on
   `{"license": "Foo WITH or"}` makes the ruleset invalid, although the schema accepts both.

### 5.4 Gates

This section forbids cycles among the gates. Let `q → g` mean that `g` is a question of `ask_when(q)`. The ruleset is
invalid if some question reaches itself by one or more `→` steps. Because of this rule, the states of section 6.8 are
defined by well-founded recursion.

### 5.5 Coverage

This section states the essential property of a ruleset: a default answers only what no authority answers for its
subject. A step
`t` of `order(q)` **answers** for a license `ℓ` when its source has an entry for `ℓ` whose value the step maps, that
is, when `L_src(t)(ℓ) = v ≠ ⊥` and `map(t)` has the key `v` or the key `*`. A default `d` whose subject is a license or
a pair `ℓ` is invalid when some step of `order(q(d))` answers for that same `ℓ`.

The lookup is by key (section 3.2), so a default on `mit` is invalid when a source answers for `MIT`: a subject `mit`
found in the evidence is looked up under the same key, so the authorities would answer for it before the default is
consulted.

The rule compares the default with the sources' entries for its own subject only. A default on `X WITH Y` is not
invalid because a source answers for `X`, and a default on `X` is not invalid because a source answers for some pair
`X WITH Y`. The rule ignores `ask_when`. No source can list an unknown text, so a default on a text is never invalid
under this rule.

## 6. Semantics

This section defines `Det(E, R)`. The computation runs in this order:

1. the active readings (6.1);
2. the effective role of every file (6.2);
3. the contents of every file, after declared readings (6.3);
4. the counted files, from the declaring files and the role treatments, and the open items about roles and
   unreadable files (6.4);
5. the subjects to classify (6.5);
6. for each subject, the answer to each question (6.6, 6.7), gated by `ask_when` (6.8), and its class (6.9);
7. the class of each expression (6.10), the concluded license (6.11), the open items (6.12), and the status (6.13).

Throughout, `E` is a valid evidence document, `R` a valid ruleset, and `Lₛ` the lookup function of source `s` of `R`.

### 6.1 Active readings

A reading is active when no reading supersedes it. Every reading's `supersedes` counts, including that of a reading
which is itself superseded or is a note:

```
active  =  { r ∈ E.readings | r.id ∉ s.supersedes for every s ∈ E.readings }
```

Only active readings take effect, through sections 6.2 and 6.3. A note reading has no role and no expression, so it
changes no role and no contents even when it is active, but it can deactivate the readings it supersedes.

### 6.2 Effective roles

The effective role of a file is the role the scan gave it, replaced by the most specific active role reading that
covers it. The ruleset takes no part in it, so the roles of one project are specialized only by the scan and by role
readings in its evidence.

For a file `f`, the role reading that applies is, among the active role readings whose path covers the file, the one
with the longest path, then the latest date, then the latest position:

```
rr(f)  =  max_k({ r ∈ active | r is a role reading, covers(r.path, f.path) })  with  k(r) = (|r.path|, r.date, pos(r))
```

and `rr(f) = ⊥` when no active role reading covers the file.

Two distinct paths that cover one file differ in length, since one is a prefix of the other, so the length picks the
most specific path, and the date and the position only order readings of the same path. Declared readings are chosen
differently (section 6.3).

The effective role of the file, with where it came from, is

```
role(f), set(f)  =  rr(f).role, reading(rr(f).id)    if rr(f) ≠ ⊥
                    f.role, scan(f.reason)            otherwise
```

`set(f)` is the **settlement** of the file's role. A file whose effective role has the treatment `undetermined`,
whether the scan gave it that role or a role reading did, raises a role item (section 6.4), which only another role
reading settles.

### 6.3 Contents after declared readings

The contents of a file are the license trees and the text digests detected in it, by any tool, with a declared
reading applied where the reading's conditions hold.

The detected contents of a file `f` are

```
Lic₀(f)  =  { lic(f, x)      | x a license detection of a finding of f.path, lic(f, x) ≠ ⊥ }
Txt₀(f)  =  { x.text_sha256  | x a counted unknown detection of a finding of f.path }
```

Every detection of a file counts whole, whichever tool made it, unless the file is declared by `declaring_files`
(section 10.3), such as a README. The detections of such a file are judged **match by match**. A match is **kept** when
its rule carries a **declaring label**, a label in the `declaring_labels` of the producer's core config (section 10.2),
and the other matches drop out. The **counted expression** of a license detection is then built from the expressions
of its kept matches, joined with `AND`:

```
K        =  the set of E.producer.config.content.declaring_labels
kept(x)  =  ⟨ m ∈ x.matches | m.labels ∩ K ≠ ∅ ⟩

lic(f, x)  =  parse(x.expression)                                if f.decl = ⊥ or f.decl.by ≠ declaring_files
              combine(AND, { parse(m.expression) | m ∈ kept(x) })  if f.decl.by = declaring_files and kept(x) ≠ ⟨⟩
              ⊥                                                  otherwise
```

A license detection `x` is **counted** when `lic(f, x) ≠ ⊥`.

An unknown detection is judged differently, because some of its matches only point to other files. A match of an
unknown detection is a **pointer** when its `names` is not empty, that is, when it names a regular file of the tree,
as in "see COPYING" (section 10.3). A pointer never counts, in any declaring file and whatever its labels: the file it
names is read and declares for itself. An unknown detection counts whole when its file is not declared by
`declaring_files` and none of its matches is a pointer. Otherwise it is counted when it has a **counting match**, a
match that is not a pointer and that, in a file declared by `declaring_files`, is kept:

```
ptr(x, m)    ⟺  x is an unknown detection and m.names ≠ ⟨⟩
count(f, x)  =  ⟨ m ∈ x.matches | not ptr(x, m), and m ∈ kept(x) if f.decl.by = declaring_files ⟩

x is counted  ⟺  (f.decl = ⊥ or f.decl.by ≠ declaring_files) and no m ∈ x.matches has ptr(x, m)
                  or count(f, x) ≠ ⟨⟩
```

A counted unknown detection counts whole, under its text digest, which covers the lines of all its matches. A license
detection has no pointers, since a match that states a license counts as any other match does, whether or not it names
files.

In a README, the detection's own expression, which ScanCode builds from all of its matches, is therefore not read, and
the expression of one rule is never taken apart: a kept match of the rule `mit_or_gpl-1.0-plus_17.RULE` counts as the
choice `MIT OR GPL-1.0-or-later`, as written. A detection with no kept match does not count, and neither does a
detection without matches, such as every detection of licensee; both stay in the evidence as facts.

For example, ScanCode merges an Apache License 2.0 notice in a README and the words "Non Commercial" two lines below
it into one detection, `Apache-2.0 AND LicenseRef-scancode-proprietary-license`. Its first match comes from the rule
`apache-2.0_23.RULE`, labeled `notice`, and its second from `proprietary-license_544.RULE`, labeled `reference`.
Under the reference core config, whose declaring labels are `text`, `notice`, and `tag`, only the first is kept, and
the detection counts as `Apache-2.0`. The order of detections and of matches has no effect. A file is **unread** when
`f.errors` is not empty.

The declared readings that apply to a file are the active ones that cite it and whose scope covers it:

```
DR(f)  =  { r ∈ active | r is a declared reading, f.path ∈ r.files, covers(r.scope, f.path) }
```

A declared reading restates what a file holds, so it is considered only for a file that has a detection or that a
tool could not read. When `DR(f) ≠ ∅` and `Lic₀(f) ≠ ∅`, `Txt₀(f) ≠ ∅`, or `f` is unread, the **candidate** is the
newest reading of `DR(f)`, by date and then by position. An unread file with no detections therefore has a
candidate.

```
dr(f)  =  max_k(DR(f))  with  k(r) = (r.date, pos(r))
```

Otherwise there is no candidate. Unlike a role reading, a declared reading is chosen by date alone, with no regard to
how specific its scope is: a newer reading with scope `.` wins over an older one with scope `src`. The candidate applies
when its expression names every license that a tool detected in the file:

```
applies(f)  ⟺  ⋃ { leaves(n) | n ∈ Lic₀(f) }  ⊆  leaves(parse(dr(f).expression))
```

When there is no candidate, `applies(f)` is false. Licenses are compared as exact strings, and a pair is one license:
a reading with the expression `GPL-2.0-only` does not name the detected pair `GPL-2.0-only WITH
Classpath-exception-2.0`. When the candidate applies, it replaces both the licenses and the texts of the file:

```
Lic(f), Txt(f), decl(f)  =  { parse(dr(f).expression) }, ∅, dr(f).id    if applies(f)
                            Lic₀(f), Txt₀(f), ⊥                         otherwise
```

When the candidate does not apply, no older declared reading is tried in its place. A declared reading has no effect
on a readable file in which no tool detected anything.

### 6.4 Counted files, roles, and unreadable files

Only the declaring files whose roles the ruleset counts contribute licenses. A file is **counted** when it is a
declaring file and the treatment of its effective role is `count`. `U` is the set of declaring files whose effective
role has the treatment `undetermined`:

```
D  =  { f ∈ E.files | f.decl ≠ ⊥ }
C  =  { f ∈ D | R.treat(role(f)) = count }
U  =  { f ∈ D | R.treat(role(f)) = undetermined }
```

A discovered file takes no part in the rest of this section, nor in sections 6.5 to 6.13: its licenses, its role,
and its errors leave the determination unchanged, whatever its role.

Two kinds of open item arise here. Their fields are listed in section 6.12.

- For each counted file `f` that is unread and has `decl(f) = ⊥`, a **file item** asks for its license.
- For each file `f ∈ U`, a file whose role's treatment is `undetermined`, a **role item** asks for its role.

A treatment applies to a role whatever the role's name suggests: a ruleset that counts `unclear` counts a file whose
role is `unclear` like any other, and a ruleset that gives `test` the treatment `undetermined` raises a role item for
every declaring file whose role is `test`. A declaring file that is not counted has no effect beyond its role item, if
its role's treatment is `undetermined`, and its entry under `roles` (section 7.1), even when it is unread.

### 6.5 Subjects

The subjects are the licenses and the texts found in the counted files, after the bare exceptions are dropped. A tool
may detect an exception on its own, outside a pair, as in `MIT AND Classpath-exception-2.0`. A leaf `lic(Y)` is such a
**bare exception** when `Y` is a plain identifier that is an exception identifier of the ruleset (section 4.3). A pair
is one license and is never dropped, whichever of its identifiers are exception identifiers.
`drop(n)` removes the bare exceptions from a tree, and is `⊥` when nothing else remains:

```
drop(lic(ℓ))              =  ⊥         if ℓ is a bare exception
                             lic(ℓ)    otherwise
drop(op(o, ⟨n₁ … nₖ⟩))   =  combine(o, M)    if M ≠ ∅,  where M = { drop(nᵢ) | drop(nᵢ) ≠ ⊥ }
                             ⊥                otherwise

Lic′(f)  =  { drop(n) | n ∈ Lic(f), drop(n) ≠ ⊥ }
```

For example, `MIT AND Classpath-exception-2.0` and `MIT OR Classpath-exception-2.0` both become `MIT`, and a file whose
only detection is `Classpath-exception-2.0` has no licenses. Dropping comes after the declared readings of section
6.3, so a declared reading applies to a file only when it names every license detected there, bare exceptions
included. Each subject comes with the set of counted paths it was found in:

```
paths(ℓ)  =  { f.path | f ∈ C, ℓ ∈ leaves(n) for some n ∈ Lic′(f) }
paths(t)  =  { f.path | f ∈ C, t ∈ Txt(f) }

Subj_L  =  { ℓ | paths(ℓ) ≠ ∅ }        Subj_T  =  { t | paths(t) ≠ ∅ }
```

A pair whose base is an exception identifier, such as `Classpath-exception-2.0 WITH LLVM-exception`, is kept, and its
base walk (section 6.7) asks the sources about the exception identifier as about any license. Under the reference
ruleset, `spdx` gives it `exception`, which the `open-source` order does not map, and `scancode` gives it `Copyleft
Limited`, so it is open source and weak.

A subject's **kind** is `license` for an element of `Subj_L`, whether a plain license or a pair, and `text` for an
element of `Subj_T`. Its **name** is the license or the digest. Its **description**, which stands in for `{subject}`
in prompts, is the license itself for a license, and `the license text with SHA-256 t` for a text `t`.

### 6.6 One step

A step looks up one license in its source and maps the value it finds. The map of a step `t` applies to a value `v`
as follows, giving the map key used and the answer:

```
m_t(v)  =  (v, map(t)[v])      if map(t) has the key v
           (*, map(t)[*])      if it does not, and map(t) has the key *
           ⊥                   otherwise
```

A source whose value the map does not list gives no answer. The wildcard matches every value of the source, but it
matches only a value: a source with no entry for a license gives no answer, even when its map has the key `*`. So the
`blue-oak-permissive` step of the reference ruleset answers `none` for every license that the Blue Oak Council rates,
and nothing for the others.

For a question `q` and a license `ℓ`, the **authority walk** chains the question's steps `order(q) = ⟨t₁, …, tₙ⟩`
with or-else, which is the first-applicable combining algorithm of XACML 3.0:

```
A(q, ℓ)  =  step(t₁, ℓ) ▷ … ▷ step(tₙ, ℓ)
    where step(t, ℓ) = source(src(t), version, v, key, a)   if L_src(t)(ℓ) = v ≠ ⊥ and m_t(v) = (key, a)
                       ⊥                                     otherwise
```

and `version` is the version of the source `src(t)` in the ruleset. In words: the steps are taken in order, a step
whose source has no entry for `ℓ` or whose value is unmapped is skipped, and the first step that answers for `ℓ`, in
the sense of section 5.5, decides. Later steps are neither consulted nor recorded. A source may appear in more than
one step of an order when the steps' maps differ, and each of its steps is taken in turn; two identical steps make the
ruleset invalid (section 5.1). When `order(q)` is empty, the chain has no steps and `A(q, ℓ) = ⊥` for every `ℓ`.

### 6.7 Walks and defaults

A question about a subject is answered by a chain of walks, combined with or-else. Each walk asks the authorities
about one license and then consults the defaults keyed on that same license.

Formally, the chain of a subject is a sequence of pairs `(w, σ)` of a walk label and a typed subject:

```
chain(X)           =  ⟨ (–, license X) ⟩
chain(X WITH Y)    =  ⟨ (w₁, σ(w₁)), …, (wₖ, σ(wₖ)) ⟩    for R.walks = ⟨w₁, …, wₖ⟩,
                      where σ(pair) = pair X WITH Y and σ(base) = license X
chain(t)           =  ⟨ (–, text t) ⟩
```

The label `–` marks a subject that is not a pair, whose answers record no walk. A walk on a license subject runs the
authorities on that license, and a walk on a text has no authorities, since no published source can list a text. The
default keyed on a typed subject `σ` for a question `q` is

```
D(q, σ)  =  default(d.id, reference(d)) with answer answer(d)    if d ∈ R.defaults, subj(d) = σ, q(d) = q
            ⊥                                                     if there is no such d
```

and section 5.3 makes `d` unique. Subjects are matched exactly, as section 3.2 says.

The answer to a question `q` for a subject `x` is

```
ans(q, x)  =  (A(q, σ₁) ▷ D(q, σ₁)) ▷ (A(q, σ₂) ▷ D(q, σ₂)) ▷ … ▷ (A(q, σₖ) ▷ D(q, σₖ))
    for chain(x) = ⟨(w₁, σ₁), …, (wₖ, σₖ)⟩, with A(q, text t) = ⊥
```

where `A(q, σ)` for a license or pair subject `σ` means `A(q, ℓ)` for its license `ℓ`. A walk **answers** when its
authority walk or its default is not `⊥`; otherwise it is not applicable, and the next walk runs. The **answering walk**
is the label `wᵢ` of the first walk that answers.

For the reference ruleset, `walks = ⟨pair, base⟩`, so a question about `X WITH Y` is answered by the sources' entries
for the pair, then a default on the pair, then the entries for `X`, then a default on `X`:

```
ans(q, X WITH Y)  =  A(q, X WITH Y) ▷ D(q, pair X WITH Y) ▷ A(q, X) ▷ D(q, license X)
```

The four possible values of `walks` give four policies: `⟨pair⟩` uses only the pair, `⟨base⟩` treats the exception as
absent, `⟨pair, base⟩` prefers the pair, and `⟨base, pair⟩` prefers the base license.

### 6.8 States and gates

Each question of each subject has a state. The state is a value `val(a)` when the question is answered with `a`,
`skip` when its gate rules the question out, and `open(B)` when it is open, where `B` is the set of keys of the open
items that would settle it (section 6.12 defines keys). A state is **decided** when it is `val(a)` or `skip`.

A gate condition `(g, G)` of `ask_when(q)` fails when the state of `g` is decided and is not a value in `G`:

```
fails(x, g, G)  ⟺  st(x, g) = skip  or  st(x, g) = val(a) with a ∉ G
```

The state of question `q` for subject `x` is defined by recursion on the gates, which section 5.4 makes well founded:

```
st(x, q)  =  skip                    if some (g, G) ∈ ask_when(q) fails
             open(⋃ Bg)              else, if some (g, G) ∈ ask_when(q) has st(x, g) = open(Bg)
                                     (the union over all such g)
             val(a)                  else, if ans(q, x) ≠ ⊥ with answer a
             open({(kind(x), name(x), q)})   otherwise
```

A question without `ask_when` takes the last two cases directly. In words: a question is ruled out when one of its
gates is decided against it, even if another gate is open; it is open, blocked by its gates' open items, when no gate
is decided against it but some gate is open; and otherwise it is **asked**, which is the case of the last two lines.
Only asked questions are recorded in the determination's `answers` (section 7.1). A question that is asked and gets no
answer raises a **question item** with topic `q`, which the determination lists only when it blocks the result
(section 6.12). The result does not depend on the order in which gates or questions
are evaluated.

### 6.9 The class of a subject

A subject's class is given by the first class rule whose conditions hold, where an open condition makes the class open
rather than letting a later rule apply.

For a rule `c`, a condition `(q, A)` of `when(c)` fails when `st(x, q)` is decided and is not a value in `A`, as for
gates. The class is

```
cls(x)  =  val(class(cᵢ))      for the first rule cᵢ with no failing condition, if all its conditions are values
           open(⋃ B)          for the first rule cᵢ with no failing condition, if some of its conditions are open(B)
           open({(kind(x), name(x), class)})     if every rule has a failing condition
```

The last case raises a **class item**. A rule with no conditions always holds.

### 6.10 The class of an expression

Classes combine through the ranking, which is a total order from most to least restrictive. Let `ρ(k)` be the index of
class `k` in `rank`. The two algorithms pick the class of smallest or of greatest index:

```
pick(most-restrictive, K)   =  the k ∈ K with the least ρ(k)
pick(least-restrictive, K)  =  the k ∈ K with the greatest ρ(k)
```

Combination of states is strict: any open operand makes the result open, with the union of the operands' open items,
even where the other operands would decide the result.

```
comb(α, ⟨s₁, …, sₙ⟩)  =  open(⋃ { B | sᵢ = open(B) })          if some sᵢ is open
                         val(pick(α, { k | sᵢ = val(k) }))       otherwise
```

The class of a tree follows its structure, with `AND` combined by the ruleset's `and` algorithm and `OR` by its `or`
algorithm:

```
cls(lic(ℓ))               =  cls(ℓ)
cls(op(AND, ⟨n₁ … nₖ⟩))  =  comb(R.and, ⟨cls(n₁), …, cls(nₖ)⟩)
cls(op(OR,  ⟨n₁ … nₖ⟩))  =  comb(R.or,  ⟨cls(n₁), …, cls(nₖ)⟩)
```

### 6.11 The concluded license

The concluded license is the `AND` of everything found in the counted files: their license trees and, for each text
`t`, the identifier `LicenseRef-sha256-t`. The evidence schema allows no such identifier, so it never collides with a
detected license.

Every declaration is thus joined with `AND`, the most conservative reading of a project that declares in several
files. A project that offers a choice between two licenses in two files, such as `LICENSE-GPL` with `GPL-3.0-only` and
`LICENSE-MIT` with `MIT`, concludes `GPL-3.0-only AND MIT`, and under the reference ruleset its class is the stricter
of the two, `strong`. A reader who finds the choice stated, in the README for instance, records a declared reading
with the expression `GPL-3.0-only OR MIT` that cites both files; it names every license detected in them, so it
applies to both (section 6.3), and the concluded license becomes `GPL-3.0-only OR MIT`, which is `permissive`.

```
N     =  ⋃ { Lic′(f) | f ∈ C }
expr  =  render(combine(AND, N ∪ { lic(LicenseRef-sha256-t) | t ∈ Subj_T }))    if N ∪ Subj_T ≠ ∅
```

The concluded class combines the classes of the trees and the texts with the `and` algorithm:

```
concl  =  comb(R.and, ⟨cls(n) | n ∈ N⟩ · ⟨cls(t) | t ∈ Subj_T⟩)    if N ∪ Subj_T ≠ ∅
```

When `N ∪ Subj_T = ∅`, the project declares no license, and a **no-license item** says so. This happens when no file is
counted, as when the project has no declaring file, when no counted file has a counted detection (section 6.3), or when
every license detected in the counted files is a bare exception. Discovered files never fill this gap. For example, if
the only counted file is unread and has no detections and no declared reading, it raises both a file item (section 6.4)
and the no-license item, and the determination is undetermined (section 6.13). If instead the only counted file is
readable and its only detection is `Classpath-exception-2.0`, it raises the no-license item alone.

The paths of the no-license item are those of every counted file, whether or not it has a detection. In both examples
above they are the path of the one counted file, and when no file is counted they are the empty set.

No default settles a no-license item. A reading settles it by leaving a counted file with a license or a text after
dropping, and readings can do so exactly when some declaring file is unread or has a counted detection (section 6.3).
A declared reading of a counted file does it when the reading applies and its expression names a license that is not a
bare exception. A role reading does it when it gives a role whose
treatment is `count` to a declaring file that has such a license or text. A declaring file whose role is not counted
and whose only detections are bare exceptions needs both kinds of reading. In the first example above, a declared
reading with the expression `MIT` that cites the unread file applies, so it settles both the file item and the
no-license item. In the second, a declared reading that cites the file with the expression `Classpath-exception-2.0
AND MIT` applies, since it names the detected exception, and the project concludes `MIT`.

When every declaring file is readable and has no counted detection, no declared reading has a candidate to apply
(section 6.3) and no role reading adds a license, so only a new scan settles the item: a scan of a snapshot that
declares a license, or one under a core config that makes the file that does declare it a declaring file (section
10.3).

### 6.12 Open items

An open item is a question that a reading or a default can answer; a role item is answered only by a role reading,
and a no-license item only by a reading or by a new scan (section 6.11).
Its **key** is the triple (kind, subject, topic), and it carries a set of paths and a question in words. These are the
five kinds of item:

| Item | Kind | Subject | Topic | Paths | Question |
| --- | --- | --- | --- | --- | --- |
| question item (6.8) | `license` or `text` | `name(x)` | `q` | `paths(x)` | `prompt(q)` with every `{subject}` replaced by the description of `x` |
| class item (6.9) | `license` or `text` | `name(x)` | `class` | `paths(x)` | `No class rule of the ruleset matches the answers for ` · description · `; which class does it have?` |
| role item (6.4) | `role` | `f.path` | `role` | `{f.path}` | `What is the role of the code that ` · `f.path` · ` covers?` |
| file item (6.4) | `file` | `f.path` | `license` | `{f.path}` | `What license does ` · `f.path` · ` carry, since ` · tools · ` could not read it?` |
| no-license item (6.11) | `license` | `NONE` | `license` | `{ f.path \| f ∈ C }` | `The project declares no license in the files that declare it; which license applies to it?` |

In the file item, `tools` is the set of names of the tools of `f.errors`, sorted in code-point order and joined by
` and `. A tool with two errors for the file is named once, so two licensee errors give `since licensee could not
read it`.

The **blockers** are the keys of the items that the determination depends on:

```
Blockers  =  { keys of role items }  ∪  { keys of file items }  ∪  B_concl  ∪  { key of the no-license item, if raised }
    where B_concl = B if concl = open(B), and ∅ otherwise
```

The determination lists exactly the items whose keys are in `Blockers`, so a question item or class item of a
subject is listed only when the concluded class depends on it. An asked question without an answer still appears in
`answers`, with a null answer, whether or not its item is listed. For example, under the reference ruleset, take a
license that `spdx` does not call `osi-approved` and that `fsf-api` calls `non-free`, and for which `scancode` has no
entry. Its `open-source` is `no`, so `kind` is asked and gets no answer, and `answers` lists `kind` with null values.
The first class rule, `non-open-source`, does not look at `kind`, so the class is decided, the `kind` item is not
listed, and the determination can be determined.

This specification does not define a determination under a ruleset with an authority named `class` or `license`,
whose question items could share a key with a class item or a no-license item. A ruleset SHOULD NOT name an authority
so.

### 6.13 Status

The determination is **determined** when nothing it depends on is open, and **undetermined** otherwise:

```
status  =  determined      if Blockers = ∅
           undetermined    otherwise
```

When the status is determined, `N ∪ Subj_T ≠ ∅` and `concl = val(k)`, and the concluded license is `(k, expr)`. When
it is undetermined, the concluded class and expression are both null. An undetermined determination is a result, not an
error.

## 7. Output

This section turns the results of section 6 into a JSON document and fixes its bytes and the digests of the inputs.

### 7.1 The determination document

`Det(E, R)` is the JSON value below. The field meanings are in [determination.md](determination.md); this table says
how each is computed.

| Member | Value |
| --- | --- |
| `schema_version` | `1` |
| `ruleset` | `{name, version, sha256}`: the ruleset's name and version, and the digest `H(R)` of section 7.4 |
| `evidence` | `{sha256, snapshot}`: the digest `H(E)` of section 7.4, and `E.snap` with `repository`, `commit`, and `tree` |
| `licenses` | one subject result for each subject of `Subj_L ∪ Subj_T` |
| `roles` | an object with a member for every one of the nine roles, whether or not a file has it |
| `concluded` | `{class, expression}`, as in section 6.13 |
| `status` | `determined` or `undetermined` |
| `open_items` | one object for each item whose key is in `Blockers` |

A **subject result** for a subject `x` is an object with these members:

- `subject`: `{"kind": "license", "license": ℓ}` or `{"kind": "text", "text_sha256": t}`;
- `paths`: `paths(x)`;
- `class`: `k` when `cls(x) = val(k)`, and null otherwise;
- `answers`: an object with a member for each question `q` that is asked for `x` (section 6.8), whose value is an
  answer record.

An **answer record** is `{"answer": null, "decided_by": null}` when `ans(q, x) = ⊥`. Otherwise it has:

- `answer`: the answer;
- `decided_by`: for a source, `{"kind": "source", "source", "version", "value", "map_key"}`, with the step's source
  name, the source's version, the value it gave, and the map key used, which is the value itself or `*`; for a
  default, `{"kind": "default", "default", "reference"}`, with the default's id and reference;
- `walk`: the label of the answering walk, `pair` or `base`, only when `x` is a pair. The member is absent for a
  plain license, for a text, and for an open answer.

The member of `roles` named by a role is `{"treatment": t, "settled_by": {…}}`, where `t` is `R.treat` of the role,
and `settled_by` has a member for each declaring file `f` whose effective role it is, named by `f.path`, whose value
is the settlement `set(f)`: `{"kind": "scan", "reason"}` or `{"kind": "reading", "reading"}` with the reading's id.

An **open item** is `{"kind", "subject", "topic", "paths", "question"}`, as in section 6.12.

The `ruleset` member identifies the ruleset by its content, through its digest, and not by where its file was found.
A ruleset taken from a default location is therefore visible in the determination by its name, version, and digest,
and the `config` command (section 11.5) shows on a given machine which file that is.

### 7.2 Orders

Object members carry no order of their own, since the canonical form sorts them. Every array has the order this table
gives:

| Array | Order |
| --- | --- |
| `licenses` | by (kind, name), so licenses before texts, then by code point |
| `paths` of a subject result and of an open item | by code point |
| `open_items` | by (kind, subject, topic, question), by code point |

Since the kinds sort as `file`, `license`, `role`, `text`, the listed items come in that order of kind: file items
first, then question and class items of licenses together with the no-license item, whose kind is `license`, then
role items, and then the items of texts.

### 7.3 The canonical form

Every document is written, and every digest is computed, in one canonical form. `canon(v)` is the UTF-8 encoding,
without a byte order mark, of the text that this grammar gives for a JSON value `v`, followed by one line feed (U+000A):

- `null`, `true`, and `false` are written as such.
- An integer is written in decimal, with a leading `-` when negative and no leading zeros. Zero is written `0`, so the
  input `-0` is read as zero and written without a minus sign. The canonical form has no other numbers: a value with a
  fraction or an exponent, or an integer of more than 4300 digits, has no canonical form. The minus sign is not a
  digit, so `-` followed by 4300 digits has a canonical form.
- A string is written between double quotes. `"` is written `\"` and `\` is written `\\`. U+0008, U+0009, U+000A,
  U+000C, and U+000D are written `\b`, `\t`, `\n`, `\f`, and `\r`. Every other code point below U+0020 is written
  `\u00XX` with two lowercase hexadecimal digits. Every other code point, including U+007F, U+2028, U+2029, and every
  character outside the Basic Multilingual Plane, is written as itself, and `/` is not escaped.
- An empty array is `[]` and an empty object is `{}`.
- A nonempty array or object at indentation depth `d` is written as its opening bracket, then each element on its own
  line, indented by `2(d + 1)` spaces and separated by `,` at the end of the line, then a line break and the closing
  bracket indented by `2d` spaces. An object element is the member name as a string, then `: ` (a colon and one space),
  then the value. Members are sorted by name in code-point order.

For example, `canon({"b": [1, "é"], "a": {}})` is these bytes, shown as text with a final line feed:

```
{
  "a": {},
  "b": [
    1,
    "é"
  ]
}
```

An implementation reads evidence and rulesets as strict JSON: UTF-8 without a byte order mark, no member name twice in
one object, no number with a fraction or an exponent, no `NaN`, no infinity, and no integer of more than 4300 decimal
digits, not counting a minus sign. Integers may be negative wherever the schemas allow an integer, as in the `scores`
of a detection, whose integers the evidence schema does not bound. A score with a fraction is written as a decimal
string (section 3.3). A string whose escapes denote a lone surrogate is not a Unicode string and has no canonical form,
and the document MUST be rejected.

### 7.4 Digests

A determination identifies its two inputs by digests of their canonical forms. `sha256(b)` is the SHA-256 digest of
bytes `b`, in lowercase hexadecimal.

**The ruleset digest** is the digest of the ruleset's JSON value as read: `H(R) = sha256(canon(R))`. Every array of a
ruleset keeps its order, so reordering the elements of any array changes the digest, while reordering object members
or changing whitespace does not. Section 8.2 says which array orders also change the determination itself.

**The evidence digest** is the digest of the evidence with three of its arrays sorted: `H(E) = sha256(canon(E'))`, where
`E'` is `E` with `files` sorted by `path`, `findings` sorted by (`path`, `tool.name`), and `tools` sorted by `name`, all
in code-point order. Every other array, including `readings`, `detections`, `matches`, `labels`, `errors`, and the arrays
inside a config's `content`, keeps its recorded order. The producer, the versions of the tools, and the contents of the
config records are part of `E`, so two versions of the producer that write the same files and findings for a snapshot
still write evidence with different digests, and so do two scans with different core configs, a deep scan and one that
is not, and two deep scans with different roles files.

**The digest of a config record** is `sha256(canon(content))`, the same function as `H(R)`, so it identifies the
configuration whatever the whitespace and member order of the file it was read from.

The determination itself carries no digest. Its bytes are `canon(Det(E, R))`.

## 8. Properties

This section states properties of the rules above, with short arguments. It also says which plausible properties do
not hold.

### 8.1 Determinism

`canon(Det(E, R))` is a function of the canonical bytes of `E` and of `R`, and of nothing else: no clock, locale,
environment variable, file system order, or hash seed enters it, and neither does the location at which section 11.2
found the ruleset.

*Argument.* The source data enters only through the lookup functions `Lₛ`, which section 4 defines from bytes pinned by
digests inside `R`. Every selection in section 6 is either a first-applicable fold over a sequence of `R` or a `max`
whose keys are unique (6.2, 6.3); every other construction is over sets; and section 7.2 fixes the order of every
array. Section 7.3 fixes the bytes. ∎

### 8.2 Independence from input order

The determination does not change when the members of any object in `E` or `R` are reordered, when the whitespace of
the input files changes, or when `files`, `findings`, or `tools` of `E` are reordered. Each of these leaves both the
semantics and the digests unchanged.

Some reorderings change only a digest. These arrays are sets as far as section 6 is concerned: the detections of a
finding, the `errors` of a file, the `files` a reading cites, a source's vocabulary, a question's answers, the defaults,
and the list of answers within one condition of a gate or of a class rule. Reordering one changes
`H(E)` or `H(R)`, so the determination differs in `evidence.sha256` or `ruleset.sha256` alone.

Other reorderings change the semantics: the order of readings (a tie-break in 6.2 and 6.3), the steps of an authority,
the sequence of class rules itself, the ranking, and the walks.

The rules of a roles file are in neither group. Their order decides which rule gives a discovered file its role
(section 10.5), so reordering them can change the roles that a new deep scan writes, but no determination, since
discovered files take no part in one.

### 8.3 Reinterpretation

The evidence holds nothing derived from a ruleset: its schema has no member that names a ruleset, a source, a
question, or a class. So `E` can be determined under any number of rulesets `R₁, R₂, …` without scanning again, and
the determinations `Det(E, Rᵢ)` share their `evidence` member. The core config, in contrast, is applied by the scan,
so taking other files as declaring files takes a new scan with another core config. Example 9.2 determines one
evidence document under two rulesets that differ only in the order of one authority.

### 8.4 Defaults never contradict an authority on their own subject

When a default `d` decides a question `q` for the subject `σ` of a walk, no step of `order(q)` answers for `σ`.

*Argument.* By section 5.5, a valid ruleset has no step that answers `q` for the license of `σ`, and for a text there
is no step to answer. ∎

The property is about the default's own subject. It does not say that a default never decides where some authority
would answer for the same pair. Under `walks = ⟨pair, base⟩`, a default on `X WITH Y` comes before the base walk, so
it decides even when the sources answer for `X`. Example 9.5 shows this with a default that makes
`GPL-2.0-or-later WITH Classpath-exception-2.0` weak although the Blue Oak Council lists `GPL-2.0-or-later` as strong.
Likewise, under `⟨base, pair⟩`, a default on `X` decides before any source is asked about `X WITH Y`.

### 8.5 Adding a default

Let `R'` be a valid ruleset that is `R` with one more default `d` on a subject `σ`. Call `σ` **last** when it is the
subject of the last walk of every chain that contains it. A text is always last, and under `⟨pair, base⟩` a plain
license is last, while a pair is not.

*Refinement.* If `σ` is last, then every decided state of `Det(E, R)` is decided in `Det(E, R')` with the same value
and the same record, and an open state may become decided. In particular, a determined determination stays determined
with the same concluded class and expression.

*Argument.* The default `d` enters only as the final operand `D(q, σ)` of the or-else chains in which `σ` occurs, and
an or-else chain whose earlier operands give a value ignores its final operand. So every answer that was decided keeps
its value and record. A state that is decided under `R` rests only on decided gates, which keep their values, so it
stays decided. A class rule's failing conditions and holding conditions are decided states, so a decided class keeps
its value. The roles and contents do not depend on defaults. ∎

The refinement does not hold in these cases:

- **A default on a subject that is not last** can change an answer that was decided. In example 9.5, adding a default
  on the pair changes the class of `GPL-2.0-or-later WITH Classpath-exception-2.0` from strong to weak.
- **The open items are not monotone.** Deciding a question can let a gated question be asked, which can raise a new
  question item, so the set of listed items can grow while the determination becomes more complete.

Readings are not monotone either. A role reading or a declared reading can change any part of a determination, by
design: a reading corrects the evidence.

### 8.6 The concluded class is the class of the concluded expression

When the status is determined, `concl = cls(parse(expr))`.

*Argument.* Both `pick` algorithms are a minimum or a maximum in a total order, so they are associative, commutative,
and idempotent. Flattening, deduplication, and sorting, which `combine` performs, therefore leave the class unchanged,
and the identifier `LicenseRef-sha256-t` stands for the text `t`, whose class is `cls(t)`. ∎

### 8.7 Strictness

An open class blocks the concluded license even where it could not change it. For example, under the reference
ruleset `MIT OR L`, for a license `L` whose class is open, is undetermined, although `least-restrictive` would give
`permissive` whatever the class of `L` turns out to be. Every license found in a counted file is classified before the
determination is determined.

## 9. Worked examples

Each example below was computed by hand from the rules above and the source data pinned by the reference ruleset, and
then confirmed with `license-classification determine`. Each evidence document has a single declaring file,
`LICENSE`, in the `project` role, with one ScanCode detection, except where the example says otherwise, and every file
of the examples is a declaring file in the `project` role. Examples 9.2 and 9.5 also use
two rulesets derived from the reference ruleset. The ranks `ρ` of the reference ranking are `non-open-source` 0,
`maximal` 1, `network` 2, `strong` 3, `weak` 4, and `permissive` 5. The appendix gives the reference ruleset in the
notation of this document, with the source values of every license used below.

### 9.1 MIT

The source values for `MIT` are: `spdx` `osi-approved`, `fsf-api` `libre`, `fedora` `allowed`, `scancode`
`Permissive`, `blue-oak-copyleft` ⊥, `blue-oak-permissive` `Silver`, and `osadl` `No`.

`MIT` is a plain license, so its chain is `⟨(–, license MIT)⟩`, and each question is `A(q, MIT) ▷ D(q, license MIT)`.

- `open-source` has no gate. The first step, `spdx`, maps `osi-approved` to `yes`, which decides. The later sources
  are not consulted. The state is `val(yes)`.
- `copyleft` has the gate `open-source ∈ {yes}`, which holds. `blue-oak-copyleft` has no entry, and
  `blue-oak-permissive` maps `Silver` by its wildcard to `none`, so the map key is `*`, and it decides.
- `kind` has the gate `open-source ∈ {no}`, which fails, so its state is `skip`, and it is not listed.

The class rules are tried in order. `non-open-source` fails on `open-source`, the four copyleft rules fail on
`copyleft = none`, and `permissive` holds. The concluded license is `(permissive, MIT)`, and the status is determined.
The tool gives:

```json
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
"class": "permissive"
```

### 9.2 EPL-1.0 under two orders of one authority

The copyleft values for `EPL-1.0` are: `blue-oak-copyleft` `weak`, `blue-oak-permissive` ⊥, `osadl` `Yes`, and
`scancode` `Copyleft Limited`. Its `open-source` answer is `yes`, from `spdx`.

Under the reference ruleset, `blue-oak-copyleft` is the first step, and it maps `weak` to `weak`, which decides. The
class is `weak`:

```json
"copyleft": {
  "answer": "weak",
  "decided_by": {"kind": "source", "map_key": "weak", "source": "blue-oak-copyleft", "value": "weak", "version": "11"}
}
```

A second ruleset, `osadl-first`, is the reference ruleset with `osadl` moved to the front of the copyleft order. Now
`osadl` maps `Yes` to `strong`, which decides. The class is `strong`:

```json
"copyleft": {
  "answer": "strong",
  "decided_by": {"kind": "source", "map_key": "Yes", "source": "osadl", "value": "Yes", "version": "2026-10-22T15:26:00+0000"}
}
```

The two determinations share their `evidence` member, which holds the same digest `H(E)`, and differ in their ruleset
digests: this is reinterpretation (8.3).

### 9.3 A conjunction and a disjunction

Here the evidence has two counted files: `LICENSE` with the detection `MIT OR GPL-3.0-or-later`, and
`COPYING.LESSER` with `LGPL-2.1-or-later`.

The contents are `Lic(LICENSE) = {op(OR, ⟨lic(GPL-3.0-or-later), lic(MIT)⟩)}`, since `G` comes before `M`, and
`Lic(COPYING.LESSER) = {lic(LGPL-2.1-or-later)}`. The subjects are `GPL-3.0-or-later` (strong, from `blue-oak-copyleft`),
`LGPL-2.1-or-later` (weak, from `blue-oak-copyleft`), and `MIT` (permissive, as in 9.1).

The `OR` uses `least-restrictive`: `pick` of `strong` (3) and `permissive` (5) is `permissive`. The concluded class
uses `most-restrictive` over the two trees: `pick` of `permissive` (5) and `weak` (4) is `weak`. The concluded
expression is `combine(AND, …)` of the two trees, sorted by their renderings `GPL-3.0-or-later OR MIT` and
`LGPL-2.1-or-later`:

```json
"concluded": {"class": "weak", "expression": "(GPL-3.0-or-later OR MIT) AND LGPL-2.1-or-later"}
```

### 9.4 GPL-2.0-only WITH Classpath-exception-2.0

For the pair `P = GPL-2.0-only WITH Classpath-exception-2.0`, only two sources have entries: `fedora` `allowed` and
`osadl` `Yes (restricted)`. For the base license `GPL-2.0-only`, `blue-oak-copyleft` gives `strong`.

The reference ruleset has `walks = ⟨pair, base⟩`, so the chain is `⟨(pair, pair P), (base, license GPL-2.0-only)⟩`.

- `open-source`: in the pair walk, `spdx` and `fsf-api` have no entry, and `fedora` maps `allowed` to `yes`. The pair
  walk answers, so the base walk does not run.
- `copyleft`: in the pair walk, `blue-oak-copyleft` and `blue-oak-permissive` have no entry, and `osadl` maps
  `Yes (restricted)` to `weak`. The base walk, where `blue-oak-copyleft` would give `strong`, does not run.

The class is `weak`, and both answers record `"walk": "pair"`:

```json
"copyleft": {
  "answer": "weak",
  "decided_by": {"kind": "source", "map_key": "Yes (restricted)", "source": "osadl", "value": "Yes (restricted)", "version": "2026-10-22T15:26:00+0000"},
  "walk": "pair"
}
```

### 9.5 GPL-2.0-or-later WITH Classpath-exception-2.0, with and without a default

For the pair `Q = GPL-2.0-or-later WITH Classpath-exception-2.0`, only `fedora` has an entry, `allowed`. For
`GPL-2.0-or-later`, `blue-oak-copyleft` gives `strong`, `osadl` `Yes`, and `scancode` `Copyleft`.

Under the reference ruleset, `open-source` is answered `yes` by `fedora` in the pair walk. For `copyleft`, no step of
the copyleft order has an entry for `Q`, since `fedora` is not in that order, and the reference ruleset has no default,
so the pair walk is not applicable. The base walk asks about `GPL-2.0-or-later`, and `blue-oak-copyleft` decides
`strong`. The class is `strong`:

```json
"copyleft": {
  "answer": "strong",
  "decided_by": {"kind": "source", "map_key": "strong", "source": "blue-oak-copyleft", "value": "strong", "version": "11"},
  "walk": "base"
}
```

A second ruleset, `classpath-weak`, adds this default:

```json
{
  "id": "classpath-weak",
  "applies_to": {"license": "GPL-2.0-or-later WITH Classpath-exception-2.0"},
  "question": "copyleft",
  "answer": "weak",
  "reason": "The Classpath exception lets code linked with the library carry any license",
  "reference": "example"
}
```

The default is well typed, since its subject is a pair and the walks contain `pair` (5.3). It passes the coverage rule,
since no step of the copyleft order answers for `Q` itself (5.5); that sources answer for `GPL-2.0-or-later` does not
matter. Now the copyleft chain is `A(copyleft, Q) ▷ D(copyleft, pair Q) ▷ …`, whose first operand is `⊥` and whose
second is the default, so the answer is `weak`, decided by the default in the pair walk, and the class is `weak`:

```json
"copyleft": {
  "answer": "weak",
  "decided_by": {"default": "classpath-weak", "kind": "default", "reference": "example"},
  "walk": "pair"
}
```

This is the case of section 8.5 in which adding a default changes a decided answer.

### 9.6 An unknown text, and a declared reading

Here the evidence has two counted files: `LICENSE` with `MIT`, and `README`, declared by `declaring_files`, with one
unknown detection, the text `t = 57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0`, whose one match
comes from a rule that ScanCode labels a license notice. Were that match's rule labeled only a reference, the match
would not be kept and the detection would not count (section 6.3), `README` would contribute nothing, and the project
would conclude `MIT` at once.

The chain of `t` is `⟨(–, text t)⟩`, so each question is `D(q, text t)` alone, and the reference ruleset has no
defaults. `open-source` is asked and open, and it raises the question item `(text, t, open-source)`. The gates of
`copyleft` and `kind` depend on `open-source`, which is open and not decided against them, so both are
`open({(text, t, open-source)})`, and neither is listed in `answers`. The first class rule, `non-open-source`, has the
open condition `open-source`, so the class is open with the same blocker. The concluded class is
`comb(most-restrictive, ⟨val(permissive), open(…)⟩)`, which is open, and the determination is undetermined with one
open item:

```json
{
  "kind": "text",
  "paths": ["README"],
  "question": "Is the license text with SHA-256 57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0 an open-source license?",
  "subject": "57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0",
  "topic": "open-source"
}
```

A reader then adds a declared reading with scope `.`, the expression `MIT`, and `README` among its files. For
`README`, no license was detected, so the set of detected licenses is empty and is contained in `{MIT}`: the reading
applies, and it replaces the text with `MIT` (6.3). The only subject is now `MIT`, found in `LICENSE` and `README`,
and the determination is determined with the concluded license `(permissive, MIT)`.

The condition of section 6.3 looks only at detected licenses, never at texts, so a reading always replaces the texts
of a file it cites that has no detected license. It stops applying as soon as a tool detects a license it does not
name: if a tool had also detected `Apache-2.0` in `README`, the reading would not apply, the file would keep the
text and `Apache-2.0`, and the open item above would remain. It has no effect on a readable file with no detection,
nor on a file it does not cite, such as `LICENSE` here.

### 9.7 Dropped exceptions, an unread file, and a declared reading

This example shows how the declared readings of 6.3, the file items of 6.4, and the dropping of 6.5 work together. The
evidence lists two tools, ScanCode and licensee, and two counted files:

- `LICENSE`, with the ScanCode detection `MIT AND ((Apache-2.0 AND EPL-1.0) OR Classpath-exception-2.0)`;
- `COPYING`, which licensee could not read, so the file is unread, and in which ScanCode detected
  `Classpath-exception-2.0` alone.

**Nested dropping.** The tree of `LICENSE` is `op(AND, ⟨op(OR, ⟨op(AND, ⟨Apache-2.0, EPL-1.0⟩),
Classpath-exception-2.0⟩), MIT⟩)`, writing a leaf by its license. Dropping removes the bare exception from the inner
`OR`, which leaves one operand, so `combine(OR, …)` returns `Apache-2.0 AND EPL-1.0` itself. The outer `combine(AND,
…)` then flattens that operand into its own, so the file contributes the single tree `Apache-2.0 AND EPL-1.0 AND MIT`,
not `(Apache-2.0 AND EPL-1.0) AND MIT`.

**A reading that does not apply.** A reader records a declared reading `r1` with scope `.`, `COPYING` among its files,
and the expression `GPL-2.0-only WITH Classpath-exception-2.0`. It is the candidate for `COPYING`, but it does not
apply: the detected license `Classpath-exception-2.0` is not among its leaves, because the pair is one license. So
`decl(COPYING) = ⊥`, the file keeps its detection, and, being unread, it raises a file item. Dropping then removes
its only license, so it contributes no subject. The subjects are `Apache-2.0`, `EPL-1.0`, and `MIT`, and the
determination is undetermined with one open item:

```json
{
  "kind": "file",
  "paths": ["COPYING"],
  "question": "What license does COPYING carry, since licensee could not read it?",
  "subject": "COPYING",
  "topic": "license"
}
```

**A reading that applies.** The reader records a newer reading `r2` that supersedes `r1`, with the same scope and files
and the expression `GPL-2.0-only AND Classpath-exception-2.0`. It names the detected license, so it applies: the
contents of `COPYING` become that tree, and the file item is no longer raised. Dropping comes after the reading and
removes the exception, so the file contributes `GPL-2.0-only`, whose class is strong. The concluded class is
`most-restrictive` over permissive, weak, strong, and permissive, and the determination is determined:

```json
"concluded": {"class": "strong", "expression": "Apache-2.0 AND EPL-1.0 AND GPL-2.0-only AND MIT"}
```

## 10. Declaring files, license files, and roles

This section specifies three things that `scan` decides from the paths of a tree: which files are **license files**
and which are **declaring files**, the files in which the project declares its license, both under the **core
config**, and, in a deep scan, which role each other file has, under a **roles file**. Both files write their rules in
one pattern language (section 10.1), and section 11 says where each file is found. The roles that the scan assigns are
recorded in the files of the evidence, where role readings can replace them (section 6.2). The ruleset takes no part
in these decisions; it only decides, by the role treatments of section 3.4, what each role does to the determination.

### 10.1 Patterns

A **pattern** is a pattern in the format of a [`.gitignore` file](https://git-scm.com/docs/gitignore#_pattern_format),
matched against the paths of the tree as the patterns of a `.gitignore` file at the root of the tree are. These rules
of that format are the ones that matter here:

- `/` separates the components of a path. A pattern with a `/` at its start or in its middle is anchored at the root
  of the tree: `/scripts/` matches only a directory `scripts` at the root, and `doc/man` matches only `doc/man`. A
  pattern with no `/`, or with only a trailing one, matches at any depth: `vendor/` matches `vendor` and `src/vendor`.
- A trailing `/` makes the pattern match only directories.
- `*` matches any sequence of characters other than `/`, the empty one included, `?` matches any one character other
  than `/`, and `[…]` matches one character of a set or a range, as in `licen[cs]e`.
- `**` crosses directory levels: `**/x` matches `x` at any depth, `x/**` matches everything inside `x`, and `a/**/b`
  matches `a/b`, `a/x/b`, and `a/x/y/b`.
- `\` makes the next character literal.

A pattern **matches a path itself** when these rules match it against that one path, where a pattern with a trailing
`/` matches a path itself only when the path is a directory. A pattern **matches a path** when it matches the path
itself or any directory on it. So a pattern that matches a directory matches every file under that directory, just
as a directory that a `.gitignore` file excludes takes every file in it along. For example, `vendor/` matches
`src/vendor/zlib/inflate.c`, `*.png` matches `img/logo.png`, and `notice` matches the file `NOTICE` as well as every
file under a directory named `notice`. Writing `vendor/**` instead of `vendor/` therefore makes no difference. The
roles file matches its patterns this way (section 10.5); the core config matches each path itself and decides about
the directories on the path one by one, as git does (section 10.2).

Matching ignores case, as git does when its option `core.ignoreCase` is set: the path is lowercased with the `lower` of
section 4.2 before it is matched, so `license` matches `LICENSE`, `License`, and `license`. Projects spell the same
names in every case, such as `LICENSE`, `Copying.txt`, `Tests/`, and `ThirdParty/`, and a list that matched by case
would have to spell every name in each of them, or as `[Ll][Ii][Cc]…`.

A pattern is **valid** when it is nonempty, equals its own lowercase, does not start with `!` or `#`, does not end
with a space that is not escaped, and is a pattern of the `.gitignore` format at all, which `[z-a]`, a range that runs
backward, and `a\`, which ends in an escape with nothing to escape, are not. A pattern with a capital letter could
never match a lowercased path. The other excluded forms mean something else in a `.gitignore` file: a leading `#`
starts a comment, trailing spaces are dropped, and a leading `!` negates the pattern that follows it. A **negated pattern** is `!` followed by a valid pattern, and
only the core config accepts them (section 10.2). A pattern for a name that starts with `!` or `#` writes it as `\!` or
`\#`.

The two files use patterns as git's two pattern files do. The core config answers a yes-or-no question, whether a
file is a license file, as a `.gitignore` file answers whether a file is ignored, so it takes negated patterns, which
answer no. A roles file assigns a value, a role, as a `.gitattributes` file assigns attributes, so it takes no
negated patterns: a rule that should take files away from an earlier rule is a later rule with another role.

The reference implementation matches a pattern against a path with `pathspec.GitIgnoreSpec`, from releases 1.0 and
1.1 of the Python library [pathspec](https://pypi.org/project/pathspec/), and it has no matcher of its own. It does
not use the patterns that pathspec registers under the name `gitignore`, which are another class whose regular
expressions differ. An implementation MUST match a pattern as git's documentation of the `.gitignore` format says,
and where that documentation leaves a case open, as pathspec does. How the patterns of a list combine is specified in
sections 10.2 and 10.5, and not left to a library.

### 10.2 License files and the core config

Which files are license files and which declare the project's license is decided by the **core config**,
`core.json`, the configuration of the tool's own core as opposed to that of its scanners. A core config is a JSON
object, strict as section 7.3 reads it, that conforms to `core.schema.json`. It has these members, all required, and
no others:

| Member | Value |
| --- | --- |
| `schema_version` | `1`. |
| `license_files` | A **pattern list**: an ordered list of patterns and negated patterns (section 10.1), possibly empty, without repetition. It selects the license files. |
| `declaring_files` | A pattern list. It selects the files, other than license files, that declare the project's license as a whole, such as its README, and its negated patterns exclude files that list the licenses of bundled components (section 10.3). |
| `declaring_labels` | A list, possibly empty and without repetition, of the labels that ScanCode gives its rules: `text`, `notice`, `reference`, `tag`, `intro`, and `clue`. A detection in a file that `declaring_files` selects counts only when a rule it came from carries one of them (section 6.3). |
| `manifests` | A pattern list. It selects the package manifests whose license field declares the project's license (section 10.3). |

A pattern list **selects** a path as git decides whether a `.gitignore` file at the root of the tree that holds the
patterns of the list, in their order, ignores the path, with case ignored as section 10.1 says. For a path `q`, the
**decisive pattern** of `q` is the last element of the list that matches `q` itself, where a negated pattern `!p`
matches `q` itself when `p` does. Then:

- A list selects a directory when it selects the directory that holds it, or when the directory has a decisive pattern
  and that pattern is not negated. No list selects the root of the tree.
- A list selects a file when it selects the directory that holds the file, or when the file has a decisive pattern and
  that pattern is not negated.

The **selecting pattern** of a selected path is the decisive pattern of the outermost selected directory on its path,
or of the path itself when no directory on it is selected. It is the pattern that `git check-ignore --verbose`
reports. The **license files** are the files that `license_files` selects, and a **license directory** is a directory
that it selects.

So the last pattern that matches a name wins, and a negated pattern makes the file or directory it matches not a
license file. One case is decided by the directories rather than by the order: a file under a license directory is a
license file whatever patterns follow, because git cannot re-include a file whose directory is ignored. A negated
pattern that matches a directory keeps that directory from being a license directory, and the files in it are then
decided by their own names.

The order of `license_files` is therefore part of the policy of a core config, and whoever edits the file controls it.
A pattern placed after a negated pattern overrides it for the names that both match, and a pattern placed before it is
overridden by it.

The **license-file test**, whether `license_files` selects a file, is used in four places:

1. A license file that belongs to the root of the tree, as defined below, is a declaring file (section 10.3).
2. A deep scan lists every license file of the tree, whether or not a tool found anything in it
   ([evidence.md](evidence.md#the-files)).
3. The text digest of an unknown detection in a license file is the digest of the whole file, and a license file that
   ScanCode read and in which it detects nothing is recorded with one unknown detection of the whole file. A license
   file that ScanCode could not read gets no such detection, so it has no ScanCode finding unless ScanCode detected
   something in it before it failed. In any other file, the digest is that of the lines the matches span
   ([evidence.md](evidence.md#the-findings)).
4. The roles rule `license-file` (section 10.4) asks whether a license file belongs to a directory, as defined below.

The test does not decide which of the declaring files licensee examines or how its reports are resolved: licensee
chooses its files by its own rules, and `scan` resolves each report by licensee's layout, the root of the tree and its
`LICENSES` directory ([evidence.md](evidence.md#licensees-reports)). Nor do ScanCode's `is_legal` flag and its key
files, which rest on that flag, take part in it. ScanCode sets the flag for every file whose name starts or ends with
one of its own words, so `license.go` has it, and its words are ScanCode's, change with ScanCode's version, and
appear in no config that the evidence records. A second test inside one scanner would also mean that adding a name,
as in the example below, took both a core config and a scanner's config. The reference core config includes
ScanCode's words instead, in the same form as its other names.

A core config is **valid** when it conforms to the schema and every element of each of its three pattern lists,
`license_files`, `declaring_files`, and `manifests`, is a valid pattern or a valid negated pattern. A core config whose
`declaring_files` holds `README`, with a capital letter, is therefore not valid, although the schema accepts it.

**The reference core config.** Its `license_files` holds, first, four patterns for each of fourteen words, in this
order: `licen[cs]e`, `licen[cs]es`, `licen[cs]ing`, `unlicen[cs]e`, `copying`, `copyright`, `copyrights`, `copyleft`,
`notice`, `patent`, `patents`, `legal`, `eula`, and `agreement`. For a word `w`, the four are `w` itself; `w[-_.]?*`,
the word followed by a separator and more, as in `license-mit.txt` or `copying.lesser`; `?*[-_.]w`, the word after a
prefix and a separator, as in `mit.license` or `foo.c.license`; and `?*[-_.]w[-_.]?*`, the word between both. These
patterns also match directories, so after all of them it holds the negated pattern `!*/`, which keeps every directory
from being a license directory by its name, and then `licenses/`, `licences/`, `license/`, and `licence/`, which make
the directories of those four names license directories again. Last, it holds the negated pattern `!*.e` for each
extension `e` of source code and data that only mentions a license in its name, such as `license.py`: `c`, `h`, `cc`,
`cpp`, `cxx`, `hpp`, `hh`, `py`, `go`, `rs`, `js`, `ts`, `java`, `rb`, `php`, `cs`, `m`, `mm`, `swift`, `kt`, `scala`,
`sh`, `pl`, `pm`, `lua`, `json`, `yml`, `yaml`, `toml`, `xml`, `o`, `a`, and `so`. These come last so that they
override every name they overlap. Its `declaring_files` and `manifests` are given in section 10.3. Its digest is
`eff140c0cb4c70bfbab993560a40d925ff3829a6277125f6135b16d92b0078f6`.

So `LICENSE`, `COPYING.LESSER`, `LICENSE-MIT.txt`, `NOTICE`, `UNLICENSE`, `EULA.txt`, and `LICENSES/Apache-2.0.txt`
name license files, the last because `licenses/` makes `LICENSES` a license directory. `license.py` and
`src/licenses.c` do not, because `!*.py` and `!*.c` come after the patterns that match them, and `README` matches no
pattern. `src/notice/readme.md` does not either: `notice` matches the directory `src/notice`, but `!*/` comes later,
so the directory is not a license directory and `readme.md` is decided by its own name.

*Note.* The reference core config states its names as patterns, and three of their consequences are easy to miss.
First, `*` and `?` match any character but `/`, so `LICENSE.old (copy).txt` and `my-lib-license` are license files.
Second, only a directory named `licenses`, `licences`, `license`, or `licence`, in any case, is a license directory,
and every file under it, at any depth, is a license file: `LICENSES/old/MIT.txt` is one, and so is `License/notes.md`.
Third, the negated patterns do not reach into a license directory, so `LICENSES/generate.py` is a license file; and a
negated pattern that matches a directory decides only about that directory, so `vendor/json.c/LICENSE` is a license
file by its own name. A project for which any of these goes wrong changes its own core config.

**License directories and where a license file belongs.** A license file **belongs** to the nearest directory on its
path that is not a license directory: to the directory that holds it, when that is not a license directory, and
otherwise to the first directory above it that is not one. When every directory on its path is a license directory,
or when it lies at the root, it belongs to the root of the tree. A license directory, such as `LICENSES`, thus holds
the license texts of the directory that contains it, and no license file belongs to it. The license directories at
the root, such as the `LICENSES` directory of the [REUSE](https://reuse.software/spec/) layout, therefore hold license
texts of the project itself. Which directories are
license directories follows from `license_files` alone, so a core config that adds a name for license files adds the
same name for license directories, and no name is fixed in the tool. Under the reference core config:

| License file | License directories on its path | Belongs to |
| --- | --- | --- |
| `LICENSE` | none | the root |
| `LICENSES/MIT.txt` | `LICENSES` | the root |
| `src/minizip/LICENSE` | none | `src/minizip` |
| `src/minizip/LICENSES/Zlib.txt` | `src/minizip/LICENSES` | `src/minizip` |
| `LICENSES/old/MIT.txt` | `LICENSES`, `LICENSES/old` | the root |
| `vendor/zlib/licenses/old/MIT.txt` | `vendor/zlib/licenses`, `vendor/zlib/licenses/old` | `vendor/zlib` |
| `third_party/legal/NOTICE` | none | `third_party/legal` |

`LICENSES/old` and `vendor/zlib/licenses/old` are license directories because the directories that hold them are,
though no pattern matches their own names. `third_party/legal` is not one: the pattern `legal` matches it, but `!*/`
comes later. A license file that belongs to the root of the tree belongs to no directory in the sense of section
10.4, since the root is not a directory on any file's path.

*Example.* A project ships its copyright notice as `DROITS-D-AUTEUR.txt`. The reference core config already matches
`LICENCE`, the French spelling, but not this name, so the file is not a declaring file and the scan does not read it.
Its owner copies the reference core config, which `license-classification config` locates, inserts one pattern before
the first negated pattern, and scans with the copy:

```console
$ license-classification config | grep '^core:'
core: /usr/lib/python3/site-packages/license_classification/configs/core.json (package)
$ jq '.license_files |= ((map(startswith("!")) | index(true)) as $i | .[:$i] + ["droits[-_.]d[-_.]auteur*"] + .[$i:])' \
    /usr/lib/python3/site-packages/license_classification/configs/core.json > core.json
$ license-classification scan --core=core.json --commit="$(git -C project rev-parse HEAD)" project
```

The pattern goes before the negated patterns so that they still apply to the names it matches: a source file named
`droits_d_auteur.py` stays code, because `!*.py` comes later and wins, and a directory named `droits-d-auteur` is not
a license directory, because `!*/` comes later. Appended at the end, the pattern would override the negated patterns
and make that file a license file. A pattern goes after them only when it is meant to override
them, such as `license.xml` for a project that keeps its license text in that file.
No code changes. Installed as `~/.config/license-classification/core.json`, the copy applies to every scan of that
user without the option, and in either case the evidence records it, so the result shows which names were taken as
license files.

### 10.3 Declaring files

A **declaring file** is a file in which the project declares its license. Unless the scan is deep, it reads only
the declaring files, and in either case only they take part in a determination (section 6.4). A file is a declaring
file when one of the rows below makes it one, and its declaration records the first row that does:

| `by` | The file | What the scan records of it |
| --- | --- | --- |
| `license_files` | is a license file that belongs to the root of the tree (section 10.2), such as `LICENSE`, `COPYING.LESSER`, or `LICENSES/MIT.txt` | the license detections of every tool, with the rules for license files |
| `declaring_files` | is selected by `declaring_files`, such as the root `README.md` | the license detections of every tool, of which only the matches whose rules carry a declaring label count (section 6.3) |
| `manifests` | is selected by `manifests`, such as the root `Cargo.toml` | only the license that the manifest's own license field states |
| `reference` | is named by a declaring file, as described below | the license detections of every tool |

No file is a declaring file, by any row, when its own decisive pattern in `declaring_files` is negated, or when the
decisive pattern of a directory on its path is: a negated pattern there **excludes** the files whose names it matches,
and every file under a directory whose name it matches. So `!*third[-_.]party*` excludes `LICENSE-THIRD-PARTY`, every
file under `third-party-licenses/`, and `LICENSES/third_party/zlib.txt`, which would otherwise be a license file of the
root. A negated pattern that should exclude only directories ends with `/`, and one that should exclude only files is
not available, since a pattern without a trailing `/` matches both. The `pattern` of a declaration is the file's
selecting pattern in that list (section 10.2). A file that a list selects is a declaring file whether or not a tool
finds anything in it, so the evidence lists a README that names no license. The license detections of a file never
include what ScanCode reports as license clues, which the scan records for no file, and in a README only the matches
whose rules carry a declaring label count, as described below.

**Manifests.** Of a manifest, the scan records only the license that the manifest's own license field states, as
ScanCode's package handler for that manifest reads it, and licensee's report on the file. It does not record
ScanCode's detections in the rest of the manifest's text. When the license field is empty, ScanCode's handlers may
fill a license in from other files beside the manifest, with matches from those files; the scan records no ScanCode
detection for such a manifest, and of the detections of a field that is not empty it records only the matches found in
the manifest itself, as for every declaring file (see the references below). The text digest of an unknown detection in a
manifest is the digest of the UTF-8 encoding of the field as ScanCode extracted it. A manifest's license is one
declaration among the others, joined with them like any other (section 6.11), and it never overrides them.

**References.** A declaring file may name another file, as in "see the file GNU_GPL-2.0". When ScanCode resolves such
a reference, it copies the matches of the named file into the detection of the referencing file and marks each copy
with the named file's path in its `from_file`. The scan records none of these copies, for any kind of declaring file,
manifests included: the matches it records for a file are those that ScanCode found in the file itself. A detection
that loses some of its matches this way is recorded with the expression of the matches that remain, joined with `AND`,
and one that loses all of them is not recorded. The named file's own matches are recorded for that file.

A declaring file `g` **names** a file when a ScanCode match that the scan records for `g` comes from a rule whose
referenced file names include a name `n`, and the file is the regular file at the path `n` relative to the directory
that holds `g`, or, when there is none, relative to the root, with case compared. The name is taken as written, with
its `.` and `..` components resolved, so `../LICENSE` in `doc/COPYING` names the root `LICENSE`, and a name that ends
with `/` names no file. This is how ScanCode itself looks a reference up. A named file that no other
row makes a declaring file is one by `reference`, and its `referenced_by` lists, in code-point order, every declaring
file that names it. The files named in this way are read in turn and may name others, so the scan repeats until no new
file is named. Every recorded match can name a file, whether or not it is kept (section 6.3), so a match that ScanCode
labels only a reference still makes the file it names a declaring file, whether or not the match itself counts.

A match **names** the regular files of the tree that its rule's referenced names find in this way, other than the file
it is in, and the evidence records them, in code-point order, as the match's `names`, which it omits when the match
names no file. A match that names a file and whose license is one that the scan records as unknown text, such as
ScanCode's unknown license reference in "see COPYING", is a **pointer** (section 6.3). A pointer does not count in any
declaring file, whatever its labels, so it adds no license and no unknown text. A license file whose only match is a
pointer therefore contributes no unknown text, although its unknown detection is recorded, since the file it names is
read and declares for itself. A match that states a license counts as any other match does, whether or not it names
files, so the notice "Licensed under either of Apache License, Version 2.0 (LICENSE-APACHE) or MIT license
(LICENSE-MIT)" in a README counts as `Apache-2.0 OR MIT`. When no regular file of the tree is at a referenced name, the
match names nothing and counts as any other match does, so a license file that says only "see COPYING", in a tree
without `COPYING`, keeps its unknown text and its open item.

**Rules that ScanCode does not describe.** The scan reads a rule's labels and referenced file names from the rule
references of ScanCode's output. ScanCode lists there the rules of every match it finds in the text of a file, but of
the matches in a manifest's license field only those of the packages it assembles. It therefore omits the rule of a
manifest that it assembles into no package, such as a `Cargo.toml` whose version comes from its workspace, or a
`setup.py` beside a `package.json` from which ScanCode assembles the directory's package. A match whose rule the
references omit has no labels and names no file. A manifest's license counts whatever its labels (section 6.3), so it
counts all the same. In a README, such a match would not be kept, and in a license file it would not be a pointer.

**Symbolic links.** The lists select only regular files. A symbolic link is never a declaring file, and it does not
make the file it leads to one, so a root `README.md` that links to `doc/README.md` declares nothing.

**READMEs.** A README declares a license only by the matches whose ScanCode rules carry a declaring label, and each
match is judged on its own (section 6.3). Under the reference core config, these are the matches of rules that ScanCode
labels a license text, a license notice, or a license tag, such as the line `License: MIT`, and not those it labels
only a reference, an introduction, or a clue, such as the bare name of a license in a sentence. Judging each match
rather than the whole detection matters because ScanCode joins neighboring matches into one detection: a mention next
to a notice would otherwise count as if it were part of the notice. The test uses ScanCode's own rule labels, not a
judgment of this tool, but which labels count as a declaration is a configurable choice, the `declaring_labels` of the
core config, and the reference core config's value is a choice, not a fact about READMEs. It costs the projects that
declare only by a bare mention: wxWidgets' README says that the library is licensed under the wxWindows Library
Licence, which ScanCode does not match as a text, a notice, or a tag, and its licence texts lie in `docs/`, so the
project declares no license, and its determination is undetermined, unless a core config makes `docs/licence.txt` a
declaring file.

**What is not a declaration.** Every other file is a discovered file, which only a deep scan reads. Among them are the
license files that belong to a directory, such as `vendor/zlib/LICENSE`, and the files and directories that the
reference core config excludes because their names say that they list bundled components, such as
`LICENSE-THIRD-PARTY`, `THIRD_PARTY_LICENSES.md`, `NOTICES.txt`, and every file under `third-party-licenses/`,
`licenses-binary/`, or `3rdparty/`. Names cannot tell everything apart. A mixed file, such as a `NOTICE`, a `LICENSE` with the notices of bundled files appended, or a README with a table of
components, holds both the project's license and bundled ones; it stays a declaring file, and all its licenses count. A
root `licenses/` directory that holds bundled components' licenses cannot be told by its name from the
[REUSE](https://reuse.software/spec/) `LICENSES/` directory, which holds the project's own licenses, since patterns
ignore case; both stay declaring, and neither can a file such as `LICENSE.pyfpdf` be told from `LICENSE.txt`. A project
for which this goes wrong adds a negated pattern, such as `!license.pyfpdf`, to its own core config.

**ScanCode's summary.** ScanCode concludes a declared license of its own, its `declared_license_expression`. The scan
records it, from the scan of the declaring files, as the `declared_expression` of ScanCode's entry in `tools`, and no
part of a determination reads it. ScanCode lets a manifest's license override the license files and joins a choice
between two licenses with `AND`, so its summary can name fewer licenses than the declaring files do.

**The deep scan.** A deep scan, `scan --deep`, also reads every other regular file of the tree. It records a
discovered file when a tool found a license or a license-like text in it, when it is a license file, or when a tool
could not read it; it gives the file a role (section 10.5); and it records the file's findings, the **discovered
findings**. The findings of a declaring file are the same in both kinds of scan.

**The reference core config.** Its `declaring_files` holds `/readme` and `/readme[-_.]?*`, so the root's README
files, with any extension, are declaring files; then `!/readme/` and `!/readme[-_.]?*/`, so a root directory named
like one is not, nor is any file in it; then the exclusions `!*third[-_.]party*`, `!*thirdparty*`, `!*3rd[-_.]party*`,
`!*3rdparty*`, `!*[-_.]binary`, `!*[-_.]binary[-_.]?*`, `!*dependencies*`, and the four forms of the word `notices`,
`!notices`, `!notices[-_.]?*`, `!?*[-_.]notices`, and `!?*[-_.]notices[-_.]?*`. They match the names of files and
directories that list the components a project bundles or the dependencies of a binary distribution, such as
`LICENSE-THIRD-PARTY`, `3rdparty-licenses.txt`, `LICENSE-binary`, `NOTICE-binary`, `NOTICES.txt`,
`third-party-licenses/`, `licenses-binary/`, and `3rdparty/`. None of them matches `licenses`, `licences`, `license`,
or `licence`, so a root `LICENSES/` directory, as REUSE lays it out, stays a license directory of the project, though a
directory inside it that one of them matches, such as `LICENSES/third_party/`, is excluded. The singular `notice` is
not excluded: a root `NOTICE` is where the Apache License asks a project to keep its own notices, so it is a mixed
file, as described above. Its `manifests` holds `/package.json`, `/bower.json`, `/composer.json`, `/cargo.toml`, `/pyproject.toml`, `/setup.py`,
`/setup.cfg`, `/pkg-info`, `/pom.xml`, `/*.gemspec`, `/*.podspec`, `/*.podspec.json`, `/*.nuspec`, `/description`,
`/meta.json`, `/meta.yml`, `/dist.ini`, `/opam`, `/*.opam`, `/haxelib.json`, `/conanfile.py`, and `!*/`: the root
manifests of package managers that ScanCode parses and that state a license of their own. A manifest of any other name
declares nothing, and lock files and lists of dependencies, such as `package-lock.json` and `requirements.txt`, state no
license of the project. Its `declaring_labels` are `text`, `notice`, and `tag`.

*Example.* wxWidgets keeps its licence texts in `docs/licence.txt` and `docs/licendoc.txt`, which are license files but
lie below the root. Its owner inserts the patterns `/docs/licen[cs]e.txt` and `/docs/licendoc.txt` into
`declaring_files` of a copy of the reference core config, before its negated patterns, as in the example of section
10.2. The two files then declare, and ScanCode labels their matches license texts, so they count, with no change to the
code.

How `scan` restricts the scanning tools to the declaring files is not part of this specification;
[evidence.md](evidence.md#the-declared-view) describes what the reference implementation does.

### 10.4 The roles file

A roles file gives the discovered files of a deep scan their roles, and only a deep scan reads one. A roles file is a
JSON object, strict as section 7.3 reads it, that conforms to `roles.schema.json`. It has these
members, all required, and no others:

| Member | Value |
| --- | --- |
| `schema_version` | `1`. |
| `name` | A lowercase name, with the same pattern as a ruleset's name, such as `conventional`. |
| `version` | The roles file's own version, chosen by its author. |
| `rules` | A sequence of rules, possibly empty. |

Every rule has a `role`, which is one of the nine roles, and a `reason`, a nonempty string saying why such files have
that role. A rule is of one of three kinds. The **directories on the path** of a file at `d₁/d₂/…/dₖ/n`, with `k ≥ 0`
directories, are `d₁`, `d₁/d₂`, and so on up to `d₁/…/dₖ`; the root of the tree is not one of them.

| Rule | Its other member | It matches a file when |
| --- | --- | --- |
| a pattern rule | `pattern`, a pattern | the pattern matches the file's path (section 10.1) |
| a submodule rule | `"kind": "submodule"` | a directory on the file's path is a git submodule: its path is the `path` of a submodule that the file `.gitmodules` at the root of the tree declares, with any leading and trailing `/` removed |
| a license-file rule | `"kind": "license-file"` | a license file belongs to a directory on the file's path (section 10.2) |

A pattern rule has no `kind`, and the other two have no `pattern`. A roles file is **valid** when it conforms to the
schema and every pattern in it is valid. A roles file that is not valid makes the command that reads it exit with
status 1 before it scans anything.

For example, this roles file makes every file under a `vendor` directory vendored and every `CMakeLists.txt` a build
file, and it gives every other file the role `project`:

```json
{
  "schema_version": 1,
  "name": "small",
  "version": "1.0.0",
  "rules": [
    {"pattern": "cmakelists.txt", "role": "build", "reason": "a build-system file"},
    {"pattern": "vendor/", "role": "vendored", "reason": "a directory of third-party code"}
  ]
}
```

### 10.5 The assignment

The scan gives every declaring file the role `project`, whatever the roles file says, because the role of a
declaring file is changed only by a role reading (section 3.4). A deep scan assigns the roles of the discovered files
over the paths of every regular file of the tree, not only those that the evidence lists, since a license file
elsewhere in a directory can decide the role of the files listed. A discovered file gets the role of the **last** rule
in `rules` that matches it, and the role `project` when no rule matches it. This is how a `.gitattributes` file
chooses among its patterns.

Only the position of a rule decides. How deep the matched directory lies does not, and neither does whether a pattern
matched the file itself or a directory on its path. Wherever two rules overlap, the later one wins: a directory
pattern after a file pattern gives its role to every file under the directory, those of that name included, and a file
pattern after a directory pattern gives its role to the files of that name under the directory, and leaves the other
files under it to the directory pattern. A `.gitattributes` file differs in one
respect: there, a pattern that matches a directory does not give its attributes to the files in it, and here it gives
them its role, as in a `.gitignore` file.

For example, under these rules, in this order:

| Index | Rule | Role |
| --- | --- | --- |
| 1 | `*.png` | `assets` |
| 2 | `license-file` | `unclear` |
| 3 | `vendor/` | `vendored` |
| 4 | `tests/` | `test` |
| 5 | `*.md` | `docs` |

the files of a tree that holds the license files `LICENSE`, `src/minizip/LICENSE`, and `vendor/zlib/LICENSE` get
these roles:

| File | Rules that match it | Role |
| --- | --- | --- |
| `src/main.c` | none | `project` |
| `img/logo.png` | 1 | `assets` |
| `tests/logo.png` | 1, 4 | `test` |
| `src/minizip/unzip.c` | 2 | `unclear` |
| `vendor/zlib/inflate.c` | 2, 3 | `vendored` |
| `vendor/zlib/tests/infcover.c` | 2, 3, 4 | `test` |
| `tests/vendor/helper.c` | 3, 4 | `test` |
| `vendor/zlib/README.md` | 2, 3, 5 | `docs` |

`LICENSE` makes nothing `unclear`, because it belongs to the root. Rule 1 comes first, so any directory rule after it
overrides it for the files under that directory: `tests/logo.png` is a test file. A rule placed first is thus a
fallback for files that no later rule matches.

A roles file with no rules gives every discovered file the role `project`. Because the order of `rules` decides between
rules that overlap, it is part of the policy of a roles file.

### 10.6 Reasons

Each file of the evidence records why it has its role in `role_reason`. The reason has no effect on a determination,
which copies it verbatim into the settlement of the file (section 6.2), so its wording is not part of conformance. An
implementation SHOULD write the reason in these forms, where `p` is the decisive rule's pattern, `D` the outermost
directory on the file's path for which the decisive rule holds, and `X` the first license file in code-point order
that belongs to `D`, each between single quotes:

| Decided by | Reason |
| --- | --- |
| a pattern rule that matches a directory on the path | `under D/, which matches 'p': ` · the rule's reason |
| a pattern rule that matches only the file itself | `named 'n', which matches 'p': ` · the rule's reason, where `n` is the file's name as written |
| a submodule rule | `under D/, ` · the rule's reason |
| a license-file rule | `under D/, which has its own license file 'X': ` · the rule's reason |
| a declaring file | `declares the project's license` |
| no rule, at the root | `at the root of the tree` |
| no rule, elsewhere | `under no directory whose location gives it another role` |

For example, `under vendor/, which matches 'vendor/': a directory of third-party code`.

### 10.7 The reference roles file

The **reference roles file**, `roles.json` among the reference configs of section 11.2, has no rules, so every
discovered file is `project`, and it is the one used when no other is configured:

```json
{"schema_version": 1, "name": "reference", "version": "1.0.0", "rules": []}
```

Its digest is `f5b1340d645159702700433e1a3ca590143698ee9b6e4fa5fb9f923b4c69ace0`.

No other roles file ships with the tool. Which directories a team treats as vendored, as tests, or as unclear is a
convention of that team, and it changes as the team meets new projects. The repository holds an example,
`examples/roles/conventional.json`, with rules for the names that projects conventionally give to vendored code,
tests, documentation, examples, build tooling, and assets, and with a submodule rule and a license-file rule. A team
copies it and keeps its own version; [examples/roles/README.md](../examples/roles/README.md) explains how, and
[evidence.md](evidence.md#roles) lists its rules.

## 11. Configuration

This section specifies the configuration of each component of the tool: which file each component reads, where the
file is found, and how the file used is recorded, so that a configuration taken from a default location is never
invisible.

### 11.1 Components and their files

Each component reads its own configuration file. A file that affects what is derived is recorded with the result, by
its content: copied into the evidence, or, for the ruleset, identified by its digest in the determination.

| File | Component | Read by | Recorded in |
| --- | --- | --- | --- |
| `ruleset.json` | the ruleset, which turns evidence into a determination | `determine`, `review`, `validate`, `fetch` | the determination's `ruleset` member (section 7.1) |
| `core.json` | the core of the tool: the license-file and declaring-file tests of sections 10.2 and 10.3 | `scan`, `validate` | the `config` of the evidence's `producer` |
| `roles.json` | the role assignment of section 10.5 | `scan --deep`, `validate` | the evidence's `roles_file`, in a deep scan |
| `scancode.json` | ScanCode Toolkit | `scan`, `validate` | the `config` of the tool `scancode-toolkit` in the evidence |
| `licensee.json` | licensee | `scan`, `validate` | the `config` of the tool `licensee` in the evidence |

The ruleset remains the only configuration that `determine` reads. The core config holds what the tool's own code
decides that changes the evidence, which is the license-file and declaring-file tests, and it is recorded with the
producer, the program that wrote the evidence. The scanner files are separate from the core config, from the roles file,
and from each other, because each scanner is a replaceable component: another scanner would bring a file of its own, and
a tool's config is recorded with that tool. Options that do not change results, such as `--processes`, the output file,
and the cache directory, stay on the command line and are not recorded.

`scancode.json` holds the options of ScanCode Toolkit that change its results. It has exactly these members, all
required, so that the recorded file states every option and no default inside the tool can change unseen:

| Member | Value | Passed to ScanCode as |
| --- | --- | --- |
| `schema_version` | `1` | |
| `license_score` | an integer from 0 to 100, the minimum score of a license match that ScanCode reports | `--license-score` |
| `timeout` | a positive integer, the seconds ScanCode may spend on one file before it records an error for the file | `--timeout` |

The reference `scancode.json` is `{"schema_version": 1, "license_score": 0, "timeout": 600}`, with the digest
`75fec6a639ddbe580d614e404895a2cf3c4f14f8784ec5f162d36daa54a4831a`. The options that select what ScanCode reports,
`--license`, `--classify`, `--license-clarity-score`, `--license-references`, and `--summary`, and, for the scan of
the declaring files, `--package`, are not configurable, because the scan reads their output.

`licensee.json` holds licensee's options, with exactly these members, all required:

| Member | Value | Passed to licensee as |
| --- | --- | --- |
| `schema_version` | `1` | |
| `confidence` | an integer from 0 to 100, the least confidence at which licensee reports a match | `--confidence` |

The reference `licensee.json` is `{"schema_version": 1, "confidence": 70}`, with the digest
`3243a3cc235ccb93956e6d432c985add3d2a4d38395a7bbb931165d15091ef09`.

Each file is strict JSON as section 7.3 reads it and conforms to its schema in `src/license_classification/schemas/`:
`ruleset.schema.json`, `core.schema.json`, `roles.schema.json`, `scancode.schema.json`, and `licensee.schema.json`.
The ruleset is valid as section 5 says, the core config as section 10.2 says, and the roles file as section 10.4 says;
the scanner files are valid when they conform to their schemas.

### 11.2 Where a configuration file is found

Each configuration file is resolved from these locations in order, and the first location at which the file exists,
after following symbolic links, is used. The last column is the name by which the `config` command (section 11.5)
shows the step that found a file:

| Step | Location | Shown as |
| --- | --- | --- |
| 1 | the path given by the command-line option: `--ruleset`, `--core`, `--roles`, `--scancode`, or `--licensee` | `option` |
| 2 | `$XDG_CONFIG_HOME/license-classification/<file>`, where `XDG_CONFIG_HOME` defaults to `~/.config` | `user` |
| 3 | `<dir>/license-classification/<file>` for each `<dir>` of `$XDG_CONFIG_DIRS`, in order, which defaults to `/etc/xdg` | `system` |
| 4 | `configs/<file>` inside the installed `license_classification` package, the **reference configs** | `package` |

Here `<file>` is the file name of section 11.1. The variables are read as the XDG Base Directory Specification says: a
variable that is unset or empty takes its default, `$XDG_CONFIG_DIRS` is a list separated by `:`, and a value or a list
entry that is not an absolute path is ignored, as an empty entry is. The image installs the reference configs in
`/etc/xdg/license-classification/`, so inside it they are found at step 3.

The first location at which a file exists decides, even when that file cannot be read or is not valid: the command
then exits with status 1 and does not fall back to a later location. Falling back would replace the configuration
someone installed with another one without telling them. For the same reason, a path given with an option that names
no file is an error with status 1, not a reason to look further. A file at step 4 always exists in a correct
installation.

A command resolves only the files it reads (section 11.1). `validate` reads the files named by its options, or, when it
is given none, all five files as resolved here. `scan` resolves and validates `core.json`, `scancode.json`, and
`licensee.json`, and with `--deep` also `roles.json`, before it runs any tool, including `licensee.json` when licensee
is not on the `PATH`. `scan --roles` without `--deep` is a usage error. `review` resolves the ruleset whenever it lists
items, so it always lists the open items of the determination under the resolved ruleset; `review --add-reading` reads
no configuration file.

### 11.3 Where the source data is found

The data files of a ruleset's sources are kept in one writable **cache** and may also be found in read-only **data
directories**. The cache is the first of these that is given:

| Location | Shown as |
| --- | --- |
| the global option `--cache-dir` | `option` |
| `$LICENSE_CLASSIFICATION_CACHE_DIR`, when set and not empty | `environment` |
| `license-classification/sources` under the user cache directory of the platform, which on Linux is `$XDG_CACHE_HOME`, by default `~/.cache` | `cache` |

The data directories are `<dir>/license-classification/sources` for each `<dir>` of `$XDG_DATA_DIRS`, in order, read
as in section 11.2, with the default `/usr/local/share:/usr/share`. They are shown as `data`.

Every one of these roots has the same layout. A data file of a source is kept at
`<root>/<format>/<version>/<digest>-<name>`, where `<format>` is the source's format, `<version>` the source's version,
`<digest>` the first 16 hexadecimal digits of the file's pinned SHA-256 digest, and `<name>` the last component of the
path of the file's URL, or `data` when that is empty. In `<version>` and `<name>`, every character other than
`A–Z a–z 0–9 . _ + -` is replaced by `_`, leading dots are removed, and an empty result becomes `_`.

To read a data file, an implementation looks in the cache and then in each data directory, and it uses the first copy
whose SHA-256 digest is the pinned one. A copy with another digest is skipped, since the digest decides which bytes are
meant (section 4.1), so which copy is read cannot change a determination. When no root holds a matching copy, the
source data is unavailable, and the command exits with status 2.

`fetch` writes only to the cache. For each data file of the ruleset, it does nothing when some root already holds a
matching copy, and otherwise it downloads the file, checks its digest, and stores it in the cache. The image runs
`fetch --cache-dir=/usr/share/license-classification/sources` when it is built, so the data of the reference ruleset
lies in a data directory, and a `fetch` in the image with the reference ruleset downloads nothing.

### 11.4 The record of a configuration

A **config record** is the JSON object `{"sha256", "content"}`: the digest `sha256(canon(content))` of section 7.4,
and `content`, the file's JSON value as read. The evidence holds the record of the core config as the `config` of
its `producer`, the record of the roles file as `roles_file` in a deep scan, and the record of each scanning tool's
file as the tool's `config`; a tool that did not run is not in `tools` and has no record. For example:

```json
"tools": [
  {
    "config": {
      "content": {"confidence": 70, "schema_version": 1},
      "sha256": "3243a3cc235ccb93956e6d432c985add3d2a4d38395a7bbb931165d15091ef09"
    },
    "name": "licensee",
    "version": "10.1.0"
  }
]
```

A record identifies a configuration by its content alone. It names neither the path of the file nor the step of
section 11.2 that found it, so the evidence depends on what the configuration says and not on where it was kept. A
scan in the image, which finds the reference configs under `/etc/xdg/license-classification/`, and a scan on a host,
which finds the same files inside the package, write byte-identical evidence, given the same snapshot and the same
versions of license-classification and of the scanning tools.

The determination identifies the ruleset by its name, version, and digest (section 7.1), without its content, which
can be large and which the digest pins. So a determination depends only on the evidence and the ruleset (section 8.1).
Where a configuration file was found on a given machine is what the `config` command shows.

### 11.5 The `config` command

`license-classification config` prints where each configuration file and the source data are found, without reading
their contents. It takes the options `--ruleset`, `--core`, `--roles`, `--scancode`, and `--licensee`, and the global
`--cache-dir`, so that it shows what another command given the same options would use. It writes one line per
configuration file, in the order of section 11.1, and then one line per root of the source data, in the order in which
they are searched. In the image, with `/work` as the working directory:

```console
$ license-classification config --roles=conventional.json
ruleset: /etc/xdg/license-classification/ruleset.json (system)
core: /etc/xdg/license-classification/core.json (system)
roles: /work/conventional.json (option)
scancode: /etc/xdg/license-classification/scancode.json (system)
licensee: /etc/xdg/license-classification/licensee.json (system)
sources: /tmp/.cache/license-classification/sources (cache)
sources: /usr/local/share/license-classification/sources (data)
sources: /usr/share/license-classification/sources (data)
```

Each line is the file's name without `.json`, or `sources`, a colon and a space, the absolute path, and, in
parentheses, the step that found it, by the names of sections 11.2 and 11.3. The path of a file given with an option is
the path as given, joined to the working directory when it is relative, without resolving symbolic links; the path of
any other file is the path at which it was found. When an option names no file, the line ends in
`(option, not found)`, and the command exits with status 1 after printing every line; otherwise it exits with status
0. It does not check whether a file is valid; `validate` does.

## Appendix: the reference ruleset

This appendix gives the reference ruleset, `src/license_classification/configs/ruleset.json`, version 1.0.0, in the
notation of this document. Its digest is `c737706995f5895469803a01baef504bb4221a5c97cc64b1a82be4adc0b573c6`. Each map is written as
`value ↦ answer`.

**Sources.**

| Name | Format | Version | Vocabulary |
| --- | --- | --- | --- |
| `spdx` | `spdx-license-list` | 3.29.0 | `osi-approved`, `listed`, `exception` |
| `fsf-api` | `fsf-api` | 21306f84f7f9e6d1ffbb5934b0d3807015112adf | `libre`, `non-free` |
| `fedora` | `fedora-license-data` | 1.76 | `allowed`, `not-allowed`, `allowed-content`, `allowed-documentation`, `allowed-fonts`, `allowed-firmware`, `allowed-content, allowed-documentation`, `allowed-content, allowed-documentation, allowed-fonts` |
| `blue-oak-copyleft` | `blue-oak-copyleft` | 11 | `maximal`, `network`, `strong`, `weak` |
| `blue-oak-permissive` | `blue-oak-list` | 16 | `Model`, `Gold`, `Silver`, `Bronze`, `Lead` |
| `osadl` | `osadl-copyleft` | 2026-10-22T15:26:00+0000 | `Yes`, `Yes (restricted)`, `No`, `Questionable` |
| `scancode` | `scancode-licensedb` | 33.0.0 | `Permissive`, `Copyleft`, `Copyleft Limited`, `Public Domain`, `Proprietary Free`, `Free Restricted`, `Source-available`, `Non-Commercial`, `Commercial`, `Patent License`, `CLA`, `Unstated License` |

**Questions.**

```
open-source    answers {yes, no}, no gate
  prompt "Is {subject} an open-source license?"
  order  spdx      osi-approved ↦ yes
         fsf-api   libre ↦ yes, non-free ↦ no
         fedora    allowed ↦ yes, not-allowed ↦ no
         scancode  Permissive ↦ yes, Copyleft ↦ yes, Copyleft Limited ↦ yes, Public Domain ↦ yes,
                   Proprietary Free ↦ no, Free Restricted ↦ no, Source-available ↦ no,
                   Non-Commercial ↦ no, Commercial ↦ no

copyleft       answers {maximal, network, strong, weak, none, public-domain}, gate open-source ∈ {yes}
  prompt "How strong is the copyleft of {subject}?"
  order  blue-oak-copyleft    maximal ↦ maximal, network ↦ network, strong ↦ strong, weak ↦ weak
         blue-oak-permissive  * ↦ none
         osadl                Yes ↦ strong, Yes (restricted) ↦ weak, No ↦ none
         scancode             Copyleft ↦ strong, Copyleft Limited ↦ weak, Permissive ↦ none,
                              Public Domain ↦ public-domain

kind           answers {proprietary-free, free-restricted, source-available, non-commercial, commercial,
                        patent-license, cla, unstated}, gate open-source ∈ {no}
  prompt "What kind of license is {subject}, which is not open source?"
  order  scancode  Proprietary Free ↦ proprietary-free, Free Restricted ↦ free-restricted,
                   Source-available ↦ source-available, Non-Commercial ↦ non-commercial,
                   Commercial ↦ commercial, Patent License ↦ patent-license, CLA ↦ cla,
                   Unstated License ↦ unstated
```

**Combination.**

```
classes  ⟨ open-source ∈ {no}                ⇒ non-open-source,
           copyleft ∈ {maximal}              ⇒ maximal,
           copyleft ∈ {network}              ⇒ network,
           copyleft ∈ {strong}               ⇒ strong,
           copyleft ∈ {weak}                 ⇒ weak,
           copyleft ∈ {none, public-domain}  ⇒ permissive ⟩
rank     ⟨ non-open-source, maximal, network, strong, weak, permissive ⟩
walks    ⟨ pair, base ⟩
and      most-restrictive
or       least-restrictive
roles    project, vendored, assets               ↦ count
         test, build, docs, example, optional    ↦ ignore
         unclear                                 ↦ undetermined
```

**Defaults.** None, so `D(q, σ) = ⊥` for every question and subject, and whatever the authorities leave open stays
open.

**Source values.** The pinned data gives these values for the licenses that the examples use, where `⊥` means that the
source has no entry. With them, every answer and class in section 9 can be derived by hand. For instance, `Apache-2.0`
has the same values as `MIT`, so it is answered `open-source = yes` by `spdx` and `copyleft = none` by
`blue-oak-permissive` through its wildcard, and its class is `permissive`.

| License | `spdx` | `fsf-api` | `fedora` | `scancode` | `blue-oak-copyleft` | `blue-oak-permissive` | `osadl` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `MIT` | `osi-approved` | `libre` | `allowed` | `Permissive` | ⊥ | `Silver` | `No` |
| `Apache-2.0` | `osi-approved` | `libre` | `allowed` | `Permissive` | ⊥ | `Silver` | `No` |
| `EPL-1.0` | `osi-approved` | `libre` | `allowed` | `Copyleft Limited` | `weak` | ⊥ | `Yes` |
| `GPL-2.0-only` | `osi-approved` | `libre` | `allowed` | `Copyleft` | `strong` | ⊥ | `Yes` |
| `GPL-2.0-or-later` | `osi-approved` | `libre` | `allowed` | `Copyleft` | `strong` | ⊥ | `Yes` |
| `GPL-3.0-or-later` | `osi-approved` | `libre` | `allowed` | `Copyleft` | `strong` | ⊥ | `Yes` |
| `LGPL-2.1-or-later` | `osi-approved` | `libre` | `allowed` | `Copyleft Limited` | `weak` | ⊥ | `Yes (restricted)` |
| `GPL-2.0-only WITH Classpath-exception-2.0` | ⊥ | ⊥ | `allowed` | ⊥ | ⊥ | ⊥ | `Yes (restricted)` |
| `GPL-2.0-or-later WITH Classpath-exception-2.0` | ⊥ | ⊥ | `allowed` | ⊥ | ⊥ | ⊥ | ⊥ |
| `Classpath-exception-2.0` | `exception` | ⊥ | ⊥ | `Copyleft Limited` | ⊥ | ⊥ | ⊥ |

`Classpath-exception-2.0` is an exception identifier, because it is among the `exceptions` of the SPDX License List,
and so is `LicenseRef-scancode-classpath-exception-2.0`, which ScanCode marks with `is_exception`. Of the seven
sources, `spdx` and `scancode` have entries for exception identifiers, `fedora` has one, for `LLGPL`, and the others
have none.
