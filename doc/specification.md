# Specification of a determination

This document specifies what `scan` records about a snapshot, how a determination is computed from that evidence and a
ruleset, and where each component of the tool finds its configuration. It is normative. The Python package in
`src/license_classification/` is its reference implementation, and an independent implementation that follows this
document produces the same determination, byte for byte.

The tool has two halves, and this document keeps them apart. `scan` collects the **evidence**: what the **evidence
providers**, ScanCode Toolkit and licensee, answer about the files in which a project declares its license, filtered by
each provider's **rules of evidence** and otherwise recorded as the providers gave it. `determine` applies a **ruleset**
to that evidence mechanically and gives a **determination**: a class, such as `permissive`, with a concluded license
expression, or `undetermined` with the open items that a person must settle. Every interpretation of the evidence that
goes beyond filtering it lives in the ruleset, where a reader can see it.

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
10. [Declaring files and what the scan records](#10-declaring-files-and-what-the-scan-records)
11. [Configuration](#11-configuration)
12. [Appendix: the reference ruleset](#appendix-the-reference-ruleset)

## 1. Scope and conformance

This section says what the specification covers and when an implementation conforms to it.

### 1.1 What is specified

This document specifies five things:

- the **validity** of an evidence document and of a ruleset, which decides whether a determination is computed at all;
- the **determination function** `Det(E, R)`, which maps valid evidence `E` and a valid ruleset `R` to a determination;
- the **canonical form**, which turns a determination into bytes, and the **digests** that identify the inputs;
- the **scan**: which files are declaring files and of which kind, which files a declaring file refers to, what the
  scan records of each provider's answer about a declaring file, and how each provider's rules of evidence judge the
  detections it reports (section 10);
- the **configuration** of each component: which file each component reads, where it is found, and how the file used
  is recorded (section 11).

It does not specify how the providers are run, beyond the options that their configuration files fix, how `review` shows
what needs a reader and records readings, beyond the readings that `review --add-reading` must refuse and the readings
that `review --carry-readings` carries (sections 6.15, 6.16, and 11.2), how source data is downloaded (`fetch`), the
wording of error messages, or the command line beyond the options and the `config` command of section 11. Section 1.3
says which observable behavior of the command line conforms.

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
4. Its `scan` takes as declaring files exactly the files that section 10.3 calls declaring files under the core config
   in use, gives each the kind that section 10.3 gives it, records of each provider's answer about each declaring file
   what section 10.4 says, gives each detection the verdict that the provider's rules of evidence give it (section
   10.5), and records the configuration files it read in the evidence, as section 11.4 says.
5. It resolves every configuration file and the source data as section 11 says, and it computes no evidence and no
   determination under a configuration file that is not valid.

The reference implementation reports an invalid input with exit status 1 and unavailable source data with exit
status 2, and it exits with status 0 after writing a determination, whether that determination is `determined` or
`undetermined`. An implementation SHOULD do the same. Because some checks need the ruleset's source data (section 5),
the checks run in a fixed order, and the first that fails gives the status:

1. the validity of the evidence (section 3.3) and every check of the ruleset that needs only the ruleset, which fail
   with status 1;
2. the availability of the source data (section 4), which fails with status 2;
3. the checks that need the source data, which fail with status 1: the typing of a default on an exception identifier
   and on an unknown identifier and the source names of a default (rule 6 of section 5.3), and the coverage rule
   (section 5.5).

So a ruleset with an ill-typed default on an exception identifier exits with status 2 when its source data is missing,
and with status 1 when the data is available.

A ruleset file that cannot be read fails at the first of these steps. A core config or a provider's configuration file
(section 11) that cannot be read or is not valid makes `scan` exit with status 1 before it runs any provider.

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
short identifier, such as `MIT`, or a `LicenseRef-` name, which a provider uses for a license that SPDX does not list,
such as ScanCode's `LicenseRef-scancode-commercial-license` or `LicenseRef-Liferay-DXP-EULA-2.0.0-2023-06`. The scan
records every identifier as the provider wrote it: it neither translates a deprecated SPDX identifier, such as
licensee's `GPL-3.0`, nor respells a `LicenseRef-` name. No identifier of the evidence or of a ruleset begins with
`DocumentRef-` or `AdditionRef-`.

The names that begin with `LicenseRef-sha256-` are reserved. `LicenseRef-sha256-` followed by 64 lowercase hexadecimal
digits names an unknown text by its digest (section 6.3), and no provider's identifier begins with `LicenseRef-sha256-`
in any spelling of its case (section 3.3).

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
(section 6.6).

**Trees.** An expression denotes a tree. A tree is a leaf or an operation. A leaf is either `lic(ℓ)`, for a license
`ℓ`, or `txt(t)`, for an unknown text with the digest `t` (section 6.3). An operation `op(o, ⟨n₁, …, nₖ⟩)` has an
operator `o ∈ {AND, OR}` and `k ≥ 2` operand trees. Two trees are equal when they are structurally equal, with leaves
compared as strings.

**Rendering.** `render(n)` gives the string of a tree:

```
render(lic(ℓ))              =  ℓ
render(txt(t))              =  "LicenseRef-sha256-" · t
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

`leaves(n)` is the set of licenses at the `lic` leaves of a tree, and `texts(n)` is the set of digests at its `txt`
leaves. `ids(e)` is the set of identifiers of an expression `e`: the tokens that are not keywords or parentheses, so
`ids("MIT OR GPL-2.0-only WITH Classpath-exception-2.0")` is `{MIT, GPL-2.0-only, Classpath-exception-2.0}`.

**Unknown licenses.** A provider may mark some of its identifiers as **unknown**: they stand for a text that the
provider saw but could not identify, as ScanCode's `LicenseRef-scancode-unknown-license-reference` stands for "see the
file COPYING" when no file `COPYING` is found. For a set `U` of identifiers, a license `ℓ` is **unknown in `U`** when
`ℓ` is an identifier in `U`, or when `ℓ` is a pair `X WITH Y` and `X` or `Y` is in `U`. Section 3.3 says which set `U`
the evidence gives, and section 4.3 which set a ruleset gives.

**Matching.** Licenses are compared in two ways, and each place uses exactly one. Anything that consults source data
compares by the lookup key of section 4.2, which ignores case and runs of whitespace: looking a license up in a source
(section 4.5), the coverage rule (section 5.5), and deciding whether an identifier is an exception identifier or an
unknown identifier of a ruleset (section 4.3). Everything else compares exact strings, after `parse` has respelled
`WITH`: subjects with each other, a declared reading's licenses with the detected ones that `review` shows it replaced
(section 6.4), the licenses that the rules of evidence compare (section 10.5), membership in the evidence's unknown
identifiers (section 3.3), and a default's subject with a subject (section 6.8). A default's subject is never parsed;
section 3.4 fixes its form, which already spells `WITH` in capitals. For example, the detection `mit with
Classpath-exception-2.0` gives the subject `mit WITH Classpath-exception-2.0`. A default on `{"license": "mit WITH
Classpath-exception-2.0"}` matches it, a default on `MIT WITH Classpath-exception-2.0` does not, and every source looks
both strings up under the same key, `mit with classpath-exception-2.0`.

### 3.3 Evidence

The evidence records the facts about one snapshot: what each evidence provider answered about each declaring file,
with the verdict that the provider's rules of evidence gave each detection. [evidence.md](evidence.md) describes its
fields. Abstractly, an evidence document `E` has:

- a snapshot `E.snap`, with a `repository`, a `commit`, and a `tree`;
- a set of **declaring files** `E.files` (section 10.3). Each file `f` has a path `f.path`, unique within the evidence;
  the digest `f.sha256` of its bytes; the **text digest** `f.text` of its whole text (section 10.4); a **kind**
  `κ(f) ∈ {license, readme, manifest, reference}`, which says why it declares; the **selecting pattern** `f.pattern`
  that made it a declaring file of its kind, which is `⊥` for a file of kind `reference`; the set `f.referenced_by` of
  the paths of the declaring files that refer to it, which is empty unless the file is a declaring file only because
  others refer to it; and a sequence of errors `f.errors`, each naming a provider that could not read the file, which
  is empty when the file's `errors` member is absent. Several errors may name the same provider. A file records no
  role: its role is `project` unless a role reading gives it another (section 6.2);
- a producer `E.producer`, with a name, a version, and the **config record** of its core config (section 11.4): the
  program that wrote the evidence by running the providers and recording their answers. `scan` records itself,
  `license-classification`, with the version of its package and the core config that decided which files declare and
  of which kind (section 10). The producer has no effect on section 6. It records which code wrote the evidence, and
  with which core config, so that evidence written before a change to either can be found and scanned again;
- a nonempty set of providers `E.providers`, the evidence providers that ran. Each provider `p` has a name, which is
  `scancode-toolkit` or `licensee`, a version, the config record of its configuration file (section 11.4), which holds
  its rules of evidence, and the set `Unk(p)` of the identifiers that the provider marked as unknown in its answers. The
  entry of ScanCode Toolkit may also hold ScanCode's own summary of the license the project declares,
  `declared_expression`, which no part of section 6 reads. A provider that is not in `E.providers` did not run, so the
  absence of its findings says nothing about the files;
- a set of **findings**. A finding names a path, a provider, and a sequence of **detections**: what the provider reports
  as license statements in that file. A detection `x` has the provider's own expression `e(x)`, in SPDX terms; the
  detection's text digest `h(x)` (section 10.4); a **verdict** `v(x) ∈ {admitted, excluded, contested}`; the
  identifier `ρ(x)` of the rule of evidence that gave the verdict, or `⊥` when no rule applied (section 10.5); and a
  nonempty sequence of **matches** `M(x)`. A match `m` has its expression `e(m)`; the path `src(m)` of the file whose
  text it covers, which is another declaring file's path when ScanCode copied the match from a file that the detection's
  file refers to; the lines `lines(m) = (m.start_line, m.end_line)` that it covers, or `⊥` when the provider gives none;
  its text digest `h(m)` (section 10.4); and `raw(m)`, the provider's own description of the match, verbatim;
- a sequence of readings `E.readings = ⟨r₀, …, rₘ₋₁⟩`, in recorded order. The **position** `pos(r)` of a reading is
  its index in this sequence. Each reading has an `id`, a `date`, a set `files` of cited paths, and a set
  `supersedes` of reading ids. A role reading also has a path `path`, never `.`, and a `role`; a declared reading
  also has a location `scope` and an expression `expression`; a note reading has nothing more. Every reading also has
  a `kind`, which is `role`, `declared`, or `note`, a `statement` in the reader's words, and a `reader`, with its own
  `kind`, `person` or `agent`, and an `id`. Section 6 reads the kind of a reading and neither its statement nor its
  reader.

The roles are `project`, `vendored`, `build`, `test`, `docs`, `example`, `optional`, `assets`, and `unclear`.

The **unknown identifiers** of the evidence are `Unk = ⋃ { Unk(p) | p ∈ E.providers }`, and a license is **unknown**
when it is unknown in `Unk` (section 3.2). The **own matches** of a detection `x` in a finding of the path `f.path`
are the matches that cover that file's own text:

```
own(f, x)  =  ⟨ m ∈ M(x) | src(m) = f.path ⟩
```

The **answer** of a provider `p` about a declaring file `f` is one of three things. It is `fail` when some error of
`f.errors` names `p`: the provider could not read the file. It is the sequence of detections of the finding of `p` for
`f.path` when there is one; the empty sequence means that the provider read the file and found nothing. It is `⊥` in
every other case, which means that `p` did not run or did not examine the file, as licensee does not examine a file
outside the root of the tree:

```
ans(f, p)  =  fail                                   if some error of f.errors names p
              the detections of p's finding of f     if p has a finding of f.path
              ⊥                                      otherwise
```

Condition 4 below makes these cases exclusive. Nothing in the evidence is computed beyond the translation of the
providers' answers into this form, the digests, and the verdicts: no expression is rebuilt, no detection is split, and
no figure is aggregated.

**Validity.** An evidence document is valid when it is strict JSON as section 7.3 reads it, conforms to
`license-evidence.schema.json`, and satisfies the conditions listed after the schema rules below. An invalid document
makes `determine` exit with status 1.

These schema rules are easy to miss:

- No object of the evidence has a member that the schema does not define for it. For a reading, that means a member
  of another kind: a note with a `path`, or a role reading with a `scope`, is invalid.
- `producer` and `providers` are required, and `providers` has at least one item: every file of the evidence is one
  that the scan asked the providers about, so evidence that no provider produced has nothing to record.
- The `config` of the producer and the `config` of every provider are required. A config record has exactly the
  members `sha256` and `content` (section 11.4). The `content` of the producer's config conforms to
  `core.schema.json`, the `content` of the config of `scancode-toolkit` to `scancode.schema.json`, and that of
  `licensee` to `licensee.schema.json`.
- A provider's `unknown` is a list of identifiers, possibly empty, without repetition.
- A file has a `kind`; it has a `pattern` exactly when its kind is `license`, `readme`, or `manifest`; and it has a
  `referenced_by`, a nonempty list of paths without repetition, exactly when it is a declaring file only because other
  declaring files refer to it (section 10.3).
- A file's `errors`, when present, has at least one item, so a file that no provider failed to read leaves the member
  out.
- A detection has an `expression`, a `text_sha256`, a `verdict`, and a nonempty list of `matches`, and it has a
  `rule_of_evidence` unless no rule applied. A match has an `expression`, a `from_file`, a `text_sha256`, and a `raw`
  description, and it has `start_line` and `end_line`, integers of at least 1, both or neither.
- A reading's `files` has at least one path and no path twice, and its `supersedes`, which may be empty, has no id
  twice.
- A reading's `date` has the form `YYYY-MM-DD` and is a real calendar date, so `2026-02-30` is invalid.
- A number of a provider's description that is not an integer is a **decimal string**: an optional `-`, then `0` or a
  digit 1–9 followed by any digits, then optionally `.` and one or more digits, and nothing else. So `"0.50"` and
  `"-0.0"` are decimal strings, and `"00.5"`, `".5"`, `"1e2"`, and `"0.50\n"` are not.

The conditions that the schema cannot express are these:

1. No two files have the same path.
2. No two providers have the same name, and the provider, by name and version, of every file error and every finding is
   in `providers`.
3. Every finding's path is the path of a file, no two findings have the same path and provider name, and the
   `from_file` of every match is the path of a file.
4. No provider has both a finding of a path and an error of the file at that path.
5. The expression of every detection, of every match, and of every declared reading is in the grammar of section 3.2,
   and so is every `declared_expression`. No identifier of a detection, a match, a provider's `unknown`, or a
   `declared_expression` begins with `LicenseRef-sha256-`, compared without regard to case, and every identifier of a
   declared reading that begins with `LicenseRef-sha256-`, in exactly that spelling, is followed by exactly 64
   lowercase hexadecimal digits.
6. The `unknown` of every provider is in code-point order, and the `end_line` of every match is not less than its
   `start_line`.
7. No two readings have the same id, and every id that a reading supersedes is the id of an earlier reading whose date
   is not later than its own. In particular, a reading that supersedes itself makes the evidence invalid, since a
   reading is not earlier than itself.
8. The `sha256` of every config record is `sha256(canon(content))` (section 7.4), and its `content` is a valid
   configuration of its component (sections 10.2 and 10.5).
9. The `pattern` of a file of kind `license` is an element of `license_files` of the producer's core config, of a file
   of kind `readme` an element of `declaring_files`, and of a file of kind `manifest` an element of `manifests`; and
   every path of a `referenced_by` is the path of another file.
10. The `rule_of_evidence` of a detection, when present, is the `id` of a rule in the `rules_of_evidence` of the
    configuration of the detection's provider, as recorded in the evidence, and a detection without one has the verdict
    `contested`.

The evidence does not have to show that each verdict is the one that the provider's rules of evidence give, and
`determine` does not check it: the scan is the only component that applies the rules (section 10.5), and section 6
reads only the verdicts. The evidence records every fact that the rules read, so anyone can recompute a verdict from the
evidence alone.

Nothing else about readings is a condition of validity. Evidence is valid when a reading cites a path that no file
has, when a reading's path or scope covers no file, or when two readings supersede the same reading. `review
--add-reading` refuses to record such a reading ([evidence.md](evidence.md)), but that refusal is a check of the
command, and section 6 gives such readings a meaning: a cited path without a file and a location that covers no file
affect nothing, and a reading superseded twice is inactive. Which names a declared reading writes is not a condition
of validity either: section 6.4 applies a declared reading as written.

### 3.4 Ruleset

A ruleset is everything that turns evidence into a determination. [ruleset.md](ruleset.md) describes its fields.
Abstractly, a ruleset `R` has:

- the **providers heard** `R.providers = ⟨p₁, …, pₙ⟩`, a nonempty sequence without repetition of provider names, and
  their **combining** algorithm `R.hearing`, which is `all` or `first-applicable`. They say whose admitted detections
  give a file its licenses (section 6.3), as the order of an authority says which source answers a question;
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

In the ruleset's JSON, `R.providers` and `R.hearing` are the members `order` and `combining` of `providers`; `rank`,
`walks`, and `treat` are the members `ranking`, `exceptions.walks`, and `roles` of `combination`; and a default's
subject, question, and answer are its `applies_to`, `question`, and `answer`. The `reason` of `exceptions` and the
`reason` of a default tell a reader why the owner chose them, and no part of section 6 reads them.

**Typed subjects.** The subject of a default has one of three types, read from `applies_to`:

| Type | `applies_to` | Answers |
| --- | --- | --- |
| `license X` | `{"license": "X"}`, where `X` is a single identifier | a question of an authority |
| `pair X WITH Y` | `{"license": "X WITH Y"}` | a question of an authority |
| `text t` | `{"text_sha256": "t"}` | a question of an authority |

A ruleset holds only policy, which applies to every project alike, so no subject names a project or a location in one.
The role of a file is a fact about its project, and only the evidence gives it: every declaring file has the role
`project` unless a role reading gives it another (section 6.2). What the ruleset decides is how each role
takes part in the determination, through its treatment:

| Treatment | Effect on a declaring file whose effective role has it |
| --- | --- |
| `count` | The file is counted: its licenses and texts join the concluded license (sections 6.5 and 6.12). |
| `ignore` | The file is not counted. The determination lists it under its role as not counted, and nothing else. |
| `undetermined` | The file is not counted, and it raises a role item, which leaves the determination undetermined until a role reading gives the file a role whose treatment is `count` or `ignore` (section 6.5). |

The reference ruleset counts `project`, `vendored`, and `assets`, ignores `test`, `build`, `docs`, `example`, and
`optional`, and gives `unclear` the treatment `undetermined`. Only declaring files take part in a determination, and
each has the role `project` unless a role reading gives it another, so under the reference ruleset every declaration
counts until a reader records another role. A role reading is the one way to set a whole declaring file aside: a license
file that covers only the project's fonts, for example, is recorded as `assets` or `docs`, as its reader judges. A
declared reading cannot do this, because it states the file's license, and the file still counts with the license that
the reading gives it (section 6.4).

The `license` string has an exact form, which the ruleset schema checks: one name over `A–Z a–z 0–9 . + -`, optionally
followed by ` WITH ` and a second such name, where `WITH` is in capitals with exactly one space on each side. Neither
name may begin with `DocumentRef-`, `AdditionRef-`, or `LicenseRef-sha256-`, the last because a text is the subject
`{"text_sha256": t}` and never a license. So `X with Y`, `X  WITH Y`, and `LicenseRef-sha256-…` fail the schema, while
`LicenseRef-Example-1.0` passes it. The string is not split into tokens; it is the subject as written. Rule 5 of
section 5.3 adds that neither name is a keyword, and rule 6 that a `LicenseRef-` name is one that a source of the
ruleset lists, which `LicenseRef-Example-1.0` is not under the reference ruleset. Two subjects are equal
when they have the same type and equal strings, compared exactly. Section 5.3 says which defaults are well typed.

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

Separately from entries, each record of a source's data is named by a **record key**, and a record key that occurs twice
within its scope, compared as an exact string, is malformed data that makes the source data unavailable. The two checks
differ: a record key is checked within its scope and with case, so `MIT` and `mit` are two record keys, while entries
are compared by lookup key across the whole source, so entries for `MIT` and `mit` with different values conflict. The
record keys, each with its scope, are: the member names of a JSON object, within that object; for `spdx-license-list`,
the `licenseId` of the elements of `licenses` and, separately, the `licenseExceptionId` of the elements of `exceptions`;
for `fedora-license-data`, the names of the archive files read; for `blue-oak-copyleft`, the `id` of every version,
across all families; for `blue-oak-list`, the `id` of every license, across all ratings; and for `scancode-licensedb`,
the `license_key` of every element of index.json and, separately, the `key` of every per-license file. A license string
that is not a record key may repeat: in `fsf-api` several members may name the same SPDX identifier, and in
`fedora-license-data` several files may have the same expression. Such repeats follow the rule for entries above.

| Format | Files | Entries |
| --- | --- | --- |
| `spdx-license-list` | Two JSON files, in either order: one with a `licenses` member (licenses.json) and one with an `exceptions` member (exceptions.json). A file with both members or with neither, and two files with the same member, are not of this layout. | For each element of `licenses`, its `licenseId` with `osi-approved` when its `isOsiApproved` is `true`, and `listed` when it is `false`. Any other `isOsiApproved`, such as the string `"true"`, is not of this layout. For each element of `exceptions`, its `licenseExceptionId` with `exception`. |
| `fsf-api` | One JSON file, licenses-full.json. | For each member of `licenses`, taken in code-point order of their names: when its `tags` contain both `libre` and `non-free`, an error; when they contain `libre`, the value is `libre`; when they contain `non-free`, it is `non-free`; otherwise the member adds nothing. Each string of the member's `identifiers.spdx` gets that value. A member without `tags` has no tags, and a member without `identifiers` or `identifiers.spdx` names no identifier; neither is an error. When present, `tags` and `identifiers.spdx` MUST be lists of strings and `identifiers` an object, in every member, including one that adds nothing; any other shape is not of this layout. |
| `fedora-license-data` | One gzipped tar archive. | For each regular file named `<dir>/data/<name>.toml` whose `license.expression` contains neither ` AND ` nor ` OR `, that expression with the file's statuses `license.status`, joined by `, `. The details follow the table. |
| `blue-oak-copyleft` | One JSON file, copyleft.json. | For each member `kind` of `families`, each family in it, and each element of the family's `versions`, the element's `id` with `kind`. |
| `blue-oak-list` | One JSON file, list.json. | For each element of `ratings` and each element of its `licenses`, the license's `id` with the rating's `name`. |
| `osadl-copyleft` | One JSON file, copyleft.json. | For each member of `copyleft`, its name with its value. |
| `scancode-licensedb` | One JSON file whose value is an array, index.json, and any number of JSON files whose values are objects, the per-license files `<key>.json` of the same LicenseDB, in any order. Two arrays, or no array, are not of this layout. | The entries come from index.json alone; the per-license files mark unknown identifiers, as described after the table. The elements of index.json are taken in this order: first those whose `is_deprecated` is false, then those whose `is_deprecated` is true, each group in code-point order of `license_key`. The order is total, since `license_key` is a record key. For each, the names `LicenseRef-scancode-` · `license_key`, `spdx_license_key`, and each of `other_spdx_license_keys`, skipping names that are null or empty, get the element's `category`. Here a key that already has an entry keeps it, so the first element in this order wins, and no conflict is an error. Every element MUST have `is_exception`, which decides exceptions below. |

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

A `scancode-licensedb` source also names the identifiers that ScanCode marks as unknown. Each per-license file is a
JSON object with a string `key` and, optionally, `is_unknown`, which MUST be `true` or `false` when present and is
false when absent; its other members are not read. An **unknown identifier** of a ruleset is an identifier whose key is
the key of `LicenseRef-scancode-` · `key` for a per-license file, of any `scancode-licensedb` source of the ruleset,
whose `is_unknown` is true. These are the names under which ScanCode writes those licenses in its SPDX expressions. The
per-license files add no entries, so they change no answer of a source; a source that pins none has no unknown
identifiers. The reference ruleset pins the per-license files of the 20 keys in ScanCode's category `Unstated License`,
the category of every key that ScanCode 33.0.0 marks as unknown, and seven of them are marked: `free-unknown`,
`license-file-reference`, `no-license`, `see-license`, `unknown`, `unknown-license-reference`, and `unknown-spdx`
(Appendix). So `LicenseRef-scancode-unknown-license-reference` is an unknown identifier of the reference ruleset, and
`LicenseRef-scancode-warranty-disclaimer`, whose per-license file does not mark it, is not.

The unknown identifiers of a ruleset serve only the typing of its defaults (section 5.3), which is a check of the
ruleset's validity, and so also tell `review` which open items no default can settle ([review.md](review.md)). What a
determination treats as unknown is what the evidence records, the identifiers that the providers marked (section 3.3),
because those are the identifiers that the providers could not identify in the texts they read. The two sets agree when
the evidence was scanned with the version of ScanCode whose data the ruleset pins; section 6.3 says what `determine`
does when the versions differ.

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
under an invalid ruleset. Section 1.3 says which checks need the source data and the order in which the checks run.

### 5.1 Form

The ruleset is strict JSON as section 7.3 reads it, and it conforms to `ruleset.schema.json`. Among other things, the
schema fixes the names of questions, answers, and classes to lowercase words, requires a treatment for each of the nine
roles and allows no other role, requires every prompt to contain `{subject}`, restricts the `combining` of an authority
to `first-applicable` and that of the providers to `all` or `first-applicable`, requires a nonempty list of providers
without repetition, forbids two identical steps in one `order`, and requires the subject of a default to be a license
string of the form given in section 3.4 or a text digest. Because the schema is checked before any source data is read,
a license subject such as `X with Y` gives exit status 1 even when the source data is missing.

### 5.2 References

Every name that a ruleset uses refers to something the ruleset defines.

1. Every step names a source of `R.sources`.
2. Every key of a step's map other than `*` is in the vocabulary of the step's source.
3. Every answer of a step's map is in `answers(q)` of the step's question `q`.
4. Every question named in an `ask_when` gate or in the conditions of a class rule is a question of `R.auth`, and every
   answer listed there is in that question's answers.
5. Every class that a class rule gives is in the ranking.
6. Every provider of `R.providers` is one that `scan` runs: `scancode-toolkit` or `licensee` (section 11.1). A ruleset
   that names any other provider would hear a witness that never testifies.

### 5.3 Defaults

This section requires each default to be unique, to give one of its question's answers, and to have a subject that
some walk asks about.

1. No two defaults have the same id.
2. No two defaults have the same subject and the same question.
3. Every default has a question of `R.auth` and an answer in that question's answers.
4. **Typing.** A default's subject is well typed when some walk of section 6.8 can ask about it, and a default whose
   subject is ill typed makes the ruleset invalid:

   | Subject type | Well typed when |
   | --- | --- |
   | `license X` | `X` is neither an exception identifier nor an unknown identifier (section 4.3). An exception identifier on its own is dropped before classification (section 6.6). An unknown identifier in a detection stands for its text (section 6.3), so it is a license subject only when a declared reading writes it (section 6.4), and the items it then raises are settled by a reading, not by a default. Any other plain license can occur on its own in the evidence. |
   | `pair X WITH Y` | `pair ∈ walks`, and neither `X` nor `Y` is an unknown identifier. Without a `pair` walk, no walk asks about the pair, and a pair with an unknown identifier is a text in a detection and, in a reading, a license subject that no default may answer, as for `license X`. |
   | `text t` | always |

   Typing looks only at walks and at the ruleset's source data. A well-typed default may still never take effect: its
   gate may always rule its question out, or its subject may never occur in any evidence. Such defaults are valid. For
   example, a default on `{"license": "LicenseRef-scancode-unknown-license-reference"}` makes the reference ruleset
   invalid, and an owner who wants to answer for the text behind such a reference writes a default on its digest,
   `{"text_sha256": t}`. A reading that writes that identifier makes it a license subject, and a later reading settles
   its items by naming the license or the text that it stands for.
5. **Names.** In a default whose `applies_to` is `{"license": s}`, every name in `s` is an identifier in the sense of
   section 3.2, so none equals `AND`, `OR`, or `WITH` regardless of case. A default on `{"license": "AND"}` or on
   `{"license": "Foo WITH or"}` makes the ruleset invalid, although the schema accepts both.
6. **Source names.** In a default whose `applies_to` is `{"license": s}`, every name in `s` that begins with
   `LicenseRef-` is a name of one of the ruleset's pinned sources: some source of `R` has an entry for it, compared by
   key (section 4.2). A default on a misspelled name would validate and never be consulted, and the sources are the
   ruleset's own record of which names exist, so a name that none of them lists makes the ruleset invalid. Under the
   reference ruleset, a default on `LicenseRef-scancode-warranty-disclaimer` passes this rule, since the `scancode`
   source has an entry for it, and a default on `LicenseRef-Example-1.0` fails it. An identifier without the prefix
   `LicenseRef-` is not checked by this rule.

### 5.4 Gates

This section forbids cycles among the gates. Let `q → g` mean that `g` is a question of `ask_when(q)`. The ruleset is
invalid if some question reaches itself by one or more `→` steps. Because of this rule, the states of section 6.9 are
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
2. the effective role of every declaring file (6.2);
3. the detections that the ruleset hears in every declaring file, and the unknown texts in them (6.3);
4. the licenses of every declaring file, after declared readings (6.4);
5. the counted files, from the declaring files and the role treatments, and the open items about files (6.5);
6. the subjects to classify (6.6);
7. for each subject, the answer to each question (6.7, 6.8), gated by `ask_when` (6.9), and its class (6.10);
8. the class of each expression (6.11), the concluded license (6.12), the open items (6.13), and the status (6.14).

Section 6.15 then says which new readings `review --add-reading` records, by comparing two determinations, and section
6.16 says which readings of earlier evidence `review --carry-readings` copies into the evidence of another snapshot.

Throughout, `E` is a valid evidence document, `R` a valid ruleset, and `Lₛ` the lookup function of source `s` of `R`.

### 6.1 Active readings

A reading is active when no reading supersedes it. Every reading's `supersedes` counts, including that of a reading
which is itself superseded or is a note:

```
active  =  { r ∈ E.readings | r.id ∉ s.supersedes for every s ∈ E.readings }
```

Only active readings take effect, through sections 6.2 and 6.4. A note reading has no role and no expression, so it
changes no role and no licenses even when it is active, but it can deactivate the readings it supersedes.

### 6.2 Effective roles

The effective role of a declaring file is `project`, replaced by the role of the most specific active role reading that
covers it. The evidence records no role of its own for a file. The ruleset takes no part in it, so the roles of one
project are specialized only by role readings in its evidence.

For a file `f`, the role reading that applies is, among the active role readings whose path covers the file, the one
with the longest path, then the latest date, then the latest position:

```
rr(f)  =  max_k({ r ∈ active | r is a role reading, covers(r.path, f.path) })  with  k(r) = (|r.path|, r.date, pos(r))
```

and `rr(f) = ⊥` when no active role reading covers the file.

Two distinct paths that cover one file differ in length, since one is a prefix of the other, so the length picks the
most specific path, and the date and the position only order readings of the same path. Declared readings are chosen
differently (section 6.4).

The effective role of the file, with where it came from, is

```
role(f), set(f)  =  rr(f).role, reading(rr(f).id)    if rr(f) ≠ ⊥
                    project, scan                     otherwise
```

`set(f)` is the **settlement** of the file's role: `scan` when no role reading covers the file, and the reading
otherwise. A file whose effective role has the treatment `undetermined`, whether it is `project` or a role reading gave
it, raises a role item (section 6.5), which only another role reading settles.

### 6.3 The detections heard, and unknown texts

The ruleset says which providers it hears, and in which order, as it says which sources answer a question. A provider
that ran but is not in `R.providers` is a witness that the ruleset does not hear: its detections stay in the evidence,
but they take no part in a determination, and `review` does not show them.

A provider **testifies** about a declaring file `f` when its answer is a sequence that holds an admitted or a contested
detection. The **detections heard** in `f` are

```
X(f)  =  ⋃ { ans(f, p) | p ∈ R.providers, ans(f, p) is a sequence }        if R.hearing = all
         ans(f, p*)  for the first p* of R.providers that testifies about f   if R.hearing = first-applicable
         ∅           if R.hearing = first-applicable and no provider of R.providers testifies about f
```

where a sequence is read as the set of its detections. Under `all`, the detections of every provider heard count.
Under `first-applicable`, the first provider in the order that testifies decides the file, and the providers after it
are not weighed. A provider whose answer is `fail` or `⊥`, or whose detections are all excluded, is passed over, as a
source without an entry is in an authority walk. Under the reference ruleset, `⟨scancode-toolkit, licensee⟩` with
`first-applicable`, licensee decides a file only when ScanCode could not read it or admitted and contested nothing in
it, as for a license text that ScanCode does not know and licensee's `dice` matcher recognizes.

The **admitted** and the **contested** detections of `f` are those of `X(f)` with that verdict:

```
A(f)  =  { x ∈ X(f) | v(x) = admitted }        C(f)  =  { x ∈ X(f) | v(x) = contested }
```

A declaring file is **read** when some provider of `R.providers` read it, that is, when `ans(f, p)` is a sequence for
some `p ∈ R.providers`, and it is **unread** otherwise. A provider that did not run is treated as one that could not
read the file, so under a ruleset that hears only licensee, evidence in which licensee did not run leaves every
declaring file unread.

When providers disagree about a file, as when ScanCode admits `BSD-3-Clause` and licensee reports `BSD-3-Clause-Clear`,
nothing in this section reconciles them: under `all` both licenses count, and under `first-applicable` the first
provider that testifies decides. `review` lists the disagreement, and it raises no open item.

**Unknown texts.** An unknown license in an admitted detection is not a license subject, because the provider could not
say which license it is. Its subject is the text the provider saw, named by a digest. A digest of several digests is
used where a statement spans several texts:

```
dig(⟨d₁, …, dₙ⟩)  =  d₁                                   if the dᵢ are all equal
                    sha256(utf8(join(LF, ds)))           otherwise
    where ds is ⟨d₁, …, dₙ⟩ with every later repetition of a digest removed
```

Here `join(LF, ds)` joins the lowercase hexadecimal digests with one line feed (U+000A) between each two and none at the
end, and `sha256` gives a lowercase hexadecimal digest, as in section 7.4. For an unknown license `ℓ` of an admitted
detection `x` of a file `f`, let `Mu` be the matches of `x` whose expressions contain an unknown identifier of `ℓ`,
sorted by `(src(m), lines(m))`, where `⊥` lines come before all others:

```
Mu         =  sort ⟨ m ∈ M(x) | ids(e(m)) ∩ ids(ℓ) ∩ Unk ≠ ∅ ⟩
text(x, ℓ) =  dig(⟨h(m) | m ∈ Mu⟩)    if Mu ≠ ⟨⟩
              h(x)                     otherwise
```

So the subject is the digest of the text that the match covers when one match carries the unknown identifier, as for
"see COPYING" in a `NOTICE`; it is one digest that stands for all of them when several matches do; and it is the
detection's own digest `h(x)` when no match does, which happens when ScanCode writes an unknown identifier only in the
expression of the detection, as for a reference to a file that it could not find. In a license file every match and the
detection have the digest of the whole file (section 10.4), so the subject of an unknown license there is the text of
the whole file, however ScanCode splits it, and a default on that digest keeps applying when a new version of ScanCode
matches the file differently.

The **tree** of an admitted detection replaces each unknown leaf by a text leaf and puts the result in normal form:

```
tree(f, x)  =  sub(parse(e(x)))
    where sub(lic(ℓ))             =  txt(text(x, ℓ))         if ℓ is unknown
                                     lic(ℓ)                  otherwise
          sub(op(o, ⟨n₁ … nₖ⟩))  =  combine(o, ⟨sub(n₁), …, sub(nₖ)⟩)
```

For example, ScanCode reads a license file that says "You may use this program under the GNU General Public License,
version 2, or under the Harbor terms that the author grants on request." as the admitted detection `GPL-2.0-only OR
LicenseRef-scancode-unknown-license-reference`. Its tree is `op(OR, ⟨lic(GPL-2.0-only), txt(t)⟩)`, where `t` is the
digest of the whole file, and it renders as `GPL-2.0-only OR LicenseRef-sha256-` · `t` (example 9.10).

Identifiers are compared with `Unk` as exact strings. Only the identifiers that the evidence marks are unknown: a
ruleset's unknown identifiers (section 4.3) type its defaults, and do not decide what is unknown here.

After an upgrade of ScanCode in the scan and not in the ruleset, or the reverse, the two sets can differ, so that an
identifier is a text in a determination and a license to `validate`. `determine` therefore writes a warning to standard
error when the evidence has a provider `scancode-toolkit` whose `version` differs from the `version` of a
`scancode-licensedb` source of the ruleset, such as ScanCode 33.0.1 in the evidence and 33.0.0 in the reference
ruleset. The warning changes neither the determination nor the exit status, and it is not written when the evidence has
no `scancode-toolkit` provider or the ruleset has no `scancode-licensedb` source.

### 6.4 Licenses after declared readings

The licenses of a declaring file are the trees of its admitted detections, or the tree of a declared reading's
expression where a declared reading applies to the file. The contested detections give no licenses: a contested
detection mixes a declaration with other statements, and only a reader can say what it declares.

```
Lic₀(f)  =  { tree(f, x) | x ∈ A(f) }
```

The order of detections and of matches has no effect, since `Lic₀(f)` is a set and `tree` sorts what it builds.

The declared readings of a file are the active ones that cite it and whose scope covers it:

```
DR(f)  =  { r ∈ active | r is a declared reading, f.path ∈ r.files, covers(r.scope, f.path) }
```

A declared reading restates what a file declares, so it is considered only for a file that has something to restate or
that the providers could not read: a file with an admitted or a contested detection, an unread file, and a license file
that is read and holds neither, which section 6.5 calls silent. When `DR(f) ≠ ∅` and one of these holds, the
**candidate** is the newest reading of `DR(f)`, by date and then by position:

```
dr(f)  =  max_k(DR(f))  with  k(r) = (r.date, pos(r))
    if DR(f) ≠ ∅ and (A(f) ∪ C(f) ≠ ∅, or f is unread, or κ(f) = license)
```

Otherwise there is no candidate. Unlike a role reading, a declared reading is chosen by date alone, with no regard to
how specific its scope is: a newer reading with scope `.` wins over an older one with scope `src`. A README whose
detections are all excluded, such as one that only says "see LICENSE", has no candidate, so a declared reading cannot
make it declare.

The candidate **applies**, so `applies(f)` holds exactly when `f` has a candidate. A reading is taken as written: every
declared reading of valid evidence has an expression in the grammar of section 3.2 (condition 5 of section 3.3) and a
reader who signs it, and nothing more is asked of it. Section 6 does not judge which names a reading writes, nor
whether it names what the providers found. The reading replaces everything that the file's detections hold, so it can
leave out a license that a provider detected: a reader of a README in which ScanCode joined the license that the README
states, `LGPL-2.1-or-later`, with a misreading, `LGPL-2.0-or-later`, in one contested detection records a reading with
the expression `LGPL-2.1-or-later`, and the file then has that license alone. A reading can also write a license that
no provider found, a deprecated SPDX identifier such as `GPL-3.0`, or a name that no source of the ruleset lists. Every
name that it writes is a license subject, classified like any other (section 6.7), so a name that no source answers
for raises an open item, as it would in a detection. That includes an identifier that a provider marks unknown, such
as `LicenseRef-scancode-unknown-license-reference`: in a reading it is a license and not a text, since only a
`LicenseRef-sha256-` name makes a text of a reading. No default may answer for such an identifier (section 5.3), so its
items are settled only by a declared reading of the file that names a license or a text in its place.

A reading that replaces what the providers found is visible rather than refused: `review` shows, for each declared
reading that applies, the detected licenses that it replaced ([review.md](review.md)). What `review --add-reading`
refuses is new readings that make a determined project undetermined or change nothing (section 6.15).

The tree of a reading's expression, `rtree(e)`, is `parse(e)` with every leaf `lic(LicenseRef-sha256-t)` replaced by
`txt(t)` and the result put in normal form, as `tree` does. A reading may thus name a text by its digest, which is how a
reader states the terms of a file that no provider identified, such as a license written for the project alone. The
evidence records the digest `f.text` of the whole text of every declaring file (section 10.4), and the reading's
expression `LicenseRef-sha256-t`, with `t` that digest, makes the file's text a subject, which a default on
`{"text_sha256": t}` then answers.

When the candidate applies, it replaces the licenses of the file:

```
Lic(f), decl(f)  =  { rd(f) }, dr(f).id     if applies(f)
                    Lic₀(f), ⊥              otherwise
    where rd(f) = rtree(dr(f).expression)
```

No older declared reading is ever tried in place of the candidate, and a declared reading has no effect on a file that
has no candidate.

### 6.5 Counted files and the open items about files

Only the declaring files whose roles the ruleset counts contribute licenses. A file is **counted** when the treatment of
its effective role is `count`; `Cnt` is the set of counted files. `U` is the set of declaring files whose effective role
has the treatment `undetermined`:

```
Cnt  =  { f ∈ E.files | R.treat(role(f)) = count }
U    =  { f ∈ E.files | R.treat(role(f)) = undetermined }
```

A counted file **contributes** when `Lic(f) ≠ ∅`. A license file is **silent** when it is read and the ruleset hears
neither an admitted nor a contested detection in it: `κ(f) = license`, `f` is read, and `A(f) ∪ C(f) = ∅`. A license
file is where a project states its terms, so a license file in which no provider found anything is a gap that a reader
must look at, and not a file that declares nothing.

Four kinds of open item arise here. Their fields are listed in section 6.13.

- For each counted file `f` that is unread and has `decl(f) = ⊥`, a **file item** asks for its license.
- For each counted file `f` that is silent and has `decl(f) = ⊥`, a **silent-file item** asks for its license.
- For each counted file `f` with `C(f) ≠ ∅` and `decl(f) = ⊥`, a **detection item** asks what its contested
  detections declare. One item covers all the contested detections of the file, since one declared reading of the file
  settles them all, and the item's key names the file, so no two detection items share a key.
- For each file `f ∈ U`, a file whose role's treatment is `undetermined`, a **role item** asks for its role.

These items have a fixed precedence. A file item and a silent-file item never arise for one file, since one needs the
file unread and the other read. A detection item never arises with a file item, since an unread file has no detections
heard, nor with a silent-file item, since a silent file has no contested detection. A file that has a detection item
still contributes the licenses of its admitted detections, so the determination lists them among its subjects while the
item keeps it undetermined. One applying declared reading of the file settles its file item, its silent-file item, and
its detection item, whichever it has. A role item is settled only by a role reading, and a file whose role is not
counted raises none of the other three.

A treatment applies to a role whatever the role's name suggests: a ruleset that counts `unclear` counts a file whose
role is `unclear` like any other, and a ruleset that gives `test` the treatment `undetermined` raises a role item for
every declaring file whose role is `test`. A declaring file that is not counted has no effect beyond its role item, if
its role's treatment is `undetermined`, and its entry under `roles` (section 7.1), even when it is unread, silent, or
contested.

### 6.6 Subjects

The subjects are the licenses and the texts found in the counted files, after the bare exceptions are dropped. A
provider may detect an exception on its own, outside a pair, as in `MIT AND Classpath-exception-2.0`. A leaf `lic(Y)` is
such a **bare exception** when `Y` is a plain identifier that is an exception identifier of the ruleset (section 4.3). A
pair is one license and is never dropped, whichever of its identifiers are exception identifiers, and a text leaf is
never dropped. `drop(n)` removes the bare exceptions from a tree, and is `⊥` when nothing else remains:

```
drop(lic(ℓ))              =  ⊥         if ℓ is a bare exception
                             lic(ℓ)    otherwise
drop(txt(t))              =  txt(t)
drop(op(o, ⟨n₁ … nₖ⟩))   =  combine(o, M)    if M ≠ ∅,  where M = { drop(nᵢ) | drop(nᵢ) ≠ ⊥ }
                             ⊥                otherwise

Lic′(f)  =  { drop(n) | n ∈ Lic(f), drop(n) ≠ ⊥ }
```

For example, `MIT AND Classpath-exception-2.0` and `MIT OR Classpath-exception-2.0` both become `MIT`, and a file whose
only detection is `Classpath-exception-2.0` has no licenses. Dropping comes after the declared readings of section
6.4, so a bare exception that a declared reading writes is dropped too. Each subject comes with the set of counted
paths it was found in:

```
paths(ℓ)  =  { f.path | f ∈ Cnt, ℓ ∈ leaves(n) for some n ∈ Lic′(f) }
paths(t)  =  { f.path | f ∈ Cnt, t ∈ texts(n) for some n ∈ Lic′(f) }

Subj_L  =  { ℓ | paths(ℓ) ≠ ∅ }        Subj_T  =  { t | paths(t) ≠ ∅ }
```

A pair whose base is an exception identifier, such as `Classpath-exception-2.0 WITH LLVM-exception`, is kept, and its
base walk (section 6.8) asks the sources about the exception identifier as about any license. Under the reference
ruleset, `spdx` gives it `exception`, which the `open-source` order does not map, and `scancode` gives it `Copyleft
Limited`, so it is open source and weak.

A subject's **kind** is `license` for an element of `Subj_L`, whether a plain license or a pair, and `text` for an
element of `Subj_T`. Its **name** is the license or the digest. Its **description**, which stands in for `{subject}`
in prompts, is the license itself for a license, and `the license text with SHA-256 t` for a text `t`.

### 6.7 One step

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

### 6.8 Walks and defaults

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

### 6.9 States and gates

Each question of each subject has a state. The state is a value `val(a)` when the question is answered with `a`,
`skip` when its gate rules the question out, and `open(B)` when it is open, where `B` is the set of keys of the open
items that would settle it (section 6.13 defines keys). A state is **decided** when it is `val(a)` or `skip`.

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
(section 6.13). The result does not depend on the order in which gates or questions
are evaluated.

### 6.10 The class of a subject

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

### 6.11 The class of an expression

Classes combine through the ranking, which is a total order from most to least restrictive. Let `ρ(k)` be the index of
class `k` in `rank`. The two algorithms pick the class of smallest or of greatest index:

```
pick(most-restrictive, K)   =  the k ∈ K with the least ρ(k)
pick(least-restrictive, K)  =  the k ∈ K with the greatest ρ(k)
```

Combination of states is **strict** by default: any open operand makes the result open, with the union of the
operands' open items, even where the other operands would decide the result.

```
comb(α, ⟨s₁, …, sₙ⟩)  =  open(⋃ { B | sᵢ = open(B) })          if some sᵢ is open
                         val(pick(α, { k | sᵢ = val(k) }))       otherwise
```

A choice between licenses under `least-restrictive` is the exception. The recipient of a license choice may take any
of its options, so a choice with one decided option is decided by the options that are decided, and it stays open only
when every option is open:

```
choose(⟨s₁, …, sₙ⟩)  =  val(pick(least-restrictive, { k | sᵢ = val(k) }))    if some sᵢ is decided
                        open(⋃ { B | sᵢ = open(B) })                         otherwise
```

The class of a tree follows its structure, with `AND` combined by the ruleset's `and` algorithm and `OR` by its `or`
algorithm:

```
cls(lic(ℓ))               =  cls(ℓ)
cls(txt(t))               =  cls(t)
cls(op(AND, ⟨n₁ … nₖ⟩))  =  comb(R.and, ⟨cls(n₁), …, cls(nₖ)⟩)
cls(op(OR,  ⟨n₁ … nₖ⟩))  =  choose(⟨cls(n₁), …, cls(nₖ)⟩)          if R.or = least-restrictive
                            comb(R.or, ⟨cls(n₁), …, cls(nₖ)⟩)       if R.or = most-restrictive
```

The choice rule is safe exactly for `least-restrictive`. An open option can only make the true class of the choice less
restrictive, never more, so the class that `choose` picks from the decided options is never less restrictive than the
truth. Under `most-restrictive`, an open option could make the choice more restrictive, so `OR` stays strict, and so
does `AND` under either algorithm. When the decided option is strict, as in `LicenseRef-scancode-commercial-license OR
LicenseRef-sha256-t`, the class may be stricter than the text `t` would make it. The determination is then determined,
the text blocks nothing, its open items are not listed, and a default on `t` or a reading can still make the class less
restrictive (section 8.5).

The rule cannot tell a choice from a split by component that a provider writes as a choice. When ScanCode reads a
statement that puts one part of a project under `GPL-2.0-or-later` and another under `ISC` as `GPL-2.0-or-later OR
ISC`, the choice rule picks the permissive option; a declared reading that states the split corrects it.

### 6.12 The concluded license

The concluded license is the `AND` of everything found in the counted files: their license trees, in which each text
`t` is the identifier `LicenseRef-sha256-t`. The evidence allows no provider's identifier of this form, so it never
collides with a detected license.

Every declaration is thus joined with `AND`, the most conservative reading of a project that declares in several
files. A project that offers a choice between two licenses in two files, such as `LICENSE-GPL` with `GPL-3.0-only` and
`LICENSE-MIT` with `MIT`, concludes `GPL-3.0-only AND MIT`, and under the reference ruleset its class is the stricter
of the two, `strong`. A reader who finds the choice stated, in the README for instance, records a declared reading
with the expression `GPL-3.0-only OR MIT` that cites both files; it applies to both (section 6.4), and the concluded
license becomes `GPL-3.0-only OR MIT`, which is `permissive`.

```
N     =  ⋃ { Lic′(f) | f ∈ Cnt }
expr  =  render(combine(AND, N))    if N ≠ ∅
```

A license stated in two files, or twice in one, appears once in `expr`, since `combine` removes duplicates. The
concluded class combines the classes of the trees with the `and` algorithm:

```
concl  =  comb(R.and, ⟨cls(n) | n ∈ N⟩)    if N ≠ ∅
```

When `N = ∅`, the project declares no license, and a **no-license item** says so. This happens when no file is
counted, as when the project has no declaring file, when no counted file contributes, as when every detection of a
README is excluded, or when every license in the counted files is a bare exception. For example, if the only counted
file is unread and has no declared reading, it raises both a file item (section 6.5) and the no-license item, and the
determination is undetermined (section 6.14). If the only counted file is a silent `LICENSE`, it raises both the
silent-file item and the no-license item. If instead the only counted file is readable and its only admitted detection
is `Classpath-exception-2.0`, it raises the no-license item alone.

The paths of the no-license item are those of every counted file, whether or not it has a detection. In the examples
above they are the path of the one counted file, and when no file is counted they are the empty set.

No default settles a no-license item. A reading settles it by leaving a counted file with a license or a text after
dropping. A declared reading of a counted file does it when the reading applies and its tree has a leaf that is not a
bare exception; it can apply exactly to a file that has a candidate, that is, an unread file, a file with an admitted or
a contested detection, or a silent license file (section 6.4). A role reading does it when it gives a role whose
treatment is `count` to a declaring file that has such a license or text. A declaring file whose role is not counted
and whose only licenses are bare exceptions needs both kinds of reading. In the first example above, a declared reading
with the expression `MIT` that cites the unread file applies, so it settles both the file item and the no-license item,
and a reading that cites the silent `LICENSE` settles the silent-file item and the no-license item the same way. In the
last, a declared reading that cites the file with the expression `MIT` applies, and the project concludes `MIT`.

When no declaring file has a candidate, as when every declaring file is a README whose detections are all excluded, no
declared reading applies and no role reading adds a license, so only a new scan settles the item: a scan of a snapshot
that declares a license, or one under a core config that makes the file that does declare it a declaring file (section
10.3).

### 6.13 Open items

An open item is a question that a reading or a default can answer. A role item is answered only by a role reading, a
no-license item only by a reading or by a new scan (section 6.12), and a question item or class item of a license that
names an unknown identifier only by a declared reading (sections 5.3 and 6.4). Its **key** is the triple (kind, subject,
topic), and it carries a set of paths and a question in words. These are the seven kinds of item:

| Item | Kind | Subject | Topic | Paths | Question |
| --- | --- | --- | --- | --- | --- |
| question item (6.9) | `license` or `text` | `name(x)` | `q` | `paths(x)` | `prompt(q)` with every `{subject}` replaced by the description of `x` |
| class item (6.10) | `license` or `text` | `name(x)` | `class` | `paths(x)` | `No class rule of the ruleset matches the answers for ` · description · `; which class does it have?` |
| detection item (6.5) | `detection` | `f.path` | `license` | `{f.path}` | `What does ` · `f.path` · ` declare in its contested statements, which read as ` · list · `?` |
| file item (6.5) | `file` | `f.path` | `license` | `{f.path}` | `What license does ` · `f.path` · ` carry, since no provider that the ruleset hears could read it?` |
| silent-file item (6.5) | `file` | `f.path` | `license` | `{f.path}` | `What license does ` · `f.path` · ` carry, since no provider that the ruleset hears found one in it?` |
| role item (6.5) | `role` | `f.path` | `role` | `{f.path}` | `What is the role of the code that ` · `f.path` · ` covers?` |
| no-license item (6.12) | `license` | `NONE` | `license` | `{ f.path \| f ∈ Cnt }` | `The project declares no license in the files that declare it; which license applies to it?` |

In the detection item, `list` is the set of the expressions `e(x)` of the contested detections `x ∈ C(f)`, sorted in
code-point order, without repetition, and joined by `, `. For example, a README whose one contested detection is
`Apache-2.0 AND LicenseRef-scancode-proprietary-license` raises the question `What does README.md declare in its
contested statements, which read as Apache-2.0 AND LicenseRef-scancode-proprietary-license?`. A file item and a
silent-file item share a key shape, but section 6.5 shows that they never arise for the same file.

The **blockers** are the keys of the items that the determination depends on:

```
Blockers  =  { keys of role items, file items, silent-file items, and detection items }
             ∪  B_concl  ∪  { key of the no-license item, if raised }
    where B_concl = B if concl = open(B), and ∅ otherwise
```

The determination lists exactly the items whose keys are in `Blockers`, so a question item or class item of a subject
is listed only when the concluded class depends on it. An asked question without an answer still appears in `answers`,
with a null answer, whether or not its item is listed. For example, under the reference ruleset, take a license that
`spdx` does not call `osi-approved` and that `fsf-api` calls `non-free`, and for which `scancode` has no entry. Its
`open-source` is `no`, so `kind` is asked and gets no answer, and `answers` lists `kind` with null values. The first
class rule, `non-open-source`, does not look at `kind`, so the class is decided, the `kind` item is not listed, and the
determination can be determined. Likewise, the items of a text that is an open option of a decided choice are not
listed (section 6.11).

This specification does not define a determination under a ruleset with an authority named `class` or `license`,
whose question items could share a key with a class item or a no-license item. A ruleset SHOULD NOT name an authority
so.

### 6.14 Status

The determination is **determined** when nothing it depends on is open, and **undetermined** otherwise:

```
status  =  determined      if Blockers = ∅
           undetermined    otherwise
```

When the status is determined, `N ≠ ∅` and `concl = val(k)`, and the concluded license is `(k, expr)`. When it is
undetermined, the concluded class and expression are both null. An undetermined determination is a result, not an
error.

### 6.15 Adding a reading

`review --add-reading` records new readings unless they make a determined project undetermined or change nothing in
the determination, under the ruleset that the command resolves (section 11.2). It takes one reading or a list of
readings `r₁, …, rₙ`, and judges a list as a whole: it appends the readings in order, each as a separate reading of the
evidence, and it records all of them or none. The test compares two determinations: `D = Det(E, R)`, of the evidence as
it is, and `D′ = Det(E′, R)`, of the evidence `E′` with every new reading appended. A single reading is a list of one.
The checks that make evidence valid and the checks of a reader's mistakes ([evidence.md](evidence.md#the-readings))
apply to each reading on its own, against the evidence with the readings before it in the list appended, so a reading
may supersede one that comes before it in the same list.

The **outcome** of a determination is everything it concludes, without the bookkeeping of which readings were applied:
the determination as section 7.1 writes it, less its `evidence` member and with the settlement of each path under
`roles` left out, so that each role keeps its treatment and the set of its paths; together with `Lic(f)`, the licenses
after declared readings (section 6.4), of every counted file `f`. So the outcome includes the subjects with their
paths, answers, and classes, the role of every declaring file, the open items with their kinds, subjects, topics,
paths, and questions, the status, the concluded license, and how each counted file combines its licenses. The command
refuses the new readings when either of these holds:

1. `D` is determined and `D′` is undetermined: the readings make a determined project undetermined.
2. At least one `rᵢ` is a role reading or a declared reading, and the outcomes of `D` and `D′` are equal: the readings
   change nothing in the determination.

It records the readings in every other case, and when it refuses them, it reports each condition that holds. For
example, in evidence whose only declaring file is `LICENSE` with the admitted detection `MIT`, which is determined
under the reference ruleset, a declared reading of `LICENSE` with the expression `LicenseRef-Harbor AND MIT` is
refused by the first condition, since no source answers whether `LicenseRef-Harbor` is open source. A declared reading
`MIT` is refused by the second, since it changes nothing, and a declared reading `GPL-2.0-only AND MIT` is recorded,
since it changes the concluded license. A reading that makes the class stricter is recorded like any other change,
because a reader may know of a license that the providers missed.

A list lets a reader take two steps that are refused one at a time. In evidence whose declaring files are `LICENSE`,
with the admitted detection `MIT`, and `LICENSE.pdf`, which no provider could read and which a role reading puts in the
role `docs`, the project is determined under the reference ruleset, since that role is ignored. A role reading that
gives `LICENSE.pdf` the role `vendored` is refused alone by the first condition, since an unread counted file leaves the
project undetermined, and a declared reading of `LICENSE.pdf` with the expression `Apache-2.0` is refused alone by the
second, since the file is not counted. The list of the two is recorded, since together they make the concluded license
`Apache-2.0 AND MIT`.

Every other change is recorded, also when it leaves the project undetermined. A reading that settles one open item and
raises another is recorded: a declared reading that names the text of a silent license file by its digest (section
6.4) settles the silent-file item and raises the question items of the text, which moves the question from the reader
to the ruleset's owner. In an undetermined project, a reading that replaces `MIT` with `Apache-2.0` in one file, or that
turns the `AND` of a file's licenses into an `OR`, is recorded because it changes the subjects or the licenses of a
counted file, even when the open items stay the same. A reading that only repeats what another reading already
settled, such as a role reading that gives a file the role it already has, changes only the bookkeeping and is
refused by the second condition.

A note reading changes no licenses and no roles, so the second condition does not apply to it, and a note that
supersedes no reading is always recorded. The first does apply: a note that supersedes the declared reading on which a
determination rests, and so makes the project undetermined again, is refused.

The test is a check of the command, like the checks of a reading's paths and supersessions ([evidence.md](evidence.md)),
and not a condition of validity. `determine` applies every reading of valid evidence as section 6.4 says, without
judging it again, including a reading that the command would refuse under another ruleset.

### 6.16 Carrying readings to another snapshot

`review --carry-readings` copies readings from earlier evidence of a project, the **record** `S`, into the evidence `E`
of another snapshot, usually a later commit, so that a reading made once applies to every later commit whose files say
the same. A reading carries when every file it cites says the same in `E` as in `S`, and the carried readings are then
judged together by section 6.15. The command does not compare the repositories or the commits of the two snapshots:
choosing the record is the caller's task.

A cited path `p` **says the same** in `E` as in `S` when both have a declaring file at `p`, `f_S` in `S` and `f_E` in
`E`, and the two files have the same text digest or the same nonempty set of detection digests:

```
dig(X, p)   =  { h(x) | x is a detection of a finding of X for the path p }
same(p)     =  f_S and f_E exist  and  ( f_S.text = f_E.text  or  dig(S, p) = dig(E, p) ≠ ∅ )
```

The set `dig(X, p)` holds the text digests of the detections of every provider and of every verdict, excluded ones
included, and no other property of a detection. The first comparison holds when the whole text is unchanged. The second
holds when the statements that the providers found are unchanged, so a reading of a README still carries when the
README changed only outside its license statements, and it stops carrying when a statement is added, removed, or
reworded. A file in which no provider found anything has only its text to compare. A license file, and every file that
licensee reports a license in, has a detection whose digest is that of the whole file (section 10.4), so for such a file
the second comparison holds only when the first does. A file that moved to another path does not say the same, even
with the same text.

The **closure** `cl(r)` of a reading `r` of `S` is `r` together with every reading of `S` that it supersedes, directly
or through the readings that it supersedes. An active reading `a` of `S` (section 6.1) **carries** when every path that
a reading of its closure cites says the same:

```
carries(a)  =  same(p)  for every r ∈ cl(a) and every p ∈ r.files
C           =  ⋃ { cl(a) | a ∈ active(S), carries(a) }
```

The carried readings `C` are copied into `E` as written, with their ids, dates, readers, statements, and
`supersedes`, in their order in `S`, and appended after the readings that `E` already has. No reading is added to say
where they came from: each keeps its reader, whose reference says where it was signed. A reading of `S` outside `C` is
not copied. A superseded reading is copied with an active reading that supersedes it, so that every `supersedes` of a
copied reading names a reading of `E`; and since the files that a superseded reading cites must say the same too, every
file that a copy cites is a file of `E`. Every kind of reading carries by this rule, since every kind cites files. A role reading's `path` and a declared
reading's `scope` are not compared: section 6.15 checks that each covers a file of `E`.

The command then judges `C` as one list by section 6.15, against the evidence `E`. It records all of `C` or none of it,
and it refuses `C` under the same conditions as a list of new readings, so a list of carried readings that changes
nothing in the determination of `E`, as after a change of the ruleset, is refused, and so is one that reuses the id of
a reading that `E` already has. When `C` is empty, nothing is appended and nothing is judged.

For each reading of `S`, the command reports whether it carried. For an active reading that did not, it reports each
cited path that does not say the same, with the reading of the closure that cites it and the condition that fails: the
path is not a declaring file of `S`, it is not a declaring file of `E`, or the file has neither the same text nor the
same nonempty set of detection digests. For a superseded reading, it reports an active reading whose closure holds it,
one that carried when there is one.

For example, a record `S` has the declaring files `LICENSE`, with the admitted detection `MIT`, and `README.md`, with
one contested detection whose digest is `d`, and the reading `r1`, a declared reading of `README.md` with the
expression `Apache-2.0`, signed by a person. In the evidence `E` of a later commit, the README has gained a line about
how to build the project, so its text digest differs, but its only detection still has the digest `d`. `README.md`
says the same, `r1` carries, and `E` is determined as `Apache-2.0 AND MIT` with `r1` copied unchanged. Had the later
commit reworded the license statement of the README, its detection would have another digest and `r1` would not carry,
reported as a `README.md` that has neither the same text nor the same detections; and had it renamed `README.md` to
`README.rst`, `r1` would not carry either, reported as a `README.md` that is not a declaring file of `E`.

Like section 6.15, this is a check of the command and not a condition of validity: `determine` applies the readings of
`E`, whether they were carried or added, without comparing them with any other evidence.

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
| `concluded` | `{class, expression}`, as in section 6.14 |
| `status` | `determined` or `undetermined` |
| `open_items` | one object for each item whose key is in `Blockers` |

A **subject result** for a subject `x` is an object with these members:

- `subject`: `{"kind": "license", "license": ℓ}` or `{"kind": "text", "text_sha256": t}`;
- `paths`: `paths(x)`;
- `class`: `k` when `cls(x) = val(k)`, and null otherwise;
- `answers`: an object with a member for each question `q` that is asked for `x` (section 6.9), whose value is an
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
is the settlement `set(f)`: `{"kind": "scan"}` or `{"kind": "reading", "reading"}` with the reading's id.

An **open item** is `{"kind", "subject", "topic", "paths", "question"}`, as in section 6.13.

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

Since the kinds sort as `detection`, `file`, `license`, `role`, `text`, the listed items come in that order of kind:
detection items first, then file and silent-file items, then question and class items of licenses together with the
no-license item, whose kind is `license`, then role items, and then the items of texts.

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
digits, not counting a minus sign. Integers may be negative wherever the schemas allow an integer, as in the `raw`
description of a match, whose integers the evidence schema does not bound. A number of a provider's description with a
fraction is written as a decimal string (section 3.3). A string whose escapes denote a lone surrogate is not a Unicode
string and has no canonical form, and the document MUST be rejected.

### 7.4 Digests

A determination identifies its two inputs by digests of their canonical forms. `sha256(b)` is the SHA-256 digest of
bytes `b`, in lowercase hexadecimal.

**The ruleset digest** is the digest of the ruleset's JSON value as read: `H(R) = sha256(canon(R))`. Every array of a
ruleset keeps its order, so reordering the elements of any array changes the digest, while reordering object members
or changing whitespace does not. Section 8.2 says which array orders also change the determination itself.

**The evidence digest** is the digest of the evidence with three of its arrays sorted: `H(E) = sha256(canon(E'))`, where
`E'` is `E` with `files` sorted by `path`, `findings` sorted by (`path`, `provider.name`), and `providers` sorted by
`name`, all in code-point order. Every other array, including `readings`, `detections`, `matches`, `errors`, `unknown`,
and the arrays inside a config's `content` or a match's `raw`, keeps its recorded order. The producer, the versions of
the providers, and the contents of the config records are part of `E`, so two versions of the producer that write the
same files and findings for a snapshot still write evidence with different digests, and so do two scans with different
core configs or with different rules of evidence.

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
digests inside `R`. Every selection in section 6 is either a first-applicable fold over a sequence of `R`, the
providers heard or the steps of an authority, or a `max` whose keys are unique (6.2, 6.4); every other construction is
over sets or over sequences that section 6.3 sorts; and section 7.2 fixes the order of every array. Section 7.3 fixes
the bytes. ∎

### 8.2 Independence from input order

The determination does not change when the members of any object in `E` or `R` are reordered, when the whitespace of
the input files changes, or when `files`, `findings`, or `providers` of `E` are reordered. Each of these leaves both the
semantics and the digests unchanged.

Some reorderings change only a digest. These arrays are sets as far as section 6 is concerned: the detections of a
finding, the matches of a detection, the `errors` of a file, the `files` a reading cites, a source's vocabulary, a
question's answers, the defaults, the list of answers within one condition of a gate or of a class rule, and, under
`all`, the providers heard. Reordering one changes `H(E)` or `H(R)`, so the determination differs in
`evidence.sha256` or `ruleset.sha256` alone.

Other reorderings change the semantics: the order of readings (a tie-break in 6.2 and 6.4), the providers heard under
`first-applicable`, the steps of an authority, the sequence of class rules itself, the ranking, and the walks.

The rules of evidence in a provider's configuration are in neither group. Their order decides which rule gives a
detection its verdict (section 10.5), so reordering them can change the verdicts that a new scan writes, but it changes
no determination of evidence already written, since section 6 reads the verdicts that the evidence records.

### 8.3 Reinterpretation

The evidence holds nothing derived from a ruleset: its schema has no member that names a ruleset, a source, a question,
or a class. So `E` can be determined under any number of rulesets `R₁, R₂, …` without scanning again, and the
determinations `Det(E, Rᵢ)` share their `evidence` member. Which files a declared reading applies to depends on the
providers that the ruleset hears, since a file has a candidate only when it has something to restate (section 6.4), but
every valid `E` has a determination under every valid `R` whose source data is available. Two rulesets can hear
different providers in the same evidence, as one that hears ScanCode alone and one that hears licensee alone. The core
config and the rules of evidence, in contrast, are applied by the scan, so taking other files as declaring files, or
judging detections by other rules, takes a new scan with another configuration. Example 9.2 determines one evidence
document under two rulesets that differ only in the order of one authority.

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

*Refinement.* If `σ` is last, then every decided state of a subject in `Det(E, R)`, the state of a question or the
class of a subject, is decided in `Det(E, R')` with the same value and the same record, and an open state may become
decided. A determined determination stays determined with the same concluded expression, and its concluded class stays
the same or becomes less restrictive.

*Argument.* The default `d` enters only as the final operand `D(q, σ)` of the or-else chains in which `σ` occurs, and
an or-else chain whose earlier operands give a value ignores its final operand. So every answer that was decided keeps
its value and record. A state that is decided under `R` rests only on decided gates, which keep their values, so it
stays decided. A class rule's failing conditions and holding conditions are decided states, so a decided class keeps
its value. The roles and licenses do not depend on defaults. A strict combination that is decided has only decided
operands, so it keeps its value. A choice that is decided stays decided, and a newly decided option can only add a
class to the set that `pick(least-restrictive, …)` chooses from, which keeps the choice or makes it less restrictive;
`most-restrictive` over the concluded trees then keeps the class or makes it less restrictive. ∎

The refinement does not hold in these cases:

- **A default on a subject that is not last** can change an answer that was decided. In example 9.5, adding a default
  on the pair changes the class of `GPL-2.0-or-later WITH Classpath-exception-2.0` from strong to weak.
- **The open items are not monotone.** Deciding a question can let a gated question be asked, which can raise a new
  question item, so the set of listed items can grow while the determination becomes more complete.
- **The concluded class is not fixed by a determined determination.** Under the choice rule, a default on a text that
  is an open option of a decided choice can make the class of the choice less restrictive, as example 9.10 shows.

Readings are not monotone either. A role reading or a declared reading can change any part of a determination, by
design: a reading corrects the evidence. `review --add-reading` refuses new readings that make a determined project
undetermined or change nothing in it (section 6.15), but that is a check of the command, made under one ruleset, and
section 6 applies every reading as written.

### 8.6 The concluded class is the class of the concluded expression

When the status is determined, `concl = cls(rtree(expr))`, where `rtree` reads each `LicenseRef-sha256-t` as the text
`t` (section 6.4).

*Argument.* Both `pick` algorithms are a minimum or a maximum in a total order, so they are associative, commutative,
and idempotent, and so are `comb` and `choose` on decided states. Flattening, deduplication, and sorting, which
`combine` performs, therefore leave the class unchanged, and the identifier `LicenseRef-sha256-t` stands for the text
`t`, whose class is `cls(t)`. ∎

### 8.7 Strictness and choice

An open class blocks a conjunction even where it could not change it. For example, under the reference ruleset
`CC-BY-NC-4.0 AND L`, for a license `L` whose class is open, is undetermined, although `CC-BY-NC-4.0` is
`non-open-source`, the most restrictive class, so that `most-restrictive` would give `non-open-source` whatever the
class of `L` turns out to be. A choice is different: under `least-restrictive`, `MIT OR L` is `permissive` whatever
the class of `L` turns out to be, and the determination does not wait for it. Every license found in a counted file
outside such a choice is classified before the determination is determined.

## 9. Worked examples

Each example below was computed by hand from the rules above and the source data pinned by the reference ruleset.
Each evidence document has a single declaring file, `LICENSE`, of kind `license`, with one ScanCode detection that the
rule of evidence S2 admits, except where the example says otherwise, and every file of the examples is a declaring file
in the `project` role. The reference ruleset hears ScanCode and then licensee, `first-applicable`, and where licensee
did not run its answer is `⊥` and changes nothing. Examples 9.2 and 9.5 also use two rulesets derived from the
reference ruleset. The ranks `ρ` of the reference ranking are `non-open-source` 0, `maximal` 1, `network` 2, `strong`
3, `weak` 4, and `permissive` 5. The appendix gives the reference ruleset in the notation of this document, with the
source values of every license used below.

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
The determination gives:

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

Here the evidence has two counted files: `LICENSE`, with an admitted ScanCode detection of `MIT`, and `README.md`, of
kind `readme`, which reads:

```
# Harbor

This library is licensed under the Harbor terms.
```

ScanCode reports one detection in `README.md`, `LicenseRef-scancode-unknown-license-reference`, with one match on line
3 from a rule that it flags as a license notice, and it marks the identifier as unknown. The match is declaring, so S3
admits the detection. Its identifier is unknown, so its leaf becomes a text (section 6.3): `Mu` is the one match, and
the subject is its digest `h(m)`, the digest of line 3 with its line feed,
`t = 49a0abdc61bcf92fee572cb35ad5dac138bb5c91028edd3fd26b246d8211c87d`. Had the rule been flagged only as a reference,
S4 would have excluded the detection, `README.md` would have contributed nothing, and the project would have concluded
`MIT` at once.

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
  "paths": ["README.md"],
  "question": "Is the license text with SHA-256 49a0abdc61bcf92fee572cb35ad5dac138bb5c91028edd3fd26b246d8211c87d an open-source license?",
  "subject": "49a0abdc61bcf92fee572cb35ad5dac138bb5c91028edd3fd26b246d8211c87d",
  "topic": "open-source"
}
```

A reader finds that the Harbor terms are the MIT license, which the project's `LICENSE` states, and adds a declared
reading with scope `.`, the expression `MIT`, and `README.md` among its files. The file has an admitted detection, so
the reading is its candidate, and it applies: it replaces the text with `MIT` (section 6.4). The only subject is now
`MIT`, found in `LICENSE` and `README.md`, and the determination is determined with the concluded license
`(permissive, MIT)`.

The reading replaces everything that the providers found in the file: had ScanCode also admitted `Apache-2.0` in
`README.md`, the reading would replace the text and `Apache-2.0` alike, and `review` would show that it replaced
`Apache-2.0` and `LicenseRef-sha256-` · `t`. The reading has no effect on a file it does not
cite, such as `LICENSE` here.

### 9.7 Dropped exceptions, an unread file, and a declared reading

This example shows how the declared readings of 6.4, the file items of 6.5, and the dropping of 6.6 work together. Only
ScanCode ran, and the evidence has three counted files, all of kind `license`:

- `LICENSE`, with the admitted detection `MIT AND ((Apache-2.0 AND EPL-1.0) OR Classpath-exception-2.0)`;
- `COPYING`, with the admitted detection `Classpath-exception-2.0` alone;
- `NOTICE`, which ScanCode could not read, so that the file has an error of ScanCode and no finding.

The reference ruleset hears ScanCode and then licensee. licensee did not run, so its answer is `⊥` for every file,
and `NOTICE`, which no provider heard could read, is unread.

**Nested dropping.** The tree of `LICENSE` is `op(AND, ⟨op(OR, ⟨op(AND, ⟨Apache-2.0, EPL-1.0⟩),
Classpath-exception-2.0⟩), MIT⟩)`, writing a leaf by its license. Dropping removes the bare exception from the inner
`OR`, which leaves one operand, so `combine(OR, …)` returns `Apache-2.0 AND EPL-1.0` itself. The outer `combine(AND,
…)` then flattens that operand into its own, so the file contributes the single tree `Apache-2.0 AND EPL-1.0 AND MIT`,
not `(Apache-2.0 AND EPL-1.0) AND MIT`.

**A reading of one file.** Without a reading, dropping removes the only license of `COPYING`, so it contributes no
subject. A reader records a declared reading `r1` with scope `.`, `COPYING` as its only file, and the expression
`GPL-2.0-only WITH Classpath-exception-2.0`. It is the candidate for `COPYING`, and it applies: the licenses of
`COPYING` become the pair, which dropping keeps, since a pair is one license (section 6.6). The pair is weak under the
reference ruleset, as example 9.4 shows. `NOTICE` is unread and no reading cites it, so it raises a file item. The
subjects are `Apache-2.0`, `EPL-1.0`, `GPL-2.0-only WITH Classpath-exception-2.0`, and `MIT`, and the determination is
undetermined with one open item:

```json
{
  "kind": "file",
  "paths": ["NOTICE"],
  "question": "What license does NOTICE carry, since no provider that the ruleset hears could read it?",
  "subject": "NOTICE",
  "topic": "license"
}
```

**A reading of both files.** The reader then reads `NOTICE`, finds the GPL 2.0 with the Classpath exception stated as
two separate texts in both files, and records a newer reading `r2` that supersedes `r1`, with the same scope, the files
`COPYING` and `NOTICE`, and the expression `GPL-2.0-only AND Classpath-exception-2.0`. It applies to both: the
licenses of each file become that tree, and the file item is no longer raised. Dropping comes after the reading and
removes the exception, so each file contributes `GPL-2.0-only`, whose class is strong. The concluded class is
`most-restrictive` over permissive, weak, strong, and permissive, and the determination is determined:

```json
"concluded": {"class": "strong", "expression": "Apache-2.0 AND EPL-1.0 AND GPL-2.0-only AND MIT"}
```

### 9.8 A contested README detection

Here the evidence has two counted files: `LICENSE`, with an admitted ScanCode detection of `Apache-2.0`, and
`README.md`, in which ScanCode reports two detections:

| Detection | Its expression | Its own matches | Verdict |
| --- | --- | --- | --- |
| `x₁`, lines 3–4 | `Apache-2.0` | a notice of `Apache-2.0` on line 3 and a reference to `Apache-2.0` on line 4 | S6, admitted |
| `x₂`, lines 10–12 | `Apache-2.0 AND LicenseRef-scancode-proprietary-license` | a notice of `Apache-2.0` on line 10, from the rule `apache-2.0_23.RULE`, and a reference to `LicenseRef-scancode-proprietary-license` on line 12, from the rule `proprietary-license_544.RULE`, which matched the words "Non Commercial" | S7, contested |

In `x₁`, the one non-declaring match names `Apache-2.0`, which the notice names too, so the detection repeats its own
license and S6 admits it. In `x₂`, the non-declaring match names a license that no declaring match names and that is
not unknown, and the expression names no unknown license, so none of S3 to S6 applies, and S7 contests it.

So `Lic(README.md) = {lic(Apache-2.0)}`, from `x₁`, and `C(README.md) = {x₂}`, which gives no license. The only subject
is `Apache-2.0`, found in `LICENSE` and `README.md`, and its class is permissive, but the contested detection raises a
detection item, and the determination is undetermined:

```json
{
  "kind": "detection",
  "paths": ["README.md"],
  "question": "What does README.md declare in its contested statements, which read as Apache-2.0 AND LicenseRef-scancode-proprietary-license?",
  "subject": "README.md",
  "topic": "license"
}
```

The reader reads the README and finds that "Non Commercial" names the edition of another product that the README
advertises, and that the README declares nothing beyond what `LICENSE` states. Either of two readings records that. A
declared reading of `README.md` with the expression `Apache-2.0` applies as written: it replaces both detections of the
file, so the file has the license `Apache-2.0` alone and raises no detection item, and `review` shows that the reading
replaced `LicenseRef-scancode-proprietary-license`. A role reading that gives
`README.md` the role `docs` sets the file aside instead: the reference ruleset ignores `docs`, so the file is no longer
counted and raises no detection item. Either way the determination is determined with the concluded license
`(permissive, Apache-2.0)`. Had the reader found that the README does restrict the project's use, the declared reading
`Apache-2.0 AND LicenseRef-scancode-proprietary-license` would have applied, and since ScanCode LicenseDB files that
license under `Commercial`, which the `open-source` order maps to `no`, the project would have concluded the class
`non-open-source`.

### 9.9 A silent license file

Here the evidence has one declaring file, `LICENSE`, which holds a reformatted copy of the MIT license that ScanCode
read and in which it found nothing: its finding has no detections. licensee did not run. `LICENSE` is read, since
ScanCode's answer is a sequence, and the ruleset hears no admitted and no contested detection in it, so it is silent.
It contributes nothing, so the project declares no license, and the determination is undetermined with two open items,
in this order:

```json
[
  {
    "kind": "file",
    "paths": ["LICENSE"],
    "question": "What license does LICENSE carry, since no provider that the ruleset hears found one in it?",
    "subject": "LICENSE",
    "topic": "license"
  },
  {
    "kind": "license",
    "paths": ["LICENSE"],
    "question": "The project declares no license in the files that declare it; which license applies to it?",
    "subject": "NONE",
    "topic": "license"
  }
]
```

A reader records a declared reading of `LICENSE` with the expression `MIT`. A silent license file has a candidate, so
the reading applies. It settles both items,
and the determination is determined with the concluded license `(permissive, MIT)`.

Had licensee run and reported `MIT` for `LICENSE` with its `dice` matcher, L1 would have admitted the detection.
ScanCode, first in the order, testifies about nothing in the file, so licensee, second, decides it under
`first-applicable`: `Lic(LICENSE) = {lic(MIT)}`, and the project concludes `(permissive, MIT)` with no reading at all.
Under a ruleset that hears ScanCode alone, the same evidence is silent again, as above.

### 9.10 A choice with an open option

Here the evidence has one declaring file, `LICENSE`, which reads:

```
You may use this program under the GNU General Public License, version 2,
or under the Harbor terms that the author grants on request.
```

ScanCode reports one detection, `GPL-2.0-only OR LicenseRef-scancode-unknown-license-reference`, with a match of
`GPL-2.0-only` on line 1 and a match of `LicenseRef-scancode-unknown-license-reference` on line 2, and S2 admits it. In
a license file every match has the digest of the whole file, so the subject of the unknown license is
`t = 1ab7cd8f5459789d61d24872cad37bac6f7a4c156383675e128599c8add08aa9`, and the tree of the detection is
`op(OR, ⟨lic(GPL-2.0-only), txt(t)⟩)`, in that order, since `GPL-2.0-only` comes before `LicenseRef-sha256-…`.

`GPL-2.0-only` is strong, as in 9.4's base walk, and the class of `t` is open, as in 9.6. The `or` algorithm of the
reference ruleset is `least-restrictive`, so the choice is decided by its decided option (section 6.11):
`choose(⟨val(strong), open(…)⟩) = val(strong)`. The text blocks nothing, so the determination is determined:

```json
"concluded": {"class": "strong", "expression": "GPL-2.0-only OR LicenseRef-sha256-1ab7cd8f5459789d61d24872cad37bac6f7a4c156383675e128599c8add08aa9"}
```

The determination still lists `t` among its `licenses`, with its `open-source` question unanswered and its class null,
and `review` lists it among the texts that match no published license, so that a reader or the ruleset's owner can
look at it. A ruleset with defaults that answer `open-source = yes` and `copyleft = none` for `t` makes the choice
`permissive`: the class of a determined determination can become less restrictive when a default is added, never more
(section 8.5). Had the file said `and` instead of `or`, ScanCode's expression would join the two with `AND`, the strict
combination would leave the class open, and the question item of `t` would keep the determination undetermined.

### 9.11 A resolved reference

Here the tree holds four declaring files:

| File | Kind | Text | ScanCode's detection | Verdict |
| --- | --- | --- | --- | --- |
| `LICENSE` | `license` | "For licencing details, see COPYING." | `Apache-2.0`, with an own match of `LicenseRef-scancode-unknown-license-reference` from a rule whose referenced file names are `COPYING`, and the matches of the Apache License 2.0 that ScanCode copied from `COPYING` | S2, admitted |
| `COPYING` | `license` | the Apache License 2.0 | `Apache-2.0`, with one text match | S2, admitted |
| `README.md` | `readme` | "This is Free Software. See LICENSE and COPYING for details." | one own match that ScanCode flags only as a clue, and the matches it copied from `LICENSE` and `COPYING` | S4, excluded |
| `package.json` | `manifest` | a manifest whose license field is empty | the license that ScanCode's handler filled in from `COPYING`, all of whose matches have the `from_file` `COPYING` | S1, excluded |

ScanCode found `COPYING` beside `LICENSE` and wrote the detection of `LICENSE` from the license it found there, so its
expression is `Apache-2.0` and holds no unknown identifier. The ruleset hears `Apache-2.0` in `LICENSE` and in
`COPYING`, and nothing in `README.md` or `package.json`, so the determination is determined:

```json
"concluded": {"class": "permissive", "expression": "Apache-2.0"}
```

and the one subject, `Apache-2.0`, has the paths `COPYING` and `LICENSE`. The license appears once in the concluded
expression, since `combine` removes duplicates.

In a tree without `COPYING`, ScanCode finds no file for the reference, so the detection of `LICENSE` is
`LicenseRef-scancode-unknown-license-reference`, with its own match alone, and S2 admits it. Its subject is the text of
the whole file, `400294bfb1dd093e4c0fcc03983023205ea44233fd1f19a93af6c8bb023b151b`, and its `open-source` question item
keeps the determination undetermined until a reader or a default settles it. The README still says only "see LICENSE
and COPYING", and S4 still excludes it.

## 10. Declaring files and what the scan records

This section specifies what `scan` decides and records. Under the **core config**, it decides from the paths of a tree
which files are **license files** and which are **declaring files**, the files in which the project declares its
license, and gives each declaring file its **kind** (sections 10.1 to 10.3). It asks each evidence provider about the
declaring files and records each answer as section 10.4 says, and it judges each detection by the provider's **rules of
evidence**, which the provider's own configuration holds (section 10.5). Section 11 says where each configuration file
is found. The ruleset takes no part in these decisions; it only decides, by the providers it hears and by the role
treatments of section 3.4, what the recorded evidence does to the determination.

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
`/` matches a path itself only when the path is a directory. The core config matches each path itself and decides about
the directories on the path one by one, as git does (section 10.2), so a pattern that matches a directory decides about
every file under it, just as a directory that a `.gitignore` file excludes takes every file in it along. For example,
`vendor/` matches the directory `src/vendor`, and so it decides about `src/vendor/zlib/inflate.c`, while `*.png`
matches the file `img/logo.png` itself.

Matching ignores case, as git does when its option `core.ignoreCase` is set: the path is lowercased with the `lower` of
section 4.2 before it is matched, so `license` matches `LICENSE`, `License`, and `license`. Projects spell the same
names in every case, such as `LICENSE`, `Copying.txt`, `Tests/`, and `ThirdParty/`, and a list that matched by case
would have to spell every name in each of them, or as `[Ll][Ii][Cc]…`.

A pattern is **valid** when it is nonempty, equals its own lowercase, does not start with `!` or `#`, does not end
with a space that is not escaped, and is a pattern of the `.gitignore` format at all, which `[z-a]`, a range that runs
backward, and `a\`, which ends in an escape with nothing to escape, are not. A pattern with a capital letter could
never match a lowercased path. The other excluded forms mean something else in a `.gitignore` file: a leading `#`
starts a comment, trailing spaces are dropped, and a leading `!` negates the pattern that follows it. A **negated
pattern** is `!` followed by a valid pattern. A pattern for a name that starts with `!` or `#` writes it as `\!` or
`\#`.

The core config answers yes-or-no questions, such as whether a file is a license file, as a `.gitignore` file answers
whether a file is ignored, so its lists take negated patterns, which answer no.

The reference implementation matches a pattern against a path with `pathspec.GitIgnoreSpec`, from releases 1.0 and
1.1 of the Python library [pathspec](https://pypi.org/project/pathspec/), and it has no matcher of its own. It does
not use the patterns that pathspec registers under the name `gitignore`, which are another class whose regular
expressions differ. An implementation MUST match a pattern as git's documentation of the `.gitignore` format says,
and where that documentation leaves a case open, as pathspec does. How the patterns of a list combine is specified in
section 10.2, and not left to a library.

### 10.2 License files and the core config

Which files are license files and which declare the project's license is decided by the **core config**,
`core.json`, the configuration of the tool's own core as opposed to that of its providers. A core config is a JSON
object, strict as section 7.3 reads it, that conforms to `core.schema.json`. It has these members, all required, and
no others:

| Member | Value |
| --- | --- |
| `schema_version` | `1`. |
| `license_files` | A **pattern list**: an ordered list of patterns and negated patterns (section 10.1), possibly empty, without repetition. It selects the license files. |
| `declaring_files` | A pattern list. It selects the files, other than license files, that declare the project's license as a whole, such as its README, which have the kind `readme`, and its negated patterns exclude files that list the licenses of bundled components (section 10.3). |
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

The **license-file test**, whether `license_files` selects a file, is used in three places:

1. A license file that belongs to the root of the tree, as defined below, is a declaring file of kind `license`
   (section 10.3).
2. A file that a declaring file refers to has the kind `license` when it is a license file, wherever it lies, and the
   kind `reference` otherwise (section 10.3).
3. The text digest of a match in a license file is the digest of the whole file (section 10.4).

The test does not decide which of the declaring files licensee examines or how its reports are resolved: licensee
chooses its files by its own rules, and `scan` resolves each report by licensee's layout, the root of the tree and its
`LICENSES` directory (section 10.4). Nor do ScanCode's `is_legal` flag and its key files, which rest on that flag, take
part in it. ScanCode sets the flag for every file whose name starts or ends with
one of its own words, so `license.go` has it, and its words are ScanCode's, change with ScanCode's version, and
appear in no config that the evidence records. A second test inside one provider would also mean that adding a name,
as in the example below, took both a core config and a provider's config. The reference core config includes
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
`d26fe7fed97c736fd69b179caad3ce9080501aed2603c070c4df71b574a20257`.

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
comes later.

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
license files. The file then declares the project's license, since it lies at the root.

### 10.3 Declaring files and their kinds

A **declaring file** is a file in which the project declares its license. The scan asks the providers about the
declaring files alone, and only they take part in a determination. A file is a declaring file when one of the rows
below makes it one, and its **kind** is that of the first row that does:

| Kind | The file | Its selecting pattern |
| --- | --- | --- |
| `license` | is a license file that belongs to the root of the tree (section 10.2), such as `LICENSE`, `COPYING.LESSER`, or `LICENSES/MIT.txt` | in `license_files` |
| `readme` | is selected by `declaring_files`, such as the root `README.md` | in `declaring_files` |
| `manifest` | is selected by `manifests`, such as the root `Cargo.toml` | in `manifests` |
| `reference` or `license` | is referred to by a declaring file, as described under **References** below: its kind is `license` when it is a license file, wherever it lies, and `reference` otherwise | in `license_files` for the kind `license`, and none for `reference` |

The kind says why a file declares, and the rules of evidence judge a file's detections by it (section 10.5). A file of
kind `license` holds a license text or notice by its name; a file of kind `readme` describes the project in prose, of
which only some sentences declare; a file of kind `manifest` declares in its license field; and a file of kind
`reference` declares only because another declaring file names it, and may be anything, even source code, as when a
README refers to `bsd.txt` and `bsd.txt` refers to the header `png.h`.

No file is a declaring file, by any row, when its own decisive pattern in `declaring_files` is negated, or when the
decisive pattern of a directory on its path is: a negated pattern there **excludes** the files whose names it matches,
and every file under a directory whose name it matches. So `!*third[-_.]party*` excludes `LICENSE-THIRD-PARTY`, every
file under `third-party-licenses/`, and `LICENSES/third_party/zlib.txt`, which would otherwise be a license file of the
root. A negated pattern that should exclude only directories ends with `/`, and one that should exclude only files is
not available, since a pattern without a trailing `/` matches both. The `pattern` that the evidence records for a file
is its selecting pattern in the list of its row (section 10.2), and a file of kind `license` that is a declaring file
only because others refer to it records both its pattern and the files that refer to it. A file that a list selects
is a declaring file whether or not a provider finds anything in it, so the evidence lists a README that names no
license. The scan records no role: every declaring file has the role `project` unless a role reading gives it another
(section 6.2).

**Manifests.** Of a manifest, the scan records the detections of the license that the manifest's own license field
states, as ScanCode's package handler for that manifest reads it, and licensee's report on the file. When the license
field is empty, ScanCode's handlers may fill a license in from other files beside the manifest, with matches whose
`from_file` is the other file; the scan records such a detection as ScanCode gives it, and the rule of evidence S1
excludes it, since none of its matches covers the manifest's own text (section 10.5). A manifest's license is one
declaration among the others, joined with them like any other (section 6.12), and it never overrides them. The scan
records nothing else of a manifest: ScanCode's detections in the rest of its text, such as a license comment at the
top of `setup.py`, are not recorded, since the license field is where a manifest declares.

**References.** A declaring file may refer to another file, as in "see the file COPYING". The scan follows every such
reference that ScanCode recognizes, from every detection that the evidence records for a declaring file, whatever
verdict the rules of evidence give the detection. Of a manifest, the evidence records only the detections of its license
field, so ScanCode's other detections of a manifest, such as its `other_license_detections` or those in the rest of its
text, are neither recorded nor followed. A declaring file `g` **refers to** a file
when a match that ScanCode found in `g` itself comes from a rule whose referenced file names include a name `n`, and the
file is the one that ScanCode's own lookup, `find_referenced_resource` in ScanCode's `licensedcode.detection`, finds for
`n` from `g`: the file at the path `n` relative to the directory that holds `g`, or, when there is none, the file at the
path `n` relative to the root, with case compared. The name is taken as written, with its `.` and `..` components
resolved, so `../LICENSE` in `doc/COPYING` names the root `LICENSE`, and a name that ends with `/` names no file. A file
found this way is a declaring file when it is a regular file of the tree, is not `g` itself, and is not excluded by
`declaring_files` as described above; a file that no other row makes a declaring file then records, in code-point order,
every declaring file that refers to it. The files found in this way are scanned in turn and may refer to others, so the
scan repeats until no new file is found. A reference matters whether or not its own detection is admitted: the README
sentence "See LICENSE and COPYING for details" is excluded as a mere mention, and it still makes `COPYING` a declaring
file if no other row does.

When ScanCode resolves a reference, it copies the matches of the file it found into the detection of the file that
refers to it, marks each copy with that file's path in its `from_file`, and writes the expression of the detection
from the license it found, as `Apache-2.0` for a `LICENSE` that says only "see COPYING" beside a `COPYING` that holds
the Apache License 2.0. The scan records the detection as ScanCode gives it, with its copied matches, and the rules of
evidence judge it by its own matches (section 10.5). When ScanCode finds no file for a reference, its detection keeps an
unknown identifier, such as `LicenseRef-scancode-unknown-license-reference`, and the determination treats it as an
unknown text (section 6.3).

A file of the tree is a file that the snapshot's tree holds as a blob. A file under a directory that the tree records
as a submodule or a nested repository is not one, and neither is a file that git ignores. ScanCode 33.0.0 recognizes no
reference in the `license-file` field of a `Cargo.toml`, so such a field refers to nothing.

**Symbolic links.** The lists select only regular files. A symbolic link is never a declaring file, and it does not
make the file it leads to one, so a root `README.md` that links to `doc/README.md` declares nothing.

**What is not a declaration.** Every other file of the tree, which the scan does not read. Among them are the license
files that belong to a directory, such as `vendor/zlib/LICENSE`, and the files and directories that the reference core
config excludes because their names say that they list bundled components, such as `LICENSE-THIRD-PARTY`,
`THIRD_PARTY_LICENSES.md`, `NOTICES.txt`, and every file under `third-party-licenses/`, `licenses-binary/`, or
`3rdparty/`. Names cannot tell everything apart. A mixed file, such as a `NOTICE`, a `LICENSE` with the notices of
bundled files appended, or a README with a table of components, holds both the project's license and bundled ones; it
stays a declaring file, and every license that the rules of evidence admit in it counts. A root `licenses/` directory
that holds bundled components' licenses cannot be told by its name from the [REUSE](https://reuse.software/spec/)
`LICENSES/` directory, which holds the project's own licenses, since patterns ignore case; both stay declaring, and
neither can a file such as `LICENSE.pyfpdf` be told from `LICENSE.txt`. A project for which this goes wrong adds a
negated pattern, such as `!license.pyfpdf`, to its own core config, or a reader records a role reading for the file.

**ScanCode's summary.** ScanCode concludes a declared license of its own, its `declared_license_expression`. The scan
records it, from the scan of the declaring files, as the `declared_expression` of ScanCode's entry in `providers`, and
no part of a determination reads it. ScanCode lets a manifest's license override the license files and joins a choice
between two licenses with `AND`, so its summary can name fewer licenses than the declaring files do.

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
file, as described above. Its `manifests` holds `/package.json`, `/bower.json`, `/composer.json`, `/cargo.toml`,
`/pyproject.toml`, `/setup.py`, `/setup.cfg`, `/pkg-info`, `/pom.xml`, `/*.gemspec`, `/*.podspec`, `/*.podspec.json`,
`/*.nuspec`, `/description`, `/meta.json`, `/meta.yml`, `/dist.ini`, `/opam`, `/*.opam`, `/haxelib.json`,
`/conanfile.py`, and `!*/`: the root manifests of package managers that ScanCode parses and that state a license of
their own. A manifest of any other name declares nothing, and lock files and lists of dependencies, such as
`package-lock.json` and `requirements.txt`, state no license of the project.

*Example.* wxWidgets' README says that the library is licensed under the wxWindows Library Licence, which ScanCode
matches only as a mention, so the rule of evidence S4 excludes it, and its licence texts lie in `docs/licence.txt` and
`docs/licendoc.txt`, which are license files but lie below the root. So the project declares no license. Its owner
inserts the patterns `/docs/licen[cs]e.txt` and `/docs/licendoc.txt` into `declaring_files` of a copy of the reference
core config, before its negated patterns, as in the example of section 10.2. The two files then declare, with the kind
`readme`, and ScanCode flags their matches as license texts, so S3 admits them, with no change to the code.

### 10.4 What the scan records

For each declaring file and each provider that ran, the scan records the provider's answer (section 3.3): an error
when the provider could not read the file, a finding with the provider's detections when it read the file, and nothing
when the provider did not examine it. Nothing else is recorded about a provider's output, and nothing in it is
rewritten except as this section says: paths become paths relative to the root of the tree, numbers with a fraction
become decimal strings, and each match and detection gets its text digest.

**Text digests.** The text of a file is its bytes decoded as UTF-8, or as Latin-1 when they are not valid UTF-8, with
every carriage return and line feed pair, and then every remaining carriage return, replaced by a line feed. Its lines
are numbered from 1 and end at each line feed, which belongs to the line it ends; a last line without a line feed ends
at the end of the text. This is how ScanCode numbers the lines of a text file. The digest of a piece of text is the
`sha256` of its UTF-8 encoding, in lowercase hexadecimal:

- `f.text`, the text digest of a declaring file, recorded as the file's `text_sha256`, is the digest of its whole
  text.
- `h(m)`, the text digest of a match, is the first of these that applies: the digest of the whole text of `src(m)`
  when `src(m)` is a license file; the digest of the text of the license field as ScanCode extracted it when the match
  is in the license field of a manifest; the digest of the whole text of `src(m)` when `lines(m)` is `⊥`; and
  otherwise the digest of the lines `m.start_line` to `m.end_line` of the text of `src(m)`, where lines beyond the end
  of the text contribute nothing. A match in a manifest's license field has no lines, so the order matters: such a
  match gets the digest of the field, not of the whole manifest. Because the digest of a match in a license file
  covers the whole file, a ruling on the text of a custom `LICENSE` stays valid when ScanCode splits that text into
  matches differently.
- `h(x)`, the text digest of a detection `x` of a file `f`, is `f.text` when `f` is a license file. Otherwise, when
  some own match of `x` has lines, it is the digest of the lines from the least `start_line` to the greatest `end_line`
  of those matches; when own matches exist but none has lines, it is `h(m)` of the first own match; and when `x` has no
  own match, it is `dig(⟨h(m) | m ∈ M(x)⟩)` of section 6.3. So a detection in a manifest's license field, whose own
  matches have no lines, has the digest of the field.

**ScanCode Toolkit.** The scan runs ScanCode with its license, classification, license-reference, summary, and package
scans, with the minimum score, the per-file timeout, and the per-file memory limit of `scancode.json` (section 11.1),
over the declaring files, and lets ScanCode's own post-scan step copy the matches of the files that references find. Of
a declaring file, it records ScanCode's license detections of the file's text, and, for a manifest, the license
detections of the package data that ScanCode reads from it, which section 10.3 restricts to the license field. It
records no license clues, which ScanCode reports apart from its detections. Each detection is recorded with:

| Member | Value |
| --- | --- |
| `expression` | the detection's `license_expression_spdx` |
| `text_sha256` | `h(x)` |
| `verdict`, `rule_of_evidence` | as section 10.5 gives them |
| `matches` | one object for each of the detection's matches, in ScanCode's order |

and each match with:

| Member | Value |
| --- | --- |
| `expression` | the match's `license_expression_spdx` |
| `from_file` | the match's `from_file`, as a path relative to the root of the tree |
| `start_line`, `end_line` | the match's lines, absent for a match in a manifest's license field |
| `text_sha256` | `h(m)` |
| `raw` | an object with ScanCode's `rule_identifier`, `score`, `matched_length`, `match_coverage`, and `rule_relevance` of the match, and the flags `is_license_text`, `is_license_notice`, `is_license_reference`, `is_license_tag`, `is_license_intro`, and `is_license_clue` and the list `referenced_filenames` of the match's rule, under ScanCode's own names |

When ScanCode does not describe a match's rule, the six flags are false and `referenced_filenames` is empty. The
provider's `unknown` lists, in code-point order, the identifiers of the recorded expressions whose licenses ScanCode
marks as unknown with its `is_unknown` flag, written as in the expressions; for ScanCode 33.0.0 these can be, for
example, `LicenseRef-scancode-unknown-license-reference` and `LicenseRef-scancode-free-unknown`.

Each file is scanned in a child process of its own, whose address space is limited to `memory_limit` bytes, and a
child that is still running `2 × timeout + 5` seconds after it started is killed, so that a file on which ScanCode's own
timeout fails to fire costs only that file. A file on which ScanCode fails, as when its text extraction raises an
exception on a malformed PDF, when it takes longer than the timeout, or when the process that scans it crashes, runs
out of memory, or is killed, gets an error with ScanCode's message, or with the scan's own message when the process
gave none, on one line and without a Python traceback, and no finding of ScanCode. ScanCode's post-scan steps, which
work on the whole codebase, run in one more child process under the same memory limit and deadline. An error of the
scan as a whole, as when ScanCode cannot load its license index or its post-scan steps exceed those limits, writes no
evidence. With ScanCode 33.0.0, a license file whose detections refer to the file itself can make the post-scan steps
grow without bound, so such a tree ends with this error.

ScanCode reads a backslash in a file's name as a directory separator. So it cannot scan a declaring file whose name
contains a backslash, such as `LICENSE-a\b`, and it cannot tell a declaring file apart from another file whose name,
read that way, is the declaring file's path, such as `LICENSES\MIT.txt` beside `LICENSES/MIT.txt`. In either case the
scan stops, writes no evidence, and exits with status 3, the status of an internal error ([cli.md](cli.md)).

**licensee.** licensee examines the files it chooses itself, among the declaring files at the root of the tree and in a
`LICENSES` directory there, and reports each by its name alone. The scan resolves a report to a file by looking the
name up at the root and under `LICENSES/`. When only one of the two is a declaring file, the report is about it. When
both are, the report is about the one whose text is the text that licensee reports it read. When both have that text,
the report is about both only if licensee reported the name twice; otherwise, and when neither has that text, the scan
cannot tell which file licensee read, so it records no answer of licensee for either. A report on a name that is not a
declaring file makes the scan fail. Each report is recorded as the answer about its file:

- A report whose license is `NOASSERTION`, `NONE`, or `OTHER`, compared without regard to case, as for a file that
  holds only a copyright notice, is the empty answer: licensee read the file and named no license.
- Any other report is one detection. Its `expression` is licensee's identifier as given, a deprecated one such as
  `GPL-3.0` included, since licensee has no table to translate it and SPDX gives no single replacement. It has one
  match, whose `expression` is the same identifier, whose `from_file` is the file's path, which has no lines, and whose
  `raw` is licensee's `matcher` object as given, with its `name` and `confidence`, or the empty object when licensee
  gives none. Both text digests are those of the whole file.

licensee marks no identifier as unknown, so its `unknown` is empty.

### 10.5 Rules of evidence

The rules of evidence decide which detections reach the court, as a court excludes inadmissible evidence before the
trial. They filter for relevance and reliability, and they belong to each provider, in its own configuration file,
because judging a provider's output away from the provider means translating it into a vocabulary of our own, which
loses what the provider meant. So they are written in the provider's own terms, with no intermediate vocabulary, and the
evidence records them with the provider's configuration. The scan applies them and records each verdict with the rule
that gave it. Section 6 reads only the verdicts, which are the same three values for every provider:

- An **admitted** detection is evidence that the determination weighs.
- An **excluded** detection is irrelevant or unreliable. It stays in the evidence, `review` shows it with its rule, and
  the determination does not weigh it.
- A **contested** detection cannot be admitted or excluded mechanically. It gives no license, and the determination
  raises a detection item for its file (section 6.5).

**The form of the rules.** A provider's configuration holds `rules_of_evidence`, a nonempty sequence of rules. Each rule
has an `id`, unique within the sequence, a `verdict`, which is `admitted`, `excluded`, or `contested`, a `reason`, a
nonempty string that says why such detections get that verdict, and zero or more **conditions**. A rule **applies** to
a detection when every one of its conditions holds, so a rule without conditions applies to every detection. The rules
are tried in order, and the first that applies gives the detection its verdict and its `rule_of_evidence`. When no rule
applies, the verdict is `contested`, and the detection records no rule.

Every provider has the condition `kinds`, a nonempty list without repetition of the four kinds of section 10.3, which
holds when the kind of the detection's file is in the list. The other conditions are each provider's own:

| Provider | Condition | Holds when |
| --- | --- | --- |
| ScanCode Toolkit | `"own_matches": "none"` | the detection has no own match (section 3.3) |
| ScanCode Toolkit | `"own_matches": "all-declaring"` | it has an own match, and every own match is declaring |
| ScanCode Toolkit | `"own_matches": "none-declaring"` | it has an own match, and no own match is declaring |
| ScanCode Toolkit | `"own_matches": "repeating"` | it has an own match, and every license that a non-declaring own match names is named by a declaring own match, or is unknown in the provider's `unknown` (section 3.2) |
| ScanCode Toolkit | `"unknown": true` | the detection's expression `e(x)` names a license that is unknown in the provider's `unknown` |
| ScanCode Toolkit | `"unknown": false` | it names none |
| licensee | `"matchers": [...]` | the `name` of licensee's matcher, in the `raw` of the detection's match, is in the list |

An own match is **declaring** when its `raw` has one of the flags of `declaring_flags` true, where `declaring_flags`,
a member of `scancode.json`, is a nonempty list without repetition of ScanCode's six flags. The licenses that a match
names are `leaves(parse(e(m)))`, and those that a detection's expression names are `leaves(parse(e(x)))`, compared
as exact strings, so a pair is one license and no expression is built: S6 below compares the licenses that matches
name one by one, and it never combines them. A `matchers` list is nonempty, without repetition, and holds licensee's
own names of its matchers, which are lowercase, such as `exact` and `dice`. No rule is fixed in the code: the scan
applies whatever rules the configuration states, in this form, and the evidence records them, so a reader of the
evidence finds every rule that gave a verdict in the configuration it holds.

**The reference rules for ScanCode.** Call the flags `is_license_text`, `is_license_notice`, and `is_license_tag` the
declaring flags. The reference rules are applied in this order:

| Rule | Condition | Verdict | Why |
| --- | --- | --- | --- |
| S1, own text | no own match | excluded | The statement belongs to the file it was copied from, which is judged on its own; this is how a manifest whose empty license field ScanCode filled from `COPYING` is set aside |
| S2, license files and manifests | kind `license` or `manifest` | admitted | Every statement in these files is a declaration |
| S3, README declaration | kind `readme` or `reference`, and every own match is declaring | admitted | A license text, notice, or tag declares |
| S4, README mention | kind `readme` or `reference`, and no own match is declaring | excluded | A mention or a pointer, such as "we don't support the proprietary PSD format" or "see LICENSE", does not declare |
| S5, README unknown text | kind `readme` or `reference`, and the expression names an unknown license | excluded | A text that ScanCode could not identify, as its reading of "see the LICENSE file", is neither a notice nor a license text; the verdict covers the whole detection, so a notice that ScanCode merged with such a text leaves with it |
| S6, README repetition | kind `readme` or `reference`, and every license that a non-declaring own match names is named by a declaring own match or is unknown | admitted | A notice that also mentions its own license adds nothing, as `X AND X` is `X` |
| S7, README mixture | kind `readme` or `reference` | contested | A notice merged with a mention of another license, such as a mention of `GPL-3.0-only` or of "non commercial" next to the notice, needs a reader |

S3 to S7 judge a file of kind `reference` like a README, because a file that is a declaring file only because another
names it may be source code, whose statements are not all declarations. A referenced file whose name is a license
file's has the kind `license` and is judged by S2 (section 10.3). S5 tests the detection's expression, not its
matches, because only an unknown license that the expression names becomes a text (section 6.3). So the unknown
licenses that S6 lets a non-declaring match name are those that ScanCode leaves out of the detection's expression, as it
may for an introduction such as "licensed as follows", which it reads as an unknown reference next to the notice it
introduces. S5 comes after S3, so a README detection whose own matches all declare is admitted even when its expression
names an unknown license, as a notice that ScanCode could not identify is (section 9.6), and the unknown license
becomes a text subject.

The rules of evidence decide only whether a detection is heard, and they never change what it says. An unknown
identifier in a provider's expression of an admitted detection becomes a text subject (section 6.3), whichever rule
admitted the detection. Without S5, S6 would admit a README detection such as fastjson's `Apache-2.0 AND
LicenseRef-scancode-unknown-license-reference`, a notice merged with ScanCode's reading of "see the LICENSE file", and
its unknown part would become a text whose license nobody has named, which leaves the project undetermined. S5 excludes
such a detection instead, so neither S6 nor S7 sees a detection whose expression names an unknown license. ScanCode's
minimum score, `license_score`, is where a rule on reliability would go, and its reference value is 0, which filters
nothing.

This is the reference `scancode.json`, whose digest is
`691a43c6cff4cc752b3da75ee7d04ad0eda8bfbe754225d7e9b422cb946dbb90`:

```json
{
  "schema_version": 1,
  "license_score": 0,
  "timeout": 600,
  "memory_limit": 4294967296,
  "declaring_flags": ["is_license_text", "is_license_notice", "is_license_tag"],
  "rules_of_evidence": [
    {"id": "S1", "own_matches": "none", "verdict": "excluded",
     "reason": "Every match of the detection was copied from another file, which is judged on its own"},
    {"id": "S2", "kinds": ["license", "manifest"], "verdict": "admitted",
     "reason": "Every statement in a license file or in a manifest's license field declares"},
    {"id": "S3", "kinds": ["readme", "reference"], "own_matches": "all-declaring", "verdict": "admitted",
     "reason": "A license text, a license notice, or a license tag declares"},
    {"id": "S4", "kinds": ["readme", "reference"], "own_matches": "none-declaring", "verdict": "excluded",
     "reason": "A mention of a license, or a pointer to another file, does not declare"},
    {"id": "S5", "kinds": ["readme", "reference"], "unknown": true, "verdict": "excluded",
     "reason": "A text that the provider could not identify, such as its reading of \"see the LICENSE file\", is neither a notice nor a license text, and the verdict covers the whole detection"},
    {"id": "S6", "kinds": ["readme", "reference"], "own_matches": "repeating", "verdict": "admitted",
     "reason": "A declaration that also mentions its own licenses adds nothing to them"},
    {"id": "S7", "kinds": ["readme", "reference"], "verdict": "contested",
     "reason": "A declaration merged with a mention of another license needs a reader"}
  ]
}
```

These are verdicts that ScanCode's real output receives under these rules:

| File and text | Own matches | Rule, verdict |
| --- | --- | --- |
| `LICENSE`: "For licencing details, see COPYING." | one reference match; the text matches copied from `COPYING` are not own | S2, admitted, as ScanCode's resolved `Apache-2.0` |
| `package.json` with an empty license field that ScanCode filled from `COPYING` | none | S1, excluded |
| README: "Licensed under the Apache License 2.0" | one notice | S3, admitted |
| README: "This is Free Software. See LICENSE and COPYING for details." | one clue; two copied text matches | S4, excluded; `LICENSE` and `COPYING` declare for themselves |
| README with a notice of `Apache-2.0` followed by "see the LICENSE file", which ScanCode merges into one detection, `Apache-2.0 AND LicenseRef-scancode-unknown-license-reference` | a notice of `Apache-2.0` and a reference to the unknown license | S5, excluded |
| README with a notice and a reference, both `Apache-2.0` | a notice and a reference | S6, admitted |
| README with a notice of `Apache-2.0` and the words "Non Commercial" two lines below, which ScanCode merges into one detection, `Apache-2.0 AND LicenseRef-scancode-proprietary-license` | a notice of `Apache-2.0` and a reference to `LicenseRef-scancode-proprietary-license` | S7, contested |

**The reference rules for licensee.** licensee reports at most one license per file, with the matcher that found it:

| Rule | Condition | Verdict |
| --- | --- | --- |
| L1 | the matcher is `exact` or `dice`, which match a license text, or a matcher of a package manifest: `cabal`, `cargo`, `cran`, `distzilla`, `gemspec`, `npmbower`, `nuget`, `pyproject`, or `spdx` | admitted |
| L2 | the matcher is `reference`, which finds the name of a license in a README | excluded |

licensee's `copyright` matcher, which answers for a file with only a copyright notice, gives no license, so the scan
records the empty answer for it (section 10.4) and no rule judges it. This is the reference `licensee.json`, whose
digest is `31e2f1a510567a89e48f023c40e6c53095f200f2484f317522e92ff85c3c8875`:

```json
{
  "schema_version": 1,
  "confidence": 70,
  "rules_of_evidence": [
    {"id": "L1", "matchers": ["exact", "dice", "cabal", "cargo", "cran", "distzilla", "gemspec", "npmbower", "nuget", "pyproject", "spdx"],
     "verdict": "admitted", "reason": "licensee matched a license text, or read the license field of a package manifest"},
    {"id": "L2", "matchers": ["reference"], "verdict": "excluded",
     "reason": "licensee found only the name of a license in a README, which mentions the license without declaring it"}
  ]
}
```

A configuration of either provider is **valid** when it conforms to its schema, the `id`s of its rules are unique, and
each list in it has no repetition.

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
| `scancode.json` | the provider ScanCode Toolkit, with its rules of evidence | `scan`, `validate` | the `config` of the provider `scancode-toolkit` in the evidence |
| `licensee.json` | the provider licensee, with its rules of evidence | `scan`, `validate` | the `config` of the provider `licensee` in the evidence |

The ruleset remains the only configuration that `determine` reads. The core config holds what the tool's own code
decides that changes the evidence, which is the license-file and declaring-file tests, and it is recorded with the
producer, the program that wrote the evidence. The provider files are separate from the core config and from each
other, because each provider is a replaceable component: another provider would bring a file of its own, with rules of
evidence in its own terms, and a provider's file is recorded with that provider. Options that do not change results,
such as `--processes`, the output file, and the cache directory, stay on the command line and are not recorded.

`scancode.json` holds the options of ScanCode Toolkit that change its results and its rules of evidence. It has exactly
these members, all required, so that the recorded file states every option and no default inside the tool can change
unseen:

| Member | Value |
| --- | --- |
| `schema_version` | `1` |
| `license_score` | an integer from 0 to 100, the minimum score of a license match that ScanCode reports, ScanCode's `--license-score` |
| `timeout` | a positive integer, the seconds that ScanCode may spend on one file before the scan records an error for the file, ScanCode's `--timeout` |
| `memory_limit` | a positive integer, the address space in bytes of the process that scans one file; a file whose scan needs more gets an error instead of findings |
| `declaring_flags` | a nonempty list, without repetition, of ScanCode's rule flags `is_license_text`, `is_license_notice`, `is_license_reference`, `is_license_tag`, `is_license_intro`, and `is_license_clue`, which make a match declaring (section 10.5) |
| `rules_of_evidence` | the rules of evidence of section 10.5 |

Section 10.5 gives the reference `scancode.json` and its digest. The scans that select what ScanCode reports, its
license, classification, license-reference, summary, and package scans, are not configurable, because the scan reads
their output.

`licensee.json` holds licensee's options and its rules of evidence, with exactly these members, all required:

| Member | Value |
| --- | --- |
| `schema_version` | `1` |
| `confidence` | an integer from 0 to 100, the least confidence at which licensee reports a match, licensee's `--confidence` |
| `rules_of_evidence` | the rules of evidence of section 10.5 |

Section 10.5 gives the reference `licensee.json` and its digest.

Each file is strict JSON as section 7.3 reads it and conforms to its schema in `src/license_classification/schemas/`:
`ruleset.schema.json`, `core.schema.json`, `scancode.schema.json`, and `licensee.schema.json`. The ruleset is valid as
section 5 says, the core config as section 10.2 says, and the provider files as section 10.5 says.

### 11.2 Where a configuration file is found

Each configuration file is resolved from these locations in order, and the first location at which the file exists,
after following symbolic links, is used. The last column is the name by which the `config` command (section 11.5)
shows the step that found a file:

| Step | Location | Shown as |
| --- | --- | --- |
| 1 | the path given by the command-line option: `--ruleset`, `--core`, `--scancode`, or `--licensee` | `option` |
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
is given none, all four files as resolved here. `scan` resolves and validates `core.json`, `scancode.json`, and
`licensee.json` before it runs any provider, including `licensee.json` when licensee is not on the `PATH`. `review`
resolves the ruleset whenever it lists items, so it always lists the open items of the determination under the resolved
ruleset; `review --add-reading` resolves the ruleset and reads its source data, to determine the evidence with and
without the new readings (section 6.15), and so does `review --carry-readings`, to judge the carried readings (section
6.16); neither reads another configuration file.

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
its `producer`, and the record of each provider's file as the provider's `config`; a provider that did not run is not
in `providers` and has no record. For example, with the members of `content` shortened:

```json
"providers": [
  {
    "config": {
      "content": {"confidence": 70, "rules_of_evidence": ["..."], "schema_version": 1},
      "sha256": "31e2f1a510567a89e48f023c40e6c53095f200f2484f317522e92ff85c3c8875"
    },
    "name": "licensee",
    "unknown": [],
    "version": "10.1.0"
  }
]
```

A record identifies a configuration by its content alone. It names neither the path of the file nor the step of
section 11.2 that found it, so the evidence depends on what the configuration says and not on where it was kept. A
scan in the image, which finds the reference configs under `/etc/xdg/license-classification/`, and a scan on a host,
which finds the same files inside the package, write byte-identical evidence, given the same snapshot and the same
versions of license-classification and of the providers.

The determination identifies the ruleset by its name, version, and digest (section 7.1), without its content, which
can be large and which the digest pins. So a determination depends only on the evidence and the ruleset (section 8.1).
Where a configuration file was found on a given machine is what the `config` command shows.

### 11.5 The `config` command

`license-classification config` prints where each configuration file and the source data are found, without reading
their contents. It takes the options `--ruleset`, `--core`, `--scancode`, and `--licensee`, and the global
`--cache-dir`, so that it shows what another command given the same options would use. It writes one line per
configuration file, in the order of section 11.1, and then one line per root of the source data, in the order in which
they are searched. In the image, with `/work` as the working directory:

```console
$ license-classification config --core=core.json
ruleset: /etc/xdg/license-classification/ruleset.json (system)
core: /work/core.json (option)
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
notation of this document. Its digest is `04ac7b419d85453d1f266a9b0c63d3c2609a32d5fa29722ff2a7921ce0d96aef`. Each map is
written as `value ↦ answer`.

**Providers.**

```
providers  ⟨ scancode-toolkit, licensee ⟩, first-applicable
```

ScanCode Toolkit decides a file whenever it admits or contests a detection in it, and licensee decides a file only when
ScanCode could not read it or found nothing it admitted or contested. licensee's answers on the other files stay in
the evidence for comparison, and `review` lists the files on which the two disagree.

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

The `scancode` source pins index.json of ScanCode LicenseDB at commit `20f5e051b8ae1dda5af52c5523d11281fdf7f259`,
`https://raw.githubusercontent.com/aboutcode-org/scancode-licensedb/20f5e051b8ae1dda5af52c5523d11281fdf7f259/docs/index.json`,
and, from the same directory, the per-license files of the 20 keys in the category `Unstated License`. The files and
their digests are:

| File | SHA-256 | `is_unknown` |
| --- | --- | --- |
| `index.json` | `516cf56395327358f15460f3af4a706c7019482d6b26a461a5fbeead1162e00d` | |
| `any-osi.json` | `d10cb806dec0f3a122acd13ca3e38cd861db4aadc94989e0c2c94aee978ec63a` | absent |
| `any-osi-perl-modules.json` | `25019c3c6e2252a43cdaed95f0c23ce8796d66dc994dcb2a34dac00127aa1286` | absent |
| `biosl-4.0.json` | `cb959d4fcf26a9c96cb063fce336da43a62cd26838271f9fec8bef039b4fa466` | absent |
| `etalab-2.0-fr.json` | `73086ab75fbcc22410e380046f4b52f543255a0c7989aadbd5bffbf05bc9b46d` | absent |
| `free-unknown.json` | `69cfdf9a0bd8715accef591e389b4aeed7e6ef4524d4c6384bdf2cb2cce7c69f` | true |
| `generic-exception.json` | `dc5e89b55d81137305e4afd5b4af285751329093373ee36316206034fdef3765` | absent |
| `generic-export-compliance.json` | `a9b7ef1757a6a9fd0ec2136b9c4c4283c7a0fc782544db18053a1107c3fb4bfa` | absent |
| `generic-tos.json` | `2860d7cf3638bb4a544c2a672ddf91c92920dd041bbd7465e9d0c0d7f9828559` | absent |
| `generic-trademark.json` | `9f65d276ac7d1d9c6811407498975c5246933b52e0b394297a7d6e3114a68338` | absent |
| `here-disclaimer.json` | `373551a970b76ab6ec8808320162ff6f13660dedeb856a90e91a9f68307c23bc` | absent |
| `license-file-reference.json` | `fb8d022684ccc4d09a38595e5a6db106f695b28f6dcc02e790762383ba7c63b3` | true |
| `no-license.json` | `1ab2d696eef2f4b8253d83a8afc197591b522d04b916a66f9ae912cfd5c532ec` | true |
| `pcre2-exception.json` | `aab36a0b5deca56b659787f52005475894a136663171bd4b7062d1d47493f2d4` | absent |
| `see-license.json` | `9994fda543a203900ab26f8d9977645ffc148b9db441143877e5e2300669e39b` | true |
| `trademark-notice.json` | `e3644ce907d6dde862e6c72420ebc1a92dfb19fab1e0b6d22e411c8cca5ceb43` | absent |
| `unknown.json` | `61bebc4848ead2ab72f018e683743e41752d990fbee342e69e5577b4e462a5cf` | true |
| `unknown-license-reference.json` | `9b17292d59cd75272f05dffb19cc58b00237c8dbbb6db0988a618004e44056c2` | true |
| `unknown-spdx.json` | `2adc979b0c179e0bd4c1c837f26e7d6432bfc134b935e1f5b3f1eebd1d33c9e2` | true |
| `unstated.json` | `059d1806508a18a5bcd132e0fa0756aa03b1aab1f2d8735c6f06be52f4e3b8c9` | absent |
| `warranty-disclaimer.json` | `cf6753f617707b779f594754c861c5ca1837229fcb6a673bd93e2f7ac57f9d75` | absent |

The files are listed in `files` in the order of this table. The unknown identifiers of the reference ruleset are
therefore `LicenseRef-scancode-free-unknown`, `LicenseRef-scancode-license-file-reference`,
`LicenseRef-scancode-no-license`, `LicenseRef-scancode-see-license`, `LicenseRef-scancode-unknown`,
`LicenseRef-scancode-unknown-license-reference`, and `LicenseRef-scancode-unknown-spdx` (section 4.3). The notices
`LicenseRef-scancode-warranty-disclaimer`, `LicenseRef-scancode-generic-export-compliance`, and the other unmarked keys
of the category are not unknown, so a ruleset may give them defaults.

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
