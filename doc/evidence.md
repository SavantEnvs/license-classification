# The license evidence

The license evidence, usually `license-evidence.json`, records what the evidence providers answered about the files in
which one snapshot declares its license, together with the readings that people recorded about it. A snapshot is the
source tree at one commit. The **evidence providers** are ScanCode Toolkit and, when it is installed, licensee. What
`scan` writes depends only on the snapshot, on the versions of the providers and their configs, and on the version of
license-classification that wrote it (the `producer`) and its core config, never on a ruleset, so a snapshot is scanned
once and its evidence is then reinterpreted under as many rulesets as needed. The evidence records each of those
configs, so nothing it depends on is left out of it. Its schema is
`src/license_classification/schemas/license-evidence.schema.json`.

The evidence keeps to the facts. It records the providers' answers as they gave them, and filters them only by each
provider's **rules of evidence**, which mark every detection as admitted, excluded, or contested and keep all of them
in the evidence ([Rules of evidence](#rules-of-evidence)). Everything that interprets the evidence beyond that is in
the ruleset, which `determine` applies.

`scan` writes the evidence. `review --add-reading` appends readings to it, and `review --carry-readings` appends
readings copied from earlier evidence of the project. Nothing else changes it, and every command
that reads it checks it against the schema and for consistency first. The evidence is written in canonical form, as
UTF-8 JSON with sorted keys, two-space indentation, no floating-point numbers, and a trailing newline, so its SHA-256
digest identifies it. Determinations cite that digest.

## The top level

| Field | Meaning |
| --- | --- |
| `schema_version` | The version of the evidence format, currently 1. |
| `snapshot` | The snapshot the evidence describes. |
| `producer` | The program that wrote the evidence, with its version and the core config it ran with. |
| `providers` | The evidence providers that ran, each with its name, its version, the config it ran with, and the identifiers it marked as unknown. |
| `files` | Every [declaring file](#the-declaring-files), with its kind and its digests. |
| `findings` | What each provider answered about each declaring file. |
| `readings` | What readers established, in the order they were recorded. |

## The snapshot

The snapshot names the `repository`, the `commit`, and the `tree`. The tree is the git tree object id of the tree
that was scanned. For a git checkout, it is the tree of the commit, and `scan` refuses a checkout whose files differ
from that commit in any way, including untracked and ignored files. `scan` also refuses a directory inside a git
working tree other than its top level; to scan such a directory, copy it out of the working tree and scan it as a plain
directory. For a plain directory, the tree is the id that `git write-tree` gives for the directory with a temporary
index. Two scans of the same content therefore record the same tree, whatever the commit is called.

```json
"snapshot": {
  "commit": "6d9f2443ab071f86e5d9b43025a40929ec41c46c",
  "repository": "https://github.com/DaveGamble/cJSON",
  "tree": "43196d72eeaf223f8494df8315f3d0dfba07dd6d"
}
```

## The producer and the providers

`producer` names the program that wrote the evidence: the code that ran the providers, recorded their answers, and
applied their rules of evidence. `scan` records itself as `license-classification` with the version of its package. A
change to the scan, such as a different reading of ScanCode's output, can change the evidence of a snapshot even when
the providers and the configs stay the same, so the producer's version shows which evidence was written before the
change and needs a new scan. `review --add-reading` and `review --carry-readings` add readings but leave the producer as
it is, because they do not change what the scan recorded.

The producer also carries its `config`, the core config that decided which files declare the project's license and of
which kind, described under [The configs](#the-configs).

```json
"producer": {
  "config": {
    "content": {
      "declaring_files": ["/readme", "/readme[-_.]?*", "!/readme/", "!/readme[-_.]?*/", "!*third[-_.]party*", "..."],
      "license_files": ["licen[cs]e", "...", "!*/", "licenses/", "...", "!*.c", "..."],
      "manifests": ["/package.json", "...", "!*/"],
      "schema_version": 1
    },
    "sha256": "d26fe7fed97c736fd69b179caad3ce9080501aed2603c070c4df71b574a20257"
  },
  "name": "license-classification",
  "version": "0.1.0"
}
```

The lists are shortened here; the evidence holds the whole file.

`providers` lists the evidence providers that ran over the snapshot, `scancode-toolkit` 33.0.0 and `licensee` 10.1.0,
and has at least one entry. A provider that is not listed did not run, so the absence of its findings says nothing
about the files. Every finding and file error names a listed provider, by name and version, or the evidence is
invalid. `scan` always runs ScanCode Toolkit, and it runs licensee only when licensee is on the `PATH`. Each entry
has:

| Field | Meaning |
| --- | --- |
| `name`, `version` | The provider and its version. |
| `config` | The config it ran with, which holds its rules of evidence ([The configs](#the-configs)). |
| `unknown` | The identifiers in its answers that the provider marks as unknown, in code-point order. ScanCode marks a license unknown when it saw a license statement but could not say which license it is, as `LicenseRef-scancode-unknown-license-reference` for "see the file COPYING" when there is no such file. licensee marks none, so its list is empty. |
| `declared_expression` | Only for ScanCode: the license that ScanCode itself concludes the declaring files declare, which no determination reads. ScanCode lets a manifest's license override the license files and joins a choice between two licenses with `AND`. |

## The configs

Each component of the scan reads its own config file, and the evidence keeps a copy of every one that the scan used, so
that a config taken from a default location is never invisible. The tool's own core reads `core.json`, which decides
which files declare the project's license and of which kind; ScanCode Toolkit reads `scancode.json`, with the minimum
score of a license match, the time and the memory it may spend on one file, and its rules of evidence; and licensee reads
`licensee.json`, with its confidence threshold and its rules of evidence. The provider configs are separate from each
other and from the core config, because each provider is a replaceable component that brings its own config, with
rules of evidence in its own terms. Options that do not change the result, such as `--processes`, are not recorded.
[specification.md](specification.md#11-configuration) lists every member of each file and the order in which the
locations are searched: the command-line option, then `~/.config/license-classification/`, then
`/etc/xdg/license-classification/`, then the reference configs inside the package.

Each config is recorded by its content, as a config record: the `sha256` digest of its canonical form and the
`content` itself. The record of the core config is the producer's `config`, and the record of a provider's config is
the provider's `config`. With the rules of evidence shortened:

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
  },
  {
    "config": {
      "content": {
        "declaring_flags": ["is_license_text", "is_license_notice", "is_license_tag"],
        "license_score": 0,
        "memory_limit": 4294967296,
        "rules_of_evidence": ["..."],
        "schema_version": 1,
        "timeout": 600
      },
      "sha256": "691a43c6cff4cc752b3da75ee7d04ad0eda8bfbe754225d7e9b422cb946dbb90"
    },
    "declared_expression": "MIT",
    "name": "scancode-toolkit",
    "unknown": [],
    "version": "33.0.0"
  }
]
```

A record names neither the path of the file nor where it was found, so the evidence depends on what the configs say
and not on where they are kept. A scan in the image, which finds the reference configs under
`/etc/xdg/license-classification/`, and a scan on a host, which finds them inside the package, write the same bytes.
A different config, such as another set of rules of evidence, gives different evidence. To see which file a command
reads on a given machine, run `license-classification config`.

### License files

A **license file** is a file whose name says that it holds a license, a copyright, or a notice, such as `LICENSE`,
`COPYING.LESSER`, `NOTICE`, or `LICENSES/MIT.txt`. The core config decides which names those are, with one list,
`license_files`, read as a `.gitignore` file is, without regard to case: the last pattern that matches a name wins, and
a pattern that starts with `!` makes the files it matches not license files. A directory that the list selects in this
way, such as `LICENSES`, is a **license directory**, and every file under it is a license file,
whatever its extension. The reference core config lists the license file names first; then `!*/`, so that a directory
such as `src/notice/` does not become a license directory just because its name matches; then `licenses/`,
`licences/`, `license/`, and `licence/`, the only names of license directories; and last exceptions such as `!*.c`
and `!*.py`, so that `license.py` is code and not a license file. ScanCode's own `is_legal` flag plays no part.

The order of the list is the policy, and whoever edits the file controls it: a pattern placed after a pattern that
starts with `!` overrides it, and one placed before it does not.

The test matters in three places: a license file that belongs to the root, such as `LICENSE` or `LICENSES/MIT.txt`,
declares the project's license ([The declaring files](#the-declaring-files)); a file that a declaring file refers to is
of the kind `license` when it is a license file; and the text digest of a match in a license file covers the whole file
([The findings](#the-findings)). The reference core config covers the English names and spellings that projects use,
including the words of ScanCode's `is_legal` flag such as `EULA` and `LEGAL`. A project with other names adds patterns
to a copy of it, with no change to the code. For example, a project that ships its copyright notice as
`DROITS-D-AUTEUR.txt` inserts the pattern `droits[-_.]d[-_.]auteur*` before the first pattern that starts with `!`, so
that `droits_d_auteur.py` stays code and no directory of that name becomes a license directory, gives the copy with
`--core`, and the evidence records the copy. The file then declares the project's license, since it lies at the root.
[specification.md](specification.md#102-license-files-and-the-core-config) gives the patterns of the reference core
config, what they match, and which directory each license file belongs to.

## The declaring files

The tool is committed to finding the license that a project declares. Whether the project's files keep to that
license, or whether code bundled into it carries other terms, is outside that scope. `scan` therefore asks the
providers only about the **declaring files**, the files in which the project declares its license, and a determination
concludes the license from them alone. Each declaring file has a **kind**, which says why it declares:

| Kind | The files | Example |
| --- | --- | --- |
| `license` | the license files that belong to the root of the tree: those at the root, and those in a license directory at the root, such as the `LICENSES/` directory of the [REUSE](https://reuse.software/spec/) layout | `LICENSE`, `COPYING.LESSER`, `LICENSES/MIT.txt` |
| `readme` | the files that the core config's `declaring_files` selects, by default the root's README files | `README.md` |
| `manifest` | the package manifests that its `manifests` selects, of which only the license field is read | `package.json`, `Cargo.toml` |
| `reference` | a file that another declaring file refers to by name, as in "see the file GNU_GPL-2.0", when ScanCode recognizes the reference; a referred file that is a license file has the kind `license` instead | `GNU_GPL-2.0` |

A file or directory that lists the licenses of the components a project bundles is not a declaration when its name
says so: the reference core config excludes, with negated patterns, files such as `LICENSE-THIRD-PARTY`,
`LICENSE-binary`, and `NOTICES.txt`, and every file under a directory such as `third-party-licenses/`,
`licenses-binary/`, or `3rdparty/`, even inside the root `LICENSES/` directory. A file that mixes the project's
license with bundled ones, such as a `NOTICE` or a README with a table of components, cannot be told apart by its name,
so it stays a declaring file. Nor can a root `licenses/` directory of bundled components be told from REUSE's
`LICENSES/`, which holds the project's own licenses, so both declare.
[specification.md](specification.md#103-declaring-files-and-their-kinds) gives the exact rules and the patterns of the
reference core config. A project whose declaration lies in a file of another name adds a pattern for it to a copy of
the core config, as for [license files](#license-files).

`scan` follows every reference that ScanCode recognizes in a declaring file, a manifest's license field included, to
the file that ScanCode's own lookup finds: a file of that name beside the referring file, or else at the root of the
tree. The file found is a declaring file when it is a regular file of the tree that the core config does not exclude,
and it may refer to further files in turn. When ScanCode finds the file, it also copies the file's matches into the
detection that refers to it, marks each copy with the file's path, and writes the detection's expression from the
license it found, so a `LICENSE` that says only "see COPYING" is recorded with the license of `COPYING`. When it finds
no file, the detection keeps ScanCode's unknown reference, and a determination treats it as an unknown text.

### How the scan asks the providers

`scan` runs ScanCode Toolkit inside its own process, through ScanCode's Python interface. It builds ScanCode's view of
the real tree, without copying it, scans the declaring files, scans each file that a declaring file refers to as soon
as it is found, and then lets ScanCode's own post-scan step copy the matches of the referred files and compute
ScanCode's summary over the files it scanned. Each file is scanned in a child process of its own, with the timeout and
the memory limit of `scancode.json`, so a file that makes ScanCode crash, hang, or exhaust its memory costs only that
file, which is recorded with an error. A child that is still running at twice the timeout plus 5 seconds is killed.
The post-scan step runs in a child process too, under the same memory limit and deadline, because ScanCode's
resolution of references can grow without bound: a `LICENSE` that refers to `LICENSE` many times doubles its matches
with each reference. When the post-scan step fails, runs out of memory, or is killed, the scan writes no evidence and
exits with status 2. ScanCode loads its license index once per scan.

ScanCode's package scan, which reads the manifests, needs a package-index cache that it can load. The cache that
ScanCode ships inside its installation fails to load, with `re.PatternError: bad escape \z`, and a user who does not
own the installation cannot rebuild it there. ScanCode builds a fresh one in the directory that
`SCANCODE_PACKAGE_INDEX_CACHE` names, so `scan` sets that variable, when it is unset, to
`license-classification/scancode-package-index` under the user's cache directory. The image sets it to a directory
that every user may write, where the cache is built when the image is built.

licensee runs over a copy of the declaring files that lie at the root of the tree and in its `LICENSES` directory, the
only places it examines, with `--filesystem`, so that it reads those files rather than the objects of a git repository.

## The files

`files` lists every declaring file, whether or not a provider found anything in it. A file here is always a regular
file of the tree, never a symbolic link. Each entry has these fields:

| Field | Meaning |
| --- | --- |
| `path` | The path relative to the root of the tree. |
| `sha256` | The SHA-256 digest of the file's bytes. |
| `text_sha256` | The SHA-256 digest of the file's text, with its line ends made line feeds ([The findings](#the-findings)). |
| `kind` | `license`, `readme`, `manifest`, or `reference` ([The declaring files](#the-declaring-files)). |
| `pattern` | For the kinds `license`, `readme`, and `manifest`, the pattern of the core config that selected the file. |
| `referenced_by` | Only for a file that is a declaring file because others refer to it: the declaring files that do, in code-point order. |
| `errors` | Present only when a provider could not read the file: each error names the provider and gives its message. |

```json
{
  "kind": "license",
  "path": "LICENSE",
  "pattern": "licen[cs]e",
  "sha256": "af7d839fb80752aa7faf8a512adc9ae09a46e4213099270ba6cb165360ab871a",
  "text_sha256": "af7d839fb80752aa7faf8a512adc9ae09a46e4213099270ba6cb165360ab871a"
}
```

```json
{
  "kind": "reference",
  "path": "GNU_GPL-2.0",
  "referenced_by": ["COPYING"],
  "sha256": "...",
  "text_sha256": "..."
}
```

A file that a provider could not read is still listed, with the provider's error. ScanCode fails on a single file
when, for example, its text extraction raises an exception on a malformed PDF, when the file takes longer than the
timeout, or when the process that scans it crashes. The error's message is the provider's, on one line and without a
Python traceback, because the traceback names the paths and the Python version of the installation, which would make
the evidence depend on where the scan ran:

```json
{
  "errors": [
    {
      "message": "ERROR: for scanner: licenses: ERROR: Unknown error: TypeError: 'NoneType' object is not iterable",
      "provider": {"name": "scancode-toolkit", "version": "33.0.0"}
    }
  ],
  "kind": "license",
  "path": "LICENSE.pdf",
  "pattern": "licen[cs]e[-_.]?*",
  "sha256": "db9ffdd05205b21068e0b00af8618ed52ef35a78e8096eee6452ed0451b3684b",
  "text_sha256": "..."
}
```

A provider that could not read a file has no finding for it. When no provider that the ruleset hears could read a
counted declaring file, the determination leaves its license open, with an open item of kind `file`, until a declared
reading states it, and `review` lists the file among the files no heard provider read. An error of the scan as a
whole, as when ScanCode cannot load its license index, writes no evidence and exits with status 2.

### licensee's reports

licensee reports a file by its name alone, without its directory, because it examines only the root of the tree and a
`LICENSES` directory there, so `scan` looks the name up at the root and under `LICENSES/`. When only one of the two is
a declaring file, the report is about it. When both are, the report is about the one whose text is the text that
licensee reports it read. When both have that text, the report is about both only if licensee reported the name twice;
otherwise, and when neither has that text, `scan` cannot tell which file licensee read, so it records no answer of
licensee for either and says so on standard error. Both files are still scanned by ScanCode under their own paths. A
report on a name that is not a declaring file, which means that licensee saw a different tree, makes `scan` fail with
exit status 2.

## Roles

A declaring file has a role, which is the part that the code it covers plays. A test helper under the GPL plays
another part than a vendored copy of a GPL library compiled into the program, and the role says which part a file
plays. The roles follow the reasons of the path excludes of the
[OSS Review Toolkit (ORT)](https://oss-review-toolkit.org/):

| Role | Meaning | ORT's path-exclude reason |
| --- | --- | --- |
| `project` | The project's own code. | |
| `vendored` | Third-party code compiled or linked into the program. | |
| `build` | Tools and scripts used only to build, generate, or package. | `BUILD_TOOL_OF` |
| `test` | Tests, test data, and fuzzing corpora. | `TEST_OF`, `TEST_TOOL_OF` |
| `docs` | Documentation. | `DOCUMENTATION_OF` |
| `example` | Examples. | `EXAMPLE_OF` |
| `optional` | Components the program does not need. | `OPTIONAL_COMPONENT_OF` |
| `assets` | Fonts, images, sounds, and other data files. | `DATA_FILE_OF` |
| `unclear` | Code whose role is not decided. | |

The evidence records no role for a file: every declaring file has the role `project` unless a role reading gives it
another. The ruleset decides what the role of a declaring file does to the determination, with one of three treatments:
`count`, whose licenses join the concluded license; `ignore`, which is recorded as not counted; and `undetermined`,
which leaves the determination undetermined, with an open item for the file, until a role reading gives it a role whose
treatment is `count` or `ignore`. The reference ruleset counts `project`, `vendored`, and `assets`, ignores `test`,
`build`, `docs`, `example`, and `optional`, and gives `unclear` the treatment `undetermined`. So every declaration
counts unless a reader records otherwise: a root license file that covers only the project's fonts is set aside with a
role reading that records it as `assets` or `docs`, because a declared reading can restate a file's licenses but never
remove one that the providers found.

## The findings

`findings` holds, for each declaring file and each provider that read it, the provider's answer: one finding per
provider and file. A finding has the `path`, the `provider` with its version, and a list of `detections`. An empty list
means that the provider read the file and found nothing, as when licensee reports `NOASSERTION` or finds only a
copyright notice. A file that a provider could not read has an error instead of a finding, and a file that a provider
did not examine, as licensee does not examine a file outside the root, has neither.

A **detection** is what a provider reports as one license statement. Each has:

| Field | Meaning |
| --- | --- |
| `expression` | The provider's own SPDX expression for the statement, as given: ScanCode's `license_expression_spdx`, or licensee's identifier. Names are kept verbatim, such as licensee's deprecated `GPL-3.0` or `LicenseRef-Liferay-DXP-EULA-2.0.0-2023-06`. |
| `matches` | The spans of text that make up the statement, at least one. |
| `text_sha256` | The digest of the statement's text: of the whole file for a license file, and otherwise of the lines from the first to the last of the matches that lie in the file itself. When none of those matches has lines, as in a manifest's license field, it is the `text_sha256` of the first of them, and when the detection has no match in the file itself, it is the digest that combines its matches' digests, which is their common digest when they all have the same one ([specification.md](specification.md#104-what-the-scan-records)). |
| `verdict` | `admitted`, `excluded`, or `contested`, as the provider's [rules of evidence](#rules-of-evidence) judge the detection. |
| `rule_of_evidence` | The `id` of the rule that gave the verdict, such as `S2`. It is absent when no rule applied, and the verdict is then `contested`. |

Each **match** has:

| Field | Meaning |
| --- | --- |
| `expression` | The match's own SPDX expression. |
| `from_file` | The path of the file whose text the match covers. It is the detection's own file, except for a match that ScanCode copied from a file that the detection refers to, or that its package handler took from a file beside a manifest. |
| `start_line`, `end_line` | The lines the match covers, absent when the provider gives none, as for licensee and for a manifest's license field. |
| `text_sha256` | The digest of the match's text, by the first case that applies: of the whole of `from_file` when it is a license file; of the license field, as ScanCode extracted it, when the match is in a manifest's license field; of the whole of `from_file` when the match has no lines; and otherwise of the lines it covers. |
| `raw` | The provider's own description of the match, verbatim. For ScanCode: the `rule_identifier`, the rule's flags `is_license_text`, `is_license_notice`, `is_license_reference`, `is_license_tag`, `is_license_intro`, and `is_license_clue`, its `referenced_filenames`, and the match's `score`, `matched_length`, `match_coverage`, and `rule_relevance`. For licensee: its `matcher`, with the matcher's `name` and `confidence`. |

The text of a file, for its digests, is its bytes decoded as UTF-8, or as Latin-1 when they are not valid UTF-8, with
every carriage return and line feed pair, and every other carriage return, made a line feed. A digest of the whole text
of a license file lets a ruleset's owner answer once for a custom `LICENSE`, and the answer keeps applying when a later
version of ScanCode splits its text into matches differently. A number with a fraction, such as ScanCode's score, is
written as a decimal string, since the canonical form has no floating-point numbers. ScanCode's license clues, which it
reports apart from its detections, are not recorded.

This `LICENSE` says only "For licencing details, see COPYING.", and `COPYING` holds the Apache License 2.0. ScanCode
found `COPYING`, copied its matches into the detection, and wrote the detection's expression from it, so the detection
is `Apache-2.0`. The first match is the file's own, and the second is the copy, marked with `from_file`; the digests of
`COPYING` and the raw description of the copy are shortened here:

```json
{
  "detections": [
    {
      "expression": "Apache-2.0",
      "matches": [
        {
          "end_line": 1,
          "expression": "LicenseRef-scancode-unknown-license-reference",
          "from_file": "LICENSE",
          "raw": {
            "is_license_clue": false,
            "is_license_intro": false,
            "is_license_notice": false,
            "is_license_reference": true,
            "is_license_tag": false,
            "is_license_text": false,
            "match_coverage": "100.0",
            "matched_length": 5,
            "referenced_filenames": ["COPYING"],
            "rule_identifier": "unknown-license-reference_20.RULE",
            "rule_relevance": 100,
            "score": "100.0"
          },
          "start_line": 1,
          "text_sha256": "400294bfb1dd093e4c0fcc03983023205ea44233fd1f19a93af6c8bb023b151b"
        },
        {
          "end_line": 202,
          "expression": "Apache-2.0",
          "from_file": "COPYING",
          "raw": {"...": "..."},
          "start_line": 2,
          "text_sha256": "..."
        }
      ],
      "rule_of_evidence": "S2",
      "text_sha256": "400294bfb1dd093e4c0fcc03983023205ea44233fd1f19a93af6c8bb023b151b",
      "verdict": "admitted"
    }
  ],
  "path": "LICENSE",
  "provider": {"name": "scancode-toolkit", "version": "33.0.0"}
}
```

In a tree without `COPYING`, ScanCode finds no file, so the detection is
`LicenseRef-scancode-unknown-license-reference`, with the first match alone, and ScanCode's entry in `providers` lists
that identifier under `unknown`. A determination then treats it as an unknown text, named by the digest of the whole
file.

licensee's detection of the same kind of file has one match, with no lines:

```json
{
  "detections": [
    {
      "expression": "MIT",
      "matches": [
        {
          "expression": "MIT",
          "from_file": "LICENSE",
          "raw": {"confidence": 100, "name": "exact"},
          "text_sha256": "af7d839fb80752aa7faf8a512adc9ae09a46e4213099270ba6cb165360ab871a"
        }
      ],
      "rule_of_evidence": "L1",
      "text_sha256": "af7d839fb80752aa7faf8a512adc9ae09a46e4213099270ba6cb165360ab871a",
      "verdict": "admitted"
    }
  ],
  "path": "LICENSE",
  "provider": {"name": "licensee", "version": "10.1.0"}
}
```

## Rules of evidence

The rules of evidence decide which detections a determination weighs, as a court excludes inadmissible evidence before
the trial. They filter for relevance and reliability, and they belong to each provider, in its own config, because
judging a provider's output away from the provider is hard and prone to misjudgment. They are written in the provider's
own terms, the evidence records them with the provider's config, and the scan applies them. A determination reads only
the verdicts, which are the same three for every provider:

- An **admitted** detection is evidence that the determination weighs.
- An **excluded** detection is irrelevant or unreliable. It stays in the evidence, and `review` shows it with its rule,
  but no determination weighs it.
- A **contested** detection can be neither admitted nor excluded mechanically. It gives no license, and the
  determination raises an open item for its file, which a reader settles.

A config's `rules_of_evidence` is an ordered list of rules, each with an `id`, a `verdict`, a `reason`, and conditions
on the detection. The first rule whose conditions all hold gives the verdict. The reference rules for ScanCode call a
match of the detection's own file **declaring** when ScanCode flags its rule as a license text, a license notice, or a
license tag, the `declaring_flags` of `scancode.json`, and they are applied in this order:

| Rule | When | Verdict |
| --- | --- | --- |
| S1 | none of the detection's matches lies in its own file, as when ScanCode filled an empty license field of a manifest from `COPYING` | excluded |
| S2 | the file is of the kind `license` or `manifest` | admitted |
| S3 | the file is of the kind `readme` or `reference`, and every match of the file is declaring | admitted |
| S4 | the file is of the kind `readme` or `reference`, and no match of the file is declaring, as in "see LICENSE" or "we don't support the proprietary PSD format" | excluded |
| S5 | the file is of the kind `readme` or `reference`, and the detection's expression names a license that ScanCode marks as unknown, as when it merges a notice with its reading of "see the LICENSE file" into `Apache-2.0 AND LicenseRef-scancode-unknown-license-reference` | excluded |
| S6 | the file is of the kind `readme` or `reference`, and every license that a match of the file mentions without declaring is also declared by another of its matches, or is unknown, as a notice that also names its own license | admitted |
| S7 | the file is of the kind `readme` or `reference` | contested |

The rules test the file's kind, not its name. A file whose name is a license file's but that `declaring_files` selects
below the root, such as `docs/licence.txt`, has the kind `readme` and is judged by S3 to S7.

So a README whose notice of the Apache License 2.0 ScanCode merged with the words "Non Commercial" two lines below, as
`Apache-2.0 AND LicenseRef-scancode-proprietary-license`, has a contested detection: a person has to read whether those
words restrict the project. The reference rules for licensee admit what its `exact` and `dice` matchers and its
package-manifest matchers report (L1) and exclude what its `reference` matcher finds, the name of a license in a README
(L2). [specification.md](specification.md#105-rules-of-evidence) gives the exact form of the rules and the reference
configs.

## The readings

`readings` holds what readers established from the files where the providers could not, in the order they were
recorded. Every reading has these fields:

| Field | Meaning |
| --- | --- |
| `id` | An identifier, unique within the evidence. |
| `kind` | `role`, `declared`, or `note`. |
| `statement` | What the project says about itself, in the reader's words. |
| `files` | The files of the evidence that the reading rests on, at least one. |
| `reader` | Who made the reading: `kind` is `person` or `agent`, and `id` identifies them. |
| `date` | The date of the reading, as `YYYY-MM-DD`. |
| `supersedes` | The ids of earlier readings that this one replaces. |

A role reading adds `path`, the file or directory it covers, which is never `.` for the whole snapshot, and `role`. A
declared reading adds `scope`, which is `.` for the whole snapshot or a path, and `expression`, the SPDX expression the
project declares for that scope. A note reading adds nothing.

A reading is never edited or removed. A newer reading replaces older ones by listing them under `supersedes`, and
the evidence is invalid if a reading supersedes an id that no reading has, itself, one that is not earlier, or one
with a later date. A reading that no other reading supersedes is active.

How readings take effect:

- For each declaring file, the active role reading with the most specific location covering it gives its role. Among
  equally specific ones, the reading with the latest `date` wins, and among those with the same date, the one recorded
  last. The role reading replaces the role `project` that the file has without one, and so decides whether the file
  counts. - An active declared reading is considered for each declaring file it cites that lies within its scope and
  that has something to restate: an admitted or a contested detection, no provider the ruleset hears that read it, or,
  for a file of the kind `license`, nothing that those providers admitted or contested. Among the readings considered
  for a file, the one with the latest `date`, or the last recorded among those with the same date, is the file's
  **candidate**, and no other is tried. The candidate **applies** as written: its expression replaces the licenses and
  unknown texts of the file, whatever names it writes and whatever the providers found. So a reading can restate,
  complete, or correct what the providers found, and say what a contested statement means. A file with nothing to
  restate, such as a README whose only detection was excluded, has no candidate, so a declared reading that cites it
  changes nothing there. A reading that cites several declaring files can state a choice that the files make together:
  cited on `LICENSE-GPL` and `LICENSE-MIT`, the expression `GPL-3.0-only OR MIT` replaces the `AND` that the two files
  would otherwise give.
- A declared reading may name a text as `LicenseRef-sha256-` followed by its digest, the `text_sha256` that the
  evidence records for a file, a detection, or a match. For example, it names the whole text of a license file in which
  no provider found anything because its terms were written for the project alone, or an unknown text that a provider
  reported in a README. The text is then a subject of the determination, which a default of the ruleset answers.
- A note reading has no effect on a determination.

A declared reading is taken as written because its reader signs it. Every name that it writes is classified like a
license that a provider reported: a deprecated SPDX identifier such as `GPL-3.0`, a `LicenseRef-` name that no source
lists, and an identifier that a provider marks unknown, such as `LicenseRef-scancode-unknown-license-reference`, which
in a reading is a license and not a text. A name that no source of the ruleset answers for leaves an open item, as it
would in a detection. No default may answer for an unknown identifier, so only another reading settles its items.
[specification.md](specification.md#64-licenses-after-declared-readings) gives the exact rule.

`review --add-reading` refuses a reading that would make the evidence invalid, and three more. The evidence is invalid
when a reading fails the schema, reuses an id, supersedes an id that no earlier reading with a date no later than its
own has, has an expression outside the SPDX grammar, or names an identifier that begins with `LicenseRef-sha256-` but
is not followed by exactly 64 lowercase hexadecimal digits. The three more are a reading that cites a file that the
evidence does not list, one that covers no file of the evidence, and one that supersedes a reading that is already
superseded. These are checks that `review` makes to catch a reader's mistake, and evidence that holds such a reading
is still valid.

`review --add-reading` also determines the evidence under the ruleset with and without the new readings, which it takes
one at a time or as a list judged as a whole. It refuses readings that make a determined project undetermined, and
readings, at least one of them a role or declared reading, that change nothing in the determination. Every other
reading is recorded: one that makes the concluded class stricter, since a reader may know of a license that the
providers missed, and one that settles an open item and raises another, such as a reading that names a license text by
its digest and leaves the question of its terms to the ruleset's owner. This too is a check of the
command and not a rule of the evidence: `determine` applies every reading as written.
[specification.md](specification.md#615-adding-a-reading) gives the exact rule. The walk-through in
[review.md](review.md) records readings against a fixture project.

A new scan writes evidence without readings. Readings rest on the files they cite, so `review --carry-readings` copies
the readings of earlier evidence of the project into the evidence of a new snapshot when every file they cite is
there at the same path and says the same: it has the same text, or the providers detected statements with the same
digests in it. Each reading is copied as written, with the readings it supersedes, and the copies are judged together
as `review --add-reading` judges a list. A reading whose files changed is recorded again against the new evidence.
[specification.md](specification.md#616-carrying-readings-to-another-snapshot) gives the exact rule.
