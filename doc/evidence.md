# The license evidence

The license evidence, usually `license-evidence.json`, records what was found in one snapshot that bears on its license,
together with the readings that people recorded about it. A snapshot is the source tree at one commit. What `scan`
writes depends only on the snapshot, on the versions of the scanning tools and their configs, on the roles file, and on
the version of license-classification that wrote it (the `producer`) and its core config, never on a ruleset, so a
snapshot is scanned once and its evidence is then reinterpreted under as many rulesets as needed. The evidence records
each of those configs, so nothing it depends on is left out of it. Its schema is
`src/license_classification/schemas/license-evidence.schema.json`.

`scan` writes the evidence. `review --add-reading` appends readings to it. Nothing else changes it, and every command
that reads it checks it against the schema and for consistency first. The evidence is written in canonical form, as
UTF-8 JSON with sorted keys, two-space indentation, no floating-point numbers, and a trailing newline, so its SHA-256
digest identifies it. Determinations cite that digest.

## The top level

| Field | Meaning |
| --- | --- |
| `schema_version` | The version of the evidence format, currently 1. |
| `snapshot` | The snapshot the evidence describes. |
| `producer` | The program that wrote the evidence, with its version and the core config it ran with. |
| `tools` | The scanning tools that ran, each with its name, its version, and the config it ran with. |
| `roles_file` | The roles file whose rules gave the files their roles. |
| `files` | Every license-relevant file, with its digest and role. |
| `findings` | The output of each tool for each file. |
| `readings` | What readers established, in the order they were recorded. |

## The snapshot

The snapshot names the `repository`, the `commit`, and the `tree`. The tree is the git tree object id of the tree
that was scanned. For a git checkout, it is the tree of the commit, and `scan` refuses a checkout whose files differ
from that commit in any way, including untracked and ignored files. For a plain directory, it is the id that
`git write-tree` gives for the directory with a temporary index. Two scans of the same content therefore record the
same tree, whatever the commit is called.

```json
"snapshot": {
  "commit": "6d9f2443ab071f86e5d9b43025a40929ec41c46c",
  "repository": "https://github.com/DaveGamble/cJSON",
  "tree": "43196d72eeaf223f8494df8315f3d0dfba07dd6d"
}
```

## The producer and the tools

`producer` names the program that wrote the evidence: the code that ran the scanning tools, read their output, and chose
the files and the findings and applied the roles file. `scan` records itself as `license-classification` with the
version of its package. A change to the scanner, such as a different reading of ScanCode's output, can change the
evidence of a snapshot even when the tools and the configs stay the same, so the producer's version shows which evidence
was written before the change and needs a new scan. `review --add-reading` adds readings but leaves the producer as it
is, because it does not change what the scan recorded.

The producer also carries its `config`, the core config that decided which files are license files, described under
[The configs](#the-configs).

```json
"producer": {
  "config": {
    "content": {"license_files": ["licen[cs]e", "...", "!*/", "licenses/", "...", "!*.c", "..."], "schema_version": 1},
    "sha256": "861b92cf01d2c47b881af187493a4b7ccc5b00115a14af9f2e8b48579c300ebf"
  },
  "name": "license-classification",
  "version": "0.1.0"
}
```

The list is shortened here; the evidence holds the whole file.

`tools` lists the scanning tools that ran over the snapshot, such as `scancode-toolkit` 33.0.0 and `licensee` 10.1.0,
each with the `config` it ran with, and has at least one entry. A tool that is not listed did not run, so the absence of
its findings says nothing about the files. Every finding and file error names a listed tool, by name and version, or the
evidence is invalid. The producer is not a scanning tool: it is never listed in `tools`, and no finding or error names
it. `scan` always runs ScanCode Toolkit, and it runs licensee only when licensee is on the `PATH`.

## The configs

Each component of the scan reads its own config file, and the evidence keeps a copy of every one that the scan used,
so that a config taken from a default location is never invisible. The tool's own core reads `core.json`, which
decides which files are license files; ScanCode Toolkit reads `scancode.json`, with the minimum score of a license
match and the time it may spend on one file; licensee reads `licensee.json`, with its confidence threshold; and the
role assignment reads `roles.json`, described under [Roles](#roles). The scanner configs are separate from each other,
from the core config, and from the roles file, because each scanner is a replaceable component that brings its own
config. Options that do not change the result, such as `--processes`, are not recorded.
[specification.md](specification.md#11-configuration) lists every member of each file and the order in which the
locations are searched: the command-line option, then `~/.config/license-classification/`, then
`/etc/xdg/license-classification/`, then the reference configs inside the package.

Each config is recorded by its content, as a config record: the `sha256` digest of its canonical form and the
`content` itself. The record of the core config is the producer's `config`, the record of a tool's config is the
tool's `config`, and the record of the roles file is `roles_file`:

```json
"tools": [
  {
    "config": {
      "content": {"confidence": 70, "schema_version": 1},
      "sha256": "3243a3cc235ccb93956e6d432c985add3d2a4d38395a7bbb931165d15091ef09"
    },
    "name": "licensee",
    "version": "10.1.0"
  },
  {
    "config": {
      "content": {"license_score": 0, "schema_version": 1, "timeout": 600},
      "sha256": "75fec6a639ddbe580d614e404895a2cf3c4f14f8784ec5f162d36daa54a4831a"
    },
    "name": "scancode-toolkit",
    "version": "33.0.0"
  }
]
```

A record names neither the path of the file nor where it was found, so the evidence depends on what the configs say
and not on where they are kept. A scan in the image, which finds the reference configs under
`/etc/xdg/license-classification/`, and a scan on a host, which finds them inside the package, write the same bytes.
A different config, such as another roles file, gives different evidence. To see which file a command reads on a
given machine, run `license-classification config`.

### License files

A **license file** is a file whose name says that it holds a license, a copyright, or a notice, such as `LICENSE`,
`COPYING.LESSER`, `NOTICE`, or `LICENSES/MIT.txt`. The core config decides which names those are, with one list,
`license_files`, read as a `.gitignore` file is, without regard to case: the last pattern that matches a name wins, and
a pattern that starts with `!` makes the files it matches not license files. A directory that the patterns make a
license file in this way, such as `LICENSES`, is a **license directory**, and every file under it is a license file,
whatever its extension. The reference core config lists the license file names first; then `!*/`, so that a directory
such as `src/notice/` does not become a license directory just because its name matches; then `licenses/`,
`licences/`, `license/`, and `licence/`, the only names of license directories; and last exceptions such as `!*.c`
and `!*.py`, so that `license.py` is code and not a license file. ScanCode's own `is_legal` flag plays no part.

The order of the list is the policy, and whoever edits the file controls it: a pattern placed after a pattern that
starts with `!` overrides it, and one placed before it does not. This differs from a roles file, which assigns a value, a role,
as a `.gitattributes` file does, and so has no `!`; the core config answers yes or no, as a `.gitignore` file does.

The test matters in three places: the evidence lists every license file, whether or not a tool found anything in it;
an unknown text in a license file is named by the digest of the whole file; and the role assignment can make a
directory with its own license file `unclear` ([Roles](#roles)). The reference core config covers the English names
and spellings that projects use, including the words of ScanCode's `is_legal` flag such as `EULA` and `LEGAL`.
A project with other names adds patterns to a copy of it, with no change to the code. For example, a project that
ships its copyright notice as `DROITS-D-AUTEUR.txt` inserts the pattern `droits[-_.]d[-_.]auteur*` before the first
pattern that starts with `!`, so that `droits_d_auteur.py` stays code and no directory of that name becomes a license
directory, gives the copy with `--core`, and the evidence records the copy.
[specification.md](specification.md#102-license-files-and-the-core-config) gives the patterns of the reference core
config, what they match, and which directory each license file belongs to.

## The files

`files` lists each license-relevant file: a file in which ScanCode found a license or a license-like text, a
[license file](#license-files) such as `LICENSE`, `COPYING`, or `NOTICE`, a file that licensee examined, and a file that ScanCode could not
read. A file here is always a regular file of the tree, never a symbolic link; [links and licensee's
reports](#symbolic-links-and-licensees-reports) explains why and what happens to a tool's report on a link. Each entry
has these fields:

| Field | Meaning |
| --- | --- |
| `path` | The path relative to the root of the tree. |
| `sha256` | The SHA-256 digest of the file's bytes. |
| `role` | The role of the code the file covers, one of `project`, `vendored`, `build`, `test`, `docs`, `example`, `optional`, `assets`, and `unclear`. |
| `role_reason` | Why the file has this role: the rule of the roles file that gave it, or that no rule matched. |
| `errors` | Present only when a tool could not read the file: each error names the tool and gives its message. |

[Roles](#roles) describes the roles and the rules that assign them. This entry is from the scan of a small fixture
with the example roles file `examples/roles/conventional.json`:

```json
{
  "path": "src/minizip/LICENSE",
  "role": "unclear",
  "role_reason": "under src/minizip/, which has its own license file 'src/minizip/LICENSE': a nested license file inside project code suggests a bundled copy, but the location does not decide it",
  "sha256": "c4273c227025f1692786a3a79a872dd9ad2dad9670385b99c4399ab4530e13a0"
}
```

A file that ScanCode could not read is still listed, with ScanCode's error. ScanCode fails on a single file when, for
example, its text extraction raises an exception on a malformed PDF, or when the file takes longer than the scan's
timeout. The error's message is ScanCode's, on one line and without the Python traceback, because the traceback
names the paths and the Python version of the installation, which would make the evidence depend on where the scan
ran:

```json
{
  "errors": [
    {
      "message": "ERROR: for scanner: licenses: ERROR: Unknown error: TypeError: 'NoneType' object is not iterable",
      "tool": {"name": "scancode-toolkit", "version": "33.0.0"}
    }
  ],
  "path": "crash-122.pdf",
  "role": "project",
  "role_reason": "at the root of the tree",
  "sha256": "db9ffdd05205b21068e0b00af8618ed52ef35a78e8096eee6452ed0451b3684b"
}
```

The file's findings are missing or incomplete, so when its role is counted, the determination leaves its
license open, with an open item of kind `file`, until a declared reading states it. `review` lists the file among
the files a tool could not read.

ScanCode exits with a nonzero status both when it fails on single files and when it fails as a whole, so `scan` tells
the two apart from ScanCode's output rather than from its exit status. ScanCode lists every error in the headers of
its output, and an error of a single file appears there as `Path: <path>`, with the error itself on that file's
entry. `scan` records the errors of single files and continues. It fails with exit status 2 when ScanCode wrote no
output, when the headers hold any other error, such as one of a directory or one that names no path, and when
ScanCode exits with a nonzero status without naming a file it failed on.

### Symbolic links and licensee's reports

Git records a symbolic link as the path it points to, not as the contents of a file, and ScanCode does not follow
links, so the evidence lists only regular files, by their own paths. licensee does follow links, and it reports a file
by its name alone, without its directory, because it examines only the root of the tree and a `LICENSES` directory
there, as the [REUSE](https://reuse.software/spec/) layout puts license texts in `LICENSES/MIT.txt` and the like.
`scan` therefore finds the file of each of licensee's reports as follows:

1. The name is looked up at the root and under `LICENSES/`. When only one of the two is a file, the report is about it.
   When both are, the report is about the one whose contents are the text that licensee reports it read. When both
   have that text, the report is about both only if licensee reported the name twice; otherwise, and when neither has
   that text, `scan` cannot tell which file licensee read, so it records no finding of licensee for either and says
   so on standard error. Both files are still scanned by ScanCode under their own paths.
2. When the file is a symbolic link, or lies under one, the report is recorded as licensee's finding for the regular
   file that the link leads to, when that file is in the tree. For example, when `LICENSE` is a link to `COPYING`,
   licensee's reports on both are recorded as one finding for `COPYING`, with the detections of both. A link that
   leads out of the tree, or to no file, gives no finding, again with a note on standard error, because the file it
   leads to is not part of the snapshot.

A report on a name that is not in the tree at all, and a report on a regular file of the tree that ScanCode did not
scan, mean that the two tools saw different trees, and `scan` fails with exit status 2. `scan` runs licensee with
`--filesystem`, so that licensee reads the files of the tree rather than the objects of a git repository at its
root.

## Roles

Not every license in a source tree applies to the program built from it. A test helper under the GPL does not make a
permissive library copyleft, but a vendored copy of a GPL library compiled into it does. Each file therefore carries
the role of the code it covers. The roles follow the reasons of the path excludes of the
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
| `unclear` | Code whose role the location does not decide. | |

The scan gives each file a role, and the ruleset decides what each role does to the determination. For every role, a
ruleset gives one of three treatments: `count`, whose licenses join the concluded license; `ignore`, which is recorded
as not counted; and `undetermined`, which leaves the determination undetermined, with an open item for each file of
that role, until a role reading gives the file another role. The reference ruleset counts `project`, `vendored`, and
`assets`, ignores `test`, `build`, `docs`, `example`, and `optional`, and gives `unclear` the treatment
`undetermined`.

### The roles file

The scan assigns roles by location, with the rules of a roles file, `roles.json`. A roles file holds one ordered list
of rules, and each rule gives a `role` with a `reason`. Most rules have a `pattern` in the format of a `.gitignore`
file, matched without regard to case: `vendor/` matches every directory named `vendor`, at any depth, and with it every
file under it; `/scripts/`, with a leading `/`, matches only the directory `scripts` at the root of the tree; and
`*.png` matches every file whose name ends in `.png`. Two rules have no pattern and a `kind` instead: `submodule`
matches the files under a git submodule that `.gitmodules` declares, and `license-file` matches the files under a
directory with its own [license file](#license-files), held directly or in a license directory such as
`src/minizip/LICENSES/`. A rule cannot negate a pattern with `!`, as the core config can.

A file takes the role of the **last** rule that matches it, as in a `.gitattributes` file, and is `project` when no
rule matches. Only the order of the rules decides, not how deep the matched directory lies: with the rule `tests/`
before `vendor/`, the file `tests/vendor/helper.c` is vendored, and with `vendor/` before `tests/`, it is a test file,
and so is `vendor/zlib/tests/infcover.c`. Each file's `role_reason` states the rule that applied, for example `under
vendor/, which matches 'vendor/': a directory of third-party code`.
[specification.md](specification.md#10-license-files-and-roles) defines the format and the matching precisely.

The **reference roles file**, the default, has no rules, so every file is `project`. Under the reference ruleset, the
concluded license then covers every license found anywhere in the tree, its class is the most restrictive among them,
and no role leaves the determination undetermined. This is the most conservative result, and it needs no judgment
about which directories matter. It is the only roles file that ships with the tool.

Which directories a team treats as vendored, as tests, or as unclear is that team's convention, and it evolves with
the projects the team takes in. The repository holds an example to start from, `examples/roles/conventional.json`,
with the names that projects conventionally give their directories and files; a team copies it, gives the copy with
`--roles` or installs it as `~/.config/license-classification/roles.json`, and changes it as it needs.
[examples/roles/README.md](../examples/roles/README.md) explains how. Its rules, in order:

| Rules | Role | Patterns or kind |
| --- | --- | --- |
| 1–15 | `build` | the scripts that Autotools generates or installs: `configure`, `config.guess`, `config.sub`, `ltmain.sh`, `install-sh`, `depcomp`, `missing`, `compile`, `ar-lib`, `test-driver`, `mkinstalldirs`, `ylwrap`, `py-compile`, `aclocal.m4`, `*.m4` |
| 16–24 | `build` | build-system files: `makefile`, `makefile.*`, `gnumakefile`, `*.mk`, `configure.ac`, `configure.in`, `cmakelists.txt`, `meson.build`, `meson_options.txt` |
| 25 | `build` | CMake modules: `*.cmake` |
| 26–29 | `build` | build-tool wrapper scripts: `gradlew`, `gradlew.bat`, `mvnw`, `mvnw.cmd` |
| 30–48 | `assets` | fonts, images, and sounds: `*.ttf`, `*.otf`, `*.woff`, `*.woff2`, `*.eot`, `*.png`, `*.jpg`, `*.jpeg`, `*.gif`, `*.bmp`, `*.ico`, `*.svg`, `*.webp`, `*.tif`, `*.tiff`, `*.wav`, `*.mp3`, `*.ogg`, `*.flac` |
| 49 | `unclear` | kind `license-file`: a directory that holds its own license file |
| 50 | `unclear` | `contrib/` |
| 51–64 | `vendored` | `third_party/`, `third-party/`, `thirdparty/`, `3rdparty/`, `3rd_party/`, `3rd-party/`, `vendor/`, `vendored/`, `external/`, `externals/`, `extern/`, `deps/`, `bundled/`, `node_modules/` |
| 65 | `vendored` | kind `submodule`: a git submodule declared in `.gitmodules` |
| 66–68 | `assets` | `assets/`, `fonts/`, `font/` |
| 69–71 | `build` | `cmake/`, `m4/`, `build-aux/` |
| 72–79 | `build` | at the root only: `/scripts/`, `/ci/`, `/.ci/`, `/.github/`, `/.circleci/`, `/.gitlab/`, `/.buildkite/`, `/.azure-pipelines/` |
| 80–83 | `example` | `example/`, `examples/`, `sample/`, `samples/` |
| 84–87 | `docs` | `doc/`, `docs/`, `documentation/`, `man/` |
| 88–98 | `test` | `test/`, `tests/`, `testdata/`, `test_data/`, `test-data/`, `testing/`, `__tests__/`, `corpus/`, `corpora/`, `*_corpus/`, `*-corpus/` |

The order carries the convention. File names come first, so any directory rule overrides them for the files under its
directory: an image under `tests/` is a test file, and a `Makefile` under `vendor/` is vendored. The two rules that
make code `unclear` come next, so that every later rule overrides them: a `contrib/` directory, or a directory inside
the project's code with its own license file, is `unclear` because it suggests a bundled copy of another project that
the location alone cannot confirm, but under `vendor/` or `tests/` the location already says what the code is.
Third-party code comes before the tests, documentation, examples, and build tooling, so that the tests of a vendored
library are tests. A few names, such as `scripts` and `ci`, count only at the top of the tree, because a nested
directory with such a name often holds code the project ships. A license file in a [license directory](#license-files)
belongs to the directory that contains the license directory, so `src/minizip/LICENSES/Zlib.txt` makes `src/minizip/`
`unclear`, while a license file at the root, or in a license directory at the root such as
`LICENSES/`, covers the whole project and makes nothing `unclear`. Under the reference ruleset, this roles
file therefore drops tests and build scripts out of the concluded license, and a nested license file leaves the
project undetermined until someone records role readings for that directory.

### What location cannot decide

Location cannot decide everything. Some projects bundle a single third-party file among their own files, with no
directory or license file to mark it. jq's `src/jv_dtoa.c`, for example, is David M. Gay's `dtoa.c`, copyright Lucent
Technologies, and it sits next to jq's own sources in `src/`, so the scan gives it the `project` role. Its license is
still found and counted, because ScanCode reads the file's header and detects the `dtoa` license, but its role is
wrong for anyone who needs to know which code is bundled, for example in order to remove or replace it. Only someone
who reads the file can tell, and that reader records it in a role reading.

Role readings are the way to specialize the roles of one project. A roles file and a ruleset apply to every project
alike, so neither has a say in the role of a path in any particular one: where the roles file gives a project's code
the wrong role, or leaves it `unclear`, a reader records the right role in that project's evidence with
`review --add-reading`. A role reading replaces the role that the roles file assigned.

## The findings

`findings` holds the raw output of each tool for each file, one finding per tool and file. A finding has the `path`,
the `tool` with its version, and a list of `detections`. An empty list means that the tool examined the file and
named no license, as licensee does when it reports `NOASSERTION`.

A detection is one of two kinds:

- A `license` detection is text that the tool matched to published licenses. Its `expression` is an SPDX license
  expression over SPDX identifiers and, for licenses that ScanCode knows but SPDX does not list,
  `LicenseRef-scancode-<key>` names.
- An `unknown` detection is text that looks like a license but matches no published one. It has no name. Its
  `text_sha256` is the SHA-256 digest of the text: of the whole file for a license file, and otherwise of the lines
  the matches span. A license file in which ScanCode detects nothing at all is recorded with one unknown detection
  of the whole file, so that an unrecognized license file never passes unnoticed. The digest lets a ruleset's owner
  answer for exactly that text.

Each detection carries the tool's `scores` verbatim, as integers or as decimal strings, since the canonical form has
no floating-point numbers. A score may be negative, and an integer may have up to 4300 digits, not counting its minus
sign. ScanCode's scores include the matched lines and the match coverage; licensee's score is its
confidence. ScanCode's detections also carry `license_flags`, ScanCode's own `is_license_*` flags of the rules the
match came from, in ScanCode's order: whether each matched rule is a full license text, a notice, a reference to a
license, a structured tag such as `SPDX-License-Identifier`, an introduction to a license statement, or a mere clue.
A reader can use the flags to tell a full license text from a passing mention.

```json
{
  "detections": [
    {
      "expression": "GPL-2.0-or-later",
      "kind": "license",
      "license_flags": ["is_license_notice"],
      "scores": {"end_line": 5, "match_coverage": "100.0", "matched_length": 42, "rule_relevance": 100, "score": "100.0", "start_line": 2}
    }
  ],
  "path": "tests/helper.c",
  "tool": {"name": "scancode-toolkit", "version": "33.0.0"}
}
```

```json
{
  "detections": [
    {
      "kind": "unknown",
      "license_flags": ["is_license_intro"],
      "scores": {"end_line": 2, "match_coverage": "100.0", "matched_length": 3, "rule_relevance": 100, "score": "100.0", "start_line": 2},
      "text_sha256": "57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0"
    }
  ],
  "path": "src/odd.c",
  "tool": {"name": "scancode-toolkit", "version": "33.0.0"}
}
```

## The readings

`readings` holds what readers established from the files where the tools could not, in the order they were recorded.
Every reading has these fields:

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
the evidence is invalid if a reading supersedes itself, one that is not earlier, or one with a later date. A reading
that no other reading supersedes is active.

How readings take effect:

- For each path, the active role reading with the most specific location covering it gives its role. Among equally
  specific ones, the reading with the latest `date` wins, and among those with the same date, the one recorded last. The role reading replaces the role the scan inferred.
- An active declared reading applies to each file it cites that lies within its scope. Its expression replaces the
  licenses and unknown texts found in the file, but only when the expression names every license that a tool
  detected there, so a reading can restate or complete what the tools found but cannot remove a license they found.
  It also states the license of a file that a tool could not read. When several declared readings apply to one file,
  only the one with the latest `date`, or the last recorded among those with the same date, is tried, and when it omits a detected license, no older one is tried in its place; `review` lists
  such a reading with the licenses it omits.
- A note reading has no effect on a determination.

`review --add-reading` refuses a reading that fails the schema, reuses an id, cites a file that the evidence does not
list, covers no file of the evidence, or supersedes a reading that is already superseded. Only the first two make the
evidence invalid. The other three are checks that `review` makes to catch a reader's mistake, and evidence that holds
such a reading is still valid. The walk-through in
[review.md](review.md) records readings against a fixture project.

A new scan writes evidence without readings. Readings rest on the files of one snapshot, so the readings for a new
snapshot are recorded against its evidence.
