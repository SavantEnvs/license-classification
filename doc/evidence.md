# The license evidence

The license evidence, usually `license-evidence.json`, records what the files in which one snapshot declares its
license say, together with the readings that people recorded about it, and, after a deep scan, what was found in the
rest of the tree. A snapshot is the source tree at one commit. What `scan` writes depends only on the snapshot, on the
versions of the scanning tools and their configs, on whether the scan was deep and, if it was, on the roles file, and
on the version of license-classification that wrote it (the `producer`) and its core config, never on a ruleset, so a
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
| `deep` | Whether the scan was deep: `false` when it read only the [declaring files](#the-declared-view), `true` when it also read the rest of the tree. |
| `roles_file` | Only in a deep scan: the roles file whose rules gave the discovered files their roles. |
| `files` | Every declaring file, and in a deep scan every other license-relevant file, with its digest and role. |
| `findings` | The output of each tool for each file. |
| `readings` | What readers established, in the order they were recorded. |

## The snapshot

The snapshot names the `repository`, the `commit`, and the `tree`. The tree is the git tree object id of the tree
that was scanned. For a git checkout, it is the tree of the commit, and `scan` refuses a checkout whose files differ
from that commit in any way, including untracked and ignored files. `scan` also refuses a directory inside a git
working tree other than its top level; to scan such a directory, copy it out of the working tree and scan it as a plain
directory. For a plain directory, the tree is the id that `git write-tree` gives for the directory with a temporary
index. Two scans of the same content therefore record the same tree, whatever the commit is called.

A directory below the root that holds a `.git` entry, such as a nested repository or an initialized submodule, is
recorded in the tree only by its commit, so `scan` reads none of the files under it and says on standard error which
directories it skipped.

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

The producer also carries its `config`, the core config that decided which files declare the project's license and
which are license files, described under [The configs](#the-configs).

```json
"producer": {
  "config": {
    "content": {
      "declaring_files": ["/readme", "/readme[-_.]?*", "!/readme/", "!/readme[-_.]?*/", "!*third[-_.]party*", "..."],
      "declaring_labels": ["text", "notice", "tag"],
      "license_files": ["licen[cs]e", "...", "!*/", "licenses/", "...", "!*.c", "..."],
      "manifests": ["/package.json", "...", "!*/"],
      "schema_version": 1
    },
    "sha256": "eff140c0cb4c70bfbab993560a40d925ff3829a6277125f6135b16d92b0078f6"
  },
  "name": "license-classification",
  "version": "0.1.0"
}
```

The lists are shortened here; the evidence holds the whole file.

`tools` lists the scanning tools that ran over the snapshot, such as `scancode-toolkit` 33.0.0 and `licensee` 10.1.0,
each with the `config` it ran with, and has at least one entry. A tool that is not listed did not run, so the absence of
its findings says nothing about the files. Every finding and file error names a listed tool, by name and version, or the
evidence is invalid. The producer is not a scanning tool: it is never listed in `tools`, and no finding or error names
it. `scan` always runs ScanCode Toolkit, and it runs licensee only when licensee is on the `PATH`. ScanCode's entry
also records, as `declared_expression`, the license that ScanCode itself concludes the declaring files declare; no
determination reads it ([The declared view](#the-declared-view)).

## The configs

Each component of the scan reads its own config file, and the evidence keeps a copy of every one that the scan used, so
that a config taken from a default location is never invisible. The tool's own core reads `core.json`, which decides
which files declare the project's license and which are license files; ScanCode Toolkit reads `scancode.json`, with the
minimum score of a license match and the time it may spend on one file; licensee reads `licensee.json`, with its
confidence threshold; and the role assignment of a deep scan reads `roles.json`, described under [Roles](#roles). A scan
that is not deep does not read `roles.json`, and its evidence has no `roles_file`. The scanner configs are separate from
each other, from the core config, and from the roles file, because each scanner is a replaceable component that brings
its own config. Options that do not change the result, such as `--processes`, are not recorded.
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
    "declared_expression": "MIT",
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

The test matters in four places: a license file that belongs to the root, such as `LICENSE` or `LICENSES/MIT.txt`,
declares the project's license ([The declared view](#the-declared-view)); a deep scan lists every license file,
whether or not a tool found anything in it; an unknown text in a license file is named by the digest of the whole
file; and the role assignment of a deep scan can make a directory with its own license file `unclear`
([Roles](#roles)). The reference core config covers the English names
and spellings that projects use, including the words of ScanCode's `is_legal` flag such as `EULA` and `LEGAL`.
A project with other names adds patterns to a copy of it, with no change to the code. For example, a project that
ships its copyright notice as `DROITS-D-AUTEUR.txt` inserts the pattern `droits[-_.]d[-_.]auteur*` before the first
pattern that starts with `!`, so that `droits_d_auteur.py` stays code and no directory of that name becomes a license
directory, gives the copy with `--core`, and the evidence records the copy. The file then declares the project's
license, since it lies at the root.
[specification.md](specification.md#102-license-files-and-the-core-config) gives the patterns of the reference core
config, what they match, and which directory each license file belongs to.

## The declared view

The tool is committed to finding the license that a project declares. Whether the project's files keep to that
license, or whether code bundled into it carries other terms, is outside that scope. By default, `scan` therefore
reads only the **declaring files**, the files in which the project declares its license, and a determination
concludes the license from them alone:

- the license files that belong to the root of the tree: those at the root, such as `LICENSE` and `COPYING.LESSER`,
  and those in a license directory at the root, such as the `LICENSES/` directory of the
  [REUSE](https://reuse.software/spec/) layout;
- the files that the core config's `declaring_files` selects, by default the root's README files;
- the package manifests that its `manifests` selects, such as a root `package.json` or `Cargo.toml`, of which only the
  manifest's own license field is read;
- every file that one of these names, as in "see the file GNU_GPL-2.0", when ScanCode recognizes the reference.

A file or directory that lists the licenses of the components a project bundles is not a declaration when its name
says so: the reference core config excludes, with negated patterns, files such as `LICENSE-THIRD-PARTY`,
`LICENSE-binary`, and `NOTICES.txt`, and every file under a directory such as `third-party-licenses/`,
`licenses-binary/`, or `3rdparty/`, even inside the root `LICENSES/` directory. A file that mixes the project's
license with bundled ones, such as a `NOTICE` or a README with a table of components, cannot be told apart by its name,
so it stays a declaring file and all its licenses count. Nor can a root `licenses/` directory of bundled components be
told from REUSE's `LICENSES/`, which holds the project's own licenses, so both declare.
[specification.md](specification.md#103-declaring-files) gives the exact rules and the patterns of the reference core
config. A project whose declaration lies in a file of another name adds a pattern for it to a copy of the core config,
as for [license files](#license-files).

Each declaring file records in `declaration` why it is one: the member of the core config that selected it, with the
pattern that did, or the declaring files that name it.

```json
{
  "declaration": {"by": "license_files", "pattern": "licen[cs]e"},
  "path": "LICENSE",
  "role": "project",
  "role_reason": "declares the project's license",
  "sha256": "af7d839fb80752aa7faf8a512adc9ae09a46e4213099270ba6cb165360ab871a"
}
```

```json
"declaration": {"by": "reference", "referenced_by": ["COPYING"]}
```

The evidence lists each declaring file's licenses as facts, file by file, in its findings, and the ruleset combines them
([ruleset.md](ruleset.md#combination)). Nothing in the evidence chooses among them: a manifest's license field is one
declaration among the others. Of a README, the scan records ScanCode's license detections and not its license clues, as
for every file, and judges each of a detection's matches on its own: a match counts as a declaration only when its
ScanCode rule carries one of the core config's `declaring_labels`, which in the reference core config are `text`,
`notice`, and `tag`, a license text, a license notice, or a structured tag such as `License: MIT`. A detection counts
for the expressions of its counted matches, joined with `AND`, so a mention that ScanCode merged into a notice's
detection drops out and the notice stays. A README match labeled only as a reference, an introduction, or a clue, such
as "licensed under the wxWindows Licence", and every detection of licensee, which has no matches, is recorded as a fact
and does not count. A project that declares only by such a mention declares no
license. Of a manifest, it records only the license field, as ScanCode's package handler reads it, and not what
ScanCode's handlers fill in from other files beside the manifest. Of every declaring file, the scan records only the
matches that ScanCode found in the file itself: when ScanCode resolves a reference, it copies the named file's matches
into the detection of the file that names it, marked with `from_file`, and the scan records none of these copies. The
named file, which the reference makes a declaring file, has its own findings. ScanCode's own conclusion, the
`declared_license_expression` of its summary, is recorded as the `declared_expression` of ScanCode's entry in `tools`,
and it decides nothing: ScanCode lets a manifest's license override the license files and joins a choice between two
licenses with `AND`.

### How the scan reads only the declaring files

`scan` copies the declaring files, at their own paths, into a scratch directory, and runs ScanCode Toolkit and
licensee over the copy, ScanCode with `--package` so that its package handlers read the manifests. ScanCode's
`--include` patterns match a name at any depth, so they cannot select the files at the root only, and `--max-depth 1`
would also read every source file at the root. A declaring file can name a file that is not yet in the copy, as
yasm's `COPYING` names `GNU_GPL-2.0` at the root, and the named file is a declaring file that ScanCode must read too.
So after each run, `scan` looks up in the original tree the files that the recorded matches name, adds those that are
not yet in the copy, and runs ScanCode again, until no new file is named. The evidence records the last run. Each run
takes a few seconds, most of it ScanCode's start-up.

`--package` needs a package-index cache that ScanCode can load. The cache that ScanCode ships inside its installation
fails to load, with `re.PatternError: bad escape \z`, and a user who does not own the installation cannot rebuild it
there. ScanCode builds a fresh one in the directory that `SCANCODE_PACKAGE_INDEX_CACHE` names, so `scan` runs ScanCode
with that variable, set when it is unset to `license-classification/scancode-package-index` under the user's cache
directory. The image sets it to a directory that every user may write, where the cache is built when the image is
built.

A deep scan, `scan --deep`, then runs ScanCode a second time, over the whole tree in place, as a scan of every file
does. It keeps the results of that run for every file that is not a declaring file: these are the **discovered**
files and findings. They never change a determination, and `review` shows them. The findings of a declaring file are
the same whether or not the scan is deep.

## The files

`files` lists every declaring file, whether or not a tool found anything in it. A deep scan also lists each other
license-relevant file: a file in which ScanCode found a license or a license-like text, a [license
file](#license-files), and a file that ScanCode could not read. A file here is always a regular file of the tree, never
a symbolic link; [links and licensee's reports](#licensees-reports) explains how licensee's reports are matched to
files. Each entry has these fields:

| Field | Meaning |
| --- | --- |
| `path` | The path relative to the root of the tree. |
| `sha256` | The SHA-256 digest of the file's bytes. |
| `role` | The role of the code the file covers, one of `project`, `vendored`, `build`, `test`, `docs`, `example`, `optional`, `assets`, and `unclear`. |
| `role_reason` | Why the file has this role: that it is a declaring file, the rule of the roles file that gave it, or that no rule matched. |
| `declaration` | Present only on a declaring file: why it declares the project's license ([The declared view](#the-declared-view)). |
| `errors` | Present only when a tool could not read the file: each error names the tool and gives its message. |

[Roles](#roles) describes the roles and the rules that assign them. This entry, of a discovered file, is from a deep
scan of a small fixture with the example roles file `examples/roles/conventional.json`:

```json
{
  "path": "src/minizip/LICENSE",
  "role": "unclear",
  "role_reason": "under src/minizip/, which has its own license file 'src/minizip/LICENSE': a nested license file inside project code suggests a bundled copy, but the location does not decide it",
  "sha256": "c4273c227025f1692786a3a79a872dd9ad2dad9670385b99c4399ab4530e13a0"
}
```

A file that ScanCode could not read is still listed, with ScanCode's error. This entry is from a deep scan. ScanCode
fails on a single file when, for example, its text extraction raises an exception on a malformed PDF, or when the file
takes longer than the scan's timeout. The error's message is ScanCode's, on one line and without the Python traceback,
because the traceback names the paths and the Python version of the installation, which would make the evidence depend
on where the scan ran:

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

The file's findings are missing or incomplete. When it is a declaring file whose role is counted, the determination
leaves its license open, with an open item of kind `file`, until a declared reading states it, and `review` lists the
file among the files a tool could not read.

ScanCode exits with a nonzero status both when it fails on single files and when it fails as a whole, so `scan` tells
the two apart from ScanCode's output rather than from its exit status. ScanCode lists every error in the headers of
its output, and an error of a single file appears there as `Path: <path>`, with the error itself on that file's
entry. `scan` records the errors of single files and continues. It fails with exit status 2 when ScanCode wrote no
output, when the headers hold any other error, such as one of a directory or one that names no path, and when
ScanCode exits with a nonzero status without naming a file it failed on.

### licensee's reports

Git records a symbolic link as the path it points to, not as the contents of a file, and ScanCode does not follow
links, so the evidence lists only regular files, by their own paths. A link is never a declaring file, and the copy of
the declaring files that licensee reads holds no links. licensee reports a file by its name alone, without its
directory, because it examines only the root of the tree and a `LICENSES` directory there, so `scan` looks the name
up at the root and under `LICENSES/`. When only one of the two is a file, the report is about it. When both are, the
report is about the one whose contents are the text that licensee reports it read. When both have that text, the
report is about both only if licensee reported the name twice; otherwise, and when neither has that text, `scan`
cannot tell which file licensee read, so it records no finding of licensee for either and says so on standard error.
Both files are still scanned by ScanCode under their own paths.

A report on a name that is not in the copy, which means that the two tools saw different trees, makes `scan` fail
with exit status 2. `scan` runs licensee with `--filesystem`, so that licensee reads the files of the copy rather than
the objects of a git repository.

## Roles

Each file carries the role of the code it covers. A test helper under the GPL plays another part than a vendored copy of
a GPL library compiled into the program, and the role records which part it plays. The roles follow the reasons of the
path excludes of the [OSS Review Toolkit (ORT)](https://oss-review-toolkit.org/):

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

The scan gives every declaring file the role `project`, and only a role reading changes it. The ruleset decides what
the role of a declaring file does to the determination, with one of three treatments: `count`, whose licenses join
the concluded license; `ignore`, which is recorded as not counted; and `undetermined`, which leaves the determination
undetermined, with an open item for the file, until a role reading gives it another role. The reference ruleset counts
`project`, `vendored`, and `assets`, ignores `test`, `build`, `docs`, `example`, and `optional`, and gives `unclear`
the treatment `undetermined`. So every declaration counts unless a reader records otherwise: a README that only
mentions a license, such as one that says it is not under the GPL, is set aside with a role reading that records it
as `docs`, because a declared reading can restate a file's license but never remove a detected one.

The discovered files of a deep scan get their roles from a roles file, as below. Those roles take no part in a
determination; `review` uses them to show what was found where.

### The roles file

A deep scan assigns the roles of the discovered files by location, with the rules of a roles file, `roles.json`. A roles
file holds one ordered list of rules, and each rule gives a `role` with a `reason`. Most rules have a `pattern` in the
format of a `.gitignore` file, matched without regard to case: `vendor/` matches every directory named `vendor`, at any
depth, and with it every file under it; `/scripts/`, with a leading `/`, matches only the directory `scripts` at the
root of the tree; and `*.png` matches every file whose name ends in `.png`. Two rules have no pattern and a `kind`
instead: `submodule` matches the files under a git submodule that `.gitmodules` declares, and `license-file` matches the
files under a directory with its own [license file](#license-files), held directly or in a license directory such as
`src/minizip/LICENSES/`. A rule cannot negate a pattern with `!`, as the core config can.

A discovered file takes the role of the **last** rule that matches it, as in a `.gitattributes` file, and is `project`
when no rule matches. Only the order of the rules decides, not how deep the matched directory lies: with the rule
`tests/` before `vendor/`, the file `tests/vendor/helper.c` is vendored, and with `vendor/` before `tests/`, it is a
test file, and so is `vendor/zlib/tests/infcover.c`. Each file's `role_reason` states the rule that applied, for example
`under vendor/, which matches 'vendor/': a directory of third-party code`.
[specification.md](specification.md#10-declaring-files-license-files-and-roles) defines the format and the matching
precisely.

The **reference roles file**, the default, has no rules, so every discovered file is `project`. It is the only roles
file that ships with the tool.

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
`LICENSES/`, covers the whole project and makes nothing `unclear`.

### What location cannot decide

Location cannot decide everything. Some projects bundle a single third-party file among their own files, with no
directory or license file to mark it. jq's `src/jv_dtoa.c`, for example, is David M. Gay's `dtoa.c`, copyright Lucent
Technologies, and it sits next to jq's own sources in `src/`, so a deep scan gives it the `project` role. Its license
is still found, because ScanCode reads the file's header and detects the `dtoa` license, but its role is wrong for
anyone who needs to know which code is bundled, for example in order to remove or replace it. Only someone
who reads the file can tell, and that reader records it in a role reading.

Role readings are the way to specialize the roles of one project. A roles file and a ruleset apply to every project
alike, so neither has a say in the role of a path in any particular one: where the roles file gives a project's code
the wrong role, or leaves it `unclear`, a reader records the right role in that project's evidence with
`review --add-reading`. A role reading replaces the role that the roles file assigned.

## The findings

`findings` holds the raw output of each tool for each file, one finding per tool and file. The findings of a declaring
file are its declarations, and those of a discovered file are discovered findings, which no determination reads. Of a
manifest, a finding holds only the detections of its license field. A finding has the `path`, the `tool` with its
version, and a list of `detections`. An empty list means that the tool examined the file and named no license, as
licensee does when it reports `NOASSERTION`.

A detection is one of two kinds:

- A `license` detection is text that the tool matched to published licenses. Its `expression` is an SPDX license
  expression over SPDX identifiers and, for licenses that ScanCode knows but SPDX does not list,
  `LicenseRef-scancode-<key>` names.
- An `unknown` detection is text that looks like a license but matches no published one. It has no name. Its
  `text_sha256` is the SHA-256 digest of the text: of the whole file for a license file, and otherwise of the lines
  the matches span. A license file that ScanCode read and in which it detects nothing at all is recorded with one
  unknown detection of the whole file, so that an unrecognized license file never passes unnoticed. The digest lets
  a ruleset's owner answer for exactly that text. A license file that ScanCode could not read gets no such detection,
  so unless ScanCode detected something in it before it failed, it has no ScanCode finding, and its entry under
  `files` carries the error.

Each detection carries the tool's `scores` verbatim, as integers or as decimal strings, since the canonical form has
no floating-point numbers. A score may be negative, and an integer may have up to 4300 digits, not counting its minus
sign. ScanCode's scores include the matched lines and the match coverage; licensee's score is its
confidence.

ScanCode's detections also carry their `matches`, the spans of text that ScanCode matched to its rules and joined into
the detection. Each match records the identifier of its `rule`, the rule's `labels`, the rule's SPDX `expression`, and
the `start_line` and `end_line` it spans. The labels are ScanCode's own `is_license_*` flags of the rule, written
without the prefix and in ScanCode's order: `text` for a full license text, `notice` for a license notice, `reference`
for a mention of a license, `tag` for a structured tag such as `SPDX-License-Identifier`, `intro` for an introduction
to a license statement, and `clue` for a mere clue. When ScanCode's output does not describe a match's rule, as for
the license field of a manifest that ScanCode assembles into no package, the match has no labels and no `names`, and a
manifest's license counts all the same. A reader can use them to tell a full license text from a passing
mention, and `determine` uses them to judge a README match by match, so the evidence records enough to recompute which
matches count without ScanCode's output. A detection without matches, such as every detection of licensee, has no
`matches` member.

```json
{
  "detections": [
    {
      "expression": "GPL-2.0-or-later",
      "kind": "license",
      "matches": [
        {"end_line": 5, "expression": "GPL-2.0-or-later", "labels": ["notice"], "rule": "gpl-2.0-plus_64.RULE", "start_line": 2}
      ],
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
      "matches": [
        {"end_line": 2, "expression": "LicenseRef-scancode-unknown-license-reference", "labels": ["intro"], "rule": "license-intro_25.RULE", "start_line": 2}
      ],
      "scores": {"end_line": 2, "match_coverage": "100.0", "matched_length": 3, "rule_relevance": 100, "score": "100.0", "start_line": 2},
      "text_sha256": "57ae6cd7846f8ccfbdaeeff4a5fb591a713e7d1c5b69ee722db33170887b94b0"
    }
  ],
  "path": "src/odd.c",
  "tool": {"name": "scancode-toolkit", "version": "33.0.0"}
}
```

In a declaring file, a match also records under `names` the other regular files of the tree that its rule refers to,
as in "see the file COPYING", in code-point order. The member is absent when the match names no file, and it never
lists the file the match is in. A match of an unknown detection that names a file is a **pointer**: it only points to
the file it names, which the scan reads as a declaring file in turn, so a pointer does not count in any declaring file,
whatever its labels, and adds no unknown text. A match that states a license counts as usual, whether or not it names
files, and a match whose referenced file is not in the tree names nothing and counts as usual too.
[specification.md](specification.md#103-declaring-files) gives the rules. This `LICENSE` says only "For licencing
details, see COPYING.", and its one detection is a pointer, so the license comes from `COPYING` alone:

```json
{
  "detections": [
    {
      "kind": "unknown",
      "matches": [
        {"end_line": 1, "expression": "LicenseRef-scancode-unknown-license-reference", "labels": ["reference"], "names": ["COPYING"], "rule": "unknown-license-reference_20.RULE", "start_line": 1}
      ],
      "scores": {"end_line": 1, "match_coverage": "100.0", "matched_length": 5, "rule_relevance": 100, "score": "100.0", "start_line": 1},
      "text_sha256": "400294bfb1dd093e4c0fcc03983023205ea44233fd1f19a93af6c8bb023b151b"
    }
  ],
  "path": "LICENSE",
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
  specific ones, the reading with the latest `date` wins, and among those with the same date, the one recorded last.
  The role reading replaces the role the scan gave. On a declaring file, it decides whether the file counts; on a
  discovered file, it changes only the role that `review` shows.
- An active declared reading applies to each declaring file it cites that lies within its scope. Its expression replaces
  the licenses and unknown texts found in the file, but only when the expression names every license that a tool
  detected there, so a reading can restate or complete what the tools found but cannot remove a license they found. It
  also states the license of a file that a tool could not read. When several declared readings apply to one file, only
  the one with the latest `date`, or the last recorded among those with the same date, is tried, and when it omits a
  detected license, no older one is tried in its place; `review` lists such a reading with the licenses it omits. A
  reading that cites several declaring files can state a choice that the files make together: cited on `LICENSE-GPL` and
  `LICENSE-MIT`, the expression `GPL-3.0-only OR MIT` replaces the `AND` that the two files would otherwise give.
- A note reading has no effect on a determination.

`review --add-reading` refuses a reading that fails the schema, reuses an id, cites a file that the evidence does not
list, covers no file of the evidence, supersedes a reading that is already superseded, or is a declared reading that
cites no declaring file. Only the first two make the evidence invalid. The other four are checks that `review` makes to
catch a reader's mistake, and evidence that holds such a reading is still valid. The walk-through in
[review.md](review.md) records readings against a fixture project.

A new scan writes evidence without readings. Readings rest on the files of one snapshot, so the readings for a new
snapshot are recorded against its evidence.
