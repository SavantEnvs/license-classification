# The license evidence

The license evidence, usually `license-evidence.json`, records what was found in one snapshot that bears on its
license, together with the readings that people recorded about it. A snapshot is the source tree at one commit. What
`scan` writes depends only on the snapshot, on the versions of the scanning tools, and on the version of
license-classification that wrote it (the `producer`), never on a ruleset, so a snapshot is scanned once and its
evidence is then reinterpreted under as many rulesets as needed. Its schema is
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
| `producer` | The program that wrote the evidence, with its version. |
| `tools` | The scanning tools that ran, each with its name and version. |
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

`producer` names the program that wrote the evidence: the code that ran the scanning tools, read their output, and
chose the files, their roles, and the findings. `scan` records itself as `license-classification` with the version of
its package. A change to the scanner, such as a new role rule or a different reading of ScanCode's output, can change
the evidence of a snapshot even when the tools stay the same, so the producer's version shows which evidence was
written before the change and needs a new scan. `review --add-reading` adds readings but leaves the producer as it is,
because it does not change what the scan recorded.

```json
"producer": {"name": "license-classification", "version": "0.1.0"}
```

`tools` lists the scanning tools that ran over the snapshot, such as `scancode-toolkit` 33.0.0 and `licensee` 10.1.0,
and has at least one entry. A tool that is not listed did not run, so the absence of its findings says nothing about
the files. Every finding and file error names a listed tool, by name and version, or the evidence is invalid. The
producer is not a scanning tool: it is never listed in `tools`, and no finding or error names it. `scan` always runs
ScanCode Toolkit, and it runs licensee only when licensee is on the `PATH`.

```json
"tools": [
  {"name": "licensee", "version": "10.1.0"},
  {"name": "scancode-toolkit", "version": "33.0.0"}
]
```

## The files

`files` lists each license-relevant file: a file in which ScanCode found a license or a license-like text, a license
file such as `LICENSE`, `COPYING`, or `NOTICE`, a file that licensee examined, and a file that ScanCode could not
read. A file here is always a regular file of the tree, never a symbolic link; [links and licensee's
reports](#symbolic-links-and-licensees-reports) explains why and what happens to a tool's report on a link. Each entry
has these fields:

| Field | Meaning |
| --- | --- |
| `path` | The path relative to the root of the tree. |
| `sha256` | The SHA-256 digest of the file's bytes. |
| `role` | The role of the code the file covers, one of `project`, `vendored`, `build`, `test`, `docs`, `example`, `optional`, `assets`, and `unclear`. |
| `role_reason` | Why the file has this role: the location rule, file-name rule, or submodule it was inferred from. |
| `errors` | Present only when a tool could not read the file: each error names the tool and gives its message. |

[Roles](#roles) describes the roles and the rules that assign them. This entry is from the scan of a small fixture:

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

The file's findings are missing or incomplete, so when the file is in a counted role, the determination leaves its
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

A ruleset chooses which roles count toward the concluded license; the reference ruleset counts `project`,
`vendored`, and `assets`. A file in the `unclear` role leaves the determination undetermined until a role reading
settles its role.

The scan assigns roles by location, with one ordered table of rules in `src/license_classification/roles.py`. A file
takes the role of the outermost directory on its path that a rule matches. A git submodule declared in
`.gitmodules` is vendored, and so is a directory named, for example, `third_party` or `vendor`; other names give the
roles test (`tests`, `corpus`), docs (`docs`), example (`examples`), and build (`cmake`). A few names, such as
`scripts` and `ci`, count only at the top of the tree, because a nested directory with such a name often holds code
the project ships. A directory named `contrib`, and a directory that no rule matches but that holds its own license
file, make the code under it `unclear`: a nested license file suggests a bundled copy of another project, but the
location alone does not show it. A file under no matched directory takes a role from its name, such as `configure`
or `CMakeLists.txt` (build) or a font or an image (assets), and is otherwise `project`. Each file's `role_reason`
states the rule that applied, for example `under vendor/, which matches 'vendor': a directory of third-party code`.

Location cannot decide everything. Some projects bundle a single third-party file among their own files, with no
directory or license file to mark it. jq's `src/jv_dtoa.c`, for example, is David M. Gay's `dtoa.c`, copyright Lucent
Technologies, and it sits next to jq's own sources in `src/`, so the scan gives it the `project` role. Its license is
still found and counted, because ScanCode reads the file's header and detects the `dtoa` license, but its role is
wrong for anyone who needs to know which code is bundled, for example in order to remove or replace it. Only someone
who reads the file can tell, and that reader records it in a role reading.

Role readings are the only way to specialize the roles of one project. A ruleset applies to every project alike, so it
has no say in the role of a path in any particular one: where the scan's rules give a project's code the wrong role, or
leave it `unclear`, a reader records the right role in that project's evidence with `review --add-reading`.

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
