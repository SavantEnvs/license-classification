# Roles files

A roles file tells `license-classification scan --deep` which role each discovered file of a source tree has, from the
file's path. A discovered file is one that does not declare the project's license, and only a deep scan reads such
files. The role says what part the code plays: `project` for the project's own code, `vendored` for third-party code
compiled into it, and `build`, `test`, `docs`, `example`, `optional`, `assets`, or `unclear` for the rest. The roles
of discovered files never change a determination; `review` uses them to show a reader what was found where. A scan
that is not deep does not read a roles file, and it gives every declaring file the role `project`.

The tool ships only a roles file with no rules, which makes every discovered file `project`. Which directories are
vendored code, tests, or unclear is a convention of whoever runs the scans, so the roles file here is an example to copy
and evolve, not a default.

## The format

A roles file holds a name, a version, and an ordered list of rules. Each rule gives a `role` and a `reason` to the
files its `pattern` matches:

```json
{
  "schema_version": 1,
  "name": "acme",
  "version": "1.0.0",
  "rules": [
    {"pattern": "cmakelists.txt", "role": "build", "reason": "a build-system file"},
    {"pattern": "vendor/", "role": "vendored", "reason": "a directory of third-party code"},
    {"pattern": "tests/", "role": "test", "reason": "a directory of tests"}
  ]
}
```

A pattern has the format of a line of a `.gitignore` file, and it is matched without regard to case, so write it in
lowercase:

- `vendor/` matches a directory named `vendor` at any depth, and with it every file under it. The trailing `/` makes
  the pattern match directories only.
- `/scripts/` matches only the directory `scripts` at the root of the tree, because of its leading `/`.
- `*.png` matches every file whose name ends in `.png`, and `makefile.*` every `Makefile.in` and `Makefile.am`.
- `src/**/generated/` matches a `generated` directory at any depth under the root's `src`.

A pattern cannot start with `!`: a rule assigns a role, as a line of a `.gitattributes` file assigns attributes, so
it cannot take files back out of an earlier rule. Place a later rule instead.

Two rules have a `kind` instead of a pattern. `{"kind": "submodule", ...}` matches the files under a git submodule
that `.gitmodules` declares, and `{"kind": "license-file", ...}` matches the files under a directory that has its
own license file, such as `src/minizip/LICENSE` or `src/minizip/LICENSES/Zlib.txt`. A file in a license directory,
which is a directory such as `LICENSES/` that the core config's patterns match, belongs to the directory that contains
the license directory. A license file at the root, or in a license directory at the root, does not count, since it
covers the whole project.

## The last match wins

A discovered file takes the role of the last rule that matches it, and `project` when none does. Only the order of the
rules counts. How deep a directory lies does not, and neither does whether the pattern names the file or a directory
above it. In the example above, `vendor/zlib/tests/infcover.c` is a test file, because `tests/` comes after `vendor/`,
while `vendor/zlib/CMakeLists.txt` is vendored, because `vendor/` comes after `cmakelists.txt`. Swap the last two rules,
and the tests of vendored code become vendored too.

So put fallbacks first and overrides last. [conventional.json](conventional.json) is ordered this way: file names
such as `Makefile` and `*.png` come first; then the rules that make code `unclear`, a `contrib/` directory or a
directory with its own license file; then third-party code, `vendor/` and git submodules among it; and last the tests,
documentation, examples, and build tooling, so that the tests of a vendored library are tests.

## Starting from the example

Copy `conventional.json`, give it your own `name` and `version`, and change the rules. Check it, and see which file a
scan would use:

```console
$ cp examples/roles/conventional.json acme-roles.json
$ license-classification validate --roles=acme-roles.json
acme-roles.json: valid
$ license-classification config --roles=acme-roles.json
```

Give it to a deep scan with `--deep --roles=acme-roles.json`, or install it as
`~/.config/license-classification/roles.json` for one user, or as `/etc/xdg/license-classification/roles.json` for a
machine or an image, so that every deep scan uses it. Each deep scan copies the roles file into the evidence, and each
file of the evidence records in `role_reason` the rule that gave its role, so a result always shows which convention
produced it.

No location rule is right for every project: a third-party file among the project's own sources has no directory to
mark it. Where a roles file gives one project's code the wrong role, record the right one in that project's evidence
with a role reading, `license-classification review --add-reading`, rather than adding a rule for one project.
[doc/evidence.md](../../doc/evidence.md#roles) describes roles and readings, and
[doc/specification.md](../../doc/specification.md#10-declaring-files-license-files-and-roles) the exact matching.
