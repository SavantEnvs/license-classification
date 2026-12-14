import os
import shutil
import subprocess
from pathlib import Path

import pytest

from license_classification import tree

FIXTURE = Path(__file__).parent / "fixtures" / "tiny-project"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    command = ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", "-c", "init.defaultBranch=main"]
    return subprocess.run([*command, *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    root = tmp_path / "checkout"
    shutil.copytree(FIXTURE, root)
    _git(root, "init", "--quiet")
    _git(root, "add", "--all")
    _git(root, "commit", "--quiet", "--message", "fixture")
    _git(root, "remote", "add", "origin", "https://user:secret@example.org/tiny.git")
    return root


@pytest.fixture
def plain(tmp_path: Path) -> Path:
    root = tmp_path / "plain"
    shutil.copytree(FIXTURE, root)
    return root


def _regular(root: Path) -> list[Path]:
    return [p for p in root.rglob("*") if ".git" not in p.parts and p.is_file() and not p.is_symlink()]


def _head(root: Path) -> str:
    return _git(root, "rev-parse", "HEAD").strip()


def test_a_plain_directory_hashes_like_its_commit(checkout: Path, plain: Path) -> None:
    expected = _git(checkout, "rev-parse", "HEAD^{tree}").strip()
    assert tree.directory_tree(plain)[0] == expected
    assert tree.snapshot(plain, COMMIT, "https://example.org/tiny")[0].tree == expected


def test_a_plain_directory_hash_includes_ignored_files(tmp_path: Path) -> None:
    root = tmp_path / "plain"
    shutil.copytree(FIXTURE, root)
    before = tree.directory_tree(root)[0]
    (root / ".gitignore").write_text("*.o\n")
    with_ignore = tree.directory_tree(root)[0]
    (root / "a.o").write_text("object\n")
    assert len({before, with_ignore, tree.directory_tree(root)[0]}) == 3
    assert "a.o" in tree.directory_tree(root)[1]


def test_a_plain_directory_needs_a_full_commit_and_a_repository(plain: Path) -> None:
    with pytest.raises(tree.TreeError, match="full lowercase object id"):
        tree.snapshot(plain, COMMIT[:12], "https://example.org/tiny")
    with pytest.raises(tree.TreeError, match="full lowercase object id"):
        tree.snapshot(plain, COMMIT + "\n", "https://example.org/tiny")
    with pytest.raises(tree.TreeError, match="repository must be given"):
        tree.snapshot(plain, COMMIT, None)


def test_a_checkout_resolves_the_commit_and_removes_credentials(checkout: Path) -> None:
    head = _head(checkout)
    found, files = tree.snapshot(checkout, head[:10], None)
    assert files == sorted(p.relative_to(checkout).as_posix() for p in _regular(checkout))
    assert found.commit == head
    assert found.tree == _git(checkout, "rev-parse", "HEAD^{tree}").strip()
    assert found.repository == "https://example.org/tiny.git"
    assert tree.snapshot(checkout, head, "https://example.org/other")[0].repository == "https://example.org/other"


def test_a_checkout_must_hold_the_commit(checkout: Path) -> None:
    head = _head(checkout)
    (checkout / "src" / "main.c").write_text("int main(void) { return 1; }\n")
    _git(checkout, "commit", "--quiet", "--all", "--message", "second")
    with pytest.raises(tree.TreeError, match="not at commit"):
        tree.snapshot(checkout, head, None)
    with pytest.raises(tree.TreeError, match="is not in the repository"):
        tree.snapshot(checkout, "f" * 40, None)


@pytest.mark.parametrize("change", ["modified", "untracked", "ignored"])
def test_a_checkout_must_be_clean(checkout: Path, change: str) -> None:
    if change == "modified":
        (checkout / "README.md").write_text("changed\n")
    elif change == "untracked":
        (checkout / "new.c").write_text("int x;\n")
    else:
        (checkout / ".git" / "info" / "exclude").write_text("*.o\n")
        (checkout / "main.o").write_text("object\n")
    with pytest.raises(tree.TreeError, match="scan a clean checkout"):
        tree.snapshot(checkout, _head(checkout), None)


@pytest.mark.parametrize("clean", [True, False])
def test_a_subdirectory_of_a_checkout_is_refused(checkout: Path, clean: bool) -> None:
    if not clean:
        (checkout / "src" / "untracked.c").write_text("int u;\n")
    with pytest.raises(tree.TreeError, match="inside the git working tree .*, not at its top level"):
        tree.snapshot(checkout / "src", _head(checkout), "https://example.org/tiny")


def test_the_regular_files_are_the_blobs_of_the_tree(tmp_path: Path) -> None:
    root = tmp_path / "plain"
    (root / "sub").mkdir(parents=True)
    (root / "LICENSE").write_text("MIT\n")
    (root / "run.sh").write_text("#!/bin/sh\n")
    (root / "run.sh").chmod(0o755)
    (root / "COPYING").symlink_to("LICENSE")
    (root / "sub" / "LICENSE").write_text("BSD\n")
    _git(root / "sub", "init", "--quiet")
    _git(root / "sub", "add", "--all")
    _git(root / "sub", "commit", "--quiet", "--message", "sub")
    assert tree.directory_tree(root)[1] == ["LICENSE", "run.sh"]
