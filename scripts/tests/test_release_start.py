"""Run the release command only in disposable, local Git repositories."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[1]
ENTRY = "changelog-unreleased/changes-20261228T123456.789Z-repl-fixed.md"
FRAGMENT = "### Fixed\n\n- Preserve REPL history.\n"
HISTORY = """# Changelog

## [Unreleased]

<!-- changelog-unreleased:instructions
Keep this comment.
-->

## [0.4.0] - 2026-12-25

- Previous release.

[Unreleased]: https://github.com/nwtgck/kakuji/compare/v0.4.0...develop
"""
CARGO = 'name = "kakuji"\r\nversion = "0.4.1-dev"\r\n'
OTHER = 'name = "another"\r\nversion = "0.4.1-dev"\r\n'


class ReleaseStartTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        (self.root / "scripts").mkdir()
        for script in ["release_start.py", "changelog_format.py"]:
            shutil.copyfile(SCRIPTS / script, self.root / "scripts" / script)
        self.write("Cargo.toml", "[package]\r\n" + CARGO)
        self.write("Cargo.lock", "[[package]]\r\n" + OTHER + "[[package]]\r\n" + CARGO)
        self.write("CHANGELOG.md", HISTORY)
        self.write("changelog-unreleased/AGENTS.md", "Keep this file.\n")
        self.git("init", "-qb", "develop")
        self.git("config", "user.name", "Release test")
        self.git("config", "user.email", "release@example.invalid")
        self.git("config", "core.autocrlf", "false")
        self.commit()

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, env=self.env, text=True).strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "test: prepare release inputs",
                 "-m", "Co-authored-by: Codex <codex@openai.com>")

    def write(self, path, content):
        path = self.root / path
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(content.encode())

    def release(self, *args, ok=True):
        proc = subprocess.run([sys.executable, "scripts/release_start.py", *args],
                              cwd=self.root, env=self.env, text=True, capture_output=True)
        self.assertEqual(proc.returncode == 0, ok, proc.stdout + proc.stderr)
        return proc.stdout if ok else proc.stderr

    def state(self):
        files = {p: p.read_bytes() for p in self.root.rglob("*")
                 if ".git" not in p.relative_to(self.root).parts and p.is_file() and not p.is_symlink()}
        return self.git("show-ref", "--head"), self.git("status", "--porcelain"), files

    def reject(self, *args):
        before = self.state()
        error = self.release(*args, ok=False)
        self.assertEqual(self.state(), before)
        return error

    def test_release_commits_only_versions_notes_and_consumed_files(self):
        self.write(ENTRY, FRAGMENT)
        self.write("changelog-unreleased/archive/changes-invalid.md", "Ignored\n")
        self.commit()
        self.release("patch", "--date", "2026-12-29")
        self.assertEqual(self.git("branch", "--show-current"), "release/0.4.1")
        self.assertEqual(self.git("log", "-1", "--format=%s"), "bump: 0.4.1")
        self.assertIn("Co-authored-by: Codex <codex@openai.com>", self.git("log", "-1", "--format=%B"))
        self.assertEqual(set(self.git("diff", "--name-only", "HEAD^", "HEAD").splitlines()),
                         {"Cargo.toml", "Cargo.lock", "CHANGELOG.md", ENTRY})
        self.assertFalse((self.root / ENTRY).exists())
        self.assertEqual(self.git("show", "develop:" + ENTRY), FRAGMENT.strip())
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertEqual(self.git("tag"), "")
        for path in ["Cargo.toml", "Cargo.lock"]:
            data = (self.root / path).read_bytes()
            self.assertIn(CARGO.replace("-dev", "").encode(), data)
        self.assertIn(OTHER.encode(), data)
        log = (self.root / "CHANGELOG.md").read_text()
        self.assertIn("## [0.4.1] - 2026-12-29\n\n" + FRAGMENT, log)
        self.assertIn("compare/v0.4.1...develop", log)
        self.assertIn("compare/v0.4.0...v0.4.1", log)

    def test_preview_includes_untracked_entries_and_changes_nothing(self):
        self.write(ENTRY, FRAGMENT)
        before = self.state()
        for kind, version in [("major", "1.0.0"), ("minor", "0.5.0"), ("patch", "0.4.1")]:
            out = self.release(kind, "--dry-run")
            self.assertIn(f"-> {version} on release/{version}", out)
            self.assertIn(FRAGMENT, out)
            self.assertIn(ENTRY, out)
            self.assertIn("[Full Changelog]", out)
            self.assertNotIn("Keep this comment", out)
            self.assertEqual(self.state(), before)
        self.git("config", "status.showUntrackedFiles", "no")
        self.assertIn("stash", self.reject("patch"))

    def test_dev_skips_the_changelog_and_fragments(self):
        self.write(ENTRY, "Invalid")
        self.commit()
        self.reject("dev", "--allow-empty-changelog")
        self.reject("dev", "--date", "2026-12-29")
        self.release("dev")
        self.assertEqual(self.git("branch", "--show-current"), "develop")
        self.assertEqual(self.git("log", "-1", "--format=%s"), "bump: 0.4.2-dev")
        self.assertEqual(self.git("diff", "--name-only", "HEAD^", "HEAD"), "Cargo.lock\nCargo.toml")

    def test_invalid_input_fails_before_creating_the_branch(self):
        self.reject("patch")
        self.reject("patch", "--allow-empty-changelog", "--date", "2026-12-24")
        self.reject("patch", "--allow-empty-changelog", "--date", "2026-02-29")
        self.write(ENTRY, FRAGMENT.replace("Fixed", "Added"))
        self.commit()
        self.reject("patch", "--allow-empty-changelog")
        self.write(ENTRY, FRAGMENT + "- " + "é" * 63000)
        self.commit()
        self.assertIn("size limit", self.reject("patch"))
        self.write(ENTRY, FRAGMENT)
        self.write("Cargo.lock", CARGO.replace("-dev", ""))
        self.commit()
        self.assertIn("disagree", self.reject("patch"))

    def test_release_checks_existing_refs_before_empty_opt_in(self):
        self.git("tag", "v0.4.1")
        self.git("branch", "release/0.5.0")
        for kind in ("patch", "minor"):
            self.assertIn("already exists", self.reject(kind, "--allow-empty-changelog"))
        self.release("major", "--allow-empty-changelog")
        self.assertEqual(self.git("branch", "--show-current"), "release/1.0.0")
        self.assertIn("develop", self.reject("dev"))

    def test_git_hidden_files_are_never_consumed(self):
        self.write(".gitignore", "changes-*.md\n")
        self.commit()
        self.write(ENTRY, FRAGMENT)
        self.assertIn("tracked", self.reject("patch"))
        self.git("add", "-f", ENTRY)
        self.commit()
        self.git("update-index", "--assume-unchanged", ENTRY)
        self.write(ENTRY, FRAGMENT + "- This is only local.\n")
        self.assertIn("tracked", self.reject("patch"))
        self.git("update-index", "--no-assume-unchanged", ENTRY)
        self.git("update-index", "--skip-worktree", ENTRY)
        (self.root / ENTRY).unlink()
        self.assertIn("tracked", self.reject("patch", "--allow-empty-changelog"))

    def checkout_hook(self, script):
        hook = ".git/hooks/post-checkout"
        self.write(hook, f"#!/bin/sh\nset -e\n{script}\n")
        (self.root / hook).chmod(0o755)

    def test_checkout_hook_cannot_silently_change_a_collected_entry(self):
        self.write(ENTRY, FRAGMENT)
        self.commit()
        self.checkout_hook(f"echo '- Later edit.' >> {ENTRY}")
        self.assertIn("changed", self.release("patch", ok=False))
        self.assertIn("Later edit.", (self.root / ENTRY).read_text())
        self.assertEqual(self.git("diff", "--name-only"), ENTRY)

    def test_checkout_hook_cannot_discard_a_staged_edit(self):
        self.write(ENTRY, FRAGMENT)
        self.commit()
        base = self.git("rev-parse", "HEAD")
        self.checkout_hook(f"echo '- Staged edit.' >> {ENTRY}\ngit add -- {ENTRY}\ngit show HEAD:{ENTRY} > {ENTRY}")
        self.assertIn("changed", self.release("patch", ok=False))
        self.assertEqual(self.git("rev-parse", "HEAD"), base)
        self.assertIn("Staged edit.", self.git("show", ":" + ENTRY))
        self.assertEqual((self.root / ENTRY).read_text(), FRAGMENT)

    def test_checkout_hook_cannot_redirect_the_release_to_develop(self):
        self.write(ENTRY, FRAGMENT)
        self.commit()
        base = self.git("rev-parse", "HEAD")
        self.checkout_hook("git -c core.hooksPath=/dev/null switch -q develop")
        self.assertIn("changed", self.release("patch", ok=False))
        self.assertEqual(self.git("rev-parse", "develop"), base)
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_checkout_hook_cannot_change_release_base_with_a_clean_tree(self):
        self.write(ENTRY, FRAGMENT)
        self.commit()
        self.checkout_hook("git commit -q --allow-empty -m 'test: change release base' "
                           "-m 'Co-authored-by: Codex <codex@openai.com>'")
        self.assertIn("changed", self.release("patch", ok=False))
        self.assertEqual(self.git("log", "-1", "--format=%s"), "test: change release base")
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_submodule_working_files_are_ignored_but_revision_changes_are_not(self):
        path = "kernel/linux"
        self.git("init", "-qb", "main", path)
        self.write(".gitmodules", f'[submodule "linux"]\n\tpath = {path}\n\turl = ./linux\n')
        self.write(path + "/Makefile", "VERSION = 7\n")
        self.git("-C", path, "add", "Makefile")
        commit = ("-C", path, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                  "commit", "-qam", "test: set Linux version", "-m", "Co-authored-by: Codex <codex@openai.com>")
        self.git(*commit)
        rev = self.git("-C", path, "rev-parse", "HEAD")
        self.git("update-index", "--add", "--cacheinfo", f"160000,{rev},{path}")
        self.commit()
        self.write(path + "/Makefile", "VERSION = 8\n")
        self.release("dev")
        self.git(*commit)
        self.assertIn("stash", self.reject("dev"))
