#!/usr/bin/env python3
"""Start a release from develop, or bump the development version in place."""

from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from typing import NamedTuple

if __name__ == "__main__":
    # Even a dry run in a fresh checkout should write nothing.
    sys.dont_write_bytecode = True

from changelog_format import (
    REFERENCE_PATTERN, RELEASE_HEADING_PATTERN, VERSION_CORE, markdown_lines, reference_key, render_notes,
)


CHANGELOG = Path("CHANGELOG.md")
FRAGMENTS = Path("changelog-unreleased")
CHANGE_CATEGORY_ORDER = ("Added", "Changed", "Deprecated", "Removed", "Fixed", "Security")
# Like release headings, category headings start in column zero. An indented
# heading can belong to a list item and must never receive unrelated entries.
CATEGORY_HEADING = re.compile(r"### (.+?)[ \t]*")
FRAGMENT_NAME_PATTERN = re.compile(
    r"changes-(?P<timestamp>[0-9]{8}T[0-9]{6}\.[0-9]{3}Z)-[a-z0-9]+(?:-[a-z0-9]+)*-"
    r"(?P<category>added|changed|deprecated|removed|fixed|security)\.md"
)
INSTRUCTIONS_START = "<!-- changelog-unreleased:instructions"


class ChangelogFragment(NamedTuple):
    path: Path
    original: str
    category: str
    bullets: tuple[str, ...]


def git(*args, input=None):
    return subprocess.check_output(["git", *args], text=True, input=input).strip()


def read_file(path):
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"Expected a regular file at {path}.")
    return path.read_bytes().decode("utf-8")


def package_version(path, data):
    # Change only Kakuji, even when a dependency has the same version.
    matches = list(re.finditer(r'^name = "kakuji"\r?\nversion = "([^"\r\n]+)"\r?$', data, re.M))
    if len(matches) != 1:
        raise SystemExit(f"Expected one Kakuji version in {path}.")
    start, end = matches[0].span(1)
    return data[:start], data[start:end], data[end:]


def next_version(current, kind):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?", current):
        raise SystemExit(f"Unsupported version {current}")
    core, _, suffix = current.partition("-")
    major, minor, patch = map(int, core.split("."))
    if kind == "major":
        return f"{major + 1}.0.0"
    if kind == "minor":
        return f"{major}.{minor + 1}.0"
    if kind == "dev":
        return f"{major}.{minor}.{patch + 1}-dev"
    return core if suffix == "dev" else f"{major}.{minor}.{patch + 1}"


def parse_release_date(value: str) -> date:
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value) is not None:
        try:
            return date.fromisoformat(value)
        except ValueError:
            pass
    raise argparse.ArgumentTypeError("The release date must be a valid YYYY-MM-DD date.")


def load_changelog_fragments(directory):
    try:
        mode = directory.lstat().st_mode
    except FileNotFoundError:
        return ()
    if not stat.S_ISDIR(mode):
        raise SystemExit(f"Expected a real directory at {directory}.")
    return tuple(parse_changelog_fragment(path=path, content=read_file(path))
                 for path in sorted(directory.iterdir())
                 if path.name.startswith("changes-") and path.name.endswith(".md"))


def parse_changelog_fragment(*, path: Path, content: str) -> ChangelogFragment:
    """Parse one category and paragraph-style items for a single topic."""
    match = FRAGMENT_NAME_PATTERN.fullmatch(path.name)
    if match is None:
        raise SystemExit(f"Invalid changelog fragment filename: {path}. "
                         "Expected changes-YYYYMMDDTHHMMSS.sssZ-<topic>-<category>.md")
    try:
        datetime.strptime(match.group("timestamp"), "%Y%m%dT%H%M%S.%fZ")
    except ValueError as exc:
        raise SystemExit(f"Invalid UTC creation time in changelog fragment: {path}") from exc
    normalized = content.replace("\r\n", "\n")
    # splitlines() recognizes more than LF/CRLF. Reject those separators rather
    # than disagreeing with Markdown about where the item's boundaries are.
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f\x85\u2028\u2029\ufeff]", normalized):
        raise SystemExit(f"Invalid control character or BOM in changelog fragment: {path}")
    lines = iter(normalized.split("\n"))
    heading = next((line.rstrip(" \t") for line in lines if line.strip()), "")
    if heading not in {f"### {name}" for name in CHANGE_CATEGORY_ORDER}:
        raise SystemExit(f"Invalid category heading in changelog fragment: {path}")
    category = heading[4:]
    if category.lower() != match.group("category"):
        raise SystemExit(f"Changelog fragment filename category does not match its heading: {path}")
    if next(lines, "").strip():
        raise SystemExit(f"Expected a blank line after the fragment heading: {path}")
    items: list[list[str]] = []
    continuation = False
    for line in lines:
        if not line.strip():
            continuation = False
            continue
        if line.startswith("- ") and line[2:].strip() and not line[2:3].isspace():
            items.append([line])
            continuation = True
        elif continuation and line.startswith("  ") and not line[2:3].isspace():
            items[-1].append(line)
        else:
            raise SystemExit(f"Use nonempty - bullets with indented continuation lines: {path}")
        prose = line[2:].strip()
        # Restrict fragments to inline Markdown. Legacy Unreleased notes still
        # accept paragraphs, nested structure, comments and code examples.
        if (re.match(r"(?:#{1,6}(?:[ \t]|$)|[-+*](?:[ \t]|$)|[0-9]+[.)](?:[ \t]|$)|>|~{3,}|\[[^\]]+\]:)", prose)
                or re.fullmatch(r"[-=*_]{3,}|\[[ xX]\]", prose)):
            raise SystemExit(f"Only inline Markdown and wrapped prose are allowed in a fragment bullet: {path}")
        ticks = re.match(r"(`{3,})(.*)", prose)
        if ticks is not None and re.search(r"(?<!`)" + re.escape(ticks.group(1)) + r"(?!`)", ticks.group(2)) is None:
            raise SystemExit(f"Fenced blocks are not allowed in a fragment bullet: {path}")
    if not items:
        raise SystemExit(f"Expected at least one nonempty - bullet in changelog fragment: {path}")
    bullets = tuple("\n".join(item) for item in items)
    for item, bullet in zip(items, bullets):
        try:
            visible = markdown_lines(content=bullet)
        except SystemExit as exc:
            raise SystemExit(f"Invalid Markdown in changelog fragment {path}: {exc}") from exc
        if visible != list(enumerate(item)):
            raise SystemExit(f"Comments and fenced blocks are not allowed in changelog fragments: {path}")
    return ChangelogFragment(path=path, original=content, category=category, bullets=bullets)


def split_unreleased_instructions(*, content: str) -> tuple[str, str]:
    """Keep the explicitly marked leading comment, not arbitrary HTML comments."""
    lines = content.splitlines(keepends=True)
    visible = dict(markdown_lines(content=content))
    markers = [i for i, line in enumerate(lines)
               if re.match(r" {0,3}" + re.escape(INSTRUCTIONS_START) + r"(?:[ \t\r\n]|-->|$)", line)
               and i in visible and visible[i] != line.rstrip("\r\n")]
    if not markers:
        return "", content
    first = next((i for i, line in enumerate(lines) if line.strip()), len(lines))
    if len(markers) != 1 or markers[0] != first:
        raise SystemExit("The changelog-unreleased instructions comment must occur once, at the start of Unreleased.")
    if lines[first].strip() != INSTRUCTIONS_START:
        raise SystemExit("Put the changelog-unreleased instructions opening marker on its own line.")
    end = first + 1
    while end < len(lines) and "-->" not in lines[end]:
        if "<!--" in lines[end]:
            raise SystemExit("Nested comments are not allowed in changelog-unreleased instructions.")
        end += 1
    if end == len(lines) or lines[end].strip() != "-->":
        raise SystemExit("Close the changelog-unreleased instructions with --> on its own line.")
    return "".join(lines[first:end + 1]), "".join(lines[:first] + lines[end + 1:])


def merge_changelog_fragments(*, content: str, fragments: tuple[ChangelogFragment, ...], newline: str) -> str:
    if not fragments:
        return content
    grouped: dict[str, list[str]] = {}
    # Fixed-width UTC filenames sort chronologically; topic breaks timestamp ties.
    for fragment in sorted(fragments, key=lambda item: item.path.name):
        grouped.setdefault(fragment.category, []).extend(bullet.replace("\n", newline) for bullet in fragment.bullets)
    lines = content.splitlines(keepends=True)
    visible = markdown_lines(content=content)
    categories = [(index, heading[1]) for index, text in visible
                  if (heading := CATEGORY_HEADING.fullmatch(text))]
    edits: list[tuple[int, str]] = []
    for position, (start, name) in enumerate(categories):
        bullets = grouped.pop(name, None)
        if bullets is None:
            continue
        end = categories[position + 1][0] if position + 1 < len(categories) else len(lines)
        # A subheading may be nested in a list item. Inserting immediately
        # before it could steal that item's remaining text. Prepend to the whole
        # category body instead, preserving the legacy block without splitting it.
        has_subsection = any(start < i < end and re.match(r"(?:#{4,6}| {1,3}#{3,6})(?:[ \t]|$)", text)
                             for i, text in visible)
        insertion = start + 1 if has_subsection else end
        edits.append((insertion, newline.join(bullets)))
    for index, body in reversed(edits):
        before = "".join(lines[:index]).rstrip("\r\n")
        after = "".join(lines[index:]).lstrip("\r\n")
        content = before + newline + newline + body + newline + newline + after
        lines = content.splitlines(keepends=True)
    for name in CHANGE_CATEGORY_ORDER:
        if name in grouped:
            content = (content.rstrip("\r\n") + newline + newline if content.strip("\r\n") else "") + (
                f"### {name}" + newline + newline + newline.join(grouped[name]) + newline
            )
    return content


def published_notes(content):
    try:
        return render_notes(content=content)
    except ValueError as exc:
        raise SystemExit(f"Cannot publish CHANGELOG.md: {exc}") from exc


def check_unreleased(content):
    categories = set()
    has_notes = False
    for _, text in markdown_lines(content=content):
        category = CATEGORY_HEADING.fullmatch(text)
        if category:
            name = category[1]
            if name not in CHANGE_CATEGORY_ORDER or name in categories:
                raise SystemExit(f"Invalid or duplicate Unreleased category: {name}")
            categories.add(name)
            continue
        # Empty list items, headings and horizontal rules are not release notes.
        if re.fullmatch(r"([-*_])(?:[ \t]*\1){2,}", text.strip()):
            continue
        prose = re.sub(r"^\s*(?:[-+*]|[0-9]+[.)])(?:[ \t]+|$)(?:\[[ xX]\][ \t]*)?", "", text).strip()
        if prose and not re.match(r"^#{1,6}(?:[ \t]|$)", prose) and not re.fullmatch(r"([-*_])(?:[ \t]*\1){2,}", prose):
            has_notes = True
    return has_notes


def prepare_changelog(*, content, next_version, release_date, allow_empty, fragments=()):
    # Reuse the publication checks for release order, dates and the reference footer.
    if not re.fullmatch(VERSION_CORE, next_version):
        raise SystemExit(f"Unsupported release version: {next_version}")
    published_notes(content)
    lines = content.splitlines(keepends=True)
    visible = markdown_lines(content=content)
    start = next(i for i, text in visible if text.rstrip() == "## [Unreleased]") + 1
    newline = "\r\n" if lines[start - 1].endswith("\r\n") else "\n"
    end = len(lines)
    latest = None
    for i, text in visible:
        heading = RELEASE_HEADING_PATTERN.fullmatch(text.rstrip())
        if heading and latest is None:
            end, latest = i, heading[1]
            if tuple(map(int, next_version.split("."))) <= tuple(map(int, latest.split("."))):
                raise SystemExit(f"{next_version} must be newer than the latest changelog release, {latest}.")
            if release_date < date.fromisoformat(heading[2]):
                raise SystemExit("The release date must not precede the latest changelog release date.")

        link = REFERENCE_PATTERN.fullmatch(text)
        if not link:
            continue
        end = min(end, i)
        key = reference_key(label=link[1])
        if key == next_version:
            raise SystemExit(f"A changelog link for {key} already exists.")
        if re.fullmatch("v" + VERSION_CORE, key):
            raise SystemExit(f"Changelog version link labels must omit the v prefix: [{link[1]}]")
        if key != "unreleased":
            continue
        # Edit just the base tag. Preserve the destination branch, title and spacing.
        target = re.match(r" {0,3}\[[^\]]+\]:[ \t]+<?([^<>\s]+/compare/)([^<>\s]+)\.\.\.[^<>\s]+", text)
        if not target or not latest or target[2] != f"v{latest}":
            raise SystemExit("The Unreleased comparison link must start at the latest changelog tag.")
        before, after = target.span(2)
        lines[i] = (lines[i][:before] + f"v{next_version}" + lines[i][after:].rstrip("\r\n") + newline
                    + f"[{next_version}]: {target[1]}{target[2]}...v{next_version}" + newline)

    instructions, notes = split_unreleased_instructions(content="".join(lines[start:end]))
    if not check_unreleased(notes) and not fragments and not allow_empty:
        raise SystemExit("Unreleased has no release notes. Add a changelog entry or use --allow-empty-changelog.")
    notes = merge_changelog_fragments(content=notes, fragments=fragments, newline=newline)
    prefix = "".join(lines[:start]).rstrip("\r\n") + newline * 2
    parts = [instructions, f"## [{next_version}] - {release_date}", notes]
    section = (newline * 2).join(part.strip("\r\n") for part in parts if part.strip("\r\n"))
    return prefix + section + newline * 2 + "".join(lines[end:])


def ensure_tracked(inputs, fragments):
    # git status omits ignored, sparse and assume-unchanged entries. Do not
    # consume local-only notes or omit a tracked note missing from this checkout.
    names = {path.as_posix() for path in inputs}
    names.update(fragment.path.as_posix() for fragment in fragments)
    paths = [*inputs]
    if CHANGELOG in inputs:
        paths.append(":(glob)changelog-unreleased/changes-*.md")
    records = git("ls-files", "-v", "-z", "--", *paths)
    if set(records.split("\0")) - {""} != {"H " + name for name in names}:
        raise SystemExit("Release files and changelog fragments must all be tracked and visible to Git.")


def replace_file(path, content):
    # A failed write should leave the previous contents intact.
    mode = stat.S_IMODE(path.stat().st_mode)
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(content.encode("utf-8"))
        temporary.chmod(mode)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def commit_release(inputs, changes, fragments, branch, new, base):
    def check_checkout(expected_branch):
        if git("branch", "--show-current") != expected_branch or git("rev-parse", "HEAD") != base:
            raise SystemExit("Branch or HEAD changed during release preparation.")
        # Only the recorded Linux revision matters, including on case-insensitive filesystems.
        if git("status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=dirty"):
            raise SystemExit("Working tree or index changed. Commit or stash pending changes first.")
        ensure_tracked(inputs, fragments)

    def check_fragments():
        if CHANGELOG in inputs and load_changelog_fragments(FRAGMENTS) != fragments:
            raise SystemExit("Changelog fragments changed during preparation.")

    check_checkout("develop")
    if branch != "develop":
        git("switch", "-c", branch)
        # A checkout hook can change the index or HEAD without touching any files.
        check_checkout(branch)
    # Recheck after checkout hooks, and again before deleting any entries.
    if any(read_file(path) != data for path, data in inputs.items()):
        raise SystemExit("Release inputs changed during preparation. Review the working tree.")
    check_fragments()
    for path, data in changes.items():
        replace_file(path, data)
    check_fragments()
    for fragment in fragments:
        fragment.path.unlink()
    paths = [*changes, *(fragment.path for fragment in fragments)]
    # Keep the commit scoped to the release, even for a long list of entries.
    print(git("commit", "-m", f"bump: {new}", "-m", "Co-authored-by: Codex <codex@openai.com>",
              "--pathspec-from-file=-", "--pathspec-file-nul", input="".join(p.as_posix() + "\0" for p in paths)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "kind", choices=["major", "minor", "patch", "dev"],
        help="dev starts the next patch on develop. patch finalizes a -dev version or bumps the patch.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview the release without changing Git or files.")
    parser.add_argument("--date", type=parse_release_date, help="UTC release date in YYYY-MM-DD (default: today).")
    parser.add_argument("--allow-empty-changelog", action="store_true", help="Allow a release with no notable changes.")
    args = parser.parse_args()
    if args.kind == "dev" and (args.date or args.allow_empty_changelog):
        parser.error("--date and --allow-empty-changelog are only valid for major, minor, or patch releases.")
    os.chdir(Path(__file__).resolve().parents[1])
    if git("branch", "--show-current") != "develop":
        raise SystemExit("Start on the develop branch.")
    base = git("rev-parse", "HEAD")

    manifest, lock = Path("Cargo.toml"), Path("Cargo.lock")
    inputs = {path: read_file(path) for path in (manifest, lock)}
    files = {path: package_version(path, data) for path, data in inputs.items()}
    current = files[manifest][1]
    if current != files[lock][1]:
        raise SystemExit("Cargo.toml and Cargo.lock disagree on the Kakuji version.")
    new = next_version(current, args.kind)
    changes = {path: before + new + after for path, (before, _, after) in files.items()}

    branch = "develop" if args.kind == "dev" else f"release/{new}"
    print(f"{current} -> {new} on {branch}")
    fragments = ()
    if branch != "develop":
        if git("branch", "--list", branch):
            raise SystemExit(f"Branch {branch} already exists.")
        if git("tag", "--list", f"v{new}"):
            raise SystemExit(f"Tag v{new} already exists.")
        released = args.date or datetime.now(timezone.utc).date()
        inputs[CHANGELOG] = read_file(CHANGELOG)
        fragments = load_changelog_fragments(FRAGMENTS)
        changes[CHANGELOG] = prepare_changelog(
            content=inputs[CHANGELOG], next_version=new, release_date=released,
            allow_empty=args.allow_empty_changelog, fragments=fragments,
        )
        notes = published_notes(changes[CHANGELOG])[f"v{new}"]
        print(f"Changelog release: {new} - {released} (UTC)")
        for fragment in fragments:
            print(f"Consume and delete {fragment.path}")
        if args.dry_run:
            print("Planned release notes:\n" + notes)
    print(f"Commit {', '.join(map(str, changes))} with message 'bump: {new}'")
    if args.dry_run:
        print("Dry run only. No files or branches were changed.")
        return
    commit_release(inputs, changes, fragments, branch, new, base)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode)
    except (OSError, UnicodeError) as error:
        raise SystemExit(str(error))
