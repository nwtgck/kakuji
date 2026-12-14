#!/usr/bin/env python3
"""Start a release from develop, or bump the development version in place."""

import argparse
import os
from pathlib import Path
import re
import subprocess


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def package_version(path):
    # Match only Kakuji, even when a dependency has the same version.
    if path.is_symlink() or not path.is_file():
        raise SystemExit(f"Expected a regular file at {path}.")
    data = path.read_bytes()
    matches = list(re.finditer(rb'^name = "kakuji"\r?\nversion = "([^"\r\n]+)"\r?$', data, re.M))
    if len(matches) != 1:
        raise SystemExit(f"Expected one Kakuji version in {path}.")
    start, end = matches[0].span(1)
    return data[:start], data[start:end].decode("ascii"), data[end:]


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "kind", choices=["major", "minor", "patch", "dev"],
        help="dev starts the next patch on develop. patch finalizes a -dev version or bumps the patch.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print the plan without changing Git or files.")
    args = parser.parse_args()
    os.chdir(Path(__file__).resolve().parents[1])
    if git("branch", "--show-current") != "develop":
        raise SystemExit("Start on the develop branch.")

    manifest, lock = Path("Cargo.toml"), Path("Cargo.lock")
    files = {path: package_version(path) for path in (manifest, lock)}
    current = files[manifest][1]
    if current != files[lock][1]:
        raise SystemExit("Cargo.toml and Cargo.lock disagree on the Kakuji version.")
    new = next_version(current, args.kind)

    branch = "develop" if args.kind == "dev" else f"release/{new}"
    if branch != "develop":
        if git("branch", "--list", branch):
            raise SystemExit(f"Branch {branch} already exists.")
        if git("tag", "--list", f"v{new}"):
            raise SystemExit(f"Tag v{new} already exists.")
    print(f"{current} -> {new} on {branch}")
    print(f"Commit Cargo.toml and Cargo.lock with message 'bump: {new}'")
    if args.dry_run:
        return

    # Only the recorded Linux revision matters, including on case-insensitive filesystems.
    if git("status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=dirty"):
        raise SystemExit("Commit or stash pending changes first.")
    if branch != "develop":
        git("switch", "-c", branch)
    for path, (before, _, after) in files.items():
        path.write_bytes(before + new.encode("ascii") + after)
    print(git("commit", "-m", f"bump: {new}", "-m", "Co-authored-by: Codex <codex@openai.com>", "--", *files))


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode)
