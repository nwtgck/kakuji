# Release notes

[CHANGELOG.md](../CHANGELOG.md) records published versions. During development,
follow [the entry guidelines](../changelog-unreleased/AGENTS.md) and commit a
separate Markdown file for each topic and category with the implementation.
Review what changed since the previous release, including any breaking changes.
Edit the entry if the feature changes and remove it if the change is reverted.

## Prepare a release

Use Python 3.10 or later and Git. From `develop`, preview the result first.

```sh
./scripts/release_start.py minor --dry-run
./scripts/release_start.py minor
```

The second command requires a clean working tree. It creates `release/X.Y.Z`,
updates the Kakuji version in `Cargo.toml` and `Cargo.lock`, and collects entries
in `CHANGELOG.md`. It commits those files and the deletion of the collected
entries together. Tagging, pushing and publishing are separate steps.

- `major` and `minor` increment the specified part and reset lower parts to zero.
- `patch` finalizes a `-dev` version or increments the patch number.
- Releases use today's UTC date. Use `--date YYYY-MM-DD` to choose a different
  date, or `--allow-empty-changelog` for a release with no notable changes.
- `dev` increments the patch number, appends `-dev` and stays on `develop`.
  It leaves the changelog and all pending entries alone.

## Publish and correct notes

On a `vX.Y.Z` push, [Build](../.github/workflows/build.yml) requires that version
in the tagged changelog. It uses the corresponding section from `develop` if
already available. The published Markdown includes the comparison link, when
present, and the [build attestation](../docs/distribution/attestation.md).
A suffixed tag creates a draft with the attestation link alone.

**The first push of this workflow to `develop` also updates older releases.**
The copy of `CHANGELOG.md` on `develop` is the source of truth.
[Sync release notes](../.github/workflows/sync-release-notes.yml) compares
all published stable releases with `CHANGELOG.md` whenever the changelog,
renderer or sync workflow changes on `develop`. It replaces only differing
bodies and preserves existing build attestation links. It skips drafts,
prereleases and versions missing from the changelog. It never creates a
release or changes its assets, tag or title.

After publishing a stable release, Build runs the same sync again to catch
missed corrections. It skips this step for drafts and when `develop` has no
changelog yet. If only the sync fails, the new release is already public.
Re-run the failed job or run the sync manually. Do not recreate the release.

To correct published notes, edit the relevant section of `CHANGELOG.md` on
`develop`. The next sync can overwrite direct edits on GitHub.

For a preview, run **Sync release notes** manually on `develop` with the
default dry run and inspect the `release-note-plan-<run>-<attempt>` artifact.
The planner runs offline. All GitHub operations are visible in the workflows.

## Test locally

```sh
python3 -B -m unittest discover -s scripts/tests
```

The tests use temporary Git repositories and local release snapshots.
