# Verify a Kakuji download

Use [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify) to check
the file before running it. This works with just the installed executable.
For Windows, substitute `.\kakuji.exe`. You can also pass the path to a
release ZIP or the corresponding source archive.

```bash
gh attestation verify ./kakuji --repo nwtgck/kakuji \
  --signer-workflow nwtgck/kakuji/.github/workflows/build.yml \
  --deny-self-hosted-runners
```

Both branch and release builds can pass this check. Builds started with
**Run workflow** (`workflow_dispatch`) do not issue attestations. Identical
files can still match an attestation from another run.

To require a particular release, obtain the expected tag and full commit ID
independently of the download. Set `EXPECTED_REF` to a full ref such as
`refs/tags/vX.Y.Z` and `EXPECTED_COMMIT` to the commit ID. In Bash, run

```bash
gh attestation verify ./kakuji --repo nwtgck/kakuji \
  --signer-workflow nwtgck/kakuji/.github/workflows/build.yml \
  --source-ref "${EXPECTED_REF:?}" --source-digest "${EXPECTED_COMMIT:?}" \
  --deny-self-hosted-runners
```

An attestation ties file contents to a workflow run. A rebuild of the same
commit can produce a different valid attestation. Keep the digest or the
bundle from the run you trust if you need that exact build. A successful
check makes no guarantee about software safety or reproducible builds.

## Check the whole release

1. Download `kakuji-release-integrity.yaml` from the same release. Verify it
   with the command above, replacing `./kakuji` with the YAML file.
2. Compare the SHA-256 of `SHA256SUMS` with its entry in the verified
   `kakuji-release-integrity.yaml`. The [example manifest](attestation-example.yaml)
   only illustrates the format. In a directory containing the five
   ZIPs and `kakuji-source-with-linux.tar.gz`, run
   `sha256sum --strict --check SHA256SUMS` on Linux or
   `shasum -a 256 -c SHA256SUMS` on macOS.
3. For a single platform, the manifest lists the ZIP and the executable
   inside it separately. Compare both their names and their digests. The
   macOS digest covers the executable after code signing.

The source archive includes the final Linux kernel configuration alongside
the committed fragments in `kakuji/kernel/config/`. To check
`guest.linux.config_sha256`, hash the uncompressed bytes and compare the
result with the verified manifest. Its `verification.linux_config` snippet
also performs this comparison. On macOS, use `shasum -a 256` in place of
`sha256sum`.

```bash
set -o pipefail
tar -xOzf kakuji-source-with-linux.tar.gz kakuji/kernel/.config | sha256sum
```

For offline verification, save the bundle from the `attestation-<attempt>`
Actions artifact and a trusted root obtained independently. See
[`--bundle` and `--custom-trusted-root`](https://cli.github.com/manual/gh_attestation_verify).

## Compare the source tree

From a reviewed Git checkout of the expected commit on Linux or macOS, run

```bash
git submodule update --init --depth 1 -- kernel/linux third-party/graviola third-party/crosvm
cargo run --release --locked --manifest-path tools/release-integrity/Cargo.toml -- fingerprint
```

Compare the result to `source.tree_fingerprint.value`. The
[`kakuji-git-tree-sha256-v1` implementation](../../tools/release-integrity/src/tree.rs)
reads committed objects in `git ls-tree -rz --full-tree` order. Each record
contains the Git mode, raw path and lowercase hexadecimal SHA-256, each
terminated by a NUL byte. The fingerprint is the SHA-256 of all records
concatenated in order. Local edits and untracked files have no effect.

- Regular files and symlinks use the Git blob bytes, including a symlink's
  target text.
- Each direct submodule uses its tree fingerprint at the pinned revision.
  A local checkout must be at that revision. CI can read Linux directly
  from a bare Git repository.
- For gitlinks inside those submodules, hash the lowercase ASCII commit ID
  without a trailing newline. Kakuji does not build or fetch those nested
  repositories.

The source archive has its own digest. It packages the Linux source,
selected portions of other submodules, MinGW-w64 sources, vendored Rust
dependencies, GUI assets, notices and the generated kernel configuration.
The workflow checks out wland separately. Its revision appears in
`source.wland_commit` and in the archive's `REVISIONS` file.
See [distribution licenses](licenses.md).

## How the workflow signs a build

The [Build workflow](../../.github/workflows/build.yml) checks a shared
inventory of Linux guest inputs before each platform build. This includes
the guest Wayland server (`guest.inputs_sha256.kakuji-display`) on all five
targets. Only the Linux and macOS executables embed the server. The Linux
smoke tests check the running guest's kernel release and configuration
against the build outputs. After the tests
and Windows smoke checks pass, it assembles the manifest and checksums from
the verified uploads. Manual runs, pushes by Dependabot and pushes to
`dependabot/*` branches stop there. Merging a dependency update into
`develop` triggers a build that signs the merged result.

On other branch and `v*` tag pushes, an isolated job uses
[actions/attest](https://github.com/actions/attest) to attest
13 subjects together. These are the five ZIPs, five executable files, source
archive, `SHA256SUMS` and manifest. Only this job has signing permissions.
It checks the names and digests against the resulting bundle.

On tag pushes, the publication job downloads the eight release assets by
ID, checks them against the signed list, and verifies the tag still points
to the build commit. Exact `vX.Y.Z` tags publish immediately with
[release notes](../../scripts/README.md#publish-and-correct-notes) from
`CHANGELOG.md` and a Build Attestation link. Suffixed tags create drafts
with just the link. Later corrections to the notes preserve that link.
Earlier job results may be reused within a run when the commit and inputs
match. If required artifacts expire, run the full build again. Review any
existing draft or partial upload before retrying publication.

## Updating GitHub Actions

The [lockfile](../../.github/workflows/actions.lock) pins the action versions
in each workflow to specific commits. The [verification workflow](../../.github/workflows/verify-lockfile.yml)
checks those pins against upstream on pull requests and before each build.

Dependabot updates the workflow and lockfile together. After changing action
references manually, run [`gh actions-lock`](https://github.com/github/gh-actions-lock)
from the repository root, then `gh actions-lock --verify`. Review the changed
commits and repository IDs and commit the lockfile with the workflows.
