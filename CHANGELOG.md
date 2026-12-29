# Changelog

See [pending changes](changelog-unreleased/) for the next release.
Release dates use UTC. Dates through 0.4.0 come from the Git tags.

## [Unreleased]

<!-- changelog-unreleased:instructions
Unreleased entries are maintained in changelog-unreleased/.
See changelog-unreleased/AGENTS.md for instructions.
Do not add entries directly here during ordinary development.
-->

## [0.5.0] - 2026-12-29

### Added

- Preview the host resources a command may access without running it. For example,
  `kakuji --show-policy run --image alpine:3` distinguishes registry downloads
  from the guest's outbound network access. Use `--show-policy=json` for JSON.
- Verify the executable with `gh attestation verify ./kakuji --repo nwtgck/kakuji`.
  You can also verify a release ZIP or the corresponding source archive.
  Each release links to its GitHub build attestation.
- Use `kakuji-release-integrity.yaml` to check the source tree, release assets
  and Linux kernel configuration. The source archive includes the final
  configuration at `kakuji/kernel/.config`.
- Read release notes in `CHANGELOG.md` and on GitHub Releases. Contributors can
  add notes in separate Markdown files and preview the next release before publishing.
- Dependabot checks for Cargo, npm and GitHub Actions updates. Contributors
  who change action references manually can run `gh actions-lock` to update
  the workflow lockfile and `gh actions-lock --verify` to check it.
- CI automatically retries the macOS build on branch pushes when GitHub cannot assign a runner.
- Connect a VNC viewer to a Wayland app on Linux or macOS with `kakuji run --vnc 5900 ./firefox.tar -- firefox-esr`.
  Kakuji listens on the loopback address by default. Add `--vnc-password-file PATH`
  to require a password. VNC traffic is unencrypted.
- Set a fixed resolution with `--display-size` or request sharper HiDPI rendering
  with `--display-density 2` when using `kakuji run --gui` or `--vnc`.

### Changed

- Update the guest Linux kernel from 7.3.9 to 7.4.0. Rebuild external kernel modules against the new guest kernel before loading them.
- **Breaking:** On Linux and macOS, `kakuji run --gui` now provides its own Wayland
  display. Run a Wayland app from a standard image, reconnect without closing the
  app, use your host input method and enable audio playback in the browser.
  For a wland image that serves its own viewer, use
  `kakuji run --port 59080=8080 ./wland.tar -- l3afpad` and open `http://127.0.0.1:59080/`.
- When you resize a window in the browser, an outline follows your pointer.
  The guest app redraws at the new size when you pause or release the pointer.
- **Breaking:** On Apple silicon with macOS 15 or later, `kakuji run` now uses
  Apple Hypervisor when available. Use `--no-host-hvf` to keep the software
  CPU and its syscall diagnostics, or `--host-hvf` to require acceleration.
  The local event log records the selected CPU in `host.cpu`.

## [0.4.0] - 2026-12-28

### Added

- Allow outbound UDP from a guest. Use `--allow-tcp` and `--allow-udp` to grant access separately by hostname, IPv4 address or CIDR, with an optional port. Outbound access remains off by default.
- Use `--allow-net '**'` to match all destinations, or `--allow-net '**:443'` to allow only port 443 across all destinations.

### Changed

- **Breaking:** `--allow-net` and `--allow-net-all` now permit both TCP and UDP. Even patch releases may add protocols. For TCP only, use `--allow-tcp` instead of `--allow-net` and `--allow-tcp '**'` instead of `--allow-net-all`.
- **Breaking:** `*.example.com` now matches exactly one subdomain level. To preserve the previous behavior of `--allow-net '*.example.com:443'`, use `--allow-tcp '**.example.com:443'`. This permits TCP on port 443 for subdomains at any depth and excludes `example.com` itself.
- Pipeline TCP transfers and wake a busy Apple Hypervisor guest when network data arrives.

## [0.3.1] - 2026-12-27

### Fixed

- Fix a boot failure with `--host-hvf` when Linux clears the CPU debug locks. If macOS denies VM creation, Kakuji now explains how to sign a local build.

## [0.3.0] - 2026-12-26

### Added

- Run guests with Apple's Hypervisor framework using `--host-hvf` on Apple silicon with macOS 15 or later.
- Use `--disk-fs tmpfs` to keep guest changes in RAM and `--disk` to cap their size.
- Reduce startup work with `--minimal-devices`. This version skips numbered virtual consoles and virtual Wi-Fi radios while keeping pseudoterminals available. The list can change even in patch releases.
- Watch shared files for host edits using inotify on macOS, including on read-only shares.
- Mount SquashFS images, register interpreters with `binfmt_misc`, monitor files with fanotify and simulate bad blocks with the device mapper's `dust` target inside the guest.
- Create VLAN, MACVLAN and IPVLAN interfaces inside the guest.
- Run more ARM64 code on the software CPU, including floating-point conversions to and from half precision and reciprocal estimate instructions.

### Changed

- Reduce memory use on the software CPU by sharing regions of the embedded Linux kernel until the guest writes to them.

### Fixed

- On supported Linux host filesystems, non-root guest users can reopen private files they create on a writable share. Kakuji tracks guest ownership for the lifetime of the mount without changing host ownership.

## [0.2.0] - 2026-12-21

### Added

- Run local Linux ARM64 images and prepare Docker archives on Windows x64 and ARM64. Windows uses separate standard streams and a temporary writable layer.
- Give a guest its own `/dev/kvm` with `--kvm`, even on hosts without KVM. This lets you run another instance of Kakuji inside the guest.
- Use `--host-kvm` on Linux ARM64 hosts with access to KVM. The software CPU remains the default.

## [0.1.0] - 2026-12-19

### Added

- Run Linux ARM64 applications in a fresh guest as an ordinary user on Linux x86-64, Linux ARM64 or Apple silicon. Each guest has its own Linux kernel translated into safe Rust.
- Start from a Docker archive, a registry image or a raw ext4 or Btrfs filesystem. Use `kakuji prepare` to create a reusable `.kakuji` image.
- Keep guest changes in a separate disk file with `--disk-file`, or write directly to a raw filesystem with `--in-place`.
- Share selected host paths, forward TCP and UDP ports, and grant outbound TCP access to specific destinations.
- Experiment with namespaces, cgroups, FUSE, WireGuard and virtual Wi-Fi inside the guest.
- Build and manage images with `kakuji container`, run additional commands with `kakuji exec`, automate guests over the Control protocol and interact with graphical applications in a browser.

[Unreleased]: https://github.com/nwtgck/kakuji/compare/v0.5.0...develop
[0.5.0]: https://github.com/nwtgck/kakuji/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/nwtgck/kakuji/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/nwtgck/kakuji/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/nwtgck/kakuji/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/nwtgck/kakuji/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/nwtgck/kakuji/commits/v0.1.0
