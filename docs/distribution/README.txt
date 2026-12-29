Kakuji

Run Linux ARM64 images as an ordinary user. The guest kernel and init program
are embedded in the executable. No daemon is required.

Windows x64 and ARM64

    .\kakuji.exe --version
    .\kakuji.exe run .\app.tar -- uname -m
    .\kakuji.exe prepare .\app.tar -o .\app.kakuji
    .\kakuji.exe run .\app.kakuji

    Supply a local Linux ARM64 image. Input and output use pipes. The
    temporary disk defaults to 256 MiB. Guest changes disappear on exit.
    The Windows build omits registry downloads, container commands, PTYs,
    host mounts, external networking, Control and the browser GUI.

Linux and macOS

    ./kakuji --version
    ./kakuji run --image alpine:3 sh

    The second command downloads Alpine on first use. Type exit to end
    the guest. To run offline, supply a local Linux ARM64 image instead.

    ./kakuji run ./app.tar
    ./kakuji run ./app.kakuji

Installation

    Move kakuji or kakuji.exe to a directory on your PATH. On Linux and
    macOS, run chmod +x kakuji if extraction removed execute permission.

Verify your download

    For official Kakuji builds, verify the executable with GitHub CLI
    before running it. Manual workflow runs do not issue attestations.

    gh attestation verify ./kakuji --repo nwtgck/kakuji

    On Windows, use .\kakuji.exe. To verify a specific release and commit,
    see docs/distribution/attestation.md

Licenses and source

    The kakuji executable includes a modified Linux kernel. You may copy,
    modify and redistribute the executable as a whole under the GNU General
    Public License version 2 only (GPL-2.0-only). It comes without warranty.
    See LICENSES/linux/LICENSES/preferred/GPL-2.0 for the full terms.

    Kakuji's original source code is available under the MIT License in
    LICENSE. The Linux kernel, overlay and patches are covered by GPLv2.
    Third-party components retain their own licenses. See LICENSES/ for
    their notices and LICENSES/wland/NOTICE for the browser viewer sources.
    LICENSES/wayland-protocols.txt contains the protocol authors' notices.
    The shared notices include LICENSES/windows/ for the LLVM and
    MinGW-w64 components used by the Windows builds.

    For the corresponding source, download kakuji-source-with-linux.tar.gz
    from the same release or Actions run. Both archives include REVISIONS
    with the Kakuji, Linux, Graviola, crosvm, MinGW-w64 and wland commits.
    Build instructions are in docs/development.md in the source archive.

    https://github.com/nwtgck/kakuji/releases
    https://github.com/nwtgck/kakuji/actions/workflows/build.yml
