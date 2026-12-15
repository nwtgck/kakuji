Kakuji

Run Linux ARM64 images as an ordinary user. The guest kernel, init program
and browser GUI are embedded in the kakuji executable. No daemon is required.

Try it from this directory

    ./kakuji --version
    ./kakuji run --image alpine:3 sh

The second command downloads Alpine on first use. Type exit to end the guest.
To run offline, supply a local Linux ARM64 image instead.

    ./kakuji run ./app.tar
    ./kakuji run ./app.kakuji

Installation

    Put the kakuji executable on your PATH. If extraction removed its
    execute permission, run chmod +x kakuji first.

Licenses and source

    The kakuji executable includes a modified Linux kernel. You may copy,
    modify and redistribute the executable as a whole under the GNU General
    Public License version 2 only (GPL-2.0-only). It comes without warranty.
    See LICENSES/linux/LICENSES/preferred/GPL-2.0 for the full terms.

    Kakuji's original source code is available under the MIT License in
    LICENSE. The Linux kernel, overlay and patches are covered by GPLv2.
    Third-party components retain their own licenses. See LICENSES/ for
    their notices and LICENSES/wland/NOTICE for the viewer's source.

    For the corresponding source, download kakuji-source-with-linux.tar.gz
    from the same release or Actions run. Both archives include REVISIONS
    with the Kakuji, Linux and Graviola commits. Build instructions are
    in docs/development.md in the source archive.

    https://github.com/nwtgck/kakuji/releases
    https://github.com/nwtgck/kakuji/actions/workflows/build.yml
