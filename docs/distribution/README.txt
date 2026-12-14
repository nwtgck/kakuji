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

    LICENSE covers Kakuji's original code. LICENSES/ contains notices and
    license texts for Linux, musl, Rust, third-party crates and wland.
    REVISIONS identifies the Kakuji and Linux sources used for this build.

    Download kakuji-source-with-linux.tar.gz from the same release or
    Actions run. It includes the Kakuji and Linux sources, dependencies
    and build instructions in docs/development.md. Keep the license
    notices with any copies you share.

    https://github.com/nwtgck/kakuji/releases
    https://github.com/nwtgck/kakuji/actions/workflows/build.yml
