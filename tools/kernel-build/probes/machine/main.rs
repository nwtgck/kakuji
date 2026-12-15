//! Single-core boot test. The reference and generated executables use
//! identical virtual hardware, with private RAM per instance.
#![forbid(unsafe_code)]

use std::fs;
#[cfg(kernel_translation)]
#[path = "../../../../src/artifacts.rs"]
mod artifacts;

include!("../../../../src/machine/cpu.rs");

fn main() -> std::io::Result<std::process::ExitCode> {
    let image = fs::read("linux.bin")?;
    if std::env::args().nth(1).as_deref() == Some("--emit-kernel") {
        emit::generate(&image)?;
        return Ok(std::process::ExitCode::SUCCESS);
    }
    let fdt = fs::read("board.dtb")?;
    let trace = std::env::args().any(|x| x == "--trace");
    let limit = std::env::args()
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(100_000_000);
    let mut machine = aarch64::Interpreter::new(&image, &fdt, &fs::read("initrd")?);
    if std::env::args().any(|arg| arg == "--disk") {
        machine.attach(block::Block::open(fs::File::open("root.img")?)?);
    }
    let stop = if trace {
        let layout = fs::read("layout.bin")?;
        let pid_offset = u64::from_le_bytes(*layout.first_chunk().expect("Kbuild PID offset"));
        machine.trace(&fs::read_to_string("symbols.txt")?, pid_offset, limit)
    } else {
        machine.run(limit)
    };
    if std::env::args().any(|arg| arg == "--dump-ram") {
        fs::write("ram.bin", machine.ram())?;
    }
    Ok(match stop {
        Stop::PowerOff => std::process::ExitCode::SUCCESS,
        _ => std::process::ExitCode::FAILURE,
    })
}
