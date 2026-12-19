//! Describe the exact linked arm64 kernel to the optional diagnostic reader.
use crate::diagnostic::Required as _;
use crate::error::{BuildResult, ensure};
use object::{Object, ObjectSection, ObjectSymbol};
use std::fs;
use std::io::Write as _;
use std::path::Path;

fn names(header: &str) -> BuildResult<Vec<Option<&str>>> {
    let mut names = Vec::new();
    for body in header
        .lines()
        .filter_map(|s| s.strip_prefix("#define __NR_"))
    {
        let mut fields = body.split_whitespace();
        let name = fields.next().or_invariant("Missing syscall name")?;
        let index: usize = fields
            .next()
            .or_invariant("Missing syscall number")?
            .parse()?;
        ensure!(
            index <= 65536
                && fields.next().is_none()
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "Invalid Linux syscall definition: {body}"
        );
        if name == "syscalls" {
            ensure!(
                index >= names.len() && !names.is_empty(),
                "Invalid Linux syscall count"
            );
            names.resize(index, None);
            return Ok(names);
        }
        if names.len() <= index {
            names.resize(index + 1, None);
        }
        ensure!(
            names[index].replace(name).is_none(),
            "Duplicate Linux syscall number {index}"
        );
    }
    crate::diagnostic::bail!("Missing Linux syscall count")
}

pub(super) fn generate(
    build: &Path,
    linux: &object::File<'_>,
    artifacts: &Path,
) -> BuildResult<()> {
    let arch = build.join("arch/kakuji");
    let header = fs::read_to_string(arch.join("include/generated/uapi/asm/unistd_64.h"))?;
    let calls = names(&header)?;
    let task = linux
        .symbol_by_name("__entry_task")
        .or_invariant("Missing arm64 entry task")?;
    let bytes = fs::read(arch.join("observation.o"))?;
    let layout = object::File::parse(bytes.as_slice())?;
    let offsets = layout
        .section_by_name(".kakuji.layout")
        .or_invariant("Missing Linux diagnostic offsets")?
        .data()?;
    let fields = ["PID", "TGID", "REGS_SIZE", "SYSCALL_NO", "ORIG_X0"];
    ensure!(
        offsets.len() == fields.len() * 4,
        "Invalid Linux diagnostic offsets"
    );
    let mut out = fs::File::create(artifacts.join("observation.rs"))?;
    for (name, word) in fields.iter().zip(offsets.chunks_exact(4)) {
        writeln!(
            out,
            "const {name}: u64 = {};",
            u32::from_le_bytes(word.try_into()?)
        )?;
    }
    writeln!(out, "const ENTRY_TASK: u64 = {:#x};", task.address())?;
    writeln!(out, "const SYSCALLS: &[Option<&str>] = &{calls:?};")?;
    Ok(())
}

#[cfg(test)]
mod test {
    use super::names;
    #[test]
    fn syscall_numbers_preserve_holes() {
        let header = "#define __NR_x 0\n#define __NR_y 2\n#define __NR_syscalls 4";
        assert_eq!(names(header).unwrap(), [Some("x"), None, Some("y"), None]);
        assert!(names(&header.replace("y 2", "y 0")).is_err());
        assert!(names(&header.replace("syscalls 4", "syscalls 2")).is_err());
        assert!(names("#define __NR_x 1").is_err());
    }
}
