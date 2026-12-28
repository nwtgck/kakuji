use crate::cli::policy::ExecutionPermit;
use crate::cli::{CliError, CliResult};
use crate::diagnostic::ensure;
use crate::host::policy::session::EnvironmentFilesHostPolicy;
use std::io::{BufRead, BufReader, Read as _};

use anyhow::Context as _;

use crate::host::environment::GuestEnv;

pub(super) fn read(
    host_policy: EnvironmentFilesHostPolicy,
    _execution: &ExecutionPermit,
) -> CliResult<GuestEnv> {
    let mut env = GuestEnv::default();
    for file_host_policy in host_policy.paths {
        let path = file_host_policy.path();
        let file = crate::host::files::open(&file_host_policy)
            .with_context(|| format!("Opening {}", path.display()))
            .map_err(CliError::Anyhow)?;
        parse(BufReader::new(file), &mut env)
            .with_context(|| format!("Reading environment file {}", path.display()))
            .map_err(CliError::Anyhow)?;
    }
    Ok(env)
}

fn parse(mut reader: impl BufRead, env: &mut GuestEnv) -> CliResult<()> {
    // Docker reads individual UTF-8 lines, with no shell expansion or quoting.
    const LINE_LIMIT: u64 = 64 * 1024;
    let mut line = String::new();
    for number in 1.. {
        line.clear();
        let len = reader
            .by_ref()
            .take(LINE_LIMIT)
            .read_line(&mut line)
            .with_context(|| format!("Reading line {number}"))
            .map_err(CliError::Anyhow)?;
        if len == 0 {
            break;
        }
        ensure!(
            len < LINE_LIMIT as usize || line.ends_with('\n'),
            "Line {number} is too long"
        );
        let entry = line.strip_suffix('\n').unwrap_or(&line);
        let entry = entry.strip_suffix('\r').unwrap_or(entry);
        let entry = if number == 1 {
            entry.strip_prefix('\u{feff}').unwrap_or(entry)
        } else {
            entry
        };
        let entry = entry.trim_start();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        let name = entry.split_once('=').map_or(entry, |(name, _)| name);
        ensure!(
            !name.contains(char::is_whitespace),
            "Whitespace in variable name on line {number}"
        );
        env.file_entry(entry)
            .with_context(|| format!("Invalid entry on line {number}"))
            .map_err(CliError::Anyhow)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_files_preserve_literal_values_and_ignore_comments() -> anyhow::Result<()> {
        let mut env = GuestEnv::default();
        parse(
            "\u{feff}  # comment\r\n\n  A='x'=y # literal  \r\nB=\nC=$A".as_bytes(),
            &mut env,
        )?;
        assert_eq!(
            env.entries().collect::<Vec<_>>(),
            [b"A='x'=y # literal  ".as_slice(), b"B=", b"C=$A"]
        );
        Ok(())
    }

    #[test]
    fn invalid_entries_do_not_print_their_contents() {
        for input in [
            b"=value".as_slice(),
            b"a b=value",
            b"X=value\0",
            b"X=value\xff",
        ] {
            let error = parse(input, &mut GuestEnv::default()).unwrap_err();
            assert!(error.to_string().contains('1'));
            assert!(!format!("{error:#}").contains("value"));
        }
        assert!(parse(vec![b'x'; 65536].as_slice(), &mut GuestEnv::default()).is_err());
    }
}
