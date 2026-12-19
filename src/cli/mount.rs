use crate::cli::{CliError, CliResult};
use crate::diagnostic::{bail, ensure};
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;

use anyhow::Context as _;
use clap::Args;

use crate::host::mount::Binding;

#[derive(Args)]
pub(super) struct MountArgs {
    /// Share a host path with the guest as read-only. Repeat for more paths.
    #[arg(long, value_name = "SOURCE=DESTINATION")]
    mount: Vec<OsString>,
    /// Share a host path with the guest and allow changes to the host.
    #[arg(long, value_name = "SOURCE=DESTINATION")]
    mount_rw: Vec<OsString>,
}

impl MountArgs {
    pub(super) fn bindings(self) -> CliResult<Vec<Binding>> {
        self.mount
            .into_iter()
            .map(|v| parse_mount(v, false))
            .chain(self.mount_rw.into_iter().map(|v| parse_mount(v, true)))
            .collect()
    }
}

fn parse_mount(value: OsString, writable: bool) -> CliResult<Binding> {
    let split = value
        .as_bytes()
        .iter()
        .position(|&c| c == b'=')
        .context("Expected a mount in SOURCE=DESTINATION format")
        .map_err(CliError::Anyhow)?;
    let (left, right) = (&value.as_bytes()[..split], &value.as_bytes()[split + 1..]);
    if let Some(guest) = left.strip_prefix(b"guest:") {
        let host = right
            .strip_prefix(b"host:")
            .context("Use guest:/path=host:PATH for a reverse mount")
            .map_err(CliError::Anyhow)?;
        binding(host, guest, writable)?;
        bail!("Guest-to-host mounts are not supported");
    }
    ensure!(
        !right.starts_with(b"host:"),
        "The mount destination must be a guest path"
    );
    binding(
        left.strip_prefix(b"host:").unwrap_or(left),
        right.strip_prefix(b"guest:").unwrap_or(right),
        writable,
    )
}

// Docker-style bind mounts have different defaults and syntax from run.
pub(super) fn volume(value: OsString) -> CliResult<Binding> {
    let mut fields = value.as_bytes().split(|&c| c == b':');
    let source = fields.next().unwrap_or_default();
    let destination = fields
        .next()
        .context("Use HOST_PATH:GUEST_PATH[:ro|rw] for a bind mount")
        .map_err(CliError::Anyhow)?;
    let writable = match fields.next() {
        None | Some(b"rw") => true,
        Some(b"ro") => false,
        _ => bail!("The volume mode must be ro or rw"),
    };
    ensure!(
        fields.next().is_none(),
        "Too many fields in the volume specification"
    );
    ensure!(
        source.contains(&b'/') || matches!(source, b"." | b".."),
        "Named volumes are not supported. Use a host path such as ./data"
    );
    binding(source, destination, writable)
}

fn binding(host: &[u8], guest: &[u8], writable: bool) -> CliResult<Binding> {
    ensure!(!host.is_empty(), "Missing mount source");
    ensure!(
        guest.starts_with(b"/") && guest.len() < 4096,
        "Use an absolute guest mount path shorter than 4096 bytes"
    );
    let mut destination = Vec::new();
    for name in guest.split(|&b| b == b'/').filter(|p| !p.is_empty()) {
        ensure!(
            name.len() <= 255 && !matches!(name, b"." | b".."),
            "Invalid guest mount path component"
        );
        if !destination.is_empty() {
            destination.push(b'/');
        }
        destination.extend_from_slice(name);
    }
    ensure!(
        !destination.is_empty(),
        "Mounting over the guest root is not supported"
    );
    ensure!(
        !matches!(
            destination.split(|&b| b == b'/').next(),
            Some(b"dev" | b"proc" | b"sys" | b"init")
        ) && destination != b"tmp",
        "Cannot mount over a reserved guest path"
    );
    Ok(Binding {
        source: PathBuf::from(std::ffi::OsStr::from_bytes(host)),
        destination,
        writable,
    })
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn short_and_explicit_mounts_agree() -> anyhow::Result<()> {
        let short = parse_mount("./data=/data".into(), false)?;
        let full = parse_mount("host:./data=guest:/data/".into(), false)?;
        assert_eq!(short, full);
        assert_eq!(short, volume("./data:/data:ro".into())?);
        assert!(!short.writable);
        assert!(volume("./data:/data".into())?.writable);
        assert_eq!(
            volume("./data:/data:rw".into())?,
            parse_mount("./data=/data".into(), true)?
        );
        Ok(())
    }

    #[test]
    fn reverse_mounts_have_a_direction_error() {
        for writable in [false, true] {
            let error = parse_mount("guest:/data=host:./data".into(), writable).unwrap_err();
            assert_eq!(error.to_string(), "Guest-to-host mounts are not supported");
        }
    }

    #[test]
    fn invalid_paths_and_unsupported_modes_are_rejected() {
        for value in [
            "",
            "a",
            "=/data",
            "a=relative",
            "a=/",
            "a=/../x",
            "a=/proc/fd",
            "a=/sys",
            "a=host:/data",
            "guest:/data=./path",
        ] {
            assert!(parse_mount(value.into(), false).is_err(), "{value}");
        }
        for value in [
            "./data",
            "name:/data",
            "./data:relative",
            "./data:/data:z",
            "./data:/data:ro:rw",
        ] {
            assert!(volume(value.into()).is_err(), "{value}");
        }
    }
}
