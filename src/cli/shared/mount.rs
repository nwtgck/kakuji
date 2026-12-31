use crate::cli::{CliError, CliResult};
use crate::diagnostic::{bail, ensure};
use crate::host::mount::GuestMountTarget;
use crate::host::policy::mount::{
    ShareModeHostPolicy, ShareRouteHostPolicy, SharedPathHostPolicy, SharesHostPolicy,
};
use anyhow::Context as _;
use clap::Args;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

#[derive(Args)]
pub(in crate::cli) struct MountArgs {
    /// Share a host path with the guest as read-only. Repeat for more paths.
    #[arg(long = "mount", value_name = "SOURCE=DESTINATION")]
    read_only_mount_specs: Vec<OsString>,
    /// Share a host path with the guest and allow changes to the host.
    #[arg(long = "mount-rw", value_name = "SOURCE=DESTINATION")]
    read_write_mount_specs: Vec<OsString>,
}

impl MountArgs {
    pub(in crate::cli) fn host_policy(self) -> CliResult<SharesHostPolicy> {
        let Self {
            read_only_mount_specs,
            read_write_mount_specs,
        } = self;
        let bindings = read_only_mount_specs
            .into_iter()
            .map(|v| parse_mount(v, ShareModeHostPolicy::ReadOnly))
            .chain(
                read_write_mount_specs
                    .into_iter()
                    .map(|v| parse_mount(v, ShareModeHostPolicy::ReadWrite)),
            )
            .collect::<CliResult<_>>()?;
        Ok(SharesHostPolicy::new(bindings)?)
    }
}

fn parse_mount(value: OsString, mode: ShareModeHostPolicy) -> CliResult<ShareRouteHostPolicy> {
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
        SharedPathHostPolicy::new(mount_path(host), mode)?;
        GuestMountTarget::new(mount_path(guest))?;
        bail!("Guest-to-host mounts are not supported");
    }
    ensure!(
        !right.starts_with(b"host:"),
        "The mount destination must be a guest path"
    );
    let source = left.strip_prefix(b"host:").unwrap_or(left);
    let source_host_policy = SharedPathHostPolicy::new(mount_path(source), mode)?;
    let destination = right.strip_prefix(b"guest:").unwrap_or(right);
    let target = GuestMountTarget::new(mount_path(destination))?;
    Ok(ShareRouteHostPolicy::new(source_host_policy, target))
}

// Docker-style bind mounts have different defaults and syntax from run.
pub(in crate::cli) fn volume(value: OsString) -> CliResult<ShareRouteHostPolicy> {
    let mut fields = value.as_bytes().split(|&c| c == b':');
    let source = fields.next().unwrap_or_default();
    let destination = fields
        .next()
        .context("Use HOST_PATH:GUEST_PATH[:ro|rw] for a bind mount")
        .map_err(CliError::Anyhow)?;
    let mode = match fields.next() {
        None | Some(b"rw") => ShareModeHostPolicy::ReadWrite,
        Some(b"ro") => ShareModeHostPolicy::ReadOnly,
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
    let source_host_policy = SharedPathHostPolicy::new(mount_path(source), mode)?;
    let target = GuestMountTarget::new(mount_path(destination))?;
    Ok(ShareRouteHostPolicy::new(source_host_policy, target))
}

fn mount_path(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

#[cfg(test)]
mod test {
    use super::*;
    use ShareModeHostPolicy::{ReadOnly, ReadWrite};

    #[test]
    fn short_and_explicit_mounts_agree() -> anyhow::Result<()> {
        let short = parse_mount("./data=/data".into(), ReadOnly)?;
        let full = parse_mount("host:./data=guest:/data/".into(), ReadOnly)?;
        assert_eq!(short, full);
        assert_eq!(short, volume("./data:/data:ro".into())?);
        assert_eq!(short.source().mode(), ReadOnly);
        assert_eq!(volume("./data:/data".into())?.source().mode(), ReadWrite);
        assert_eq!(
            volume("./data:/data:rw".into())?,
            parse_mount("./data=/data".into(), ReadWrite)?
        );
        Ok(())
    }

    #[test]
    fn absolute_mount_paths_keep_their_roles_and_bytes() -> anyhow::Result<()> {
        let mount = parse_mount(
            OsStr::from_bytes(b"host:/source/\xff/../x=guest://dest///\xfe/").to_owned(),
            ReadOnly,
        )?;
        let volume = volume(OsStr::from_bytes(b"/source/\xff/../x://dest///\xfe/:ro").to_owned())?;
        assert_eq!(mount, volume);
        assert_eq!(
            mount.source().host().as_os_str().as_bytes(),
            b"/source/\xff/../x"
        );
        assert_eq!(
            mount.guest().as_path().as_os_str().as_bytes(),
            b"/dest/\xfe"
        );
        Ok(())
    }

    #[test]
    fn invalid_mount_sources_are_reported_before_invalid_destinations() {
        for spec in ["=relative", "guest:relative=host:"] {
            let error = parse_mount(spec.into(), ReadOnly).unwrap_err();
            assert_eq!(error.to_string(), "Missing mount source");
        }
        let error = volume("/a\0:relative".into()).unwrap_err();
        assert_eq!(error.to_string(), "NUL in mount source");
    }

    #[test]
    fn share_selection_keeps_each_route_and_its_own_access() -> anyhow::Result<()> {
        let args = MountArgs {
            read_only_mount_specs: vec!["./project=/src".into()],
            read_write_mount_specs: vec!["./project=/work".into(), "./project/dist=/out".into()],
        };
        let bindings = args.host_policy()?;
        let [src, work, out] = bindings.entries() else {
            panic!("expected three independent shares");
        };
        assert_eq!(src.source().host(), work.source().host());
        assert_eq!(src.guest().as_path(), Path::new("/src"));
        assert_eq!(src.source().mode(), ReadOnly);
        assert_eq!(work.guest().as_path(), Path::new("/work"));
        assert_eq!(work.source().mode(), ReadWrite);
        assert_eq!(out.source().host(), src.source().host().join("dist"));
        assert_eq!(out.guest().as_path(), Path::new("/out"));
        assert_eq!(out.source().mode(), ReadWrite);
        Ok(())
    }

    #[test]
    fn overlapping_guest_targets_are_rejected_before_opening_host_sources() {
        for (first, second) in [
            ("/data", "/data/"),
            ("/data", "/data//files"),
            ("/data/files", "/data"),
        ] {
            let args = MountArgs {
                read_only_mount_specs: vec![format!("./missing-a={first}").into()],
                read_write_mount_specs: vec![format!("./missing-b={second}").into()],
            };
            let Err(error) = args.host_policy() else {
                panic!("accepted overlapping guest paths {first} and {second}");
            };
            assert_eq!(error.to_string(), "Guest mount paths must not overlap");
        }
    }

    #[test]
    fn reverse_mounts_have_a_direction_error() {
        for mode in [ReadOnly, ReadWrite] {
            let error = parse_mount("guest:/data=host:./data".into(), mode).unwrap_err();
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
            assert!(parse_mount(value.into(), ReadOnly).is_err(), "{value}");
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
