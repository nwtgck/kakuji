use super::runtime::ByteCapacity;
use crate::cli::policy::{HostOperation, HostPolicyReport, display, path};
use crate::host::disk::{DEFAULT_DISK, DiskFs};
#[cfg(unix)]
use crate::host::policy::storage::{
    DiskHostPolicy, EventLogHostPolicy, LocalImageHostPolicy, StorageHostPolicy,
};
use crate::host::volume::UpperFs;
use serde_json::json;
use std::io::{self, Write};
use std::path::Path;

pub(in crate::cli) fn local_image(
    report: &mut HostPolicyReport<impl Write>,
    #[cfg(unix)] source: &LocalImageHostPolicy,
    #[cfg(windows)] source: &Path,
) -> io::Result<()> {
    #[cfg(unix)]
    let source = match source {
        LocalImageHostPolicy::Read(file) => file.path(),
        LocalImageHostPolicy::UpdateRaw(file) => return in_place(report, file.path()),
    };
    report.add(
        HostOperation::IMAGE_READ.at(
            json!({"path": path(source), "lock_if_raw": "shared"}),
            "SOURCE",
            "run",
        ),
        format_args!(
            "Read {} as the guest image. Hold a shared lock if it is a raw disk.",
            display(source)
        ),
    )?;
    unpack(report)?;
    #[cfg(unix)]
    {
        // Preview never opens the input to decide whether it is a raw disk.
        report.add(
            image_spool().when("not_raw_disk"),
            format_args!(
                "Use private temporary storage for image data unless the source is a raw disk."
            ),
        )?;
        raw_placeholder(report, "SOURCE", "raw_disk")?;
    }
    #[cfg(windows)]
    spool(report)?;
    Ok(())
}

pub(super) fn unpack(report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
    report.add(
        HostOperation::IMAGE_UNPACK
            .at(json!({"storage": "temporary"}), "archive input", "setup")
            .when("compressed"),
        format_args!("Unpack compressed input into a temporary file."),
    )
}

fn image_spool() -> crate::cli::policy::AccessEntry {
    HostOperation::IMAGE_SPOOL.at(json!({"storage": "temporary"}), "guest image", "run")
}

pub(in crate::cli) fn spool(report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
    report.add(
        image_spool(),
        format_args!("Use private temporary storage for image data."),
    )
}

#[cfg(unix)]
fn raw_placeholder(
    report: &mut HostPolicyReport<impl Write>,
    reason: &'static str,
    condition: &'static str,
) -> io::Result<()> {
    report.add(
        HostOperation::IMAGE_PLACEHOLDER
            .at(
                json!({"path": "/dev/null", "access": "read"}),
                reason,
                "run",
            )
            .when(condition),
        format_args!("For raw disks, open /dev/null in place of the worker's image spool."),
    )
}

pub(super) fn temporary_disk_target(capacity: u64, fs: DiskFs) -> serde_json::Value {
    json!({
        "storage": "temporary", "filesystem": fs.name(), "bytes": capacity, "sparse": cfg!(unix),
    })
}

pub(in crate::cli) fn temporary(
    report: &mut HostPolicyReport<impl Write>,
    size: Option<u64>,
    fs: UpperFs,
) -> io::Result<()> {
    match fs {
        UpperFs::Disk(fs) => {
            let capacity = size.unwrap_or(DEFAULT_DISK);
            let name = fs.name();
            let reason = if size.is_some() {
                "--disk"
            } else if fs != DiskFs::default() {
                "--disk-fs"
            } else {
                "default guest disk"
            };
            let (allocation, note) = if cfg!(unix) {
                ("sparse ", "")
            } else {
                ("", " The file may use its full capacity on the host.")
            };
            report.add(
                HostOperation::DISK_TEMPORARY.at(
                    temporary_disk_target(capacity, fs),
                    reason,
                    "run",
                ),
                format_args!(
                    "Use a temporary {allocation}{name} disk ({}) for guest changes.{note}",
                    ByteCapacity(capacity)
                ),
            )
        }
        UpperFs::Tmpfs => {
            let limit = size.map_or_else(
                || "half of guest RAM".to_owned(),
                |bytes| ByteCapacity(bytes).to_string(),
            );
            report.add(
                HostOperation::DISK_TMPFS.at(
                    json!({"storage": "guest_memory", "limit_bytes": size}),
                    "--disk-fs",
                    "run",
                ),
                format_args!("Keep guest changes in tmpfs, limited to {limit}."),
            )
        }
    }
}

pub(in crate::cli) fn event_file(
    report: &mut HostPolicyReport<impl Write>,
    destination: &Path,
) -> io::Result<()> {
    report.add(
        HostOperation::EVENT_LOG_CREATE.at(
            json!({"path": path(destination), "create_new": true}),
            "--event-log",
            "run",
        ),
        format_args!(
            "Create {} for events. Fail if it exists.",
            display(destination)
        ),
    )
}

pub(in crate::cli) fn profile_file(
    report: &mut HostPolicyReport<impl Write>,
    destination: &Path,
) -> io::Result<()> {
    report.add(
        HostOperation::PROFILE_CREATE.at(
            json!({"path": path(destination), "create_new": true}),
            "--profile",
            "run",
        ),
        format_args!(
            "Create {} for profiling. Fail if it exists.",
            display(destination)
        ),
    )
}

#[cfg(unix)]
fn in_place(report: &mut HostPolicyReport<impl Write>, source: &Path) -> io::Result<()> {
    report.add(
        HostOperation::DISK_IN_PLACE.at(
            json!({"path": path(source), "lock": "exclusive", "create": false}),
            "--in-place",
            "run",
        ),
        format_args!(
            "Lock the existing raw disk {} exclusively until the last sync.",
            display(source)
        ),
    )?;
    raw_placeholder(report, "--in-place", "always")?;
    persistent_writes(report, source, "--in-place")
}

#[cfg(unix)]
fn persistent_writes(
    report: &mut HostPolicyReport<impl Write>,
    disk: &Path,
    reason: &'static str,
) -> io::Result<()> {
    report.add(
        HostOperation::DISK_WRITE.at(
            json!({"path": path(disk), "access": "read_write"}),
            reason,
            "run",
        ),
        format_args!(
            "Read and write blocks of {}. Changes persist on the host.",
            display(disk)
        ),
    )
}

#[cfg(unix)]
pub(in crate::cli) fn describe_storage(
    report: &mut HostPolicyReport<impl Write>,
    storage: &StorageHostPolicy,
) -> io::Result<()> {
    let StorageHostPolicy {
        disk,
        events,
        profile,
    } = storage;
    match disk {
        DiskHostPolicy::Temporary { size, fs } => temporary(report, *size, *fs)?,
        DiskHostPolicy::Persistent(target) => {
            let (file, size, fs) = target.selection();
            let capacity = size.unwrap_or(DEFAULT_DISK);
            let name = fs.unwrap_or_default().name();
            report.add(
                HostOperation::DISK_OPEN
                    .at(
                        json!({
                            "path": path(file), "lock": "exclusive", "required_bytes": size,
                            "required_filesystem": fs.map(|fs| fs.name()),
                        }),
                        "--disk-file",
                        "run",
                    )
                    .when("exists"),
                format_args!(
                    "If {} exists, check and lock the disk exclusively until the last sync.",
                    display(file)
                ),
            )?;
            report.add(
                HostOperation::DISK_CREATE.at(json!({
                        "path": path(file), "filesystem": name, "bytes": capacity,
                        "sparse": true, "staging": "same_directory", "replace": false,
                    }),
                    "--disk-file",
                    "run",
                ).when("absent"),
                format_args!(
                    "Otherwise create {} as a sparse {name} disk ({}) using a temporary file beside it.",
                    display(file), ByteCapacity(capacity)
                ),
            )?;
            persistent_writes(report, file, "--disk-file")?;
        }
        // The in-place selection is described with its source. It has no upper disk.
        DiskHostPolicy::InPlace => {}
    }
    match events {
        Some(EventLogHostPolicy::Stderr) => report.add(
            HostOperation::EVENT_LOG_STDERR.at(json!({"stream": "stderr"}), "--event-log", "run"),
            format_args!("Write events to stderr."),
        )?,
        Some(EventLogHostPolicy::File(file)) => event_file(report, file.path())?,
        None => {}
    }
    if let Some(file) = profile {
        profile_file(report, file.path())?;
    }
    Ok(())
}
