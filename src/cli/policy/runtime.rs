use super::{HostOperation, HostPolicyReport, display, path};
use crate::host::policy::EnvironmentHostPolicy;
use serde_json::json;
use std::fmt;
use std::io::{self, Write};

// Use a whole binary unit without rounding away an explicit page count.
pub(super) struct ByteCapacity(pub(super) u64);

impl fmt::Display for ByteCapacity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (unit, shift) in [("TiB", 40), ("GiB", 30), ("MiB", 20), ("KiB", 10)] {
            if self.0.is_multiple_of(1 << shift) {
                return write!(f, "{} {unit}", self.0 >> shift);
            }
        }
        write!(f, "{} bytes", self.0)
    }
}

impl EnvironmentHostPolicy {
    pub(super) fn describe(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        for access in self.inherited() {
            let name = access.name();
            report.add(
                HostOperation::ENVIRONMENT_INHERIT.at(
                    json!({"name": path(name)}),
                    "--env",
                    "setup",
                ),
                format_args!(
                    "Read {} from the host environment for the guest if set.",
                    display(name)
                ),
            )?;
        }
        Ok(())
    }
}

#[cfg(unix)]
pub(super) fn worker(
    report: &mut HostPolicyReport<impl Write>,
    role: &'static str,
) -> io::Result<()> {
    report.workers(role, "always", "")
}

pub(super) fn describe(
    report: &mut HostPolicyReport<impl Write>,
    memory: Option<u64>,
) -> io::Result<()> {
    #[cfg(unix)]
    worker(report, "run")?;
    describe_memory(report, memory, "always", "run", "")
}

fn describe_memory(
    report: &mut HostPolicyReport<impl Write>,
    memory: Option<u64>,
    condition: &'static str,
    lifetime: &'static str,
    scope: &str,
) -> io::Result<()> {
    #[cfg(unix)]
    if memory.is_none() {
        report.memory_sources(condition, scope)?;
    }
    let limit = memory.map_or_else(
        || format!("Use the default guest RAM limit{scope}."),
        |bytes| format!("Limit guest RAM{scope} to {}.", ByteCapacity(bytes)),
    );
    report.add(
        HostOperation::MEMORY
            .at(
                json!({
                    "limit_bytes": memory, "automatic": memory.is_none(),
                    "host_clocks": true, "host_randomness": true,
                }),
                if memory.is_some() {
                    "--memory"
                } else {
                    "default memory limit"
                },
                lifetime,
            )
            .when(condition),
        format_args!("{limit} Use host clocks and randomness."),
    )
}

#[cfg(unix)]
impl<W: Write> HostPolicyReport<W> {
    // Both preparation and execution use set_worker_mode. Describe only
    // the names, under the same condition that can start each worker.
    pub(super) fn workers(
        &mut self,
        role: &'static str,
        condition: &'static str,
        purpose: &str,
    ) -> io::Result<()> {
        let [backtrace, lib_backtrace] = crate::host::environment::WORKER_DIAGNOSTICS;
        self.add(
            HostOperation::WORKER
                .at(
                    json!({
                        "program": "current_executable", "role": role, "ipc": "private",
                        "diagnostics_from": crate::host::environment::WORKER_DIAGNOSTICS,
                    }),
                    "worker isolation",
                    role,
                )
                .when(condition),
            format_args!(
                "Start Kakuji workers with private channels{purpose}. Read and normalize {backtrace} and {lib_backtrace} if set."
            ),
        )
    }

    pub(in crate::cli) fn data_directory(&mut self) -> io::Result<()> {
        // Name the source of the location without consulting the host.
        // Session names depend on this location even when no image is read.
        #[cfg(target_os = "macos")]
        let (target, explanation) = (
            json!({"home": "HOME", "fallback": "user_home", "suffix": "Library/Application Support/kakuji"}),
            "Use Library/Application Support/kakuji under HOME or the user's home directory.",
        );
        #[cfg(not(target_os = "macos"))]
        let (target, explanation) = (
            json!({"base_if_absolute": crate::host::environment::XDG_DATA_HOME, "home": "HOME",
                "fallback": "user_home", "home_suffix": ".local/share", "suffix": "kakuji"}),
            "Locate Kakuji data under an absolute XDG_DATA_HOME or .local/share under HOME or the user's home directory.",
        );
        self.add(
            HostOperation::DATA_DIRECTORY.at(target, "data directory", "command"),
            format_args!("{explanation}"),
        )
    }

    fn memory_sources(&mut self, condition: &'static str, suffix: &str) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        self.add(
            HostOperation::MEMORY_DETECT
                .at(
                    json!({
                        "files": ["/proc/meminfo", "/proc/self/cgroup"],
                        "cgroup_root": "/sys/fs/cgroup",
                        "limit": "memory.max",
                    }),
                    "default memory limit",
                    "setup",
                )
                .when(condition),
            format_args!("Read host RAM and cgroup limits to size guest memory{suffix}."),
        )?;
        #[cfg(target_os = "macos")]
        self.add(
            HostOperation::MEMORY_DETECT
                .at(
                    json!({
                        "program": "/usr/sbin/sysctl", "args": ["-n", "hw.memsize"],
                    }),
                    "default memory limit",
                    "setup",
                )
                .when(condition),
            format_args!("Run /usr/sbin/sysctl -n hw.memsize to size guest memory{suffix}."),
        )?;

        Ok(())
    }

    pub(super) fn build_runtime(&mut self, memory: Option<u64>) -> io::Result<()> {
        self.workers("build_step", "dockerfile_run", " for each RUN step")?;
        describe_memory(
            self,
            memory,
            "dockerfile_run",
            "build_step",
            " for RUN steps",
        )?;
        self.add(
            HostOperation::STDIN_CLOSED
                .at(
                    json!({"path":"/dev/null","access":"read"}),
                    "RUN",
                    "build_step",
                )
                .when("dockerfile_run"),
            format_args!("Use /dev/null for RUN input."),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_labels_preserve_the_requested_page_count() {
        assert_eq!(ByteCapacity(64 << 30).to_string(), "64 GiB");
        assert_eq!(ByteCapacity(256 << 20).to_string(), "256 MiB");
        assert_eq!(ByteCapacity((64 << 20) + 4096).to_string(), "65540 KiB");
    }
}
