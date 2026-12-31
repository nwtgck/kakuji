//! Resources chosen by run and container run. Only the latter can
//! register a session. Both delegate the selected shares and network
//! routes, never the authority to obtain an image or open another log.
use super::commands::{
    ContainerRunHostPolicy, MainStreamHostPolicy, RunHostPolicy, RunImageHostPolicy,
};
use super::{DescribeHostPolicy, HostOperation, HostPolicyReport, display, path, runtime, storage};
use crate::host::policy::mount::SharesHostPolicy;
use serde_json::json;
use std::io::{self, Write};

impl MainStreamHostPolicy {
    fn describe(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let reason = match self {
            Self::Attached(streams) => return streams.describe_launch(report),
            Self::ControlStream => {
                report.add(
                    HostOperation::CONTROL_COMMAND.at(
                        json!({"stream": 0, "terminal": false}),
                        "--control",
                        "command",
                    ),
                    format_args!("Use control stream 0 for the main command's input and output."),
                )?;
                "--control"
            }
            Self::NetworkStream => {
                report.add(
                    HostOperation::STDIO.at(json!({"stdin":false,"stdout":"host_stderr","stderr":"host_stderr","terminal":"separate"}),"network link","command"),
                    format_args!("Close guest stdin and send guest stdout and stderr to host stderr."),
                )?;
                "network link"
            }
            Self::Idle => "--idle",
        };
        report.add(
            HostOperation::STDIN_CLOSED.at(json!({"path": "/dev/null"}), reason, "run"),
            format_args!("Use /dev/null for the worker's unused guest input."),
        )
    }
}

fn shares(
    report: &mut HostPolicyReport<impl Write>,
    host_policy: &SharesHostPolicy,
    container: bool,
) -> io::Result<()> {
    // Keep each route intact. One host file may be shared read-only and
    // writable at two different guest paths in the same run.
    for binding in host_policy.entries() {
        let source = binding.source().host();
        let target = binding.guest().as_path();
        let writable = binding.source().mode().allows_write();
        let reason = match (container, writable) {
            (true, _) => "--volume",
            (false, true) => "--mount-rw",
            (false, false) => "--mount",
        };
        let (access, label) = if writable {
            ("read_write", "read and write on the host")
        } else {
            ("read", "read only")
        };
        report.add(
            HostOperation::SHARE.at(
                json!({
                    "host_path": path(source), "guest_path": path(target), "access": access,
                }),
                reason,
                "run",
            ),
            format_args!("Share {} → {} ({label}).", display(source), display(target)),
        )?;
    }
    Ok(())
}

impl DescribeHostPolicy for RunHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let Self {
            image,
            environment,
            streams,
            control,
            gui: gui_host_policy,
            acceleration,
            memory,
            storage,
            shares: shares_host_policy,
            network,
            links,
        } = self;
        match image {
            RunImageHostPolicy::Local(file) => storage::local_image(report, file)?,
            RunImageHostPolicy::Stored(named) => {
                report.data_directory()?;
                named.describe(report)?;
                storage::spool(report)?;
            }
            RunImageHostPolicy::Empty => {
                report.add(
                    HostOperation::IMAGE_NONE.at(json!({"image": false}), "--idle", "run"),
                    format_args!("Start an empty guest without opening an image."),
                )?;
                storage::spool(report)?;
            }
        }
        environment.describe(report)?;
        storage::describe_storage(report, storage)?;
        shares(report, shares_host_policy, false)?;
        if links
            .as_ref()
            .is_some_and(|links_host_policy| links_host_policy.upstream().is_some())
        {
            debug_assert!(!network.enabled());
            report.add(
                HostOperation::NETWORK_OUTBOUND.at(json!({"default":"deny","protocols":[],"via_provider":true}), "network provider","run"),
                format_args!("No direct outbound TCP or UDP via this host. The guest can reach destinations through its provider."),
            )?;
        } else {
            report.network(network, false)?;
        }
        if let Some(links_host_policy) = links {
            report.links(links_host_policy)?;
        }
        if let Some(gui_host_policy) = gui_host_policy {
            report.gui(gui_host_policy)?;
        }
        if let Some(endpoint) = control {
            report.control(endpoint)?;
        }
        streams.describe(report)?;
        report.acceleration(*acceleration)?;
        runtime::describe(report, *memory)
    }
}

impl DescribeHostPolicy for ContainerRunHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let Self {
            image,
            registration,
            streams,
            files,
            environment,
            shares: shares_host_policy,
            network,
            storage,
        } = self;
        files.describe_host_policy(report)?;
        environment.describe(report)?;
        streams.describe_launch(report)?;
        if streams.use_null_stdin() {
            report.closed_input()?;
        }
        shares(report, shares_host_policy, true)?;
        report.network(network, true)?;
        image.describe(report)?;
        registration.describe_host_policy(report)?;
        runtime::describe(report, None)?;
        storage::describe_storage(report, storage)?;
        storage::spool(report)
    }
}
