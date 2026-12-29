//! Describe the selected session resources without opening the session
//! directory, reading environment files or connecting to a running guest.
use super::{DescribeHostPolicy, HostOperation, HostPolicyReport, display, path};
use crate::host::policy::session::{
    CopyPathHostPolicy, DirectTerminalHostPolicy, EnvironmentFilesHostPolicy,
    SessionControlHostPolicy, SessionCopyHostPolicy, SessionDirectoryHostPolicy,
    SessionListingHostPolicy, SessionRegistrationHostPolicy, SessionStopHostPolicy,
    SessionTerminalHostPolicy,
};
use crate::host::sessions::ContainerName;
use serde_json::json;
use std::io::{self, Write};

impl DescribeHostPolicy for SessionDirectoryHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        report.data_directory()?;
        report.add(
            HostOperation::SESSION_DIRECTORY.at(
                json!({
                    "root": "private_session_directory",
                    "parent": self.parent(),
                    "scope": "user_and_data_directory",
                    "mode": "0700",
                    "create_if_missing": true,
                    "lock": true,
                    "cleanup": "stale_records_and_their_sockets",
                }),
                "container discovery",
                "lookup",
            ),
            format_args!("Use the private 0700 session directory in {} for this user and data directory. Create it if needed, lock it, scan records and remove stale registrations and their verified sockets.", self.parent()),
        )
    }
}

impl SessionRegistrationHostPolicy {
    pub(in crate::cli) fn new(name: Option<ContainerName>) -> Self {
        Self {
            directory: SessionDirectoryHostPolicy,
            name,
        }
    }
}

impl DescribeHostPolicy for SessionRegistrationHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let Self { directory, name } = self;
        directory.describe_host_policy(report)?;
        let name = name.as_ref().map(ContainerName::as_str);
        let (permissions, via) = super::endpoints::socket_permissions();
        let access = HostOperation::SESSION_REGISTER.at(
            json!({
                "name": name, "id": "random", "record": ["name", "image", "socket_identities"],
                "private_sockets": {
                    "control": {"transport": "unix_stream", "mode": "0600", "chmod_via": permissions},
                    "stop": {"transport": "unix_datagram", "mode": "host_default", "directory_mode": "0700"},
                },
                "required": name.is_some(),
                "cleanup": "on_exit",
            }),
            if name.is_some() {
                "--name"
            } else {
                "container run"
            },
            "run",
        );
        let details = "Keep host defaults for the stop socket. Remove the registration on exit.";
        match name {
            Some(name) => report.add(
                access,
                format_args!("Register {} with a random ID. Set the control socket to 0600{via}. {details}", display(name)),
            )?,
            None => report.add(
                access,
                format_args!("Register a random ID. Set the control socket to 0600{via}. {details} An unnamed container may run unregistered if Unix sockets are unavailable."),
            )?,
        }
        report.add(
            HostOperation::SESSION_LISTEN
                .at(
                    json!({"transport": "unix", "name": name, "guest_access": "existing"}),
                    "container run",
                    "run",
                )
                .when("registered"),
            format_args!("Local clients can control this guest using its existing access or request that it stop."),
        )
    }
}

impl DescribeHostPolicy for SessionListingHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        self.directory.describe_host_policy(report)?;
        report.add(
            HostOperation::SESSION_LIST.at(json!({"output": "stdout"}), "container ps", "command"),
            format_args!("List running containers on stdout without connecting to them."),
        )
    }
}

fn describe_lookup(report: &mut HostPolicyReport<impl Write>, container: &str) -> io::Result<()> {
    report.add(
        HostOperation::SESSION_LOOKUP.at(json!({"container": container}), "CONTAINER", "lookup"),
        format_args!(
            "Look up {} by container name or unique ID prefix.",
            display(container)
        ),
    )
}

impl<Name: AsRef<str>> SessionControlHostPolicy<Name> {
    pub(in crate::cli) fn new(container: Name) -> Self {
        Self {
            directory: SessionDirectoryHostPolicy,
            container,
        }
    }
}

impl<Name: AsRef<str>> DescribeHostPolicy for SessionControlHostPolicy<Name> {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let Self {
            directory,
            container,
        } = self;
        directory.describe_host_policy(report)?;
        let container = container.as_ref();
        describe_lookup(report, container)?;
        report.add(
            HostOperation::SESSION_CONNECT
                .at(
                    json!({"container": container, "transport": "unix"}),
                    "CONTAINER",
                    "connection",
                )
                .when("running"),
            format_args!("Connect to its private control socket."),
        )?;
        report.add(
            HostOperation::CONTROL_GUEST
                .at(
                    json!({"container": container, "access": "existing_guest"}),
                    "CONTAINER",
                    "connection",
                )
                .when("connected"),
            format_args!("The guest's existing shares and network rules apply to this operation."),
        )
    }
}

impl DescribeHostPolicy for SessionStopHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let Self {
            directory,
            containers,
        } = self;
        directory.describe_host_policy(report)?;
        for container in containers {
            describe_lookup(report, container)?;
            report.add(
                HostOperation::SESSION_STOP
                    .at(
                        json!({"container": container, "transport": "unix_datagram"}),
                        "CONTAINER",
                        "stop",
                    )
                    .when("running"),
                format_args!("Ask {} to stop over its private socket and wait for that registration to close.", display(container)),
            )?;
        }
        report.add(
            HostOperation::STDOUT_WRITE
                .at(
                    json!({"content": "stopped_containers"}),
                    "container stop",
                    "command",
                )
                .when("stopped"),
            format_args!("Print each successfully stopped container on stdout."),
        )
    }
}

impl DescribeHostPolicy for SessionCopyHostPolicy<'_> {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let Self { session, host } = self;
        session.describe_host_policy(report)?;
        let (host, flow, access, operand, arrow, action) = match host {
            CopyPathHostPolicy::ReadTree(path) => (
                *path,
                "host_to_guest",
                "read",
                "SRC",
                "→",
                "Read the selected host file or directory tree once",
            ),
            CopyPathHostPolicy::PublishTree(path) => (
                *path,
                "guest_to_host",
                "publish",
                "DEST",
                "←",
                "Create directories and stage or replace files at the selected host destination",
            ),
        };
        report.add(
            HostOperation::COPY
                .at(
                    json!({
                        "direction": flow, "host_path": path(host),
                        "host_access": access, "container": session.container,
                    }),
                    operand,
                    "copy",
                )
                .when("connected"),
            format_args!(
                "{} {arrow} container {}. {action} without adding a share.",
                display(host),
                display(session.container)
            ),
        )
    }
}

impl DescribeHostPolicy for EnvironmentFilesHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        for file_host_policy in &self.paths {
            let source = file_host_policy.path();
            report.add(
                HostOperation::ENVIRONMENT_FILE.at(
                    json!({"path": path(source)}),
                    "--env-file",
                    "setup",
                ),
                format_args!("Read guest environment entries from {}.", display(source)),
            )?;
            report.add(
                HostOperation::ENVIRONMENT_INHERIT
                    .at(json!({"names_from": path(source)}), "--env-file", "setup")
                    .when("bare_names_in_file"),
                format_args!(
                    "Look up host variables named without values in {} for the guest.",
                    display(source)
                ),
            )?;
        }
        Ok(())
    }
}

impl DescribeHostPolicy for DirectTerminalHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let Self { endpoint, streams } = self;
        report.connect(endpoint)?;
        streams.describe_host_policy(report)
    }
}

impl DescribeHostPolicy for SessionTerminalHostPolicy {
    fn describe_host_policy(&self, report: &mut HostPolicyReport<impl Write>) -> io::Result<()> {
        let Self { session, streams } = self;
        session.describe_host_policy(report)?;
        streams.describe_host_policy(report)?;
        if !streams.stdin {
            report.closed_input()?;
        }
        Ok(())
    }
}
