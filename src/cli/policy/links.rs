//! These fixed host endpoints carry a guest network. Guest-only settings
//! such as forwarding and NAT confer no further host permissions.
use super::{HostOperation, HostPolicyReport, display, endpoints::socket_permissions, path};
use crate::host::policy::links::{
    LinkHostPolicy, LinkSocketHostPolicy, LinksHostPolicy, PipeHostPolicy,
};
use crate::host::unix::UnixSocketAddress;
use serde_json::json;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;

impl<W: Write> HostPolicyReport<W> {
    pub(super) fn links(&mut self, host_policy: &LinksHostPolicy) -> io::Result<()> {
        if let Some(from_host_policy) = host_policy.upstream() {
            self.link(from_host_policy, false)?;
        }
        if let Some(provide_host_policy) = host_policy.downstream() {
            self.link(provide_host_policy, true)?;
        }
        Ok(())
    }

    fn pipe(
        &mut self,
        host_policy: &PipeHostPolicy,
        access: &'static str,
        reason: &'static str,
    ) -> io::Result<()> {
        let (target, label) = match host_policy {
            PipeHostPolicy::Fd(fd) => (
                json!({"fd":fd,"access":access}),
                format!("inherited fd {fd}"),
            ),
            PipeHostPolicy::Path(fifo) => {
                let mut target = json!({"path":path(fifo),"access":access,"create":false});
                if cfg!(target_os = "linux") {
                    target["open_via"] = json!("/proc/self/fd");
                }
                let via = if cfg!(target_os = "linux") {
                    " via /proc/self/fd"
                } else {
                    ""
                };
                (target, format!("FIFO {}{via}", display(fifo)))
            }
        };
        self.add(
            HostOperation::LINK_PIPE.at(target, reason, "run"),
            format_args!("Use {label} for network link {access} access."),
        )
    }

    fn link(&mut self, host_policy: &LinkHostPolicy, listen: bool) -> io::Result<()> {
        let (operation, reason, action) = if listen {
            (
                HostOperation::LINK_LISTEN,
                "--provide-net",
                "Listen for downstream guests on",
            )
        } else {
            (
                HostOperation::LINK_CONNECT,
                "--net-from",
                "Connect only to the network provider at",
            )
        };
        let host_policy = match host_policy {
            LinkHostPolicy::Socket(socket_host_policy) => socket_host_policy,
            LinkHostPolicy::Stdio => {
                self.exclusive_stdout(reason, "run")?;
                return self.add(
                    HostOperation::LINK_STDIO.at(
                        json!({"read":"stdin","write":"stdout"}),
                        reason,
                        "run",
                    ),
                    format_args!("Reserve stdin and stdout for one network link."),
                );
            }
            LinkHostPolicy::Fd(fd) => {
                return self.add(
                    HostOperation::LINK_FD.at(
                        json!({"fd":fd,"access":"read_write"}),
                        reason,
                        "run",
                    ),
                    format_args!(
                        "Take ownership of connected socket fd {fd} for one network link."
                    ),
                );
            }
            LinkHostPolicy::RwPair { read, write } => {
                let option = if listen {
                    "--provide-net-rwpair"
                } else {
                    "--net-from-rwpair"
                };
                self.pipe(read, "read", option)?;
                return self.pipe(write, "write", option);
            }
        };
        if !listen {
            match host_policy {
                LinkSocketHostPolicy::UnixDatagram(_) => self.add(
                    HostOperation::LINK_BIND.at(json!({"transport":"unix-dgram","abstract":"random","bytes":16}),reason,"run"),
                    format_args!("Bind a random abstract Unix datagram address for provider replies."),
                )?,
                LinkSocketHostPolicy::Udp(_) | LinkSocketHostPolicy::UdpName { .. } => self.add(
                    HostOperation::LINK_BIND.at(json!({"transport":"udp","bind":"unspecified","auto_port":true,"connected":true}),reason,"run"),
                    format_args!("Bind an OS-assigned UDP port and connect it to the provider."),
                )?,
                LinkSocketHostPolicy::Tcp(_) | LinkSocketHostPolicy::TcpName { .. }
                | LinkSocketHostPolicy::Unix(_) | LinkSocketHostPolicy::UnixSeqpacket(_) => {}
            }
        }
        let (target, label) = match host_policy {
            LinkSocketHostPolicy::Unix(address)
            | LinkSocketHostPolicy::UnixSeqpacket(address)
            | LinkSocketHostPolicy::UnixDatagram(address) => {
                let (transport, same_user) = if matches!(host_policy, LinkSocketHostPolicy::Unix(_))
                {
                    ("unix", true)
                } else if matches!(host_policy, LinkSocketHostPolicy::UnixDatagram(_)) {
                    ("unix-dgram", false)
                } else {
                    ("unix-seqpacket", true)
                };
                let (mut target, description) = match address {
                    UnixSocketAddress::Path(socket) if listen => {
                        let (permissions, via) = socket_permissions();
                        (
                            json!({"transport":transport,"path":path(socket),"create_new":true,
                                  "mode":"0600","chmod_via":permissions,"remove_on_close":true}),
                            format!(
                                "Create {transport} socket {} for downstream guests, set its mode to 0600{via} and remove it on exit if still owned.",
                                display(socket)
                            ),
                        )
                    }
                    UnixSocketAddress::Path(socket) => (
                        json!({"transport":transport,"path":path(socket)}),
                        format!("{action} {transport} socket {}.", display(socket)),
                    ),
                    UnixSocketAddress::Abstract(name) => {
                        let name = OsStr::from_bytes(name);
                        (
                            json!({"transport":transport,"abstract":path(name)}),
                            format!(
                                "{action} abstract {transport} socket {} without file permissions.",
                                display(name)
                            ),
                        )
                    }
                };
                // Named stream and SEQPACKET connections check credentials
                // even for sockets that also have filesystem permissions.
                let user = if same_user {
                    target["same_user"] = json!(true);
                    " Require the same host user."
                } else {
                    ""
                };
                return self.add(
                    operation.at(target, reason, "run"),
                    format_args!("{description}{user} Network link traffic is unencrypted."),
                );
            }
            LinkSocketHostPolicy::Tcp(addr) | LinkSocketHostPolicy::Udp(addr) => {
                let transport = if matches!(host_policy, LinkSocketHostPolicy::Tcp(_)) {
                    "tcp"
                } else {
                    "udp"
                };
                let key = if listen { "bind" } else { "peer" };
                (
                    json!({"transport":transport,(key):addr}),
                    format!("{addr}/{transport}"),
                )
            }
            LinkSocketHostPolicy::TcpName { host, port }
            | LinkSocketHostPolicy::UdpName { host, port } => {
                let transport = if matches!(host_policy, LinkSocketHostPolicy::TcpName { .. }) {
                    "tcp"
                } else {
                    "udp"
                };
                self.add(
                    HostOperation::LINK_RESOLVE.at(
                        json!({"resolver":"host","host":host}),
                        reason,
                        "setup",
                    ),
                    format_args!("Resolve network provider {host} on the host."),
                )?;
                (
                    json!({"transport":transport,"host":host,"port":port}),
                    format!("{host}:{port}/{transport}"),
                )
            }
        };
        self.add(
            operation.at(target, reason, "run"),
            format_args!("{action} {label}. Network link traffic is unencrypted."),
        )
    }
}

#[cfg(test)]
mod test {
    use super::super::{CliCommand, HostPolicyFormat, report};
    use crate::cli::{Cli, Command};
    use clap::Parser as _;
    use serde_json::Value;

    #[test]
    fn preview_names_only_transports_with_peer_credential_checks() -> anyhow::Result<()> {
        for (endpoint, checked) in [
            ("./link", true),
            #[cfg(target_os = "linux")]
            ("@link", true),
            #[cfg(target_os = "linux")]
            ("unix-seqpacket:./link", true),
            #[cfg(target_os = "linux")]
            ("unix-dgram:@link", false),
            ("udp:5026", false),
            ("5026", false),
        ] {
            for (option, operation) in [
                ("--net-from", "network_link.connect"),
                ("--provide-net", "network_link.listen"),
            ] {
                let cli = Cli::try_parse_from(["kakuji", "run", option, endpoint, "app.tar"])?;
                let Command::Run(run) = cli.command else {
                    panic!("expected run")
                };
                let host_policy = run.build_host_policy_and_input()?.host_policy;
                let mut bytes = Vec::new();
                report::write(&mut bytes, HostPolicyFormat::Json, "run", &host_policy)?;
                let preview: Value = serde_json::from_slice(&bytes)?;
                let target = &preview["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|entry| entry["operation"] == operation)
                    .unwrap()["target"];
                assert_eq!(
                    target["same_user"].as_bool(),
                    checked.then_some(true),
                    "{endpoint}"
                );
                let mut text = Vec::new();
                report::write(&mut text, HostPolicyFormat::Text, "run", &host_policy)?;
                assert_eq!(
                    String::from_utf8(text)?.contains("Require the same host user."),
                    checked
                );
            }
        }
        Ok(())
    }
}
