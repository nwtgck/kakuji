//! Describe the selected rules. No resolver, listener, or client is opened here.
use super::{HostOperation, HostPolicyReport, display, path};
use crate::control::{DirectEndpoint, Endpoint};
use crate::host::policy::{
    AccelerationHostPolicy, GuiListenerHostPolicy, HvfHostPolicy, NetworkHostPolicy,
};
use crate::host::unix::UnixSocketAddress;
use crate::network::{Direction, Forward, Host, NameScope, Transport};
use serde_json::json;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;

// Both explicit control sockets and private container control sockets
// use host::unix::restrict_socket.
pub(super) fn socket_permissions() -> (&'static str, &'static str) {
    if cfg!(target_os = "linux") {
        ("/proc/self/fd", " via /proc/self/fd")
    } else {
        ("chmodat_nofollow", "")
    }
}

impl<W: Write> HostPolicyReport<W> {
    pub(in crate::cli) fn network(
        &mut self,
        host_policy: &NetworkHostPolicy,
        container: bool,
    ) -> io::Result<()> {
        // A fixed forward and a guest-selected destination grant different
        // operations. In particular, neither implies permission for the other.
        if !host_policy.egress_enabled() {
            self.add(
                HostOperation::NETWORK_OUTBOUND.at(
                    json!({"default":"deny", "protocols":[]}),
                    "default",
                    "run",
                ),
                format_args!("No guest-selected outbound TCP or UDP destinations."),
            )?;
        }
        let mut names = false;
        let mut addresses = false;
        for rule in host_policy.rules() {
            let (protocols, label, reason): (&[&str], _, _) = match rule.transport {
                Some(Transport::Tcp) => (&["tcp"], "TCP", "--allow-tcp"),
                Some(Transport::Udp) => (&["udp"], "UDP", "--allow-udp"),
                None => (&["tcp", "udp"], "TCP and UDP", "--allow-net"),
            };
            let (host, port) = rule.destination();
            let (dest, detail) = match host {
                Host::Any => {
                    names = true;
                    addresses = true;
                    (
                        json!({"kind":"any"}),
                        " (all names and eligible IPv4 addresses)",
                    )
                }
                Host::Ip { address, prefix } => {
                    addresses = true;
                    (
                        json!({"kind":"ipv4", "address":address, "prefix":prefix}),
                        "",
                    )
                }
                Host::Name { domain, scope } => {
                    names = true;
                    let (depth, detail) = match scope {
                        NameScope::Exact => ("exact", ""),
                        NameScope::Child => ("child", " (one subdomain level, excluding the apex)"),
                        NameScope::Descendant => {
                            ("descendant", " (any subdomain depth, excluding the apex)")
                        }
                    };
                    (
                        json!({"kind":"name", "domain":domain, "scope":depth}),
                        detail,
                    )
                }
            };
            self.add(
                HostOperation::NETWORK_OUTBOUND.at(
                    json!({
                        "default":"deny", "protocols":protocols, "destination":dest, "port":port
                    }),
                    reason,
                    "run",
                ),
                format_args!("Allow outbound {label} to {rule}{detail}."),
            )?;
        }
        if addresses {
            let excluded = NetworkHostPolicy::DIRECT_IPV4_EXCLUSIONS
                .map(|(ip, prefix)| format!("{ip}/{prefix}"));
            self.add(
                HostOperation::NETWORK_EXCLUDE.at(
                    json!({"direct_ipv4":excluded}),
                    "direct IPv4 restrictions",
                    "run",
                ),
                format_args!("Exclude direct IPv4 access to {}.", excluded.join(", ")),
            )?;
        }
        if names {
            self.add(
                HostOperation::NETWORK_RESOLVE
                    .at(
                        json!({"resolver":"host", "may_resolve_locally":true}),
                        "authorized names",
                        "run",
                    )
                    .when("matching_destination"),
                format_args!(
                    "Resolve permitted names on the host. Names may resolve to local addresses."
                ),
            )?;
        }
        for forward in host_policy.forwards() {
            self.forward(forward, if container { "--publish" } else { "--port" })?;
        }
        Ok(())
    }

    fn forward(&mut self, forward: &Forward, reason: &'static str) -> io::Result<()> {
        let host = forward.host();
        let guest = forward.guest();
        let protocol = match forward.transport() {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        };
        let target = json!({"protocol":protocol, "host":host, "guest_port":guest, "auto_port":host.port()==0});
        match forward.direction() {
            Direction::ToGuest => {
                let automatic = if host.port() == 0 {
                    " (OS-assigned port)"
                } else {
                    ""
                };
                self.add(
                    HostOperation::PORT_LISTEN.at(target, reason, "run"),
                    format_args!(
                        "Listen on {host}/{protocol}{automatic} and forward to guest port {guest}."
                    ),
                )
            }
            Direction::ToHost => self.add(
                HostOperation::PORT_FORWARD.at(target, reason, "run"),
                format_args!(
                    "Forward guest port {guest}/{protocol} to the fixed destination {host}."
                ),
            ),
        }
    }

    pub(in crate::cli) fn gui(
        &mut self,
        gui_host_policy: &GuiListenerHostPolicy,
    ) -> io::Result<()> {
        let bind = match gui_host_policy {
            GuiListenerHostPolicy::Http(address)
            | GuiListenerHostPolicy::Vnc { address, .. }
            | GuiListenerHostPolicy::Rdp(address) => address,
        };
        let automatic = if bind.port() == 0 {
            " (OS-assigned port)"
        } else {
            ""
        };
        match gui_host_policy {
            GuiListenerHostPolicy::Http(_) => self.add(
                HostOperation::GUI_LISTEN.at(
                    json!({
                        "bind":bind, "auto_port":bind.port()==0, "transport":"tcp",
                        "protocols":["http","websocket"],
                        "audio":{"direction":"guest_to_viewer", "when":"viewer_requests_playback"},
                        "clipboard":{"text":"bidirectional", "when":"browser_and_guest_support"},
                    }),
                    "--gui",
                    "run",
                ),
                format_args!(
                    "Serve the GUI on {bind}/tcp{automatic} over HTTP and WebSocket. Clients can view and control the guest and opt in to hearing its audio. The browser and guest can exchange clipboard text when both support it."
                ),
            ),
            GuiListenerHostPolicy::Vnc { password_file, .. } => {
                let (authentication, access) = match password_file {
                    Some(file_host_policy) => {
                        let source = file_host_policy.path();
                        self.add(
                            HostOperation::VNC_PASSWORD_READ.at(
                                json!({"path": path(source)}),
                                "--vnc-password-file",
                                "setup",
                            ),
                            format_args!("Read the VNC password once from {}.", display(source)),
                        )?;
                        ("vnc", "with VNC password authentication and no encryption.")
                    }
                    None => (
                        "none",
                        "without authentication or encryption. Anyone who can connect can view and control the guest.",
                    ),
                };
                self.add(
                    HostOperation::GUI_LISTEN.at(
                        json!({
                            "bind":bind, "auto_port":bind.port()==0, "transport":"tcp",
                            "protocols":["rfb"], "authentication":authentication, "encryption":"none",
                        }),
                        "--vnc",
                        "run",
                    ),
                    format_args!(
                        "Serve VNC on {bind}/tcp{automatic} {access} No audio or clipboard sharing."
                    ),
                )
            }
            GuiListenerHostPolicy::Rdp(_) => self.add(
                HostOperation::GUI_LISTEN.at(
                    json!({
                        "bind":bind, "auto_port":bind.port()==0, "transport":"tcp",
                        "protocols":["rdp"], "authentication":"none", "encryption":"tls",
                        "certificate":"ephemeral_self_signed",
                    }),
                    "--rdp",
                    "run",
                ),
                format_args!(
                    "Serve RDP on {bind}/tcp{automatic} over TLS with a temporary self-signed certificate. Anyone who can connect can view and control the guest. No audio or clipboard sharing."
                ),
            ),
        }
    }

    pub(in crate::cli) fn control(&mut self, endpoint: &Endpoint) -> io::Result<()> {
        let protocol = match endpoint {
            Endpoint::HttpTcp(_) | Endpoint::HttpUnix(_) => "http",
            Endpoint::Tcp(_) | Endpoint::Unix(_) | Endpoint::Stdio => "direct",
        };
        let label = if protocol == "http" {
            "HTTP control"
        } else {
            "control"
        };
        match endpoint {
            Endpoint::Stdio => {
                self.exclusive_stdout("--control", "run")?;
                self.add(
                    HostOperation::CONTROL_STDIO.at(
                        json!({"transport":"stdio", "protocol":protocol}),
                        "--control",
                        "run",
                    ),
                    format_args!("Reserve stdin and stdout for control without a listener."),
                )?;
            }
            Endpoint::Tcp(addr) | Endpoint::HttpTcp(addr) => self.add(
                HostOperation::CONTROL_LISTEN.at(
                    json!({"transport":"tcp", "protocol":protocol, "bind":addr}),
                    "--control",
                    "run",
                ),
                format_args!("Listen for {label} on {addr}."),
            )?,
            Endpoint::Unix(UnixSocketAddress::Abstract(name)) => {
                let name = OsStr::from_bytes(name);
                self.add(
                    HostOperation::CONTROL_LISTEN.at(
                        json!({"transport":"unix", "protocol":protocol, "abstract":path(name),"same_user":true}),
                        "--control",
                        "run",
                    ),
                    format_args!(
                        "Listen for {label} on abstract Unix socket {}. Require the same host user. No file permissions apply.",
                        display(name)
                    ),
                )?;
            }
            Endpoint::Unix(UnixSocketAddress::Path(socket)) | Endpoint::HttpUnix(socket) => {
                let (permissions, via) = socket_permissions();
                self.add(
                    HostOperation::CONTROL_LISTEN.at(
                        json!({"transport":"unix", "protocol":protocol,
                            "path":path(socket), "create_new":true, "mode":"0600",
                            "chmod_via":permissions, "remove_on_close":true}),
                        "--control",
                        "run",
                    ),
                    format_args!(
                        "Create the Unix socket {} for {label}, set its mode to 0600{via} and remove it on exit if still owned.",
                        display(socket)
                    ),
                )?;
            }
        }
        self.add(
            HostOperation::CONTROL_GUEST.at(json!({"access":"existing_guest"}), "--control", "run"),
            format_args!(
                "Controllers can run commands and use the guest's shares and network access."
            ),
        )
    }

    pub(in crate::cli) fn connect(&mut self, endpoint: &DirectEndpoint) -> io::Result<()> {
        match endpoint {
            DirectEndpoint::Unix(UnixSocketAddress::Abstract(name)) => {
                let name = OsStr::from_bytes(name);
                self.add(
                    HostOperation::CONTROL_CONNECT.at(
                        json!({"transport":"unix","abstract":path(name),"same_user":true}),
                        "ENDPOINT",
                        "exec",
                    ),
                    format_args!(
                        "Connect to the running guest over abstract Unix socket {}. Require the same host user.",
                        display(name)
                    ),
                )
            }
            DirectEndpoint::Unix(UnixSocketAddress::Path(socket)) => self.add(
                HostOperation::CONTROL_CONNECT.at(
                    json!({"transport":"unix","path":path(socket)}),
                    "ENDPOINT",
                    "exec",
                ),
                format_args!(
                    "Connect to the running guest over the Unix socket {}.",
                    display(socket)
                ),
            ),
            DirectEndpoint::Tcp(addr) => self.add(
                HostOperation::CONTROL_CONNECT.at(
                    json!({"transport":"tcp","peer":addr}),
                    "ENDPOINT",
                    "exec",
                ),
                format_args!("Connect to the running guest over TCP at {addr}."),
            ),
        }?;
        self.add(
            HostOperation::CONTROL_GUEST.at(json!({"access":"existing_guest"}), "exec", "exec"),
            format_args!(
                "Run a command with the existing guest's access to host shares and the network."
            ),
        )
    }

    pub(in crate::cli) fn acceleration(
        &mut self,
        host_policy: AccelerationHostPolicy,
    ) -> io::Result<()> {
        match host_policy {
            AccelerationHostPolicy::Kvm => self.add(
                HostOperation::CPU_KVM.at(json!({"device":"/dev/kvm", "helper":"vcpu", "via":"/proc/self/fd"}),
                    "--host-kvm",
                    "run",
                ),
                format_args!("Select /dev/kvm and let the host CPU helper open that device via /proc/self/fd and access guest RAM."),
            ),
            AccelerationHostPolicy::Hvf(HvfHostPolicy::Required) => self.add(
                HostOperation::CPU_HVF.at(json!({"framework":"Hypervisor.framework"}),
                    "--host-hvf",
                    "run",
                ),
                format_args!("Use Hypervisor.framework on the host."),
            ),
            AccelerationHostPolicy::Hvf(HvfHostPolicy::IfAvailable) => self.add(
                HostOperation::CPU_HVF.at(json!({"framework":"Hypervisor.framework"}),
                    "default",
                    "run",
                ).when("hvf_available"),
                format_args!("Use Hypervisor.framework if available on the host."),
            ),
            AccelerationHostPolicy::None => Ok(()),
        }
    }
}
