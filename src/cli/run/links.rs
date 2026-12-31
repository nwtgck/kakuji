use crate::cli::CliResult;
use crate::cli::shared::endpoint::{self, NetworkEndpoint, NetworkPeerEndpoint, PipeEndpoint};
use crate::host::policy::{
    NetworkHostPolicy,
    links::{LinkHostPolicy, LinkSocketHostPolicy, LinksHostPolicy, PipeHostPolicy},
};
use crate::host::process::LinkOptions;
use clap::Args;

pub(super) const RUN_HELP: &str = "\
With --control stdio: the controller owns stdin and stdout. A main command uses stream 0 without a terminal. With --idle there is no stream 0.

Direct control and network links accept a Unix socket path, unix:PATH, PORT or tcp:IP:PORT.
PORT and tcp:PORT select 127.0.0.1. On Linux, @NAME and unix:@NAME are abstract
sockets without file permissions. Abstract control sockets require the same host user.
Use ./@NAME for a file.

Network links also accept udp:IP:PORT or udp:PORT (loopback). On Linux, use
unix-dgram:PATH or unix-seqpacket:PATH. A Unix datagram client binds a random
abstract return address. Only --net-from accepts hostnames. Use tcp:HOST:PORT
or udp:HOST:PORT. For TCP, omit tcp: only for dotted names or localhost.
Named Unix stream and SEQPACKET links require the same host user.
The link protocol provides no authentication or encryption and may change in minor releases.
Providers accept up to 9 guests per run. Disconnecting does not free a slot.
A connected socket (fd:N, N >= 3), stdio: or a pair of pipes connects one guest.
With stdio: use dedicated pipes. Guest stdin is closed and guest output goes to stderr.

The behavior of --provide-net-uplink and --provide-net-forward-with-nat
is especially likely to change as we improve network isolation.
For consistent forwarding rules across upgrades, use --provide-net alone
and configure forwarding, NAT and firewall rules in the provider image.";

#[derive(Args)]
pub(super) struct LinkArgs {
    /// Get IPv4 connectivity from a provider on wan0. No direct host relay or fallback. Conflicts with --allow-* and --port.
    #[arg(
        long = "net-from",
        value_name = "ENDPOINT",
        value_parser = endpoint::network_peer(),
        group = "upstream",
        conflicts_with = "direct_network",
    )]
    provider_peer: Option<NetworkPeerEndpoint>,
    /// Like --net-from, using two pipes. Each argument is fd:N or an existing FIFO path.
    #[arg(
        long = "net-from-rwpair",
        value_names = ["READ_FROM", "WRITE_TO"],
        value_parser = endpoint::pipe(),
        num_args = 2,
        action = clap::ArgAction::Set,
        group = "upstream",
        conflicts_with = "direct_network",
    )]
    upstream_pipes: Vec<PipeEndpoint>,
    /// Connect downstream guests to lan0 through lan8 without enabling IP forwarding. Use a Unix socket, loopback PORT or numeric IP:PORT.
    #[arg(
        long = "provide-net",
        value_name = "ENDPOINT",
        value_parser = endpoint::network(),
        group = "provider",
    )]
    downstream_endpoint: Option<NetworkEndpoint>,
    /// Like --provide-net, using two pipes. Each argument is fd:N or an existing FIFO path.
    #[arg(
        long = "provide-net-rwpair",
        value_names = ["READ_FROM", "WRITE_TO"],
        value_parser = endpoint::pipe(),
        num_args = 2,
        action = clap::ArgAction::Set,
        group = "provider",
    )]
    downstream_pipes: Vec<PipeEndpoint>,
    /// Restrict forwarded downstream traffic to this guest interface with no fallback. Leave IP forwarding unchanged.
    #[arg(
        long = "provide-net-uplink",
        value_name = "IFACE",
        requires = "provider",
        value_parser = parse_uplink,
    )]
    guest_uplink: Option<String>,
    /// Set up IPv4 forwarding and source NAT when the uplink appears, without waiting for a VPN connection. Requires --provide-net-uplink.
    #[arg(long = "provide-net-forward-with-nat", requires = "guest_uplink")]
    forward_with_nat: bool,
}

fn parse_uplink(name: &str) -> Result<String, &'static str> {
    if name.is_empty()
        || name.len() > 15
        || matches!(name, "." | "..")
        || name
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b':' | 0))
    {
        return Err("Expected a Linux interface name (1 to 15 bytes)");
    }
    if name == "lo" || matches!(name.as_bytes(), [b'l', b'a', b'n', b'0'..=b'8']) {
        return Err("Loopback and downstream interfaces cannot be uplinks");
    }
    Ok(name.into())
}

fn link_host_policy(endpoint: NetworkEndpoint) -> LinkHostPolicy {
    match endpoint {
        NetworkEndpoint::UnixDatagram(address) => {
            LinkHostPolicy::Socket(LinkSocketHostPolicy::UnixDatagram(address))
        }
        NetworkEndpoint::Udp(address) => LinkHostPolicy::Socket(LinkSocketHostPolicy::Udp(address)),
        NetworkEndpoint::UnixSeqpacket(address) => {
            LinkHostPolicy::Socket(LinkSocketHostPolicy::UnixSeqpacket(address))
        }
        NetworkEndpoint::Fd(number) => LinkHostPolicy::Fd(number),
        NetworkEndpoint::Stdio => LinkHostPolicy::Stdio,
        NetworkEndpoint::Unix(address) => {
            LinkHostPolicy::Socket(LinkSocketHostPolicy::Unix(address))
        }
        NetworkEndpoint::Tcp(address) => LinkHostPolicy::Socket(LinkSocketHostPolicy::Tcp(address)),
    }
}

fn pipe_host_policy(endpoint: PipeEndpoint) -> PipeHostPolicy {
    match endpoint {
        PipeEndpoint::Fd(number) => PipeHostPolicy::Fd(number),
        PipeEndpoint::Path(path) => PipeHostPolicy::Path(path),
    }
}

fn pair_host_policy(pipes: Vec<PipeEndpoint>) -> Option<LinkHostPolicy> {
    if pipes.is_empty() {
        return None;
    }
    let [read, write]: [PipeEndpoint; 2] =
        pipes.try_into().expect("clap requires two pipe endpoints");
    Some(LinkHostPolicy::RwPair {
        read: pipe_host_policy(read),
        write: pipe_host_policy(write),
    })
}

impl LinkArgs {
    pub(super) fn uses_stdio(&self) -> bool {
        matches!(
            self.provider_peer,
            Some(NetworkPeerEndpoint::Direct(NetworkEndpoint::Stdio))
        ) || matches!(self.downstream_endpoint, Some(NetworkEndpoint::Stdio))
    }

    pub(super) fn build_host_policy_and_input(
        self,
        network_host_policy: &NetworkHostPolicy,
    ) -> CliResult<(Option<LinksHostPolicy>, LinkOptions)> {
        let link_options = LinkOptions {
            uplink: self.guest_uplink,
            forward_with_nat: self.forward_with_nat,
        };
        if self.provider_peer.is_none()
            && self.downstream_endpoint.is_none()
            && self.upstream_pipes.is_empty()
            && self.downstream_pipes.is_empty()
        {
            return Ok((None, link_options));
        }
        let from = self
            .provider_peer
            .map(|peer| match peer {
                NetworkPeerEndpoint::Direct(endpoint) => link_host_policy(endpoint),
                NetworkPeerEndpoint::UdpName { host, port } => {
                    LinkHostPolicy::Socket(LinkSocketHostPolicy::UdpName { host, port })
                }
                NetworkPeerEndpoint::TcpName { host, port } => {
                    LinkHostPolicy::Socket(LinkSocketHostPolicy::TcpName { host, port })
                }
            })
            .or_else(|| pair_host_policy(self.upstream_pipes));
        let provide = self
            .downstream_endpoint
            .map(link_host_policy)
            .or_else(|| pair_host_policy(self.downstream_pipes));
        let links_host_policy = LinksHostPolicy::new(from, provide, network_host_policy)?;
        Ok((Some(links_host_policy), link_options))
    }
}
