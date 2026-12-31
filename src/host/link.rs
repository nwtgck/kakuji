//! Network links between independently launched guests. Only the launcher
//! owns endpoints. A worker receives its own NIC channels and Linux setup,
//! never permission to open a socket, resolve a name, or select a peer.
use super::channel::Control;
use super::policy::links::LinkSocketHostPolicy;
use super::process::{self, LinkOptions};
use super::{HostError, HostResult};
use crate::diagnostic::ensure;
use crate::guest::network::LinkSlot;
use inherited::{Inherited, ReservedLink};
use peer::Peer;
use rustix::fs::FileType;
use service::Service;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub(crate) mod inherited;
pub(crate) use inherited::ReservedLinks;
mod datagram;
mod endpoint;
mod handshake;
mod peer;
mod relay;
mod service;
#[cfg(test)]
mod test;

const DOWNSTREAMS: u8 = 9;

impl LinkSlot {
    fn is_assigned(self) -> bool {
        (1..=Self::MAX.as_raw()).contains(&self.as_raw())
    }

    fn available_downstreams(self) -> u8 {
        DOWNSTREAMS.min(Self::MAX.as_raw().saturating_sub(self.as_raw()))
    }
}

// Don't spend a whole hostname's timeout on its first address. The last
// address may use all remaining time, as may a single numeric address.
fn candidate_timeout(remaining: Duration, others: usize) -> Duration {
    if others == 0 {
        return remaining;
    }
    let count = u32::try_from(others.saturating_add(1)).unwrap_or(u32::MAX);
    (remaining / count).min(Duration::from_secs(2))
}
const GUEST_CONFIG_VERSION: u8 = 1;
const UDP_UPSTREAM: u8 = 1;
const UDP_DOWNSTREAM: u8 = 2;

// Leave room on a 1500-byte outer path for IPv6 (40), UDP (8), the
// datagram header (41), length (2), and a tagged Ethernet header (18).
const UDP_MTU: u16 = 1380;

pub(crate) struct GuestNic {
    pub(crate) mac: [u8; 6],
    pub(crate) mtu: u16,
    pub(crate) channel: File,
}

// /network-links contains only settings for this guest. Both startup
// endpoints derive the same slot and MACs without taking host policy or
// interface names from any external message.
pub(crate) struct GuestLinks {
    pub(crate) interfaces: Vec<GuestNic>,
    pub(crate) config: Vec<u8>,
}

pub(super) struct PreparedLinks {
    config: Vec<u8>,
    udp: u8,
    workers: Vec<File>,
    services: LinkServices,
}

// Keep each transport alive while the guest runs. Dropping a guard cancels
// and joins its relay, including on partial startup failure.
#[derive(Default)]
pub(super) struct LinkServices {
    streams: Option<Service>,
    from_datagram: Option<Service>,
    provide_datagram: Option<Service>,
}

enum Endpoint {
    Socket(LinkSocketHostPolicy),
    Connected(Peer),
    Datagram(ReservedLink),
}

impl From<ReservedLink> for Endpoint {
    fn from(link: ReservedLink) -> Self {
        match link {
            ReservedLink::Direct(Inherited::Datagram { .. })
            | ReservedLink::Socket(
                LinkSocketHostPolicy::Udp(_)
                | LinkSocketHostPolicy::UdpName { .. }
                | LinkSocketHostPolicy::UnixDatagram(_),
            ) => Self::Datagram(link),
            ReservedLink::Socket(host_policy) => Self::Socket(host_policy),
            ReservedLink::Direct(Inherited::Stream(file)) => Self::Connected(Peer::Stream(file)),
            ReservedLink::Direct(Inherited::Seqpacket(file)) => Self::Connected(Peer::Packet(file)),
            ReservedLink::Direct(Inherited::Pair { input, output }) => {
                Self::Connected(Peer::Pair { input, output })
            }
        }
    }
}

impl ReservedLinks {
    pub(super) fn has_upstream(&self) -> bool {
        self.from.is_some()
    }
}

fn uses_udp(link: &ReservedLink) -> bool {
    matches!(
        link,
        ReservedLink::Direct(Inherited::Datagram { udp: true, .. })
            | ReservedLink::Socket(
                LinkSocketHostPolicy::Udp(_) | LinkSocketHostPolicy::UdpName { .. }
            )
    )
}

pub(super) fn open(reserved: ReservedLinks, options: LinkOptions) -> HostResult<PreparedLinks> {
    let uplink = options.uplink.as_deref().unwrap_or("");
    ensure!(
        uplink.len() <= 15 && !uplink.contains('\0'),
        "Invalid uplink interface"
    );
    ensure!(
        !options.forward_with_nat || !uplink.is_empty(),
        "Missing upstream interface"
    );
    ensure!(
        reserved.provide.is_some() || uplink.is_empty(),
        "Missing network listener"
    );
    // Bind and negotiate all transports before handing any descriptor to
    // the worker. The first channel is the upstream, followed by LAN slots.
    let mut udp = 0;
    if reserved.from.as_ref().is_some_and(uses_udp) {
        udp |= UDP_UPSTREAM;
    }
    if reserved.provide.as_ref().is_some_and(uses_udp) {
        udp |= UDP_DOWNSTREAM;
    }
    let mut services = LinkServices::default();
    let mut workers = Vec::new();
    let mut ports = Vec::new();
    let mut join_stream = |mut stream: Peer| -> HostResult<LinkSlot> {
        let slot = handshake::join(&mut stream)
            .map_err(|e| HostError::Io(e).context("Joining the provider network"))?;
        ports.push(relay::Port::upstream(channel(&mut workers)?, stream));
        Ok(slot)
    };
    let parent = match reserved.from.map(Endpoint::from) {
        None => LinkSlot::UNASSIGNED,
        Some(Endpoint::Datagram(host_policy)) => {
            let (slot, worker, service) = datagram::connect(host_policy)
                .map_err(|e| HostError::Io(e).context("Joining the provider network"))?;
            services.from_datagram = Some(service);
            workers.push(worker);
            slot
        }
        Some(Endpoint::Connected(peer)) => join_stream(peer)?,
        Some(Endpoint::Socket(host_policy)) => {
            let peer = endpoint::connect(host_policy)
                .map_err(|e| HostError::Io(e).context("Connecting to the network provider"))?;
            join_stream(peer)?
        }
    };
    let mut listener = None;
    let count = match reserved.provide {
        None => 0,
        Some(link) => {
            ensure!(
                parent < LinkSlot::MAX,
                "Guest network chain has no remaining slots"
            );
            let count = match &link {
                ReservedLink::Socket(_) => parent.available_downstreams(),
                ReservedLink::Direct(_) => 1,
            };
            match Endpoint::from(link) {
                Endpoint::Datagram(host_policy) => {
                    let mut channels = Vec::with_capacity(count.into());
                    for _ in 0..count {
                        channels.push(channel(&mut workers)?);
                    }
                    services.provide_datagram = Some(
                        datagram::provide(host_policy, parent, channels).map_err(|e| {
                            HostError::Io(e).context("Listening for guest network clients")
                        })?,
                    );
                }
                Endpoint::Socket(host_policy) => {
                    listener = Some(endpoint::bind(host_policy).map_err(|e| {
                        HostError::Io(e).context("Listening for guest network clients")
                    })?);
                    for i in 1..=count {
                        ports.push(relay::Port::downstream(
                            channel(&mut workers)?,
                            parent.downstream(i),
                        ));
                    }
                }
                Endpoint::Connected(peer) => {
                    let mut port =
                        relay::Port::downstream(channel(&mut workers)?, parent.downstream(1));
                    port.offer(peer)?;
                    ports.push(port);
                }
            }
            count
        }
    };
    if !ports.is_empty() {
        services.streams = Some(relay::start(listener, ports)?);
    }
    let mut config = vec![
        GUEST_CONFIG_VERSION,
        parent.as_raw(),
        count,
        u8::from(options.forward_with_nat),
    ];
    config.extend_from_slice(uplink.as_bytes());
    Ok(PreparedLinks {
        config,
        udp,
        workers,
        services,
    })
}

impl PreparedLinks {
    pub(super) fn start(self, control: &mut UnixStream) -> HostResult<LinkServices> {
        // Transport choices stay on the launcher/worker channel. Linux
        // learns the MTU directly from each device, not from /network-links.
        control.write_all(&[self.config.len() as u8, self.udp])?;
        control.write_all(&self.config)?;
        for worker in self.workers {
            process::send_files(control, b'L', &[worker.as_fd()])?;
        }
        Ok(self.services)
    }
}

fn channel(workers: &mut Vec<File>) -> io::Result<File> {
    let (host, worker) = channel_pair()?;
    workers.push(worker);
    Ok(host)
}

fn channel_pair() -> io::Result<(File, File)> {
    use std::os::fd::OwnedFd;
    let (host, worker) = UnixStream::pair()?;
    for end in [&host, &worker] {
        end.set_nonblocking(true)?;
        #[cfg(target_os = "macos")]
        rustix::net::sockopt::set_socket_nosigpipe(end, true)?;
    }
    Ok((
        File::from(OwnedFd::from(host)),
        File::from(OwnedFd::from(worker)),
    ))
}

pub(super) fn receive() -> HostResult<GuestLinks> {
    let mut header = [0; 2];
    Control.read_exact(&mut header)?;
    let [size, udp] = header;
    ensure!(
        (4..=19).contains(&size) && udp & !(UDP_UPSTREAM | UDP_DOWNSTREAM) == 0,
        "Invalid network link settings size"
    );
    let mut config = vec![0; usize::from(size)];
    Control.read_exact(&mut config)?;
    let parent = LinkSlot::from_raw(config[1]);
    let count = config[2];
    ensure!(
        config[0] == GUEST_CONFIG_VERSION
            && count <= DOWNSTREAMS
            && parent.fits(count)
            && config[3] <= 1,
        "Invalid network link settings"
    );
    let mut interfaces = Vec::new();
    let mut port = |slot: LinkSlot, side, transport| -> HostResult<()> {
        let [file] = process::receive_files(b'L')?;
        process::check_kind(&file, FileType::Socket)?;
        interfaces.push(GuestNic {
            mac: [0x02, 0x4b, 0x41, 0x4b, slot.as_raw(), side],
            mtu: if udp & transport != 0 { UDP_MTU } else { 1500 },
            channel: file,
        });
        Ok(())
    };
    if parent != LinkSlot::UNASSIGNED {
        port(parent, 2, UDP_UPSTREAM)?;
    }
    for i in 1..=count {
        port(parent.downstream(i), 1, UDP_DOWNSTREAM)?;
    }
    Ok(GuestLinks { interfaces, config })
}
