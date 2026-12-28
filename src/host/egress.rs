//! Host side of explicit port mappings and opt-in outbound TCP and UDP.
use super::tcp;
use crate::diagnostic::ensure;
use crate::host::policy::NetworkHostPolicy;
use crate::host::{HostError, HostResult};
use crate::network::{Direction, Transport};
use std::io;

mod denial;
pub(crate) use denial::{Denials, record_denials};
mod outbound;
mod relay;
#[cfg(test)]
mod test;

use relay::{Channel, Protocol, Relay, Side};

pub(super) fn open(
    host_policy: NetworkHostPolicy,
    denials: Option<Denials>,
    remaining_after_shares: Option<u64>,
) -> HostResult<Channel> {
    let mut relay = configure(host_policy, denials)?;
    if let Some(remaining) = remaining_after_shares {
        // A dial may temporarily need two notification descriptors in
        // addition to its socket. Leave space for those, the listeners
        // and the rest of the launcher even with every share handle open.
        let reserve = (remaining / 2).min(64);
        relay.stream_limit = relay
            .stream_limit
            .min((remaining - reserve) as usize)
            .max(1);
    }
    let (launcher, worker) = Channel::pair()?;
    for endpoint in [&launcher, &worker] {
        // A smaller Unix socket buffer can split one frame across several
        // guest polls. Keep larger defaults and tolerate OS-specific caps.
        use rustix::net::sockopt;
        let window = usize::from(relay::WINDOW) * relay::DATA_FRAME;
        if sockopt::socket_send_buffer_size(endpoint).is_ok_and(|size| size < window) {
            let _ = sockopt::set_socket_send_buffer_size(endpoint, window);
        }
        if sockopt::socket_recv_buffer_size(endpoint).is_ok_and(|size| size < window) {
            let _ = sockopt::set_socket_recv_buffer_size(endpoint, window);
        }
    }
    std::thread::Builder::new()
        .name("kakuji-ports".into())
        .spawn(move || {
            if let Err(error) = relay.serve(launcher)
                && !matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                )
            {
                eprintln!("Kakuji port relay: {error}");
            }
        })?;
    Ok(worker)
}

fn configure(mut host_policy: NetworkHostPolicy, denials: Option<Denials>) -> HostResult<Relay> {
    let mut relay = Relay::new(Side::Host);
    for forward in host_policy.take_forwards() {
        let protocol = match forward.transport() {
            Transport::Tcp => Protocol::Tcp,
            Transport::Udp => Protocol::Udp,
        };
        match forward.direction() {
            Direction::ToGuest => {
                let addr = relay
                    .listen(protocol, forward.guest(), forward.host())
                    .map_err(|error| HostError::Io(error).context(format!("Binding {forward}")))?;
                if forward.host().port() == 0 {
                    let transport = match protocol {
                        Protocol::Tcp => "tcp",
                        Protocol::Udp => "udp",
                    };
                    eprintln!("Published {addr} -> guest:{}/{transport}", forward.guest());
                }
            }
            Direction::ToHost => relay.target(protocol, forward.guest(), forward.host()),
        }
    }
    if host_policy.egress_enabled() {
        let mut gateway = outbound::Gateway::new(host_policy);
        gateway.denials = denials;
        relay.gateway = Some(Box::new(gateway));
    }
    Ok(relay)
}

// A worker needs only its end of each mapping and whether an outbound
// relay exists. Neither the fixed host destinations nor the names, CIDRs
// and port ranges governing outbound traffic leave the launcher.
fn guest_ports(host_policy: &NetworkHostPolicy) -> impl Iterator<Item = [u8; 3]> {
    let forwards = host_policy.forwards().iter().map(|rule| {
        let kind = match (rule.transport(), rule.direction()) {
            (Transport::Tcp, Direction::ToGuest) => relay::TCP_TARGET,
            (Transport::Tcp, Direction::ToHost) => relay::TCP_LISTEN,
            (Transport::Udp, Direction::ToGuest) => relay::UDP_TARGET,
            (Transport::Udp, Direction::ToHost) => relay::UDP_LISTEN,
        };
        let [high, low] = rule.guest().to_be_bytes();
        [kind, high, low]
    });
    forwards.chain(
        host_policy
            .egress_enabled()
            .then_some([relay::OUTBOUND, 0, 0]),
    )
}

// A /ports payload larger than the entire guest initramfs is invalid.
const MAX_PORTS: u32 = 24 * 1024 * 1024 / 3;

pub(super) fn send_guest_ports(
    mut writer: impl io::Write,
    host_policy: &NetworkHostPolicy,
) -> HostResult<()> {
    let count =
        u32::try_from(host_policy.forwards().len() + usize::from(host_policy.egress_enabled()))?;
    ensure!((1..=MAX_PORTS).contains(&count), "Invalid guest port count");
    // Write small lists in one call and bound stack use for large ones.
    let mut packet = [0; 4 + 3 * 64];
    packet[..4].copy_from_slice(&count.to_le_bytes());
    let mut offset = 4;
    for entry in guest_ports(host_policy) {
        if offset + 3 > packet.len() {
            writer.write_all(&packet[..offset])?;
            offset = 0;
        }
        packet[offset..offset + 3].copy_from_slice(&entry);
        offset += 3;
    }
    writer.write_all(&packet[..offset])?;
    Ok(())
}

pub(super) fn receive_guest_ports(mut reader: impl io::Read) -> HostResult<(Vec<u8>, bool)> {
    let mut bytes = [0; 4];
    reader.read_exact(&mut bytes)?;
    let count = u32::from_le_bytes(bytes);
    ensure!((1..=MAX_PORTS).contains(&count), "Invalid guest port count");
    let mut ports = vec![0; count as usize * 3];
    reader.read_exact(&mut ports)?;
    let outbound = ports.ends_with(&[relay::OUTBOUND, 0, 0]);
    for mapping in ports
        .chunks_exact(3)
        .take(count as usize - usize::from(outbound))
    {
        ensure!(
            matches!(
                mapping[0],
                relay::TCP_TARGET | relay::TCP_LISTEN | relay::UDP_TARGET | relay::UDP_LISTEN
            ) && mapping[1..] != [0, 0],
            "Invalid guest port mapping"
        );
    }
    Ok((ports, outbound))
}
