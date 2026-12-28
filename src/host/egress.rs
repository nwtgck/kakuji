//! Host side of explicit port mappings and opt-in outbound TCP and UDP.
use super::tcp;
use crate::host::{HostError, HostResult};
use crate::network::{Direction, NetworkPolicy, Transport};
use std::io;

mod denial;
pub(crate) use denial::{Denials, record_denials};
mod outbound;
mod relay;
#[cfg(test)]
mod test;

use relay::{Channel, Protocol, Relay, Side};

pub(super) fn open(
    policy: NetworkPolicy,
    denials: Option<Denials>,
    remaining_after_shares: Option<u64>,
) -> HostResult<Channel> {
    let mut relay = configure(&policy, denials)?;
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

fn configure(policy: &NetworkPolicy, denials: Option<Denials>) -> HostResult<Relay> {
    let mut relay = Relay::new(Side::Host);
    for forward in &policy.forwards {
        let protocol = match forward.transport {
            Transport::Tcp => Protocol::Tcp,
            Transport::Udp => Protocol::Udp,
        };
        match forward.direction {
            Direction::ToGuest => {
                let addr = relay
                    .listen(protocol, forward.guest, forward.host)
                    .map_err(|error| HostError::Io(error).context(format!("Binding {forward}")))?;
                if forward.host.port() == 0 {
                    let transport = match protocol {
                        Protocol::Tcp => "tcp",
                        Protocol::Udp => "udp",
                    };
                    eprintln!("Published {addr} -> guest:{}/{transport}", forward.guest);
                }
            }
            Direction::ToHost => relay.target(protocol, forward.guest, forward.host),
        }
    }
    if policy.egress_enabled() {
        let mut gateway = outbound::Gateway::new(policy.clone());
        gateway.denials = denials;
        relay.gateway = Some(Box::new(gateway));
    }
    Ok(relay)
}

pub(super) fn guest_ports(policy: NetworkPolicy) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(3 * policy.forwards.len());
    let outbound = policy.egress_enabled();
    for rule in policy.forwards {
        bytes.push(match (rule.transport, rule.direction) {
            (Transport::Tcp, Direction::ToGuest) => relay::TCP_TARGET,
            (Transport::Tcp, Direction::ToHost) => relay::TCP_LISTEN,
            (Transport::Udp, Direction::ToGuest) => relay::UDP_TARGET,
            (Transport::Udp, Direction::ToHost) => relay::UDP_LISTEN,
        });
        bytes.extend(rule.guest.to_be_bytes());
    }
    if outbound {
        bytes.extend([relay::OUTBOUND, 0, 0]);
    }
    bytes
}
