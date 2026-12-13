// Describe the guest's own registrations and live sockets. The host's procfs
// can describe a completely different kernel and network namespace.
use std::collections::HashSet;
use std::fmt::Write as _;
use std::rc::Rc;

use super::super::{Socket, SyscallContext};
use crate::image::Device;
use crate::kernel::run::{
    Process, inet::Family, netlink::RouteSocket, tcp_loopback::TcpSocket, udp::UdpSocket,
    unix_socket::UnixSocket,
};

pub(super) fn devices() -> String {
    let mut text = String::from("Character devices:\n");
    for (device, name) in [
        (Device::Null, "mem"),
        (Device::Tty, "/dev/tty"),
        (Device::Ptmx, "/dev/ptmx"),
        (Device::Tun, "misc"),
        (Device::Pts(0), "pts"),
    ] {
        let major = device.number() >> 20;
        writeln!(text, "{major:3} {name}").expect("write to String");
    }
    text.push_str("\nBlock devices:\n");
    text
}

pub(super) fn protocols(
    caller: &SyscallContext<'_, '_>,
    peers: &[Option<Process<'_, '_>>],
) -> Vec<u8> {
    let mut counts = [0usize; 7];
    let mut seen = HashSet::new();
    // Fork, dup and blocked receive calls can all refer to one socket.
    let mut count = |ctx: &SyscallContext<'_, '_>| {
        for socket in ctx.socket_roots() {
            if !seen.insert(Rc::as_ptr(&socket).cast::<()>()) {
                continue;
            }
            let row = match &*socket {
                Socket::Tcp(tcp) => usize::from(tcp.inet.family == Family::V6),
                Socket::Udp(udp) => 2 + usize::from(udp.inet.family == Family::V6),
                Socket::Route(_) => 4,
                Socket::Unix(unix) => 5 + usize::from(unix.kind() == 1),
            };
            counts[row] += 1;
        }
    };
    count(caller);
    for process in peers.iter().flatten() {
        count(&process.kernel);
    }

    let mut text = String::from(
        "protocol  size sockets  memory press maxhdr  slab module     cl co di ac io in de sh ss gs se re bi br ha uh gp em\n",
    );
    // Memory accounting, slab caches and Linux struct proto callback
    // pointers are unavailable for these Rust implementations.
    for ((name, size), sockets) in [
        ("TCP", size_of::<TcpSocket>()),
        ("TCPv6", size_of::<TcpSocket>()),
        ("UDP", size_of::<UdpSocket>()),
        ("UDPv6", size_of::<UdpSocket>()),
        ("NETLINK", size_of::<RouteSocket>()),
        ("UNIX", size_of::<UnixSocket<'_>>()),
        ("UNIX-STREAM", size_of::<UnixSocket<'_>>()),
    ]
    .into_iter()
    .zip(counts)
    {
        writeln!(text, "{name:8} {size:5} {sockets:6}      -1   NI       0   no   kernel      n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n").expect("write to String");
    }
    text.into_bytes()
}
