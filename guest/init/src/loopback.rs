//! Enable the guest's own loopback interface before the image starts.
//! No external network device or host socket is needed.
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketType, recv, sendto, socket};
use std::io;

pub(super) fn bring_up() -> io::Result<()> {
    const RTM_SETLINK: u16 = 19;
    const REQUEST_ACK: u16 = 1 | 4;
    const NLMSG_ERROR: u16 = 2;
    const LOOPBACK_IFINDEX: u32 = 1;
    const IFF_UP: u32 = 1;
    let fd = socket(AddressFamily::NETLINK, SocketType::RAW, None)?;
    // A single nlmsghdr followed by ifinfomsg. Change only IFF_UP.
    let mut msg = [0u8; 32];
    msg[0..4].copy_from_slice(&32u32.to_ne_bytes());
    msg[4..6].copy_from_slice(&RTM_SETLINK.to_ne_bytes());
    msg[6..8].copy_from_slice(&REQUEST_ACK.to_ne_bytes());
    msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
    msg[20..24].copy_from_slice(&LOOPBACK_IFINDEX.to_ne_bytes());
    msg[24..28].copy_from_slice(&IFF_UP.to_ne_bytes());
    msg[28..32].copy_from_slice(&IFF_UP.to_ne_bytes());
    sendto(&fd, &msg, SendFlags::empty(), &SocketAddrNetlink::new(0, 0))?;
    let mut reply = [0u8; 128];
    let (len, _) = recv(&fd, &mut reply[..], RecvFlags::empty())?;
    if len < 20 || reply[4..6] != NLMSG_ERROR.to_ne_bytes() || reply[8..12] != msg[8..12] {
        return Err(io::Error::other("Invalid loopback acknowledgement"));
    }
    let status = i32::from_ne_bytes(reply[16..20].try_into().expect("netlink status"));
    if status != 0 {
        return Err(io::Error::from_raw_os_error(-status));
    }
    Ok(())
}
