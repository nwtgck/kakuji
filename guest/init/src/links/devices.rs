use super::{Link, Links};
use crate::guest_network::GuestInterfaceIndex;
use crate::outbound::netlink::header::{
    ACK, CREATE, DUMP, RTM_GETLINK, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE, RTM_SETLINK,
};
use crate::outbound::netlink::read::{Reader, attributes, number};
use crate::outbound::netlink::{Message, Netlink};
use rustix::io::Errno;
use std::io;
use std::time::{Duration, Instant};

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const AF_INET: u8 = 2;
const IFF_UP: u32 = 1;

pub(super) fn identify(links: &mut Links<'_>) -> io::Result<()> {
    // Driver probe order is immaterial. Match the configured private MACs.
    let start = Instant::now();
    loop {
        for link in &mut links.devices {
            link.index = GuestInterfaceIndex::UNSPECIFIED;
        }
        let mut request = Message::default();
        request.push(RTM_GETLINK, DUMP, &[0; 16], |_| {});
        Reader::new().read(request, RTM_NEWLINK, true, |body| {
            let (header, fields) = body.split_at_checked(16).ok_or(Errno::PROTO)?;
            attributes(fields, |kind, value| {
                if kind == IFLA_ADDRESS
                    && let Some(link) = links.devices.iter_mut().find(|link| value == link.mac())
                {
                    if link.index != GuestInterfaceIndex::UNSPECIFIED
                        || number(&header[8..12])? & IFF_UP != 0
                    {
                        return Err(Errno::INVAL);
                    }
                    link.index = GuestInterfaceIndex::from_raw(number(&header[4..8])?);
                }
                Ok(())
            })
        })?;
        if links
            .devices
            .iter()
            .all(|link| link.index != GuestInterfaceIndex::UNSPECIFIED)
        {
            return Ok(());
        }
        if start.elapsed() >= Duration::from_secs(1) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Missing guest network device",
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn link_header(index: GuestInterfaceIndex) -> [u8; 16] {
    let mut header = [0; 16];
    header[4..8].copy_from_slice(&index.as_raw().to_ne_bytes());
    header
}

pub(super) fn activate(net: &Netlink, link: &Link) -> io::Result<()> {
    let mut header = link_header(link.index);
    let mut rename = Message::default();
    rename.push(RTM_SETLINK, ACK, &header, |fields| {
        fields.attr(IFLA_IFNAME, format!("{}\0", link.name).as_bytes());
    });
    net.send(rename)?;
    let mut address = Message::default();
    let mut info = [AF_INET, 30, 0, 0, 0, 0, 0, 0];
    info[4..].copy_from_slice(&link.index.as_raw().to_ne_bytes());
    address.push(RTM_NEWADDR, CREATE | ACK, &info, |fields| {
        fields.attr(2, &link.local().octets()); // IFA_LOCAL
    });
    net.send(address)?;
    header[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
    header[12..16].copy_from_slice(&IFF_UP.to_ne_bytes());
    let mut up = Message::default();
    up.push(RTM_SETLINK, ACK, &header, |_| {});
    net.send(up)
}

pub(super) fn default_route(net: &Netlink, link: &Link) -> io::Result<()> {
    let mut route = Message::default();
    // Main table, static, global, unicast. Supply never grants a host relay.
    let header = [AF_INET, 0, 0, 0, 254, 4, 0, 1, 0, 0, 0, 0];
    route.push(RTM_NEWROUTE, CREATE | ACK, &header, |fields| {
        fields.attr(4, &link.index.as_raw().to_ne_bytes()); // RTA_OIF
        fields.attr(5, &link.provider().octets()); // RTA_GATEWAY
    });
    net.send(route)
}
