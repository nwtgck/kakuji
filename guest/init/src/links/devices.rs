use super::{Link, Links};
use crate::outbound::netlink::read::{DUMP, Reader, attributes, number};
use crate::outbound::netlink::{CREATE, Message, Netlink};
use rustix::io::Errno;
use std::io;
use std::time::{Duration, Instant};

const RTM_GETLINK: u16 = 18;
const RTM_NEWLINK: u16 = 16;
const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const AF_INET: u8 = 2;
const IFF_UP: u32 = 1;

pub(super) fn identify(links: &mut Links<'_>) -> io::Result<()> {
    // Driver probe order is immaterial. Match the configured private MACs.
    let start = Instant::now();
    loop {
        for link in &mut links.devices {
            link.index = 0;
        }
        let mut request = Message::default();
        request.push(RTM_GETLINK, DUMP, false, &[0; 16], |_| {});
        Reader::new().read(request, RTM_NEWLINK, true, |body| {
            let (header, fields) = body.split_at_checked(16).ok_or(Errno::PROTO)?;
            attributes(fields, |kind, value| {
                if kind == IFLA_ADDRESS
                    && let Some(link) = links.devices.iter_mut().find(|link| value == link.mac())
                {
                    if link.index != 0 || number(&header[8..12])? & IFF_UP != 0 {
                        return Err(Errno::INVAL);
                    }
                    link.index = number(&header[4..8])?;
                }
                Ok(())
            })
        })?;
        if links.devices.iter().all(|link| link.index != 0) {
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

pub(super) fn link_header(index: u32) -> [u8; 16] {
    let mut header = [0; 16];
    header[4..8].copy_from_slice(&index.to_ne_bytes());
    header
}

pub(super) fn activate(net: &Netlink, link: &Link) -> io::Result<()> {
    let mut header = link_header(link.index);
    let mut rename = Message::default();
    rename.push(RTM_SETLINK, 0, true, &header, |fields| {
        fields.attr(IFLA_IFNAME, format!("{}\0", link.name).as_bytes());
    });
    net.send(rename)?;
    let mut address = Message::default();
    let mut info = [AF_INET, 30, 0, 0, 0, 0, 0, 0];
    info[4..].copy_from_slice(&link.index.to_ne_bytes());
    address.push(RTM_NEWADDR, CREATE, true, &info, |fields| {
        fields.attr(2, &link.local().octets()); // IFA_LOCAL
    });
    net.send(address)?;
    header[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
    header[12..16].copy_from_slice(&IFF_UP.to_ne_bytes());
    let mut up = Message::default();
    up.push(RTM_SETLINK, 0, true, &header, |_| {});
    net.send(up)
}

pub(super) fn default_route(net: &Netlink, link: &Link) -> io::Result<()> {
    let mut route = Message::default();
    // Main table, static, global, unicast. Supply never grants a host relay.
    let header = [AF_INET, 0, 0, 0, 254, 4, 0, 1, 0, 0, 0, 0];
    route.push(RTM_NEWROUTE, CREATE, true, &header, |fields| {
        fields.attr(4, &link.index.to_ne_bytes()); // RTA_OIF
        fields.attr(5, &link.provider().octets()); // RTA_GATEWAY
    });
    net.send(route)
}
