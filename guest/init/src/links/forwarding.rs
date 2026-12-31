//! Only automatic NAT needs an uplink watcher. A VPN interface can appear
//! after the entrypoint starts, or be recreated when its tunnel reconnects.
use super::{Links, devices::link_header};
use crate::guest_network::GuestInterfaceIndex;
use crate::outbound::netlink::header::{
    ACK, NO_FLAGS, RTM_DELLINK, RTM_GETLINK, RTM_NEWLINK, RTM_SETLINK,
};
use crate::outbound::netlink::read::{Reader, attributes, ipv4_forwarding, number};
use crate::outbound::netlink::{Message, Netlink};
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{RecvFlags, bind, recvfrom};
use std::io;

const IFLA_IFNAME: u16 = 3;
const IFLA_AF_SPEC: u16 = 26;

struct Uplink {
    index: GuestInterfaceIndex,
    // Undo only a change we made, e.g. when the VPN device is renamed.
    was_enabled: bool,
}

fn find(name: &str) -> io::Result<Option<Uplink>> {
    let name = format!("{name}\0");
    let mut request = Message::default();
    request.push(
        RTM_GETLINK,
        NO_FLAGS,
        &link_header(GuestInterfaceIndex::UNSPECIFIED),
        |fields| {
            fields.attr(IFLA_IFNAME, name.as_bytes());
        },
    );
    let mut device = None;
    let result = Reader::new().read(request, RTM_NEWLINK, false, |body| {
        let (header, fields) = body.split_at_checked(16).ok_or(Errno::PROTO)?;
        let mut matches = false;
        let mut enabled = None;
        attributes(fields, |kind, bytes| {
            match kind {
                IFLA_IFNAME => matches = bytes == name.as_bytes(),
                IFLA_AF_SPEC => enabled = ipv4_forwarding(bytes)?,
                _ => {}
            }
            Ok(())
        })?;
        // nft iifname/oifname match the primary name, not alternative names.
        if matches && let Some(enabled) = enabled {
            device = Some(Uplink {
                index: GuestInterfaceIndex::from_raw(number(&header[4..8])?),
                was_enabled: enabled,
            });
        }
        Ok(())
    });
    match result {
        Ok(()) => Ok(device),
        Err(Errno::NODEV) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

enum ForwardingWrite {
    Updated,
    DeviceRemoved,
}

fn set(net: &Netlink, index: GuestInterfaceIndex, enabled: bool) -> io::Result<ForwardingWrite> {
    // Use the interface index instead of following paths under the image's /proc.
    let mut request = Message::default();
    request.push(RTM_SETLINK, ACK, &link_header(index), |fields| {
        fields.nested(IFLA_AF_SPEC, |families| {
            families.nested(2, |inet| {
                // AF_INET
                inet.nested(1, |conf| {
                    // IFLA_INET_CONF
                    conf.attr(1, &u32::from(enabled).to_ne_bytes()); // IPV4_DEVCONF_FORWARDING
                });
            });
        });
    });
    match net.send(request) {
        Ok(()) => Ok(ForwardingWrite::Updated),
        Err(e) if e.raw_os_error() == Some(Errno::NODEV.raw_os_error()) => {
            Ok(ForwardingWrite::DeviceRemoved)
        }
        Err(e) => Err(e),
    }
}

struct Forwarding {
    active: Option<Uplink>,
    pending_downstreams: Vec<GuestInterfaceIndex>,
}

impl Forwarding {
    fn notice(&mut self, header: &[u8]) {
        // A Linux interface can be recreated with the same name *and* index
        // before the next query. Only a device deletion ends the old lifetime.
        // In particular, ignore AF_BRIDGE membership changes and manual edits.
        if header.len() >= 32
            && header[4..6] == RTM_DELLINK.as_raw().to_ne_bytes()
            && header[16] == 0 // ifinfomsg.ifi_family == AF_UNSPEC
            && let Some(active) = &self.active
            && header[20..24] == active.index.as_raw().to_ne_bytes()
        {
            self.active = None;
        }
    }

    fn wait_for_changes(&mut self, changes: &Netlink) -> io::Result<()> {
        // Consume queued deletions before applying any undo to an old index.
        // The link group carries one notification per datagram. Only its
        // nlmsghdr + ifinfomsg are needed here. Query the current name and
        // forwarding status separately, even after a receive queue overflow.
        let mut flags = RecvFlags::empty();
        let mut header = [0; 32];
        loop {
            match recvfrom(changes, &mut header[..], flags) {
                Ok((size, _, sender)) => {
                    if sender.and_then(|a| SocketAddrNetlink::try_from(a).ok())
                        == Some(SocketAddrNetlink::new(0, 1))
                    {
                        self.notice(&header[..size]);
                    }
                }
                Err(Errno::INTR) => continue,
                Err(Errno::NOBUFS) => {}
                Err(Errno::AGAIN) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
            flags = RecvFlags::DONTWAIT;
        }
    }

    fn update(
        &mut self,
        next: Option<Uplink>,
        mut change: impl FnMut(GuestInterfaceIndex, bool) -> io::Result<ForwardingWrite>,
    ) -> io::Result<()> {
        if self.active.as_ref().map(|u| u.index) == next.as_ref().map(|u| u.index) {
            // In particular, leave an explicit sysctl disable alone.
            return Ok(());
        }
        if let Some(old) = self.active.take()
            && !old.was_enabled
        {
            change(old.index, false)?;
        }
        let Some(uplink) = next else { return Ok(()) };
        if !uplink.was_enabled
            && matches!(change(uplink.index, true)?, ForwardingWrite::DeviceRemoved)
        {
            // A racing deletion is normal. Wait for a new interface before
            // enabling the downstreams.
            return Ok(());
        }
        self.active = Some(uplink);
        // Enable the downstreams once. nft restricts their egress even
        // while the selected uplink is down or absent.
        for index in self.pending_downstreams.drain(..) {
            change(index, true)?;
        }
        Ok(())
    }
}

pub(super) fn start(links: &Links<'_>) -> io::Result<()> {
    let name = links.uplink.ok_or_else(super::invalid)?.to_owned();
    let mut forwarding = Forwarding {
        active: None,
        pending_downstreams: links.downstream().map(|link| link.index).collect(),
    };
    let changes = Netlink::new(None)?;
    // Subscribe before querying so that a concurrent creation isn't missed.
    bind(&changes, &SocketAddrNetlink::new(0, 1))?; // RTMGRP_LINK
    let net = Netlink::new(None)?;
    let update = move |forwarding: &mut Forwarding| {
        forwarding.update(find(&name)?, |index, enabled| set(&net, index, enabled))
    };
    update(&mut forwarding)?;
    std::thread::Builder::new()
        .name("uplink".into())
        .spawn(move || {
            loop {
                let result = forwarding
                    .wait_for_changes(&changes)
                    .and_then(|()| update(&mut forwarding));
                if let Err(error) = result {
                    eprintln!("kakuji: Configuring guest forwarding: {error}");
                    break;
                }
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Forwarding, ForwardingWrite, Message, NO_FLAGS, RTM_DELLINK, RTM_NEWLINK, Uplink,
        link_header,
    };
    use crate::guest_network::GuestInterfaceIndex;
    use std::io;

    #[test]
    fn enable_once_without_overriding_guest_settings() -> io::Result<()> {
        let mut forwarding = Forwarding {
            active: None,
            pending_downstreams: vec![
                GuestInterfaceIndex::from_raw(2),
                GuestInterfaceIndex::from_raw(3),
            ],
        };
        let mut edits = Vec::new();
        let mut update = |next| {
            forwarding.update(next, |index, enabled| {
                edits.push((index.as_raw(), enabled));
                Ok(ForwardingWrite::Updated)
            })
        };
        // An interface was already forwarding when it became the uplink.
        update(Some(Uplink {
            index: GuestInterfaceIndex::from_raw(5),
            was_enabled: true,
        }))?;
        // It was then disabled manually, renamed, and replaced.
        update(Some(Uplink {
            index: GuestInterfaceIndex::from_raw(5),
            was_enabled: false,
        }))?;
        update(None)?;
        update(Some(Uplink {
            index: GuestInterfaceIndex::from_raw(6),
            was_enabled: false,
        }))?;
        update(Some(Uplink {
            index: GuestInterfaceIndex::from_raw(6),
            was_enabled: true,
        }))?;
        update(None)?;
        assert_eq!(edits, [(2, true), (3, true), (6, true), (6, false)]);
        Ok(())
    }

    #[test]
    fn wait_for_a_live_uplink_before_enabling_downstreams() -> io::Result<()> {
        let mut forwarding = Forwarding {
            active: None,
            pending_downstreams: vec![GuestInterfaceIndex::from_raw(3)],
        };
        forwarding.update(None, |_, _| panic!("No uplink yet"))?;
        forwarding.update(
            Some(Uplink {
                index: GuestInterfaceIndex::from_raw(4),
                was_enabled: false,
            }),
            |index, enabled| {
                assert_eq!((index.as_raw(), enabled), (4, true));
                Ok(ForwardingWrite::DeviceRemoved)
            },
        )?;
        let mut edits = Vec::new();
        forwarding.update(
            Some(Uplink {
                index: GuestInterfaceIndex::from_raw(5),
                was_enabled: false,
            }),
            |index, enabled| {
                edits.push((index.as_raw(), enabled));
                Ok(ForwardingWrite::Updated)
            },
        )?;
        assert_eq!(edits, [(5, true), (3, true)]);
        Ok(())
    }

    #[test]
    fn a_recreated_uplink_with_the_same_index_is_not_a_manual_disable() -> io::Result<()> {
        let mut forwarding = Forwarding {
            active: Some(Uplink {
                index: GuestInterfaceIndex::from_raw(76),
                was_enabled: false,
            }),
            pending_downstreams: Vec::new(),
        };
        let event = |kind, index, family| {
            let mut header = link_header(GuestInterfaceIndex::from_raw(index));
            header[0] = family;
            let mut msg = Message::default();
            msg.push(kind, NO_FLAGS, &header, |_| {});
            msg
        };
        let disabled = || {
            Some(Uplink {
                index: GuestInterfaceIndex::from_raw(76),
                was_enabled: false,
            })
        };
        forwarding.notice(event(RTM_NEWLINK, 76, 0).as_bytes());
        forwarding.notice(event(RTM_DELLINK, 77, 0).as_bytes());
        forwarding.notice(event(RTM_DELLINK, 76, 7).as_bytes()); // AF_BRIDGE
        forwarding.update(disabled(), |_, _| panic!("manual disable"))?;
        forwarding.notice(event(RTM_DELLINK, 76, 0).as_bytes());
        forwarding.notice(event(RTM_NEWLINK, 76, 0).as_bytes());
        let mut edits = Vec::new();
        forwarding.update(disabled(), |index, enable| {
            edits.push((index.as_raw(), enable));
            Ok(ForwardingWrite::Updated)
        })?;
        assert_eq!(edits, [(76, true)]);
        Ok(())
    }
}
