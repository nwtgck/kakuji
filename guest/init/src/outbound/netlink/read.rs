//! One read-only NETLINK_ROUTE exchange per query or dump. No subscriptions.
use super::header::{DUMP_INTR, NLMSG_DONE, NLMSG_ERROR, NetlinkFlags, NetlinkMessageType};
use crate::outbound::netlink::Message;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, Result};
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recvfrom, sendto, socket_with,
};
use std::time::{Duration, Instant};

pub(crate) struct Reader {
    started: Instant,
    buffer: Vec<u8>,
}

impl Reader {
    pub(crate) fn new() -> Self {
        Self {
            started: Instant::now(),
            buffer: vec![0; 64 * 1024],
        }
    }

    pub(crate) fn read(
        &mut self,
        request: Message,
        response: NetlinkMessageType,
        dump: bool,
        mut record: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        // Each socket has just one outstanding request (sequence 1). A fresh
        // socket cannot consume unprocessed records from an interrupted dump.
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None, // NETLINK_ROUTE
        )?;
        let kernel = SocketAddrNetlink::new(0, 0);
        sendto(&fd, request.as_bytes(), SendFlags::empty(), &kernel)?;
        loop {
            // The supervisor also handles the main command's stdio. Bound the
            // time spent waiting for a complete dump across *all* exchanges.
            let remaining = Duration::from_millis(500)
                .checked_sub(self.started.elapsed())
                .ok_or(Errno::TIMEDOUT)?;
            let timeout = Timespec::try_from(remaining).map_err(|_| Errno::TIMEDOUT)?;
            if poll(&mut [PollFd::new(&fd, PollFlags::IN)], Some(&timeout))? == 0 {
                return Err(Errno::TIMEDOUT);
            }
            let (_, size, sender) = recvfrom(&fd, &mut self.buffer[..], RecvFlags::TRUNC)?;
            if sender.and_then(|a| SocketAddrNetlink::try_from(a).ok()) != Some(kernel) {
                return Err(Errno::PROTO);
            }
            let packet = self.buffer.get(..size).ok_or(Errno::MSGSIZE)?;
            if records(packet, response, dump, &mut record)? {
                return Ok(());
            }
        }
    }
}

pub(crate) fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| Errno::PROTO)
}

pub(crate) fn number(bytes: &[u8]) -> Result<u32> {
    Ok(u32::from_ne_bytes(fixed(bytes)?))
}

// Both nlmsghdr and rtattr lengths include the header but not alignment.
fn take<'a>(bytes: &mut &'a [u8], len: usize, header: usize) -> Result<&'a [u8]> {
    let body = bytes.get(header..len).ok_or(Errno::PROTO)?;
    *bytes = bytes.get(len.next_multiple_of(4)..).ok_or(Errno::PROTO)?;
    Ok(body)
}

fn records(
    mut bytes: &[u8],
    response: NetlinkMessageType,
    dump: bool,
    record: &mut impl FnMut(&[u8]) -> Result<()>,
) -> Result<bool> {
    if bytes.is_empty() {
        return Err(Errno::PROTO);
    }
    while !bytes.is_empty() {
        let header = bytes.get(..16).ok_or(Errno::PROTO)?;
        let kind = NetlinkMessageType::from_raw(u16::from_ne_bytes(fixed(&header[4..6])?));
        let flags = NetlinkFlags::from_raw(u16::from_ne_bytes(fixed(&header[6..8])?));
        if number(&header[8..12])? != 1 {
            return Err(Errno::PROTO);
        }
        if flags.contains(DUMP_INTR) {
            return Err(Errno::AGAIN);
        }
        let body = take(&mut bytes, number(&header[..4])? as usize, 16)?;
        match kind {
            NLMSG_ERROR | NLMSG_DONE => {
                let error = i32::from_ne_bytes(fixed(body.get(..4).ok_or(Errno::PROTO)?)?);
                return match error {
                    0 if kind == NLMSG_DONE && dump && bytes.is_empty() => Ok(true),
                    -4095..=-1 => Err(Errno::from_raw_os_error(-error)),
                    _ => Err(Errno::PROTO),
                };
            }
            _ if kind == response => {
                record(body)?;
                if !dump {
                    return if bytes.is_empty() {
                        Ok(true)
                    } else {
                        Err(Errno::PROTO)
                    };
                }
            }
            _ => return Err(Errno::PROTO),
        }
    }
    Ok(false)
}

pub(crate) fn attributes(
    mut bytes: &[u8],
    mut visit: impl FnMut(u16, &[u8]) -> Result<()>,
) -> Result<()> {
    while !bytes.is_empty() {
        let header = bytes.get(..4).ok_or(Errno::PROTO)?;
        let len = u16::from_ne_bytes(fixed(&header[..2])?);
        let kind = u16::from_ne_bytes(fixed(&header[2..])?) & 0x3fff;
        visit(kind, take(&mut bytes, usize::from(len), 4)?)?;
    }
    Ok(())
}

// Linux reports IFLA_INET_CONF in IFLA_AF_SPEC as an array of native
// u32 values. The first is IPV4_DEVCONF_FORWARDING.
pub(crate) fn ipv4_forwarding(families: &[u8]) -> Result<Option<bool>> {
    let mut forwarding = None;
    attributes(families, |family, data| {
        if family == 2 {
            // AF_INET
            attributes(data, |kind, conf| {
                if kind == 1 {
                    forwarding = Some(number(conf.get(..4).ok_or(Errno::PROTO)?)? != 0);
                }
                Ok(())
            })?;
        }
        Ok(())
    })?;
    Ok(forwarding)
}

#[cfg(test)]
mod tests {
    use super::{attributes, records};
    use crate::outbound::netlink::Message;
    use crate::outbound::netlink::header::{
        DUMP_INTR, MULTI, NLMSG_DONE, NLMSG_ERROR, NO_FLAGS, RTM_NEWLINK, RTM_NEWROUTE,
    };
    use rustix::io::Errno;

    #[test]
    fn only_a_complete_dump_succeeds() {
        let mut packet = Message::default();
        for i in [1, 2] {
            packet.push(RTM_NEWLINK, MULTI, &[i; 4], |_| {});
        }
        let mut seen = Vec::new();
        let mut visit = |body: &[u8]| {
            seen.push(body[0]);
            Ok(())
        };
        assert_eq!(
            records(packet.as_bytes(), RTM_NEWLINK, true, &mut visit),
            Ok(false)
        );
        let mut end = Message::default();
        end.push(NLMSG_DONE, MULTI, &[0; 4], |_| {});
        assert_eq!(
            records(end.as_bytes(), RTM_NEWLINK, true, &mut visit),
            Ok(true)
        );
        assert_eq!(seen, [1, 2]);
    }

    #[test]
    fn failures_and_truncations_do_not_become_success() {
        let mut packet = Message::default();
        packet.push(NLMSG_ERROR, NO_FLAGS, &(-101_i32).to_ne_bytes(), |_| {});
        let check = |bytes: &[u8]| records(bytes, RTM_NEWROUTE, false, &mut |_| Ok(()));
        assert_eq!(check(packet.as_bytes()), Err(Errno::NETUNREACH));
        for len in 0..packet.as_bytes().len() {
            assert_eq!(check(&packet.as_bytes()[..len]), Err(Errno::PROTO));
        }
        let Message { mut bytes } = packet;
        bytes[8..12].copy_from_slice(&9_u32.to_ne_bytes());
        assert_eq!(check(&bytes), Err(Errno::PROTO));
        let mut interrupted = Message::default();
        interrupted.push(NLMSG_DONE, DUMP_INTR, &[0; 4], |_| {});
        assert_eq!(
            records(interrupted.as_bytes(), RTM_NEWLINK, true, &mut |_| Ok(())),
            Err(Errno::AGAIN)
        );
    }

    #[test]
    fn rejects_short_or_overlong_attributes() {
        for len in [0_u16, 1, 2, 3, 5, 65535] {
            let mut data = [0; 4];
            data[..2].copy_from_slice(&len.to_ne_bytes());
            assert_eq!(attributes(&data, |_, _| Ok(())), Err(Errno::PROTO));
        }
    }
}
