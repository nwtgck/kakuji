//! The Linux arm64 ifreq layout is independent of the host network API.
use super::Iovec;
use crate::kernel::KernelResult;
use std::net::Ipv4Addr;

use super::super::tun::{self, Tun};
use super::{EventFile, Socket, SyscallContext, socket_syscalls::errno};

const TUNSETIFF: u32 = 0x400454ca;
const TUNSETPERSIST: u32 = 0x400454cb;
const TUNSETOWNER: u32 = 0x400454cc;
const TUNSETGROUP: u32 = 0x400454ce;
const TUNGETFEATURES: u32 = 0x800454cf;
const TUNGETIFF: u32 = 0x800454d2;
const SIOCGIFNAME: u32 = 0x8910;
const SIOCGIFCONF: u32 = 0x8912;
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const SIOCGIFADDR: u32 = 0x8915;
const SIOCSIFADDR: u32 = 0x8916;
const SIOCGIFDSTADDR: u32 = 0x8917;
const SIOCSIFDSTADDR: u32 = 0x8918;
const SIOCGIFBRDADDR: u32 = 0x8919;
const SIOCGIFNETMASK: u32 = 0x891b;
const SIOCSIFNETMASK: u32 = 0x891c;
const SIOCGIFMTU: u32 = 0x8921;
const SIOCSIFMTU: u32 = 0x8922;
const SIOCGIFHWADDR: u32 = 0x8927;
const SIOCGIFINDEX: u32 = 0x8933;
const SIOCGIFTXQLEN: u32 = 0x8942;
const SIOCETHTOOL: u32 = 0x8946;
const IFREQ_SIZE: usize = 40;
const IFNAMSIZ: usize = 16;

fn name(req: &[u8]) -> &[u8] {
    req[..IFNAMSIZ - 1]
        .split(|&b| b == 0)
        .next()
        .unwrap_or_default()
}

fn set_name(req: &mut [u8], name: &[u8]) {
    req[..IFNAMSIZ].fill(0);
    req[..name.len()].copy_from_slice(name);
}

fn put_addr(req: &mut [u8], ip: Ipv4Addr) {
    req[16..32].fill(0);
    req[16] = 2;
    req[20..24].copy_from_slice(&ip.octets());
}

// The loopback interface is fixed for the lifetime of the guest.
fn loopback(command: u32, req: &mut [u8]) -> Result<bool, i32> {
    match command {
        SIOCGIFNAME => set_name(req, b"lo"),
        SIOCGIFINDEX => req[16..20].copy_from_slice(&1u32.to_le_bytes()),
        SIOCGIFHWADDR => {
            req[16..32].fill(0);
            req[16..18].copy_from_slice(&772u16.to_le_bytes()); // ARPHRD_LOOPBACK
        }
        SIOCGIFFLAGS => req[16..18].copy_from_slice(&0x49u16.to_le_bytes()),
        SIOCGIFTXQLEN => req[16..20].copy_from_slice(&tun::LOOPBACK_TXQLEN.to_le_bytes()),
        SIOCGIFMTU => req[16..20].copy_from_slice(&65536u32.to_le_bytes()),
        SIOCGIFADDR | SIOCGIFDSTADDR => put_addr(req, Ipv4Addr::LOCALHOST),
        SIOCGIFNETMASK => put_addr(req, Ipv4Addr::new(255, 0, 0, 0)),
        SIOCGIFBRDADDR => put_addr(req, Ipv4Addr::UNSPECIFIED),
        _ => return Err(95),
    }
    Ok(true)
}

fn configure(
    devices: &tun::Devices,
    command: u32,
    req: &mut [u8],
    admin: bool,
) -> Result<bool, i32> {
    let number = u32::from_le_bytes([req[16], req[17], req[18], req[19]]);
    if (command == SIOCGIFNAME && number == 1) || (command != SIOCGIFNAME && name(req) == b"lo") {
        return loopback(command, req);
    }
    let link = if command == SIOCGIFNAME {
        devices.by_index(number)
    } else {
        devices.find(name(req))
    }
    .ok_or(19)?;
    let change = matches!(
        command,
        SIOCSIFFLAGS | SIOCSIFADDR | SIOCSIFDSTADDR | SIOCSIFNETMASK | SIOCSIFMTU
    );
    if change && !admin {
        return Err(1);
    }
    match command {
        SIOCGIFNAME => set_name(req, &link.name),
        SIOCGIFINDEX => req[16..20].copy_from_slice(&link.index.to_le_bytes()),
        SIOCGIFHWADDR => {
            req[16..32].fill(0);
            if let Some(tap) = &link.tap {
                req[16] = 1;
                req[18..24].copy_from_slice(tap.mac.as_bytes());
            } else {
                req[16..18].copy_from_slice(&65534u16.to_le_bytes());
            }
        }
        SIOCGIFFLAGS => req[16..18].copy_from_slice(&link.flags().to_le_bytes()),
        SIOCSIFFLAGS => link.set_flags(number as u16),
        SIOCGIFTXQLEN => req[16..20].copy_from_slice(&(tun::QUEUE_PACKETS as u32).to_le_bytes()),
        SIOCGIFMTU => req[16..20].copy_from_slice(&(link.mtu.get() as u32).to_le_bytes()),
        SIOCSIFMTU if (68..=65535).contains(&number) => link.mtu.set(number as usize),
        SIOCSIFMTU => return Err(22),
        SIOCSIFADDR | SIOCSIFDSTADDR | SIOCSIFNETMASK => {
            if number as u16 != 2 {
                return Err(22);
            }
            let addr = Ipv4Addr::new(req[20], req[21], req[22], req[23]);
            if command == SIOCSIFNETMASK {
                let mask = u32::from(addr);
                if mask.count_ones() != mask.leading_ones() {
                    return Err(22);
                }
                link.mask.set(mask);
            } else if !tun::unicast(addr) {
                return Err(22);
            } else if command == SIOCSIFADDR {
                link.address.set(Some(addr));
            } else {
                link.peer.set(Some(addr));
            }
        }
        SIOCGIFADDR | SIOCGIFDSTADDR | SIOCGIFNETMASK | SIOCGIFBRDADDR => {
            let addr = link.address.get().ok_or(99)?;
            let ip = match command {
                SIOCGIFNETMASK => Ipv4Addr::from(link.mask.get()),
                SIOCGIFBRDADDR if link.tap.is_some() => {
                    Ipv4Addr::from(u32::from(addr) | !link.mask.get())
                }
                SIOCGIFBRDADDR => Ipv4Addr::UNSPECIFIED,
                SIOCGIFDSTADDR => link.peer.get().unwrap_or(addr),
                _ => addr,
            };
            put_addr(req, ip);
        }
        SIOCETHTOOL => return Err(95),
        _ => return Err(25),
    }
    Ok(!change)
}

impl SyscallContext<'_, '_> {
    fn get_interfaces(&mut self, address: u64, devices: &tun::Devices) -> KernelResult<u64> {
        let Some(conf) = self.cpu.user_read(&self.task.user, address, 16)? else {
            return Ok(errno(14));
        };
        let capacity = super::read_u32(&conf, 0)? as i32;
        let target = super::read_u64(&conf, 8)?;
        // A null pointer is a size query. Never allocate based on ifc_len.
        let mut output = Vec::new();
        let mut append = |name: &[u8], ip: Ipv4Addr| {
            let mut req = [0; IFREQ_SIZE];
            set_name(&mut req, name);
            put_addr(&mut req, ip);
            output.extend_from_slice(&req);
        };
        append(b"lo", Ipv4Addr::LOCALHOST);
        for link in devices.active() {
            if let Some(ip) = link.address.get() {
                append(&link.name, ip);
            }
        }
        if target != 0 {
            let count = capacity.max(0) as usize / IFREQ_SIZE;
            output.truncate(count * IFREQ_SIZE);
            if self.store_user(target, &output)? != 0 {
                return Ok(errno(14));
            }
        }
        self.write_ioctl_result(address, &(output.len() as u32).to_le_bytes())
    }

    pub(super) fn interface_ioctl(
        &mut self,
        file: u64,
        command: u32,
        address: u64,
    ) -> KernelResult<u64> {
        let Some(network) = self.network.clone() else {
            return Ok(errno(19));
        };
        if command == SIOCGIFCONF && self.sockets.contains_key(&file) {
            return self.get_interfaces(address, &network.borrow().tun);
        }
        let admin = self.task.credentials.root();
        // These requests take a scalar, not a pointer to an ifreq.
        if let Some(EventFile::Tun(tun)) = self.event_files.get(&file)
            && matches!(command, TUNSETPERSIST | TUNSETOWNER | TUNSETGROUP)
        {
            let Some(link) = tun.link.get() else {
                return Ok(errno(77));
            };
            if !admin {
                return Ok(errno(1));
            }
            match command {
                TUNSETPERSIST => network.borrow_mut().tun.persist(link, address != 0),
                TUNSETOWNER | TUNSETGROUP if address as u32 == u32::MAX => return Ok(errno(22)),
                TUNSETOWNER => link.owner.set(Some(address as u32)),
                _ => link.group.set(Some(address as u32)),
            }
            return Ok(0);
        }
        if matches!(self.event_files.get(&file), Some(EventFile::Tun(_)))
            && !matches!(command, TUNGETFEATURES | TUNGETIFF | TUNSETIFF)
        {
            return Ok(errno(22));
        }
        let mut req = if matches!(command, TUNGETFEATURES | TUNGETIFF) {
            vec![0; IFREQ_SIZE]
        } else {
            let Some(bytes) = self.cpu.user_read(&self.task.user, address, IFREQ_SIZE)? else {
                return Ok(errno(14));
            };
            bytes
        };
        if let Some(EventFile::Tun(tun)) = self.event_files.get(&file) {
            match command {
                TUNGETFEATURES => {
                    return self
                        .write_ioctl_result(address, &u32::from(tun::FEATURES).to_le_bytes());
                }
                TUNSETIFF => {
                    let flags = u16::from_le_bytes([req[16], req[17]]);
                    let link = match tun.attach(
                        &mut network.borrow_mut().tun,
                        name(&req),
                        flags,
                        &self.task.credentials,
                    ) {
                        Ok(link) => link,
                        Err(e) => return Ok(errno(e)),
                    };
                    set_name(&mut req, &link.name);
                }
                TUNGETIFF => {
                    let Some(link) = tun.link.get() else {
                        return Ok(errno(77));
                    };
                    set_name(&mut req, &link.name);
                    let mut flags = link.flags | 0x1000; // IFF_NOFILTER
                    if network.borrow().tun.persistent(link) {
                        flags |= 0x0800;
                    } // IFF_PERSIST
                    req[16..18].copy_from_slice(&flags.to_le_bytes());
                }
                _ => return Ok(errno(22)),
            }
        } else if matches!(
            self.sockets.get(&file).map(|s| s.as_ref()),
            Some(Socket::Udp(_) | Socket::Tcp(_))
        ) {
            match configure(&network.borrow().tun, command, &mut req, admin) {
                Ok(true) => (),
                Ok(false) => return Ok(0),
                Err(e) => return Ok(errno(e)),
            }
        } else {
            return Ok(errno(25));
        }
        self.write_ioctl_result(address, &req)
    }

    // readv and writev split one packet across buffers, just like a single
    // read or write. Each successful operation advances exactly one queue.
    pub(super) fn read_tun(&mut self, tun: &Tun, parts: &[Iovec], count: u64) -> KernelResult<u64> {
        let bytes = match tun.read(count as usize) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.waiting = e == 11 && !tun.nonblocking.get();
                return Ok(errno(e));
            }
        };
        if self.store_vectors(parts, 0, &bytes)? != bytes.len() {
            return Ok(errno(14));
        }
        Ok(bytes.len() as u64)
    }

    pub(super) fn write_tun(
        &mut self,
        tun: &Tun,
        parts: &[Iovec],
        count: u64,
    ) -> KernelResult<u64> {
        let Some(network) = self.network.clone() else {
            return Ok(errno(19));
        };
        if count > 65535 + 4 + 14 {
            return Ok(errno(90));
        }
        let Some(packet) = self.load_vectors(parts, 0, count as usize)? else {
            return Ok(errno(14));
        };
        Ok(tun
            .write(&network.borrow(), &packet)
            .map_or_else(errno, |()| count))
    }
}

pub(super) fn interface_command(command: u32) -> bool {
    matches!(
        command,
        SIOCGIFNAME
            | SIOCGIFTXQLEN
            | SIOCETHTOOL
            | SIOCGIFINDEX
            | SIOCGIFCONF
            | SIOCGIFBRDADDR
            | SIOCGIFHWADDR
            | SIOCGIFFLAGS
            | SIOCSIFFLAGS
            | SIOCGIFADDR
            | SIOCSIFADDR
            | SIOCGIFDSTADDR
            | SIOCSIFDSTADDR
            | SIOCGIFNETMASK
            | SIOCSIFNETMASK
            | SIOCGIFMTU
            | SIOCSIFMTU
    )
}
