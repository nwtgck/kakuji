//! Guest-local transparent TCP/UDP relay and DNS aliases. This configures Linux
//! for ordinary unmodified applications, not the host's security boundary.
mod netlink;
mod queue;
mod redirect;
mod routes;
mod udp;

use crate::relay::handshake::Redirect;
use crate::relay::{Protocol, Relay};
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener};

const GATEWAY: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const TCP: u8 = 6;
const UDP: u8 = 17;

pub(super) fn configure(relay: &mut Relay) -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    routes::install()?;
    let port = listener.local_addr()?.port();
    let queue: Box<dyn Redirect> = Box::new(queue::Queue::new(listener)?);
    relay.redirect_udp(Box::new(udp::Uplink::new()?));
    redirect::install(port)?;
    relay.listen(Protocol::Udp, 0, (GATEWAY, 53).into())?;
    relay.redirect = Some(queue.into());
    Ok(())
}

// The image has already become the root but no host share is mounted yet.
pub(super) fn install_resolver(persistent: bool) -> io::Result<()> {
    let path = "/etc/resolv.conf";
    if persistent {
        // Cover the existing file for this boot only. Follow a symlink
        // only inside the guest root and never write through it.
        match fs::metadata(path) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => {
                return Err(io::Error::other(
                    "Guest /etc/resolv.conf must be a regular file or link to one",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(io::Error::other(
                    "Guest /etc/resolv.conf points to a missing file. Repair the link before using outbound networking with a persistent disk",
                ));
            }
            Err(e) => {
                return Err(io::Error::other(format!(
                    "Inspecting guest /etc/resolv.conf: {e}"
                )));
            }
        }
        let source = "/dev/.kakuji-resolver";
        writeln!(File::create_new(source)?, "nameserver {GATEWAY}")?;
        rustix::mount::mount_bind(source, path)?;
        return fs::remove_file(source);
    }
    fs::create_dir_all("/etc")?;
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        Ok(()) | Err(_) => {}
    }
    writeln!(File::create_new(path)?, "nameserver {GATEWAY}")
}
