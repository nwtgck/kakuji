//! Guest-local transparent TCP relay and DNS aliases. This configures Linux
//! for ordinary unmodified applications, not the host's security boundary.
mod netlink;
mod queue;
mod redirect;
mod routes;

use crate::relay::handshake::Redirect;
use crate::relay::{Protocol, Relay};
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener};

const GATEWAY: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

pub(super) fn configure(relay: &mut Relay) -> io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    routes::install()?;
    let port = listener.local_addr()?.port();
    let queue: Box<dyn Redirect> = Box::new(queue::Queue::new(listener)?);
    redirect::install(port)?;
    relay.listen(Protocol::Udp, 0, (GATEWAY, 53).into())?;
    relay.redirect = Some(queue.into());
    Ok(())
}

// The image has already become the root but no host share is mounted yet.
// Replace a symlink in the writable upper layer without following its target.
pub(super) fn install_resolver() -> io::Result<()> {
    fs::create_dir_all("/etc")?;
    let path = "/etc/resolv.conf";
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        Ok(()) | Err(_) => {}
    }
    writeln!(File::create_new(path)?, "nameserver {GATEWAY}")
}
