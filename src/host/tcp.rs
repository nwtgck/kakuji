use std::io::{self, ErrorKind};
use std::net::{TcpListener, TcpStream};

// The GUI and port broker both poll nonblocking listeners. If a peer
// disconnects during setup, return to polling so other clients can run.
pub(super) fn accept(listener: &TcpListener) -> io::Result<Option<TcpStream>> {
    let stream = match listener.accept() {
        Ok((stream, _)) => stream,
        Err(error) => match error.kind() {
            ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset => return Ok(None),
            _ => return Err(error),
        },
    };
    // These operations affect only the accepted socket. Keep the listener
    // and all existing sessions alive if this connection cannot be used.
    match stream
        .set_nonblocking(true)
        .and_then(|()| stream.set_nodelay(true))
    {
        Ok(()) => Ok(Some(stream)),
        Err(_) => Ok(None),
    }
}
