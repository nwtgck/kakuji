//! Lifecycle shared by stream and datagram relays. Every poll set includes
//! the watch socket, so shutdown can interrupt even a completely idle link.
use std::io;
use std::os::unix::net::UnixStream;
use std::thread;

pub(super) struct Service {
    stop: Option<UnixStream>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for Service {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(super) fn spawn(
    name: &'static str,
    run: impl FnOnce(UnixStream) -> io::Result<()> + Send + 'static,
) -> io::Result<Service> {
    let (stop, watch) = UnixStream::pair()?;
    let thread = thread::Builder::new().name(name.into()).spawn(move || {
        if let Err(error) = run(watch) {
            eprintln!("{name}: {error}");
        }
    })?;
    Ok(Service {
        stop: Some(stop),
        thread: Some(thread),
    })
}
