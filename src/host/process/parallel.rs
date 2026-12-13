use crate::host::{HostError, HostResult};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Stdio;
use std::thread;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, retry_on_intr};
use rustix::net::{RecvFlags, recv};

use super::{PARALLEL_WORKER_COMMAND, RunProcess, command, environment, ready, send_files};

#[cfg(test)]
mod test;

pub(super) fn additional_workers(host_cpus: usize, process_limit: u8) -> usize {
    // The main worker can execute guest instructions itself.
    host_cpus.min(usize::from(process_limit)).saturating_sub(1)
}

pub(super) fn channels(
    host_cpus: usize,
    process_limit: u8,
) -> io::Result<(Vec<File>, Vec<UnixStream>)> {
    let count = additional_workers(host_cpus, process_limit);
    let mut channels = Vec::with_capacity(count);
    let mut pending = Vec::with_capacity(count);
    for _ in 0..count {
        let (main, peer) = UnixStream::pair()?;
        #[cfg(target_os = "macos")]
        for end in [&main, &peer] {
            rustix::net::sockopt::set_socket_nosigpipe(end, true)?;
        }
        channels.push(File::from(OwnedFd::from(main)));
        pending.push(peer);
    }
    Ok((channels, pending))
}

// Keep process creation in the launcher. A channel is handed off only after
// the child has announced readiness on a separate, private control socket.
fn launch(executable: &Path, channel: UnixStream) -> HostResult<RunProcess> {
    let (mut control, endpoint) = UnixStream::pair()?;
    let mut worker = command(executable);
    environment::set_worker_mode(&mut worker, false);
    let child = RunProcess(
        worker
            .arg(PARALLEL_WORKER_COMMAND)
            .stdin(Stdio::from(OwnedFd::from(endpoint)))
            .stdout(Stdio::null())
            .spawn()
            .map_err(HostError::StartWorker)?,
    );
    drop(worker);
    ready(&mut control)
        .map_err(|e| HostError::Io(e).context("Waiting for the isolated parallel CPU worker"))?;
    send_files(&control, b'R', &[channel.as_fd()])?;
    Ok(child)
}

pub(super) fn supervise(
    executable: &Path,
    pending: Vec<UnixStream>,
    run: impl FnOnce() -> HostResult<u8>,
) -> HostResult<u8> {
    if pending.is_empty() {
        return run();
    }
    thread::scope(|scope| {
        let (finish, stop) = UnixStream::pair()?;
        let service = thread::Builder::new()
            .name("kakuji-cpu".into())
            .spawn_scoped(scope, move || serve(executable, pending, stop))
            .map_err(|e| HostError::Io(e).context("Starting the CPU worker supervisor"))?;
        let status = run();
        // Closing this socket also wakes the supervisor on a terminal error
        // or unwind, when the main worker may still own its channels.
        drop(finish);
        match service.join() {
            Ok(Ok(())) => status,
            // A failed launch also closes the main worker's channel. Report
            // the launch failure as the cause of the closed channel.
            Ok(Err(error)) => Err(error),
            Err(_) => crate::diagnostic::bail!("CPU worker supervisor panicked"),
        }
    })
}

fn serve(executable: &Path, mut pending: Vec<UnixStream>, stop: UnixStream) -> HostResult<()> {
    // RunProcess kills and waits for every live child on all return paths.
    let mut children = Vec::<RunProcess>::new();
    let reap_interval = Timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    loop {
        let mut fds = Vec::with_capacity(1 + pending.len());
        fds.push(PollFd::new(&stop, PollFlags::IN));
        fds.extend(pending.iter().map(|peer| PollFd::new(peer, PollFlags::IN)));
        let timeout = (!children.is_empty()).then_some(&reap_interval);
        match poll(&mut fds, timeout) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        };
        if !fds[0].revents().is_empty() {
            return Ok(());
        }
        children.retain_mut(|child| !matches!(child.0.try_wait(), Ok(Some(_))));
        if let Some(i) = fds[1..].iter().position(|fd| !fd.revents().is_empty()) {
            let peer = pending.swap_remove(i);
            // A readable socket can also mean EOF. Leave the entire first
            // request queued for the child, then stay out of the data path.
            match retry_on_intr(|| recv(&peer, &mut [0], RecvFlags::PEEK)) {
                Ok((0, _)) | Err(Errno::CONNRESET) => continue,
                Ok(_) => children.push(launch(executable, peer)?),
                Err(error) => return Err(error.into()),
            }
        }
    }
}
