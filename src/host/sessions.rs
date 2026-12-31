//! Live containers are scoped to one user and one Kakuji data directory.
//! There is no daemon. A lock held by the launcher survives neither exit nor
//! SIGKILL. Never infer liveness from a host PID, timestamp or socket alone.
use std::fs::{self, DirBuilder, File, Metadata, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, fstat, open, openat, statat, unlinkat};
use sha2::{Digest, Sha256};

use crate::control::{Config, DirectEndpoint};
use crate::diagnostic::{bail, ensure};
use crate::host::data_dir;
use crate::host::{HostError, HostResult};
use crate::image::registry::ImageReference;

use crate::ExecutionPermit;
use crate::host::policy::session::{
    SessionControlHostPolicy, SessionDirectoryHostPolicy, SessionListingHostPolicy,
    SessionRegistrationHostPolicy, SessionStopHostPolicy,
};

/// A registration label occupies exactly one line in a session record.
/// A lookup may also take an ID prefix, so only registration requires this type.
#[derive(Clone, Debug)]
pub(crate) struct ContainerName(String);

impl ContainerName {
    fn valid(value: &str) -> bool {
        value.len() <= 255
            && value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for ContainerName {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if Self::valid(value) {
            Ok(Self(value.to_owned()))
        } else {
            Err(
                "Use a name of up to 255 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit",
            )
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn namespace_key(directory: &Path) -> String {
    let hash = Sha256::digest(directory.as_os_str().as_bytes());
    hex(&hash[..16])
}

fn directory_path(
    host_policy: &SessionDirectoryHostPolicy,
    _execution: &ExecutionPermit,
) -> HostResult<PathBuf> {
    let key = namespace_key(&data_dir::persistent()?);
    let uid = rustix::process::geteuid().as_raw();
    Ok(PathBuf::from(format!(
        "{}/kakuji-{uid}-{key}",
        host_policy.parent()
    )))
}

// Lookup and reservation always use the checked directory. Only Unix socket
// operations also need the matching pathname.
struct LockedDirectory<'a> {
    path: &'a Path,
    file: File,
}

fn lock(dir: &Path) -> HostResult<LockedDirectory<'_>> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let root = File::from(open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let metadata = root.metadata()?;
    ensure!(
        metadata.uid() == rustix::process::geteuid().as_raw() && metadata.mode() & 0o777 == 0o700,
        "Expected a private container directory owned by this user: {}",
        dir.display()
    );
    // Serialize only registration, lookup and cleanup. No guest operation
    // or connection handshake may hold this lock.
    root.lock()?;
    Ok(LockedDirectory {
        path: dir,
        file: root,
    })
}

fn identity(metadata: &Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn socket(path: &Path) -> Option<(u64, u64)> {
    let metadata = fs::symlink_metadata(path).ok()?;
    (metadata.file_type().is_socket() && metadata.uid() == rustix::process::geteuid().as_raw())
        .then(|| identity(&metadata))
}

struct Paths {
    record: PathBuf,
    control: PathBuf,
    stop: PathBuf,
}

impl Paths {
    fn new(root: &Path, id: &str) -> Self {
        let socket = root.join(&id[..32]);
        Self {
            record: root.join(id),
            control: socket.with_extension("ctl"),
            stop: socket.with_extension("stop"),
        }
    }

    // Unix sockets need a pathname for bind/connect. Keep file operations
    // and cleanup relative to the directory whose ownership was checked.
    // Compare identities before removal. These checks cannot make a later
    // unlink atomic against concurrent changes by other host programs.
    fn remove(
        &self,
        root: &File,
        owner: &File,
        control: Option<Identity>,
        stop: Option<Identity>,
    ) -> io::Result<()> {
        let name = self.record.file_name().expect("container ID");
        let current = statat(root, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let held = fstat(owner)?;
        if (current.st_dev, current.st_ino) != (held.st_dev, held.st_ino) {
            return Ok(());
        }
        for (socket, expected) in [(&self.control, control), (&self.stop, stop)] {
            let Some(identity) = expected else { continue };
            let leaf = socket.file_name().expect("container socket");
            if let Ok(st) = statat(root, leaf, AtFlags::SYMLINK_NOFOLLOW)
                && FileType::from_raw_mode(st.st_mode) == FileType::Socket
                && st.st_uid == rustix::process::geteuid().as_raw()
                && (st.st_dev as u64, st.st_ino as u64) == identity
            {
                unlinkat(root, leaf, AtFlags::empty())?;
            }
        }
        unlinkat(root, name, AtFlags::empty())?;
        Ok(())
    }
}

type Identity = (u64, u64);

pub(crate) struct Registration {
    root: File,
    paths: Paths,
    owner: File,
    stop: Option<Identity>,
    directory_locked: bool,
}

impl Registration {
    fn reserve(directory: LockedDirectory<'_>, id: &str) -> HostResult<Self> {
        let paths = Paths::new(directory.path, id);
        let owner = File::from(openat(
            &directory.file,
            id,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
        )?);
        // Own the record immediately so failed setup cleans up just the files
        // acquired so far, including failures after binding the stop socket.
        let registration = Self {
            root: directory.file,
            paths,
            owner,
            stop: None,
            directory_locked: true,
        };
        registration.owner.lock()?;
        Ok(registration)
    }

    fn release_directory(&mut self) -> io::Result<()> {
        self.root.unlock()?;
        self.directory_locked = false;
        Ok(())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if self.directory_locked || self.root.lock().is_ok() {
            // The live control listener removes its own socket. Only the
            // stop socket belongs to this registration.
            let _ = self.paths.remove(&self.root, &self.owner, None, self.stop);
        }
    }
}

pub(crate) fn register(
    host_policy: SessionRegistrationHostPolicy,
    execution: &ExecutionPermit,
    image: &ImageReference,
) -> HostResult<Option<(Registration, Config)>> {
    let root = directory_path(&host_policy.directory, execution)?;
    let name = host_policy.name.as_ref().map(ContainerName::as_str);
    let guard = lock(&root)?;
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    let id = hex(&bytes);
    for other in records(&guard)? {
        if let Some(name) = name {
            ensure!(
                other.info.name.as_deref() != Some(name),
                "Container name {name:?} is already in use"
            );
            ensure!(
                name.len() < 12 || !other.info.id.starts_with(name),
                "Container name {name:?} matches a displayed container ID"
            );
        }
    }
    let mut registration = Registration::reserve(guard, &id)?;
    // Store only validated single-line identifiers. Never persist
    // arguments, environment variables, mount paths or other guest data.
    writeln!(
        registration.owner,
        "{}\n{}",
        name.unwrap_or(""),
        image.familiar()
    )?;
    let stop = match UnixDatagram::bind(&registration.paths.stop) {
        Ok(stop) => stop,
        Err(error) => {
            // Some hosts prohibit Unix sockets entirely. Preserve a plain
            // foreground run there, without claiming it can be discovered.
            // Directory validation and all other errors stay fatal.
            let reason = rustix::io::Errno::from_io_error(&error);
            if matches!(
                reason,
                Some(rustix::io::Errno::PERM | rustix::io::Errno::AFNOSUPPORT)
            ) {
                ensure!(
                    name.is_none(),
                    "Using --name requires local Unix sockets: {error}"
                );
                return Ok(None);
            }
            return Err(error.into());
        }
    };
    let Some((dev, ino)) = socket(&registration.paths.stop) else {
        bail!("Missing private stop socket");
    };
    registration.stop = Some((dev, ino));
    stop.set_nonblocking(true)?;
    let mut marker = registration.owner.try_clone()?;
    let config = Config::Container {
        socket: registration.paths.control.clone(),
        stop,
        // Complete the record only after guest init confirms that the main
        // command is running. Both socket identities are pinned to this run.
        ready: Box::new(move |(device, inode)| writeln!(marker, "{device} {inode} {dev} {ino}")),
    };
    registration.release_directory()?;
    Ok(Some((registration, config)))
}

pub(crate) struct Info {
    pub(crate) id: String,
    pub(crate) image: String,
    pub(crate) name: Option<String>,
}

struct Record {
    info: Info,
    paths: Paths,
    owner: File,
    ready: Option<[(u64, u64); 2]>,
}

impl Record {
    fn running(&self) -> bool {
        self.ready.is_some_and(|[control, stop]| {
            socket(&self.paths.control) == Some(control) && socket(&self.paths.stop) == Some(stop)
        })
    }
}

fn released(owner: &File) -> io::Result<bool> {
    match owner.try_lock() {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

fn ready(line: &str) -> Option<[(u64, u64); 2]> {
    let mut nums = line
        .strip_suffix('\n')?
        .split(' ')
        .map(|s| s.parse::<u64>());
    let ids = [
        (nums.next()?.ok()?, nums.next()?.ok()?),
        (nums.next()?.ok()?, nums.next()?.ok()?),
    ];
    nums.next().is_none().then_some(ids)
}

// Caller holds the directory lock. A stale record is reclaimed here even
// after a launcher crash, before another run can claim the same name.
fn records(directory: &LockedDirectory<'_>) -> HostResult<Vec<Record>> {
    let root = &directory.file;
    let mut active = Vec::new();
    for entry in Dir::read_from(root)? {
        let entry = entry?;
        let Ok(id) = entry.file_name().to_str() else {
            continue;
        };
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            continue;
        }
        let mode = statat(root, id, AtFlags::SYMLINK_NOFOLLOW)?.st_mode;
        if FileType::from_raw_mode(mode) != FileType::RegularFile {
            continue;
        }
        let paths = Paths::new(directory.path, id);
        let owner = File::from(openat(
            root,
            id,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let metadata = owner.metadata()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != rustix::process::geteuid().as_raw()
        {
            continue;
        }
        let stale = released(&owner)?;
        let mut contents = String::new();
        let read = (&owner).take(4096).read_to_string(&mut contents);
        if stale {
            // Incomplete records do not establish ownership of a socket.
            let sockets = read
                .ok()
                .and_then(|_| contents.splitn(3, '\n').nth(2))
                .and_then(ready);
            paths.remove(
                root,
                &owner,
                sockets.map(|ids| ids[0]),
                sockets.map(|ids| ids[1]),
            )?;
            continue;
        }
        read?;
        let mut lines = contents.splitn(3, '\n');
        let (Some(label), Some(image), Some(state)) = (lines.next(), lines.next(), lines.next())
        else {
            continue;
        };
        if (!label.is_empty() && !ContainerName::valid(label))
            || image.parse::<ImageReference>().is_err()
        {
            continue;
        }
        let info = Info {
            id: id.to_owned(),
            image: image.to_owned(),
            name: (!label.is_empty()).then(|| label.to_owned()),
        };
        active.push(Record {
            info,
            owner,
            paths,
            ready: ready(state),
        });
    }
    Ok(active)
}

pub(crate) fn list(
    host_policy: SessionListingHostPolicy,
    execution: &ExecutionPermit,
) -> HostResult<Vec<Info>> {
    let root = directory_path(&host_policy.directory, execution)?;
    let guard = lock(&root)?;
    let mut running: Vec<_> = records(&guard)?
        .into_iter()
        .filter(Record::running)
        .map(|r| r.info)
        .collect();
    running.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(running)
}

fn find(
    host_policy: &SessionDirectoryHostPolicy,
    execution: &ExecutionPermit,
    container: &str,
) -> HostResult<Record> {
    let root = directory_path(host_policy, execution)?;
    let guard = lock(&root)?;
    let record = select(records(&guard)?, container)?;
    ensure!(record.running(), "Container {container:?} is not ready");
    Ok(record)
}

fn select(mut entries: Vec<Record>, container: &str) -> HostResult<Record> {
    // A short name like "a" must keep working when another random ID
    // happens to start with the same letter.
    if let Some(index) = entries
        .iter()
        .position(|r| r.info.name.as_deref() == Some(container))
    {
        return Ok(entries.swap_remove(index));
    }
    let mut matching = entries
        .into_iter()
        .filter(|r| !container.is_empty() && r.info.id.starts_with(container));
    let Some(record) = matching.next() else {
        bail!("No such running container: {container:?}");
    };
    ensure!(
        matching.next().is_none(),
        "Ambiguous container ID: {container:?}"
    );
    Ok(record)
}

pub(super) fn connect(
    host_policy: SessionControlHostPolicy<impl AsRef<str>>,
    execution: &ExecutionPermit,
) -> HostResult<File> {
    let container = host_policy.container.as_ref();
    let record = find(&host_policy.directory, execution, container)?;
    let connection = DirectEndpoint::Unix(super::unix::UnixSocketAddress::Path(
        record.paths.control.clone(),
    ))
    .connect()
    .map_err(HostError::Control)?;
    ensure!(
        record.running() && !released(&record.owner)?,
        "Container {container:?} is no longer running"
    );
    Ok(connection)
}

pub(crate) fn stop(
    host_policy: SessionStopHostPolicy,
    execution: &ExecutionPermit,
    seconds: u32,
) -> impl Iterator<Item = (String, HostResult<()>)> {
    host_policy.containers.into_iter().map(move |container| {
        let result = find(&host_policy.directory, execution, &container)
            .and_then(|record| request_stop(record, &container, seconds));
        (container, result)
    })
}

fn request_stop(record: Record, container: &str, seconds: u32) -> HostResult<()> {
    let sender = UnixDatagram::unbound()?;
    sender.connect(&record.paths.stop)?;
    ensure!(
        record.running() && !released(&record.owner)?,
        "Container {container:?} is no longer running"
    );
    sender.set_write_timeout(Some(Duration::from_secs(2)))?;
    sender.send(&seconds.to_le_bytes())?;
    // Wait for this exact launcher. The name may already have been reused.
    let deadline = Instant::now() + Duration::from_secs(u64::from(seconds) + 5);
    while !released(&record.owner)? {
        ensure!(
            Instant::now() < deadline,
            "Timed out waiting for container {container:?} to stop"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[cfg(test)]
mod test;
