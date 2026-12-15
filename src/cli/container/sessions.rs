//! Live containers are scoped to one user and one Kakuji data directory.
//! There is no daemon. A lock held by the launcher survives neither exit nor
//! SIGKILL. Never infer liveness from a host PID, timestamp or socket alone.
use std::fs::{self, DirBuilder, File, Metadata, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags, open};
use sha2::{Digest, Sha256};

use crate::cli::CliResult;
use crate::control::{Config, Endpoint};
use crate::diagnostic::{bail, ensure};
use crate::host::data_dir;
use crate::image::registry::ImageReference;

pub(super) fn name(value: &str) -> Result<String, String> {
    if value.len() <= 255
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
    {
        Ok(value.to_owned())
    } else {
        Err("Use a name of up to 255 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit".into())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn namespace_key(directory: &Path) -> String {
    let hash = Sha256::digest(directory.as_os_str().as_bytes());
    hex(&hash[..16])
}

fn directory() -> CliResult<PathBuf> {
    // Unix sockets have a short path limit, even if HOME or XDG_DATA_HOME is
    // very long. /tmp is local to this machine, including for a shared HOME.
    let key = namespace_key(&data_dir::persistent()?);
    let uid = rustix::process::geteuid().as_raw();
    Ok(PathBuf::from(format!("/tmp/kakuji-{uid}-{key}")))
}

fn lock(dir: &Path) -> CliResult<File> {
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
    Ok(root)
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

    fn remove(&self, owner: &File) -> io::Result<()> {
        if identity(&fs::symlink_metadata(&self.record)?) == identity(&owner.metadata()?) {
            for path in [&self.control, &self.stop] {
                if socket(path).is_some() {
                    fs::remove_file(path)?;
                }
            }
            fs::remove_file(&self.record)?;
        }
        Ok(())
    }
}

pub(super) struct Registration {
    root: PathBuf,
    paths: Paths,
    owner: File,
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(_guard) = lock(&self.root) {
            let _ = self.paths.remove(&self.owner);
        }
    }
}

pub(super) fn register(
    name: Option<String>,
    image: &ImageReference,
) -> CliResult<Option<(Registration, Config)>> {
    let root = directory()?;
    let _guard = lock(&root)?;
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    let id = hex(&bytes);
    for other in records(&root)? {
        if let Some(name) = name.as_ref() {
            ensure!(
                other.info.name.as_ref() != Some(name),
                "Container name {name:?} is already in use"
            );
            ensure!(
                name.len() < 12 || !other.info.id.starts_with(name),
                "Container name {name:?} matches a displayed container ID"
            );
        }
    }
    let paths = Paths::new(&root, &id);
    let mut owner = File::options()
        .mode(0o600)
        .create_new(true)
        .write(true)
        .open(&paths.record)?;
    owner.lock()?;
    // Store only CLI-validated single-line identifiers. Never persist
    // arguments, environment variables, mount paths or other guest data.
    writeln!(
        owner,
        "{}\n{}",
        name.as_deref().unwrap_or(""),
        image.familiar()
    )?;
    let stop = match UnixDatagram::bind(&paths.stop) {
        Ok(stop) => stop,
        Err(error) => {
            paths.remove(&owner)?;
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
    stop.set_nonblocking(true)?;
    let Some((dev, ino)) = socket(&paths.stop) else {
        bail!("Missing private stop socket");
    };
    let mut marker = owner.try_clone()?;
    let config = Config::Container {
        socket: paths.control.clone(),
        stop,
        // Complete the record only after guest init confirms that the main
        // command is running. Both socket identities are pinned to this run.
        ready: Box::new(move |(device, inode)| writeln!(marker, "{device} {inode} {dev} {ino}")),
    };
    Ok(Some((Registration { root, paths, owner }, config)))
}

pub(super) struct Info {
    pub(super) id: String,
    pub(super) image: String,
    pub(super) name: Option<String>,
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
fn records(dir: &Path) -> CliResult<Vec<Record>> {
    let mut active = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(id) = entry.file_name().into_string() else {
            continue;
        };
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || !entry.file_type()?.is_file()
        {
            continue;
        }
        let paths = Paths::new(dir, &id);
        let owner = File::from(open(
            &paths.record,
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
        if released(&owner)? {
            paths.remove(&owner)?;
            continue;
        }
        let mut contents = String::new();
        (&owner).take(4096).read_to_string(&mut contents)?;
        let mut lines = contents.splitn(3, '\n');
        let (Some(label), Some(image), Some(state)) = (lines.next(), lines.next(), lines.next())
        else {
            continue;
        };
        if (!label.is_empty() && name(label).is_err()) || image.parse::<ImageReference>().is_err() {
            continue;
        }
        let info = Info {
            id,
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

pub(super) fn list() -> CliResult<Vec<Info>> {
    let root = directory()?;
    let _guard = lock(&root)?;
    let mut running: Vec<_> = records(&root)?
        .into_iter()
        .filter(Record::running)
        .map(|r| r.info)
        .collect();
    running.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(running)
}

fn find(container: &str) -> CliResult<Record> {
    let root = directory()?;
    let _guard = lock(&root)?;
    let record = select(records(&root)?, container)?;
    ensure!(record.running(), "Container {container:?} is not ready");
    Ok(record)
}

fn select(mut entries: Vec<Record>, container: &str) -> CliResult<Record> {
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

pub(super) fn connect(container: &str) -> CliResult<File> {
    let record = find(container)?;
    let connection = Endpoint::Unix(record.paths.control.clone()).connect()?;
    ensure!(
        record.running() && !released(&record.owner)?,
        "Container {container:?} is no longer running"
    );
    Ok(connection)
}

pub(super) fn stop(container: &str, seconds: u32) -> CliResult<()> {
    let record = find(container)?;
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
