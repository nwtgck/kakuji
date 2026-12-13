#![forbid(unsafe_code)]

use crate::diagnostic::bail;
#[cfg(test)]
use crate::diagnostic::ensure;
use crate::diagnostic::{DiagnosticError, Required as _};
use crate::kernel::{KernelError, KernelResult};
use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;
use std::fs::File;
#[cfg(test)]
use std::io::{Cursor, Read};
use std::ops::Range;
use std::rc::Rc;
use std::time::Duration;

#[cfg(test)]
use crate::guest::memory::{read_c_string, read_u16, read_u32, read_u64, write_u64};
use crate::guest::memory_budget::MemoryBudget;
use crate::guest::shared_memory::SharedMemory;
use crate::image::{Content, Device, FileData, ImageNode, ImageRootfs};
#[cfg(test)]
use anyhow::Context as _;
use rustix::fs::Timespec;

use super::FileSource;
use super::credentials::{EXECUTE, FileIdentity, READ};
use super::guest_bind::{BindTable, Binding};
use super::tmpfs::{TempNode, TempPath, TmpFs};

#[path = "initramfs/image_writes.rs"]
mod image_writes;

#[derive(Clone)]
pub(super) enum WorkingDirectory {
    Image(Vec<u8>, Binding),
    Temporary(Rc<TempNode>, Binding),
}

impl Default for WorkingDirectory {
    fn default() -> Self {
        Self::Image(b"/".to_vec(), Binding::default())
    }
}

impl WorkingDirectory {
    pub(super) fn path(&self, rootfs: &Rootfs) -> Option<Cow<'_, [u8]>> {
        match self {
            Self::Image(path, binding) => Some(binding.visible(Cow::Borrowed(path))),
            Self::Temporary(node, binding) => rootfs
                .temporary
                .borrow()
                .absolute_path(node, false)
                .map(|path| binding.visible(Cow::Owned(path))),
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
mod translated {
    crate::artifacts::source!("initramfs.rs");
}

#[path = "boot.rs"]
mod boot;
pub(crate) use boot::BootDataError;
pub(super) use boot::{UTS_FIELD_BYTES, UTS_NAME_BYTES, version_banner};

const TYPE_MASK: u16 = 0o170000;
const REGULAR: u16 = 0o100000;
const DIRECTORY: u16 = 0o040000;

#[cfg(test)]
const SYMLINK: u16 = 0o120000;
#[cfg(test)]
const TRUNCATE: u64 = 0x200;
#[cfg(test)]
const PATH_MAX: usize = 4096;
#[cfg(test)]
const PARSER_WORKSPACE: usize = 128 * 1024;

#[cfg(test)]
struct Symbols(BTreeMap<&'static str, u64>);

#[cfg(test)]
impl Symbols {
    fn address(&self, name: &str) -> KernelResult<u64> {
        self.0
            .get(name)
            .copied()
            .ok_or_else(|| KernelError::UnresolvedSymbol {
                stage: "initramfs",
                name: name.to_owned(),
            })
    }
}

enum Payload {
    Bundled(&'static [u8]),
    Device(Device),
    #[cfg(test)]
    File {
        bytes: Vec<u8>,
        size: u64,
    },
    ImageFile {
        offset: u64,
        size: u64,
    },
    Symlink(Vec<u8>),
    Directory,
    #[cfg(test)]
    Special(u32),
}

struct Node {
    mode: u16,
    owner: (u32, u32),
    modified: Timespec,
    links: u32,
    payload: Payload,
}

impl Node {
    fn metadata(&self, id: usize) -> FileMetadata {
        FileMetadata {
            inode: id as u64 + 1,
            mode: self.mode,
            owner: self.owner,
            links: self.links,
            filesystem: Filesystem::Image,
            size: self.size(),
            device: match self.payload {
                Payload::Device(device) => device.number(),
                _ => 0,
            },
            // Image metadata only records mtime. Keep the other timestamps at zero.
            accessed: Timespec::default(),
            modified: self.modified,
            changed: Timespec::default(),
            allocated_blocks: None,
        }
    }

    fn size(&self) -> u64 {
        match &self.payload {
            Payload::Bundled(bytes) => bytes.len() as u64,
            Payload::ImageFile { size, .. } => *size,
            #[cfg(test)]
            Payload::File { size, .. } => *size,
            Payload::Symlink(target) => target.len() as u64,
            _ => 0,
        }
    }

    fn link(&self) -> Option<&[u8]> {
        match &self.payload {
            Payload::Symlink(target) => Some(target),
            _ => None,
        }
    }
}

// Minor numbers on guest device major 0. Store the identity with the inode
// so that stat, statfs and procfs agree even after the last unlink.
#[derive(Clone, Copy, Default)]
#[repr(u32)]
pub(super) enum Filesystem {
    #[default]
    Image = 1,
    Temporary = 2,
    Shared = 3,
    Proc = 4,
    Pipe = 5,
    Socket = 6,
    Anonymous = 7,
    DevPts = 8,
    Host = 9,
    HostReadOnly = 10,
}

impl Filesystem {
    pub(super) fn read_only(self) -> bool {
        matches!(self, Self::Proc | Self::HostReadOnly)
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct FileMetadata {
    pub(super) filesystem: Filesystem,
    pub inode: u64,
    pub mode: u16,
    pub owner: (u32, u32),
    pub links: u32,
    pub size: u64,
    // Sparse files report allocated 512-byte blocks separately from logical size.
    pub allocated_blocks: Option<u64>,
    pub device: u32,
    pub accessed: Timespec,
    pub modified: Timespec,
    pub changed: Timespec,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum DirectoryReadError {
    #[error("Reading a guest directory (errno {0})")]
    Guest(i32),
    #[error("Missing guest image parent directory: {0}")]
    MissingParent(String),
    #[error("Missing temporary guest filesystem mount")]
    MissingMount,
}

#[derive(Clone)]
pub(crate) struct DirectoryEntry<'a> {
    pub name: Cow<'a, [u8]>,
    pub inode: u64,
    pub kind: u64,
}

pub(super) struct Executable<'a> {
    pub(super) path: Vec<u8>,
    pub(super) binding: Binding,
    pub(super) source: FileSource<'a>,
    pub(super) readable: bool,
}

// A relative lookup starts at a directory already held by the caller.
// The visible name is also needed by virtual files such as /proc/self/fd.
pub(super) struct LookupStart {
    pub(super) directory: TempPath,
    pub(super) prefix: usize,
}

pub(super) enum GuestPath<'a> {
    Image(ImagePath<'a>),
    Temporary(TempPath),
}

#[derive(Debug, thiserror::Error)]
pub(super) enum ResolverError {
    #[error("Resolving /etc for the guest DNS resolver (Linux errno {0})")]
    Lookup(i32),
    #[error("Cannot install the guest DNS resolver without an image /etc directory")]
    NotImageDirectory,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum ImageFileError {
    #[error("Missing guest image file")]
    Missing,
    #[error("Resolving guest image path")]
    Lookup(#[source] std::io::Error),
    #[error("Expected a regular guest image file")]
    NotRegular,
    #[error(transparent)]
    Internal(DiagnosticError),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FinalLink {
    Follow,
    FollowWithSlash,
    Keep,
    KeepParentForDots,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LastComponent {
    Normal,
    Dot,
    DotDot,
    Root,
}

pub(super) struct EntryTarget<'a> {
    pub(super) last: LastComponent,
    // For special components this is the containing directory.
    pub(super) path: GuestPath<'a>,
}

impl EntryTarget<'_> {
    pub(super) fn parent_mount(&self) -> Option<&[u8]> {
        match &self.path {
            GuestPath::Image(_) => None,
            GuestPath::Temporary(path) if path.host.is_some() => {
                path.host.as_ref().map(|h| h.mount.target.as_slice())
            }
            GuestPath::Temporary(path)
                if self.last == LastComponent::Normal && path.path == path.mount =>
            {
                None
            }
            GuestPath::Temporary(path) => Some(path.mount),
        }
    }
}

pub(super) struct ImagePath<'a> {
    node: &'a Node,
    pub(super) path: Vec<u8>,
    pub(super) binding: Binding,
    id: usize,
    pub(super) changed_directory: Option<Rc<TempNode>>,
    slave: Option<(u32, u32)>,
}

impl<'a> ImagePath<'a> {
    pub(super) fn metadata(&self) -> FileMetadata {
        if let Some((id, uid)) = self.slave {
            return super::pty::metadata(id, uid);
        }
        if let Some(directory) = &self.changed_directory {
            return directory.metadata();
        }
        let mut metadata = self.node.metadata(self.id);
        if matches!(self.path.as_slice(), b"dev/pts" | b"dev/pts/ptmx") {
            metadata.filesystem = Filesystem::DevPts;
        }
        metadata
    }

    pub(super) fn link(&self) -> Option<&'a [u8]> {
        self.node.link()
    }

    pub(super) fn data(&self, rootfs: &'a Rootfs) -> Result<FileData<'a>, DiagnosticError> {
        if let Some((id, _)) = self.slave {
            return Ok(FileData::Device(Device::Pts(id)));
        }
        rootfs.node_data(self.node)
    }
}

#[derive(Default)]
pub(crate) struct Rootfs {
    pub(super) monotonic: super::monotonic::GuestMonotonic,
    stream_inodes: Cell<u64>,
    uts_name: Cell<Option<[u8; UTS_NAME_BYTES]>>,
    pub(super) kernel_log: super::kernel_log::KernelLog,
    pub(super) record_locks: super::record_locks::RecordLocks,
    pub(super) binds: RefCell<BindTable>,
    pub(super) mounts: Vec<Rc<crate::host::mount::Mount>>,
    paths: BTreeMap<Vec<u8>, usize>,
    nodes: Vec<Node>,
    image_usage: OnceCell<(u64, u64)>,
    image: Option<Rc<RefCell<File>>>,
    pub(super) temporary: RefCell<TmpFs>,
    pub(super) shared_memory: Option<Rc<SharedMemory>>,
    pub(super) memory_budget: Option<Rc<MemoryBudget>>,
    pub(super) user_time: Cell<Duration>,
    pub(super) system_time: Cell<Duration>,
    pub(super) load: super::load::LoadAverage,
    pub(super) event_log: Option<crate::guest::diagnostic::JsonLines>,
    pub(super) futexes: Rc<super::futex_wait::Futexes>,
    pub(super) ipc_storage: Rc<super::sysv_ipc::Storage>,
    pub(super) sysv_sem: RefCell<super::sysv_sem::Sets>,
    pub(super) sysv_msg: RefCell<super::sysv_msg::Queues>,
    pub(super) sysv_shm: RefCell<super::sysv_shm::Segments>,
    pub(super) jobs: Rc<RefCell<super::job_control::JobControl>>,
    #[cfg(test)]
    hardlinks: BTreeMap<(u64, u64, u64, u16), Vec<u8>>,
    #[cfg(test)]
    open: Option<usize>,
    #[cfg(test)]
    file_slot: u64,
}

#[cfg(test)]
fn slice(memory: &[u8], address: u64, size: u64) -> KernelResult<&[u8]> {
    memory
        .get(
            usize::try_from(address)
                .map_err(|_| crate::guest::memory::KernelMemoryError(address))?..,
        )
        .and_then(|tail| tail.get(..usize::try_from(size).ok()?))
        .or_invariant("Initramfs read outside guest memory")
        .map_err(KernelError::Diagnostic)
}

#[cfg(test)]
fn path(memory: &[u8], address: u64) -> KernelResult<&[u8]> {
    let path = read_c_string(memory, address)?;
    Ok(path.strip_prefix(b"./").unwrap_or(path))
}

#[cfg(test)]
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, thiserror::Error)]
enum MountPathError {
    #[error("Resolving the guest mount path")]
    Resolve(#[source] std::io::Error),
    #[error("Creating a guest mount directory")]
    Create(#[source] std::io::Error),
    #[error("Guest mount path contains a link or has the wrong file type")]
    WrongType,
}

impl Rootfs {
    // Pipes and sockets outlive the descriptor numbers that created them.
    // Allocate once per object, shared across all processes in this guest.
    pub(super) fn new_stream_inode(&self) -> u64 {
        let serial = self.stream_inodes.get() + 1;
        self.stream_inodes.set(serial);
        (1 << 63) | serial
    }

    pub(super) fn uts_name(&self) -> KernelResult<[u8; UTS_NAME_BYTES]> {
        if let Some(name) = self.uts_name.get() {
            return Ok(name);
        }
        let name = match boot::initial_uts_name() {
            Ok(name) => name,
            Err(boot::KernelObjectError::Object(error)) => {
                return Err(KernelError::BootData(BootDataError::Object(error)));
            }
            Err(boot::KernelObjectError::Layout(error)) => {
                return Err(KernelError::Diagnostic(error));
            }
        };
        self.set_uts_name(name);
        Ok(name)
    }

    pub(super) fn set_uts_name(&self, name: [u8; UTS_NAME_BYTES]) {
        self.uts_name.set(Some(name));
    }

    pub(super) fn image_usage(&self) -> (u64, u64) {
        // Count each hard-linked inode once. The image is immutable after boot.
        *self.image_usage.get_or_init(|| {
            let mut blocks = 0;
            let mut files = 0;
            for node in self.nodes.iter().filter(|node| node.links != 0) {
                blocks += node.size().div_ceil(super::address_space::PAGE as u64);
                files += 1;
            }
            (blocks, files)
        })
    }

    pub(super) fn install_resolver(&mut self) -> Result<(), ResolverError> {
        let etc = match self.resolve(b"/etc", true, FileIdentity::ROOT) {
            Ok(GuestPath::Image(etc)) if matches!(etc.node.payload, Payload::Directory) => etc.path,
            Err(2) if !self.paths.contains_key(b"etc".as_slice()) => {
                self.insert(b"etc", DIRECTORY | 0o755, Payload::Directory);
                b"etc".to_vec()
            }
            Err(errno) => return Err(ResolverError::Lookup(errno)),
            Ok(GuestPath::Image(_) | GuestPath::Temporary(_)) => {
                return Err(ResolverError::NotImageDirectory);
            }
        };
        let path = if etc == b"." {
            b"resolv.conf".to_vec()
        } else {
            [etc.as_slice(), b"/resolv.conf"].concat()
        };
        let id = self.insert(
            &path,
            REGULAR | 0o444,
            Payload::Bundled(b"nameserver 198.18.0.1\n"),
        );
        self.nodes[id].links = 1;
        Ok(())
    }

    fn from_image(image: ImageRootfs) -> Self {
        let mut root = Self {
            image: Some(Rc::new(RefCell::new(image.files))),
            ..Self::default()
        };
        let mut inodes = BTreeMap::new();
        for (
            path,
            ImageNode {
                inode,
                mode,
                owner,
                modified,
                content,
            },
        ) in image.entries
        {
            let id = *inodes.entry(inode).or_insert_with(|| {
                let payload = match content {
                    Content::Empty => Payload::Directory,
                    Content::File { offset, len } => Payload::ImageFile { offset, size: len },
                    Content::Symlink(target) => Payload::Symlink(target),
                };
                let id = root.nodes.len();
                root.nodes.push(Node {
                    mode,
                    owner,
                    modified,
                    links: 0,
                    payload,
                });
                id
            });
            root.paths.insert(path, id);
        }
        root.insert(
            b"init",
            0o100755,
            Payload::Bundled(crate::artifacts::bytes!("guest-init")),
        );
        if !root
            .paths
            .get(b"dev".as_slice())
            .is_some_and(|&id| matches!(root.nodes[id].payload, Payload::Directory))
        {
            root.insert(b"dev", 0o040755, Payload::Directory);
        }
        root.insert(
            b"dev/ptmx",
            0o120777,
            Payload::Symlink(b"pts/ptmx".to_vec()),
        );
        root.insert(b"dev/pts", 0o040755, Payload::Directory);
        root.insert(b"dev/pts/ptmx", 0o020666, Payload::Device(Device::Ptmx));
        root.insert(b"dev/net", 0o040755, Payload::Directory);
        root.insert(b"dev/net/tun", 0o020666, Payload::Device(Device::Tun));
        root.insert(b"dev/tty", 0o020666, Payload::Device(Device::Tty));
        root.insert(b"dev/null", 0o020666, Payload::Device(Device::Null));
        root.insert(b"dev/zero", 0o020666, Payload::Device(Device::Zero));
        root.insert(b"dev/full", 0o020666, Payload::Device(Device::Full));
        root.insert(b"dev/random", 0o020666, Payload::Device(Device::Random));
        root.insert(b"dev/urandom", 0o020666, Payload::Device(Device::Urandom));
        for (name, target) in [
            (b"dev/fd".as_slice(), b"/proc/self/fd".as_slice()),
            (b"dev/stdin", b"/proc/self/fd/0"),
            (b"dev/stdout", b"/proc/self/fd/1"),
            (b"dev/stderr", b"/proc/self/fd/2"),
        ] {
            root.insert(name, 0o120777, Payload::Symlink(target.to_vec()));
        }
        root.insert(b"proc", 0o040555, Payload::Directory);
        // The guest scheduler exposes a single virtual CPU, CPU 0.
        for directory in [
            b"sys".as_slice(),
            b"sys/devices",
            b"sys/devices/system",
            b"sys/devices/system/cpu",
            b"sys/devices/system/cpu/cpu0",
            b"sys/devices/system/cpu/cpu0/topology",
        ] {
            root.insert(directory, 0o040555, Payload::Directory);
        }
        for file in [
            b"sys/devices/system/cpu/online".as_slice(),
            b"sys/devices/system/cpu/possible",
            b"sys/devices/system/cpu/present",
            b"sys/devices/system/cpu/cpu0/topology/core_id",
            b"sys/devices/system/cpu/cpu0/topology/physical_package_id",
            b"sys/devices/system/cpu/cpu0/topology/cluster_id",
            b"sys/devices/system/cpu/cpu0/topology/thread_siblings_list",
            b"sys/devices/system/cpu/cpu0/topology/core_cpus_list",
            b"sys/devices/system/cpu/cpu0/topology/core_siblings_list",
            b"sys/devices/system/cpu/cpu0/topology/package_cpus_list",
            b"sys/devices/system/cpu/cpu0/topology/cluster_cpus_list",
        ] {
            root.insert(file, REGULAR | 0o444, Payload::Bundled(b"0\n"));
        }
        for file in [
            b"sys/devices/system/cpu/cpu0/topology/thread_siblings".as_slice(),
            b"sys/devices/system/cpu/cpu0/topology/core_cpus",
            b"sys/devices/system/cpu/cpu0/topology/core_siblings",
            b"sys/devices/system/cpu/cpu0/topology/package_cpus",
            b"sys/devices/system/cpu/cpu0/topology/cluster_cpus",
        ] {
            root.insert(file, REGULAR | 0o444, Payload::Bundled(b"1\n"));
        }
        root.insert(
            b"sys/devices/system/cpu/offline",
            REGULAR | 0o444,
            Payload::Bundled(b"\n"),
        );
        root.count_links();
        root
    }

    fn count_links(&mut self) {
        for (name, &id) in &self.paths {
            self.nodes[id].links += 1;
            if matches!(self.nodes[id].payload, Payload::Directory) {
                // "." and the ".." link from each immediate subdirectory.
                self.nodes[id].links += 1;
                if name != b"." {
                    let parent = name
                        .iter()
                        .rposition(|&b| b == b'/')
                        .map_or(b".".as_slice(), |i| &name[..i]);
                    if let Some(&parent) = self.paths.get(parent) {
                        self.nodes[parent].links += 1;
                    }
                }
            }
        }
    }

    fn insert(&mut self, name: &[u8], mode: u16, payload: Payload) -> usize {
        let id = self.nodes.len();
        self.nodes.push(Node {
            mode,
            owner: (0, 0),
            modified: Timespec::default(),
            links: 0,
            payload,
        });
        self.paths.insert(name.to_vec(), id);
        id
    }

    #[cfg(test)]
    fn id(&self, path: &[u8]) -> KernelResult<usize> {
        self.paths
            .get(path)
            .copied()
            .ok_or_else(|| KernelError::MissingPath(String::from_utf8_lossy(path).into_owned()))
    }

    pub(super) fn path_for_inode(&self, inode: u64) -> Option<Vec<u8>> {
        let id = usize::try_from(inode.checked_sub(1)?).ok()?;
        let (path, _) = self.paths.iter().find(|(_, candidate)| **candidate == id)?;
        if path == b"." {
            return Some(b"/".to_vec());
        }
        Some([b"/".as_slice(), path.as_slice()].concat())
    }

    pub(super) fn image_link(&self, inode: u64) -> Option<&[u8]> {
        let id = usize::try_from(inode.checked_sub(1)?).ok()?;
        self.nodes.get(id)?.link()
    }

    pub(super) fn resolve(
        &self,
        name: &[u8],
        follow_final: bool,
        identity: FileIdentity<'_>,
    ) -> Result<GuestPath<'_>, i32> {
        self.resolve_at(name, follow_final, identity, None)
    }

    pub(super) fn resolve_at(
        &self,
        name: &[u8],
        follow_final: bool,
        identity: FileIdentity<'_>,
        start: Option<LookupStart>,
    ) -> Result<GuestPath<'_>, i32> {
        let link = if follow_final {
            FinalLink::Follow
        } else {
            FinalLink::FollowWithSlash
        };
        self.resolve_path(name, link, identity, false, start)
    }

    pub(super) fn resolve_for_open(
        &self,
        name: &[u8],
        follow_final: bool,
        identity: FileIdentity<'_>,
        create: bool,
    ) -> Result<GuestPath<'_>, i32> {
        self.resolve_for_open_at(name, follow_final, identity, create, None)
    }

    pub(super) fn resolve_for_open_at(
        &self,
        name: &[u8],
        follow_final: bool,
        identity: FileIdentity<'_>,
        create: bool,
        start: Option<LookupStart>,
    ) -> Result<GuestPath<'_>, i32> {
        let link = if follow_final {
            FinalLink::Follow
        } else {
            FinalLink::FollowWithSlash
        };
        let path = self.resolve_path(name, link, identity, create, start)?;
        self.mutable_path(path, name.ends_with(b"/"))
    }

    pub(super) fn resolve_entry(
        &self,
        name: &[u8],
        identity: FileIdentity<'_>,
    ) -> Result<GuestPath<'_>, i32> {
        self.resolve_entry_at(name, identity, None)
    }

    pub(super) fn resolve_entry_at(
        &self,
        name: &[u8],
        identity: FileIdentity<'_>,
        start: Option<LookupStart>,
    ) -> Result<GuestPath<'_>, i32> {
        let path = self.resolve_path(name, FinalLink::Keep, identity, true, start)?;
        self.mutable_path(path, name.ends_with(b"/"))
    }

    // Like Linux filename_parentat, retain the last component's identity until
    // the caller has checked the parent paths and their mounts.
    pub(super) fn entry_target(
        &self,
        name: &[u8],
        identity: FileIdentity<'_>,
        start: Option<LookupStart>,
    ) -> Result<EntryTarget<'_>, i32> {
        let last = match name.rsplit(|&b| b == b'/').find(|part| !part.is_empty()) {
            Some(b".") => LastComponent::Dot,
            Some(b"..") => LastComponent::DotDot,
            None => LastComponent::Root,
            _ => LastComponent::Normal,
        };
        let path = self.resolve_path(name, FinalLink::KeepParentForDots, identity, true, start)?;
        let path = if last == LastComponent::Normal {
            self.mutable_path(path, name.ends_with(b"/"))?
        } else {
            path
        };
        Ok(EntryTarget { last, path })
    }

    pub(super) fn install_mounts(
        &mut self,
        mounts: Vec<Rc<crate::host::mount::Mount>>,
    ) -> KernelResult<()> {
        for mount in &mounts {
            let error = match self.prepare_mount_path(mount) {
                Ok(()) => continue,
                Err(error) => error,
            };
            let path = String::from_utf8_lossy(&mount.target);
            let context = format!("Preparing guest mount /{path}: {error}");
            match error {
                MountPathError::Resolve(source) | MountPathError::Create(source) => {
                    return Err(KernelError::Io(source).context(context));
                }
                MountPathError::WrongType => bail!("{context}"),
            }
        }
        self.mounts = mounts;
        Ok(())
    }

    fn prepare_mount_path(&self, mount: &crate::host::mount::Mount) -> Result<(), MountPathError> {
        // Create missing parents only in the guest. Do not let image links
        // silently redirect a caller's choice of destination.
        for end in mount
            .target
            .iter()
            .enumerate()
            .filter_map(|(i, &b)| (b == b'/').then_some(i))
            .chain(std::iter::once(mount.target.len()))
        {
            let last = end == mount.target.len();
            let kind = match self
                .resolve_entry(&mount.target[..end], FileIdentity::ROOT)
                .map_err(|errno| {
                    MountPathError::Resolve(std::io::Error::from_raw_os_error(errno))
                })? {
                GuestPath::Image(image) => image.node.mode & TYPE_MASK,
                GuestPath::Temporary(path) => match &path.node {
                    Some(node) => node.metadata().mode & TYPE_MASK,
                    None if last => return Ok(()),
                    None => {
                        self.temporary
                            .borrow_mut()
                            .create(
                                &path,
                                0o755,
                                super::tmpfs::NodeKind::Directory,
                                FileIdentity::ROOT,
                            )
                            .map_err(|errno| {
                                MountPathError::Create(std::io::Error::from_raw_os_error(errno))
                            })?;
                        DIRECTORY
                    }
                },
            };
            let expected = if last && !mount.directory {
                REGULAR
            } else {
                DIRECTORY
            };
            if kind != expected {
                return Err(MountPathError::WrongType);
            }
        }
        Ok(())
    }

    pub(super) fn contains_host_mount(&self, path: &[u8]) -> bool {
        self.mounts.iter().any(|m| {
            m.target
                .strip_prefix(path)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
        })
    }

    fn host_entry(&self, path: &[u8]) -> Option<crate::host::mount::Entry> {
        self.mounts.iter().find_map(|mount| {
            let suffix = path.strip_prefix(mount.target.as_slice())?;
            let relative = if suffix.is_empty() {
                suffix
            } else {
                suffix.strip_prefix(b"/")?
            };
            Some(crate::host::mount::Entry {
                mount: mount.clone(),
                path: relative.to_vec(),
            })
        })
    }

    fn append_mounts(&self, path: &[u8], entries: &mut Vec<DirectoryEntry<'_>>) {
        for mount in &self.mounts {
            let (parent, name) = mount
                .target
                .iter()
                .rposition(|&b| b == b'/')
                .map_or((&b""[..], mount.target.as_slice()), |i| {
                    (&mount.target[..i], &mount.target[i + 1..])
                });
            if parent != path {
                continue;
            }
            entries.retain(|entry| entry.name.as_ref() != name);
            entries.push(DirectoryEntry {
                name: Cow::Owned(name.to_vec()),
                inode: mount.inode(mount.root_inode),
                kind: u64::from(if mount.directory { DIRECTORY } else { REGULAR } >> 12),
            });
        }
    }

    fn host_directory(
        &self,
        path: &TempPath,
        host: &crate::host::mount::Entry,
    ) -> Result<Vec<DirectoryEntry<'static>>, i32> {
        let directory = u64::from(DIRECTORY >> 12);
        let parent = path
            .path
            .iter()
            .rposition(|&b| b == b'/')
            .map_or(&b"."[..], |i| &path.path[..i]);
        let parent = match self.resolve(parent, true, FileIdentity::ROOT)? {
            GuestPath::Image(image) => image.metadata(),
            GuestPath::Temporary(path) => path.node.ok_or(2)?.metadata(),
        };
        let inode = path.node.as_ref().ok_or(2)?.metadata().inode;
        let mut entries = vec![
            DirectoryEntry {
                name: Cow::Borrowed(b"."),
                inode,
                kind: directory,
            },
            DirectoryEntry {
                name: Cow::Borrowed(b".."),
                inode: parent.inode,
                kind: directory,
            },
        ];
        entries.extend(
            host.list(inode)?
                .into_iter()
                .map(|(name, inode, mode)| DirectoryEntry {
                    name: Cow::Owned(name),
                    inode: host.mount.inode(inode),
                    kind: u64::from(mode >> 12),
                }),
        );
        Ok(entries)
    }

    fn resolve_path(
        &self,
        name: &[u8],
        final_link: FinalLink,
        identity: FileIdentity<'_>,
        create: bool,
        start: Option<LookupStart>,
    ) -> Result<GuestPath<'_>, i32> {
        const ENOENT: i32 = 2;
        const EACCES: i32 = 13;
        const ENOTDIR: i32 = 20;
        const EROFS: i32 = 30;
        const ENAMETOOLONG: i32 = 36;
        const ELOOP: i32 = 40;
        if name.is_empty() {
            return Err(ENOENT);
        }
        let temporary = self.temporary.borrow();
        let root = *self.paths.get(b".".as_slice()).ok_or(ENOENT)?;
        let root = temporary
            .image_dir(b"")
            .map_or_else(|| self.nodes[root].metadata(root), |node| node.metadata());
        let binds = self.binds.borrow();
        let mut path = Vec::new();
        let mut binding = Binding::default();
        let mut name = if let Some(start) = start {
            let directory = start.directory;
            let node = directory.node.as_ref().ok_or(ENOENT)?;
            if !node.allows(identity, EXECUTE) {
                return Err(EACCES);
            }
            let relative = name.get(start.prefix..).ok_or(ENOENT)?;
            if node.unlinked_directory() {
                // Only "." remains in a detached directory. Never look up
                // a replacement at its former name.
                if relative
                    .split(|&c| c == b'/')
                    .all(|p| p.is_empty() || p == b".")
                {
                    return Ok(GuestPath::Temporary(directory));
                }
                return Err(ENOENT);
            }
            path = directory.path;
            binding = directory.binding;
            Cow::Borrowed(relative)
        } else {
            if !identity.permits(root.mode, root.owner, EXECUTE) {
                return Err(EACCES);
            }
            path.reserve(name.len());
            Cow::Borrowed(name)
        };
        for _ in 0..=40 {
            let trailing_slash = name.ends_with(b"/");
            let mut parts = name
                .split(|&byte| byte == b'/')
                .filter(|part| !part.is_empty())
                .peekable();
            let mut part = parts.next().unwrap_or(b".");
            // Both a retained directory and a relative link can start in
            // a subtree created under an otherwise unchanged image directory.
            let mut current = if path.is_empty() {
                None
            } else {
                temporary.at(&path).or_else(|| {
                    temporary
                        .image_child(&path, true)
                        .map(|node| (b"".as_slice(), Some(node)))
                })
            };
            let next_name = loop {
                let parent_len = path.len();
                let final_part = parts.peek().is_none();
                let mut entered = false;
                match part {
                    b"." => (),
                    // Do not cross a mount boundary for a terminal ".." entry.
                    b".." if final_part && final_link == FinalLink::KeepParentForDots => (),
                    b".." => binding.ascend(&mut path),
                    part => {
                        if part.len() > 255 {
                            return Err(ENAMETOOLONG);
                        }
                        if !path.is_empty() {
                            path.push(b'/');
                        }
                        path.extend_from_slice(part);
                        if let Some(mount) = binds.enter(&mut path) {
                            binding = mount;
                            entered = true;
                            current = None;
                        }
                    }
                }
                let directory_required = !final_part || trailing_slash;
                let host = self.host_entry(&path);
                if let Some(root) = &host
                    && root.mount.directory
                    && root.path.is_empty()
                    && identity.uid == 0
                    && !final_part
                {
                    // Root may traverse any guest directory. The launcher can
                    // check a whole ordinary path without following links.
                    // Fall back to the full guest walk for links, dots and
                    // errors (including missing ancestors on creation).
                    current = None;
                    let mut tail = parts.clone();
                    part = parts.next().ok_or(ENOENT)?;
                    if parts.peek().is_some()
                        && tail
                            .clone()
                            .all(|p| !matches!(p, b"." | b"..") && p.len() <= 255)
                    {
                        let mut relative = tail.next().ok_or(ENOENT)?.to_vec();
                        for component in tail {
                            relative.push(b'/');
                            relative.extend_from_slice(component);
                        }
                        let entry = crate::host::mount::Entry {
                            mount: root.mount.clone(),
                            path: relative,
                        };
                        if let Ok(info) = entry.metadata()
                            && info.link.is_none()
                        {
                            if trailing_slash && info.mode & TYPE_MASK != DIRECTORY {
                                return Err(ENOTDIR);
                            }
                            path.push(b'/');
                            path.extend_from_slice(&entry.path);
                            let node = temporary.mounted_node(entry.clone(), info, None)?;
                            return Ok(GuestPath::Temporary(TempPath {
                                binding,
                                host: Some(entry),
                                path,
                                mount: b"",
                                trailing_slash,
                                node: Some(node),
                                image_parent: None,
                            }));
                        }
                    }
                    continue;
                }
                current = if host.is_some() {
                    None
                } else {
                    match (current, part) {
                        (Some((mount, Some(parent))), part) if !matches!(part, b"." | b"..") => {
                            Some((mount, temporary.child(parent, part)))
                        }
                        _ => temporary.at(&path).or_else(|| {
                            temporary
                                .image_child(&path, entered || matches!(part, b"." | b".."))
                                .map(|node| (b"".as_slice(), Some(node)))
                        }),
                    }
                };
                let mut mounted = None;
                let (mode, owner, link, is_missing) = if let Some(host) = &host {
                    match host.metadata() {
                        Ok(info) => {
                            mounted = Some(temporary.mounted_node(host.clone(), info, None)?);
                            let node = mounted.as_ref().ok_or(ENOENT)?;
                            let metadata = node.metadata();
                            (metadata.mode, metadata.owner, node.link(), false)
                        }
                        Err(ENOENT) if final_part && create => (0, (0, 0), None, true),
                        Err(e) => return Err(e),
                    }
                } else if let Some((_, node)) = current {
                    match node {
                        Some(node) => {
                            let metadata = node.metadata();
                            (metadata.mode, metadata.owner, node.link(), false)
                        }
                        None => (0, (0, 0), None, true),
                    }
                } else {
                    let key = if path.is_empty() { b"." } else { &path[..] };
                    if let Some(name) = key.strip_prefix(b"dev/pts/")
                        && name != b"ptmx"
                    {
                        let slot = std::str::from_utf8(name)
                            .ok()
                            .and_then(|s| s.parse::<u32>().ok())
                            .ok_or(ENOENT)?;
                        if slot.to_string().as_bytes() != name {
                            return Err(ENOENT);
                        }
                        let pair = self.jobs.borrow().ptys.get(slot).ok_or(ENOENT)?;
                        if directory_required {
                            return Err(ENOTDIR);
                        }
                        // The static device node supplies the common character
                        // device type. Metadata and data use the live slave.
                        let id = *self.paths.get(b"dev/pts/ptmx".as_slice()).ok_or(ENOENT)?;
                        return Ok(GuestPath::Image(ImagePath {
                            binding,
                            changed_directory: None,
                            node: &self.nodes[id],
                            id,
                            path,
                            slave: Some((slot, pair.uid)),
                        }));
                    }
                    let Some(&id) = self.paths.get(key).filter(|_| !temporary.covered(key)) else {
                        if !create || !final_part {
                            return Err(ENOENT);
                        }
                        // The guest kernel owns these namespaces. A missing
                        // virtual file must not become a regular image file.
                        if matches!(
                            path.split(|&b| b == b'/').next(),
                            Some(b"proc" | b"sys" | b"dev")
                        ) {
                            return Err(EROFS);
                        }
                        let parent = if parent_len == 0 {
                            b"."
                        } else {
                            &path[..parent_len]
                        };
                        let id = *self.paths.get(parent).ok_or(ENOENT)?;
                        let node = &self.nodes[id];
                        return Ok(GuestPath::Temporary(TempPath {
                            binding,
                            host: None,
                            image_parent: Some(node.metadata(id)),
                            mount: b"",
                            path,
                            trailing_slash,
                            node: None,
                        }));
                    };
                    let node = &self.nodes[id];
                    if let Some(directory) = temporary.image_dir(&path) {
                        let meta = directory.metadata();
                        (meta.mode, meta.owner, None, false)
                    } else {
                        (node.mode, node.owner, node.link(), false)
                    }
                };
                let follow = !final_part
                    || final_link == FinalLink::Follow
                    || (trailing_slash && final_link == FinalLink::FollowWithSlash);
                if let Some(target) = link
                    && follow
                {
                    let mut next = Vec::new();
                    if target.starts_with(b"/") {
                        if !identity.permits(root.mode, root.owner, EXECUTE) {
                            return Err(EACCES);
                        }
                        binding = Binding::default();
                        path.clear();
                    } else {
                        // Continue at the link's parent, whose search
                        // permission has already been checked.
                        path.truncate(parent_len);
                    }
                    next.extend_from_slice(target);
                    for part in parts {
                        next.push(b'/');
                        next.extend_from_slice(part);
                    }
                    if trailing_slash {
                        next.push(b'/');
                    }
                    // Each guest-supplied string is already bounded. Prefixes
                    // from a cwd, dirfd or followed link can exceed PATH_MAX.
                    break next;
                }
                if is_missing && !final_part {
                    return Err(ENOENT);
                }
                if directory_required && !is_missing && mode & TYPE_MASK != DIRECTORY {
                    return Err(ENOTDIR);
                }
                if let Some(next) = parts.next() {
                    if !identity.permits(mode, owner, EXECUTE) {
                        return Err(EACCES);
                    }
                    part = next;
                    continue;
                }
                if host.is_some() {
                    return Ok(GuestPath::Temporary(TempPath {
                        binding,
                        host,
                        path,
                        mount: b"",
                        trailing_slash,
                        node: mounted,
                        image_parent: None,
                    }));
                }
                if let Some((mount, node)) = current {
                    return Ok(GuestPath::Temporary(TempPath {
                        binding,
                        host: None,
                        image_parent: None,
                        mount,
                        path,
                        trailing_slash,
                        node: node.cloned(),
                    }));
                }
                let changed_directory = temporary.image_dir(&path).cloned();
                if path.is_empty() {
                    path.push(b'.');
                }
                let id = self.paths[&path];
                return Ok(GuestPath::Image(ImagePath {
                    binding,
                    changed_directory,
                    slave: None,
                    node: &self.nodes[id],
                    path,
                    id,
                }));
            };
            name = Cow::Owned(next_name);
        }
        Err(ELOOP)
    }

    pub(super) fn file_data(&self, name: &[u8]) -> Result<FileData<'_>, ImageFileError> {
        const ENOENT: i32 = 2;
        match self.resolve(name, true, FileIdentity::ROOT) {
            Ok(GuestPath::Image(image)) if image.node.mode & TYPE_MASK == REGULAR => {
                image.data(self).map_err(ImageFileError::Internal)
            }
            Ok(GuestPath::Image(_) | GuestPath::Temporary(_)) => Err(ImageFileError::NotRegular),
            Err(ENOENT) => Err(ImageFileError::Missing),
            Err(errno) => Err(ImageFileError::Lookup(std::io::Error::from_raw_os_error(
                errno,
            ))),
        }
    }

    fn node_data<'a>(&'a self, node: &'a Node) -> Result<FileData<'a>, DiagnosticError> {
        match &node.payload {
            Payload::Bundled(bytes) => Ok(FileData::Bytes(bytes)),
            Payload::Device(device) => Ok(FileData::Device(*device)),
            Payload::ImageFile { offset, size } => Ok(FileData::File {
                source: self
                    .image
                    .as_ref()
                    .or_invariant("Missing image file data")?,
                offset: *offset,
                len: *size,
            }),
            #[cfg(test)]
            Payload::File { bytes, size } => {
                ensure!(
                    bytes.len() as u64 == *size,
                    "Guest file contains an unimplemented sparse extent"
                );
                Ok(FileData::Bytes(bytes))
            }
            #[cfg(test)]
            Payload::Special(device) => {
                bail!("Guest device {device:#x} has no regular file contents")
            }
            _ => bail!("Expected a guest rootfs regular file"),
        }
    }

    #[cfg(test)]
    pub(crate) fn file(&self, name: &[u8]) -> KernelResult<&[u8]> {
        match self.file_data(name) {
            Ok(FileData::Bytes(bytes)) => Ok(bytes),
            Ok(_) => bail!("Expected an in-memory initramfs fixture"),
            Err(error) => bail!("Reading initramfs fixture: {error}"),
        }
    }

    pub(super) fn executable(
        &self,
        name: &[u8],
        identity: FileIdentity<'_>,
    ) -> Result<Executable<'_>, i32> {
        const ENOENT: i32 = 2;
        const EACCES: i32 = 13;
        // Materialize the same lazy inode a normal open would see. Its
        // bytes can still be read directly from the immutable image.
        let resolved = self.resolve_for_open(name, true, identity, false)?;
        let binding = resolved.binding().clone();
        let (mut path, source, readable) = match resolved {
            GuestPath::Temporary(path) => {
                let node = path.node.ok_or(ENOENT)?;
                if !node.is_file() || !node.allows(identity, EXECUTE) {
                    return Err(EACCES);
                }
                if node.has_writers() {
                    return Err(26); // ETXTBSY
                }
                node.open_mounted(true, false, false)?;
                let readable = node.allows(identity, READ);
                (path.path, FileSource::Temporary(node), readable)
            }
            GuestPath::Image(image) => {
                let node = image.node;
                if node.mode & TYPE_MASK != REGULAR
                    || !identity.permits(node.mode, node.owner, EXECUTE)
                {
                    return Err(EACCES);
                }
                let data = image.data(self).map_err(|_| EACCES)?;
                let readable = identity.permits(node.mode, node.owner, READ);
                (image.path, FileSource::Image(data), readable)
            }
        };
        path.insert(0, b'/');
        Ok(Executable {
            path: binding.visible(Cow::Owned(path)).into_owned(),
            binding,
            source,
            readable,
        })
    }

    pub(super) fn working_directory(
        &self,
        name: &[u8],
        identity: FileIdentity<'_>,
    ) -> Result<WorkingDirectory, i32> {
        self.working_directory_at(name, identity, None)
    }

    pub(super) fn working_directory_at(
        &self,
        name: &[u8],
        identity: FileIdentity<'_>,
        start: Option<LookupStart>,
    ) -> Result<WorkingDirectory, i32> {
        const ENOENT: i32 = 2;
        const ENOTDIR: i32 = 20;
        let ImagePath {
            node,
            mut path,
            binding,
            ..
        } = match self.resolve_for_open_at(name, true, identity, false, start)? {
            GuestPath::Temporary(path) => {
                let node = path.node.ok_or(ENOENT)?;
                if !node.is_directory() {
                    return Err(ENOTDIR);
                }
                if !node.allows(identity, EXECUTE) {
                    return Err(13);
                }
                return Ok(WorkingDirectory::Temporary(node, path.binding));
            }
            GuestPath::Image(image) => image,
        };
        if node.mode & TYPE_MASK != DIRECTORY {
            return Err(ENOTDIR);
        }
        if !identity.permits(node.mode, node.owner, EXECUTE) {
            return Err(13);
        }
        if path == b"." {
            return Ok(WorkingDirectory::default());
        }
        path.insert(0, b'/');
        Ok(WorkingDirectory::Image(path, binding))
    }

    fn parent_inode(&self, parent: &[u8]) -> Result<u64, DirectoryReadError> {
        self.paths
            .get(parent)
            .map(|&id| id as u64 + 1)
            .ok_or_else(|| {
                DirectoryReadError::MissingParent(String::from_utf8_lossy(parent).into_owned())
            })
    }

    pub(super) fn directory(
        &self,
        ImagePath {
            path,
            id,
            changed_directory,
            ..
        }: ImagePath<'_>,
    ) -> Result<(Vec<u8>, Vec<DirectoryEntry<'_>>), DirectoryReadError> {
        let parent = path
            .iter()
            .rposition(|&byte| byte == b'/')
            .map_or(b".".as_slice(), |index| &path[..index]);
        let directory_kind = u64::from(DIRECTORY >> 12);
        let mut entries = vec![
            DirectoryEntry {
                name: Cow::Borrowed(b"."),
                inode: id as u64 + 1,
                kind: directory_kind,
            },
            DirectoryEntry {
                name: Cow::Borrowed(b".."),
                inode: self.parent_inode(parent)?,
                kind: directory_kind,
            },
        ];
        let mut absolute = vec![b'/'];
        if path != b"." {
            absolute.extend_from_slice(&path);
        }
        let mut prefix = path;
        if prefix == b"." {
            prefix.clear();
        } else {
            prefix.push(b'/');
        }
        let mount = match prefix.as_slice() {
            b"" => Some((b"tmp".as_slice(), b"tmp".as_slice())),
            b"dev/" => Some((b"shm".as_slice(), b"dev/shm".as_slice())),
            _ => None,
        };
        if prefix == b"dev/pts/" {
            entries.extend(
                self.jobs
                    .borrow()
                    .ptys
                    .entries()
                    .map(|pair| DirectoryEntry {
                        name: Cow::Owned(pair.id.to_string().into_bytes()),
                        inode: super::pty::metadata(pair.id, pair.uid).inode,
                        kind: 2, // DT_CHR
                    }),
            );
        }
        let temporary = self.temporary.borrow();
        for (full, &id) in self.paths.range(prefix.clone()..) {
            let Some(name) = full.strip_prefix(prefix.as_slice()) else {
                break;
            };
            if (prefix == b"dev/pts/" && name != b"ptmx")
                || name == b"."
                || name.contains(&b'/')
                || mount.is_some_and(|(mount, _)| name == mount)
                || temporary.covered(full)
            {
                continue;
            }
            entries.push(DirectoryEntry {
                name: Cow::Borrowed(name),
                inode: id as u64 + 1,
                kind: u64::from(self.nodes[id].mode >> 12),
            });
        }
        if let Some((name, path)) = mount {
            let temporary = self.temporary.borrow();
            let root = temporary
                .at(path)
                .and_then(|(_, node)| node)
                .ok_or(DirectoryReadError::MissingMount)?;
            entries.push(DirectoryEntry {
                name: Cow::Borrowed(name),
                inode: root.metadata().inode,
                kind: directory_kind,
            });
        }
        if let Some(node) = &changed_directory {
            entries.extend(self.temporary.borrow().children(node));
        }
        if mount.is_some() || changed_directory.is_some() {
            entries[2..].sort_unstable_by(|left, right| left.name.cmp(&right.name));
        }
        self.append_mounts(&absolute[1..], &mut entries);
        Ok((absolute, entries))
    }

    pub(super) fn temporary_directory(
        &self,
        path: &TempPath,
    ) -> Result<Vec<DirectoryEntry<'_>>, DirectoryReadError> {
        if let Some(host) = &path.host {
            return self
                .host_directory(path, host)
                .map_err(DirectoryReadError::Guest);
        }
        if let Some(image) = self.lower_directory(path) {
            return self.directory(image).map(|(_, entries)| entries);
        }
        let root_inode = self.parent_inode(path.mount_parent())?;
        let mut entries = self
            .temporary
            .borrow()
            .directory(path, root_inode)
            .map_err(DirectoryReadError::Guest)?;
        self.append_mounts(&path.path, &mut entries);
        Ok(entries)
    }

    #[cfg(test)]
    pub(crate) fn file_metadata(&self, name: &[u8], follow: bool) -> anyhow::Result<FileMetadata> {
        let path = self
            .resolve(name, follow, FileIdentity::ROOT)
            .map_err(std::io::Error::from_raw_os_error)?;
        match path {
            GuestPath::Image(image) => Ok(image.metadata()),
            GuestPath::Temporary(path) => {
                Ok(path.node.or_invariant("Missing guest file")?.metadata())
            }
        }
    }

    #[cfg(test)]
    fn handle(&self, file: u64) -> KernelResult<usize> {
        ensure!(file == self.file_slot, "Unexpected guest file handle");
        self.open
            .or_invariant("File handle is closed")
            .map_err(KernelError::Diagnostic)
    }

    #[cfg(test)]
    fn clean(&mut self, name: &[u8], mode: u16) {
        if let Some(&id) = self.paths.get(name) {
            if (self.nodes[id].mode ^ mode) & TYPE_MASK != 0 {
                self.paths.remove(name);
            }
        }
    }

    #[cfg(test)]
    fn link(&mut self, memory: &[u8], symbols: &Symbols) -> KernelResult<u64> {
        if read_u64(memory, symbols.address("nlink")?)? < 2 {
            return Ok(0);
        }
        let key = (
            read_u64(memory, symbols.address("major")?)?,
            read_u64(memory, symbols.address("minor")?)?,
            read_u64(memory, symbols.address("ino")?)?,
            read_u16(memory, symbols.address("mode")?)? as u16 & TYPE_MASK,
        );
        let name = path(memory, read_u64(memory, symbols.address("collected")?)?)?;
        if let Some(old) = self.hardlinks.get(&key) {
            let id = self.id(old)?;
            self.clean(name, 0);
            self.paths.insert(name.to_vec(), id);
            Ok(1)
        } else {
            self.hardlinks.insert(key, name.to_vec());
            Ok(0)
        }
    }

    #[cfg(test)]
    fn file_payload(&mut self, id: usize) -> KernelResult<(&mut Vec<u8>, &mut u64)> {
        let Payload::File { bytes, size } = &mut self.nodes[id].payload else {
            bail!("Guest handle is not a regular file")
        };
        Ok((bytes, size))
    }

    #[cfg(test)]
    fn call(
        &mut self,
        memory: &mut [u8],
        symbols: &Symbols,
        function: &str,
        args: &[u64],
    ) -> KernelResult<u64> {
        match (function, args) {
            ("clean_path", &[name, mode]) => self.clean(path(memory, name)?, mode as u16),
            ("free_hash", []) => self.hardlinks.clear(),
            ("maybe_link", []) => return self.link(memory, symbols),
            ("filp_open", &[name, flags, mode]) => {
                ensure!(
                    self.open.is_none(),
                    "The initramfs extractor already has an open file"
                );
                let name = path(memory, name)?;
                let id = if let Some(&id) = self.paths.get(name) {
                    id
                } else {
                    self.insert(
                        name,
                        REGULAR | mode as u16,
                        Payload::File {
                            bytes: Vec::new(),
                            size: 0,
                        },
                    )
                };
                if flags & TRUNCATE != 0 {
                    let (file, size) = self.file_payload(id)?;
                    file.clear();
                    *size = 0;
                }
                self.open = Some(id);
                return Ok(self.file_slot);
            }
            ("fput", &[file]) => {
                self.handle(file)?;
                self.open = None;
            }
            ("vfs_truncate", &[path_slot, size]) => {
                let file = path_slot
                    .checked_sub(translated::FILE_FIELD_10 as u64)
                    .or_invariant("Bad file path pointer")?;
                let id = self.handle(file)?;
                let (bytes, length) = self.file_payload(id)?;
                if size < *length {
                    bytes.truncate(usize::try_from(size).unwrap_or(usize::MAX));
                }
                *length = size;
            }
            ("kernel_write", &[file, source, length, position]) => {
                let id = self.handle(file)?;
                let bytes = slice(memory, source, length)?;
                let Ok(offset) = usize::try_from(read_u64(memory, position)?) else {
                    return Ok(-27i64 as u64); // EFBIG
                };
                let end = offset
                    .checked_add(bytes.len())
                    .or_invariant("Guest file offset overflow")?;
                let (file, size) = self.file_payload(id)?;
                if end > file.len() {
                    if file.try_reserve(end - file.len()).is_err() {
                        return Ok(-12i64 as u64);
                    }
                    file.resize(end, 0);
                }
                file[offset..end].copy_from_slice(bytes);
                *size = (*size).max(end as u64);
                write_u64(memory, position, end as u64)?;
                return Ok(length);
            }
            ("vfs_fchown", &[file, uid, gid]) => {
                let id = self.handle(file)?;
                self.nodes[id].owner = (uid as u32, gid as u32);
            }
            ("vfs_fchmod", &[file, mode]) => {
                let id = self.handle(file)?;
                self.nodes[id].mode =
                    (self.nodes[id].mode & TYPE_MASK) | (mode as u16 & !TYPE_MASK);
            }
            ("init_mkdir", &[name, mode]) => {
                let name = path(memory, name)?;
                if !self.paths.contains_key(name) {
                    self.insert(name, DIRECTORY | mode as u16, Payload::Directory);
                }
            }
            ("init_mknod", &[name, mode, device]) => {
                self.insert(
                    path(memory, name)?,
                    mode as u16,
                    Payload::Special(device as u32),
                );
            }
            ("init_symlink", &[target, name]) => {
                self.insert(
                    path(memory, name)?,
                    SYMLINK | 0o777,
                    Payload::Symlink(read_c_string(memory, target)?.to_vec()),
                );
            }
            ("init_chown", &[name, uid, gid, _flags]) => {
                let id = self.id(path(memory, name)?)?;
                self.nodes[id].owner = (uid as u32, gid as u32);
            }
            ("init_chmod", &[name, mode]) => {
                let id = self.id(path(memory, name)?)?;
                self.nodes[id].mode =
                    (self.nodes[id].mode & TYPE_MASK) | (mode as u16 & !TYPE_MASK);
            }
            ("hex2bin", &[destination, source, length]) => {
                let length = usize::try_from(length)
                    .ok()
                    .or_invariant("Hexadecimal input size overflow")?;
                let source_len = length
                    .checked_mul(2)
                    .or_invariant("Hexadecimal source size overflow")?;
                let encoded = slice(memory, source, source_len as u64)?;
                let mut header = [0; translated::PARSE_HEADER_FRAME_BYTES];
                let decoded = header
                    .get_mut(..length)
                    .or_invariant("Hexadecimal input exceeds the CPIO header size")?;
                for (byte, pair) in decoded.iter_mut().zip(encoded.chunks_exact(2)) {
                    let (Some(a), Some(b)) = (hex_value(pair[0]), hex_value(pair[1])) else {
                        return Ok((-22i32) as u32 as u64);
                    };
                    *byte = a << 4 | b;
                }
                super::destination(memory, destination, length)?.copy_from_slice(decoded);
            }
            ("_printk", &[format, ..]) => {
                eprintln!(
                    "Initramfs printk format: {}",
                    String::from_utf8_lossy(read_c_string(memory, format)?)
                );
            }
            _ => bail!(
                "Unsupported initramfs platform call {function} with {} arguments",
                args.len()
            ),
        }
        Ok(0)
    }
}

#[cfg(test)]
fn reserve(workspace: &mut Range<usize>, size: usize, alignment: usize) -> anyhow::Result<u64> {
    let start = workspace
        .start
        .checked_next_multiple_of(alignment)
        .context("Guest layout overflow")?;
    let end = start
        .checked_add(size)
        .context("Guest allocation overflow")?;
    ensure!(
        end <= workspace.end,
        "Linux initramfs parser exhausted its boot workspace"
    );
    workspace.start = end;
    Ok(start as u64)
}

#[cfg(test)]
fn unpack(input: impl Read, chunk_size: usize) -> anyhow::Result<Rootfs> {
    let mut memory = vec![0; PARSER_WORKSPACE];
    unpack_in(input, chunk_size, &mut memory, 8..PARSER_WORKSPACE)
}

#[cfg(test)]
fn unpack_in(
    mut input: impl Read,
    chunk_size: usize,
    memory: &mut [u8],
    mut workspace: Range<usize>,
) -> anyhow::Result<Rootfs> {
    memory
        .get_mut(workspace.clone())
        .context("Initramfs parser workspace lies outside guest RAM")?
        .fill(0);
    let mut symbols = BTreeMap::new();
    for &(name, size, value) in translated::INITRAMFS_SCALARS {
        let address = reserve(&mut workspace, size, size)?;
        memory[address as usize..address as usize + size]
            .copy_from_slice(&value.to_le_bytes()[..size]);
        symbols.insert(name, address);
    }
    for &(name, bytes) in translated::INITRAMFS_LITERALS {
        let address = reserve(&mut workspace, bytes.len(), 1)?;
        memory[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
        symbols.insert(name, address);
    }
    let actions = reserve(&mut workspace, translated::ACTIONS * 8, 8)?;
    for slot in 0..translated::ACTIONS {
        write_u64(memory, actions + slot as u64 * 8, slot as u64 + 1)?;
    }
    symbols.insert("actions", actions);
    symbols.insert(
        "parse_header.frame",
        reserve(&mut workspace, translated::PARSE_HEADER_FRAME_BYTES, 4)?,
    );
    let symbols = Symbols(symbols);
    let aligned_name = ((PATH_MAX + 1) & !3) + 2;
    for (name, size) in [
        ("header_buf", 110),
        ("name_buf", aligned_name),
        ("symlink_buf", PATH_MAX + aligned_name + 1),
    ] {
        let buffer = reserve(&mut workspace, size, 8)?;
        write_u64(memory, symbols.address(name)?, buffer)?;
    }
    let file_slot = reserve(&mut workspace, translated::FILE_SIZE, 8)?;
    let mut rootfs = Rootfs {
        file_slot,
        ..Rootfs::default()
    };
    let chunk = reserve(&mut workspace, chunk_size, 8)?;
    let chunk_range = chunk as usize..workspace.start;
    loop {
        let length = input.read(&mut memory[chunk_range.clone()])?;
        if length == 0 {
            break;
        }
        ensure!(
            translated::flush_buffer(memory, &symbols, &mut rootfs, chunk, length as u64)?
                == length as u64,
            "The converted initramfs parser stopped before accepting the chunk"
        );
        let message = read_u64(&memory, symbols.address("message")?)?;
        if message != 0 {
            bail!(
                "Initramfs parser: {}",
                String::from_utf8_lossy(read_c_string(&memory, message)?)
            );
        }
    }
    ensure!(
        read_u32(&memory, symbols.address("state")?)? == translated::ACTIONS as u64 - 1,
        "Truncated CPIO archive at end of initramfs"
    );
    ensure!(rootfs.open.is_none(), "Initramfs left a file open");
    rootfs.hardlinks.clear();
    rootfs.count_links();
    Ok(rootfs)
}

#[cfg(test)]
fn newc_member(output: &mut Vec<u8>, name: &[u8], data: &[u8], ino: u32, mode: u16, links: u32) {
    output.extend_from_slice(b"070702");
    for word in [
        ino,
        u32::from(mode),
        0,
        0,
        links,
        0,
        data.len() as u32,
        0,
        0,
        0,
        0,
        name.len() as u32 + 1,
        data.iter().map(|&byte| u32::from(byte)).sum(),
    ] {
        output.extend_from_slice(format!("{word:08x}").as_bytes());
    }
    output.extend_from_slice(name);
    output.push(0);
    output.resize(output.len().next_multiple_of(4), 0);
    output.extend_from_slice(data);
    output.resize(output.len().next_multiple_of(4), 0);
}

#[test]
fn directory_reads_distinguish_a_missing_guest_entry_from_a_broken_root() -> anyhow::Result<()> {
    let mut rootfs = Rootfs::default();
    let (_, Some(tmp)) = rootfs.temporary.get_mut().at(b"tmp").unwrap() else {
        panic!("missing temporary root");
    };
    let tmp = tmp.clone();
    let mut path = rootfs.temporary.get_mut().directory_path(&tmp).unwrap();
    assert!(matches!(
        rootfs.temporary_directory(&path),
        Err(DirectoryReadError::MissingParent(parent)) if parent == "."
    ));
    let root = rootfs.insert(b".", DIRECTORY | 0o755, Payload::Directory);
    path.node = None;
    assert!(matches!(
        rootfs.temporary_directory(&path),
        Err(DirectoryReadError::Guest(2))
    ));
    path.node = Some(tmp);
    let entries = rootfs.temporary_directory(&path)?;
    assert_eq!(entries[1].name.as_ref(), b"..");
    assert_eq!(entries[1].inode, root as u64 + 1);
    Ok(())
}

#[test]
fn resolver_creates_missing_etc_but_preserves_invalid_entries() -> anyhow::Result<()> {
    let mut rootfs = Rootfs::default();
    rootfs.insert(b".", DIRECTORY | 0o755, Payload::Directory);
    rootfs.install_resolver()?;
    assert!(rootfs.paths.contains_key(b"etc/resolv.conf".as_slice()));

    let mut rootfs = Rootfs::default();
    rootfs.insert(b".", DIRECTORY | 0o755, Payload::Directory);
    let id = rootfs.insert(b"etc", SYMLINK | 0o777, Payload::Symlink(b"etc".to_vec()));
    assert!(matches!(
        rootfs.install_resolver(),
        Err(ResolverError::Lookup(40))
    ));
    assert_eq!(rootfs.id(b"etc")?, id);
    assert!(!rootfs.paths.contains_key(b"etc/resolv.conf".as_slice()));
    rootfs.nodes[id].mode = REGULAR | 0o644;
    rootfs.nodes[id].payload = Payload::Bundled(b"contents");
    assert!(matches!(
        rootfs.install_resolver(),
        Err(ResolverError::NotImageDirectory)
    ));
    assert_eq!(rootfs.id(b"etc")?, id);
    assert!(!rootfs.paths.contains_key(b"etc/resolv.conf".as_slice()));
    rootfs.nodes[id].mode = DIRECTORY | 0o755;
    rootfs.nodes[id].payload = Payload::Directory;
    rootfs.install_resolver()?;
    assert!(rootfs.paths.contains_key(b"etc/resolv.conf".as_slice()));
    Ok(())
}

#[test]
fn image_accounts_distinguish_absent_tables_from_failed_lookups() -> anyhow::Result<()> {
    use super::credentials::{ImageUserError, TaskCredentials};
    let mut rootfs = Rootfs::default();
    rootfs.insert(b".", DIRECTORY | 0o755, Payload::Directory);
    rootfs.insert(b"etc", DIRECTORY | 0o755, Payload::Directory);
    let (numeric, home) = TaskCredentials::for_image(&rootfs, "42:101")?;
    assert_eq!(numeric.effective(), (42, 101));
    assert_eq!(home, "/");
    assert!(matches!(
        TaskCredentials::for_image(&rootfs, "alice"),
        Err(ImageUserError::MissingUser(name)) if name == "alice"
    ));
    let id = rootfs.insert(b"etc/passwd", DIRECTORY | 0o755, Payload::Directory);
    assert!(matches!(
        TaskCredentials::for_image(&rootfs, ""),
        Err(ImageUserError::NotRegular("/etc/passwd"))
    ));
    rootfs.nodes[id].mode = 0o120777;
    rootfs.nodes[id].payload = Payload::Symlink(b"passwd".to_vec());
    assert!(matches!(
        TaskCredentials::for_image(&rootfs, "42"),
        Err(ImageUserError::Read("/etc/passwd", error)) if error.raw_os_error() == Some(40)
    ));
    rootfs.nodes[id].mode = REGULAR | 0o644;
    rootfs.nodes[id].payload = Payload::ImageFile { offset: 0, size: 1 };
    assert!(matches!(
        TaskCredentials::for_image(&rootfs, "42"),
        Err(ImageUserError::Internal(_))
    ));
    rootfs.nodes[id].payload = Payload::Bundled(b"alice:x:42:101::/home/alice:/bin/sh\n");
    let (user, home) = TaskCredentials::for_image(&rootfs, "alice")?;
    assert_eq!(user.effective(), (42, 101));
    assert_eq!(home, "/home/alice");
    assert!(matches!(
        TaskCredentials::for_image(&rootfs, "alice:other"),
        Err(ImageUserError::MissingGroup(name)) if name == "other"
    ));
    Ok(())
}

#[test]
fn image_mtimes_survive_preparation_and_link_resolution() -> anyhow::Result<()> {
    use tar::{Builder, EntryType, Header};

    fn header(size: usize, mtime: u64) -> Header {
        let mut header = Header::new_ustar();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mode(0o644);
        header.set_size(size as u64);
        header.set_mtime(mtime);
        header
    }

    let mut layer = Builder::new(Vec::new());
    layer.append_data(&mut header(1, 123), "a", b"x".as_slice())?;
    layer.append_pax_extensions([("mtime", b"1700000000.123456789".as_slice())])?;
    layer.append_data(&mut header(0, 1), "b", std::io::empty())?;
    for (path, kind) in [("hard", EntryType::Link), ("sym", EntryType::Symlink)] {
        let mut link = header(0, 456);
        link.set_entry_type(kind);
        layer.append_link(&mut link, path, "b")?;
    }
    let mut archive = Builder::new(tempfile::tempfile()?);
    let layer = layer.into_inner()?;
    let manifest = br#"[{"Config":"config","Layers":["layer"]}]"#;
    let config = br#"{"os":"linux","architecture":"arm64","config":{"Cmd":["/a"]}}"#;
    for (path, bytes) in [
        ("manifest.json", manifest.as_slice()),
        ("config", config.as_slice()),
        ("layer", layer.as_slice()),
    ] {
        archive.append_data(&mut header(bytes.len(), 999), path, bytes)?;
    }
    let raw = archive.into_inner()?;
    let mut prepared = tempfile::tempfile()?;
    crate::image::prepare(raw.try_clone()?, tempfile::tempfile()?, &mut prepared)?;
    for file in [raw, prepared] {
        let (_, image) = crate::image::load(file, tempfile::tempfile()?, None)?;
        let rootfs = Rootfs::from_image(image);
        let time = |path, follow| rootfs.file_metadata(path, follow).map(|meta| meta.modified);
        assert_eq!(time(b"/", true)?, Timespec::default());
        assert_eq!(time(b"/a", true)?.tv_sec, 123);
        assert_eq!(time(b"/sym", false)?.tv_sec, 456);
        for path in [b"/b".as_slice(), b"/hard", b"/sym"] {
            assert_eq!(
                time(path, true)?,
                Timespec {
                    tv_sec: 1_700_000_000,
                    tv_nsec: 123_456_789,
                }
            );
        }
    }
    Ok(())
}

#[test]
fn converted_parser_copies_regular_files_and_links_across_chunks() -> anyhow::Result<()> {
    let mut data = Vec::new();
    newc_member(&mut data, b"file", b"first line\n", 1, REGULAR | 0o644, 1);
    newc_member(&mut data, b"link1", b"", 2, REGULAR | 0o644, 2);
    newc_member(&mut data, b"link2", b"same inode\n", 2, REGULAR | 0o644, 2);
    newc_member(&mut data, b"symbolic", b"file", 3, SYMLINK | 0o777, 1);
    newc_member(&mut data, b"TRAILER!!!", b"", 0, 0, 1);
    let rootfs = unpack(Cursor::new(&data), 13)?;
    let first = rootfs.id(b"link1")?;
    assert_eq!(first, rootfs.id(b"link2")?);
    assert!(
        matches!(&rootfs.nodes[first].payload, Payload::File { bytes, .. } if bytes == b"same inode\n")
    );
    assert!(
        matches!(&rootfs.nodes[rootfs.id(b"symbolic")?].payload, Payload::Symlink(target) if target == b"file")
    );

    let file_offset = data
        .windows(b"first line\n".len())
        .position(|bytes| bytes == b"first line\n")
        .context("Missing checksum test payload")?;
    data[file_offset] = b'F';
    let result = unpack(Cursor::new(data), 13);
    let error = result
        .err()
        .context("Expected the checksum mismatch to fail extraction")?;
    assert!(error.to_string().contains("bad data checksum"));
    Ok(())
}

pub(crate) struct BootedRootfs {
    pub rootfs: Rootfs,
    pub memory: Vec<u8>,
    pub exec_workspace: Range<usize>,
    pub init_task: u64,
}

pub(crate) fn boot_rootfs(image: ImageRootfs, exec_bytes: usize) -> KernelResult<BootedRootfs> {
    let boot::BootMemory {
        log,
        memory,
        workspace,
        init_task,
    } = boot::boot_with_workspace(exec_bytes)?;
    let mut rootfs = Rootfs::from_image(image);
    rootfs.kernel_log = super::kernel_log::KernelLog::from_boot(log);
    Ok(BootedRootfs {
        rootfs,
        memory,
        exec_workspace: workspace,
        init_task,
    })
}

#[cfg(test)]
pub(crate) fn python_rootfs() -> anyhow::Result<Rootfs> {
    let path = crate::host::environment::test_image()
        .context("Set KAKUJI_TEST_IMAGE to a linux/arm64 Python image tar")?;
    let (_, image) = crate::image::load(File::open(path)?, tempfile::tempfile()?, None)?;
    let mut rootfs = Rootfs::from_image(image);

    // The instruction-level tests compare file slices with the bytes in guest memory.
    let files = rootfs
        .image
        .take()
        .context("Missing Python image file data")?;
    for node in &mut rootfs.nodes {
        if let Payload::ImageFile { offset, size } = node.payload {
            let mut bytes = vec![0; usize::try_from(size)?];
            FileData::File {
                source: &files,
                offset,
                len: size,
            }
            .read_at(0, &mut bytes)?;
            node.payload = Payload::File { bytes, size };
        }
    }
    Ok(rootfs)
}

#[test]
fn translated_script_exec_preserves_interpreter_arguments_and_errors() -> anyhow::Result<()> {
    use super::exec::ExecEntry;
    use super::{ElfLoader, KERNEL_MEMORY, PT_REGS_SP, check_initial_stack};

    let mut rootfs = Rootfs::default();
    rootfs.insert(b".", DIRECTORY | 0o755, Payload::Directory);
    for (name, contents) in [
        (
            b"interpreter".as_slice(),
            crate::artifacts::bytes!("guest-init").as_slice(),
        ),
        (b"middle".as_slice(), b"#!/interpreter  opt\targ \t\n"),
        (b"outer".as_slice(), b"#!\t/middle    -x \n"),
        (b"missing".as_slice(), b"#!/absent\n"),
        (b"cycle".as_slice(), b"#!/cycle\n"),
    ] {
        rootfs.insert(name, REGULAR | 0o755, Payload::Bundled(contents));
    }

    for (path, expected) in [
        (b"/outer".as_slice(), 0),
        (b"/missing", -2),
        (b"/cycle", -40),
    ] {
        let mut memory = vec![0; KERNEL_MEMORY];
        let mut symbols = super::Symbols::default();
        let mut loader = ElfLoader::new(&mut memory, &mut symbols, &rootfs, true)?;
        let result = loader.exec_command(
            &mut memory,
            &mut symbols,
            loader.current_task,
            path,
            &[b"discarded", b"kept"],
            &[b"LANG=C"],
            ExecEntry::Child,
        )?;
        assert_eq!(result as i32, expected);
        if expected == 0 {
            let sp = read_u64(&memory, loader.stack + PT_REGS_SP)?;
            check_initial_stack(
                &loader.user,
                sp,
                &[
                    b"/interpreter",
                    b"opt\targ",
                    b"/middle",
                    b"-x",
                    b"/outer",
                    b"kept",
                ],
                &[b"LANG=C"],
                path,
            )?;
            assert_eq!(loader.program.path, b"/interpreter");
        }
    }
    Ok(())
}

#[test]
fn converted_parser_unpacks_bundled_init() -> anyhow::Result<()> {
    use object::read::elf::ElfFile64;
    use object::{LittleEndian, Object as _};

    let init = crate::artifacts::bytes!("guest-init");
    let mut archive = Vec::new();
    newc_member(&mut archive, b".", b"", 1, DIRECTORY | 0o755, 1);
    newc_member(&mut archive, b"init", init, 2, REGULAR | 0o755, 1);
    newc_member(&mut archive, b"TRAILER!!!", b"", 0, 0, 1);
    let rootfs = unpack(Cursor::new(archive), 617)?;
    let loaded = rootfs.file(b"/init")?;
    assert_eq!(loaded, init);
    assert_eq!(rootfs.file_metadata(b"/init", true)?.mode, REGULAR | 0o755);
    assert_eq!(
        ElfFile64::<LittleEndian>::parse(loaded)?.architecture(),
        object::Architecture::Aarch64
    );
    Ok(())
}
