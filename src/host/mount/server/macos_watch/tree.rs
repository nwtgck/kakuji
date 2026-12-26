//! Pin the watched vnode and its relative ancestors. Directory watches also
//! need their immediate regular files: a directory vnode alone cannot tell
//! us which file was written. Never recurse into a child directory.
use super::*;

type Identity = (u64, u64);
type Children = BTreeMap<Vec<u8>, Child>;

fn identity(st: &fs::Stat) -> Identity {
    (st.st_dev as u64, st.st_ino as u64)
}

struct Pin {
    file: File,
    key: Identity,
    tag: usize,
    directory: bool,
    // One strong reference per unique open descriptor, even if several
    // directory entries and independent guest watches point to this vnode.
    _slot: Rc<()>,
}

struct Child {
    key: Identity,
    directory: bool,
    file: Option<Rc<Pin>>,
}

pub(super) struct Registry {
    pub(super) queue: Queue,
    pub(super) limit: usize,
    slots: Rc<()>,
    next: usize,
    pins: BTreeMap<Identity, Weak<Pin>>,
}

pub(super) struct Mark {
    pub(super) index: u8,
    pub(super) node: u64,
    pub(super) token: u64,
    pub(super) path: Vec<u8>,
    direct: Rc<Pin>,
    ancestors: Vec<Rc<Pin>>,
    children: Children,
}

impl Registry {
    pub(super) fn new(limit: usize) -> io::Result<Self> {
        Ok(Self {
            queue: Queue::new()?,
            slots: Rc::new(()),
            next: 1,
            limit,
            pins: BTreeMap::new(),
        })
    }

    pub(super) fn len(&self) -> usize {
        Rc::strong_count(&self.slots) - 1
    }

    fn pin(&mut self, file: File) -> io::Result<Rc<Pin>> {
        let st = fs::fstat(&file)?;
        let key = identity(&st);
        let kind = st.st_mode as u16 & 0o170000;
        if !matches!(kind, 0o040000 | 0o100000) {
            return Err(Errno::ACCESS.into());
        }
        if let Some(pin) = self.pins.get(&key).and_then(Weak::upgrade) {
            return Ok(pin);
        }
        if self.len() >= self.limit {
            return Err(Errno::NOSPC.into());
        }
        if self.pins.len() >= self.limit {
            self.pins.retain(|_, pin| pin.strong_count() != 0);
        }
        let tag = self.next;
        self.next = tag.checked_add(1).ok_or(Errno::NOSPC)?;
        self.queue.register(&file, tag)?;
        let pin = Rc::new(Pin {
            file,
            key,
            tag,
            directory: kind == 0o040000,
            _slot: self.slots.clone(),
        });
        self.pins.insert(key, Rc::downgrade(&pin));
        Ok(pin)
    }

    fn entry(
        &mut self,
        parent: &File,
        name: &[u8],
        key: Identity,
        kind: u16,
    ) -> io::Result<Rc<Pin>> {
        if let Some(pin) = self.pins.get(&key).and_then(Weak::upgrade) {
            return Ok(pin);
        }
        let mut flags = OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
        match kind {
            0o040000 => flags |= OFlags::DIRECTORY | OFlags::RDONLY,
            0o100000 => {
                // On Darwin, open the file only for event notifications.
                #[cfg(target_os = "macos")]
                {
                    flags |= OFlags::from_bits_retain(nix::libc::O_EVTONLY as _);
                }
                #[cfg(not(target_os = "macos"))]
                {
                    flags |= OFlags::RDONLY;
                }
            }
            _ => return Err(Errno::ACCESS.into()),
        }
        let file = fs::openat(parent, name, flags, Mode::empty())?;
        let pin = self.pin(File::from(file))?;
        if pin.key != key {
            return Err(Errno::STALE.into());
        }
        Ok(pin)
    }

    fn children(
        &mut self,
        parent: &Pin,
        room: usize,
        previous: Option<&mut Children>,
    ) -> io::Result<Children> {
        // Avoid sharing the caller's directory offset or holding a directory
        // cursor between changes.
        let fd = fs::openat(
            &parent.file,
            b".".as_slice(),
            OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::RDONLY,
            Mode::empty(),
        )?;
        let mut names = BTreeMap::new();
        let mut seen = 0;
        for item in Dir::new(fd)? {
            let item = item?;
            let name = item.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            seen += 1;
            if seen > room || name.len() > 255 {
                return Err(Errno::NOSPC.into());
            }
            let stat = match fs::statat(&parent.file, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(Errno::NOENT) => continue,
                Err(error) => return Err(error.into()),
            };
            let kind = stat.st_mode as u16 & 0o170000;
            if matches!(kind, 0o100000 | 0o040000 | 0o120000) {
                names.insert(name.to_vec(), (identity(&stat), kind));
            }
        }
        // Release the previous vnode before pinning its replacement, so
        // an atomic save doesn't require an extra permanent descriptor.
        if let Some(previous) = previous {
            for (name, child) in previous {
                if names.get(name).is_none_or(|(key, _)| *key != child.key) {
                    child.file = None;
                }
            }
        }
        let mut children = Children::new();
        for (name, (key, kind)) in names {
            let file = if kind == 0o100000 {
                match self.entry(&parent.file, &name, key, kind) {
                    Ok(pin) => Some(pin),
                    // Editors often replace a staging file during the scan.
                    // The next directory event picks up its new name.
                    Err(error)
                        if error.kind() == io::ErrorKind::NotFound
                            || error.raw_os_error() == Some(Errno::STALE.raw_os_error()) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            } else {
                None // Never open a symlink or descend into a child directory.
            };
            children.insert(
                name,
                Child {
                    key,
                    directory: kind == 0o040000,
                    file,
                },
            );
        }
        Ok(children)
    }

    pub(super) fn mark(
        &mut self,
        source: &Source,
        index: u8,
        node: u64,
        token: u64,
        path: &[u8],
        room: usize,
    ) -> io::Result<Mark> {
        let mut ancestors = Vec::new();
        let direct = if path.is_empty() {
            self.pin(source.root.try_clone()?)?
        } else {
            let (parent, name) = source.walk_parent(path, |dir| {
                ancestors.push(self.pin(dir.try_clone()?)?);
                Ok(())
            })?;
            let stat = fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
            self.entry(
                &parent,
                name,
                identity(&stat),
                stat.st_mode as u16 & 0o170000,
            )?
        };
        let expected = (1 << 62) | (u64::from(index) << 56) | (direct.key.1 & INODE_MASK);
        if node != expected {
            return Err(Errno::STALE.into());
        }
        let room = room.checked_sub(ancestors.len() + 1).ok_or(Errno::NOSPC)?;
        let children = if direct.directory {
            self.children(&direct, room, None)?
        } else {
            Children::new()
        };
        let mark = Mark {
            index,
            node,
            token,
            path: path.to_vec(),
            direct,
            ancestors,
            children,
        };
        mark.check_path(source)?;
        Ok(mark)
    }
}

impl Mark {
    pub(super) fn same_inode(&self, other: &Self) -> bool {
        self.direct.key == other.direct.key
    }

    pub(super) fn cost(&self) -> usize {
        1 + self.ancestors.len() + self.children.len()
    }

    pub(super) fn tags(&self) -> impl Iterator<Item = (usize, bool)> + '_ {
        std::iter::once((self.direct.tag, false))
            .chain(self.ancestors.iter().map(|p| (p.tag, true)))
            .chain(
                self.children
                    .values()
                    .filter_map(|c| c.file.as_ref().map(|p| (p.tag, false))),
            )
    }

    pub(super) fn record(&self, flags: u32, name: &[u8]) -> [u8; RECORD] {
        let mut record = [0; RECORD];
        record[..8].copy_from_slice(&self.node.to_le_bytes());
        record[8..16].copy_from_slice(&self.token.to_le_bytes());
        record[16..20].copy_from_slice(&flags.to_le_bytes());
        // There is no rename cookie in EVFILT_VNODE. Never invent a pair.
        record[24..24 + name.len()].copy_from_slice(name);
        record
    }

    fn check_path(&self, source: &Source) -> io::Result<()> {
        if self.path.is_empty() {
            return Ok(()); // The explicit share root is itself a pinned FD.
        }
        let (parent, name) = source.parent(&self.path)?;
        let current = fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if identity(&current) != self.direct.key {
            return Err(Errno::STALE.into());
        }
        Ok(())
    }

    pub(super) fn terminal(&self, changes: &Changes) -> u32 {
        // An ancestor could have left the share and returned before we read
        // the queue. A final successful path lookup cannot prove otherwise.
        if self
            .ancestors
            .iter()
            .any(|a| changes.get(&a.tag).is_some_and(|f| f & LOST != 0))
        {
            return IGNORED;
        }
        let flags = changes.get(&self.direct.tag).copied().unwrap_or(0);
        if flags & IGNORED != 0 {
            IGNORED
        } else if flags & DELETE_SELF != 0
            || (flags & ATTRIB != 0
                && fs::fstat(&self.direct.file).is_ok_and(|st| st.st_nlink == 0))
        {
            DELETE_SELF
        } else if !self.path.is_empty() && flags & MOVE_SELF != 0 {
            MOVE_SELF
        } else {
            0
        }
    }

    pub(super) fn refresh(
        &mut self,
        changes: &Changes,
        registry: &mut Registry,
        source: &Source,
        room: usize,
        mut emit: impl FnMut(&Self, u32, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.terminal(changes) != 0 {
            return Err(Errno::STALE.into());
        }
        self.check_path(source)?;
        let direct = changes.get(&self.direct.tag).copied().unwrap_or(0);
        if direct & ATTRIB != 0 {
            emit(self, ATTRIB, b"")?;
        }
        if !self.direct.directory {
            if direct & MODIFY != 0 {
                emit(self, MODIFY, b"")?;
            }
            return Ok(());
        }

        if direct & MODIFY != 0 {
            let next = registry.children(
                &self.direct,
                room - 1 - self.ancestors.len(),
                Some(&mut self.children),
            )?;
            for (name, child) in &self.children {
                if !next.contains_key(name) {
                    emit(
                        self,
                        DELETE | if child.directory { IS_DIR } else { 0 },
                        name,
                    )?;
                }
            }
            for (name, child) in &next {
                let mask = match self.children.get(name) {
                    Some(old) if old.key == child.key => continue,
                    Some(_) => MOVED_TO,
                    None => CREATE_NAME,
                };
                emit(self, mask | if child.directory { IS_DIR } else { 0 }, name)?;
            }
            self.children = next;
        }
        for (name, child) in &self.children {
            let Some(flags) = child.file.as_ref().and_then(|p| changes.get(&p.tag)) else {
                continue;
            };
            // A vnode watch can outlive its name. Verify the current binding
            // before reporting a change in a child through the directory.
            if flags & LOST != 0
                || !fs::statat(
                    &self.direct.file,
                    name.as_slice(),
                    AtFlags::SYMLINK_NOFOLLOW,
                )
                .is_ok_and(|st| identity(&st) == child.key)
            {
                continue;
            }
            for mask in [MODIFY, ATTRIB] {
                if flags & mask != 0 {
                    emit(self, mask, name)?;
                }
            }
        }
        self.check_path(source)
    }
}
