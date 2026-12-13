use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::{Rc, Weak};

use super::credentials::FileIdentity;
use super::sysv_ipc::{Charge, IPC_CREATE, Permissions, SLOT_MASK, Storage, allocate_id, now};

// AArch64 System V IPC. The namespace belongs to a guest, never to the host.
pub(super) const MAX_QUEUES: usize = 4096;
pub(super) const MAX_MESSAGE: usize = 8192;
pub(super) const DEFAULT_BYTES: usize = 16384;
const MAX_QUEUE_BYTES: usize = 1024 * 1024;
const MSG_NOERROR: u32 = 0o10000;
pub(super) const MSG_EXCEPT: u32 = 0o20000;
pub(super) const MSG_COPY: u32 = 0o40000;
pub(super) const DS_SIZE: usize = 120;

#[derive(Default)]
pub(super) struct Queues {
    next: u32,
    slots: BTreeMap<i32, Queue>,
}

pub(super) struct Message {
    kind: i64,
    // Keep the guest's 8-byte mtype followed by the payload, even while blocked.
    bytes: Box<[u8]>,
    _storage: Charge,
}

// Account for queue storage and allocator overhead, including zero-length messages.
const HEADER_COST: usize = 128;

impl Message {
    pub(super) fn new(kind: i64, bytes: Vec<u8>, storage: &Rc<Storage>) -> Result<Self, i32> {
        let charge = storage.charge(bytes.len() + HEADER_COST)?;
        Ok(Self {
            kind,
            bytes: bytes.into_boxed_slice(),
            _storage: charge,
        })
    }

    fn len(&self) -> usize {
        self.bytes.len() - 8
    }

    pub(super) fn output(&self, size: usize) -> &[u8] {
        &self.bytes[..8 + size.min(self.len())]
    }
}

#[derive(Clone, Copy)]
pub(super) struct Request {
    pub(super) kind: i64,
    pub(super) size: usize,
    pub(super) flags: u32,
    pub(super) pid: u32,
}

impl Request {
    fn matches(self, kind: i64) -> bool {
        match self.kind {
            0 => true,
            n if n < 0 => kind <= n.saturating_abs(),
            n => (kind == n) != (self.flags & MSG_EXCEPT != 0),
        }
    }

    fn check_size(self, len: usize) -> Result<(), i32> {
        if len <= self.size {
            Ok(())
        } else if self.flags & MSG_NOERROR == 0 {
            Err(7) // E2BIG, message stays available
        } else if self.flags & MSG_COPY != 0 {
            Err(22)
        } else {
            Ok(())
        }
    }
}

pub(super) struct Receiver {
    _storage: Charge,
    pub(super) request: Request,
    pub(super) address: u64,
    pub(super) result: Cell<Option<Result<Message, i32>>>,
}

pub(super) struct Queue {
    storage: Charge,
    permissions: Permissions,
    changed: u64,
    sent: u64,
    received: u64,
    sender: u32,
    receiver: u32,
    limit: usize,
    bytes: usize,
    messages: VecDeque<Message>,
    receivers: VecDeque<Weak<Receiver>>,
}

impl Queues {
    pub(super) fn listing(&self) -> Result<String, std::fmt::Error> {
        use std::fmt::Write as _;
        let mut out = String::from(
            "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n",
        );
        for q in self.slots.values() {
            let p = &q.permissions;
            writeln!(
                out,
                "{:10} {:10}  {:4o}  {:10} {:10} {:5} {:5} {} {:10} {:10} {:10}",
                p.key,
                p.id,
                p.mode(),
                q.bytes,
                q.messages.len(),
                q.sender,
                q.receiver,
                p.proc_ids(),
                q.sent,
                q.received,
                q.changed
            )?;
        }
        Ok(out)
    }

    pub(super) fn get(
        &mut self,
        key: i32,
        flags: u32,
        who: FileIdentity<'_>,
        storage: &Rc<Storage>,
    ) -> Result<i32, i32> {
        if key != 0 {
            if let Some(queue) = self.slots.values().find(|q| q.permissions.key == key) {
                return queue.permissions.existing(flags, who);
            }
            if flags & IPC_CREATE == 0 {
                return Err(2); // ENOENT
            }
        }
        let (slot, id) = allocate_id(&mut self.next, &self.slots, MAX_QUEUES)?;
        self.slots.insert(
            slot,
            Queue {
                storage: storage.charge(size_of::<Queue>() + HEADER_COST)?,
                permissions: Permissions::new(id, key, flags, who),
                limit: DEFAULT_BYTES,
                bytes: 0,
                changed: now(),
                sent: 0,
                received: 0,
                sender: 0,
                receiver: 0,
                messages: VecDeque::new(),
                receivers: VecDeque::new(),
            },
        );
        Ok(id)
    }

    pub(super) fn lookup(&mut self, id: i32, retry: bool) -> Result<&mut Queue, i32> {
        self.slots
            .get_mut(&(id & SLOT_MASK))
            .filter(|q| q.permissions.id == id)
            .ok_or(if retry { 43 } else { 22 }) // EIDRM or EINVAL
    }

    pub(super) fn stat(
        &self,
        id: i32,
        by_slot: bool,
        any: bool,
        who: FileIdentity<'_>,
    ) -> Result<(i32, [u8; DS_SIZE]), i32> {
        let q = self
            .slots
            .get(&(id & SLOT_MASK))
            .filter(|q| {
                if by_slot {
                    id <= SLOT_MASK
                } else {
                    id == q.permissions.id
                }
            })
            .ok_or(22)?;
        if !any {
            q.access(who, 4)?;
        }
        Ok((if by_slot { q.permissions.id } else { 0 }, q.metadata()))
    }

    pub(super) fn remove(&mut self, id: i32, uid: u32) -> Result<(), i32> {
        let q = self.lookup(id, false)?;
        q.permissions.owner_check(uid)?;
        q.wake_receivers(43); // EIDRM
        self.slots.remove(&(id & SLOT_MASK));
        Ok(())
    }

    pub(super) fn info(&self, usage: bool) -> (i32, [u8; 32]) {
        let (pool, map, total) = if usage {
            (
                self.slots.len(),
                self.slots.values().map(|q| q.messages.len()).sum(),
                self.slots.values().map(|q| q.bytes).sum(),
            )
        } else {
            (
                MAX_QUEUES * DEFAULT_BYTES / 1024,
                DEFAULT_BYTES,
                DEFAULT_BYTES,
            )
        };
        let mut data = [0; 32];
        for (chunk, value) in data.chunks_exact_mut(4).zip([
            pool,
            map,
            MAX_MESSAGE,
            DEFAULT_BYTES,
            MAX_QUEUES,
            16,
            total,
            65535,
        ]) {
            chunk.copy_from_slice(&(value as u32).to_le_bytes());
        }
        (self.slots.keys().next_back().copied().unwrap_or(0), data)
    }
}

impl Queue {
    pub(super) fn access(&self, who: FileIdentity<'_>, requested: u16) -> Result<(), i32> {
        self.permissions.access(who, requested)
    }

    pub(super) fn update(
        &mut self,
        uid: u32,
        owner: (u32, u32),
        mode: u16,
        limit: u64,
    ) -> Result<(), i32> {
        if limit > MAX_QUEUE_BYTES as u64 || uid != 0 && limit > DEFAULT_BYTES as u64 {
            return Err(1);
        }
        self.permissions.update(uid, owner, mode)?;
        self.limit = limit as usize;
        self.changed = now();
        self.wake_receivers(11); // Recheck permissions before another delivery.
        Ok(())
    }

    fn wake_receivers(&mut self, error: i32) {
        for receiver in self.receivers.drain(..).filter_map(|weak| weak.upgrade()) {
            receiver.result.set(Some(Err(error)));
        }
    }

    fn metadata(&self) -> [u8; DS_SIZE] {
        // AArch64 ipc64_perm followed by msqid64_ds fields.
        let mut bytes = [0; DS_SIZE];
        self.permissions.write(&mut bytes);
        for (offset, value) in [(96, self.sender), (100, self.receiver)] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        for (offset, value) in [
            (48, self.sent),
            (56, self.received),
            (64, self.changed),
            (72, self.bytes as u64),
            (80, self.messages.len() as u64),
            (88, self.limit as u64),
        ] {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    pub(super) fn send(&mut self, message: Message, pid: u32) -> Result<(), Message> {
        // A byte limit also bounds the number of zero-length messages.
        if self.bytes + message.len() > self.limit || self.messages.len() >= self.limit {
            return Err(message);
        }
        self.sent = now();
        self.sender = pid;
        // Hand off to the oldest matching receiver before a new reader can
        // steal the message. A short buffer only wakes that reader with E2BIG.
        let mut delivery = Some(message);
        self.receivers.retain(|weak| {
            let Some(receiver) = weak.upgrade() else {
                return false;
            };
            let Some(message) = &delivery else {
                return true;
            };
            if !receiver.request.matches(message.kind) {
                return true;
            }
            if let Err(err) = receiver.request.check_size(message.len()) {
                receiver.result.set(Some(Err(err)));
            } else if let Some(message) = delivery.take() {
                self.received = self.sent;
                self.receiver = receiver.request.pid;
                receiver.result.set(Some(Ok(message)));
            }
            false
        });
        if let Some(message) = delivery {
            self.bytes += message.len();
            self.messages.push_back(message);
        }
        Ok(())
    }

    pub(super) fn receive(&mut self, request: Request) -> Result<Option<Vec<u8>>, i32> {
        let copy = request.flags & MSG_COPY != 0;
        let index = if copy {
            usize::try_from(request.kind)
                .ok()
                .filter(|&i| i < self.messages.len())
        } else if request.kind < 0 {
            self.messages
                .iter()
                .enumerate()
                .filter(|(_, msg)| request.matches(msg.kind))
                .min_by_key(|(_, msg)| msg.kind)
                .map(|(i, _)| i)
        } else {
            self.messages
                .iter()
                .position(|msg| request.matches(msg.kind))
        };
        let Some(index) = index else { return Ok(None) };
        let message = &self.messages[index];
        request.check_size(message.len())?;
        let data = message.output(request.size).to_vec();
        if !copy {
            self.bytes -= message.len();
            self.messages.remove(index);
            if self.messages.len() < self.messages.capacity() / 4 {
                self.messages.shrink_to_fit();
            }
            self.received = now();
            self.receiver = request.pid;
        }
        Ok(Some(data))
    }

    pub(super) fn wait(&mut self, request: Request, address: u64) -> Result<Rc<Receiver>, i32> {
        self.receivers.retain(|weak| weak.strong_count() != 0);
        let receiver = Rc::new(Receiver {
            _storage: self
                .storage
                .additional(size_of::<Receiver>() + HEADER_COST)?,
            request,
            address,
            result: Cell::new(None),
        });
        self.receivers.push_back(Rc::downgrade(&receiver));
        Ok(receiver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::credentials::{Ids, TaskCredentials};

    fn credentials(uid: u32, gid: u32) -> TaskCredentials {
        TaskCredentials {
            user: Ids::all(uid),
            group: Ids::all(gid),
            ..Default::default()
        }
    }

    #[test]
    fn ipc_uses_creator_owner_and_supplementary_groups() {
        let mut queues = Queues::default();
        let storage = Rc::<Storage>::default();
        let alice = credentials(100, 101);
        let bob = credentials(200, 201);
        let mut member = credentials(300, 301);
        member.supplementary = vec![101];
        let id = queues
            .get(12, IPC_CREATE | 0o640, alice.file_identity(false), &storage)
            .unwrap();
        let queue = queues.lookup(id, false).unwrap();
        assert_eq!(queue.access(bob.file_identity(false), 4), Err(13));
        assert_eq!(queue.access(member.file_identity(false), 4), Ok(()));
        assert_eq!(queue.access(member.file_identity(false), 2), Err(13));
        assert_eq!(queue.update(200, (200, 201), 0o666, 42), Err(1));
        assert_eq!(queue.update(100, (200, 201), 0o640, 20000), Err(1));
        queue.update(100, (200, 201), 0o640, 42).unwrap();
        assert_eq!(queue.access(alice.file_identity(false), 2), Ok(()));
        assert_eq!(queue.access(bob.file_identity(false), 2), Ok(()));
        assert_eq!(queue.access(member.file_identity(false), 4), Ok(()));
        assert_eq!(queues.remove(id, 300), Err(1));
        assert_eq!(queues.remove(id, 100), Ok(()));
    }

    #[test]
    fn zero_length_messages_and_pending_sends_are_charged_and_released() {
        let mut queues = Queues::default();
        let storage = Rc::<Storage>::default();
        let id = queues.get(0, 0o600, FileIdentity::ROOT, &storage).unwrap();
        let used = storage.used();
        let limit = 2 * (HEADER_COST + 8);
        let first = Message::new(1, vec![0; 8], &storage).unwrap();
        let second = Message::new(1, vec![0; 8], &storage).unwrap();
        assert_eq!(storage.used(), used + limit);
        let queue = queues.lookup(id, false).unwrap();
        queue.update(0, (0, 0), 0o600, 1).unwrap();
        assert!(queue.send(first, 1).is_ok());
        let pending = queue.send(second, 1).err().unwrap();
        queues.remove(id, 0).unwrap();
        assert_eq!(storage.used(), HEADER_COST + 8);
        drop(pending);
        assert_eq!(storage.used(), 0);
    }

    #[test]
    fn direct_delivery_skips_cancelled_and_nonmatching_receivers() {
        let mut queues = Queues::default();
        let storage = Rc::<Storage>::default();
        let id = queues.get(0, 0o600, FileIdentity::ROOT, &storage).unwrap();
        let message = Message::new(2, vec![0; 9], &storage).unwrap();
        let q = queues.lookup(id, false).unwrap();
        let request = Request {
            kind: -2,
            size: 1,
            flags: 0,
            pid: 4,
        };
        let skipped = q.wait(Request { kind: 3, ..request }, 0).unwrap();
        let short = q.wait(Request { size: 0, ..request }, 0).unwrap();
        let cancelled = q.wait(request, 0).unwrap();
        let first = q.wait(request, 0).unwrap();
        let second = q.wait(request, 0).unwrap();
        drop(cancelled);
        assert!(q.send(message, 3).is_ok());
        assert!(q.messages.is_empty());
        assert!(matches!(short.result.take(), Some(Err(7))));
        assert!(matches!(first.result.take(), Some(Ok(_))));
        queues.remove(id, 0).unwrap();
        assert!(matches!(skipped.result.take(), Some(Err(43))));
        assert!(matches!(second.result.take(), Some(Err(43))));
        drop((first, second, skipped, short));
        assert_eq!(storage.used(), 0);
    }

    #[test]
    fn slot_reuse_keeps_waiters_and_guests_separate() {
        let mut queues = Queues::default();
        let storage = Rc::<Storage>::default();
        let id = queues
            .get(123, IPC_CREATE, FileIdentity::ROOT, &storage)
            .unwrap();
        assert_eq!(
            Queues::default().get(123, 0, FileIdentity::ROOT, &storage),
            Err(2)
        );
        queues.remove(id, 0).unwrap();
        queues.next = MAX_QUEUES as u32;
        let replacement = queues
            .get(123, IPC_CREATE, FileIdentity::ROOT, &storage)
            .unwrap();
        assert_ne!(id, replacement);
        assert!(matches!(queues.lookup(id, false), Err(22)));
        assert!(matches!(queues.lookup(id, true), Err(43)));
        assert_eq!(
            queues.stat(id, true, true, FileIdentity::ROOT).unwrap().0,
            replacement
        );
    }
}
