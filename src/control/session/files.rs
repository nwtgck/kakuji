//! Guest helpers own all Linux file descriptions. A handle is scoped to
//! this client and can never address a launcher descriptor or another guest.
use super::{Client, Command, ControlResult, Event, Message, WorkerToken, bridge, wire};
use crate::diagnostic::{Required as _, ensure};
use wire::{ControlFileHandle, ControlRequestId, FileAction, HandleOp, Outcome, Resource};

pub(super) fn helper(action: &str, path: Vec<u8>) -> Vec<Vec<u8>> {
    vec![
        b"/proc/self/exe".to_vec(),
        bridge::FILE_HELPER.as_bytes().to_vec(),
        action.as_bytes().to_vec(),
        path,
    ]
}

pub(super) fn path_command(action: FileAction, path: Vec<u8>) -> (Vec<Vec<u8>>, bool) {
    let write = matches!(action, FileAction::Write);
    let name = match &action {
        FileAction::Read => "read",
        FileAction::Write => "write",
        FileAction::Chmod(_) => "chmod",
        FileAction::Stat(_) => "stat",
        FileAction::List => "list",
        FileAction::Mkdir(_) => "mkdir",
        FileAction::Rename(_) => "rename",
        FileAction::Unlink => "unlink",
        FileAction::Rmdir => "rmdir",
        FileAction::Link(_) => "link",
        FileAction::Symlink(_) => "symlink",
        FileAction::Readlink => "readlink",
        FileAction::Truncate(_) => "truncate",
        FileAction::Chown(_, _) => "chown",
    };
    let mut argv = helper(name, path);
    match action {
        FileAction::Read
        | FileAction::Write
        | FileAction::List
        | FileAction::Readlink
        | FileAction::Unlink
        | FileAction::Rmdir => {}
        FileAction::Chmod(mode) | FileAction::Mkdir(mode) => {
            argv.push(mode.to_string().into_bytes())
        }
        FileAction::Stat(follow) => argv.push(vec![if follow { b'1' } else { b'0' }]),
        FileAction::Rename(to) | FileAction::Link(to) | FileAction::Symlink(to) => argv.push(to),
        FileAction::Truncate(size) => argv.push(size.to_string().into_bytes()),
        FileAction::Chown(uid, gid) => {
            for id in [uid, gid] {
                argv.push(id.unwrap_or(u32::MAX).to_string().into_bytes());
            }
        }
    }
    (argv, write)
}

#[derive(Clone, Copy, PartialEq)]
enum Pending {
    Open,
    Read(u32),
    Write(u32),
    Seek,
    Fsync,
    Close,
    Abort,
    Sync,
    Status,
    Signal,
}

pub(super) struct Helper {
    request: Option<(ControlRequestId, Pending)>,
    bytes: Vec<u8>,
}

impl Helper {
    pub fn id(&self) -> Option<ControlRequestId> {
        self.request.map(|(id, _kind)| id)
    }
    pub fn awaiting_query(&self) -> bool {
        matches!(self.request, Some((_, Pending::Status | Pending::Signal)))
    }
    fn response(&self, token: WorkerToken) -> ControlResult<Option<(ControlRequestId, Outcome)>> {
        let (id, kind) = self
            .request
            .or_invariant("Unsolicited guest file response")?;
        if matches!(
            kind,
            Pending::Sync | Pending::Signal | Pending::Status | Pending::Abort | Pending::Close
        ) || self.bytes.len() < 5
        {
            return Ok(None);
        }
        let errno = self.bytes[0];
        let count = u32::from_le_bytes(
            self.bytes[1..5]
                .try_into()
                .ok()
                .or_invariant("Missing guest file response length")?,
        ) as usize;
        ensure!(
            count <= bridge::CHUNK && self.bytes.len() <= count + 5,
            "Invalid guest file response size"
        );
        let data = &self.bytes[5..];
        if data.len() < count {
            return Ok(None);
        }
        let answer = if errno != 0 {
            ensure!(errno != 255 && count == 0, "Invalid guest file error");
            Outcome::Status(errno)
        } else {
            match kind {
                Pending::Open if count == 0 => {
                    Outcome::Opened(ControlFileHandle::from_worker_token(token))
                }
                Pending::Read(limit) if count <= limit as usize => Outcome::Read(data.to_vec()),
                Pending::Write(limit) if count == 4 => {
                    let written = u32::from_le_bytes(
                        data.try_into()
                            .ok()
                            .or_invariant("Missing guest write count")?,
                    );
                    ensure!(written <= limit, "Invalid guest write count");
                    Outcome::Written(written)
                }
                Pending::Seek if count == 8 => Outcome::Position(u64::from_le_bytes(
                    data.try_into()
                        .ok()
                        .or_invariant("Missing guest file position")?,
                )),
                Pending::Fsync if count == 0 => Outcome::Status(0),
                _ => crate::diagnostic::bail!("Unexpected guest file reply"),
            }
        };
        Ok(Some((id, answer)))
    }
}

impl Client {
    pub(super) fn resource(
        &mut self,
        id: ControlRequestId,
        op: Resource,
        next: &mut WorkerToken,
    ) -> ControlResult<()> {
        if let Resource::Handle { handle, op } = op {
            return self.use_handle(id, handle, op);
        }
        if self.sessions.len() + self.requests.len() + self.helpers.len() >= wire::MAX_ACTIVE {
            return self.error(Some(id), -32000, "Too many active requests");
        }
        let Some(token) = next.issue_resource_token() else {
            return self.error(Some(id), -32000, "Control token space exhausted");
        };
        let (argv, kind) = match op {
            Resource::Open { path, mode, flags } => {
                let mut argv = helper("open", path);
                let mut bits = 0u8;
                for (n, flag) in wire::FLAGS.iter().enumerate() {
                    if flags.iter().any(|s| s == flag) {
                        bits |= 1 << n;
                    }
                }
                argv.push(bits.to_string().into_bytes());
                argv.push(mode.to_string().into_bytes());
                (argv, Pending::Open)
            }
            Resource::Sync => (helper("sync", Vec::new()), Pending::Sync),
            Resource::ProcessList => {
                self.requests.insert(
                    token,
                    (id, std::time::Instant::now(), super::Inspection::Processes),
                );
                self.pending.push_back(Command::Inspect { stream: token });
                return Ok(());
            }
            Resource::Network(query) => {
                self.requests.insert(
                    token,
                    (
                        id,
                        std::time::Instant::now(),
                        super::Inspection::Network(query.kind()),
                    ),
                );
                self.pending.push_back(Command::Network {
                    stream: token,
                    query,
                });
                return Ok(());
            }
            Resource::ProcessInspect(pid) => (
                helper("status", pid.as_raw().to_string().into_bytes()),
                Pending::Status,
            ),
            Resource::Signal { pid, signal } => {
                let mut argv = helper("signal", pid.as_raw().to_string().into_bytes());
                argv.push(signal.to_string().into_bytes());
                (argv, Pending::Signal)
            }
            Resource::Handle { .. } => crate::diagnostic::bail!("Expected a new guest operation"),
        };
        self.helpers.insert(
            token,
            Helper {
                request: Some((id, kind)),
                bytes: Vec::new(),
            },
        );
        self.pending.push_back(Command::Exec {
            stream: token,
            argv,
            options: Default::default(),
            tty: None,
        });
        Ok(())
    }

    fn use_handle(
        &mut self,
        id: ControlRequestId,
        handle: ControlFileHandle,
        op: HandleOp,
    ) -> ControlResult<()> {
        // Tokens also identify non-file helpers. Resolve this handle only
        // against this client's helpers before sending a worker command.
        let stream = handle.worker_token();
        let Some(helper) = self.helpers.get_mut(&stream) else {
            return self.error(Some(id), -32001, "Unknown file handle");
        };
        if let Some((previous, kind)) = helper.request {
            if !matches!(op, HandleOp::Close)
                || !matches!(
                    kind,
                    Pending::Read(_) | Pending::Write(_) | Pending::Seek | Pending::Fsync
                )
            {
                return self.error(Some(id), -32000, "File handle is busy or unavailable");
            }
            helper.request = Some((id, Pending::Abort));
            self.pending.push_back(Command::Cancel { stream });
            return self.error(
                Some(previous),
                -32001,
                "File handle closed during operation",
            );
        }
        let mut data = Vec::new();
        let (tag, arg, kind) = match op {
            HandleOp::Read(count) => (b'r', u64::from(count), Pending::Read(count)),
            HandleOp::Write(bytes) => {
                data = bytes;
                (b'w', data.len() as u64, Pending::Write(data.len() as u32))
            }
            HandleOp::Seek { whence, offset } => {
                let tag = match whence.as_str() {
                    "start" => b's',
                    "current" => b'c',
                    "end" => b'e',
                    _ => return self.error(Some(id), -32602, "Invalid seek origin"),
                };
                (tag, offset as u64, Pending::Seek)
            }
            HandleOp::Fsync => (b'f', 0, Pending::Fsync),
            HandleOp::Close => {
                helper.request = Some((id, Pending::Close));
                self.pending.push_back(Command::Eof { stream });
                return Ok(());
            }
        };
        helper.request = Some((id, kind));
        let mut bytes = vec![tag];
        bytes.extend_from_slice(&arg.to_le_bytes());
        self.pending.push_back(Command::Data { stream, bytes });
        if !data.is_empty() {
            self.pending.push_back(Command::Data {
                stream,
                bytes: data,
            });
        }
        Ok(())
    }

    pub(super) fn helper_event(&mut self, token: WorkerToken, event: Event) -> ControlResult<()> {
        match event {
            Event::Started { .. } | Event::Consumed { .. } | Event::Eof { .. } => Ok(()),
            Event::Rejected { message, .. } => {
                let id = self.helpers.remove(&token).and_then(|h| h.id());
                self.error(id, -32001, &message)
            }
            Event::Data { stderr, bytes, .. } => {
                let helper = self
                    .helpers
                    .get_mut(&token)
                    .or_invariant("Unknown guest file operation")?;
                ensure!(
                    !stderr && helper.bytes.len() + bytes.len() <= bridge::CHUNK + 5,
                    "Invalid guest helper output"
                );
                self.pending.push_back(Command::Credit {
                    stream: token,
                    bytes: bytes.len() as u32,
                });
                helper.bytes.extend_from_slice(&bytes);
                if let Some((id, value)) = helper.response(token)? {
                    helper.bytes.clear();
                    helper.request = None;
                    self.queue(Message::Outcome { id, value })?;
                }
                Ok(())
            }
            Event::Exit { code, signal, .. } => {
                let helper = self
                    .helpers
                    .remove(&token)
                    .or_invariant("Unknown guest helper")?;
                let Some((id, kind)) = helper.request else {
                    return Ok(());
                };
                let value = if kind == Pending::Abort {
                    Outcome::Status(0)
                } else if signal.is_some() || code == 255 {
                    return self.error(Some(id), -32001, "Guest operation interrupted");
                } else if code != 0 {
                    Outcome::Status(code)
                } else {
                    match kind {
                        Pending::Status => {
                            Outcome::Process(String::from_utf8_lossy(&helper.bytes).into_owned())
                        }
                        Pending::Close | Pending::Sync | Pending::Signal => Outcome::Status(0),
                        _ => {
                            return self.error(
                                Some(id),
                                -32001,
                                "Guest file closed before replying",
                            );
                        }
                    }
                };
                self.queue(Message::Outcome { id, value })
            }
            Event::Snapshot { .. } | Event::Network { .. } => {
                crate::diagnostic::bail!("Unexpected guest file snapshot")
            }
        }
    }
}
