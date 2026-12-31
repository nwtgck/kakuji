use std::fs::File;
use std::io::{Read, Write};

use crate::control::bridge::CHUNK;
use crate::control::wire::{
    self, ControlRequestId, Fd, FileAction, Format, HandleOp, Message, Outcome, Resource,
};
use crate::diagnostic::{bail, ensure};
use crate::host::HostResult;
use crate::host::client::{Incoming, negotiate};

use super::{GuestCopyPath, Node};

const COPY_REQUEST: ControlRequestId = ControlRequestId::from_raw(2);

pub(super) struct Guest {
    socket: File,
    format: Format,
    incoming: Incoming,
}

impl Guest {
    pub(super) fn new(socket: File) -> HostResult<Self> {
        let mut incoming = Incoming::default();
        let format = negotiate(&socket, &mut incoming)?;
        Ok(Self {
            socket,
            format,
            incoming,
        })
    }

    // The connection is private to this copy. Reuse the request ID only
    // after the previous response and its stream have finished.
    fn request(&mut self, message: Message) -> HostResult<Message> {
        self.socket.write_all(
            &wire::encode(self.format, message).map_err(crate::host::HostError::Control)?,
        )?;
        self.incoming.response(&self.socket, self.format)
    }

    fn stream(
        &mut self,
        path: GuestCopyPath<'_>,
        action: FileAction,
        mut output: impl FnMut(&[u8]) -> HostResult<()>,
    ) -> HostResult<bool> {
        let stat = matches!(action, FileAction::Stat(_));
        let request = Message::File {
            id: COPY_REQUEST,
            action,
            path: path.wire_bytes(),
        };
        let Message::Started {
            id: COPY_REQUEST,
            stream,
        } = self.request(request)?
        else {
            bail!("Expected a container file stream");
        };
        let mut stdout_done = false;
        let mut stderr_done = false;
        loop {
            match self.incoming.response(&self.socket, self.format)? {
                Message::Data {
                    stream: s,
                    fd: Fd::Stdout,
                    bytes,
                } if s == stream && !stdout_done => output(&bytes)?,
                Message::Data {
                    stream: s,
                    fd: Fd::Stderr,
                    ..
                } if s == stream && !stderr_done => {}
                Message::Eof {
                    stream: s,
                    fd: Fd::Stdout,
                } if s == stream => stdout_done = true,
                Message::Eof {
                    stream: s,
                    fd: Fd::Stderr,
                } if s == stream => stderr_done = true,
                Message::FileDone { stream: s, errno }
                    if s == stream && stdout_done && stderr_done =>
                {
                    match errno {
                        0 => return Ok(true),
                        2 if stat => return Ok(false), // Linux ENOENT
                        _ => bail!(
                            "Container file operation on {path:?} failed with Linux errno {errno}"
                        ),
                    }
                }
                Message::Failed { stream: s, message } if s == stream => {
                    bail!("Container file operation failed: {message}")
                }
                _ => bail!("Unexpected container file stream response"),
            }
        }
    }

    fn action(&mut self, path: GuestCopyPath<'_>, action: FileAction) -> HostResult<()> {
        self.stream(path, action, |_| Ok(()))?;
        Ok(())
    }

    pub(super) fn stat(&mut self, path: GuestCopyPath<'_>) -> HostResult<Option<Node>> {
        let mut bytes = Vec::new();
        if !self.stream(path, FileAction::Stat(false), |data| {
            ensure!(
                bytes.len() + data.len() <= 4096,
                "Invalid container file metadata"
            );
            bytes.extend_from_slice(data);
            Ok(())
        })? {
            return Ok(None);
        }
        #[derive(serde::Deserialize)]
        struct Stat {
            mode: u32,
        }
        let Ok(stat) = serde_json::from_slice::<Stat>(&bytes) else {
            bail!("Invalid container file metadata for {path:?}");
        };
        Ok(Some(Node::from_mode(stat.mode)?))
    }

    pub(super) fn list(&mut self, path: GuestCopyPath<'_>, limit: usize) -> HostResult<Vec<u8>> {
        let mut names = Vec::new();
        self.stream(path, FileAction::List, |data| {
            ensure!(
                names.len() + data.len() <= limit,
                "Container directory listing is too large"
            );
            names.extend_from_slice(data);
            Ok(())
        })?;
        Ok(names)
    }

    pub(super) fn mkdir(&mut self, path: GuestCopyPath<'_>) -> HostResult<()> {
        self.action(path, FileAction::Mkdir(0o700))
    }

    pub(super) fn chmod(&mut self, path: GuestCopyPath<'_>, mode: u16) -> HostResult<()> {
        self.action(path, FileAction::Chmod(mode))
    }

    pub(super) fn download(
        &mut self,
        path: GuestCopyPath<'_>,
        file: &mut impl Write,
    ) -> HostResult<()> {
        self.stream(path, FileAction::Read, |data| {
            file.write_all(data)?;
            Ok(())
        })?;
        Ok(())
    }

    fn resource(&mut self, op: Resource) -> HostResult<Outcome> {
        match self.request(Message::Resource {
            id: COPY_REQUEST,
            op,
        })? {
            Message::Outcome {
                id: COPY_REQUEST,
                value: Outcome::Status(errno),
            } if errno != 0 => {
                bail!("Container file handle operation failed with Linux errno {errno}")
            }
            Message::Outcome {
                id: COPY_REQUEST,
                value,
            } => Ok(value),
            _ => bail!("Expected a container file handle response"),
        }
    }

    fn write(&mut self, handle: wire::ControlFileHandle, mut file: impl Read) -> HostResult<()> {
        let mut buffer = [0; CHUNK];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                return Ok(());
            }
            let mut bytes = &buffer[..n];
            while !bytes.is_empty() {
                let op = HandleOp::Write(bytes.to_vec());
                let Outcome::Written(count) = self.resource(Resource::Handle { handle, op })?
                else {
                    bail!("Expected a container write result");
                };
                ensure!(
                    (1..=bytes.len()).contains(&(count as usize)),
                    "Invalid container write count"
                );
                bytes = &bytes[count as usize..];
            }
        }
    }

    // The streaming fs.write operation truncates an existing path. Use a
    // new, exclusive handle so a failed copy never truncates the target.
    pub(super) fn upload(
        &mut self,
        path: GuestCopyPath<'_>,
        file: impl Read,
        mode: u16,
    ) -> HostResult<()> {
        let temporary = path.temporary()?;
        let temporary = temporary.as_path();
        let open = Resource::Open {
            path: temporary.wire_bytes(),
            flags: vec!["write".into(), "exclusive".into()],
            mode: 0o600,
        };
        let Outcome::Opened(handle) = self.resource(open)? else {
            bail!("Expected a new container file handle");
        };
        let result = (|| {
            let write = self.write(handle, file);
            let close = self.resource(Resource::Handle {
                handle,
                op: HandleOp::Close,
            });
            write?;
            ensure!(
                close? == Outcome::Status(0),
                "Expected container file close"
            );
            self.chmod(temporary, mode)?;
            self.action(temporary, FileAction::Rename(path.wire_bytes()))
        })();
        if result.is_err() {
            let _ = self.action(temporary, FileAction::Unlink);
        }
        result
    }
}
