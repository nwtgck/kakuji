use std::cell::RefCell;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::unix::fs::FileExt as _;
use std::rc::Rc;
use std::sync::Arc;

use anyhow::Context as _;

#[derive(Clone, Copy)]
pub(crate) enum Device {
    Null,
    Zero,
    Full,
    Random,
    Urandom,
    Tty,
    Ptmx,
    Pts(u32),
}

impl Device {
    pub(crate) fn number(self) -> u32 {
        let minor = match self {
            Self::Null => 3,
            Self::Zero => 5,
            Self::Full => 7,
            Self::Random => 8,
            Self::Urandom => 9,
            Self::Tty => return 5 << 20,
            Self::Ptmx => return (5 << 20) | 2,
            Self::Pts(index) => return (136 << 20) | index,
        };
        (1 << 20) | minor
    }
}

#[derive(Clone)]
pub(crate) enum FileData<'a> {
    Bytes(&'a [u8]),
    Generated(Rc<[u8]>),
    Device(Device),
    // A redirected regular file is already open. Never resolve its host path.
    Input(Arc<File>),
    File {
        source: &'a RefCell<File>,
        offset: u64,
        len: u64,
    },
}

impl FileData<'_> {
    pub(crate) fn len(&self) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes.len() as u64,
            Self::Generated(bytes) => bytes.len() as u64,
            Self::Device(_) => 0,
            Self::Input(file) => file.metadata().map_or(0, |metadata| metadata.len()),
            Self::File { len, .. } => *len,
        }
    }

    pub(crate) fn read_at(&self, offset: u64, output: &mut [u8]) -> anyhow::Result<usize> {
        let count = self.len().saturating_sub(offset).min(output.len() as u64) as usize;
        if count == 0 {
            return Ok(0);
        }
        let output = &mut output[..count];
        match self {
            Self::Device(_) => return Ok(0),
            Self::Input(file) => return Ok(file.read_at(output, offset)?),
            Self::Bytes(bytes) => {
                let start = usize::try_from(offset)?;
                output.copy_from_slice(&bytes[start..start + count]);
            }
            Self::Generated(bytes) => {
                let start = usize::try_from(offset)?;
                output.copy_from_slice(&bytes[start..start + count]);
            }
            Self::File {
                source,
                offset: start,
                ..
            } => {
                let position = start.checked_add(offset).context("Image offset overflow")?;
                let mut source = source.borrow_mut();
                source
                    .seek(SeekFrom::Start(position))
                    .context("Seeking image file data")?;
                source
                    .read_exact(output)
                    .context("Reading image file data")?;
            }
        }
        Ok(count)
    }
}
