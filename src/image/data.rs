use std::cell::RefCell;
use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::rc::Rc;
use std::sync::Arc;

// Extents are checked when the image is opened. An I/O failure can still
// happen later, after the guest starts reading or mapping a file.
#[derive(Debug, thiserror::Error)]
pub(crate) enum FileReadError {
    #[error("Image offset overflow")]
    InvalidOffset,
    #[error("Reading image file data")]
    Io(#[source] std::io::Error),
}

#[derive(Clone, Copy)]
pub(crate) enum Device {
    Null,
    Zero,
    Full,
    Random,
    Urandom,
    Tty,
    Ptmx,
    Tun,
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
            Self::Tun => return (10 << 20) | 200,
            Self::Ptmx => return (5 << 20) | 2,
            Self::Pts(index) => return (136 << 20) | index,
        };
        (1 << 20) | minor
    }
}

#[derive(Clone)]
pub(crate) enum FileData<'a> {
    Bytes(&'a [u8]),
    // Keep the original allocation and any memory charge alive across dup and fork.
    Generated(Rc<dyn AsRef<[u8]>>),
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
    pub(crate) fn generated(bytes: impl AsRef<[u8]> + 'static) -> Self {
        Self::Generated(Rc::new(bytes))
    }

    pub(crate) fn len(&self) -> std::io::Result<u64> {
        Ok(match self {
            Self::Bytes(bytes) => bytes.len() as u64,
            Self::Generated(bytes) => bytes.as_ref().as_ref().len() as u64,
            Self::Device(_) => 0,
            Self::Input(file) => file.metadata()?.len(),
            Self::File { len, .. } => *len,
        })
    }

    pub(crate) fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize, FileReadError> {
        let len = self.len().map_err(FileReadError::Io)?;
        let count = len.saturating_sub(offset).min(output.len() as u64) as usize;
        if count == 0 {
            return Ok(0);
        }
        let output = &mut output[..count];
        match self {
            Self::Device(_) => return Ok(0),
            Self::Input(file) => return file.read_at(output, offset).map_err(FileReadError::Io),
            Self::Bytes(bytes) => {
                let start = usize::try_from(offset).map_err(|_| FileReadError::InvalidOffset)?;
                output.copy_from_slice(&bytes[start..start + count]);
            }
            Self::Generated(bytes) => {
                let bytes = bytes.as_ref().as_ref();
                let start = usize::try_from(offset).map_err(|_| FileReadError::InvalidOffset)?;
                output.copy_from_slice(&bytes[start..start + count]);
            }
            Self::File {
                source,
                offset: start,
                ..
            } => {
                let position = start
                    .checked_add(offset)
                    .ok_or(FileReadError::InvalidOffset)?;
                source
                    .borrow()
                    .read_exact_at(output, position)
                    .map_err(FileReadError::Io)?;
            }
        }
        Ok(count)
    }
}
