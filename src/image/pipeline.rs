//! Two isolated workers share one extraction spool for a single launch.
//! The loader sends a length-prefixed config, then an entry count and
//! prepared-format metadata with offsets relative to byte zero of the spool.
//! Only a fully verified image can produce the second frame. A failure
//! before either frame uses the reserved length followed by a diagnostic.
//! The receiver checks all lengths, paths and file bounds independently.

use std::ffi::OsString;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek as _, Write};
use std::os::unix::fs::FileExt as _;

use super::{
    Image, ImageResult, ImageRootfs, Launch, archive::MAX_JSON_BYTES, launch::ImageConfig,
    offset::ImageFileOffset, prepared,
};
use crate::diagnostic::ensure;

// Avoid an extra process for small images and already prepared input.
// This is a scheduling hint. The workers still validate all input.
pub(crate) fn can_overlap(input: &File) -> bool {
    let mut prefix = [0; 7];
    input.metadata().is_ok_and(|m| {
        m.is_file() && (8 << 20..=super::archive::MAX_ARCHIVE_BYTES).contains(&m.len())
    }) && input.read_exact_at(&mut prefix, 0).is_ok()
        && prefix != prepared::MAGIC[..7]
        && std::thread::available_parallelism().is_ok_and(|cpus| cpus.get() > 1)
}

pub(crate) struct Stream {
    input: BufReader<File>,
    spool: File,
}
// Reserializing the optional config fields may add a few nulls to a
// valid config received at the archive limit.
const MAX_CONFIG: usize = MAX_JSON_BYTES as usize + 1024;
const ERROR: u32 = u32::MAX;
const MAX_ERROR: usize = 4096;

pub(crate) fn stream_image(image: File, spool: File, channel: File) -> ImageResult<()> {
    stream_with_ahead(image, spool, channel, None)
}

pub(crate) fn stream_with_ahead(
    image: File,
    spool: File,
    mut channel: File,
    ahead: Option<[File; 2]>,
) -> ImageResult<()> {
    let extracted = Image::open(image).and_then(|archive| {
        archive.extract_with(spool, ahead, |config| {
            let data = serde_json::to_vec(config)?;
            ensure!(data.len() <= MAX_CONFIG, "Image configuration is too large");
            channel.write_all(&u32::try_from(data.len())?.to_le_bytes())?;
            channel.write_all(&data)?;
            Ok(())
        })
    });
    match extracted {
        Ok((_, root)) => {
            let mut output = BufWriter::with_capacity(128 * 1024, channel);
            output.write_all(&u32::try_from(root.entries.len())?.to_le_bytes())?;
            prepared::write_entries(&mut output, root.entries)?;
            output.flush()?;
        }
        Err(error) => {
            let mut message = error.to_string();
            let mut cause = std::error::Error::source(&error);
            while let Some(source) = cause {
                message.push_str(": ");
                message.push_str(&source.to_string());
                cause = source.source();
            }
            let len = message.len().min(MAX_ERROR);
            channel.write_all(&ERROR.to_le_bytes())?;
            channel.write_all(&u32::try_from(len)?.to_le_bytes())?;
            channel.write_all(&message.as_bytes()[..len])?;
        }
    }
    Ok(())
}

fn number(input: &mut impl Read) -> ImageResult<u32> {
    let mut value = [0; 4];
    input.read_exact(&mut value)?;
    Ok(u32::from_le_bytes(value))
}

fn length(input: &mut impl Read) -> ImageResult<usize> {
    match number(input)? {
        ERROR => {
            let len = number(input)? as usize;
            ensure!(len <= MAX_ERROR, "Invalid image error");
            let mut bytes = vec![0; len];
            input.read_exact(&mut bytes)?;
            crate::diagnostic::bail!(
                "Reading the Docker image: {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        count => Ok(count as usize),
    }
}

impl Stream {
    pub(crate) fn start(
        channel: File,
        spool: File,
        command: Option<Vec<OsString>>,
    ) -> ImageResult<(Launch, Self)> {
        let mut input = BufReader::with_capacity(128 * 1024, channel);
        let len = length(&mut input)?;
        ensure!(len <= MAX_CONFIG, "Image configuration is too large");
        let mut data = vec![0; len];
        input.read_exact(&mut data)?;
        let config: ImageConfig = serde_json::from_slice(&data)?;
        let stream = Self { input, spool };
        match config.launch(command, false) {
            Ok(launch) => Ok((launch, stream)),
            Err(error) => {
                // Match sequential loading: report an invalid layer before
                // an invalid command, even if parsing the command was faster.
                stream.finish()?;
                Err(error)
            }
        }
    }
    pub(crate) fn finish(mut self) -> ImageResult<ImageRootfs> {
        let count = length(&mut self.input)?;
        let entries = prepared::read_entries(&mut self.input, count)?;
        // A sequential retry can leave a tail until the launcher receives
        // our acknowledgement. Never expose that tail to the guest.
        let size = super::regular_file_size(&self.spool)?.min(self.spool.stream_position()?);
        prepared::validate_entries(entries, self.spool, ImageFileOffset::START, size)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    fn missing_layer() -> anyhow::Result<(File, File)> {
        let mut archive = tar::Builder::new(tempfile::tempfile()?);
        for (path, bytes) in [
            (
                "manifest.json",
                br#"[{"Config":"cfg","Layers":["missing"]}]"#.as_slice(),
            ),
            (
                "cfg",
                br#"{"architecture":"arm64","os":"linux","config":{"Cmd":["sh"]}}"#.as_slice(),
            ),
        ] {
            let mut header = tar::Header::new_ustar();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            archive.append_data(&mut header, path, bytes)?;
        }
        let mut channel = tempfile::tempfile()?;
        let spool = tempfile::tempfile()?;
        stream_image(
            archive.into_inner()?,
            spool.try_clone()?,
            channel.try_clone()?,
        )?;
        channel.rewind()?;
        Ok((channel, spool))
    }

    #[test]
    fn a_layer_failure_takes_precedence_over_an_empty_command() -> anyhow::Result<()> {
        let (channel, spool) = missing_layer()?;
        let Some(error) = Stream::start(channel, spool, Some(vec![])).err() else {
            panic!("expected missing layer")
        };
        assert!(error.to_string().contains("Missing image member missing"));
        Ok(())
    }

    #[test]
    fn a_layer_failure_after_launch_is_reported_before_disk_attachment() -> anyhow::Result<()> {
        let (channel, spool) = missing_layer()?;
        let (launch, stream) = Stream::start(channel, spool, None)?;
        assert_eq!(launch.argv, ["sh"]);
        let Some(error) = stream.finish().err() else {
            panic!("expected missing layer")
        };
        assert!(error.to_string().contains("Missing image member missing"));
        Ok(())
    }

    #[test]
    fn reject_out_of_bounds_spool_ranges() -> anyhow::Result<()> {
        use crate::image::offset::ImageDataOffset;
        use crate::image::path::ImageEntryPath;
        use crate::image::rootfs::{Content, DIRECTORY, ImageNode, REGULAR};
        let node = |inode, mode, content| ImageNode {
            inode,
            mode,
            owner: (0, 0),
            modified: rustix::fs::Timespec::default(),
            content,
        };
        for (capacity, end) in [(0, 0), (2, 3), (3, 2), (3, 3), (9, 2), (9, 3)] {
            let mut channel = tempfile::tempfile()?;
            let config = br#"{"Cmd":["sh"]}"#;
            channel.write_all(&(config.len() as u32).to_le_bytes())?;
            channel.write_all(config)?;
            channel.write_all(&2u32.to_le_bytes())?;
            prepared::write_entries(
                &mut channel,
                [
                    (ImageEntryPath::root(), node(1, DIRECTORY, Content::Empty)),
                    (
                        ImageEntryPath::from_tar(b"sh")?,
                        node(
                            2,
                            REGULAR,
                            Content::File {
                                offset: ImageDataOffset::from_raw(1),
                                len: 2,
                            },
                        ),
                    ),
                ]
                .into(),
            )?;
            channel.rewind()?;
            let mut spool = tempfile::tempfile()?;
            spool.write_all(b"xok")?;
            spool.set_len(capacity)?;
            spool.seek(std::io::SeekFrom::Start(end))?;
            let (_, stream) = Stream::start(channel, spool, None)?;
            if capacity.min(end) < 3 {
                assert!(stream.finish().is_err());
                continue;
            }
            let tree = stream.finish()?;
            assert_eq!(tree.data_start, ImageFileOffset::START);
            let Content::File { offset, len: 2 } = tree.entries[b"sh".as_slice()].content else {
                anyhow::bail!("Expected the two-byte executable");
            };
            let mut data = [0; 2];
            tree.files
                .read_exact_at(&mut data, tree.data_start.resolve(offset).as_raw())?;
            assert_eq!(&data, b"ok");
        }
        Ok(())
    }
}
