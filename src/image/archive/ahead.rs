//! Optional, bounded, one-layer lookahead for a single streamed launch.
//! The loader remains the sole owner of tar semantics and manifest order.
//! A helper receives the compressed range and a prefix length, then sends
//! its SHA-256 and decoded byte count only after all writes have finished.
//! No reply means the ordinary loader must restart at offset zero.

use crate::host::FileExt as _;
use std::fs::File;
use std::io::{BufReader, Read, Write};

use super::Image;
#[cfg(unix)]
use super::MAX_ARCHIVE_BYTES;
#[cfg(unix)]
use crate::diagnostic::ensure;
use crate::image::{
    ImageError, ImageResult, ImageRootfs,
    rootfs::{AHEAD_BYTES, Rootfs},
    sha256::Sha256,
};
use anyhow::Context as _;

impl Image {
    pub(super) fn apply_layers(
        &mut self,
        layers: &[String],
        spool: File,
        ahead: Option<[File; 2]>,
    ) -> ImageResult<ImageRootfs> {
        let mut rootfs = Rootfs::new(spool);
        let mut pending = ahead.and_then(|fds| self.start_ahead(layers, fds));
        let mut reserved = pending.is_some();
        if let Some(request) = &pending {
            rootfs.reserve_prefix(request.limit)?;
        }
        // The extra worker writes only the prefix. Keep the original content
        // limit even if a valid image does not fit beside the prefix.
        'retry: loop {
            for (idx, name) in layers.iter().enumerate() {
                let applied = if let Some(job) = pending.take_if(|p| p.index == idx) {
                    // A failed speculative read is not an image error. Re-read
                    // in manifest order, including the original digest checks.
                    let Some((bytes, file)) = job.finish(layers)? else {
                        rootfs = rootfs.restart()?;
                        reserved = false;
                        continue 'retry;
                    };
                    let source = Positional {
                        file,
                        position: 0,
                        hash: None,
                    }
                    .take(bytes);
                    rootfs.apply_tar(BufReader::with_capacity(128 * 1024, source), Some(bytes))
                } else {
                    self.with_member(name, |body| rootfs.apply_layer(body))
                };
                if reserved && rootfs.needs_retry() {
                    if let Some(p) = pending.take() {
                        drop(p.finish(layers)?);
                    }
                    rootfs = rootfs.restart()?;
                    reserved = false;
                    continue 'retry;
                }
                applied
                    .with_context(|| format!("Reading layer {name}"))
                    .map_err(ImageError::Anyhow)?;
            }
            break;
        }
        rootfs.finish()
    }

    fn start_ahead(&self, layers: &[String], [scratch, mut ask]: [File; 2]) -> Option<Pending> {
        if self.member(layers.first()?).ok()?.len < (8 << 20) {
            return None;
        }
        let (index, member) = layers
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(|(idx, name)| {
                let digest = name.strip_prefix("blobs/sha256/")?;
                if digest.len() != 64 || !digest.bytes().all(|x| x.is_ascii_hexdigit()) {
                    return None;
                }
                let m = self.member(name).ok()?;
                ((8 << 20..=64 << 20).contains(&m.len)).then_some((idx, m))
            })
            .max_by_key(|(_, m)| m.len)?;
        let mut magic = [0; 2];
        self.archive.read_exact_at(&mut magic, member.offset).ok()?;
        if magic != [0x1f, 0x8b] {
            return None;
        }
        // Gzip ISIZE describes only the last member, modulo 2^32. It is
        // a scheduling hint. Enforce the limit on the entire decoded stream.
        let mut trailer = [0; 4];
        self.archive
            .read_exact_at(&mut trailer, member.offset + member.len - 4)
            .ok()?;
        let limit = u64::from(u32::from_le_bytes(trailer)).max(16 << 20);
        if limit > AHEAD_BYTES {
            return None;
        }
        let mut request = [0; 24];
        request[..8].copy_from_slice(&member.offset.to_le_bytes());
        request[8..16].copy_from_slice(&member.len.to_le_bytes());
        request[16..].copy_from_slice(&limit.to_le_bytes());
        ask.write_all(&request).ok()?;
        Some(Pending {
            scratch,
            ask,
            index,
            limit,
        })
    }
}

struct Pending {
    scratch: File,
    ask: File,
    index: usize,
    limit: u64,
}

impl Pending {
    fn finish(mut self, layers: &[String]) -> ImageResult<Option<(u64, File)>> {
        let mut reply = [0; 72];
        // EOF means the helper closed the channel and stopped writing.
        // Never reuse its prefix after an unrelated local read error.
        match self.ask.read_exact(&mut reply) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(ImageError::Io(e)),
        }
        let (digest, count) = reply.split_at(64);
        let mut bytes = [0; 8];
        bytes.copy_from_slice(count);
        let bytes = u64::from_le_bytes(bytes);
        if bytes > self.limit
            || layers[self.index]
                .strip_prefix("blobs/sha256/")
                .map(str::as_bytes)
                != Some(digest)
        {
            return Ok(None);
        }
        Ok(Some((bytes, self.scratch)))
    }
}

// The descriptors shared with the ordinary loader share a file position.
struct Positional {
    file: File,
    position: u64,
    hash: Option<Sha256>,
}

impl Read for Positional {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.file.read_at(buf, self.position)?;
        self.position += n as u64;
        if let Some(hash) = &mut self.hash {
            hash.update(&buf[..n]);
        }
        Ok(n)
    }
}

#[cfg(unix)]
struct Prefix {
    file: File,
    offset: u64,
}

#[cfg(unix)]
impl Write for Prefix {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let n = self.file.write_at(data, self.offset)?;
        self.offset += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
pub(crate) fn inflate(file: File, scratch: File, mut reply: File) -> ImageResult<()> {
    let mut value = [0; 8];
    reply.read_exact(&mut value)?;
    let position = u64::from_le_bytes(value);
    reply.read_exact(&mut value)?;
    let len = u64::from_le_bytes(value);
    reply.read_exact(&mut value)?;
    let limit = u64::from_le_bytes(value);
    ensure!(limit <= AHEAD_BYTES, "Invalid staging limit");
    ensure!(
        position
            .checked_add(len)
            .is_some_and(|n| n <= MAX_ARCHIVE_BYTES),
        "Invalid layer range"
    );
    let input = Positional {
        file,
        position,
        hash: Some(Sha256::new()),
    }
    .take(len);
    let mut decoder =
        flate2::bufread::MultiGzDecoder::new(BufReader::with_capacity(128 * 1024, input));
    let mut output = std::io::BufWriter::with_capacity(
        128 * 1024,
        Prefix {
            file: scratch,
            offset: 0,
        },
    );
    let count = std::io::copy(&mut decoder.by_ref().take(limit), &mut output)?;
    ensure!(decoder.read(&mut [0])? == 0, "Oversized staged layer");
    let input = decoder.into_inner();
    ensure!(
        input.buffer().is_empty() && input.get_ref().limit() == 0,
        "Incomplete staged layer"
    );
    output.flush()?;
    drop(output);
    let Some(hash) = input.into_inner().into_inner().hash else {
        crate::diagnostic::bail!("Missing layer checksum");
    };
    reply.write_all(hash.finish_hex().as_bytes())?;
    reply.write_all(&count.to_le_bytes())?;
    Ok(())
}

#[cfg(unix)]
#[cfg(test)]
mod test {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::{Seek as _, SeekFrom};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    fn run_helper(limit: u64, corrupt: bool) -> anyhow::Result<Option<Vec<u8>>> {
        let (a, b) = UnixStream::pair()?;
        let mut client = File::from(OwnedFd::from(a));
        let worker = File::from(OwnedFd::from(b));
        let mut input = tempfile::tempfile()?;
        let mut spool = tempfile::tempfile()?;
        let mut layer = Vec::new();
        for member in [b"abc", b"def"] {
            let mut writer = GzEncoder::new(&mut layer, Compression::fast());
            writer.write_all(member)?;
            writer.finish()?;
        }
        if corrupt {
            let i = layer.len() - 8;
            layer[i] ^= 1;
        }
        input.write_all(b"header")?;
        input.write_all(&layer)?;
        input.rewind()?;
        spool.seek(SeekFrom::Start(limit))?;
        spool.write_all(b"tail")?;
        for n in [6, layer.len() as u64, limit] {
            client.write_all(&n.to_le_bytes())?;
        }
        let result = inflate(input.try_clone()?, spool.try_clone()?, worker);
        let pending = Pending {
            scratch: spool.try_clone()?,
            ask: client,
            index: 0,
            limit,
        };
        let reply = pending.finish(&[format!("blobs/sha256/{}", Sha256::hex(&layer))])?;
        assert_eq!(result.is_ok(), reply.is_some());
        assert_eq!(input.stream_position()?, 0);
        assert_eq!(spool.stream_position()?, limit + 4);
        let mut tail = [0; 4];
        spool.read_exact_at(&mut tail, limit)?;
        assert_eq!(&tail, b"tail");
        let Some((len, file)) = reply else {
            return Ok(None);
        };
        let mut bytes = vec![0; len as usize];
        file.read_exact_at(&mut bytes, 0)?;
        Ok(Some(bytes))
    }

    #[test]
    fn gzip_members_share_one_limit_and_never_move_the_loader_cursor() -> anyhow::Result<()> {
        assert_eq!(run_helper(6, false)?.as_deref(), Some(&b"abcdef"[..]));
        assert_eq!(run_helper(5, false)?, None);
        assert_eq!(run_helper(6, true)?, None);
        Ok(())
    }
}
