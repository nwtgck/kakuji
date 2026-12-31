//! A read-only EROFS layout over the final image tree. Only filesystem
//! metadata lives here. File contents stay in the image or extraction spool.
use super::offset::ImageFileOffset;
use super::{Content, ImageNode, ImageRootfs};
use crate::host::FileExt as _;
use crate::machine::DiskByteOffset;
use std::collections::HashMap;
use std::fs::File;
use std::io;

const BLOCK: usize = 4096;
const INODE: usize = 64;
const DIRENT: usize = 12;
const SUPER: usize = 1024;

pub(crate) struct Disk {
    source: File,
    extents: Vec<Extent>,
    size: u64,
}

struct Extent {
    address: DiskByteOffset,
    data: Data,
}

enum Data {
    Metadata(Vec<u8>),
    File { offset: ImageFileOffset, len: u64 },
}

impl Data {
    fn len(&self) -> u64 {
        match self {
            Self::Metadata(bytes) => bytes.len() as u64,
            Self::File { len, .. } => *len,
        }
    }
}

struct Entry<'a> {
    name: &'a [u8],
    nid: u64,
    kind: u8,
}

impl Entry<'_> {
    fn size(&self) -> usize {
        DIRENT + self.name.len()
    }
}

fn directory(mut entries: Vec<Entry<'_>>) -> Vec<u8> {
    entries.sort_unstable_by_key(|e| e.name);
    let mut out = Vec::new();
    let mut rest = entries.as_slice();
    while !rest.is_empty() {
        let mut used = 0;
        let n = rest
            .iter()
            .take_while(|e| {
                used += e.size();
                used <= BLOCK
            })
            .count();
        let (part, remaining) = rest.split_at(n);
        let mut offset = n * DIRENT;
        for e in part {
            out.extend(e.nid.to_le_bytes());
            out.extend((offset as u16).to_le_bytes());
            out.extend([e.kind, 0]);
            offset += e.name.len();
        }
        for e in part {
            out.extend(e.name);
        }
        if !remaining.is_empty() {
            out.resize(out.len().next_multiple_of(BLOCK), 0);
        }
        rest = remaining;
    }
    out
}

fn inode(out: &mut [u8], node: &ImageNode, block: u32, len: u64, links: u32) {
    // erofs_inode_extended, flat uncompressed with no inline tail.
    out[0..2].copy_from_slice(&1u16.to_le_bytes());
    out[4..6].copy_from_slice(&node.mode.to_le_bytes());
    out[8..16].copy_from_slice(&len.to_le_bytes());
    out[16..20].copy_from_slice(&block.to_le_bytes());
    out[20..24].copy_from_slice(&node.inode.to_le_bytes());
    out[24..28].copy_from_slice(&node.owner.0.to_le_bytes());
    out[28..32].copy_from_slice(&node.owner.1.to_le_bytes());
    out[32..40].copy_from_slice(&node.modified.tv_sec.to_le_bytes());
    out[40..44].copy_from_slice(&(node.modified.tv_nsec as u32).to_le_bytes());
    out[44..48].copy_from_slice(&links.to_le_bytes());
}

impl Disk {
    pub(crate) fn new(root: ImageRootfs) -> io::Result<Self> {
        let entries = &root.entries;
        let mut ids = HashMap::new();
        let mut nodes = Vec::new();
        // EROFS node IDs are offsets in units of 32 bytes. Assign root
        // first, even when a name sorts before ".".
        let root_node = entries
            .get(b".".as_slice())
            .ok_or(io::ErrorKind::InvalidData)?;
        ids.insert(root_node.inode, 0usize);
        nodes.push(root_node);
        for node in entries.values() {
            ids.entry(node.inode).or_insert_with(|| {
                nodes.push(node);
                nodes.len() - 1
            });
        }
        let mut links = vec![0u32; nodes.len()];
        let mut dirs: Vec<Vec<Entry<'_>>> = (0..nodes.len()).map(|_| Vec::new()).collect();
        for (path, node) in entries {
            let (parent, name) = path.parent_and_name();
            if name.is_empty() || name.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid EROFS file name length",
                ));
            }
            let index = ids[&node.inode];
            let parent = ids[&entries.get(parent).ok_or(io::ErrorKind::InvalidData)?.inode];
            let nid = index as u64 * 2;
            let kind = match node.content {
                Content::Empty => {
                    dirs[index].push(Entry {
                        name: b".",
                        nid,
                        kind: 2,
                    });
                    dirs[index].push(Entry {
                        name: b"..",
                        nid: parent as u64 * 2,
                        kind: 2,
                    });
                    links[index] += 1;
                    links[parent] += 1;
                    2
                }
                Content::File { .. } => 1,
                Content::Symlink(_) => 7,
            };
            if path.as_bytes() != b"." {
                links[index] += 1;
                dirs[parent].push(Entry { name, nid, kind });
            }
        }
        // Distinct prepared inodes may reference overlapping file data, so
        // the EROFS block count still needs an independent bound.
        let blocks = |size: u64| {
            u32::try_from(size / BLOCK as u64).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Image exceeds the EROFS block limit",
                )
            })
        };
        let mut header = vec![0; (BLOCK + nodes.len() * INODE).next_multiple_of(BLOCK)];
        let mut size = header.len() as u64;
        let mut extents = Vec::with_capacity(nodes.len() + 1);
        for (i, node) in nodes.iter().enumerate() {
            let data = match &node.content {
                Content::Empty => Data::Metadata(directory(std::mem::take(&mut dirs[i]))),
                Content::File { offset, len } => Data::File {
                    offset: root.data_start.resolve(*offset),
                    len: *len,
                },
                Content::Symlink(target) => Data::Metadata(target.clone()),
            };
            let len = data.len();
            inode(
                &mut header[BLOCK + i * INODE..],
                node,
                blocks(size)?,
                len,
                links[i],
            );
            if len != 0 {
                extents.push(Extent {
                    address: DiskByteOffset::from_raw(size),
                    data,
                });
                size += len.next_multiple_of(BLOCK as u64);
            }
        }
        let sb = &mut header[SUPER..];
        sb[..4].copy_from_slice(&0xe0f5_e1e2u32.to_le_bytes());
        sb[12] = BLOCK.trailing_zeros() as u8;
        sb[16..24].copy_from_slice(&(nodes.len() as u64).to_le_bytes());
        sb[36..40].copy_from_slice(&blocks(size)?.to_le_bytes());
        sb[40..44].copy_from_slice(&1u32.to_le_bytes());
        extents.insert(
            0,
            Extent {
                address: DiskByteOffset::from_raw(0),
                data: Data::Metadata(header),
            },
        );
        Ok(Self {
            source: root.files,
            extents,
            size,
        })
    }

    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    pub(crate) fn read_exact_at(
        &self,
        mut dst: &mut [u8],
        mut offset: DiskByteOffset,
    ) -> io::Result<()> {
        if offset.as_raw() > self.size || dst.len() as u64 > self.size - offset.as_raw() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if dst.is_empty() {
            return Ok(());
        }
        let first = self.extents.partition_point(|e| e.address <= offset) - 1;
        for extent in &self.extents[first..] {
            let start = offset.as_raw() - extent.address.as_raw();
            let len = extent.data.len();
            let n = ((len.next_multiple_of(BLOCK as u64) - start) as usize).min(dst.len());
            let (chunk, rest) = dst.split_at_mut(n);
            let used = n.min(len.saturating_sub(start) as usize);
            let (content, padding) = chunk.split_at_mut(used);
            if !content.is_empty() {
                match &extent.data {
                    Data::Metadata(bytes) => {
                        content.copy_from_slice(&bytes[start as usize..start as usize + used])
                    }
                    Data::File { offset, .. } => self
                        .source
                        .read_exact_at(content, offset.as_raw() + start)?,
                }
            }
            // Never expose bytes of another file or a discarded layer.
            padding.fill(0);
            dst = rest;
            if dst.is_empty() {
                return Ok(());
            }
            offset.advance(n);
        }
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

#[cfg(test)]
pub(crate) fn test_disk() -> Disk {
    let bytes: Vec<u8> = (0..512).map(|i| i as u8).collect();
    Disk {
        source: tempfile::tempfile().unwrap(),
        extents: vec![Extent {
            address: DiskByteOffset::from_raw(0),
            data: Data::Metadata(bytes),
        }],
        size: 512,
    }
}

#[cfg(test)]
mod test;
