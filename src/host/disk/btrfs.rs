//! An empty single-device Btrfs filesystem. Every initial tree fits in
//! one leaf. The three single-stripe chunks use identity mapping, leaving
//! Linux to allocate all further chunks as the guest writes data.
//! Layout and key IDs: kernel/linux/include/uapi/linux/btrfs_tree.h.
use super::{BLOCK, put16, put32, uuid};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

const NODE: u64 = 16 << 10;
const SYSTEM: u64 = 1 << 20;
const METADATA: u64 = 5 << 20;
const DATA: u64 = 13 << 20;
const FIRST_CHUNK: u64 = 256;
const ROOT_DIR: u64 = 6;
const DIR_INODE: u64 = 256;
const PRIMARY: u64 = 64 << 10;
const MAGIC: &[u8; 8] = b"_BHRfS_M";

pub(super) fn matches(file: &File, bytes: u64) -> io::Result<bool> {
    if bytes < PRIMARY + u64::from(BLOCK) {
        return Ok(false);
    }
    let mut sb = [0; 144];
    file.read_exact_at(&mut sb, PRIMARY)?;
    if &sb[64..72] != MAGIC {
        return Ok(false);
    }
    let word = |i| u64::from_le_bytes(sb[i..i + 8].try_into().expect("superblock field"));
    let total = word(112);
    // Only a single-device filesystem fits in one raw image.
    Ok(word(48) == PRIMARY && word(136) == 1 && total > 0 && total <= bytes)
}

// The chunk tree lives in the system chunk. The remaining leaves start
// at the beginning of the metadata chunk in the order listed here.
#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u64)]
enum Tree {
    Root = 1,
    Extent = 2,
    Device = 4,
    Filesystem = 5,
    Checksum = 7,
    Uuid = 9,
    FreeSpace = 10,
    Relocation = (-9i64) as u64,
}
const CHUNK_TREE: u64 = 3;
const TREES: [Tree; 8] = [
    Tree::Root,
    Tree::Extent,
    Tree::Device,
    Tree::Filesystem,
    Tree::Checksum,
    Tree::Uuid,
    Tree::FreeSpace,
    Tree::Relocation,
];

#[derive(Clone, Copy)]
#[repr(u8)]
enum Kind {
    Inode = 1,
    InodeRef = 12,
    Directory = 84,
    Root = 132,
    Metadata = 169,
    BlockGroup = 192,
    FreeSpaceInfo = 198,
    FreeSpaceExtent = 199,
    DeviceExtent = 204,
    Device = 216,
    Chunk = 228,
    SubvolumeUuid = 251,
}

#[derive(Clone, Copy)]
struct Chunk {
    start: u64,
    size: u64,
    flags: u64,
    used: u64,
}

const CHUNKS: [Chunk; 3] = [
    Chunk {
        start: SYSTEM,
        size: METADATA - SYSTEM,
        flags: 2,
        used: NODE,
    },
    Chunk {
        start: METADATA,
        size: DATA - METADATA,
        flags: 4,
        used: NODE * TREES.len() as u64,
    },
    Chunk {
        start: DATA,
        size: 8 << 20,
        flags: 1,
        used: 0,
    },
];

struct Volume {
    bytes: u64,
    fsid: [u8; 16],
    device: [u8; 16],
    chunks: [u8; 16],
    subvol: [u8; 16],
}

pub(super) fn format(file: &File, bytes: u64) -> io::Result<()> {
    let volume = Volume {
        bytes,
        fsid: uuid()?,
        device: uuid()?,
        chunks: uuid()?,
        subvol: uuid()?,
    };
    for position in [PRIMARY, 64 << 20, 256 << 30] {
        if position + u64::from(BLOCK) <= bytes {
            file.write_all_at(&volume.superblock(position), position)?;
        }
    }
    let mut chunks = Leaf::new(&volume, CHUNK_TREE, SYSTEM);
    volume.device_item(chunks.item(1, Kind::Device, 1, 98));
    for chunk in CHUNKS {
        volume.chunk_item(
            chunks.item(FIRST_CHUNK, Kind::Chunk, chunk.start, 80),
            chunk,
        );
    }
    chunks.write(file, SYSTEM)?;

    for (id, address) in trees() {
        let mut leaf = Leaf::new(&volume, id as u64, address);
        match id {
            Tree::Root => volume.roots(&mut leaf),
            Tree::Extent => leaf.extents(),
            Tree::Device => {
                for chunk in CHUNKS {
                    let extent = leaf.item(1, Kind::DeviceExtent, chunk.start, 48);
                    put64(extent, 0, CHUNK_TREE);
                    put64(extent, 8, FIRST_CHUNK);
                    put64(extent, 16, chunk.start);
                    put64(extent, 24, chunk.size);
                    extent[32..].copy_from_slice(&volume.chunks);
                }
            }
            Tree::Filesystem | Tree::Relocation => leaf.directory(DIR_INODE),
            Tree::Checksum => {} // No data extents yet.
            Tree::Uuid => {
                let uuid = u128::from_le_bytes(volume.subvol);
                let item = leaf.item(uuid as u64, Kind::SubvolumeUuid, (uuid >> 64) as u64, 8);
                put64(item, 0, Tree::Filesystem as u64);
            }
            Tree::FreeSpace => {
                for chunk in CHUNKS {
                    put32(
                        leaf.item(chunk.start, Kind::FreeSpaceInfo, chunk.size, 8),
                        0,
                        1,
                    );
                    leaf.item(
                        chunk.start + chunk.used,
                        Kind::FreeSpaceExtent,
                        chunk.size - chunk.used,
                        0,
                    );
                }
            }
        }
        leaf.write(file, address)?;
    }
    Ok(())
}

fn trees() -> impl Iterator<Item = (Tree, u64)> {
    TREES
        .into_iter()
        .enumerate()
        .map(|(i, id)| (id, METADATA + i as u64 * NODE))
}

impl Volume {
    fn superblock(&self, position: u64) -> [u8; BLOCK as usize] {
        let mut sb = [0; BLOCK as usize];
        sb[32..48].copy_from_slice(&self.fsid);
        put64(&mut sb, 48, position);
        put64(&mut sb, 56, 1); // Written.
        sb[64..72].copy_from_slice(MAGIC);
        put64(&mut sb, 72, 1); // Initial generation.
        put64(&mut sb, 80, METADATA);
        put64(&mut sb, 88, SYSTEM);
        put64(&mut sb, 112, self.bytes);
        put64(&mut sb, 120, CHUNKS.iter().map(|c| c.used).sum());
        put64(&mut sb, 128, ROOT_DIR);
        put64(&mut sb, 136, 1); // Device count.
        put32(&mut sb, 144, BLOCK);
        put32(&mut sb, 148, NODE as u32);
        put32(&mut sb, 152, NODE as u32);
        put32(&mut sb, 156, BLOCK);
        put32(&mut sb, 160, 17 + 80); // One key and one system chunk.
        put64(&mut sb, 164, 1); // Chunk tree generation.
        put64(&mut sb, 180, 3); // Free-space tree present and valid.
        put64(&mut sb, 188, 0x341); // Mixed backrefs, extended refs, skinny metadata, no holes.
        self.device_item(&mut sb[201..299]);
        put64(&mut sb, 563, 1); // UUID tree is current for generation 1.
        key(&mut sb[811..], FIRST_CHUNK, Kind::Chunk, SYSTEM);
        self.chunk_item(&mut sb[828..908], CHUNKS[0]);
        checksum(&mut sb);
        sb
    }

    fn device_item(&self, item: &mut [u8]) {
        put64(item, 0, 1);
        put64(item, 8, self.bytes);
        put64(item, 16, CHUNKS.iter().map(|c| c.size).sum());
        put32(item, 24, BLOCK);
        put32(item, 28, BLOCK);
        put32(item, 32, BLOCK);
        item[66..82].copy_from_slice(&self.device);
        item[82..].copy_from_slice(&self.fsid);
    }

    fn chunk_item(&self, item: &mut [u8], chunk: Chunk) {
        put64(item, 0, chunk.size);
        put64(item, 8, Tree::Extent as u64);
        put64(item, 16, 64 << 10); // Stripe length.
        put64(item, 24, chunk.flags);
        put32(item, 32, BLOCK);
        put32(item, 36, BLOCK);
        put32(item, 40, BLOCK);
        put16(item, 44, 1); // One stripe on device 1.
        put64(item, 48, 1);
        put64(item, 56, chunk.start);
        item[64..].copy_from_slice(&self.device);
    }

    fn roots(&self, leaf: &mut Leaf) {
        for (id, address) in trees().skip(1) {
            if id == Tree::Filesystem {
                let name = leaf.item(Tree::Filesystem as u64, Kind::InodeRef, ROOT_DIR, 17);
                put16(name, 8, 7);
                name[10..].copy_from_slice(b"default");
            }
            let item = leaf.item(id as u64, Kind::Root, 0, 439);
            if id != Tree::Relocation {
                inode(item);
                put64(item, 16, 3);
            }
            put64(item, 160, 1); // Generation.
            if id == Tree::Filesystem || id == Tree::Relocation {
                put64(item, 168, DIR_INODE);
            }
            put64(item, 176, address);
            put64(item, 192, NODE);
            put32(item, 216, 1); // References.
            put64(item, 239, 1); // Generation v2.
            if id == Tree::Filesystem {
                item[247..263].copy_from_slice(&self.subvol);
                leaf.directory(ROOT_DIR);
                let hash = crc32c(!1, b"default");
                let link = leaf.item(ROOT_DIR, Kind::Directory, u64::from(hash), 37);
                key(link, Tree::Filesystem as u64, Kind::Root, u64::MAX);
                put16(link, 27, 7);
                link[29] = 2; // Directory.
                link[30..].copy_from_slice(b"default");
            }
        }
    }
}

// The 25-byte item descriptors grow forward in key order, and their
// payloads grow backwards. Item offsets are relative to the header end.
const HEADER: usize = 101;
struct Leaf {
    data: [u8; NODE as usize],
    count: usize,
    end: usize,
}

impl Leaf {
    fn new(volume: &Volume, id: u64, position: u64) -> Self {
        let mut data = [0; NODE as usize];
        data[32..48].copy_from_slice(&volume.fsid);
        put64(&mut data, 48, position);
        put64(&mut data, 56, (1 << 56) | 1); // Backref revision 1, written.
        data[64..80].copy_from_slice(&volume.chunks);
        put64(&mut data, 80, 1);
        put64(&mut data, 88, id);
        Self {
            data,
            count: 0,
            end: NODE as usize,
        }
    }

    fn item(&mut self, id: u64, kind: Kind, offset: u64, size: usize) -> &mut [u8] {
        let start = HEADER + self.count * 25;
        self.count += 1;
        self.end -= size;
        assert!(start + 25 <= self.end);
        let desc = &mut self.data[start..start + 25];
        key(desc, id, kind, offset);
        put32(desc, 17, (self.end - HEADER) as u32);
        put32(desc, 21, size as u32);
        &mut self.data[self.end..self.end + size]
    }

    fn directory(&mut self, id: u64) {
        inode(self.item(id, Kind::Inode, 0, 160));
        let parent = self.item(id, Kind::InodeRef, id, 12);
        put16(parent, 8, 2);
        parent[10..].copy_from_slice(b"..");
    }

    fn extents(&mut self) {
        self.tree_block(CHUNK_TREE, SYSTEM);
        self.block_group(CHUNKS[0]);
        for (id, address) in trees() {
            self.tree_block(id as u64, address);
            if id == Tree::Root {
                self.block_group(CHUNKS[1]);
            }
        }
        self.block_group(CHUNKS[2]);
    }

    fn tree_block(&mut self, id: u64, address: u64) {
        let item = self.item(address, Kind::Metadata, 0, 33);
        put64(item, 0, 1); // References.
        put64(item, 8, 1); // Generation.
        put64(item, 16, 2); // Tree block.
        item[24] = 176; // Inline tree block reference.
        put64(item, 25, id);
    }

    fn block_group(&mut self, chunk: Chunk) {
        let item = self.item(chunk.start, Kind::BlockGroup, chunk.size, 24);
        put64(item, 0, chunk.used);
        put64(item, 8, FIRST_CHUNK);
        put64(item, 16, chunk.flags);
    }

    fn write(mut self, file: &File, position: u64) -> io::Result<()> {
        put32(&mut self.data, 96, self.count as u32);
        checksum(&mut self.data);
        file.write_all_at(&self.data, position)
    }
}

fn inode(item: &mut [u8]) {
    put64(item, 0, 1);
    put64(item, 24, NODE);
    put32(item, 40, 1);
    put32(item, 52, 0o40755);
}

fn key(item: &mut [u8], id: u64, kind: Kind, offset: u64) {
    put64(item, 0, id);
    item[8] = kind as u8;
    put64(item, 9, offset);
}

fn put64(dst: &mut [u8], offset: usize, value: u64) {
    dst[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn checksum(bytes: &mut [u8]) {
    let crc = !crc32c(u32::MAX, &bytes[32..]);
    put32(bytes, 0, crc);
}

fn crc32c(mut crc: u32, bytes: &[u8]) -> u32 {
    static TABLE: [u32; 256] = {
        let mut entries = [0; 256];
        let mut n = 0;
        while n < 256 {
            let mut value = n as u32;
            let mut bit = 0;
            while bit < 8 {
                value = (value >> 1) ^ if value & 1 == 0 { 0 } else { 0x82f6_3b78 };
                bit += 1;
            }
            entries[n] = value;
            n += 1;
        }
        entries
    };
    for byte in bytes {
        crc = (crc >> 8) ^ TABLE[usize::from(*byte ^ crc as u8)];
    }
    crc
}

#[cfg(test)]
mod test;
