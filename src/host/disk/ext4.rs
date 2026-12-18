//! Empty ext4 volume. See kernel/linux/Documentation/filesystems/ext4.
use super::{BLOCK, put16, put32, uuid};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

const GROUP: u32 = BLOCK * 8; // One block bitmap per group.
const INODE_SIZE: u32 = 256;
const INODES: u32 = 8192; // One inode per 16 KiB in a full group.
const RESERVED: u32 = 10; // Includes the root (inode 2).
const METADATA: u32 = 2 + INODES * INODE_SIZE / BLOCK; // Both bitmaps and the inode table.
const DESCRIPTOR: u32 = 32;
const MAGIC: u16 = 0xef53;

pub(super) fn matches(file: &File, bytes: u64) -> io::Result<bool> {
    if bytes < 2048 {
        return Ok(false);
    }
    let mut sb = [0; 340];
    file.read_exact_at(&mut sb, 1024)?;
    // The ext family shares a 16-bit magic. Check the block count and
    // size too, so arbitrary data in a tar member won't select ext4.
    if sb[56..58] != MAGIC.to_le_bytes() {
        return Ok(false);
    }
    let word = |i| u32::from_le_bytes(sb[i..i + 4].try_into().expect("superblock field"));
    let log_size = word(24);
    let mut blocks = u64::from(word(4));
    if word(96) & 0x80 != 0 {
        // EXT4_FEATURE_INCOMPAT_64BIT
        blocks |= u64::from(word(336)) << 32;
    }
    Ok(log_size <= 6 && blocks > 0 && blocks <= bytes / (1024 << log_size))
}

pub(super) fn format(file: &File, bytes: u64) -> io::Result<()> {
    // As in mke2fs, omit a trailing fragment too small for a block group.
    // This affects the filesystem size only, never the device capacity.
    let mut blocks = (bytes / u64::from(BLOCK)) as u32;
    if blocks % GROUP <= METADATA {
        blocks -= blocks % GROUP;
    }
    let groups = blocks.div_ceil(GROUP);
    let header = 1 + (groups * DESCRIPTOR).div_ceil(BLOCK);
    let root = header + METADATA;
    let uuid = uuid()?;

    // Write the superblock, descriptors, group 0 bitmaps and first inode
    // block together. The rest of the zeroed inode tables stay sparse.
    let mut start = vec![0; ((header + 3) * BLOCK) as usize];
    superblock(&mut start[1024..2048], &uuid, blocks, groups, header);
    let table = &mut start[BLOCK as usize..(header * BLOCK) as usize];
    for group in 0..groups {
        let offset = (group * DESCRIPTOR) as usize;
        let desc = &mut table[offset..offset + DESCRIPTOR as usize];
        descriptor(desc, &uuid, group, blocks, header);
    }

    let initial = &mut start[(header * BLOCK) as usize..];
    let (data_map, rest) = initial.split_at_mut(BLOCK as usize);
    let (inode_map, inodes) = rest.split_at_mut(BLOCK as usize);
    data_map.copy_from_slice(&allocation_map(root + 1, blocks.min(GROUP)));
    inode_map.copy_from_slice(&allocation_map(RESERVED, INODES));
    root_inode(&mut inodes[INODE_SIZE as usize..], root);
    file.write_all_at(&start, 0)?;
    file.write_all_at(&directory(), u64::from(root) * u64::from(BLOCK))?;
    if groups > 1 {
        let last = (groups - 1) * GROUP;
        file.write_all_at(
            &allocation_map(METADATA, blocks - last),
            u64::from(last) * u64::from(BLOCK),
        )?;
    }
    Ok(())
}

fn superblock(sb: &mut [u8], uuid: &[u8; 16], blocks: u32, groups: u32, header: u32) {
    let overhead = header + METADATA * groups;
    put32(sb, 0, groups * INODES);
    put32(sb, 4, blocks);
    put32(sb, 12, blocks - overhead - 1);
    put32(sb, 16, groups * INODES - RESERVED);
    put32(sb, 24, 2); // 1024 << 2 byte blocks and clusters.
    put32(sb, 28, 2);
    put32(sb, 32, GROUP);
    put32(sb, 36, GROUP);
    put32(sb, 40, INODES);
    put16(sb, 54, u16::MAX); // No periodic check.
    put16(sb, 56, MAGIC);
    put16(sb, 58, 1); // Clean.
    put16(sb, 60, 2); // Remount read-only on error.
    put32(sb, 76, 1); // Dynamic revision.
    put32(sb, 84, RESERVED + 1);
    put16(sb, 88, INODE_SIZE as u16);
    // ext_attr, dir_index, sparse_super2. New disks have no journal
    // or backup copies, so their metadata allocation stays small.
    put32(sb, 92, 0x0008 | 0x0020 | 0x0200);
    put32(sb, 96, 0x0002 | 0x0040); // filetype, extents
    // large_file, huge_file, uninit_bg, dir_nlink, extra_isize
    put32(sb, 100, 0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0040);
    sb[104..120].copy_from_slice(uuid);
    sb[236..252].copy_from_slice(uuid); // Directory hash seed.
    sb[252] = 1; // Half MD4.
    put32(sb, 256, 0x0c); // user_xattr and acl
    put16(sb, 348, 32); // Minimum and preferred extra inode size.
    put16(sb, 350, 32);
    put32(sb, 584, overhead);
}

fn descriptor(desc: &mut [u8], uuid: &[u8; 16], group: u32, blocks: u32, header: u32) {
    // With uninit_bg, Linux materializes unused bitmaps on demand,
    // except for the last block bitmap. The inode tables read as zero.
    const INODE_UNINIT: u16 = 1;
    const BLOCK_UNINIT: u16 = 2;
    const INODE_ZEROED: u16 = 4;
    let first = group == 0;
    let base = group * GROUP;
    let count = (blocks - base).min(GROUP);
    let bitmap = if first { header } else { base };
    let used = if first {
        header + METADATA + 1
    } else {
        METADATA
    };
    let free_inodes = if first { INODES - RESERVED } else { INODES };
    let mut flags = INODE_ZEROED;
    if !first {
        flags |= INODE_UNINIT;
        if blocks - base > GROUP {
            flags |= BLOCK_UNINIT;
        }
    }
    put32(desc, 0, bitmap);
    put32(desc, 4, bitmap + 1);
    put32(desc, 8, bitmap + 2);
    put16(desc, 12, (count - used) as u16);
    put16(desc, 14, free_inodes as u16);
    put16(desc, 16, u16::from(first)); // Root directory.
    put16(desc, 18, flags);
    put16(desc, 28, free_inodes as u16);
    let checksum = descriptor_checksum(uuid, group, &desc[..30]);
    put16(desc, 30, checksum);
}

// ext4's uninit_bg format protects each 32-byte descriptor with CRC-16
// over the UUID, group number and descriptor excluding its checksum.
fn descriptor_checksum(uuid: &[u8; 16], group: u32, fields: &[u8]) -> u16 {
    let mut crc = u16::MAX;
    for byte in uuid.iter().chain(&group.to_le_bytes()).chain(fields) {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 == 0 { 0 } else { 0xa001 };
        }
    }
    crc
}

// Only [used, count) is available. Bits beyond the group are occupied.
fn allocation_map(used: u32, count: u32) -> [u8; BLOCK as usize] {
    let mut map = [0; BLOCK as usize];
    map[..(used / 8) as usize].fill(0xff);
    map[(used / 8) as usize] = (1 << (used % 8)) - 1;
    map[count.div_ceil(8) as usize..].fill(0xff);
    if !count.is_multiple_of(8) {
        map[(count / 8) as usize] |= 0xff << (count % 8);
    }
    map
}

fn root_inode(inode: &mut [u8], root: u32) {
    put16(inode, 0, 0o40755);
    put32(inode, 4, BLOCK);
    put16(inode, 26, 2); // . and ..
    put32(inode, 28, BLOCK / 512);
    put32(inode, 32, 0x80000); // EXT4_EXTENTS_FL
    // One extent maps logical block 0 to the root directory.
    put16(inode, 40, 0xf30a);
    put16(inode, 42, 1);
    put16(inode, 44, 4);
    put16(inode, 56, 1);
    put32(inode, 60, root);
    put16(inode, 128, 32);
}

fn directory() -> [u8; BLOCK as usize] {
    let mut dir = [0; BLOCK as usize];
    for (start, len, name) in [(0, 12, b".".as_slice()), (12, BLOCK - 12, b"..")] {
        put32(&mut dir, start, 2); // Root inode.
        put16(&mut dir, start + 4, len as u16);
        dir[start + 6] = name.len() as u8;
        dir[start + 7] = 2; // Directory.
        dir[start + 8..start + 8 + name.len()].copy_from_slice(name);
    }
    dir
}

#[cfg(test)]
mod test;
