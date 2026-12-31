use super::*;
use crate::image::offset::ImageDataOffset;
use crate::image::path::ImageEntryPath;
use crate::image::rootfs::{DIRECTORY, REGULAR, SYMLINK};
use std::io::Write as _;

fn node(inode: u32, content: Content) -> ImageNode {
    let mode = match &content {
        Content::File { .. } => REGULAR,
        Content::Empty => DIRECTORY,
        Content::Symlink(_) => SYMLINK,
    };
    ImageNode {
        inode,
        mode,
        owner: (0, 0),
        modified: Default::default(),
        content,
    }
}

fn root() -> io::Result<ImageRootfs> {
    Ok(ImageRootfs {
        files: tempfile::tempfile()?,
        data_start: ImageFileOffset::START,
        entries: [(ImageEntryPath::root(), node(1, Content::Empty))].into(),
    })
}

fn file(offset: u64, len: u64) -> Content {
    Content::File {
        offset: ImageDataOffset::from_raw(offset),
        len,
    }
}

#[test]
fn cross_extent_reads_zero_padding_without_copying_discarded_layer_data() -> anyhow::Result<()> {
    let mut tree = root()?;
    tree.files.write_all(b"header:oldabcdiscardedxyzprivate")?;
    tree.data_start = ImageFileOffset::from_raw(7);
    tree.entries
        .insert(ImageEntryPath::from_tar(b"!")?, node(2, file(3, 3)));
    tree.entries
        .insert(ImageEntryPath::from_tar(b"b")?, node(3, file(15, 3)));
    let disk = Disk::new(tree)?;
    let mut bytes = vec![0xff; 2 * BLOCK];
    let start = disk.size() - (2 * BLOCK) as u64;
    disk.read_exact_at(&mut bytes, DiskByteOffset::from_raw(start))?;
    assert_eq!(&bytes[..3], b"abc");
    assert_eq!(&bytes[BLOCK..BLOCK + 3], b"xyz");
    assert!(
        bytes[3..BLOCK]
            .iter()
            .chain(&bytes[BLOCK + 3..])
            .all(|&x| x == 0)
    );
    let mut tail = [0xff; 5];
    disk.read_exact_at(
        &mut tail,
        DiskByteOffset::from_raw(start + BLOCK as u64 - 1),
    )?;
    assert_eq!(tail, *b"\0xyz\0");
    disk.read_exact_at(&mut [], DiskByteOffset::from_raw(disk.size()))?;
    for offset in [disk.size() - 1, u64::MAX] {
        assert_eq!(
            disk.read_exact_at(&mut bytes[..2], DiskByteOffset::from_raw(offset))
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    Ok(())
}

#[test]
fn hard_links_share_one_inode_and_symlinks_keep_their_bytes() -> anyhow::Result<()> {
    let mut tree = root()?;
    let file = node(2, file(0, 0));
    tree.entries
        .insert(ImageEntryPath::from_tar(b"init")?, file.clone());
    tree.entries
        .insert(ImageEntryPath::from_tar(b"other")?, file);
    tree.entries.insert(
        ImageEntryPath::from_tar(&[0xff])?,
        node(3, Content::Symlink(b"init".to_vec())),
    );
    let disk = Disk::new(tree)?;
    let mut links = [0; 4];
    disk.read_exact_at(
        &mut links,
        DiskByteOffset::from_raw((BLOCK + INODE + 44) as u64),
    )?;
    assert_eq!(u32::from_le_bytes(links), 2);
    let mut target = [0; 4];
    disk.read_exact_at(
        &mut target,
        DiskByteOffset::from_raw(disk.size() - BLOCK as u64),
    )?;
    assert_eq!(&target, b"init");
    Ok(())
}

#[test]
fn directory_names_restart_on_each_block_and_sort_as_bytes() {
    let names: Vec<_> = (1..=32u8).rev().map(|n| [n; 255]).collect();
    let bytes = directory(
        names
            .iter()
            .map(|name| Entry {
                name,
                nid: 2,
                kind: 1,
            })
            .collect(),
    );
    let mut next = 1;
    for block in bytes.chunks(BLOCK) {
        let offset =
            |i| u16::from_le_bytes([block[i * DIRENT + 8], block[i * DIRENT + 9]]) as usize;
        let n = offset(0) / DIRENT;
        assert!(n > 0);
        for i in 0..n {
            assert_eq!(&block[offset(i)..offset(i) + 255], &[next; 255]);
            next += 1;
        }
    }
    assert_eq!(next, 33);
}

#[test]
fn invalid_names_and_missing_parents_are_rejected() -> anyhow::Result<()> {
    for name in [vec![b'x'; 256], b"missing/child".to_vec()] {
        let mut tree = root()?;
        tree.entries.insert(
            ImageEntryPath::from_prepared(name)?,
            node(2, Content::Empty),
        );
        assert_eq!(
            Disk::new(tree).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
    }
    Ok(())
}

#[test]
fn overlapping_file_ranges_must_still_fit_in_erofs() -> anyhow::Result<()> {
    let mut tree = root()?;
    for id in 2..=1025 {
        let data = file(0, 16 << 30);
        tree.entries.insert(
            ImageEntryPath::from_prepared(id.to_string().into_bytes())?,
            node(id, data),
        );
    }
    assert_eq!(
        Disk::new(tree).err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    Ok(())
}
