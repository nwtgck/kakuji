use super::*;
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
        entries: [(b".".to_vec(), node(1, Content::Empty))].into(),
    })
}

#[test]
fn cross_extent_reads_zero_padding_without_copying_discarded_layer_data() -> io::Result<()> {
    let mut tree = root()?;
    tree.files.write_all(b"oldabcdiscardedxyzprivate")?;
    tree.entries
        .insert(b"!".to_vec(), node(2, Content::File { offset: 3, len: 3 }));
    tree.entries
        .insert(b"b".to_vec(), node(3, Content::File { offset: 15, len: 3 }));
    let disk = Disk::new(tree)?;
    let mut bytes = vec![0xff; 2 * BLOCK];
    disk.read_exact_at(&mut bytes, disk.size() - (2 * BLOCK) as u64)?;
    assert_eq!(&bytes[..3], b"abc");
    assert_eq!(&bytes[BLOCK..BLOCK + 3], b"xyz");
    assert!(
        bytes[3..BLOCK]
            .iter()
            .chain(&bytes[BLOCK + 3..])
            .all(|&x| x == 0)
    );
    disk.read_exact_at(&mut [], disk.size())?;
    for offset in [disk.size() - 1, u64::MAX] {
        assert_eq!(
            disk.read_exact_at(&mut bytes[..2], offset)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    Ok(())
}

#[test]
fn hard_links_share_one_inode_and_symlinks_keep_their_bytes() -> io::Result<()> {
    let mut tree = root()?;
    let file = node(2, Content::File { offset: 0, len: 0 });
    tree.entries.insert(b"init".to_vec(), file.clone());
    tree.entries.insert(b"other".to_vec(), file);
    tree.entries
        .insert(vec![0xff], node(3, Content::Symlink(b"init".to_vec())));
    let disk = Disk::new(tree)?;
    let mut links = [0; 4];
    disk.read_exact_at(&mut links, (BLOCK + INODE + 44) as u64)?;
    assert_eq!(u32::from_le_bytes(links), 2);
    let mut target = [0; 4];
    disk.read_exact_at(&mut target, disk.size() - BLOCK as u64)?;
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
fn invalid_names_and_missing_parents_are_rejected() -> io::Result<()> {
    for name in [vec![b'x'; 256], b"missing/child".to_vec()] {
        let mut tree = root()?;
        tree.entries.insert(name, node(2, Content::Empty));
        assert_eq!(
            Disk::new(tree).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
    }
    Ok(())
}

#[test]
fn overlapping_file_ranges_must_still_fit_in_erofs() -> io::Result<()> {
    let mut tree = root()?;
    for id in 2..=1025 {
        let data = Content::File {
            offset: 0,
            len: 16 << 30,
        };
        tree.entries
            .insert(id.to_string().into_bytes(), node(id, data));
    }
    assert_eq!(
        Disk::new(tree).err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    Ok(())
}
