use super::super::{DiskFs, create};
use super::*;

#[test]
fn partial_group_has_room_for_its_metadata_before_reporting_free_space() -> io::Result<()> {
    for extra in [1, METADATA, METADATA + 1, METADATA + 6] {
        let bytes = u64::from(GROUP + extra) * u64::from(BLOCK);
        let file = create(bytes, DiskFs::Ext4)?;
        assert_eq!(file.metadata()?.len(), bytes);
        let mut count = [0; 4];
        file.read_exact_at(&mut count, 1024 + 4)?;
        if extra <= METADATA {
            assert_eq!(u32::from_le_bytes(count), GROUP);
        } else {
            assert_eq!(u32::from_le_bytes(count), GROUP + extra);
            let mut map = [0; BLOCK as usize];
            file.read_exact_at(&mut map, u64::from(GROUP) * u64::from(BLOCK))?;
            for bit in 0..GROUP {
                let occupied = map[(bit / 8) as usize] & (1 << (bit % 8)) != 0;
                assert_eq!(occupied, !(METADATA..extra).contains(&bit));
            }
        }
    }
    Ok(())
}

#[test]
fn uninitialized_group_matches_ext4_checksum() {
    // Group 1 of a 1 GiB mke2fs volume with 4 KiB blocks, 8192 inodes
    // per group, uninit_bg and sparse_super2 with no backup superblocks.
    let uuid = 0x00112233_4455_4677_8899_aabbccddeeffu128.to_be_bytes();
    let mut desc = [0; 32];
    descriptor(&mut desc, &uuid, 1, (1 << 30) / BLOCK, 2);
    assert_eq!(desc[30..32], 0xd3a5_u16.to_le_bytes());
}
