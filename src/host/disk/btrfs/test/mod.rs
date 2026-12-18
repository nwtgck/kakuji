use super::super::{DiskFs, create};
use super::*;

#[test]
fn crc32c_matches_the_standard_vector_and_default_subvolume_link() {
    assert_eq!(!crc32c(u32::MAX, b"123456789"), 0xe306_9283);
    assert_eq!(crc32c(!1, b"default"), 2378154706);
}

#[test]
fn second_superblock_requires_one_full_sector_past_64_mib() -> io::Result<()> {
    let mirror = 64 << 20;
    for capacity in [mirror, mirror + 4096] {
        let file = create(capacity, DiskFs::Btrfs)?;
        assert_eq!(file.metadata()?.len(), capacity);
        let mut sb = [0; BLOCK as usize];
        file.read_exact_at(&mut sb, 64 << 10)?;
        assert_eq!(&sb[64..72], b"_BHRfS_M");
        assert_eq!(&sb[112..120], &capacity.to_le_bytes());
        assert_eq!(&sb[209..217], &capacity.to_le_bytes());
        if capacity > mirror {
            let mut backup = [0; BLOCK as usize];
            file.read_exact_at(&mut backup, mirror)?;
            put64(&mut sb, 48, mirror);
            checksum(&mut sb);
            assert_eq!(sb, backup);
        }
    }
    Ok(())
}
