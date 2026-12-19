use super::*;
use flate2::{Compression, write::GzEncoder};

fn gzip(input: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = GzEncoder::new(Vec::new(), Compression::fast());
    out.write_all(input)?;
    out.finish()
}

fn zstd(input: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = zstd::stream::write::Encoder::new(Vec::new(), 1)?;
    out.include_checksum(true)?;
    out.write_all(input)?;
    out.finish()
}

#[test]
fn members_can_split_anywhere_even_in_the_magic() -> io::Result<()> {
    for encode in [gzip, zstd] {
        let mut encoded = encode(b"first")?;
        encoded.extend(encode(b"second")?);
        for split in 1..encoded.len() {
            let input = encoded[..split].chain(&encoded[split..]);
            let mut output = Vec::new();
            copy(input, &mut output, 1024)?;
            assert_eq!(output, b"firstsecond");
        }
        let mut source = tempfile::tempfile()?;
        source.write_all(&encoded)?;
        assert!(compressed(&source)?);
        assert!(unpack(source, tempfile::tempfile()?).is_err());
    }
    Ok(())
}

#[test]
fn concatenated_frames_share_a_limit_and_all_trailers_are_checked() -> io::Result<()> {
    for encode in [gzip, zstd] {
        let mut input = encode(&[7; 1024])?;
        input.extend(encode(&[9; 1024])?);
        copy(&*input, &mut io::sink(), 2048)?;
        assert!(copy(&*input, &mut io::sink(), 2047).is_err());
        for n in 1..=4 {
            assert!(copy(&input[..input.len() - n], &mut io::sink(), 2048).is_err());
        }
        let mut damaged = input.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(copy(&*damaged, &mut io::sink(), 2048).is_err());
        input.extend(b"trailing garbage");
        assert!(copy(&*input, &mut io::sink(), 2048).is_err());
        let overhead = encode(b"tiny")?;
        assert!(copy(&*overhead, &mut io::sink(), overhead.len() as u64 - 1).is_err());
    }
    Ok(())
}

#[test]
fn zstd_skippable_frames_and_window_bounds() -> io::Result<()> {
    let mut bytes = vec![0x50, 0x2a, 0x4d, 0x18, 1, 0, 0, 0, 0xaa];
    bytes.extend(zstd(b"payload")?);
    let mut decoded = Vec::new();
    copy(&*bytes, &mut decoded, 1024)?;
    assert_eq!(decoded, b"payload");
    // Empty raw final block, window descriptor 144 requests 256 MiB.
    let oversized = [0x28, 0xb5, 0x2f, 0xfd, 0, 144, 1, 0, 0];
    assert!(copy(&oversized[..], &mut io::sink(), 1024).is_err());
    Ok(())
}

#[test]
fn copying_plain_streams_and_errors() -> io::Result<()> {
    let bytes = b"test data";
    let mut copied = Vec::new();
    copy(&bytes[..], &mut copied, bytes.len() as u64)?;
    assert_eq!(bytes, &*copied);
    assert!(copy(&bytes[..], &mut io::sink(), bytes.len() as u64 - 1).is_err());
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }
    for input in [bytes.to_vec(), gzip(bytes)?, zstd(bytes)?] {
        let error = copy(input.as_slice().chain(Broken), &mut io::sink(), 1024).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        let mut full = [];
        assert_eq!(
            copy(&*input, &mut &mut full[..], 1024).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
    }
    Ok(())
}
