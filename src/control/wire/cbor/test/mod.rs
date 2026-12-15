use super::*;
use decode::CborError;

// Binary fixtures independent of the encoder, including RFC 8949 Appendix A.
#[test]
fn scalar_and_length_boundaries() -> anyhow::Result<()> {
    use Value::*;
    for (bytes, value) in [
        (b"\x17".as_slice(), Unsigned(23)),
        (b"\x18\x18", Unsigned(24)),
        (b"\x18\xff", Unsigned(255)),
        (b"\x19\x01\x00", Unsigned(256)),
        (b"\x19\xff\xff", Unsigned(65535)),
        (b"\x1a\x00\x01\x00\x00", Unsigned(65536)),
        (b"\x1a\xff\xff\xff\xff", Unsigned(u32::MAX.into())),
        (b"\x1b\x00\x00\x00\x01\x00\x00\x00\x00", Unsigned(1 << 32)),
        (b"\x1b\xff\xff\xff\xff\xff\xff\xff\xff", Unsigned(u64::MAX)),
        (b"\x20", Negative(-1)),
        (b"\x39\x03\xe7", Negative(-1000)),
        (b"\x3b\x7f\xff\xff\xff\xff\xff\xff\xff", Negative(i64::MIN)),
        (b"\xfb\x3f\xf1\x99\x99\x99\x99\x99\x9a", Float(1.1)),
        (b"\x62\xc3\xbc", Text("ü".into())),
        (b"\x43\x00\xfe\xff", Bytes(vec![0, 254, 255])),
        (
            b"\xa1\x61a\x83\xf4\xf5\xf6",
            Map(vec![(
                "a".into(),
                Array(vec![Bool(false), Bool(true), Null]),
            )]),
        ),
    ] {
        let mut decoder = Decoder::default();
        for n in 0..bytes.len() {
            assert_eq!(decoder.next(&bytes[..n])?, None);
        }
        let (decoded, used) = decoder.next(bytes)?.expect("Complete item");
        assert_eq!(used, bytes.len());
        assert_eq!(decoded, value);
        let mut encoded = Vec::new();
        write(&mut encoded, &value)?;
        assert_eq!(encoded, bytes);
    }
    for (bytes, value) in [
        (b"\xf9\x00\x01".as_slice(), 2f64.powi(-24)),
        (b"\xf9\xc4\x00", -4.0),
        (b"\xfa\x47\xc3\x50\x00", 100000.0),
    ] {
        assert_eq!(
            Decoder::default().next(bytes)?,
            Some((Float(value), bytes.len()))
        );
    }
    Ok(())
}

#[test]
fn malformed_and_unsupported_cbor_is_rejected() {
    for bytes in [
        b"\x1c".as_slice(),                      // Reserved additional information
        b"\x1f",                                 // Indefinite integer
        b"\x3b\x80\x00\x00\x00\x00\x00\x00\x00", // Below i64::MIN
        b"\xff",
        b"\x81\xff",
        b"\xa1\x00\xff",
        b"\xbf\x00\xff",
        b"\x5f\x5f\xff\xff",
        b"\x5f\x60\xff",
        b"\x7f\x40\xff",
        b"\x61\xff",
        b"\x7f\x61\xc3\x61\xbc\xff", // UTF-8 split across chunks
        b"\xc0\x60",
        b"\x81\xd9\xd9\xf7\x00",
        b"\xd9\xd9\xf7\xd9\xd9\xf7\x00",
        b"\xf7",
        b"\xf8\x14",
        b"\xf9\xfc\x00",
        b"\xfa\x7f\xc0\x00\x00",
        b"\xfb\x7f\xf0\x00\x00\x00\x00\x00\x00",
    ] {
        assert!(
            matches!(Decoder::default().next(bytes), Err(CborError::Encoding)),
            "{bytes:x?}"
        );
    }
}

#[test]
fn nesting_and_item_limits_apply_to_one_message() -> anyhow::Result<()> {
    let mut decoder = Decoder::default();
    let mut nested = vec![0x81; 16];
    nested.push(0x00);
    assert!(decoder.next(&nested)?.is_some());
    nested.insert(0, 0x81);
    assert!(matches!(
        Decoder::default().next(&nested),
        Err(CborError::Limit)
    ));

    let mut array = vec![0x9f];
    array.resize(16384, 0);
    array.push(0xff);
    for end in 1..array.len() {
        assert!(decoder.next(&array[..end])?.is_none());
    }
    assert!(decoder.next(&array)?.is_some());
    array.insert(1, 0);
    assert!(matches!(decoder.next(&array), Err(CborError::Limit)));
    Ok(())
}
