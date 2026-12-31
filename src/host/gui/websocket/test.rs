use super::{
    BrowserOutput, ClientAction, ClientDecoder, MAX_RECORD, ProtocolError, RecordEncoder, close,
};

fn masked(opcode: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![opcode];
    match data.len() {
        n @ 0..=125 => bytes.push(0x80 | n as u8),
        n @ 126..=65535 => {
            bytes.push(0xfe);
            bytes.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            bytes.push(0xff);
            bytes.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    let mask = [0x41, 0x22, 0xee, 0x87];
    bytes.extend_from_slice(&mask);
    bytes.extend(data.iter().enumerate().map(|(i, byte)| byte ^ mask[i % 4]));
    bytes
}

#[test]
fn guest_records_span_packets_and_share_a_packet() {
    let mut encoder = RecordEncoder::default();
    let mut wire = BrowserOutput::default();
    for byte in b"\x06\0\0\0" {
        encoder.encode(&[*byte], &mut wire).unwrap();
        assert!(wire.is_empty());
        assert!(!encoder.complete());
    }
    encoder.encode(b"pi", &mut wire).unwrap();
    encoder.encode(b"x", &mut wire).unwrap();
    encoder.encode(b"els\x02\0\0\0ok", &mut wire).unwrap();
    assert!(encoder.complete());
    assert_eq!(wire.bytes, b"\x02\x02pi\0\x01x\x80\x03els\x82\x02ok");
}

#[test]
fn large_surface_does_not_allocate_a_record_sized_buffer() {
    let mut encoder = RecordEncoder::default();
    let mut wire = BrowserOutput::default();
    encoder
        .encode(&(MAX_RECORD as u32).to_le_bytes(), &mut wire)
        .unwrap();
    encoder.encode(&[2; 1024], &mut wire).unwrap();
    assert_eq!(wire.len(), 1028);
    assert_eq!(&wire.bytes[..4], b"\x02\x7e\x04\x00");
    assert!(!encoder.complete());
    for (n, error) in [
        (0_u32, ProtocolError::Invalid),
        (MAX_RECORD as u32 + 1, ProtocolError::TooLarge),
    ] {
        assert_eq!(
            RecordEncoder::default().encode(&n.to_le_bytes(), &mut wire),
            Err(error)
        );
    }
}

#[test]
fn browser_input_streams_across_header_payload_and_mask_boundaries() {
    for size in [1, 125, 126, 65535, 65536] {
        let mut decoder = ClientDecoder::default();
        let data = vec![19; size];
        let mut input = masked(0x82, &data);
        let mut records = Vec::new();
        let mut replies = BrowserOutput::default();
        for chunk in input.chunks_mut(3) {
            assert_eq!(
                decoder.decode(chunk, &mut records, &mut replies),
                Ok(ClientAction::Continue)
            );
        }
        assert_eq!(&records[..4], &(size as u32).to_le_bytes());
        assert_eq!(&records[4..], data);
        assert!(replies.is_empty());
        assert!(decoder.fragments.is_empty());
    }
}

#[test]
fn fragmented_messages_can_have_interleaved_control_frames() {
    let frames = [
        masked(0x82, b"1"),
        masked(0x02, b""),
        masked(0, b"abc"),
        masked(0x89, b"ping"),
        masked(0x8a, b"ignored"),
        masked(0x80, b"def"),
        masked(0x88, b"\x03\xe8bye"),
        masked(0x82, b"after close"),
    ]
    .concat();
    for split in 1..=frames.len() {
        let mut decoder = ClientDecoder::default();
        let mut records = Vec::new();
        let mut replies = BrowserOutput::default();
        let mut closed = false;
        for chunk in frames.clone().chunks_mut(split) {
            let mut out = Vec::new();
            let action = decoder.decode(chunk, &mut out, &mut replies).unwrap();
            records.extend_from_slice(&out);
            if action == ClientAction::Close {
                closed = true;
                break;
            }
        }
        assert!(closed);
        assert_eq!(records, b"\x01\0\0\0\x31\x06\0\0\0abcdef");
        assert_eq!(replies.bytes, b"\x8a\x04ping\x88\x05\x03\xe8bye");
    }
}

#[test]
fn browser_frames_require_masking_valid_control_data_and_canonical_lengths() {
    for (mut input, code) in [
        (vec![0x82, 1, 1, 2, 3, 4, 5], 1002),
        (vec![0x89, 0], 1002),
        (masked(0xc2, b"rsv"), 1002),
        (masked(0x83, b"opcode"), 1002),
        (masked(0x81, b"text"), 1003),
        (masked(0x82, b""), 1002),
        (masked(0x80, b"no start"), 1002),
        ([masked(2, b"a"), masked(0x82, b"b")].concat(), 1002),
        (masked(0x09, b"fragmented control"), 1002),
        (masked(0x89, &[0; 126]), 1002),
        (masked(0x88, &[1]), 1002),
        (masked(0x88, &1005_u16.to_be_bytes()), 1002),
        (masked(0x88, b"\x03\xe8\xff"), 1007),
        (vec![0x82, 0xfe, 0, 1, 0, 0, 0, 0], 1002),
        (vec![0x82, 0xff, 0, 0, 0, 0, 0, 0, 0, 126, 0, 0, 0, 0], 1002),
    ] {
        let mut records = Vec::new();
        let mut replies = BrowserOutput::default();
        let err = ClientDecoder::default()
            .decode(&mut input, &mut records, &mut replies)
            .unwrap_err();
        assert_eq!(err.close_code(), code);
        assert!(records.is_empty() && replies.is_empty());
        close(&mut replies, code);
        assert_eq!(&replies.bytes[..2], b"\x88\x02");
    }
}

#[test]
fn overlarge_client_messages_are_rejected_before_allocation() {
    for fragmented in [false, true] {
        let mut decoder = ClientDecoder::default();
        let mut records = Vec::new();
        let mut replies = BrowserOutput::default();
        if fragmented {
            decoder
                .decode(&mut masked(2, b"x"), &mut records, &mut replies)
                .unwrap();
        }
        let mut header = vec![if fragmented { 0x80 } else { 0x82 }, 0xff];
        let size = MAX_RECORD + usize::from(!fragmented);
        header.extend_from_slice(&(size as u64).to_be_bytes());
        header.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            decoder.decode(&mut header, &mut records, &mut replies),
            Err(ProtocolError::TooLarge)
        );
        assert!(records.is_empty() && decoder.fragments.capacity() < 1024);
    }
}
