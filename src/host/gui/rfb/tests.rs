use super::{
    MAX_RFB_INPUT, PixelFormat, Rect, RfbClient, RfbEvent, VNC_HEIGHT, VNC_WIDTH, VncPassword,
};
use std::io;

const BANNER: &[u8] = b"RFB 003.008\n";
const REQUEST: [u8; 10] = [3, 0, 0, 0, 0, 0, 5, 0, 2, 208];
const FULL: Rect = Rect {
    x: 0,
    y: 0,
    width: VNC_WIDTH,
    height: VNC_HEIGHT,
};
const SERVER_INIT: &[u8] = &[
    5, 0, 2, 208, // 1280 x 720
    32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 6, b'K', b'a', b'k', b'u',
    b'j', b'i',
];

fn connected() -> RfbClient<'static> {
    let mut out = vec![];
    let mut client = RfbClient::new(&mut out, None);
    assert_eq!(client.consume(BANNER, &mut out).unwrap(), (12, None));
    assert_eq!(client.consume(&[1], &mut out).unwrap(), (1, None));
    assert_eq!(
        client.consume(&[0], &mut out).unwrap(),
        (1, Some(RfbEvent::Ready))
    );
    client
}

fn message(client: &mut RfbClient, bytes: &[u8]) -> Option<RfbEvent> {
    let mut out = vec![];
    let (used, event) = client.consume(bytes, &mut out).unwrap();
    assert_eq!(used, bytes.len());
    assert!(out.is_empty());
    event
}

#[test]
fn none_security_uses_the_negotiated_version() {
    for (version, selection, result) in [
        (b"RFB 003.003\n", false, false),
        (b"RFB 003.005\n", false, false),
        (b"RFB 003.007\n", true, false),
        (b"RFB 003.008\n", true, true),
    ] {
        let mut out = vec![];
        let mut client = RfbClient::new(&mut out, None);
        assert_eq!(out, BANNER);
        out.clear();
        for prefix in 0..12 {
            assert_eq!(
                client.consume(&version[..prefix], &mut out).unwrap(),
                (0, None)
            );
            assert!(out.is_empty());
        }
        assert_eq!(client.consume(version, &mut out).unwrap(), (12, None));
        if selection {
            assert_eq!(out, [1, 1]);
            out.clear();
            assert_eq!(client.consume(&[1], &mut out).unwrap(), (1, None));
            if result {
                assert_eq!(out, [0; 4]);
            } else {
                assert!(out.is_empty());
            }
        } else {
            assert_eq!(out, [0, 0, 0, 1]);
        }
        out.clear();
        assert_eq!(
            client.consume(&[1, 3], &mut out).unwrap(),
            (1, Some(RfbEvent::Ready))
        );
        assert_eq!(out, SERVER_INIT);
    }
}

#[test]
fn password_mode_requires_vnc_authentication_in_every_version() {
    let password = VncPassword::new(b"test").unwrap();
    for version in [b"RFB 003.003\n", b"RFB 003.007\n", b"RFB 003.008\n"] {
        let mut out = vec![];
        let mut client = RfbClient::new(&mut out, Some(&password));
        out.clear();
        assert_eq!(client.consume(version, &mut out).unwrap(), (12, None));
        if version == b"RFB 003.003\n" {
            assert_eq!(out.len(), 4 + 16);
            assert_eq!(&out[..4], &2_u32.to_be_bytes());
        } else {
            assert_eq!(out, [1, 2]);
            out.clear();
            assert_eq!(client.consume(&[2], &mut out).unwrap(), (1, None));
            assert_eq!(out.len(), 16);
        }
        out.clear();
        for prefix in 0..16 {
            assert_eq!(
                client.consume(&[0; 16][..prefix], &mut out).unwrap(),
                (0, None)
            );
            assert!(out.is_empty());
        }
        // A response followed immediately by ClientInit cannot open a
        // session after authentication failed.
        assert_eq!(client.consume(&[0; 17], &mut out).unwrap(), (16, None));
        assert!(client.rejected());
        assert_eq!(client.consume(&[0], &mut out).unwrap(), (0, None));
        assert_eq!(&out[..4], &1_u32.to_be_bytes());
        if version == b"RFB 003.008\n" {
            assert_eq!(&out[4..8], &21_u32.to_be_bytes());
            assert_eq!(&out[8..], b"Authentication failed");
        } else {
            assert_eq!(out.len(), 4);
        }
    }
}

#[test]
fn password_mode_never_offers_none() {
    let password = VncPassword::new(b"test").unwrap();
    for version in [b"RFB 003.007\n", b"RFB 003.008\n"] {
        let mut out = vec![];
        let mut client = RfbClient::new(&mut out, Some(&password));
        client.consume(version, &mut out).unwrap();
        assert_eq!(&out[12..], &[1, 2]);
        assert!(client.consume(&[1], &mut out).is_err());
    }
}

#[test]
fn rejects_bad_envelopes_and_unoffered_security() {
    for bytes in [b"RFB 003.0A8\n", b"bad 003.008\n", b"RFB 003.008\r"] {
        let mut out = vec![];
        let mut client = RfbClient::new(&mut out, None);
        assert_eq!(
            client.consume(bytes, &mut out).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    let mut out = vec![];
    let mut client = RfbClient::new(&mut out, None);
    client.consume(BANNER, &mut out).unwrap();
    assert!(client.consume(&[2], &mut out).is_err());
    let mut client = connected();
    assert!(client.consume(&[250], &mut out).is_err());
    assert!(
        client
            .consume(&[6, 0, 0, 0, 255, 255, 255, 255], &mut out)
            .is_err()
    );
}

#[test]
fn every_fragment_size_including_pipelined_handshake() {
    let bytes = [
        BANNER,
        &[1, 1],
        &[0, 9, 8, 7], // arbitrary padding in SetPixelFormat
        &PixelFormat::DEFAULT_BYTES,
        &[2, 0, 0, 2, 0, 0, 0, 16, 255, 255, 255, 33], // no explicit Raw
        &[6, 1, 2, 3, 0, 0, 0, 3, 3, 4, 5],            // clipboard data cannot become input
        &[2, 1, 0, 0],
        &[6, 0, 0, 0, 0, 0, 0, 0],
        &REQUEST,
    ]
    .concat();
    for chunk in 1..=bytes.len() {
        let mut out = vec![];
        let mut client = RfbClient::new(&mut out, None);
        let mut buffered = vec![];
        let mut events = vec![];
        for piece in bytes.chunks(chunk) {
            buffered.extend_from_slice(piece);
            loop {
                let (used, event) = client.consume(&buffered, &mut out).unwrap();
                if used == 0 {
                    assert!(event.is_none());
                    break;
                }
                events.extend(event);
                buffered.drain(..used);
            }
        }
        assert!(buffered.is_empty());
        assert_eq!(
            events,
            [
                RfbEvent::Ready,
                RfbEvent::Request {
                    incremental: false,
                    area: FULL
                }
            ]
        );
        assert_eq!(out, [BANNER, &[1, 1, 0, 0, 0, 0], SERVER_INIT].concat());
    }
}

#[test]
fn discard_long_clipboard_and_large_encoding_list_across_bounded_reads() {
    let mut client = connected();
    let chunk = vec![0xff; MAX_RFB_INPUT];
    // 65535 encodings and one MiB of clipboard data. No full-message buffer.
    assert_eq!(message(&mut client, &[2, 0, 255, 255]), None);
    for _ in 0..3 {
        message(&mut client, &chunk);
    }
    message(&mut client, &chunk[..MAX_RFB_INPUT - 4]);
    message(&mut client, &[6, 0, 0, 0, 0, 16, 0, 0]);
    for _ in 0..16 {
        message(&mut client, &chunk);
    }
    assert_eq!(
        message(&mut client, &REQUEST),
        Some(RfbEvent::Request {
            incremental: false,
            area: FULL
        })
    );
}

#[test]
fn fragmented_set_encodings_takes_effect_only_after_the_last_id() {
    let mut client = connected();
    let mut out = vec![];
    message(&mut client, &[2, 0, 0, 2]);
    message(&mut client, &(-239_i32).to_be_bytes());
    client.encode(&[], &[], &mut out).unwrap();
    assert_eq!(out, [0; 4]);
    out.clear();
    message(&mut client, &[0; 4]);
    client.encode(&[], &[], &mut out).unwrap();
    assert_eq!(out[..4], [0, 0, 0, 1]);
    assert_eq!(out[12..16], (-239_i32).to_be_bytes());
    out.clear();
    message(&mut client, &[2, 0, 0, 1]);
    message(&mut client, &(-239_i32).to_be_bytes());
    message(&mut client, &[2, 0, 0, 0]);
    client.encode(&[], &[], &mut out).unwrap();
    assert_eq!(out, [0; 4]);
}

#[test]
fn requests_clip_without_wrapping_coordinates_or_extents() {
    let mut client = connected();
    for (x, y, width, height, area) in [
        (
            1278,
            719,
            65535,
            65535,
            Rect {
                x: 1278,
                y: 719,
                width: 2,
                height: 1,
            },
        ),
        (
            65535,
            65535,
            2,
            2,
            Rect {
                x: 1280,
                y: 720,
                width: 0,
                height: 0,
            },
        ),
        (
            0,
            10,
            0,
            16,
            Rect {
                x: 0,
                y: 10,
                width: 0,
                height: 16,
            },
        ),
    ] {
        let mut bytes = vec![3, 2];
        for value in [x as u16, y as u16, width as u16, height as u16] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        assert_eq!(
            message(&mut client, &bytes),
            Some(RfbEvent::Request {
                incremental: true,
                area
            })
        );
    }
}

fn frame() -> Vec<u8> {
    vec![0; usize::from(VNC_WIDTH) * usize::from(VNC_HEIGHT) * 4]
}

fn set_format(client: &mut RfbClient, format: [u8; 16]) {
    let mut msg = vec![0; 4];
    msg.extend_from_slice(&format);
    assert!(message(client, &msg).is_none());
}

#[test]
fn true_color_converts_depth_channel_order_and_byte_order() {
    let mut buf = frame();
    buf[..4].copy_from_slice(&[255, 128, 0, 127]);
    let mut client = connected();
    let area = Rect {
        width: 1,
        height: 1,
        ..FULL
    };
    assert_eq!(
        PixelFormat::parse(&SERVER_INIT[4..20]).unwrap(),
        PixelFormat::DEFAULT
    );
    for (format, expected) in [
        (PixelFormat::DEFAULT_BYTES, &[0, 128, 255, 0][..]),
        (
            [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0],
            &[255, 128, 0, 0],
        ),
        (
            [32, 24, 1, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0],
            &[0, 255, 128, 0],
        ),
        (
            [16, 16, 0, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0],
            &[0, 252],
        ),
        (
            [16, 16, 1, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0],
            &[252, 0],
        ),
        ([8, 8, 0, 1, 0, 7, 0, 7, 0, 3, 0, 3, 6, 0, 0, 0], &[39]),
        ([8, 6, 0, 1, 0, 3, 0, 3, 0, 3, 4, 2, 0, 0, 0, 0], &[56]),
    ] {
        set_format(&mut client, format);
        let mut out = vec![];
        client.encode(&buf, &[area], &mut out).unwrap();
        assert_eq!(out[0..16], [0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0]);
        assert_eq!(&out[16..], expected);
    }
}

#[test]
fn rejects_invalid_pixel_width_masks_and_shift_before_encoding() {
    for (field, value) in [
        (0, 24),
        (1, 33),
        (1, 0),
        (3, 0),
        (5, 0),
        (7, 254),
        (10, 255),
        (10, 25),
        (11, 7),
        (12, 8),
    ] {
        let mut data = vec![0; 4];
        data.extend_from_slice(&PixelFormat::DEFAULT_BYTES);
        data[4 + field] = value;
        assert!(
            connected().consume(&data, &mut vec![]).is_err(),
            "invalid pixel field {field}"
        );
    }
}

#[test]
fn multiple_raw_rectangles_keep_guest_stride_and_wire_order() {
    let mut buf = frame();
    let width = usize::from(VNC_WIDTH);
    for (n, pixel) in [1, 2, 1 + width, 2 + width, width * 720 - 1]
        .into_iter()
        .enumerate()
    {
        buf[pixel * 4] = n as u8 + 1;
    }
    let mut client = connected();
    let mut out = vec![77];
    client
        .encode(
            &buf,
            &[
                Rect {
                    x: 1,
                    y: 0,
                    width: 2,
                    height: 2,
                },
                Rect {
                    x: 1279,
                    y: 719,
                    width: 1,
                    height: 1,
                },
            ],
            &mut out,
        )
        .unwrap();
    assert_eq!(
        out,
        [
            77, 0, 0, 0, 2, 0, 1, 0, 0, 0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0,
            0, 0, 4, 0, 4, 255, 2, 207, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 5, 0
        ]
    );
    out.clear();
    client.encode(&[], &[], &mut out).unwrap();
    assert_eq!(out, [0; 4]);
    out.clear();
    client.encode(&buf, &[FULL], &mut out).unwrap();
    assert_eq!(out.len(), 16 + buf.len());
    assert_eq!(&out[out.len() - 4..], &[0, 0, 5, 0]);
}

#[test]
fn invalid_geometry_or_excessive_area_does_not_append_a_partial_reply() {
    let buf = frame();
    let mut out = vec![7];
    let mut client = connected();
    for area in [
        Rect { x: 65535, ..FULL },
        Rect { height: 0, ..FULL },
        Rect {
            height: 721,
            ..FULL
        },
        Rect { y: 1, ..FULL },
    ] {
        assert!(client.encode(&buf, &[area], &mut out).is_err());
    }
    assert!(client.encode(&buf, &[FULL, FULL], &mut out).is_err());
    assert!(client.encode(&buf[..3], &[FULL], &mut out).is_err());
    let row = Rect { height: 1, ..FULL };
    let strips: [_; 65] = std::array::from_fn(|y| Rect { y: y as u16, ..row });
    assert!(client.encode(&buf, &strips, &mut out).is_err());
    assert_eq!(out, [7]);
    client.encode(&buf, &strips[..64], &mut out).unwrap();
    assert_eq!(&out[1..5], &[0, 0, 0, 64]);
    assert_eq!(out.len(), 5 + (12 + 1280 * 4) * 64);
}

#[test]
fn cursor_is_opt_in_and_uses_the_negotiated_format_once() {
    let mut client = connected();
    set_format(
        &mut client,
        [8, 8, 0, 1, 0, 7, 0, 7, 0, 3, 0, 3, 6, 0, 0, 0],
    );
    message(&mut client, &[2, 0, 0, 1]);
    message(&mut client, &(-239_i32).to_be_bytes());
    let mut out = vec![];
    let buf = frame();
    let area = Rect {
        width: 1,
        height: 1,
        ..FULL
    };
    client.encode(&buf, &[area], &mut out).unwrap();
    assert_eq!(out.len(), 4 + 12 + 1 + 12 + 96 + 12);
    assert_eq!(out[3], 2);
    assert_eq!(&out[17..25], &[0, 0, 0, 0, 0, 8, 0, 12]);
    assert_eq!(&out[25..29], &(-239_i32).to_be_bytes());
    assert_eq!(out[29 + 17], 255);
    assert_eq!(&out[out.len() - 12..out.len() - 9], &[0x80, 0xc0, 0xe0]);
    out.clear();
    client.encode(&buf, &[area], &mut out).unwrap();
    assert_eq!(out.len(), 17);
    assert_eq!(out[3], 1);
}

fn keys(client: &mut RfbClient, key: u32, down: bool) -> Vec<(u32, bool)> {
    let mut bytes = vec![4, u8::from(down), 0, 0];
    bytes.extend_from_slice(&key.to_be_bytes());
    match message(client, &bytes) {
        Some(RfbEvent::Keys(keys)) => keys.into_iter().collect(),
        None => vec![],
        _ => panic!("unexpected event"),
    }
}

#[test]
fn keysyms_cover_ascii_and_preserve_control_and_physical_shift() {
    let mut client = connected();
    for c in 32..=126 {
        assert!(!keys(&mut client, c, true).is_empty(), "ASCII {c}");
        assert_eq!(keys(&mut client, c, false).len(), 1);
    }
    assert_eq!(keys(&mut client, 0xffe3, true), [(29, true)]);
    assert_eq!(keys(&mut client, 'a' as u32, true), [(30, true)]);
    assert_eq!(
        keys(&mut client, 'A' as u32, true),
        [(42, true), (30, true), (42, false)]
    );
    assert_eq!(
        keys(&mut client, 0x0100_0021, true),
        [(42, true), (2, true), (42, false)]
    );
    assert_eq!(
        keys(&mut client, 0xfe20, true),
        [(42, true), (15, true), (42, false)]
    );
    assert_eq!(keys(&mut client, 0xffe2, true), [(54, true)]);
    assert_eq!(keys(&mut client, '?' as u32, true), [(53, true)]);
    assert_eq!(keys(&mut client, 0xffe1, true), [(42, true)]);
    assert_eq!(
        keys(&mut client, '1' as u32, true),
        [(42, false), (54, false), (2, true), (54, true), (42, true)]
    );
    assert_eq!(keys(&mut client, 0xff51, true), [(105, true)]);
    assert_eq!(keys(&mut client, 0xffe2, false), [(54, false)]);
    assert_eq!(keys(&mut client, 0xffe1, false), [(42, false)]);
    assert_eq!(keys(&mut client, 0xffe3, false), [(29, false)]);
    assert!(keys(&mut client, 0x0100_65e5, true).is_empty());
    assert_eq!(keys(&mut client, 0xffc9, true), [(88, true)]);
}

#[test]
fn shift_space_preserves_the_modifier_for_shortcuts() {
    let mut client = connected();
    for (keysym, code) in [(0xffe1, 42), (0xffe2, 54)] {
        assert_eq!(keys(&mut client, keysym, true), [(code, true)]);
        for space in [0x20, 0x0100_0020, 0xff80] {
            assert_eq!(keys(&mut client, space, true), [(57, true)]);
            assert_eq!(keys(&mut client, space, false), [(57, false)]);
        }
        assert_eq!(keys(&mut client, keysym, false), [(code, false)]);
    }
}

#[test]
fn numeric_keypad_symbols_do_not_require_guest_num_lock() {
    let mut client = connected();
    assert!(keys(&mut client, 0xff7f, true).is_empty()); // NumLock
    for (symbol, code) in [
        (0xffb0, 11),
        (0xffb1, 2),
        (0xffb9, 10),
        (0xffae, 52),
        (0xff9c, 107),
    ] {
        assert_eq!(keys(&mut client, symbol, true), [(code, true)]);
        assert_eq!(keys(&mut client, symbol, false), [(code, false)]);
    }
}

#[test]
fn pointer_masks_track_only_wheel_press_edges() {
    let mut client = connected();
    for (mask, buttons, horizontal, vertical) in [
        (0b0000_1101, 5, 0, -1),
        (0b0000_1101, 5, 0, 0),
        (2, 2, 0, 0),
        (0b0101_0010, 2, 1, 1),
        (0b0010_0000, 0, -1, 0),
        (0, 0, 0, 0),
    ] {
        assert_eq!(
            message(&mut client, &[5, mask, 255, 255, 255, 255]),
            Some(RfbEvent::Pointer {
                x: 1279,
                y: 719,
                buttons,
                horizontal,
                vertical
            })
        );
    }
}

#[test]
fn fresh_connection_resets_keys_pointer_format_and_cursor() {
    let mut old = connected();
    keys(&mut old, 0xffe1, true);
    message(&mut old, &[5, 8, 0, 0, 0, 0]);
    set_format(&mut old, [8, 8, 0, 1, 0, 7, 0, 7, 0, 3, 0, 3, 6, 0, 0, 0]);
    message(&mut old, &[2, 0, 0, 1]);
    message(&mut old, &(-239_i32).to_be_bytes());
    let mut client = connected();
    assert_eq!(keys(&mut client, 'x' as u32, true), [(45, true)]);
    assert_eq!(
        message(&mut client, &[5, 8, 0, 0, 0, 0]),
        Some(RfbEvent::Pointer {
            x: 0,
            y: 0,
            buttons: 0,
            horizontal: 0,
            vertical: -1
        })
    );
    let mut out = vec![];
    client
        .encode(
            &frame(),
            &[Rect {
                width: 1,
                height: 1,
                ..FULL
            }],
            &mut out,
        )
        .unwrap();
    assert_eq!(out.len(), 20);
}
