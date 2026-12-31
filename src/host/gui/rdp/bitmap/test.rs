use super::{
    BATCH, Bitmap, DisplayMode, HEADER, MAX_PAYLOAD, Protocol, Rect, Scene, Strips, encode, stride,
};
use crate::host::gui::rdp::protocol::{Event, connection_frames, refresh_frame};

#[test]
fn inclusive_bottom_up_rectangles_include_row_padding_in_length() {
    let rect = Rect {
        x: 1,
        y: 1,
        width: 1,
        height: 2,
    };
    let mut pixels = [0xde; 36];
    pixels[16..20].copy_from_slice(&[255, 0, 0, 255]);
    pixels[28..32].copy_from_slice(&[0, 255, 255, 255]);
    let mut out = Vec::new();
    for (depth, bottom_up) in [
        (24, [255, 255, 0, 0, 0, 0, 255, 0]),
        (16, [0xff, 0x07, 0, 0, 0, 0xf8, 0, 0]),
    ] {
        encode(&mut out, 3, &pixels, rect, depth);
        let words = out[..HEADER]
            .chunks_exact(2)
            .map(|w| u16::from_le_bytes(w.try_into().unwrap()))
            .collect::<Vec<_>>();
        assert_eq!(words, [1, 1, 1, 1, 1, 2, 1, 2, depth, 0, 8]);
        assert_eq!(out[HEADER..], bottom_up);
    }
}

#[test]
fn wide_rows_cover_every_pixel_once_within_the_packet_limit() {
    for depth in [16, 24] {
        let mut strips = Strips::new(Rect {
            x: 0,
            y: 9,
            width: 8192,
            height: 13,
        });
        let mut coverage = vec![0; 8192 * 13];
        while let Some(r) = strips.next(depth, 8192) {
            assert!(r.width > 0 && r.x + r.width <= 8192);
            assert!(r.height > 0 && r.y >= 9 && r.y + r.height <= 22);
            assert!(HEADER + stride(r.width, depth) * usize::from(r.height) <= MAX_PAYLOAD);
            for y in r.y..r.y + r.height {
                let start = usize::from(y - 9) * 8192 + usize::from(r.x);
                for pixel in &mut coverage[start..start + usize::from(r.width)] {
                    *pixel += 1;
                }
            }
        }
        assert!(coverage.iter().all(|n| *n == 1));
    }
}

#[test]
fn pending_output_limits_painting_and_resume_refreshes_once() {
    check_backpressure(false);
    check_backpressure(true);
}

fn request(
    protocol: &mut Protocol,
    bitmap: &Bitmap,
    scene: &mut Scene,
    requested: &[[u16; 4]],
) -> std::io::Result<()> {
    let pdu = refresh_frame(requested);
    let (_, event) = protocol.receive(&pdu, &mut Vec::new()).unwrap().unwrap();
    let Event::Refresh(areas) = event else {
        panic!("expected Refresh Rect")
    };
    bitmap.refresh(areas, scene)
}

fn check_backpressure(compression: bool) {
    let mode = DisplayMode {
        logical_width: 1280,
        logical_height: 720,
        width: 1280,
        height: 720,
        density_120: 120,
    };
    let mut scene = Scene::with_mode(mode);
    let mut bitmap = Bitmap::new(mode);
    let mut protocol = Protocol::new(mode.width, mode.height);
    let mut frames = connection_frames();
    // Confirm Active ends in the bitmap capabilities. Four finalization
    // PDUs follow. Preserve the existing minimal client's raw-only path.
    let confirm = frames.iter_mut().rev().nth(4).unwrap();
    let field = confirm.len() - 8;
    confirm[field] = u8::from(compression);
    for packet in frames {
        protocol.receive(&packet, &mut Vec::new()).unwrap().unwrap();
    }
    assert_eq!(protocol.bitmap_compression(), compression);
    let mut output = Vec::new();
    bitmap.update(&protocol, &mut scene, &mut output).unwrap();
    assert!(bitmap.pending());
    assert!(!output.is_empty() && output.len() <= BATCH * (MAX_PAYLOAD + 33));
    let first = output.clone();
    bitmap.update(&protocol, &mut scene, &mut output).unwrap();
    assert_eq!(output, first);
    bitmap.suppress(true);
    assert!(!bitmap.pending());
    output.clear();
    bitmap.update(&protocol, &mut scene, &mut output).unwrap();
    assert!(output.is_empty());
    bitmap.suppress(false);
    assert!(bitmap.pending());
    bitmap.update(&protocol, &mut scene, &mut output).unwrap();
    assert_eq!(output, first);
    // Refreshes arriving before completion must not restart a slow frame.
    // The final four pixels of its last row are resent once. An entirely
    // off-screen area cannot enlarge that request.
    for _ in 0..2 {
        request(
            &mut protocol,
            &bitmap,
            &mut scene,
            &[[1279, 719, u16::MAX, u16::MAX], [1280, 0, 1280, 0]],
        )
        .unwrap();
    }
    let mut bytes = 0;
    for _ in 0..40 {
        bytes += output.len();
        output.clear();
        bitmap.update(&protocol, &mut scene, &mut output).unwrap();
        if output.is_empty() {
            break;
        }
    }
    assert!(!bitmap.pending() && output.is_empty());
    let packets = 720 / 4;
    // 32 transport bytes + bitmap and compressed headers + a single
    // MEGA_MEGA Color Run of 5120 black pixels.
    let packet_size = if compression {
        32 + HEADER + 8 + 3 + 3
    } else {
        33 + HEADER + 1280 * 4 * 3
    };
    assert_eq!(bytes, packets * packet_size + 32 + HEADER + 4 * 3);
    request(
        &mut protocol,
        &bitmap,
        &mut scene,
        &[[10, 20, 12, 21], [14, 19, 15, 20]],
    )
    .unwrap();
    assert_eq!(
        scene.take_damage(),
        Some(Rect {
            x: 10,
            y: 19,
            width: 6,
            height: 3
        })
    );
    request(&mut protocol, &bitmap, &mut scene, &[[4, 2, 3, 2]]).unwrap_err();
    assert_eq!(scene.take_damage(), None);
}

#[test]
fn odd_widths_pack_full_and_partial_updates_inside_the_desktop() {
    for depth in [16, 24] {
        for screen in [1u16, 2, 3, 4, 5, 7, 600, 601, 1279, 8191] {
            for (x, width) in [
                (0, screen),
                (0, 1),
                (screen - 1, 1),
                (screen / 2, screen - screen / 2),
            ] {
                let mut strips = Strips::new(Rect {
                    x,
                    y: 0,
                    width,
                    height: 9,
                });
                let mut coverage = vec![false; usize::from(screen) * 9];
                while let Some(r) = strips.next(depth, screen) {
                    assert!(r.x + r.width <= screen && r.y + r.height <= 9);
                    let packed = usize::from(r.width) * usize::from(depth / 8);
                    assert!(r.height == 1 || packed == stride(r.width, depth));
                    assert!(HEADER + stride(r.width, depth) * usize::from(r.height) <= MAX_PAYLOAD);
                    for row in r.y..r.y + r.height {
                        let start = usize::from(row) * usize::from(screen) + usize::from(r.x);
                        coverage[start..start + usize::from(r.width)].fill(true);
                    }
                }
                for row in coverage.chunks_exact(usize::from(screen)) {
                    assert!(
                        row[usize::from(x)..usize::from(x + width)]
                            .iter()
                            .all(|seen| *seen)
                    );
                }
            }
        }
    }
}

// Reconstruct each order independently from the bytes sent to the client.
fn unpack(data: &[u8], bytes: usize) -> Vec<u8> {
    let word = |i| usize::from(u16::from_le_bytes([data[i], data[i + 1]]));
    assert_eq!(word(18), 1);
    assert_eq!(word(20), data.len() - 22);
    assert_eq!(word(22), 0);
    assert_eq!(word(24), data.len() - 30);
    assert_eq!(word(26), word(12));
    assert_eq!(word(26) % 4, 0);
    let mut pos = 30;
    let mut out = Vec::new();
    while pos < data.len() {
        let tag = data[pos];
        pos += 1;
        let (order, n) = match tag {
            0xf3 | 0xf4 => {
                pos += 2;
                (tag & 15, word(pos - 2))
            }
            0x60 | 0x80 => {
                pos += 1;
                (tag >> 5, 32 + usize::from(data[pos - 1]))
            }
            0x61..=0x7f | 0x81..=0x9f => (tag >> 5, usize::from(tag & 31)),
            _ => panic!("unexpected RLE tag {tag:x}"),
        };
        if order == 3 {
            out.extend(data[pos..pos + bytes].repeat(n));
            pos += bytes;
        } else {
            out.extend_from_slice(&data[pos..pos + n * bytes]);
            pos += n * bytes;
        }
    }
    assert_eq!(word(28), out.len());
    out
}

#[test]
fn both_color_orders_roundtrip_all_three_length_forms() {
    let r = Rect {
        x: 0,
        y: 0,
        width: 1024,
        height: 1,
    };
    let (mut raw, mut scratch) = (Vec::new(), Vec::new());
    for depth in [16, 24] {
        for n in [2, 31, 32, 287, 288, 300] {
            let mut rgba = [255; 4].repeat(n);
            for i in 0..n {
                rgba.extend([0, 0, (i as u8).wrapping_mul(8), 255]);
            }
            rgba.resize(4096, 255);
            encode(&mut raw, 1024, &rgba, r, depth);
            let packed = super::rle::smaller(&raw, &mut scratch, r.width, depth).unwrap();
            assert!(packed.len() < raw.len());
            assert_eq!(unpack(packed, usize::from(depth / 8)), raw[HEADER..]);
        }
    }
}

#[test]
fn tiny_noisy_or_larger_encodings_keep_the_original_bytes() {
    let r = Rect {
        x: 0,
        y: 0,
        width: 128,
        height: 1,
    };
    let (mut raw, mut scratch) = (Vec::new(), Vec::new());
    for depth in [16, 24] {
        let mut pixels = (0..128u8)
            .flat_map(|i| [i.wrapping_mul(8), i, 0, 255])
            .collect::<Vec<_>>();
        encode(&mut raw, 128, &pixels, r, depth);
        assert!(super::rle::smaller(&raw, &mut scratch, r.width, depth).is_none());
        let tiny = Rect { width: 4, ..r };
        encode(&mut raw, 128, &[0; 16], tiny, depth);
        assert!(super::rle::smaller(&raw, &mut scratch, tiny.width, depth).is_none());
        // One repeated pair makes the sample succeed. The rest is literal
        // data, so the result must still fall back to the original packet.
        pixels.copy_within(..4, 4);
        encode(&mut raw, 128, &pixels, r, depth);
        assert!(super::rle::smaller(&raw, &mut scratch, r.width, depth).is_none());
    }
}
