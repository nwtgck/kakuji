//! [MS-RDPBCGR] 2.2.9.1.1.3.1.2.3–4. Interleaved RLE using only
//! Color Run and Color Image. Neither depends on the previous scanline.
use super::{HEADER, MAX_PAYLOAD};

const COLOR_RUN: u8 = 3;
const COLOR_IMAGE: u8 = 4;
const COMPRESSED_HEADER: usize = 8;

/// Both forms use the same strips. Never grow one beyond its raw size.
pub(super) fn smaller<'a>(
    raw: &[u8],
    out: &'a mut Vec<u8>,
    width: u16,
    depth: u16,
) -> Option<&'a [u8]> {
    let pixels = &raw[HEADER..];
    if !width.is_multiple_of(4) || pixels.len() < 256 {
        return None;
    }
    // Skip noisy images early. A missed run only costs compression ratio.
    let bytes = usize::from(depth / 8);
    let step = (pixels.len() / bytes - 1) / 32;
    if !(0..32).any(|i| {
        let at = i * step * bytes;
        pixels[at..at + bytes] == pixels[at + bytes..at + 2 * bytes]
    }) {
        return None;
    }

    // The General Capability Set does not negotiate header omission.
    out.clear();
    out.reserve(MAX_PAYLOAD);
    out.extend_from_slice(&raw[..18]); // through bitsPerPixel
    out.extend(1u16.to_le_bytes()); // BITMAP_COMPRESSION
    out.extend([0; 6]); // bitmapLength, cbCompFirstRowSize, cbCompMainBodySize
    out.extend(width.to_le_bytes());
    out.extend((pixels.len() as u16).to_le_bytes());
    if depth == 24 {
        encode::<3>(out, pixels, raw.len())?;
    } else {
        encode::<2>(out, pixels, raw.len())?;
    }
    let len = out.len() - HEADER;
    out[20..22].copy_from_slice(&(len as u16).to_le_bytes());
    out[24..26].copy_from_slice(&((len - COMPRESSED_HEADER) as u16).to_le_bytes());
    Some(out)
}

fn encode<const N: usize>(out: &mut Vec<u8>, pixels: &[u8], limit: usize) -> Option<()> {
    let (mut literal, mut at) = (0, 0);
    while at + 2 * N <= pixels.len() {
        if pixels[at..at + N] != pixels[at + N..at + 2 * N] {
            at += N;
            continue;
        }
        if literal < at {
            order(
                out,
                COLOR_IMAGE,
                (at - literal) / N,
                &pixels[literal..at],
                limit,
            )?;
        }
        let start = at;
        at += 2 * N;
        while at + N <= pixels.len() && pixels[start..start + N] == pixels[at..at + N] {
            at += N;
        }
        order(
            out,
            COLOR_RUN,
            (at - start) / N,
            &pixels[start..start + N],
            limit,
        )?;
        literal = at;
    }
    if literal < pixels.len() {
        order(
            out,
            COLOR_IMAGE,
            (pixels.len() - literal) / N,
            &pixels[literal..],
            limit,
        )?;
    }
    Some(())
}

fn order(out: &mut Vec<u8>, code: u8, n: usize, data: &[u8], limit: usize) -> Option<()> {
    // Regular, extended regular, or MEGA_MEGA. n counts pixels, not bytes.
    let (head, size) = match n {
        1..=31 => ([code << 5 | n as u8, 0, 0], 1),
        32..=287 => ([code << 5, (n - 32) as u8, 0], 2),
        _ => {
            let [lo, hi] = (n as u16).to_le_bytes();
            ([0xf0 | code, lo, hi], 3)
        }
    };
    if out.len() + size + data.len() >= limit {
        return None;
    }
    out.extend_from_slice(&head[..size]);
    out.extend_from_slice(data);
    Some(())
}
