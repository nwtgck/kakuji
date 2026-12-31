use std::io;

use super::{DisplayMode, MAX_COMMANDS, MAX_SURFACES, MAX_WINDOWS, Rect, Scene};
use crate::host::gui::evdev::EvdevKeyCode;
use crate::host::gui::wheel::{WheelDelta120, WheelDetents};

mod density;

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn event(op: u16, values: &[u32]) -> Vec<u8> {
    let mut record = vec![16];
    record.extend(op.to_le_bytes());
    record.extend((values.len() as u32 * 4).to_le_bytes());
    record.extend(words(values));
    record
}

fn placement(conn: u32, surface: u32, role: u32, parent: u32, x: i32, y: i32) -> Vec<u8> {
    let root = if parent == 0 { surface } else { parent };
    let mut record = vec![17];
    record.extend(words(&[
        conn, surface, role, 1, 0, 0, 0, root, parent, x as u32, y as u32, 0, 0, 0, 0, 0,
    ]));
    record
}

fn buffer(conn: u32, id: u32, w: u32, h: u32, pixel: [u8; 4]) -> Vec<u8> {
    let mut record = vec![2];
    record.extend(words(&[conn, id, w, h, 1, 0, 0, w, h]));
    record.extend(pixel.repeat((w * h) as usize));
    record
}

fn window(conn: u32, w: u32, h: u32, pixel: [u8; 4]) -> Vec<u8> {
    [
        placement(conn, 21, 1, 0, 0, 0),
        buffer(conn, 21, w, h, pixel),
    ]
    .concat()
}

// Parse independently of the encoder to check the length prefix, call
// numbers and word layout actually sent to the guest.
fn calls(mut data: &[u8]) -> Vec<(u16, Vec<u32>)> {
    assert!(data.len() <= MAX_COMMANDS);
    let mut result = Vec::new();
    while !data.is_empty() {
        let len = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
        assert_eq!(data[4], 15);
        let op = u16::from_le_bytes(data[5..7].try_into().unwrap());
        assert_eq!(
            u32::from_le_bytes(data[7..11].try_into().unwrap()) as usize + 7,
            len
        );
        let body = data[11..4 + len]
            .chunks_exact(4)
            .map(|v| u32::from_le_bytes(v.try_into().unwrap()))
            .collect();
        result.push((op, body));
        data = &data[len + 4..];
    }
    result
}

const HELLO: &[u8] = &[12, 4, 0, 0, 0, 8, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
const BLACK: [u8; 4] = [0, 0, 0, 255];
const WHITE: [u8; 4] = [255; 4];

fn unscaled(width: u16, height: u16) -> Scene {
    Scene::with_mode(DisplayMode {
        width,
        height,
        logical_width: width,
        logical_height: height,
        density_120: 120,
    })
}

fn desktop(w: u16, h: u16) -> Scene {
    let mut scene = unscaled(w, h);
    let mut replies = Vec::new();
    scene.feed(HELLO, &mut replies).unwrap();
    let (w, h) = (u32::from(w), u32::from(h));
    assert_eq!(
        calls(&replies),
        [
            (1, vec![1, 120, 0]),
            (2, vec![0]),
            (4, vec![w, h]),
            (30, vec![w, h, w, h])
        ]
    );
    assert_eq!(scene.take_damage(), Some(scene.screen));
    assert_eq!(scene.framebuffer(), BLACK.repeat((w * h) as usize));
    scene
}

#[test]
fn only_the_latest_suspension_is_sent_after_init() {
    for suspended in [true, false] {
        let mut scene = unscaled(8, 8);
        let mut out = Vec::new();
        scene.set_suspended(true, &mut out);
        scene.set_suspended(suspended, &mut out);
        assert!(out.is_empty());
        scene.feed(HELLO, &mut out).unwrap();
        let ops: Vec<_> = calls(&out).into_iter().map(|(op, _)| op).collect();
        if suspended {
            assert_eq!(ops, [1, 2, 4, 30, 5]);
            assert_eq!(calls(&out).last().unwrap().1, [1]);
        } else {
            assert_eq!(ops, [1, 2, 4, 30]);
        }
        out.clear();
        scene.set_suspended(suspended, &mut out);
        assert!(out.is_empty());
    }
}

#[test]
fn compressed_damage_is_retained_until_pixels_are_requested() {
    let mut scene = desktop(4, 3);
    let mut replies = Vec::new();
    scene.feed(&window(1, 4, 3, WHITE), &mut replies).unwrap();
    assert_eq!(
        calls(&replies),
        [(33, vec![1, 21, 0, 0]), (13, vec![1, 21])]
    );
    scene.take_damage();
    let mut record = vec![7];
    let bytes = lz4_flex::block::compress(&BLACK.repeat(2));
    record.extend(words(&[
        1,
        21,
        4,
        3,
        2,
        1,
        1,
        1,
        1,
        2,
        2,
        1,
        1,
        8,
        bytes.len() as u32,
    ]));
    record.extend(bytes);
    scene.feed(&record, &mut replies).unwrap();
    assert_eq!(
        scene.take_damage(),
        Some(Rect {
            x: 1,
            y: 1,
            width: 2,
            height: 2
        })
    );
    assert_eq!(scene.take_damage(), None);
    let mut expected = WHITE.repeat(12);
    expected[20..24].copy_from_slice(&BLACK);
    expected[40..44].copy_from_slice(&BLACK);
    assert_eq!(scene.framebuffer(), expected);
}

#[test]
fn popup_uses_premultiplied_color_and_uncovering_it_restores_parent() {
    let mut scene = desktop(4, 3);
    let mut replies = Vec::new();
    scene.feed(&window(1, 4, 3, WHITE), &mut replies).unwrap();
    scene.take_damage();
    let mut popup = placement(1, 7, 4, 21, 1, 1);
    // A white pixel from the rounded edge of a GTK menu, then a colored one.
    popup.extend(buffer(1, 7, 2, 1, [243; 4]));
    let offset = popup.len() - 4;
    popup[offset..].copy_from_slice(&[10, 23, 38, 128]);
    scene.feed(&popup, &mut replies).unwrap();
    let area = Rect {
        x: 1,
        y: 1,
        width: 2,
        height: 1,
    };
    assert_eq!(scene.take_damage(), Some(area));
    assert_eq!(
        &scene.framebuffer()[20..28],
        &[255, 255, 255, 255, 137, 150, 165, 255]
    );
    replies.clear();
    scene.pointer(2, 1, 4, &mut replies);
    scene.pointer(2, 1, 0, &mut replies);
    let events = calls(&replies);
    assert_eq!(events[0], (6, vec![1, 7, 256, 0]));
    assert_eq!(&events[1].1[2..], &[273, 1]);
    assert_eq!(&events[2].1[2..], &[273, 0]);
    replies.clear();
    scene.pointer(0, 0, 1, &mut replies);
    scene.pointer(0, 0, 0, &mut replies);
    let events = calls(&replies);
    assert!(!events.iter().any(|(op, _)| *op == 22));
    assert!(events.contains(&(6, vec![1, 21, 0, 0])));
    assert_eq!(
        events
            .iter()
            .filter(|(op, _)| *op == 11)
            .map(|(_, args)| (args[2], args[3]))
            .collect::<Vec<_>>(),
        [(272, 1), (272, 0)]
    );
    scene
        .feed(&event(3, &[1, 7, u32::MAX]), &mut replies)
        .unwrap();
    assert_eq!(scene.take_damage(), Some(area));
    assert_eq!(scene.framebuffer(), WHITE.repeat(12));
}

#[test]
fn a_click_on_a_popup_child_keeps_the_popup_regardless_of_stacking() {
    for z in [-1i32, 1] {
        let mut scene = desktop(4, 3);
        let mut out = Vec::new();
        let mut record = window(1, 4, 3, WHITE);
        let mut popup = placement(1, 7, 4, 21, 0, 0);
        popup[1 + 6 * 4] = 0x10; // explicit grab
        record.extend(popup);
        record.extend(buffer(1, 7, 3, 3, BLACK));
        record.extend(event(8, &[1, 7, 0, 0])); // popup has an empty input region
        let mut child = placement(1, 8, 2, 7, 0, 0);
        child[1 + 7 * 4..1 + 8 * 4].copy_from_slice(&21u32.to_le_bytes()); // root
        child[1 + 11 * 4..1 + 12 * 4].copy_from_slice(&z.to_le_bytes());
        record.extend(child);
        record.extend(buffer(1, 8, 3, 3, WHITE));
        scene.feed(&record, &mut out).unwrap();
        out.clear();
        scene.pointer(1, 1, 1, &mut out);
        scene.pointer(1, 1, 0, &mut out);
        let events = calls(&out);
        assert_eq!(
            events.iter().map(|(op, _)| *op).collect::<Vec<_>>(),
            [6, 11, 11]
        );
        assert_eq!(events[0].1, [1, 8, 256, 256]);
        assert_eq!(&events[1].1[2..], &[272, 1]);
        assert_eq!(&events[2].1[2..], &[272, 0]);
    }
}

#[test]
fn only_a_grab_consumes_the_click_on_a_different_client() {
    for grabbed in [false, true] {
        let mut scene = desktop(10, 4);
        let mut out = Vec::new();
        let mut record = window(1, 10, 4, WHITE);
        record.extend(window(2, 6, 4, BLACK));
        let mut popup = placement(2, 7, 4, 21, 0, 0);
        if grabbed {
            popup[1 + 6 * 4] = 0x10;
        }
        record.extend(popup);
        record.extend(buffer(2, 7, 2, 2, WHITE));
        scene.feed(&record, &mut out).unwrap();
        scene.pointer(1, 1, 0, &mut out);
        out.clear();
        scene.pointer(1, 1, 1, &mut out);
        assert_eq!(calls(&out)[0], (22, vec![2, 7]));
        if grabbed {
            // The popup may be gone before the viewer lifts either button.
            scene.feed(&event(3, &[2, 7, u32::MAX]), &mut out).unwrap();
            scene.pointer(1, 1, 5, &mut out);
            scene.wheel(WheelDelta120::ZERO, WheelDelta120::from_raw(120), &mut out);
            scene.pointer(1, 1, 4, &mut out);
            scene.pointer(1, 1, 0, &mut out);
            assert_eq!(calls(&out), [(22, vec![2, 7])]);
            scene.pointer(1, 1, 1, &mut out);
        }
        scene.pointer(1, 1, 0, &mut out);
        let events = calls(&out);
        assert_eq!(
            events.iter().map(|(op, _)| *op).collect::<Vec<_>>(),
            [22, 14, 13, 11, 11]
        );
        assert_eq!(events[2].1, [1, 21]);
        assert_eq!(&events[3].1[2..], &[272, 1]);
        assert_eq!(&events[4].1[2..], &[272, 0]);
    }
}

#[test]
fn identical_surface_ids_on_two_connections_have_independent_focus_and_backing() {
    let mut scene = desktop(10, 4);
    let mut replies = Vec::new();
    scene
        .feed(
            &[window(1, 10, 4, WHITE), window(2, 6, 4, BLACK)].concat(),
            &mut replies,
        )
        .unwrap();
    assert_eq!(&scene.framebuffer()[32..36], &BLACK);
    replies.clear();
    scene.key(EvdevKeyCode::LEFT_SHIFT, true, &mut replies);
    scene.pointer(1, 1, 1, &mut replies);
    scene.key(EvdevKeyCode::LEFT_SHIFT, false, &mut replies);
    scene.key(EvdevKeyCode::A, true, &mut replies);
    scene.wheel(
        WheelDetents::from_raw(1).to_delta_120(),
        WheelDetents::from_raw(-1).to_delta_120(),
        &mut replies,
    );
    let events = calls(&replies);
    assert_eq!(
        events.iter().map(|p| p.0).collect::<Vec<_>>(),
        [15, 6, 15, 14, 13, 15, 11, 15, 15, 12, 12]
    );
    assert_eq!(&events[2].1[2..], &[42, 0]);
    assert_eq!(events[3].1, [2]);
    assert_eq!(events[4].1, [1, 21]);
    assert_eq!(&events[5].1[2..], &[42, 1]);
    assert_eq!(events[6].1[0], 1);
    assert_eq!(&events[7].1[2..], &[42, 0]);
    assert_eq!(&events[9].1[2..], &[0, (-2560i32) as u32, (-120i32) as u32]);
    assert_eq!(&events[10].1[2..], &[1, 2560, 120]);
    assert_eq!(scene.framebuffer(), WHITE.repeat(40));

    // Never deliver a stray release into the newly exposed window.
    replies.clear();
    scene.feed(&[4, 1, 0, 0, 0], &mut replies).unwrap();
    scene.pointer(7, 1, 0, &mut replies);
    assert_eq!(
        calls(&replies),
        [(13, vec![2, 21]), (6, vec![2, 21, 3 * 256, 256])]
    );
    assert_eq!(&scene.framebuffer()[32..36], &BLACK);
}

#[test]
fn moving_a_child_under_a_stationary_pointer_updates_local_position_once() {
    let mut scene = desktop(8, 6);
    let mut out = Vec::new();
    scene.feed(&window(1, 8, 6, WHITE), &mut out).unwrap();
    let mut child = placement(1, 22, 2, 21, 0, 0);
    child.extend(buffer(1, 22, 4, 4, BLACK));
    scene.feed(&child, &mut out).unwrap();
    out.clear();
    scene.pointer(3, 2, 0, &mut out);
    assert_eq!(calls(&out), [(6, vec![1, 22, 768, 512])]);

    out.clear();
    let moved = placement(1, 22, 2, 21, 2, 1);
    scene.feed(&moved, &mut out).unwrap();
    scene.feed(&moved, &mut out).unwrap();
    scene.pointer(3, 2, 1, &mut out);
    let events = calls(&out);
    assert_eq!(events.iter().map(|e| e.0).collect::<Vec<_>>(), [8, 11]);
    assert_eq!(&events[0].1[2..8], &[256, 256, 0, 0, 0, 0]);
    assert_eq!(&events[1].1[2..], &[272, 1]);

    // The pressed child keeps the grab even when its new input bounds no
    // longer contain the pointer. The release must precede the target change.
    out.clear();
    scene
        .feed(&placement(1, 22, 2, 21, 4, 1), &mut out)
        .unwrap();
    scene.pointer(3, 2, 0, &mut out);
    let events = calls(&out);
    assert_eq!(
        events.iter().map(|e| e.0).collect::<Vec<_>>(),
        [8, 11, 7, 6]
    );
    assert_eq!(&events[0].1[2..8], &[(-256i32) as u32, 256, 0, 0, 0, 0]);
    assert_eq!(&events[1].1[2..], &[272, 0]);
    assert_eq!(events[3].1, [1, 21, 768, 512]);
}

#[test]
fn button_drag_stays_with_owner_even_outside_the_input_region() {
    let mut scene = desktop(5, 2);
    let mut replies = Vec::new();
    scene.feed(&window(1, 5, 2, WHITE), &mut replies).unwrap();
    scene
        .feed(&event(8, &[1, 21, 0, 1, 1, 0, 2, 2]), &mut replies)
        .unwrap();
    replies.clear();
    scene.pointer(0, 0, 0, &mut replies);
    assert!(replies.is_empty());
    scene.pointer(1, 1, 1, &mut replies);
    scene.pointer(4, 1, 1, &mut replies);
    scene.pointer(4, 1, 0, &mut replies);
    assert_eq!(
        calls(&replies).iter().map(|p| p.0).collect::<Vec<_>>(),
        [6, 8, 11, 8, 11, 7]
    );
}

#[test]
fn new_viewer_waits_for_replay_and_inherits_no_pixels_or_input() {
    let mut scene = desktop(2, 1);
    let mut replies = Vec::new();
    scene.feed(&window(1, 2, 1, WHITE), &mut replies).unwrap();
    scene.key(EvdevKeyCode::LEFT_SHIFT, true, &mut replies);
    drop(scene);
    let mut next = unscaled(2, 1);
    replies.clear();
    next.key(EvdevKeyCode::LEFT_SHIFT, false, &mut replies);
    next.pointer(1, 0, 0, &mut replies);
    assert!(replies.is_empty());
    assert_eq!(next.framebuffer(), BLACK.repeat(2));
    next.feed(HELLO, &mut replies).unwrap();
    next.feed(&window(1, 2, 1, WHITE), &mut replies).unwrap();
    assert_eq!(next.framebuffer(), WHITE.repeat(2));
}

#[test]
fn malformed_records_and_unbounded_allocations_end_only_the_viewer() {
    let mut scene = desktop(2, 1);
    let mut replies = Vec::new();
    let malformed = [
        HELLO.to_vec(),
        vec![],
        vec![99],
        vec![17, 1],
        event(8, &[1, 1, 0, u32::MAX]),
        buffer(2, 7, 1, 1, WHITE),
    ];
    for data in malformed {
        assert_eq!(
            scene.feed(&data, &mut replies).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    scene
        .feed(&placement(1, 1, 1, 0, 0, 0), &mut replies)
        .unwrap();
    for values in [
        vec![1, 1, 2, 1, 0],
        vec![1, 1, 8192, 8192, 1, 0, 0, 8192, 8192],
        vec![1, 1, 8192, 4096, 1, 0, 0, 1, 1, u32::MAX],
        vec![1, 1, 1, 1, 1, 0, 0, 2, 1],
        vec![1, 1, 1, 1, 1, u32::MAX, 0, 1, 1],
    ] {
        let mut record = vec![2];
        record.extend(words(&values));
        assert!(scene.feed(&record, &mut replies).is_err());
    }
    let mut broken = vec![7];
    broken.extend(words(&[1, 1, 1, 1, 1, 0, 0, 1, 1, 4, 1]));
    broken.push(0);
    assert!(scene.feed(&broken, &mut replies).is_err());
}

#[test]
fn window_and_surface_limits_are_separate() {
    let mut scene = desktop(2, 1);
    let mut replies = Vec::new();
    for id in 0..MAX_SURFACES as u32 {
        scene
            .feed(&placement(1, id, 0, 0, 0, 0), &mut replies)
            .unwrap();
    }
    assert!(
        scene
            .feed(&placement(2, 1, 0, 0, 0, 0), &mut replies)
            .is_err()
    );
    let mut scene = desktop(2, 1);
    let mut record = Vec::new();
    for conn in 0..MAX_WINDOWS as u32 {
        record.extend(window(conn, 3, 2, WHITE));
    }
    scene.feed(&record, &mut replies).unwrap();
    assert!(replies.len() <= MAX_COMMANDS);
    assert!(scene.feed(&window(99, 1, 1, WHITE), &mut replies).is_err());
}

#[test]
fn repeated_alt_tab_raises_fully_covered_windows_and_shift_reverses() {
    let mut scene = desktop(1, 1);
    let mut out = Vec::new();
    scene
        .feed(
            &[
                window(1, 1, 1, WHITE),
                window(2, 1, 1, BLACK),
                window(3, 1, 1, [10; 4]),
            ]
            .concat(),
            &mut out,
        )
        .unwrap();
    out.clear();
    scene.key(EvdevKeyCode::LEFT_ALT, true, &mut out);
    scene.key(EvdevKeyCode::TAB, true, &mut out);
    scene.key(EvdevKeyCode::TAB, false, &mut out);
    assert_eq!(scene.framebuffer(), BLACK);
    let events = calls(&out);
    assert_eq!(
        events.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        [15, 15, 14, 13]
    );
    assert_eq!(&events[1].1[2..], &[56, 0]);
    assert_eq!(events[3].1, [2, 21]);
    out.clear();
    scene.key(EvdevKeyCode::TAB, true, &mut out);
    scene.key(EvdevKeyCode::TAB, false, &mut out);
    assert_eq!(scene.framebuffer(), WHITE);
    scene.key(EvdevKeyCode::LEFT_SHIFT, true, &mut out);
    scene.key(EvdevKeyCode::TAB, true, &mut out);
    scene.key(EvdevKeyCode::TAB, false, &mut out);
    assert_eq!(scene.framebuffer(), BLACK);
    out.clear();
    scene.key(EvdevKeyCode::LEFT_SHIFT, false, &mut out);
    scene.key(EvdevKeyCode::LEFT_ALT, false, &mut out);
    assert!(out.is_empty());
}

#[test]
fn single_window_or_another_modifier_keeps_tab_in_the_application() {
    let mut scene = desktop(1, 1);
    let mut out = Vec::new();
    for conn in [1, 2] {
        scene.feed(&window(conn, 1, 1, WHITE), &mut out).unwrap();
        let modifiers: &[EvdevKeyCode] = if conn == 1 {
            &[EvdevKeyCode::LEFT_ALT]
        } else {
            &[EvdevKeyCode::LEFT_CTRL, EvdevKeyCode::LEFT_ALT]
        };
        for &code in modifiers {
            scene.key(code, true, &mut out);
        }
        out.clear();
        scene.key(EvdevKeyCode::TAB, true, &mut out);
        scene.key(EvdevKeyCode::TAB, false, &mut out);
        let events = calls(&out);
        assert_eq!(events.len(), 2);
        for (event, down) in events.iter().zip([1, 0]) {
            assert_eq!(
                (event.0, event.1[0], &event.1[2..]),
                (15, conn, &[15, down][..])
            );
        }
        for &code in modifiers {
            scene.key(code, false, &mut out);
        }
    }
}

#[test]
fn a_minimized_window_is_lowered_and_restored_once_per_request() {
    let mut scene = desktop(1, 1);
    let mut out = Vec::new();
    for conn in [1, 2] {
        scene
            .feed(
                &window(conn, 1, 1, if conn == 1 { WHITE } else { BLACK }),
                &mut out,
            )
            .unwrap();
        out.clear();
        let mut minimized = placement(conn, 21, 1, 0, 0, 0);
        minimized[1 + 6 * 4] = 4; // toplevel_state
        scene.feed(&minimized, &mut out).unwrap();
        assert_eq!(
            calls(&out),
            [(14, vec![conn]), (21, vec![conn, 21, 0]), (13, vec![1, 21]),]
        );
        assert_eq!(scene.framebuffer(), WHITE);
        out.clear();
        scene.feed(&event(8, &[1, 21, 1, 0]), &mut out).unwrap();
        assert!(out.is_empty());
        scene
            .feed(&placement(conn, 21, 1, 0, 0, 0), &mut out)
            .unwrap();
        assert!(out.is_empty());
        assert_eq!(scene.framebuffer(), WHITE);
    }
}

#[test]
fn a_destroyed_dialog_releases_control_before_the_parent_regains_focus() {
    let mut scene = desktop(1, 1);
    let mut out = Vec::new();
    scene.feed(&window(1, 1, 1, WHITE), &mut out).unwrap();
    scene
        .feed(
            &[placement(1, 23, 1, 0, 0, 0), buffer(1, 23, 1, 1, BLACK)].concat(),
            &mut out,
        )
        .unwrap();
    scene.key(EvdevKeyCode::LEFT_CTRL, true, &mut out);
    out.clear();
    scene.feed(&event(3, &[1, 23, u32::MAX]), &mut out).unwrap();
    scene.key(EvdevKeyCode::LEFT_CTRL, false, &mut out);
    let events = calls(&out);
    assert_eq!(
        events.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        [15, 14, 13]
    );
    assert_eq!(&events[0].1[2..], &[29, 0]);
    assert_eq!(events[2].1, [1, 21]);
}

#[test]
fn holding_shift_while_switching_and_typing_keeps_the_uppercase_letter() {
    let mut scene = desktop(10, 4);
    let mut out = Vec::new();
    scene
        .feed(
            &[window(1, 10, 4, WHITE), window(2, 6, 4, BLACK)].concat(),
            &mut out,
        )
        .unwrap();
    out.clear();
    scene.key(EvdevKeyCode::LEFT_SHIFT, true, &mut out);
    scene.pointer(1, 1, 1, &mut out);
    scene.pointer(1, 1, 0, &mut out);
    let click = calls(&out);
    assert_eq!(
        click.iter().map(|e| e.0).collect::<Vec<_>>(),
        [15, 6, 15, 14, 13, 15, 11, 11]
    );
    assert_eq!(click[5].1[0], 1);
    assert_eq!(&click[5].1[2..], &[42, 1]);
    out.clear();
    scene.key(EvdevKeyCode::A, true, &mut out);
    scene.key(EvdevKeyCode::A, false, &mut out);
    scene.key(EvdevKeyCode::LEFT_SHIFT, false, &mut out);
    let events = calls(&out);
    assert!(events.iter().all(|(op, words)| *op == 15 && words[0] == 1));
    assert_eq!(
        events
            .iter()
            .map(|(_, args)| (args[2], args[3]))
            .collect::<Vec<_>>(),
        [(30, 1), (30, 0), (42, 0)]
    );
}

#[test]
fn held_control_after_a_client_disconnect_waits_for_actual_input() {
    for type_letter in [false, true] {
        let mut scene = desktop(1, 1);
        let mut out = Vec::new();
        scene
            .feed(
                &[window(1, 1, 1, WHITE), window(2, 1, 1, BLACK)].concat(),
                &mut out,
            )
            .unwrap();
        scene.key(EvdevKeyCode::LEFT_CTRL, true, &mut out);
        out.clear();
        scene.feed(&[4, 2, 0, 0, 0], &mut out).unwrap();
        assert_eq!(calls(&out), [(13, vec![1, 21])]);
        out.clear();
        if type_letter {
            scene.key(EvdevKeyCode::A, true, &mut out);
            scene.key(EvdevKeyCode::A, false, &mut out);
        }
        scene.key(EvdevKeyCode::LEFT_CTRL, false, &mut out);
        if type_letter {
            let events = calls(&out);
            assert!(events.iter().all(|(op, args)| *op == 15 && args[0] == 1));
            assert_eq!(
                events
                    .iter()
                    .map(|(_, args)| (args[2], args[3]))
                    .collect::<Vec<_>>(),
                [(29, 1), (30, 1), (30, 0), (29, 0)]
            );
        } else {
            assert!(out.is_empty());
        }
    }
}

#[test]
fn nested_children_use_root_coordinates_and_below_parent_z_order() {
    let mut scene = desktop(4, 1);
    let mut out = Vec::new();
    let mut parent = placement(1, 5, 2, 21, 2, 0);
    parent[1 + 11 * 4..1 + 12 * 4].copy_from_slice(&(-1i32).to_le_bytes()); // z
    let mut child = placement(1, 6, 2, 5, 1, 0);
    child[1 + 7 * 4..1 + 8 * 4].copy_from_slice(&21u32.to_le_bytes()); // root
    let mut record = window(1, 4, 1, [0; 4]);
    let len = record.len();
    record[len - 8..len - 4].copy_from_slice(&BLACK);
    record.extend(parent);
    record.extend(buffer(1, 5, 2, 1, WHITE));
    record.extend(child);
    record.extend(buffer(1, 6, 1, 1, [18, 24, 72, 255]));
    scene.feed(&record, &mut out).unwrap();
    assert_eq!(
        scene.framebuffer(),
        [BLACK, [18, 24, 72, 255], BLACK, WHITE].concat()
    );
}

#[test]
fn a_guest_move_request_needs_a_press_and_keeps_the_window_visible() {
    let mut scene = desktop(90, 70);
    let mut out = Vec::new();
    scene.feed(&window(1, 30, 20, WHITE), &mut out).unwrap();
    let moving = event(4, &[1, 21, 0, 0]);
    scene.feed(&moving, &mut out).unwrap();
    scene.pointer(25, 49, 0, &mut out);
    scene.pointer(26, 50, 1, &mut out);
    assert_eq!((scene.windows[0].x, scene.windows[0].y), (24, 48));
    scene.feed(&moving, &mut out).unwrap();
    out.clear();
    scene.pointer(89, 69, 1, &mut out);
    assert_eq!(calls(&out), [(33, vec![1, 21, 60, 50])]);
    assert_eq!((scene.windows[0].x, scene.windows[0].y), (60, 50));
}
