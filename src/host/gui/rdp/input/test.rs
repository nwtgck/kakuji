use super::{Input, MAX_COMMAND_BATCH, Scene};
use crate::host::gui::display::DisplayMode;

const SESSION: &[u8] = &[12, 4, 0, 0, 0, 8, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

fn empty() -> Scene {
    Scene::with_mode(DisplayMode {
        width: 8,
        height: 8,
        logical_width: 8,
        logical_height: 8,
        density_120: 120,
    })
}

fn window() -> Scene {
    let mut scene = empty();
    let mut record = SESSION.to_vec();
    record.push(17);
    record.extend(
        [9u32, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
            .into_iter()
            .flat_map(u32::to_le_bytes),
    );
    record.push(2);
    record.extend(
        [9u32, 1, 8, 8, 1, 0, 0, 8, 8]
            .into_iter()
            .flat_map(u32::to_le_bytes),
    );
    record.extend([255; 256]);
    scene.feed(&record, &mut Vec::new()).unwrap();
    scene
}

fn slow(events: &[[u16; 4]]) -> Vec<u8> {
    events
        .iter()
        .flat_map(|&[kind, flags, x, y]| [0, 0, kind, flags, x, y])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn word(body: &[u8], index: usize) -> u32 {
    let start = 4 * index;
    u32::from_le_bytes(body[start..start + 4].try_into().unwrap())
}

// Decode the exact calls destined for the Wayland seat, omitting timestamps.
fn calls(mut data: &[u8], opcode: u16) -> Vec<&[u8]> {
    let mut result = Vec::new();
    while !data.is_empty() {
        let end = 4 + word(data, 0) as usize;
        assert_eq!(data[4], 15);
        assert_eq!(end, 11 + word(&data[7..], 0) as usize);
        if u16::from_le_bytes(data[5..7].try_into().unwrap()) == opcode {
            result.push(&data[11..end]);
        }
        data = &data[end..];
    }
    result
}

fn transitions(data: &[u8], opcode: u16) -> Vec<(u32, u32)> {
    calls(data, opcode)
        .into_iter()
        .map(|b| {
            assert_eq!(word(b, 0), 9);
            (word(b, 2), word(b, 3))
        })
        .collect()
}

#[test]
fn both_paths_preserve_modifier_order_and_distinguish_extended_keys() {
    let slow = slow(&[
        [4, 0x0100, 0x1d, 0],
        [4, 0x0100, 0x48, 0],
        [4, 0x8100, 0x48, 0],
        [4, 0x8100, 0x1d, 0],
        [4, 0, 0x48, 0],
        [4, 0x8000, 0x48, 0],
        [4, 0x0100, 0x2a, 0],
    ]);
    let fast = [
        2, 0x1d, 2, 0x48, 3, 0x48, 3, 0x1d, 0, 0x48, 1, 0x48, 2, 0x2a,
    ];
    for (fast, events) in [(false, slow.as_slice()), (true, fast.as_slice())] {
        let mut out = Vec::new();
        Input::default()
            .handle(fast, 7, events, &mut window(), &mut out)
            .unwrap();
        assert_eq!(
            transitions(&out, 15),
            [(97, 1), (103, 1), (103, 0), (97, 0), (72, 1), (72, 0)]
        );
    }
}

#[test]
fn extended_keypad_keys_and_function_keys_use_linux_codes() {
    for (scan, extended, expected) in [
        (0x1c, false, 28),
        (0x1c, true, 96),
        (0x35, false, 53),
        (0x35, true, 98),
        (0x64, false, 183),
        (0x6e, false, 193),
        (0x76, false, 194),
    ] {
        assert_eq!(
            super::scan_code_to_evdev(scan, extended).unwrap().as_raw(),
            expected
        );
    }
}

#[test]
fn pause_does_not_toggle_num_lock_or_control() {
    let mut out = Vec::new();
    Input::default()
        .handle(
            true,
            4,
            &[4, 0x1d, 0, 0x45, 5, 0x1d, 1, 0x45],
            &mut window(),
            &mut out,
        )
        .unwrap();
    assert_eq!(transitions(&out, 15), [(119, 1), (119, 0)]);
}

#[test]
fn synchronization_waits_for_init_and_releases_pressed_keys_and_buttons() {
    let mut input = Input::default();
    let mut out = Vec::new();
    let mut scene = empty();
    input
        .handle(true, 1, &[0x64], &mut scene, &mut out)
        .unwrap();
    assert!(out.is_empty());
    scene.feed(SESSION, &mut out).unwrap();
    assert_eq!(calls(&out, 16), [&[1, 0, 0, 0]]);
    let mut scene = window();
    out.clear();
    input
        .handle(
            true,
            2,
            &[0, 42, 0x20, 0, 0x90, 3, 0, 2, 0],
            &mut scene,
            &mut out,
        )
        .unwrap();
    input
        .handle(false, 1, &slow(&[[0, 0, 2, 0]]), &mut scene, &mut out)
        .unwrap();
    assert_eq!(transitions(&out, 15), [(42, 1), (42, 0)]);
    assert_eq!(transitions(&out, 11), [(272, 1), (272, 0)]);
    assert_eq!(calls(&out, 16), [&[2, 0, 0, 0]]);
}

#[test]
fn mixed_mouse_paths_preserve_held_buttons_and_fractional_wheel_units() {
    let mut input = Input::default();
    let mut out = Vec::new();
    let mut scene = window();
    input
        .handle(
            true,
            2,
            &[0x20, 0, 0xa0, 3, 0, 2, 0, 0x40, 1, 0x80, 3, 0, 2, 0],
            &mut scene,
            &mut out,
        )
        .unwrap();
    let events = slow(&[
        [0x8001, 0x2000, 3, 2],
        [0x8002, 1, 3, 2],
        [0x8001, 0xc000, 3, 2],
        [0x8001, 0x4000, 3, 2],
        [0x8001, 0x0200 | 120, 0, 0],
        [0x8001, 0x0400 | (512 - 30), 0, 0],
        [0x8001, 0x0200 | 1, 0, 0],
    ]);
    input
        .handle(false, 7, &events, &mut scene, &mut out)
        .unwrap();
    assert_eq!(
        transitions(&out, 11),
        [(273, 1), (275, 1), (273, 0), (275, 0), (274, 1), (274, 0)]
    );
    let axes = calls(&out, 12)
        .into_iter()
        .map(|b| (word(b, 2), word(b, 3) as i32, word(b, 4) as i32))
        .collect::<Vec<_>>();
    assert_eq!(axes, [(0, -2560, -120), (1, -640, -30), (0, -21, -1)]);
    assert!(calls(&out, 8).is_empty());
}

#[test]
fn unicode_commit_uses_utf8_once_per_character_across_packet_boundaries() {
    let mut input = Input::default();
    let mut out = Vec::new();
    let mut scene = window();
    let events = slow(&[[5, 0, 0x65e5, 0], [5, 0x8000, 0x65e5, 0], [5, 0, 0xd83d, 0]]);
    input
        .handle(false, 3, &events, &mut scene, &mut out)
        .unwrap();
    input
        .handle(
            true,
            4,
            &[
                0x81, 0x3d, 0xd8, 0x80, 0, 0xde, 0x81, 0, 0xde, 0x80, 1, 0xde,
            ],
            &mut scene,
            &mut out,
        )
        .unwrap();
    let text = calls(&out, 18)
        .into_iter()
        .map(|b| {
            assert_eq!(word(b, 0), 9);
            assert_eq!(word(b, 1) as usize, b.len() - 8);
            std::str::from_utf8(&b[8..]).unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(text, ["日", "😀"]);
}

#[test]
fn reject_partial_unknown_and_trailing_events_and_stop_on_full_queue() {
    let mut input = Input::default();
    let mut scene = window();
    for (fast, count, bytes) in [
        (false, 1, &[0; 11][..]),
        (true, 0, &[]),
        (true, 1, &[0x20, 1]),
        (true, 2, &[0, 1]),
        (true, 1, &[0xe0]),
        (true, 1, &[0x60, 0]),
    ] {
        assert!(
            input
                .handle(fast, count, bytes, &mut scene, &mut Vec::new())
                .is_err()
        );
    }
    let mut out = vec![0; MAX_COMMAND_BATCH];
    assert!(
        input
            .handle(true, 1, &[0, 30], &mut scene, &mut out)
            .is_err()
    );
}

#[test]
fn activation_remembers_only_the_last_synchronization() {
    use super::initial_locks;

    assert_eq!(initial_locks(true, 1, &[0, 30]).unwrap(), None);
    let early = slow(&[[0, 0, 4, 0], [4, 0, 30, 0], [0, 0, 2, 0]]);
    assert_eq!(
        initial_locks(false, 3, &early).unwrap(),
        Some((false, true))
    );
    assert_eq!(
        initial_locks(true, 3, &[0x62, 1, 30, 0x64]).unwrap(),
        Some((true, false))
    );
    assert_eq!(
        initial_locks(true, 1, &[0x60]).unwrap(),
        Some((false, false))
    );
    assert!(initial_locks(true, 2, &[0x66, 0x20]).is_err());
}
