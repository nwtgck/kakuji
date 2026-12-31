use super::{
    BLACK, DisplayMode, HELLO, Rect, Scene, WHITE, buffer, calls, event, placement, window, words,
};

fn output(pixels: (u16, u16), logical: (u16, u16), density_120: u16) -> Scene {
    let mode = DisplayMode {
        width: pixels.0,
        height: pixels.1,
        logical_width: logical.0,
        logical_height: logical.1,
        density_120,
    };
    let mut scene = Scene::with_mode(mode);
    scene.feed(HELLO, &mut Vec::new()).unwrap();
    assert_eq!(scene.take_damage(), Some(scene.screen));
    scene
}

fn rect(x: u16, y: u16, width: u16, height: u16) -> Rect {
    Rect {
        x,
        y,
        width,
        height,
    }
}

fn viewport(record: &mut [u8], scale: u32, width: u32, height: u32) {
    record[1 + 3 * 4..1 + 6 * 4].copy_from_slice(&words(&[scale, width, height]));
}

#[test]
fn each_session_announces_both_scales_and_the_logical_maximize_bounds() {
    for (density, integer) in [(120, 1), (150, 1), (180, 2), (240, 2), (300, 3), (480, 4)] {
        let mode = DisplayMode {
            width: (1280 * density / 120) as u16,
            height: (720 * density / 120) as u16,
            density_120: density as u16,
            ..DisplayMode::DEFAULT
        };
        let mut scene = Scene::with_mode(mode);
        let mut out = Vec::new();
        scene.feed(HELLO, &mut out).unwrap();
        assert_eq!(
            calls(&out),
            [
                (1, vec![integer, density, 0]),
                (2, vec![0]),
                (4, vec![1280, 720]),
                (30, vec![1280, 720, 1280, 720]),
            ]
        );
        assert_eq!(
            scene.take_damage(),
            Some(rect(0, 0, mode.width, mode.height))
        );
    }
}

#[test]
fn replay_then_native_scale_preserves_each_pixel_and_single_pixel_damage() {
    let mut scene = output((8, 6), (4, 3), 240);
    let mut out = Vec::new();
    // The guest can replay the previous viewer's low-resolution snapshot
    // before the application has redrawn at the new output scale.
    scene.feed(&window(1, 4, 3, BLACK), &mut out).unwrap();
    assert_eq!(scene.framebuffer(), BLACK.repeat(48));
    scene.take_damage();
    let mut frame = window(1, 8, 6, WHITE);
    viewport(&mut frame, 2, 0, 0);
    let mut expected: Vec<_> = (0..48).flat_map(|i| [i, 222, 111, 255]).collect();
    let start = frame.len() - expected.len();
    frame[start..].copy_from_slice(&expected);
    scene.feed(&frame, &mut out).unwrap();
    assert_eq!(scene.take_damage(), Some(rect(0, 0, 8, 6)));
    assert_eq!(scene.framebuffer(), expected);

    let mut patch = vec![2];
    patch.extend(words(&[1, 21, 8, 6, 1, 7, 5, 1, 1]));
    patch.extend(WHITE);
    scene.feed(&patch, &mut out).unwrap();
    assert_eq!(scene.take_damage(), Some(rect(7, 5, 1, 1)));
    expected[47 * 4..].copy_from_slice(&WHITE);
    assert_eq!(scene.framebuffer(), expected);

    out.clear();
    scene.pointer(1, 3, 0, &mut out);
    scene.pointer(2, 2, 0, &mut out);
    let events = calls(&out);
    assert_eq!(events[0], (6, vec![1, 21, 128, 384]));
    assert_eq!(events[1].0, 8);
    assert_eq!(
        &events[1].1[2..8],
        &[256, 256, 128, (-128i32) as u32, 128, (-128i32) as u32]
    );
}

#[test]
fn damage_and_pointer_position_use_different_source_resolutions() {
    let mut scene = output((7, 5), (5, 3), 180);
    let mut frame = window(1, 10, 6, BLACK);
    viewport(&mut frame, 2, 5, 3);
    let mut out = Vec::new();
    scene.feed(&frame, &mut out).unwrap();
    assert_eq!(scene.framebuffer(), BLACK.repeat(35));
    scene.take_damage();

    // Screen pixel (5, 2) samples buffer pixel (7, 2). Projecting damage
    // through an intermediate logical pixel would lose that precision.
    let mut patch = vec![2];
    patch.extend(words(&[1, 21, 10, 6, 1, 7, 2, 1, 1]));
    patch.extend(WHITE);
    scene.feed(&patch, &mut out).unwrap();
    assert_eq!(scene.take_damage(), Some(rect(5, 2, 1, 1)));
    let mut expected = BLACK.repeat(35);
    let offset = (2 * 7 + 5) * 4;
    expected[offset..offset + 4].copy_from_slice(&WHITE);
    assert_eq!(scene.framebuffer(), expected);

    out.clear();
    scene.pointer(5, 2, 0, &mut out);
    // The Wayland position uses the logical 5x3 surface in 24.8 units.
    assert_eq!(calls(&out), [(6, vec![1, 21, 914, 307])]);
}

#[test]
fn downscaled_child_uses_its_own_viewport_and_logical_input_region() {
    let mut scene = output((4, 3), (4, 3), 120);
    let mut out = Vec::new();
    scene.feed(&window(1, 4, 3, WHITE), &mut out).unwrap();
    scene.take_damage();
    let mut child = placement(1, 2, 2, 21, 1, 1);
    viewport(&mut child, 2, 2, 1);
    child.extend(buffer(1, 2, 6, 4, BLACK));
    child.extend(event(8, &[1, 2, 0, 1, 0, 0, 1, 1]));
    scene.feed(&child, &mut out).unwrap();
    assert_eq!(scene.take_damage(), Some(rect(1, 1, 2, 1)));
    let mut expected = WHITE.repeat(12);
    expected[20..28].copy_from_slice(&BLACK.repeat(2));
    assert_eq!(scene.framebuffer(), expected);
    out.clear();
    scene.pointer(1, 1, 0, &mut out);
    scene.pointer(2, 1, 0, &mut out);
    let events = calls(&out);
    assert_eq!(events[0], (6, vec![1, 2, 0, 0]));
    assert_eq!(events[1], (7, vec![1]));
    assert_eq!(events[2], (6, vec![1, 21, 2 * 256, 256]));
}

#[test]
fn fractional_edges_meet_and_popup_removal_reveals_the_right_pixels() {
    let mut scene = output((7, 5), (5, 3), 180);
    let mut out = Vec::new();
    scene.feed(&window(1, 5, 3, WHITE), &mut out).unwrap();
    assert_eq!(scene.framebuffer(), WHITE.repeat(35));
    scene.take_damage();
    let mut child = placement(1, 2, 2, 21, 0, 0);
    child.extend(buffer(1, 2, 2, 3, BLACK));
    scene.feed(&child, &mut out).unwrap();
    assert_eq!(scene.take_damage(), Some(rect(0, 0, 3, 5)));
    let red = [200, 0, 0, 255];
    let mut popup = placement(1, 3, 4, 21, 2, 0);
    popup.extend(buffer(1, 3, 3, 3, red));
    scene.feed(&popup, &mut out).unwrap();
    assert_eq!(scene.take_damage(), Some(rect(3, 0, 4, 5)));
    assert_eq!(
        scene.framebuffer(),
        [BLACK.repeat(3), red.repeat(4)].concat().repeat(5)
    );
    out.clear();
    scene.pointer(2, 0, 0, &mut out);
    scene.pointer(3, 0, 0, &mut out);
    scene.pointer(u16::MAX, u16::MAX, 0, &mut out);
    let events = calls(&out);
    assert_eq!(events[0], (6, vec![1, 2, 341, 0]));
    assert_eq!(events[2], (6, vec![1, 3, 0, 0]));
    assert_eq!(&events.last().unwrap().1[2..4], &[576, 614]);
    scene.feed(&event(3, &[1, 3, u32::MAX]), &mut out).unwrap();
    assert_eq!(scene.take_damage(), Some(rect(3, 0, 4, 5)));
    assert_eq!(
        scene.framebuffer(),
        [BLACK.repeat(3), WHITE.repeat(4)].concat().repeat(5)
    );
}

#[test]
fn a_moving_child_does_not_contribute_to_physical_pointer_deltas() {
    let mut scene = output((7, 5), (5, 3), 180);
    let mut out = Vec::new();
    scene.feed(&window(1, 5, 3, BLACK), &mut out).unwrap();
    let mut child = placement(1, 22, 2, 21, 0, 0);
    child.extend(buffer(1, 22, 3, 3, WHITE));
    scene.feed(&child, &mut out).unwrap();
    scene.pointer(3, 0, 0, &mut out);
    out.clear();

    // Rounding moves the child from pixels [0, 5) to [2, 6). Pixel 3
    // now maps to 3/4 of one logical unit. Only the move to pixel 4
    // contributes relative motion.
    scene
        .feed(&placement(1, 22, 2, 21, 1, 0), &mut out)
        .unwrap();
    scene.pointer(4, 0, 0, &mut out);
    scene.pointer(4, 0, 0, &mut out);
    let events = calls(&out);
    assert_eq!(events.iter().map(|e| e.0).collect::<Vec<_>>(), [8, 8]);
    assert_eq!(&events[0].1[2..8], &[192, 0, 0, 0, 0, 0]);
    assert_eq!(&events[1].1[2..8], &[384, 0, 192, 0, 192, 0]);
}

#[test]
fn fractional_layer_rounding_keeps_painted_corners_and_input_aligned() {
    // At 1.25x a surface at (25,25) starts at pixel (32,32).
    // Both (32,32) and (33,33) display the first logical cell.
    for (size, density, origin, span, inset) in [(60, 150, 32, 5, 204), (72, 180, 38, 6, 170)] {
        let mut scene = output((size, size), (48, 48), density);
        let mut out = Vec::new();
        scene.feed(&window(1, 48, 48, BLACK), &mut out).unwrap();
        let mut child = placement(1, 2, 2, 21, 25, 25);
        child.extend(buffer(1, 2, 4, 4, WHITE));
        let start = child.len() - 4 * 4 * 4;
        for (i, pixel) in child[start..].chunks_exact_mut(4).enumerate() {
            pixel[0] = (i % 4) as u8;
            pixel[1] = (i / 4) as u8;
        }
        scene.feed(&child, &mut out).unwrap();
        for y in origin..origin + span {
            for x in origin..origin + span {
                out.clear();
                scene.pointer(x, y, 0, &mut out);
                let events = calls(&out);
                let (op, args) = &events[0];
                assert!(matches!(op, 6 | 8));
                let i = usize::from(y * size + x) * 4;
                assert_eq!(
                    &scene.framebuffer()[i..i + 4],
                    &[(args[2] / 256) as u8, (args[3] / 256) as u8, 255, 255]
                );
            }
        }
        scene
            .feed(&event(8, &[1, 2, 0, 1, 0, 0, 1, 1]), &mut out)
            .unwrap();
        out.clear();
        scene.pointer(origin + 1, origin + 1, 1, &mut out);
        let press = calls(&out);
        assert_eq!(press[0], (7, vec![1]));
        assert_eq!(press[1], (6, vec![1, 2, inset, inset]));
        out.clear();
        scene.pointer(origin + span, origin + span, 1, &mut out);
        let motion = calls(&out);
        assert_eq!(motion[0].0, 8);
        assert_eq!(&motion[0].1[2..4], &[1024; 2]);
        assert_eq!(&motion[0].1[4..6], &[1024 - inset; 2]);
        out.clear();
        scene.pointer(origin + span, origin + span, 0, &mut out);
        let release = calls(&out);
        assert_eq!(release[0].0, 11);
        assert_eq!(release[1], (7, vec![1]));
        assert_eq!(&release[2].1[..2], &[1, 21]);
    }
}

#[test]
fn fractional_damage_matches_the_sampled_pixels_for_each_source_column() {
    for width in 1..=12 {
        let mut scene = output((7, 5), (5, 3), 180);
        let mut out = Vec::new();
        let mut frame = window(1, width, 3, BLACK);
        viewport(&mut frame, 2, 5, 3);
        scene.feed(&frame, &mut out).unwrap();
        scene.take_damage();
        let mut expected = BLACK.repeat(35);
        assert_eq!(scene.framebuffer(), expected);
        for column in 0..width {
            let mut patch = vec![2];
            patch.extend(words(&[1, 21, width, 3, 1, column, 1, 1, 1]));
            patch.extend(WHITE);
            scene.feed(&patch, &mut out).unwrap();
            let samples: Vec<u16> = (0..7)
                .filter(|&x| u32::from(x) * width / 7 == column)
                .collect();
            let damage = samples
                .first()
                .map(|&x| rect(x, 2, samples.len() as u16, 2));
            assert_eq!(scene.take_damage(), damage);
            for x in samples {
                for y in 2..4 {
                    let offset = (y * 7 + usize::from(x)) * 4;
                    expected[offset..offset + 4].copy_from_slice(&WHITE);
                }
            }
            assert_eq!(scene.framebuffer(), expected);
        }
    }
}

#[test]
fn clipped_oversized_viewport_uses_logical_resize_and_physical_damage() {
    let mut scene = output((8, 4), (2, 1), 480);
    let mut out = Vec::new();
    let mut frame = placement(1, 21, 1, 0, -32767, 0);
    viewport(&mut frame, 1, 32768, 1);
    frame.extend(buffer(1, 21, 1, 1, WHITE));
    scene.feed(&frame, &mut out).unwrap();
    assert!(calls(&out).contains(&(23, vec![1, 21, 2, 1, 0])));
    assert_eq!(scene.take_damage(), Some(rect(0, 0, 4, 4)));
    assert_eq!(
        scene.framebuffer(),
        [WHITE.repeat(4), BLACK.repeat(4)].concat().repeat(4)
    );
    assert!(
        scene
            .feed(&placement(1, 21, 1, 0, -32769, 0), &mut out)
            .is_err()
    );
}

#[test]
fn resize_and_move_accumulate_subpixel_steps_from_the_original_press() {
    let mut scene = output((180, 140), (90, 70), 240);
    let mut out = Vec::new();
    scene.feed(&window(1, 30, 20, WHITE), &mut out).unwrap();
    scene.take_damage();
    scene.pointer(51, 99, 1, &mut out);
    scene.feed(&event(4, &[1, 21, 0, 0]), &mut out).unwrap();
    out.clear();
    scene.pointer(52, 100, 1, &mut out);
    assert!(out.is_empty());
    scene.pointer(53, 101, 1, &mut out);
    assert_eq!(calls(&out), [(33, vec![1, 21, 25, 49])]);
    assert_eq!(scene.take_damage(), Some(rect(48, 96, 62, 42)));
    scene.pointer(53, 101, 0, &mut out);
    scene.pointer(53, 101, 1, &mut out);
    scene.feed(&event(4, &[1, 21, 1, 10]), &mut out).unwrap();
    out.clear();
    scene.pointer(54, 102, 1, &mut out);
    assert!(out.is_empty());
    scene.pointer(55, 103, 1, &mut out);
    assert_eq!(calls(&out), [(23, vec![1, 21, 31, 21, 0])]);
    out.clear();
    scene.pointer(179, 139, 1, &mut out);
    assert_eq!(calls(&out), [(23, vec![1, 21, 90, 39, 0])]);
}
