use super::Scene;
use crate::host::gui::display::DisplayMode;

#[test]
fn session_records_span_packets_and_reject_unbounded_lengths() -> std::io::Result<()> {
    // A session announcement, then a connection within the same guest packet.
    let hello = [
        17, 0, 0, 0, 12, 4, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 3, 1, 0, 0, 0,
    ];
    let mut expected = Vec::new();
    for split in 0..=hello.len() {
        let mut view = Scene::with_mode(DisplayMode::DEFAULT);
        let mut commands = Vec::new();
        view.feed_bytes(&hello[..split], &mut commands)?;
        view.feed_bytes(&hello[split..], &mut commands)?;
        assert!(view.record.is_empty());
        if split == 0 {
            assert!(commands.windows(8).any(|v| v == [0, 5, 0, 0, 208, 2, 0, 0])); // 1280x720
            expected = commands;
        } else {
            assert_eq!(commands, expected);
        }
    }
    for length in [0, super::MAX_RECORD as u32 + 1, u32::MAX] {
        let mut view = Scene::with_mode(DisplayMode::DEFAULT);
        let mut commands = Vec::new();
        assert!(
            view.feed_bytes(&length.to_le_bytes(), &mut commands)
                .is_err()
        );
        assert!(commands.is_empty());
        assert!(view.record.capacity() < 100);
    }
    Ok(())
}

#[test]
fn length_header_alone_does_not_reserve_a_frame() -> std::io::Result<()> {
    let mut view = Scene::with_mode(DisplayMode::DEFAULT);
    let mut commands = Vec::new();
    view.feed_bytes(&(super::MAX_RECORD as u32).to_le_bytes(), &mut commands)?;
    assert!(view.record.capacity() < 100);
    assert!(commands.is_empty());
    Ok(())
}
