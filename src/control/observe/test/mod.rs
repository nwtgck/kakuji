use super::*;

#[test]
fn a_blocked_confirmation_is_retried_before_observations() -> std::io::Result<()> {
    let observer = Observer::default();
    observer.subscribe(7, u8::MAX);
    observer.record(br#"{"event":"syscall.unsupported"}"#, None);
    let mut attempts = Vec::new();
    observer.flush(|tag, generation, _| {
        attempts.push((tag, generation));
        Ok(false)
    })?;
    assert!(observer.confirming());
    assert_eq!(attempts, [(12, 7)]);
    observer.flush(|tag, generation, _| {
        attempts.push((tag, generation));
        Ok(true)
    })?;
    assert!(!observer.confirming());
    assert_eq!(attempts, [(12, 7), (12, 7), (10, 7)]);
    Ok(())
}

#[test]
fn delayed_network_events_keep_the_original_subscription_generation() -> std::io::Result<()> {
    let observer = Observer::default();
    observer.subscribe(9, bit("network.denied").unwrap());
    let message = br#"{"event":"network.denied"}"#;
    observer.record(message, Some(0)); // file only
    observer.record(message, Some(8));
    observer.record(br#"{"event":"syscall.unsupported"}"#, None);
    let mut notices = Vec::new();
    observer.flush(|tag, generation, _| {
        notices.push((tag, generation));
        Ok(true)
    })?;
    assert_eq!(notices, [(12, 9), (10, 8)]);
    Ok(())
}
