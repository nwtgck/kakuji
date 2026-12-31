use super::*;

#[test]
fn a_blocked_confirmation_is_retried_before_observations() -> std::io::Result<()> {
    let observer = Observer::default();
    let current = SubscriptionGeneration(7);
    observer.subscribe(current, u8::MAX);
    observer.record(br#"{"event":"syscall.unsupported"}"#, None);
    let mut attempts = Vec::new();
    observer.flush(|tag, generation, _| {
        attempts.push((tag, generation));
        Ok(false)
    })?;
    assert!(observer.confirming());
    assert_eq!(attempts, [(12, current)]);
    observer.flush(|tag, generation, _| {
        attempts.push((tag, generation));
        Ok(true)
    })?;
    assert!(!observer.confirming());
    assert_eq!(attempts, [(12, current), (12, current), (10, current)]);
    Ok(())
}

#[test]
fn delayed_network_events_keep_the_original_subscription_generation() -> std::io::Result<()> {
    let observer = Observer::default();
    let previous = SubscriptionGeneration(8);
    let current = previous.next();
    observer.subscribe(current, bit("network.denied").unwrap());
    let message = br#"{"event":"network.denied"}"#;
    observer.record(message, Some(SubscriptionGeneration::INACTIVE)); // file only
    observer.record(message, Some(previous));
    observer.record(br#"{"event":"syscall.unsupported"}"#, None);
    let mut notices = Vec::new();
    observer.flush(|tag, generation, _| {
        notices.push((tag, generation));
        Ok(true)
    })?;
    assert_eq!(notices, [(12, current), (10, previous)]);
    Ok(())
}
