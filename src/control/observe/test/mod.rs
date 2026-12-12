use super::*;

#[test]
fn a_blocked_confirmation_is_retried_before_observations() -> std::io::Result<()> {
    let observer = Observer::default();
    observer.subscribe(7, u8::MAX);
    observer.record(br#"{"event":"network.denied"}"#);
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
