use super::guest_environment;

#[test]
fn pty_supplies_a_terminal_type_if_the_image_has_none() {
    let configured = ["TERMINFO=/etc/terminfo".to_owned()];
    assert_eq!(
        guest_environment(&configured, true, []),
        [b"TERMINFO=/etc/terminfo".as_slice(), b"TERM=xterm"]
    );
    assert!(guest_environment(&[], false, []).is_empty());
}

#[test]
fn image_terminal_type_is_preserved_with_or_without_a_pty() {
    for value in ["TERM=dumb", "TERM=", "TERM=xterm-256color"] {
        for tty in [false, true] {
            assert_eq!(
                guest_environment(&[value.to_owned()], tty, []),
                [value.as_bytes()]
            );
        }
    }
}

#[test]
fn overrides_replace_duplicate_names_and_can_remove_implicit_term() {
    let image = ["A=one".to_owned(), "B=two".to_owned(), "A=old".to_owned()];
    let overrides = [b"A=".as_slice(), b"B", b"TERM", b"C=a=b", b"A=final"];
    assert_eq!(
        guest_environment(&image, true, overrides),
        [b"A=final".as_slice(), b"C=a=b"]
    );
    assert_eq!(
        guest_environment(&[], true, [b"TERM=".as_slice()]),
        [b"TERM="]
    );
}
