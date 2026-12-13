use super::guest_environment;

#[test]
fn only_launcher_disconnects_become_worker_hangups() -> anyhow::Result<()> {
    use super::{KernelError, io::LauncherClosed, worker_status};
    use std::io::ErrorKind;

    assert_eq!(worker_status(Ok(42))?, 42);
    let closed = || KernelError::LauncherClosed(LauncherClosed);
    assert_eq!(worker_status(Err(closed()))?, 129);
    assert_eq!(
        worker_status(Err(closed().context("waiting").context("control")))?,
        129
    );

    let reset = KernelError::Io(ErrorKind::ConnectionReset.into()).context("unrelated channel");
    assert!(matches!(
        worker_status(Err(reset)),
        Err(KernelError::Context { context, source })
            if context == "unrelated channel" && matches!(*source, KernelError::Io(_))
    ));
    Ok(())
}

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
    assert_eq!(guest_environment(&image, false, []), [b"A=old", b"B=two"]);
    assert_eq!(
        guest_environment(&image, false, [b"C".as_slice()]),
        [b"A=old", b"B=two"]
    );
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

#[test]
fn home_defaults_are_shared_by_primary_and_control_commands() -> anyhow::Result<()> {
    for (image, options, expected) in [
        (vec![], vec![], "HOME=/home/user"),
        (vec!["HOME=/custom"], vec![], "HOME=/custom"),
        (vec!["HOME="], vec![], "HOME="),
        (vec!["HOME=/custom"], vec!["HOME=/tmp"], "HOME=/tmp"),
        (vec![], vec!["HOME="], "HOME="),
    ] {
        let mut config = super::EnvironmentConfig {
            configured: image.into_iter().map(String::from).collect(),
            overrides: crate::host::environment::GuestEnv::default()
                .arguments(options.into_iter().map(Into::into).collect())?,
        };
        let env = config.resolve("/home/user", false, true);
        let mut defaults = vec![
            expected.as_bytes(),
            b"HOSTNAME=kakuji",
            b"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        ];
        assert_eq!(env.for_tty(false), defaults);
        defaults.push(b"TERM=xterm");
        assert_eq!(env.for_tty(true), defaults);
    }
    Ok(())
}

#[test]
fn image_and_command_can_override_guest_defaults() -> anyhow::Result<()> {
    let mut config = super::EnvironmentConfig {
        configured: vec!["PATH=/custom".into(), "HOSTNAME=image".into()],
        overrides: crate::host::environment::GuestEnv::default()
            .arguments(vec!["HOSTNAME=".into()])?,
    };
    let env = config.resolve("/", false, false);
    assert_eq!(
        env.for_tty(false),
        [b"PATH=/custom".as_slice(), b"HOSTNAME=", b"HOME=/"]
    );
    Ok(())
}
