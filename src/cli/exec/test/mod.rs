use std::io::Read as _;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use clap::Parser as _;

use super::*;
use crate::cli::{Cli, Command};

#[test]
fn guest_options_stay_in_the_command() -> anyhow::Result<()> {
    for separator in [None, Some("--")] {
        let cli = Cli::try_parse_from(
            ["kakuji", "exec", "--no-tty", "./guest.sock"]
                .into_iter()
                .chain(separator)
                .chain(["sh", "-c", "echo ok", "--tty"]),
        )?;
        let Command::Exec(args) = cli.command else {
            panic!("Expected exec");
        };
        assert!(args.disable_tty && !args.force_tty);
        assert_eq!(args.guest_argv, ["sh", "-c", "echo ok", "--tty"]);
    }
    assert!(Cli::try_parse_from(["kakuji", "exec", "8080"]).is_err());
    assert!(Cli::try_parse_from(["kakuji", "exec", "--tty", "--no-tty", "8080", "sh"]).is_err());
    Ok(())
}

#[test]
fn early_exit_preserves_buffered_binary_output_without_waiting_for_stdin() -> anyhow::Result<()> {
    for format in [Format::Cbor, Format::Json] {
        let (socket, mut peer) = UnixStream::pair()?;
        let socket = File::from(OwnedFd::from(socket));
        let stream = 9;
        let bytes = vec![0xff, 0, b'\n'];
        let mut reply = wire::encode(Format::Json, Message::Selected { id: 1, format })?;
        for event in [
            Message::Started { id: 2, stream },
            Message::Data {
                stream,
                fd: Fd::Stdout,
                bytes: bytes.clone(),
            },
            Message::Data {
                stream,
                fd: Fd::Stderr,
                bytes: b"err".to_vec(),
            },
            Message::Eof {
                stream,
                fd: Fd::Stderr,
            },
            Message::Eof {
                stream,
                fd: Fd::Stdout,
            },
            Message::Exit {
                stream,
                code: 23,
                signal: None,
            },
        ] {
            reply.extend(wire::encode(format, event)?);
        }
        peer.write_all(&reply)?;
        peer.shutdown(Shutdown::Write)?;

        let mut incoming = Incoming::default();
        let argv = vec![b"test".to_vec(), vec![0xff]];
        assert_eq!(
            start(&socket, &mut incoming, argv.clone(), None)?,
            (format, stream)
        );
        let (stdin, _keep_open) = io::pipe()?;
        let (mut out, stdout) = io::pipe()?;
        let (err, stderr) = io::pipe()?;
        let status = relay(
            &socket,
            &mut incoming,
            format,
            stream,
            None,
            [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()],
        )?;
        assert_eq!(status, 23);
        drop((stdout, stderr, socket));
        let mut output = Vec::new();
        out.read_to_end(&mut output)?;
        assert_eq!(output, bytes);
        assert_eq!(io::read_to_string(err)?, "err");

        let mut sent = Vec::new();
        peer.read_to_end(&mut sent)?;
        let (hello, offset) = wire::decode(Format::Json, &sent)?.context("Missing hello")?;
        assert!(matches!(hello, Message::Hello { id: 1, .. }));
        let (request, used) = wire::decode(format, &sent[offset..])?.context("Missing exec")?;
        assert_eq!(
            request,
            Message::Exec {
                options: Default::default(),
                id: 2,
                argv,
                tty: None
            }
        );
        assert_eq!(sent.len(), offset + used);
    }
    Ok(())
}

#[test]
fn incomplete_replies_do_not_succeed() -> anyhow::Result<()> {
    let stream = 7;
    for reply in [
        Message::Exit {
            stream,
            code: 0,
            signal: None,
        },
        Message::Eof {
            stream,
            fd: Fd::Stdout,
        },
        Message::Eof {
            stream: stream + 1,
            fd: Fd::Stdout,
        },
    ] {
        let (socket, mut peer) = UnixStream::pair()?;
        let socket = File::from(OwnedFd::from(socket));
        peer.write_all(&wire::encode(Format::Json, reply)?)?;
        peer.shutdown(Shutdown::Write)?;
        let (input, _keep_open) = io::pipe()?;
        let mut incoming = Incoming::default();
        assert!(
            relay(
                &socket,
                &mut incoming,
                Format::Json,
                stream,
                None,
                [input.as_fd(); 3]
            )
            .is_err()
        );
    }
    Ok(())
}
