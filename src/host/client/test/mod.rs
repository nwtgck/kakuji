use std::io::Read as _;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use super::*;

#[test]
fn early_exit_preserves_buffered_binary_output_without_waiting_for_stdin() -> anyhow::Result<()> {
    for format in [Format::Cbor, Format::Json] {
        let (socket, mut peer) = UnixStream::pair()?;
        let socket = File::from(OwnedFd::from(socket));
        let stream = ClientStreamId::from_raw(9);
        let bytes = vec![0xff, 0, b'\n'];
        let mut reply = wire::encode(
            Format::Json,
            Message::Selected {
                id: HELLO_REQUEST,
                format,
            },
        )?;
        for event in [
            Message::Started {
                id: EXEC_REQUEST,
                stream,
            },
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
        assert_eq!(status, GuestExitCode(23));
        drop((stdout, stderr, socket));
        let mut output = Vec::new();
        out.read_to_end(&mut output)?;
        assert_eq!(output, bytes);
        assert_eq!(io::read_to_string(err)?, "err");

        let mut sent = Vec::new();
        peer.read_to_end(&mut sent)?;
        let (hello, offset) = wire::decode(Format::Json, &sent)?.context("Missing hello")?;
        assert!(matches!(
            hello,
            Message::Hello {
                id: HELLO_REQUEST,
                ..
            }
        ));
        let (request, used) = wire::decode(format, &sent[offset..])?.context("Missing exec")?;
        assert_eq!(
            request,
            Message::Exec {
                options: Default::default(),
                id: EXEC_REQUEST,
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
    let stream = ClientStreamId::from_raw(7);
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
            stream: ClientStreamId::from_raw(8),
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
