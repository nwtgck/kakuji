use super::*;
use crate::host::policy::session::CopyPathHostPolicy;
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::{PermissionsExt as _, symlink};

#[test]
fn directory_target_uses_basename_unless_copying_contents() -> anyhow::Result<()> {
    let directory = Node::Directory(0o755);
    let (_, path) = Argument::split(Path::new("/to"));
    for (name, child) in [
        ("dir", Some(OsStr::new("dir"))),
        ("dir/", Some(OsStr::new("dir"))),
        ("dir/.", None),
        ("dir/./", None),
        (".", None),
        ("/", None),
    ] {
        let (_, source) = Argument::split(Path::new(name));
        assert_eq!(
            child_name(&source, &path, directory, Some(directory))?,
            child
        );
        assert_eq!(child_name(&source, &path, directory, None)?, None);
    }
    let (_, slash) = Argument::split(Path::new("/missing/"));
    assert!(child_name(&path, &slash, Node::File(0o600), None).is_err());
    assert!(child_name(&slash, &path, Node::File(0o600), None).is_err());
    Ok(())
}

#[test]
fn guest_copy_paths_keep_directory_intent_and_raw_child_names() {
    for (input, expected, directory, contents) in [
        ("tmp", "/tmp", false, false),
        ("/tmp/", "/tmp", true, false),
        ("tmp/./", "/tmp", true, true),
        (".", "/", true, true),
    ] {
        let root = GuestCopyPathBuf::rooted(OsStr::new(input));
        let (path, argument) = root.argument();
        assert_eq!(path.wire_bytes(), expected.as_bytes());
        assert_eq!(
            (argument.directory, argument.contents),
            (directory, contents)
        );
        let child = path.child(OsStr::from_bytes(b"child\xff"));
        let expected_child = if expected == "/" {
            b"/child\xff".as_slice()
        } else {
            b"/tmp/child\xff"
        };
        assert_eq!(child.as_path().wire_bytes(), expected_child);
    }
}

#[test]
fn guest_directory_entries_must_be_single_names() -> anyhow::Result<()> {
    for record in [
        b"\0".as_slice(),
        b".\0",
        b"..\0",
        b"../other\0",
        b"/abs\0",
        b"a/b\0",
        b"a\0b\0",
        b"unfinished",
    ] {
        assert!(local::entry_name(record).is_err(), "{record:?}");
    }
    assert_eq!(local::entry_name(b"a\xff\0")?.as_bytes(), b"a\xff");
    assert!(Node::from_mode(0o120777).is_err());
    assert_eq!(Node::from_mode(0o106755)?, Node::File(0o755));
    Ok(())
}

#[test]
fn failed_copy_preserves_file_and_success_leaves_other_hard_links_untouched() -> anyhow::Result<()>
{
    let root = tempfile::tempdir()?;
    let path = root.path().join("output");
    let other = root.path().join("other");
    fs::write(&path, b"old")?;
    fs::hard_link(&path, &other)?;
    let CopyRoot::Destination(parent) = local::open(CopyPathHostPolicy::PublishTree(&path))? else {
        panic!("Expected a writable destination");
    };
    let entry = parent.entry();
    let result = entry.replace(0o600, |file| {
        file.write_all(b"incomplete")?;
        Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into())
    });
    assert!(result.is_err());
    assert_eq!(fs::read(&path)?, b"old");
    assert_eq!(fs::read_dir(root.path())?.count(), 2);
    entry.replace(0o751, |file| Ok(file.write_all(b"new")?))?;
    assert_eq!(fs::read(&path)?, b"new");
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o751);
    assert_eq!(fs::read(&other)?, b"old");
    Ok(())
}

#[test]
fn copy_does_not_publish_or_clean_up_another_file_at_its_staging_name() -> anyhow::Result<()> {
    for interrupted in [false, true] {
        let root = tempfile::tempdir()?;
        let path = root.path().join("output");
        fs::write(&path, b"old")?;
        let CopyRoot::Destination(parent) = local::open(CopyPathHostPolicy::PublishTree(&path))?
        else {
            panic!("Expected a writable destination");
        };
        let mut replacement = None;
        let result = parent.entry().replace(0o600, |file| {
            file.write_all(b"new")?;
            let staging = fs::read_dir(root.path())?
                .map(|entry| entry.unwrap().path())
                .find(|path| {
                    path.file_name()
                        .unwrap()
                        .as_bytes()
                        .starts_with(b".kakuji-cp-")
                })
                .expect("copy staging file");
            fs::rename(&staging, root.path().join("moved"))?;
            fs::write(&staging, b"other")?;
            replacement = Some(staging);
            if interrupted {
                return Err(io::Error::from(io::ErrorKind::Interrupted).into());
            }
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&path)?, b"old");
        assert_eq!(fs::read(replacement.unwrap())?, b"other");
    }
    Ok(())
}

#[test]
fn local_descent_rejects_a_link_swapped_in_after_stat() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("output");
    fs::create_dir(&path)?;
    let CopyRoot::Source(dir) = local::open(CopyPathHostPolicy::ReadTree(&path))? else {
        panic!("Expected a read-only source");
    };
    let entry = dir.entry();
    assert!(matches!(entry.stat()?, Some(Node::Directory(_))));
    fs::remove_dir(&path)?;
    symlink("..", &path)?;
    assert!(entry.open_directory().is_err());
    assert!(entry.stat().is_err());
    Ok(())
}

#[test]
fn failed_upload_closes_and_unlinks_the_staging_file_without_renaming() -> anyhow::Result<()> {
    use crate::control::wire::{
        self, Fd, FileAction, Format, HandleOp, Message, Outcome, Resource,
    };
    use crate::host::client::Incoming;
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let (client, server) = UnixStream::pair()?;
    for endpoint in [&server, &client] {
        endpoint.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
    }
    let mut server = File::from(OwnedFd::from(server));
    let format = Format::Cbor;
    let id = wire::ControlRequestId::from_raw(2);
    let stream = wire::ClientStreamId::from_raw(9);
    let handle = wire::ControlFileHandle::from_wire(7).expect("valid file handle");
    server.write_all(&wire::encode(
        Format::Json,
        Message::Selected {
            id: wire::ControlRequestId::from_raw(1),
            format,
        },
    )?)?;
    for response in [
        Message::Outcome {
            id,
            value: Outcome::Opened(handle),
        },
        Message::Outcome {
            id,
            value: Outcome::Written(2),
        },
        Message::Outcome {
            id,
            value: Outcome::Status(28),
        }, // Linux ENOSPC
        Message::Outcome {
            id,
            value: Outcome::Status(0),
        },
        Message::Started { id, stream },
        Message::Eof {
            stream,
            fd: Fd::Stdout,
        },
        Message::Eof {
            stream,
            fd: Fd::Stderr,
        },
        Message::FileDone { stream, errno: 0 },
    ] {
        server.write_all(&wire::encode(format, response)?)?;
    }
    let mut guest = Guest::new(File::from(OwnedFd::from(client)))?;
    let root = tempfile::tempdir()?;
    let source = root.path().join("file");
    fs::write(&source, b"hello")?;
    let error = guest
        .upload(
            GuestCopyPathBuf::rooted(OsStr::new("/tmp/target")).as_path(),
            File::open(source)?,
            0o640,
        )
        .unwrap_err();
    assert!(error.to_string().contains("errno 28"), "{error}");
    let mut incoming = Incoming::default();
    assert!(matches!(
        incoming.response(&server, Format::Json)?,
        Message::Hello { .. }
    ));
    let Message::Resource {
        op: Resource::Open { path, flags, .. },
        ..
    } = incoming.response(&server, format)?
    else {
        panic!("Expected exclusive create");
    };
    assert!(path.starts_with(b"/tmp/.kakuji-cp-"));
    assert!(flags.iter().any(|flag| flag == "exclusive"));
    for op in [
        HandleOp::Write(b"hello".to_vec()),
        HandleOp::Write(b"llo".to_vec()),
        HandleOp::Close,
    ] {
        assert_eq!(
            incoming.response(&server, format)?,
            Message::Resource {
                id,
                op: Resource::Handle { handle, op }
            }
        );
    }
    assert_eq!(
        incoming.response(&server, format)?,
        Message::File {
            id,
            path,
            action: FileAction::Unlink
        }
    );
    Ok(())
}
