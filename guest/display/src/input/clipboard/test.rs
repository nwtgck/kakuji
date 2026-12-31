use super::{Clipboard, Focus, MAX_BYTES, Selection, unpack};
use crate::protocol::Handler;
use crate::{DisplayConnectionId, Session};
use rustix::io::{Errno, read};
use rustix::pipe::{PipeFlags, pipe_with};
use std::ffi::CString;
use std::io;
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::sync::Arc;
use wayland_backend::protocol::Argument as A;
use wayland_backend::server::Backend;
use wayland_client::protocol::__interfaces::{WL_DATA_DEVICE_INTERFACE, WL_SURFACE_INTERFACE};

fn entry(packed: &mut Vec<u8>, mime: &[u8], count: u32) {
    packed.extend((mime.len() as u32).to_le_bytes());
    packed.extend(mime);
    packed.extend(count.to_le_bytes());
}

#[test]
fn aliases_share_storage_and_invalid_aliases_drop_the_whole_selection() {
    let mut packed = Vec::new();
    entry(&mut packed, b"text/plain", 3);
    packed.extend("あ".as_bytes());
    entry(&mut packed, b"UTF8_STRING", u32::MAX);
    let items = unpack(&packed).unwrap();
    assert_eq!(items.len(), 2);
    assert!(Rc::ptr_eq(&items[0].bytes, &items[1].bytes));
    packed.pop();
    assert!(unpack(&packed).is_none());
    packed.clear();
    entry(&mut packed, b"UTF8_STRING", u32::MAX);
    assert!(unpack(&packed).is_none());
}

#[test]
fn a_paste_at_the_limit_arrives_in_full_and_a_larger_one_invalidates_all_offers() -> io::Result<()>
{
    let backend = Backend::<Session>::new().map_err(io::Error::other)?;
    let mut handle = backend.handle();
    let (server, _app) = UnixStream::pair()?;
    let client = handle.insert_client(server, Arc::new(DisplayConnectionId::from_raw(1)))?;
    let surface = handle
        .create_object::<Session>(client.clone(), &WL_SURFACE_INTERFACE, 4, Arc::new(Handler))
        .unwrap();
    let device = handle
        .create_object::<Session>(client, &WL_DATA_DEVICE_INTERFACE, 3, Arc::new(Handler))
        .unwrap();
    let focus = Focus {
        surface,
        conn: DisplayConnectionId::from_raw(1),
    };
    let mut clipboard = Clipboard::default();
    clipboard.devices.push(device);

    let mut packed = Vec::new();
    entry(&mut packed, b"text/plain", MAX_BYTES as u32);
    packed.extend((0..MAX_BYTES).map(|n| (n % 251) as u8));
    entry(&mut packed, b"UTF8_STRING", u32::MAX);
    clipboard.set(&handle, Some(&focus), &packed)?;
    let offer = clipboard.offers.iter().next().unwrap().clone();
    let send = |clipboard: &mut Clipboard| -> io::Result<_> {
        let (rx, tx) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)?;
        clipboard.request(
            &handle,
            Some(&focus),
            &offer,
            "receive",
            [
                A::Str(Some(Box::new(CString::new("UTF8_STRING").unwrap()))),
                A::Fd(tx),
            ]
            .into_iter(),
        )?;
        Ok(rx)
    };
    let rx = send(&mut clipboard)?;
    let mut count = 0;
    let mut chunk = [0; 32768];
    for _ in 0..4096 {
        clipboard.pump();
        match read(&rx, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                for &b in &chunk[..n] {
                    assert_eq!(b, (count % 251) as u8);
                    count += 1;
                }
            }
            Err(Errno::AGAIN) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    assert_eq!(count, MAX_BYTES);
    assert!(clipboard.timeout().is_none());

    entry(&mut packed, b"STRING", 1);
    packed.push(0);
    clipboard.set(&handle, Some(&focus), &packed)?;
    assert!(clipboard.selection.is_none());
    assert!(clipboard.offers.is_empty());
    assert_eq!(read(send(&mut clipboard)?, &mut chunk)?, 0);
    // A later valid selection must not become accessible via the stale id.
    let mut next = Vec::new();
    entry(&mut next, b"UTF8_STRING", 1);
    next.push(b'x');
    clipboard.set(&handle, Some(&focus), &next)?;
    assert!(matches!(clipboard.selection, Some(Selection::Viewer(_))));
    assert_eq!(read(send(&mut clipboard)?, &mut chunk)?, 0);
    Ok(())
}
