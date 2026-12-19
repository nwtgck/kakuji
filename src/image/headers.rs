//! tar reads GNU long names and PAX records into memory before yielding an
//! entry. Limit this read separately from the streamed, potentially large
//! file body. Seeking past a file body consumes none of the header budget.
use std::cell::Cell;
use std::io::{self, Read, Seek, SeekFrom};

const MAX_HEADER: usize = 8 << 20;

#[derive(Default)]
pub(super) struct Headers(Cell<Option<usize>>);

pub(super) struct Reader<'a, R> {
    pub(super) source: R,
    headers: &'a Headers,
}

impl Headers {
    pub(super) fn reader<R>(&self, source: R) -> Reader<'_, R> {
        Reader {
            source,
            headers: self,
        }
    }

    pub(super) fn entries<'a, I: Iterator + 'a>(
        &'a self,
        mut entries: I,
    ) -> impl Iterator<Item = I::Item> + 'a {
        std::iter::from_fn(move || {
            self.0.set(Some(MAX_HEADER));
            let entry = entries.next();
            self.0.set(None);
            entry
        })
    }
}

impl<R: Read> Read for Reader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(left) = self.headers.0.get() else {
            return self.source.read(buf);
        };
        if left == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Tar header exceeds 8 MiB",
            ));
        }
        let len = left.min(buf.len());
        let n = self.source.read(&mut buf[..len])?;
        self.headers.0.set(Some(left - n));
        Ok(n)
    }
}

impl<R: Seek> Seek for Reader<'_, R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.source.seek(pos)
    }
}

#[test]
fn oversized_extension_is_rejected_before_the_entry_is_materialized() -> io::Result<()> {
    let mut extension = tar::Header::new_gnu();
    extension.set_entry_type(tar::EntryType::GNULongName);
    extension.set_size(MAX_HEADER as u64 * 2);
    extension.set_cksum();
    let bytes = extension.as_bytes().as_slice().chain(io::repeat(b'x'));
    let headers = Headers::default();
    let mut archive = tar::Archive::new(headers.reader(bytes));
    let err = headers
        .entries(archive.entries()?)
        .next()
        .unwrap()
        .err()
        .unwrap();
    assert!(err.to_string().contains("Tar header exceeds"), "{err}");
    Ok(())
}
