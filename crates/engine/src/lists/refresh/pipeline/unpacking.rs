use std::io::{self, Write};
use std::mem;

use flate2::write::GzDecoder;

#[cfg(feature = "fuzzing")]
use super::Bytes;

const GZIP_MAGIC: [u8; 2] = [0x1F, 0x8B];

pub(super) struct Capped<W: Write> {
    inner: W,
    left: u64,
}

#[cfg(test)]
impl<W: Write> Capped<W> {
    pub(super) fn recording(inner: W, left: u64) -> Self {
        Self { inner, left }
    }

    pub(super) fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for Capped<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if length > self.left {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        let written = self.inner.write(bytes)?;
        self.left = self
            .left
            .saturating_sub(u64::try_from(written).unwrap_or(u64::MAX));
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

enum Form {
    Deciding(Vec<u8>),
    Plain,
    Gzip,
}

pub(super) struct Unpacking<'file, W: Write> {
    decoder: GzDecoder<Capped<&'file mut W>>,
    form: Form,
}

impl<'file, W: Write> Unpacking<'file, W> {
    pub(super) fn new(inner: &'file mut W, left: u64) -> Self {
        Self {
            decoder: GzDecoder::new(Capped { inner, left }),
            form: Form::Deciding(Vec::with_capacity(GZIP_MAGIC.len())),
        }
    }

    pub(super) fn finish(self) -> io::Result<()> {
        let mut decoder = self.decoder;
        match self.form {
            Form::Deciding(head) => decoder.get_mut().write_all(&head),
            Form::Plain => decoder.get_mut().flush(),
            Form::Gzip => decoder.finish().map(drop),
        }
    }
}

impl<W: Write> Write for Unpacking<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let head = match &mut self.form {
            Form::Plain => return self.decoder.get_mut().write(bytes),
            Form::Gzip => return self.decoder.write(bytes),
            Form::Deciding(head) => head,
        };
        let take = GZIP_MAGIC.len().saturating_sub(head.len()).min(bytes.len());
        head.extend(bytes.iter().take(take));
        if head.len() < GZIP_MAGIC.len() {
            return Ok(take);
        }
        let taken_head = mem::take(head);
        if taken_head == GZIP_MAGIC {
            self.form = Form::Gzip;
            self.decoder.write_all(&taken_head)?;
        } else {
            self.form = Form::Plain;
            self.decoder.get_mut().write_all(&taken_head)?;
        }
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.form {
            Form::Gzip => self.decoder.flush(),
            Form::Deciding(_) | Form::Plain => self.decoder.get_mut().flush(),
        }
    }
}

#[cfg(feature = "fuzzing")]
pub(crate) fn unpack(download: &[u8], ceiling: Bytes) -> Option<Vec<u8>> {
    if !download.starts_with(&GZIP_MAGIC) {
        return None;
    }
    let mut unpacked = Vec::new();
    let mut unpacking = Unpacking::new(&mut unpacked, ceiling.value());
    let unpacked_whole = unpacking
        .write_all(download)
        .and_then(|()| unpacking.finish());
    match unpacked_whole {
        Ok(()) => Some(unpacked),
        Err(_) => Some(Vec::new()),
    }
}
