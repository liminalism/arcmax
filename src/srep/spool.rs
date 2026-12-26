use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

pub(crate) const LIMIT: u64 = 2 << 20;

struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

enum Storage {
    Memory(Cursor<Vec<u8>>),
    Disk { file: File, _cleanup: Cleanup },
}

pub(crate) struct Spool(Storage);

impl Spool {
    pub(crate) fn new() -> Self {
        Self(Storage::Memory(Cursor::default()))
    }

    pub(crate) fn copy_to(&mut self, output: &mut impl Write) -> io::Result<u64> {
        self.rewind()?;
        match &mut self.0 {
            Storage::Memory(buf) => {
                output.write_all(buf.get_ref())?;
                Ok(buf.get_ref().len() as u64)
            }
            Storage::Disk { file, .. } => io::copy(file, output),
        }
    }

    fn spill(&mut self) -> io::Result<()> {
        let Storage::Memory(buf) = &self.0 else {
            return Ok(());
        };
        let path =
            std::env::temp_dir().join(format!("arcmax-srep-{:032x}.tmp", rand::random::<u128>()));
        let mut options = OpenOptions::new();
        options.create_new(true).read(true).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut disk = Storage::Disk {
            file: options.open(&path)?,
            _cleanup: Cleanup(path),
        };
        if let Storage::Disk { file, .. } = &mut disk {
            file.write_all(buf.get_ref())?;
            file.seek(SeekFrom::Start(buf.position()))?;
        }
        self.0 = disk;
        Ok(())
    }
}

impl Read for Spool {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.0 {
            Storage::Memory(inner) => inner.read(buf),
            Storage::Disk { file, .. } => file.read(buf),
        }
    }
}

impl Seek for Spool {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match &mut self.0 {
            Storage::Memory(inner) => inner.seek(pos),
            Storage::Disk { file, .. } => file.seek(pos),
        }
    }
}

impl Write for Spool {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Storage::Memory(inner) = &mut self.0 {
            let end = inner.position().saturating_add(bytes.len() as u64);
            if end <= LIMIT {
                let data = inner.get_mut();
                if end as usize > data.capacity() {
                    let new_capacity = end.next_power_of_two().max(8) as usize;
                    data.try_reserve_exact(new_capacity - data.len())
                        .map_err(io::Error::other)?;
                }
                return inner.write(bytes);
            }
            self.spill()?;
        }
        let Storage::Disk { file, .. } = &mut self.0 else {
            unreachable!()
        };
        file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.0 {
            Storage::Memory(_) => Ok(()),
            Storage::Disk { file, .. } => file.flush(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_with_position_and_removes_file_on_error() {
        let mut saved = PathBuf::new();
        let fail = |saved: &mut PathBuf| -> io::Result<()> {
            let mut spool = Spool::new();
            spool.write_all(b"abc")?;
            assert!(matches!(spool.0, Storage::Memory(_)));
            spool.seek(SeekFrom::Start(2))?;
            spool.write_all(&vec![5; LIMIT as usize])?;
            let Storage::Disk { _cleanup: path, .. } = &spool.0 else {
                panic!()
            };
            saved.clone_from(&path.0);
            assert!(saved.exists());
            spool.rewind()?;
            let mut bytes = [0; 3];
            spool.read_exact(&mut bytes)?;
            assert_eq!(&bytes, b"ab\x05");
            Err(io::Error::other("stop"))
        };
        assert!(fail(&mut saved).is_err());
        assert!(!saved.exists());
    }
}
