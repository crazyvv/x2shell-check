//! A local checksum per completed MiB detects accidental damage or a torn
//! write after process exit. The journal is untrusted. Publication always
//! requires the entire catalog hash, publisher and package format checks.
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
};

pub(super) const BLOCK: u64 = 1024 * 1024;
const CHECKSUM: u64 = 32;

// Bind to the selected endpoint and object (without an expiring signed query)
// and pinned file identity. Never persist a URI, token, IP or client ID.
pub(super) fn key(url: &str, name: &str, size: u64, oss: bool, skip_cert: bool) -> String {
    let object = url.split('?').next().unwrap_or_default();
    let id = format!(
        "v1|{name}|{size}|{}|{}|{object}",
        u8::from(oss),
        u8::from(skip_cert)
    );
    hex::encode_upper(Sha256::digest(id.as_bytes()))
}

fn truncate(file: &mut File, length: u64) -> io::Result<()> {
    file.set_len(length)?;
    file.seek(SeekFrom::Start(length))?;
    Ok(())
}

pub(super) fn restore(data: &mut File, journal: &mut File, max: u64) -> io::Result<u64> {
    let blocks =
        (data.metadata()?.len().min(max) / BLOCK).min(journal.metadata()?.len() / CHECKSUM);
    data.rewind()?;
    journal.rewind()?;
    let mut valid = 0;
    let mut bytes = vec![0; BLOCK as usize];
    let mut expected = [0; CHECKSUM as usize];
    for _ in 0..blocks {
        data.read_exact(&mut bytes)?;
        journal.read_exact(&mut expected)?;
        if Sha256::digest(&bytes)[..] != expected {
            break;
        }
        valid += 1;
    }
    truncate(data, valid * BLOCK)?;
    truncate(journal, valid * CHECKSUM)?;
    Ok(valid * BLOCK)
}

#[derive(Default)]
pub(super) struct Journal {
    hasher: Sha256,
    partial: usize,
}

impl Journal {
    pub(super) fn restart(&mut self, file: &mut File) -> io::Result<()> {
        *self = Self::default();
        truncate(file, 0)
    }

    pub(super) fn append(&mut self, file: &mut File, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let take = data.len().min(BLOCK as usize - self.partial);
            self.hasher.update(&data[..take]);
            data = &data[take..];
            self.partial += take;
            if self.partial == BLOCK as usize {
                file.write_all(&self.hasher.finalize_reset())?;
                self.partial = 0;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_exclude_credentials_and_bind_to_the_selected_origin_format_and_digest() {
        let k = |url| key(url, "123.cab", 10, true, false);
        let id = k("https://a.example/f.cab?a=secret");
        assert_eq!(id, k("https://a.example/f.cab?a=renewed"));
        assert_ne!(id, k("https://b.example/f.cab?a=secret"));
        assert_ne!(
            id,
            key("https://a.example/f.cab", "123.msu", 10, true, false)
        );
        assert_ne!(
            id,
            key("https://a.example/f.cab", "123.cab", 10, false, false)
        );
        assert_ne!(
            id,
            key("https://a.example/f.cab", "123.cab", 11, true, false)
        );
    }

    #[test]
    fn process_exit_truncates_the_incomplete_or_corrupted_suffix_and_200_resets_both() {
        let mut data = tempfile::tempfile().unwrap();
        let mut log = tempfile::tempfile().unwrap();
        let mut journal = Journal::default();
        let input = vec![0xab; BLOCK as usize * 3 + 17];
        for chunk in input.chunks(31_103) {
            data.write_all(chunk).unwrap();
            journal.append(&mut log, chunk).unwrap();
        }
        log.write_all(&[1, 2, 3]).unwrap();
        let size = input.len() as u64 + 987;
        assert_eq!(restore(&mut data, &mut log, size).unwrap(), 3 * BLOCK);
        assert_eq!(log.metadata().unwrap().len(), 96);
        data.seek(SeekFrom::Start(BLOCK + 23)).unwrap();
        data.write_all(&[0]).unwrap();
        assert_eq!(restore(&mut data, &mut log, size).unwrap(), BLOCK);
        assert_eq!(data.stream_position().unwrap(), BLOCK);
        assert_eq!(log.metadata().unwrap().len(), 32);
        journal.restart(&mut log).unwrap();
        assert_eq!(restore(&mut data, &mut log, size).unwrap(), 0);
    }
}
