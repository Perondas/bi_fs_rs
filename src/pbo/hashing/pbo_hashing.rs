use crate::pbo::handle::PBOHandle;
use crate::pbo::hashing::hash::{PBOHash, pad_hash};
use crate::pbo::header::BinaryHeader;
use crate::sign::version::BISignVersion;
use sha1::{Digest, Sha1};
use std::io::SeekFrom::Current;
use std::io::{Read, Seek};

impl PBOHandle {
    pub fn generate_hash(
        &mut self,
        version: BISignVersion,
        length: u32,
    ) -> anyhow::Result<PBOHash> {
        let hash1 = self.checksum.data;

        // Seek to the start of the blob
        self.handle
            .seek(std::io::SeekFrom::Start(self.blob_start))?;

        // Read file and hash them
        let mut file_hasher = sha1::Sha1::new();
        let mut nothing = true;
        for header in &self.files {
            if header.size != 0 && version.should_hash_file(&header.filename.to_string()) {
                let mut file = vec![0; header.size as usize];
                self.handle.read_exact(&mut file)?;
                file_hasher.update(&file);
                nothing = false;
            } else {
                self.handle.seek(Current(i64::from(header.size)))?;
            }
        }

        if nothing {
            file_hasher.update(version.nothing());
        }

        let file_hash = file_hasher.finalize().to_vec();

        let mut hasher = Sha1::new();
        hasher.update(self.checksum.data);
        hasher.update(hash_filenames(&self.files));

        if let Some(prefix) = self.properties.get("prefix") {
            hasher.update(prefix.as_bytes());
            if !prefix.ends_with('\\') {
                hasher.update(b"\\");
            }
        }

        let hash2 = hasher.finalize().to_vec();

        let mut hasher = Sha1::new();
        hasher.update(file_hash);
        hasher.update(hash_filenames(&self.files));
        if let Some(prefix) = self.properties.get("prefix") {
            hasher.update(prefix.as_bytes());
            if !prefix.ends_with('\\') {
                hasher.update(b"\\");
            }
        }
        let hash3 = hasher.finalize().to_vec();

        Ok(PBOHash(
            pad_hash(&hash1, (length / 8) as usize),
            pad_hash(&hash2, (length / 8) as usize),
            pad_hash(&hash3, (length / 8) as usize),
        ))
    }
}

fn hash_filenames(headers: &[BinaryHeader]) -> Vec<u8> {
    let mut header_hasher = Sha1::new();
    let mut filenames: Vec<_> = headers
        .iter()
        .filter(|header| header.size != 0)
        .map(|header| {
            header
                .filename
                .iter()
                .map(|byte| match byte {
                    b'/' => b'\\',
                    byte => byte.to_ascii_lowercase(),
                })
                .collect::<Vec<_>>()
        })
        .collect();
    filenames.sort_unstable();

    for filename in filenames {
        header_hasher.update(filename);
    }
    header_hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pbo::mime::Mime;
    use binrw::NullString;

    fn header(filename: &str, size: u32) -> BinaryHeader {
        BinaryHeader {
            filename: NullString::from(filename.to_owned()),
            mime: Mime::Blank,
            original: 0,
            reserved: 0,
            timestamp: 0,
            size,
        }
    }

    #[test]
    fn hash_filenames_sorts_normalized_names() {
        let headers = [
            header("z.sqf", 1),
            header("A.sqf", 1),
            header("ignored.sqf", 0),
        ];
        let mut expected = Sha1::new();
        expected.update(b"a.sqf");
        expected.update(b"z.sqf");

        assert_eq!(hash_filenames(&headers), expected.finalize().to_vec());
    }

    #[test]
    fn hash_filenames_preserves_non_utf8_bytes() {
        let headers = [BinaryHeader {
            filename: NullString(vec![b'F', b'O', b'O', b'/', 0xff, b'.', b'S', b'Q', b'F']),
            mime: Mime::Blank,
            original: 0,
            reserved: 0,
            timestamp: 0,
            size: 1,
        }];
        let mut expected = Sha1::new();
        expected.update(b"foo\\\xff.sqf");

        assert_eq!(hash_filenames(&headers), expected.finalize().to_vec());
    }
}
