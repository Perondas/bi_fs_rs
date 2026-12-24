use rsa::BoxedUint;

#[derive(Debug)]
pub struct PBOHash(pub BoxedUint, pub BoxedUint, pub BoxedUint);

#[must_use]
pub fn pad_hash(hash: &[u8], size: usize) -> BoxedUint {
    let mut vec: Vec<u8> = vec![0, 1];
    vec.resize(size - 36, 255);
    vec.extend(b"\x00\x30\x21\x30\x09\x06\x05\x2b");
    vec.extend(b"\x0e\x03\x02\x1a\x05\x00\x04\x14");
    vec.extend(hash);

    BoxedUint::from_be_slice(&vec, vec.len() as u32 * 8).unwrap()
}
