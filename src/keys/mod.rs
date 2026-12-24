pub mod authority;
pub mod private_key;
pub mod public_key;

use rsa::BoxedUint;

pub(crate) fn to_le_bytes_with_len(value: &BoxedUint, len: usize) -> Vec<u8> {
    let mut bytes = value.to_le_bytes().into_vec();
    bytes.resize(len, 0);
    bytes
}
