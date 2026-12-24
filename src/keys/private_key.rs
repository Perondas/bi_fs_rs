use crate::keys::authority::Authority;
use crate::keys::public_key::BIPublicKey;
use crate::keys::to_le_bytes_with_len;
use crate::pbo::hashing::hash::PBOHash;
use crate::{
    pbo::handle::PBOHandle,
    sign::{signature::BiSignature, version::BISignVersion},
};
use anyhow::{Context, Error, Result};
use binrw::{BinRead, BinWrite, NullString};
use rsa::{
    BoxedUint, PrivateKey,
    traits::{PrivateKeyParts, PublicKeyParts},
};
use sha1::digest::common::getrandom::SysRng;
use std::io::{Read, Seek, Write};

#[derive(Debug, Clone)]
pub struct BIPrivateKey {
    pub authority: Authority,
    key: PrivateKey,
    length: u32,
}

impl BIPrivateKey {
    pub fn from_reader<R: Read + Seek>(reader: &mut R) -> Result<BIPrivateKey> {
        let key = BinaryBiPrivateKey::read(reader).context("Failed to read private key")?;
        key.try_into()
    }

    pub fn to_writer<W: Write + Seek>(&self, writer: &mut W) -> Result<()> {
        let binary: BinaryBiPrivateKey = self.into();
        binary.write(writer).context("Failed to write private key")
    }

    pub fn sign_pbo(&self, handle: &mut PBOHandle, version: BISignVersion) -> Result<BiSignature> {
        let PBOHash(hash1, hash2, hash3) = handle.generate_hash(version, self.length)?;

        let d = self.key.d();
        let n = self.key.n();

        let sig1 = hash1.pow_mod(d, n.as_odd_vartime().unwrap());
        let sig2 = hash2.pow_mod(d, n.as_odd_vartime().unwrap());
        let sig3 = hash3.pow_mod(d, n.as_odd_vartime().unwrap());

        Ok(BiSignature {
            authority: self.authority.clone(),
            version,
            length: self.length,
            exponent: self.key.e().clone(),
            n: self.key.n().as_ref().clone(),
            sig1,
            sig2,
            sig3,
        })
    }

    pub fn new(authority: Authority, length: u32) -> Result<Self, Error> {
        let mut rng = SysRng;

        let mut key = PrivateKey::new(&mut rng, length as usize)?;

        key.precompute()?;

        Ok(BIPrivateKey {
            authority,
            key,
            length,
        })
    }
}

#[derive(BinRead, BinWrite, Debug)]
#[br(little, assert(body_len == key_length / 16 * 9 + 20))]
#[bw(little)]
#[allow(dead_code)]
struct BinaryBiPrivateKey {
    authority: NullString,
    // The length of the body in bytes
    body_len: u32,
    // I am unsure what this magic is, but it is always the same
    #[br(magic = b"\x07\x02\x00\x00\x00\x24\x00\x00", assert(sig_type == *b"RSA2"))]
    #[bw(magic = b"\x07\x02\x00\x00\x00\x24\x00\x00")]
    sig_type: [u8; 4],
    // In bit
    key_length: u32,
    #[br(count = 4)]
    #[bw(pad_size_to = 4)]
    exponent: Vec<u8>,
    #[br(count = key_length / 8)]
    #[bw(pad_size_to = key_length / 8)]
    n: Vec<u8>,
    #[br(count = key_length / 16)]
    #[bw(pad_size_to = key_length / 16)]
    p: Vec<u8>,
    #[br(count = key_length / 16)]
    #[bw(pad_size_to = key_length / 16)]
    q: Vec<u8>,
    #[br(count = key_length / 16)]
    #[bw(pad_size_to = key_length / 16)]
    dp: Vec<u8>,
    #[br(count = key_length / 16)]
    #[bw(pad_size_to = key_length / 16)]
    dq: Vec<u8>,
    #[br(count = key_length / 16)]
    #[bw(pad_size_to = key_length / 16)]
    qinv: Vec<u8>,
    #[br(count = key_length / 8)]
    #[bw(pad_size_to = key_length / 8)]
    d: Vec<u8>,
}

impl TryFrom<BinaryBiPrivateKey> for BIPrivateKey {
    type Error = Error;

    fn try_from(value: BinaryBiPrivateKey) -> Result<Self, Self::Error> {
        let mut key = PrivateKey::from_components(
            BoxedUint::from_le_slice(&value.n, value.n.len() as u32 * 8)?,
            BoxedUint::from_le_slice(&value.exponent, value.exponent.len() as u32 * 8)?,
            BoxedUint::from_le_slice(&value.d, value.d.len() as u32 * 8)?,
            vec![
                BoxedUint::from_le_slice(&value.p, value.p.len() as u32 * 8)?,
                BoxedUint::from_le_slice(&value.q, value.q.len() as u32 * 8)?,
            ],
        )?;

        key.precompute()?;

        Ok(BIPrivateKey {
            authority: Authority::try_new(value.authority.to_string())?,
            key,
            length: value.key_length,
        })
    }
}

impl From<&BIPrivateKey> for BinaryBiPrivateKey {
    fn from(value: &BIPrivateKey) -> Self {
        BinaryBiPrivateKey {
            authority: NullString::from(value.authority.clone().into_inner()),
            body_len: value.length / 16 * 9 + 20,
            sig_type: *b"RSA2",
            key_length: value.length,
            exponent: to_le_bytes_with_len(value.key.e(), 4),
            n: to_le_bytes_with_len(value.key.n(), value.length as usize / 8),
            p: to_le_bytes_with_len(value.key.primes()[0].as_ref(), value.length as usize / 16),
            q: to_le_bytes_with_len(value.key.primes()[1].as_ref(), value.length as usize / 16),
            dp: to_le_bytes_with_len(value.key.dp().unwrap(), value.length as usize / 16),
            dq: to_le_bytes_with_len(value.key.dq().unwrap(), value.length as usize / 16),
            qinv: to_le_bytes_with_len(
                &value.key.qinv().unwrap().retrieve(),
                value.length as usize / 16,
            ),
            d: to_le_bytes_with_len(value.key.d(), value.length as usize / 8),
        }
    }
}

impl From<BIPrivateKey> for BIPublicKey {
    fn from(value: BIPrivateKey) -> Self {
        BIPublicKey::from_parts(value.authority, value.key.to_public_key(), value.length)
    }
}
