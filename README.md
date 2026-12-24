# bi_fs_rs

`bi_fs_rs` is a Rust library for reading and writing file formats used by the
[Arma 3](https://arma3.com/) ecosystem. It provides PBO archive access and,
through the optional `sign` feature, support for Arma key and signature files.

## Features

- Open PBO files and enumerate their entry headers.
- Read individual files from PBO data blobs.
- Inspect PBO metadata such as file names and sizes.
- Generate V2 and V3 PBO hashes.
- Generate and verify RSA-based BISIGN signatures.
- Read and write private keys, public keys, and `.bisign` signature files.
- Use the same API for in-memory streams and files.

## Installation

PBO support is available without any optional features:

```toml
[dependencies]
bi_fs_rs = "2.0.0"
```

For key generation, PBO signing, and signature verification, enable the `sign`
feature:

```toml
[dependencies]
bi_fs_rs = { version = "2.0.0", features = ["sign"] }
```

The `sign` feature adds the RSA, SHA-1, and key authority dependencies.

## PBO files

Use `PBOHandle::open_file` to read a PBO and `PBOHandle::get_file_content` to
retrieve a file by its archived name:

```rust
use bi_fs_rs::pbo::handle::PBOHandle;
use std::path::Path;

fn main() -> anyhow::Result<()> {
    let mut pbo = PBOHandle::open_file(Path::new("addons/example.pbo"))?;

    for file in &pbo.files {
        println!("{} ({} bytes)", file.filename, file.size);
    }

    let config = pbo.get_file_content("config.cpp")?;
    println!("config.cpp: {} bytes", config.len());

    Ok(())
}
```

PBO entry names use backslashes in many Arma PBOs. Pass the name exactly as it
is represented in `PBOHandle::files`, or with the spelling used in the archive.
The returned data is a copy of the file contents.

## Signing and verification

With the `sign` feature enabled, create a private RSA key for an authority,
sign a PBO, and derive its public key:

```rust
use bi_fs_rs::{
    keys::{authority::Authority, private_key::BIPrivateKey, public_key::BIPublicKey},
    pbo::handle::PBOHandle,
    sign::version::BISignVersion,
};
use std::path::Path;

fn main() -> anyhow::Result<()> {
    let authority = Authority::try_new("my_authority")?;
    let private_key = BIPrivateKey::new(authority, 2048)?;

    let mut pbo = PBOHandle::open_file(Path::new("addons/example.pbo"))?;
    let signature = private_key.sign_pbo(&mut pbo, BISignVersion::V3)?;

    let public_key: BIPublicKey = private_key.into();
    assert!(public_key.verify_signature(&mut pbo, &signature)?);

    Ok(())
}
```

BISign supports the `V2` and `V3` hashing formats. `V3` is the default and
is usually preferred for newer content. The signature format and PBO hash
version must match during verification.

### Writing keys and signatures

The key and signature types implement `to_writer` and `from_reader` for `Seek`
plus `Read`/`Write` streams:

```rust
use bi_fs_rs::{
    keys::{authority::Authority, private_key::BIPrivateKey, public_key::BIPublicKey},
};
use std::fs::File;
use std::io::Cursor;

let key = BIPrivateKey::new(Authority::try_new("my_authority")?, 2048)?;

let mut private_file = File::create("my_authority.biprivatekey")?;
key.to_writer(&mut private_file)?;

let public_key: BIPublicKey = key.into();
let mut public_file = File::create("my_authority.bikey")?;
public_key.to_writer(&mut public_file)?;

let mut cursor = Cursor::new(Vec::new());
public_key.to_writer(&mut cursor)?;
cursor.set_position(0);
let restored = BIPublicKey::from_reader(&mut cursor)?;
```

Signatures expose the same binary stream API through `BiSignature::to_writer`
and `BiSignature::from_reader`.

## Supported formats

| Format | Module | Default support | Main operations |
| --- | --- | --- | --- |
| PBO | `pbo` | Always | Open, enumerate entries, read file contents, generate hashes |
| BISIGN signature | `sign` | `sign` feature | Generate, read, write, and verify signatures |
| BI private key | `keys::private_key` | `sign` feature | Generate, read, write, and sign PBOs |
| BI public key | `keys::public_key` | `sign` feature | Read, write, and verify signatures |
| Authority | `keys::authority` | `sign` feature | Validate and normalize authority names |

## Development

Run all tests:

```powershell
cargo test --all-features
```

Run formatting and Clippy checks:

```powershell
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
```

The test suite includes PBO parsing, PBO hashing, key/signature binary round
trips, signing and verification, tampered-PBO detection, and wrong-key
verification.

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE).

