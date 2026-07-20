# librage

A robust, idiomatic Rust wrapper around the [rage](https://github.com/str4d/rage) encryption library (the Rust implementation of [age](https://age-encryption.org)).  
librage exposes a **safe, easy, and complete** API for encrypting and decrypting data using X25519 keys, scrypt passphrases, and SSH keys, with full streaming and armour support.

## Status

![CI](https://github.com/mroczect/librage/workflows/CI/badge.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)


## Features

- **X25519, passphrase (scrypt), and SSH (RSA, Ed25519) encryption/decryption** – all core recipient types supported by the age specification.
- **Multiple recipients** – encrypt once and let any of the specified private keys decrypt.
- **Multiple identities** – provide several identities when decrypting, and the library will try each one.
- **Streaming** – incremental processing for large files or network streams; no unnecessary copies.
- **ASCII armour (PEM)** – optional armoured output for text-safe storage and transmission.
- **Memory safety**
  - Secret keys (`KeyGenData::secret_key`) are wrapped in `Zeroizing<String>` and automatically zeroized on drop.
  - Passphrase-based functions accept either `&str` (for convenience) or `SecretString` (for guaranteed zeroization). See the [Security notes](#security-notes) below.
- **File helpers** – read recipients and identities directly from files (ignoring comments and blank lines).
- **Clean error handling** – every error includes a machine‑readable code and a human‑readable message; `LibrageError` implements `std::error::Error`.
- **Full test coverage** and lint‑free code (`cargo fmt`, `cargo clippy -- -D warnings`).

## Installation

Add the following to your `Cargo.toml`:

```toml
[dependencies]
librage = { git = "https://github.com/mroczect/librage.git" }
```

The library will be published on crates.io once it stabilises.  
Required dependencies (`age`, `serde`, `serde_json`, `thiserror`, `zeroize`) are pulled in automatically.

## Quick Start

```rust
use librage::*;

// Generate a new keypair
let kp = generate_keypair().unwrap();
println!("Public key: {}", kp.public_key);
// kp.secret_key is Zeroizing<String> – automatically cleared on drop

// Encrypt and decrypt with X25519
let plaintext = b"Hello, world!";
let ciphertext = encrypt(plaintext, &kp.public_key).unwrap();
let decrypted = decrypt(&ciphertext, &kp.secret_key).unwrap();
assert_eq!(decrypted, plaintext);

// Passphrase encryption
let cipher = encrypt_with_passphrase(b"secret data", "my password").unwrap();
let plain = decrypt_with_passphrase(&cipher, "my password").unwrap();

// SSH public key encryption (using an existing key)
let ssh_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN";
let ssh_cipher = encrypt_with_ssh(b"data", ssh_pub).unwrap();
let ssh_plain = decrypt_with_ssh(&ssh_cipher, ssh_private_key, None).unwrap();
```

## API Reference

### Key Generation

| Function                | Signature                                                  | Description                                                                          |
| ----------------------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `generate_keypair`      | `() -> Result<KeyGenData, LibrageError>`                   | Generates a new X25519 keypair.                                                      |
| `generate_keypair_json` | `() -> Result<String, LibrageError>`                       | Generates a keypair and returns a JSON response.                                     |
| `ssh_to_age_key`        | `(&str, Option<&str>) -> Result<KeyGenData, LibrageError>` | Placeholder; currently returns an error directing to the external `ssh-to-age` tool. |

### X25519 Encryption / Decryption

| Function                            | Signature                                                                         | Description                                                                                       |
| ----------------------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `encrypt`                           | `(plaintext: &[u8], public_key: &str) -> Result<Vec<u8>, LibrageError>`           | Encrypts data to a single X25519 public key.                                                      |
| `encrypt_with_armor`                | `(plaintext, public_key, armor: bool) -> Result<Vec<u8>, LibrageError>`           | Encrypts with optional ASCII armour (raw `Vec<u8>` if `armor = false`, armoured bytes if `true`). |
| `encrypt_multiple`                  | `(plaintext, public_keys: &[&str]) -> Result<Vec<u8>, LibrageError>`              | Encrypts to multiple X25519 public keys.                                                          |
| `encrypt_multiple_with_armor`       | `(plaintext, public_keys, armor: bool) -> Result<Vec<u8>, LibrageError>`          | Multiple recipients with armour control.                                                          |
| `decrypt`                           | `(ciphertext: &[u8], secret_key: &str) -> Result<Vec<u8>, LibrageError>`          | Decrypts with an X25519 secret key.                                                               |
| `decrypt_with_armor`                | `(ciphertext, secret_key, armor: bool) -> Result<Vec<u8>, LibrageError>`          | Decrypts, optionally interpreting input as armoured text.                                         |
| `decrypt_with_identities`           | `(ciphertext, identities: &[Box<dyn Identity>]) -> Result<Vec<u8>, LibrageError>` | Decrypts using multiple identities (mix of X25519 and SSH).                                       |
| `decrypt_with_identities_and_armor` | `(ciphertext, identities, armor: bool) -> Result<Vec<u8>, LibrageError>`          | Multiple identities with armour support.                                                          |
| `encrypt_stream`                    | `(reader: R, writer: W, public_key: &str) -> Result<(), LibrageError>`            | Streaming encryption to one recipient.                                                            |
| `encrypt_multiple_stream`           | `(reader, writer, public_keys: &[&str]) -> Result<(), LibrageError>`              | Streaming encryption to multiple recipients.                                                      |
| `decrypt_stream`                    | `(reader: R, writer: W, secret_key: &str) -> Result<(), LibrageError>`            | Streaming decryption with one identity.                                                           |

### Passphrase (scrypt)

| Function                            | Signature                                                                 | Description                                                       |
| ----------------------------------- | ------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| `encrypt_with_passphrase`           | `(plaintext, passphrase: &str) -> Result<Vec<u8>, LibrageError>`          | Encrypts with a passphrase. Note: the `&str` is **not** zeroized. |
| `encrypt_with_passphrase_and_armor` | `(plaintext, passphrase, armor: bool) -> Result<Vec<u8>, LibrageError>`   | Passphrase encryption with armour flag.                           |
| `encrypt_with_passphrase_secret`    | `(plaintext, passphrase: SecretString) -> Result<Vec<u8>, LibrageError>`  | Passphrase from `SecretString` (zeroized on drop).                |
| `decrypt_with_passphrase`           | `(ciphertext, passphrase: &str) -> Result<Vec<u8>, LibrageError>`         | Decrypts with a passphrase. The `&str` is **not** zeroized.       |
| `decrypt_with_passphrase_and_armor` | `(ciphertext, passphrase, armor: bool) -> Result<Vec<u8>, LibrageError>`  | Passphrase decryption with armour flag.                           |
| `decrypt_with_passphrase_secret`    | `(ciphertext, passphrase: SecretString) -> Result<Vec<u8>, LibrageError>` | Decrypt using `SecretString` (zeroized).                          |
| `encrypt_with_passphrase_stream`    | `(reader, writer, passphrase: &str) -> Result<(), LibrageError>`          | Streaming encryption with passphrase.                             |
| `decrypt_with_passphrase_stream`    | `(reader, writer, passphrase: &str) -> Result<(), LibrageError>`          | Streaming decryption with passphrase.                             |

### SSH Keys

| Function                            | Signature                                                                                        | Description                                                                 |
| ----------------------------------- | ------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------- |
| `encrypt_with_ssh`                  | `(plaintext, ssh_public_key: &str) -> Result<Vec<u8>, LibrageError>`                             | Encrypts to an SSH public key (RSA or Ed25519).                             |
| `encrypt_with_ssh_keys`             | `(plaintext, ssh_public_keys: &[&str]) -> Result<Vec<u8>, LibrageError>`                         | Encrypts to multiple SSH public keys.                                       |
| `encrypt_with_ssh_and_armor_option` | `(plaintext, ssh_pubkey, armor: bool) -> Result<Vec<u8>, LibrageError>`                          | SSH encryption with armour control.                                         |
| `decrypt_with_ssh`                  | `(ciphertext, ssh_private_key: &str, passphrase: Option<&str>) -> Result<Vec<u8>, LibrageError>` | Decrypts with an SSH private key. Supports encrypted keys via `passphrase`. |
| `decrypt_with_ssh_and_armor_option` | `(ciphertext, ssh_privkey, passphrase, armor: bool) -> Result<Vec<u8>, LibrageError>`            | SSH decryption with armour flag.                                            |
| `encrypt_with_ssh_stream`           | `(reader, writer, ssh_pubkey) -> Result<(), LibrageError>`                                       | Streaming SSH encryption.                                                   |
| `decrypt_with_ssh_stream`           | `(reader, writer, ssh_privkey, passphrase?) -> Result<(), LibrageError>`                         | Streaming SSH decryption.                                                   |

### Armour – dedicated functions (always return armoured `String`)

| Function                            | Signature                                                                                       | Description                                         |
| ----------------------------------- | ----------------------------------------------------------------------------------------------- | --------------------------------------------------- |
| `encrypt_and_armor`                 | `(plaintext, public_key: &str) -> Result<String, LibrageError>`                                 | Encrypts and returns a PEM‑encoded armoured string. |
| `decrypt_armored`                   | `(armored: &str, secret_key: &str) -> Result<Vec<u8>, LibrageError>`                            | Decrypts an armoured string.                        |
| `encrypt_with_passphrase_and_armor` | `(plaintext, passphrase: &str) -> Result<String, LibrageError>`                                 | Armoured passphrase encryption.                     |
| `decrypt_armored_with_passphrase`   | `(armored: &str, passphrase: &str) -> Result<Vec<u8>, LibrageError>`                            | Armoured passphrase decryption.                     |
| `encrypt_with_ssh_and_armor`        | `(plaintext, ssh_pubkey: &str) -> Result<String, LibrageError>`                                 | Armoured SSH encryption.                            |
| `decrypt_armored_with_ssh`          | `(armored: &str, ssh_privkey: &str, passphrase: Option<&str>) -> Result<Vec<u8>, LibrageError>` | Armoured SSH decryption.                            |

> **Note**: Functions with `_armor` in the name (e.g., `encrypt_with_armor`) accept a `bool` flag and return `Vec<u8>` (raw or armoured bytes).  
> The `*_and_armor` / `decrypt_armored_*` functions always return a `String` (PEM) or consume an armoured string.

### File Utilities

| Function                                    | Signature                                                                          | Description                                                                |
| ------------------------------------------- | ---------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `read_recipients_from_file`                 | `(path: impl AsRef<Path>) -> Result<Vec<String>, LibrageError>`                    | Reads recipients (one per line, `#` comments allowed).                     |
| `read_identities_from_file`                 | `(path: impl AsRef<Path>) -> Result<Vec<Box<dyn Identity>>, LibrageError>`         | Reads unencrypted identities from a file.                                  |
| `read_identities_from_file_with_passphrase` | `(path, passphrase: Option<&str>) -> Result<Vec<Box<dyn Identity>>, LibrageError>` | Reads identities, supporting encrypted SSH keys with the given passphrase. |

### Error Handling

`LibrageError` is an enum with the following variants:

- `KeyGenFailed`
- `SerializationFailed`
- `InvalidPublicKey`
- `InvalidSecretKey`
- `InvalidSshKey`
- `EncryptionFailed`
- `DecryptionFailed`
- `Io` (transparently from `std::io::Error`)

Each variant carries a `String` message. The method `to_body()` returns an `ErrorBody` with a machine‑readable `code` and the human‑readable `message`.

`LibrageError` implements `std::error::Error`, so you can use the `?` operator in functions returning `Result`.

**Example:**

```rust
use librage::*;

fn try_decrypt() -> Result<(), LibrageError> {
    let ciphertext = encrypt(b"data", "invalid_key")?; // will fail
    Ok(())
}

fn main() {
    match try_decrypt() {
        Ok(_) => println!("Success"),
        Err(LibrageError::InvalidPublicKey(e)) => eprintln!("Bad public key: {}", e),
        Err(e) => eprintln!("Other error: {}", e),
    }
}
```

## Security Notes

- **Secret key zeroization**: `KeyGenData::secret_key` is wrapped in `Zeroizing<String>`. Once the value goes out of scope, it is overwritten with zeros.
- **Passphrase handling**:
  - Functions that accept `&str` (e.g., `encrypt_with_passphrase`) do **not** zeroize the input. Use them only when the passphrase lifetime is short or the environment is trusted.
  - For long‑lived or sensitive applications, prefer the `*_secret` variants that take `SecretString` (from `age::secrecy`). Those are automatically zeroized on drop.
- **SSH private keys**: When decrypting with an encrypted SSH key, the passphrase is processed through `SecretString` internally, but the original `&str` provided by the caller is not altered. Consider reading passphrases directly into `SecretString` if possible.

## Streaming

All `_stream` functions accept `R: Read` and `W: Write`. They process data incrementally, making them suitable for large files or network streams.

**Example – encrypt a file:**

```rust
let mut input = File::open("data.txt")?;
let mut output = File::create("data.txt.age")?;
encrypt_stream(&mut input, &mut output, "age1...")?;
```

## License

This project is licensed under the [MIT License](LICENSE).

## Contributing

Contributions are welcome. Please ensure your code passes:

```bash
cargo fmt --all
cargo clippy -- -D warnings
cargo test
```

before submitting a pull request
