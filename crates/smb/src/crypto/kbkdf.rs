use aes::Aes128;
use hmac::Hmac;
use kbkdf::{Counter, Kbkdf, Params};
use sha2::Sha256;

use super::CryptoError;
type HmacSha256 = Hmac<Sha256>;

/// The type of derived keys for SMB2, outputting from kbkdf.
pub type DerivedKey = [u8; 16];


pub fn kbkdf_hmacsha256(
    key: &[u8],
    label: &[u8],
    context: &[u8],
) -> Result<DerivedKey, CryptoError> {
    let counter = Counter::<HmacSha256, Aes128>::default();

    // SMB3 signing/encryption keys derived here are always 128-bit, and the
    // KBKDF input key (KI) must be the session key *truncated or zero-padded
    // to the output key length* — not the raw session key. With Kerberos
    // enctypes whose subkey is longer than 16 bytes (e.g. the 32-byte
    // subkey of aes256-cts-hmac-sha384-192), passing the full subkey
    // produces keys that servers (Samba's `smb2_signing_key_create`, which
    // sets `in_key_length = out_key_length = 16` for AES128-CMAC signing,
    // and Windows likewise) compute over their truncated session key will
    // never match. See MS-SMB2 2.2.22 / [MS-SMB3] KBKDF.
    let mut key_bytes = [0u8; std::mem::size_of::<DerivedKey>()];
    let copy_len = key.len().min(key_bytes.len());
    key_bytes[..copy_len].copy_from_slice(&key[..copy_len]);

    let result = counter
        .derive(
            Params::builder(&key_bytes[..])
                .with_label(label)
                .with_context(context)
                .build(),
        )
        // Derivation may only fail with invalid data lengths,
        // which is expected to be correct here.
        .expect("Caller must derive with correct parameters!");

    Ok(result.into())
}
