use aes::Aes128;
use hmac::Hmac;
use kbkdf::{Counter, Kbkdf, Params};
use sha2::Sha256;

use super::CryptoError;
type HmacSha256 = Hmac<Sha256>;

/// The type of derived keys for SMB2, outputting from kbkdf.
pub type DerivedKey = [u8; 16];

/// The input keying material for the 128-bit SMB2 derivations (MS-SMB2 3.1.4.2).
///
/// The KBKDF input key (KI) is the session key *truncated to or zero-padded
/// up to* the output key length — not the raw session key. With Kerberos
/// enctypes whose subkey is longer than 16 bytes (e.g. the 32-byte subkey of
/// aes256-cts-hmac-sha384-192), passing the full subkey produces keys that
/// servers (Samba's `smb2_signing_key_create`, which sets
/// `in_key_length = out_key_length = 16` for AES128-CMAC signing, and Windows
/// likewise) compute over their truncated session key will never match.
/// Building this type is the one place that sizes the session key, so the
/// derivation function stays concrete about what it accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyToDerive([u8; std::mem::size_of::<DerivedKey>()]);

impl KeyToDerive {
    /// Sizes a session key for derivation: truncate to, or zero-pad up to,
    /// the derived key length.
    pub fn from_session_key(session_key: &[u8]) -> Self {
        let mut key_bytes = [0u8; std::mem::size_of::<DerivedKey>()];
        let copy_len = session_key.len().min(key_bytes.len());
        key_bytes[..copy_len].copy_from_slice(&session_key[..copy_len]);
        Self(key_bytes)
    }
}

pub fn kbkdf_hmacsha256(
    key: &KeyToDerive,
    label: &[u8],
    context: &[u8],
) -> Result<DerivedKey, CryptoError> {
    let counter = Counter::<HmacSha256, Aes128>::default();

    let result = counter
        .derive(
            Params::builder(&key.0[..])
                .with_label(label)
                .with_context(context)
                .build(),
        )
        // Derivation may only fail with invalid data lengths,
        // which is expected to be correct here.
        .expect("Caller must derive with correct parameters!");

    Ok(result.into())
}
