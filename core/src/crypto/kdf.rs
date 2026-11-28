use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use crate::protocol_encoding;

/// Derive 32-byte key using HKDF-SHA256
pub fn hkdf_derive_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);

    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm).expect("HKDF expand failed");

    okm
}

/// Current HKDF info encoding.
///
/// Format:
///
/// ```text
/// LP(field_0) || LP(field_1) || ... || LP(field_n)
/// ```
///
/// where:
///
/// ```text
/// LP(field) = u32le(len(field)) || field
/// ```
///
/// This keeps the old public API returning `Vec<u8>`, while delegating
/// the actual encoding to `protocol_encoding`.
pub fn encode_info(fields: &[&[u8]]) -> Vec<u8> {
    protocol_encoding::encode_info(fields).expect("encode_info field length must fit into u32")
}

/// Recommended salt: SHA256(session_id)
pub fn session_salt(session_id: &str) -> [u8; 32] {
    Sha256::digest(session_id.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn encode_info_matches_current_lp_encoding() {
        let info = encode_info(&[b"alpha", b"", &[0, 1, 2]]);

        assert_eq!(hex(&info), "05000000616c7068610000000003000000000102");
    }

    #[test]
    fn session_salt_is_sha256_of_session_id_utf8() {
        let salt = session_salt("session-current-v1");

        assert_eq!(
            hex(&salt),
            "fd02774453460246713d2321b7d8efc73816a712321eb0479bbd754e0980c4db"
        );
    }
}
