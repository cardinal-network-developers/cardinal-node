//! The handle a program sees a person by (`apps.md#what-the-application-sees`,
//! D319): the first 16 bytes of HMAC-SHA-256, keyed by the account's handle
//! key (`profiles.md#account`, kind 22), of the program's name as the
//! platform gives it, a zero byte, and the person's identity id.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// HMAC-SHA-256 (RFC 2104) of `parts`, one after another, keyed by `key`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// The handle `program` sees the person `identity` by, made with the
/// account's handle key `key` (D319).
pub fn member_handle(key: &[u8; 32], program: &str, identity: &[u8; 32]) -> [u8; 16] {
    let mac = hmac_sha256(key, &[program.as_bytes(), &[0], identity]);
    mac[..16].try_into().expect("16 of 32")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 4231, test cases 1 and 2.
    #[test]
    fn hmac_sha256_is_rfc_4231s() {
        let one = hmac_sha256(&[0x0b; 20], &[b"Hi There"]);
        assert_eq!(
            one.to_vec(),
            hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
        let two = hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(
            two.to_vec(),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }

    /// A handle is the MAC of the name, a zero byte and the id, cut to 16
    /// bytes: the same for the same three, and another for another program
    /// or another key.
    #[test]
    fn a_handle_is_the_first_16_bytes_of_the_mac() {
        let key = [7u8; 32];
        let who = [9u8; 32];
        let h = member_handle(&key, "org.example.calendar", &who);
        let mut msg = b"org.example.calendar".to_vec();
        msg.push(0);
        msg.extend_from_slice(&who);
        assert_eq!(h[..], hmac_sha256(&key, &[&msg])[..16]);
        assert_eq!(h, member_handle(&key, "org.example.calendar", &who));
        assert_ne!(h, member_handle(&key, "org.example.photos", &who));
        assert_ne!(h, member_handle(&[8; 32], "org.example.calendar", &who));
    }
}
