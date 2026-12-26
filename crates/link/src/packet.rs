//! Packet formats (`link.md#packets`): sizes, offsets and `mac1`.
//! Integers are little-endian. Type 3, the cookie reply, is retired
//! (D103): one is dropped as any packet of a type nobody defined.

use cardinal_crypto::{ct_eq, hash_parts, keyed_hash};

/// Largest datagram any carrier must deliver.
pub const MAX_DATAGRAM: usize = 1232;
/// Initiation packet length.
pub const INITIATION_LEN: usize = 1216;
/// Response packet length.
pub const RESPONSE_LEN: usize = 1164;
/// Header of a data packet, authenticated as associated data.
pub const DATA_HEADER_LEN: usize = 16;
/// AEAD tag length.
pub const TAG_LEN: usize = 16;
/// Smallest data packet: a header and an empty ciphertext.
pub const DATA_MIN_LEN: usize = DATA_HEADER_LEN + TAG_LEN;
/// Largest data packet (`link.md#packets`, D135): every packet that is not
/// itself relayed is at most 1224 bytes, so that with the 8-byte relay
/// header it is exactly [`MAX_DATAGRAM`].
pub const DATA_MAX_LEN: usize = MAX_DATAGRAM - RELAY_HEADER_LEN;
/// Largest plaintext of a data packet.
pub const MAX_PLAINTEXT: usize = DATA_MAX_LEN - DATA_MIN_LEN;
/// Relay header length (`hosts.md#relay`).
pub const RELAY_HEADER_LEN: usize = 8;

/// Packet type bytes.
pub const TYPE_INITIATION: u8 = 1;
/// Response.
pub const TYPE_RESPONSE: u8 = 2;
/// Data.
pub const TYPE_DATA: u8 = 4;
/// Relayed.
pub const TYPE_RELAYED: u8 = 5;
/// A probe, outside any session (`hosts.md#probe`).
pub const TYPE_PROBE: u8 = 6;
/// The answer to a probe.
pub const TYPE_PROBE_ANSWER: u8 = 7;
/// A probe's length.
pub const PROBE_LEN: usize = 28;
/// A probe answer's length.
pub const PROBE_ANSWER_LEN: usize = 12;

/// Field offsets of an initiation.
pub mod init {
    /// Secret hint (3 bytes after the type byte).
    pub const HINT: usize = 1;
    /// Sender index.
    pub const SENDER: usize = 4;
    /// Counter.
    pub const COUNTER: usize = 8;
    /// Ephemeral X25519 key.
    pub const EPHEMERAL: usize = 16;
    /// ML-KEM ciphertext.
    pub const KEM_CT: usize = 48;
    /// Encrypted static key.
    pub const STATIC: usize = 1136;
    /// Encrypted empty payload: the proof that the initiator holds the
    /// static key it names (D336).
    pub const PROOF: usize = 1184;
    /// mac1.
    pub const MAC1: usize = 1200;
}

/// Field offsets of a response.
pub mod resp {
    /// Sender index.
    pub const SENDER: usize = 4;
    /// Receiver index.
    pub const RECEIVER: usize = 8;
    /// Ephemeral X25519 key.
    pub const EPHEMERAL: usize = 12;
    /// ML-KEM ciphertext.
    pub const KEM_CT: usize = 44;
    /// Encrypted empty payload.
    pub const EMPTY: usize = 1132;
    /// mac1.
    pub const MAC1: usize = 1148;
}

/// Reads a little-endian u32.
pub fn read_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

/// Reads a little-endian u64.
pub fn read_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

/// The label of the mac1 key.
pub const MAC1_LABEL: &[u8] = b"cardinal 2 mac1";

/// `m1 = H("cardinal 2 mac1" || static)`, the mac1 key of the packet's
/// receiver.
pub fn mac1_key(receiver_static: &[u8; 32]) -> [u8; 32] {
    mac1_key_under(MAC1_LABEL, receiver_static)
}

/// `H(label || static)`: [`mac1_key`] under another line's label.
pub(crate) fn mac1_key_under(label: &[u8], receiver_static: &[u8; 32]) -> [u8; 32] {
    hash_parts(&[label, receiver_static])
}

/// `first16(BLAKE3.keyed_hash(m1, bytes))`.
pub fn mac1(key: &[u8; 32], bytes: &[u8]) -> [u8; 16] {
    keyed_hash(key, bytes)[..16].try_into().expect("16 bytes")
}

/// Fills in mac1 of a handshake packet, which starts at `mac1_at`.
pub fn seal_mac1(packet: &mut [u8], mac1_at: usize, m1: &[u8; 32]) {
    let m = mac1(m1, &packet[..mac1_at]);
    packet[mac1_at..mac1_at + 16].copy_from_slice(&m);
}

/// Checks mac1 of a handshake packet.
pub fn check_mac1(packet: &[u8], mac1_at: usize, m1: &[u8; 32]) -> bool {
    let m = mac1(m1, &packet[..mac1_at]);
    ct_eq(&m, &packet[mac1_at..mac1_at + 16])
}

/// The relay header `5, 0, 0, 0, channel (u32)`.
pub fn relay_header(channel: u32) -> [u8; RELAY_HEADER_LEN] {
    let mut h = [0u8; RELAY_HEADER_LEN];
    h[0] = TYPE_RELAYED;
    h[4..8].copy_from_slice(&channel.to_le_bytes());
    h
}

/// Splits a relayed packet into its channel and inner packet.
pub fn parse_relayed(packet: &[u8]) -> Option<(u32, &[u8])> {
    if packet.len() <= RELAY_HEADER_LEN || packet[0] != TYPE_RELAYED || packet[1..4] != [0, 0, 0] {
        return None;
    }
    Some((read_u32(packet, 4), &packet[RELAY_HEADER_LEN..]))
}

/// The 16-byte data header.
pub fn data_header(phase: u8, receiver: u32, counter: u64) -> [u8; DATA_HEADER_LEN] {
    let mut h = [0u8; DATA_HEADER_LEN];
    h[0] = TYPE_DATA;
    h[1] = phase;
    h[4..8].copy_from_slice(&receiver.to_le_bytes());
    h[8..16].copy_from_slice(&counter.to_le_bytes());
    h
}

/// The ChaCha20-Poly1305 nonce of a data packet: 4 zero bytes, then the
/// counter.
pub fn data_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_sums() {
        assert_eq!(init::MAC1 + 16, INITIATION_LEN);
        assert_eq!(init::PROOF + TAG_LEN, init::MAC1);
        assert_eq!(init::STATIC + 48, init::PROOF);
        assert_eq!(init::KEM_CT + 1088, init::STATIC);
        assert_eq!(resp::MAC1 + 16, RESPONSE_LEN);
        assert_eq!(resp::EMPTY + TAG_LEN, resp::MAC1);
        assert_eq!(resp::KEM_CT + 1088, resp::EMPTY);
        const { assert!(DATA_MAX_LEN + RELAY_HEADER_LEN == MAX_DATAGRAM) };
        assert_eq!(DATA_MAX_LEN, 1224);
        const { assert!(INITIATION_LEN + RELAY_HEADER_LEN <= MAX_DATAGRAM) };
    }

    #[test]
    fn macs() {
        let mut p = vec![1u8; INITIATION_LEN];
        let k = mac1_key(&[5u8; 32]);
        seal_mac1(&mut p, init::MAC1, &k);
        assert!(check_mac1(&p, init::MAC1, &k));
        p[3] ^= 1;
        assert!(!check_mac1(&p, init::MAC1, &k));
    }
}
