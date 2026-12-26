//! Telling a device of Cardinal 0.1, the line before the fresh start
//! (0.1.31 or earlier), from one that does not answer. Its handshake is
//! this line's before D336, under labels that name `cardinal 1`: an
//! initiation proves nothing about its sender, and both packets end with 16
//! zero bytes after mac1. Each line is
//! silent to the other's (`link.md#silence`), so a device of 0.1 reached
//! with this line's handshake looks like nobody there. Where a person
//! takes up an invitation that went unanswered, [`answers_as_line_1`]
//! sends one initiation under 0.1's labels, from a key made for it alone,
//! so that the person can be told what it is. Nothing is admitted: the
//! response is only checked for 0.1's mac1, and no session follows.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use cardinal_crypto::{random_bytes, HybridKeyPair, KemPublicKey};
use tokio::net::UdpSocket;

use crate::handshake::{self, Encapsulation, InitiationParams, LINE_1};
use crate::packet::{self, resp, TYPE_RESPONSE};

/// The length of 0.1's response: this line's, and 16 zero bytes.
const LINE_1_RESPONSE_LEN: usize = packet::RESPONSE_LEN + 16;

/// Whether the device at `addr` whose static X25519 key is `responder`
/// answers, within `within`, an initiation under Cardinal 0.1's labels
/// with `secret`, an invitation's: whether it is a device of 0.1 that made
/// that invitation. Over UDP, which every 0.1 device listens on.
pub async fn answers_as_line_1(
    addr: SocketAddr,
    responder: [u8; 32],
    secret: &[u8],
    within: Duration,
) -> bool {
    tokio::time::timeout(within, ask(addr, responder, secret))
        .await
        .unwrap_or(false)
}

async fn ask(addr: SocketAddr, responder: [u8; 32], secret: &[u8]) -> bool {
    let local = HybridKeyPair::generate();
    let sender_index = u32::from_le_bytes(random_bytes());
    let p = InitiationParams {
        local: &local,
        remote_x25519: responder,
        remote_kem: None,
        secret: Some(secret),
        counter: 1,
        sender_index,
    };
    let no_kem = |_: &KemPublicKey| -> Encapsulation { unreachable!("no ML-KEM key is given") };
    let Ok(pending) = handshake::initiate_on(&LINE_1, &p, &random_bytes(), random_bytes(), no_kem)
    else {
        return false;
    };
    let unspecified: SocketAddr = match addr {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let Ok(socket) = UdpSocket::bind(unspecified).await else {
        return false;
    };
    if socket.connect(addr).await.is_err() || socket.send(pending.packet()).await.is_err() {
        return false;
    }
    let mac1 = packet::mac1_key_under(LINE_1.mac1, local.public_key().x25519());
    let mut buf = vec![0u8; packet::MAX_DATAGRAM];
    loop {
        let Ok(n) = socket.recv(&mut buf).await else {
            return false;
        };
        let pkt = &buf[..n];
        if n == LINE_1_RESPONSE_LEN
            && pkt[0] == TYPE_RESPONSE
            && packet::read_u32(pkt, resp::RECEIVER) == sender_index
            && packet::check_mac1(pkt, resp::MAC1, &mac1)
        {
            return true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0.1's labels make another initiation from the same inputs, which
    /// this line's mac1 key does not check: each line is silent to the
    /// other's.
    #[test]
    fn line_1s_initiation_is_not_this_lines() {
        let local = HybridKeyPair::from_seed(&[1; 32]);
        let responder = *HybridKeyPair::from_seed(&[2; 32]).public_key().x25519();
        let p = InitiationParams {
            local: &local,
            remote_x25519: responder,
            remote_kem: None,
            secret: Some(b"invitation secret"),
            counter: 1,
            sender_index: 7,
        };
        let no_kem = |_: &KemPublicKey| -> Encapsulation { unreachable!() };
        let two = handshake::initiate(&p, &[3; 32], [0; 3], no_kem).unwrap();
        let one = handshake::initiate_on(&LINE_1, &p, &[3; 32], [0; 3], no_kem).unwrap();
        assert_ne!(two.packet()[..], one.packet()[..]);
        let this = packet::mac1_key(&responder);
        assert!(packet::check_mac1(two.packet(), packet::init::MAC1, &this));
        assert!(!packet::check_mac1(one.packet(), packet::init::MAC1, &this));
        let theirs = packet::mac1_key_under(LINE_1.mac1, &responder);
        assert!(packet::check_mac1(
            one.packet(),
            handshake::LINE_1_MAC1,
            &theirs
        ));
        // as 0.1 has it: mac1 after the static, then 16 zero bytes
        assert_eq!(handshake::LINE_1_MAC1, 1184);
        assert_eq!(one.packet()[1200..], [0; 16]);
        assert_eq!(LINE_1_RESPONSE_LEN, 1180);
    }
}
