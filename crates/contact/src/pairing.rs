//! Pairing two devices in the same place (`contact.md#pairing`).
//!
//! The device that **shows** the code advertises its channel and listens:
//! on a local network on UDP, `_cardinal-pair._udp` with `c=<channel>`, one
//! datagram a message; over Bluetooth by a tag made from the channel alone
//! ([`crate::ble::pairing_key`]), on an L2CAP channel, each message
//! prefixed by its length as link packets are. The device where the code
//! is **typed** finds it and starts. Both carriers run the same exchange,
//! against the same count of failed attempts:
//!
//! 1. typer → shower: `{0: 4, 1: r, 2: 2}`, 16 random bytes and the
//!    labels it speaks; the shower answers `{0: 4, 1: r, 2: 2}` with its
//!    own (D313). A start without field 2 is from Cardinal 0.1, which
//!    speaks other labels and can never pair with this: the shower answers
//!    it with nothing, and a typer answered without it ends the attempt
//!    ([`ContactError::BeforeFreshStart`]); neither counts against the
//!    code. CPace's session identifier is `BLAKE3("cardinal 2 pair" ||
//!    varint(channel) || shower's r || typer's r)`: no addresses;
//! 2. typer → shower: `{0: 1, 1: CPace share}` (the typer is the CPace
//!    initiator); shower → typer: `{0: 1, 1: share}`, then `{0: 2, 1: tag}`;
//! 3. typer → shower: `{0: 2, 1: tag}`; a wrong tag ends the attempt, and
//!    after three failed attempts the shower stops using the code;
//! 4. typer, then shower: `{0: 3, 1: nonce, 2: ciphertext}` carrying each
//!    side's identity id (if any), the X25519 half of its link key, link
//!    endpoint, suggested name, from a shower pairing again the fingerprint
//!    of its removed key (6, D270), and from the typer the power it adds a
//!    device with no identity at (7); no device key and no proof (D201);
//!    then `{0: 5, 1: ciphertext}`, the ML-KEM half of
//!    its link key under `derive("pair typer key", K)` or `derive("pair
//!    shower key", K)` with a zero nonce (D169), so that every datagram
//!    fits a link packet's 1232 bytes. A side with one of the two and not
//!    the other within 10 seconds ends the attempt.
//!
//! Both then open a link session with `derive("invite", K)` as the secret
//! ([`Paired::secret_entry`], [`Paired::link_target`]); over Bluetooth on
//! the same channel ([`Paired::channel`], [`Paired::target_on`]). A device
//! with no identity sends first in it, on the `contact` service, `device`:
//! its whole key and its proof of possession for joining at the power of
//! step 5 ([`device_message`]); the typer checks it ([`Adds::device`]),
//! and ends the session, writing nothing, on a bad one (D201).

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use cardinal_crypto::aead::{
    xchacha20poly1305_decrypt, xchacha20poly1305_encrypt, xchacha20poly1305_encrypt_random,
};
use cardinal_crypto::suite::{Algorithm, ADD_KEY_CONTEXT};
use cardinal_crypto::{
    ct_eq, derive, hash_parts, keyed_hash_parts, random_bytes, Cpace, CpaceRole, DeviceKey,
    HybridPublicKey, Purpose,
};
use cardinal_encoding::{write_varint, Record};
use cardinal_link::{ExpectedPeer, SecretEntry, Target};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::ble::BoxChannel;
use crate::code::PairingCode;
use crate::endpoint::EndpointAddr;
use crate::ContactError;

/// How many failed attempts a code survives.
pub const MAX_ATTEMPTS: u32 = 3;
/// Power values (`identity.md#keys-and-powers`).
pub const POWER_DEVICE: u64 = 1;
/// Admin power.
pub const POWER_ADMIN: u64 = 2;

const OP_SHARE: u64 = 1;
const OP_TAG: u64 = 2;
const OP_INFO: u64 = 3;
const OP_START: u64 = 4;
/// The ML-KEM half of a side's link key (D169).
const OP_KEY: u64 = 5;
/// Bytes of each side's random value.
pub const RANDOM_LEN: usize = 16;
const RETRANSMIT: Duration = Duration::from_millis(300);
/// How long a side waits for the second of step 5's two messages once it
/// has the first (D169).
const HALF_WAIT: Duration = Duration::from_secs(10);
/// The longest pairing message read.
const MAX_MESSAGE: usize = 4096;
/// Starts kept at once, from different senders: a start is no guess.
const MAX_STARTS: usize = 16;
/// Channels being read at once.
const MAX_CHANNELS: usize = 4;
/// How long a channel may go without a message.
const CHANNEL_QUIET: Duration = Duration::from_secs(15);

/// What this device tells the other side.
#[derive(Clone)]
pub struct LocalDevice {
    /// Identity id, if this device has one.
    pub identity: Option<[u8; 32]>,
    /// The device key, ML-DSA-44: it signs the proof a device with no
    /// identity sends in the session (D201).
    pub signing_key: Arc<DeviceKey>,
    /// The device's link key.
    pub link_key: HybridPublicKey,
    /// Where its link endpoint listens.
    pub link_endpoint: EndpointAddr,
    /// The name it suggests for itself.
    pub name: String,
    /// On a typer adding a device: the power it adds a shower with no
    /// identity at, [`POWER_DEVICE`] or [`POWER_ADMIN`], sent in field 7.
    /// The new device signs for exactly that.
    pub adds_at: Option<u64>,
    /// On a shower pairing again after its person's log removed its key
    /// (D268): the fingerprint of that removed key, sent in field 6, by
    /// which the admin device finds the device node it replaces (D270). A
    /// typer never sends it.
    pub removed_key: Option<[u8; 32]>,
}

/// What the other side told us.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    /// Its identity id, if any.
    pub identity: Option<[u8; 32]>,
    /// Its full link key.
    pub link_key: HybridPublicKey,
    /// Its link endpoint.
    pub endpoint: EndpointAddr,
    /// Its suggested name.
    pub name: String,
    /// From a typer: the power it adds this device at, if this has no
    /// identity (field 7).
    pub power: Option<u64>,
    /// From a shower pairing again: the fingerprint of its removed key
    /// (field 6, D270).
    pub removed_key: Option<[u8; 32]>,
}

/// On a typer, a shower with no identity paired with: whom it joins, at
/// what power, under which link key. Its key and proof come in the
/// session (D201): [`Adds::device`] checks them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adds {
    /// The identity it joins (the proof's binding).
    pub identity: [u8; 32],
    /// The power the typer sent in step 5, and adds it at.
    pub power: u64,
    /// Its link key, from step 5.
    pub link_key: HybridPublicKey,
    /// Its suggested name.
    pub name: String,
    /// The fingerprint of the removed key it pairs again in place of, as
    /// it said in field 6 (D270): proves nothing, and needs to prove
    /// nothing, since the typed code is what lets it in.
    pub replaces: Option<[u8; 32]>,
}

impl Adds {
    /// The device to add, from its `device` message: its whole key and its
    /// proof for joining at exactly this power under this link key. A key
    /// of another length, a weak one, or a proof that does not verify is
    /// refused (`contact.md#pairing`, D195, D201).
    pub fn device(&self, public: &[u8], proof: &[u8]) -> Result<NewDevice, ContactError> {
        let d = NewDevice {
            identity: self.identity,
            public: public.to_vec(),
            power: self.power,
            link_key: self.link_key.clone(),
            proof: proof.to_vec(),
            name: self.name.clone(),
        };
        if Algorithm::MlDsa44.is_weak(public) {
            return Err(ContactError::Malformed("device key"));
        }
        if !d.verify() {
            return Err(ContactError::BadProof);
        }
        Ok(d)
    }
}

/// A device to add to this device's identity: everything the identity
/// layer needs for an `add_key` op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDevice {
    /// The identity it joins (the proof's binding).
    pub identity: [u8; 32],
    /// Its whole key, ML-DSA-44.
    pub public: Vec<u8>,
    /// The power its proof asks for.
    pub power: u64,
    /// Its link key.
    pub link_key: HybridPublicKey,
    /// The proof of possession.
    pub proof: Vec<u8>,
    /// Its suggested name (for the account space, never the log).
    pub name: String,
}

impl NewDevice {
    /// Its key's fingerprint.
    pub fn key(&self) -> [u8; 32] {
        Algorithm::MlDsa44.fingerprint(&self.public)
    }

    /// Checks the proof, under `cardinal 2 add key`.
    pub fn verify(&self) -> bool {
        let m = proof_message(&self.identity, &self.key(), self.power, &self.link_key);
        Algorithm::MlDsa44
            .verify(&self.public, ADD_KEY_CONTEXT, &m, &self.proof)
            .is_ok()
    }
}

/// `binding || fingerprint(key) || varint(power) || encoding of link key`,
/// signed under `cardinal 2 add key` (`identity.md#operations`).
pub fn proof_message(
    binding: &[u8; 32],
    key: &[u8; 32],
    power: u64,
    link_key: &HybridPublicKey,
) -> Vec<u8> {
    let mut m = binding.to_vec();
    m.extend_from_slice(key);
    write_varint(power, &mut m);
    m.extend_from_slice(&link_key.encode());
    m
}

/// What a device with no identity sends first in the session of step 6:
/// `device`, its whole key and its proof for joining `identity` at
/// `power` under its link key (`contact.md#pairing`, D201).
pub fn device_message(
    local: &LocalDevice,
    identity: &[u8; 32],
    power: u64,
) -> Result<crate::ContactMessage, ContactError> {
    let key = local.signing_key.fingerprint();
    let m = proof_message(identity, &key, power, &local.link_key);
    let proof = local
        .signing_key
        .sign(ADD_KEY_CONTEXT, &m)
        .map_err(|_| ContactError::BadProof)?;
    Ok(crate::ContactMessage::Device {
        key: local.signing_key.public_key().to_vec(),
        proof,
    })
}

/// Which side of the pairing this device was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairRole {
    /// Typed the code (CPace initiator, link initiator).
    Typer,
    /// Showed the code.
    Shower,
}

/// A completed pairing.
pub struct Paired {
    /// Our role.
    pub role: PairRole,
    /// The other device.
    pub peer: PeerInfo,
    /// `derive("invite", K)`: the secret for the link session.
    pub link_secret: Zeroizing<[u8; 32]>,
    /// On the typer, when the shower has no identity: the device to add,
    /// once it sends its key and proof in the session ([`Adds::device`]).
    pub adds: Option<Adds>,
    /// On a shower with no identity: the power it is added at, the one the
    /// typer named, to show its person ("This device will join as ...")
    /// before it signs anything.
    pub joins_at: Option<u64>,
    /// The channel the pairing ran over, where it ran over one (Bluetooth):
    /// the link session runs over it next, attached on both sides.
    pub channel: Option<BoxChannel>,
}

impl std::fmt::Debug for Paired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Paired")
            .field("role", &self.role)
            .field("peer", &self.peer.name)
            .field("joins_at", &self.joins_at)
            .field("channel", &self.channel.is_some())
            .finish_non_exhaustive()
    }
}

impl Paired {
    fn expected(&self) -> ExpectedPeer {
        // the device claim names the key by fingerprint, checked against
        // the peer's log once it is here (D201)
        ExpectedPeer {
            identity: self.peer.identity,
            signing_key: None,
            no_identity: self.peer.identity.is_none(),
        }
    }

    /// For the shower: the secret its link endpoint accepts from the typer.
    pub fn secret_entry(&self) -> SecretEntry {
        SecretEntry {
            secret: Zeroizing::new(self.link_secret.to_vec()),
            uses: Some(1),
            peer_link_key: Some(self.peer.link_key.clone()),
            expected: self.expected(),
        }
    }

    /// For the typer over a channel: the link session over it, once
    /// attached (`Endpoint::connect_on`, which uses no address).
    pub fn target_on(&self, carrier: cardinal_link::CarrierKind) -> Target {
        let nowhere = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        Target::new(nowhere, carrier, &self.peer.link_key)
            .with_secret(&self.link_secret[..])
            .expect(self.expected())
    }

    /// For the typer: where and how to open the link session.
    pub fn link_target(&self) -> Result<Target, ContactError> {
        // Not malformed: an endpoint this version cannot use, for its
        // carrier or its address, or a host name.
        let endpoint = &self.peer.endpoint;
        let at = endpoint.socket_addr().zip(endpoint.carrier());
        let (addr, carrier) = at.ok_or(ContactError::Unusable("link endpoint"))?;
        Ok(Target::new(addr, carrier, &self.peer.link_key)
            .with_secret(&self.link_secret[..])
            .expect(self.expected()))
    }
}

/// `BLAKE3("cardinal 2 pair" || varint(channel) || shower's random ||
/// typer's random)`.
pub fn session_id(channel: u16, shower: &[u8; RANDOM_LEN], typer: &[u8; RANDOM_LEN]) -> [u8; 32] {
    let mut ch = Vec::new();
    write_varint(channel as u64, &mut ch);
    hash_parts(&[b"cardinal 2 pair", &ch, shower, typer])
}

fn confirm_tag(k: &[u8; 32], own_share: &[u8]) -> [u8; 32] {
    keyed_hash_parts(k, &[b"cardinal 2 pair confirm", own_share])
}

fn msg(op: u64, f1: &[u8]) -> Vec<u8> {
    Record::new().with(0, op).with(1, f1.to_vec()).encode()
}

/// Field 2 of a start: the labels this device speaks, `cardinal 2` (D313).
const LABELS: u64 = 2;

/// A start, step 1's message each way: `{0: 4, 1: r, 2: 2}` (D313).
fn start_msg(r: &[u8; RANDOM_LEN]) -> Vec<u8> {
    Record::new()
        .with(0, OP_START)
        .with(1, r.to_vec())
        .with(2, LABELS)
        .encode()
}

fn parse(bytes: &[u8]) -> Option<(u64, Record)> {
    let r = Record::decode(bytes).ok()?;
    Some((r.uint(0).ok()?, r))
}

/// Whether a message that opens a channel is pairing's: a record, whose
/// header's low three bits are 5, where a link packet's first byte is its
/// type, 1 to 4 on a channel of its own (`carriers/ble.md`, Finding): the
/// first is an initiation, and relayed packets go only through a host.
pub fn is_pairing_message(first: &[u8]) -> bool {
    first.first().is_some_and(|b| b & 7 == 5)
}

/// The associated data of the information a side sends: its role, so that
/// neither side's message can be sent back to it as the other's.
fn info_label(from: PairRole) -> &'static [u8] {
    match from {
        PairRole::Typer => b"cardinal 2 pair typer",
        PairRole::Shower => b"cardinal 2 pair shower",
    }
}

/// The key the ML-KEM half of a side's link key is sealed under: one for
/// each role, each encrypting once, so the zero nonce is safe (D169).
fn key_key(k: &[u8; 32], from: PairRole) -> Zeroizing<[u8; 32]> {
    match from {
        PairRole::Typer => derive(Purpose::PairTyperKey, k),
        PairRole::Shower => derive(Purpose::PairShowerKey, k),
    }
}

/// What a side sends in step 5: its information, with the X25519 half of
/// its link key, and then the ML-KEM half, each one datagram (D169).
fn seal_info(k: &[u8; 32], local: &LocalDevice, from: PairRole) -> Vec<Vec<u8>> {
    let kem = xchacha20poly1305_encrypt(
        &key_key(k, from),
        &[0; 24],
        b"",
        local.link_key.kem().as_bytes(),
    );
    let half = Record::new().with(0, OP_KEY).with(1, kem).encode();
    vec![seal_info_only(k, local, from), half]
}

fn seal_info_only(k: &[u8; 32], local: &LocalDevice, from: PairRole) -> Vec<u8> {
    // field 2 is no longer used: the key and the proof go in the session
    // (D201). Field 6, the removed key of a device pairing again, is the
    // shower's only (D270).
    let removed = match from {
        PairRole::Shower => local.removed_key,
        PairRole::Typer => None,
    };
    let plain = Record::new()
        .with_opt(1, local.identity)
        .with(3, *local.link_key.x25519())
        .with(4, local.link_endpoint.to_record())
        .with(5, local.name.as_str())
        .with_opt(6, removed)
        .with_opt(7, local.adds_at)
        .encode();
    let key = derive(Purpose::Pair, k);
    let (nonce, ct) = xchacha20poly1305_encrypt_random(&key, info_label(from), &plain);
    Record::new()
        .with(0, OP_INFO)
        .with(1, nonce)
        .with(2, ct)
        .encode()
}

/// A side's information before the ML-KEM half of its link key is put
/// with it.
#[derive(Clone)]
struct Half {
    info: Record,
    x25519: [u8; 32],
}

fn open_info(k: &[u8; 32], r: &Record, from: PairRole) -> Result<Half, ContactError> {
    let bad = |_| ContactError::Malformed("pairing info");
    let nonce = r.bytes_n::<24>(1).map_err(bad)?;
    let ct = r.bytes(2).map_err(bad)?;
    let key = derive(Purpose::Pair, k);
    let plain = Zeroizing::new(
        xchacha20poly1305_decrypt(&key, &nonce, info_label(from), ct)
            .map_err(|_| ContactError::Malformed("pairing info decryption"))?,
    );
    let p = Record::decode(&plain).map_err(|_| ContactError::Malformed("pairing info"))?;
    Ok(Half {
        x25519: p.bytes_n::<32>(3).map_err(bad)?,
        info: p,
    })
}

/// The ML-KEM half of a side's link key, from its `{0: 5, 1: ciphertext}`.
fn open_key(k: &[u8; 32], r: &Record, from: PairRole) -> Result<Vec<u8>, ContactError> {
    let ct = r
        .bytes(1)
        .map_err(|_| ContactError::Malformed("pairing key"))?;
    xchacha20poly1305_decrypt(&key_key(k, from), &[0; 24], b"", ct)
        .map_err(|_| ContactError::Malformed("pairing key decryption"))
}

/// The two halves put together: the sender's link key is the record
/// `{1: X25519 half, 2: ML-KEM half}`, checked as any hybrid public key.
/// A field 6 that is not 32 bytes, or one from the typer, ends the attempt
/// (D270).
fn joined(half: &Half, kem: &[u8], from: PairRole) -> Result<PeerInfo, ContactError> {
    let p = &half.info;
    let bad = |_| ContactError::Malformed("pairing info");
    let removed_key = match from {
        PairRole::Shower => p
            .opt_bytes_n::<32>(6)
            .map_err(|_| ContactError::Malformed("a removed key of another length"))?,
        PairRole::Typer if p.contains(6) => {
            return Err(ContactError::Malformed("a removed key from the typer"))
        }
        PairRole::Typer => None,
    };
    // a name that travels is at most 256 bytes (D181)
    if !cardinal_encoding::name_fits(p.opt_text(5).map_err(bad)?.unwrap_or_default()) {
        return Err(ContactError::Malformed("a name of more than 256 bytes"));
    }
    let key = Record::new().with(1, half.x25519).with(2, kem.to_vec());
    Ok(PeerInfo {
        identity: p.opt_bytes_n::<32>(1).map_err(bad)?,
        link_key: HybridPublicKey::from_record(&key)
            .map_err(|_| ContactError::Malformed("pairing link key"))?,
        endpoint: EndpointAddr::from_record(p.record(4).map_err(bad)?),
        name: p.opt_text(5).map_err(bad)?.unwrap_or_default().to_string(),
        power: p.opt_uint(7).map_err(bad)?,
        removed_key,
    })
}

/// On a device with no identity, the power the typer named, which it
/// joins at: one of the two, or the attempt ends.
fn joins_at(local: &LocalDevice, peer: &PeerInfo) -> Result<Option<u64>, ContactError> {
    match (local.identity, peer.identity) {
        (None, Some(_)) => match peer.power {
            Some(p @ (POWER_DEVICE | POWER_ADMIN)) => Ok(Some(p)),
            Some(_) => Err(ContactError::Malformed("pairing power")),
            None => Err(ContactError::Malformed("pairing info without a power")),
        },
        _ => Ok(None),
    }
}

/// The local address a socket uses to reach `peer`.
async fn bind_toward(peer: SocketAddr) -> std::io::Result<UdpSocket> {
    let unspec: SocketAddr = match peer {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let s = UdpSocket::bind(unspec).await?;
    s.connect(peer).await?;
    Ok(s)
}

/// Reads one message from a channel: its length, little-endian, then it.
pub async fn read_message(ch: &mut BoxChannel) -> std::io::Result<Vec<u8>> {
    let n = ch.read_u16_le().await? as usize;
    if n > MAX_MESSAGE {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut b = vec![0u8; n];
    ch.read_exact(&mut b).await?;
    Ok(b)
}

/// Writes one message to a channel, prefixed by its length.
async fn write_messages(ch: &mut BoxChannel, ms: &[Vec<u8>]) -> std::io::Result<()> {
    let mut out = Vec::new();
    for m in ms {
        out.extend_from_slice(&(m.len() as u16).to_le_bytes());
        out.extend_from_slice(m);
    }
    ch.write_all(&out).await?;
    ch.flush().await
}

/// Who a message came from, on the shower.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum From {
    Udp(SocketAddr),
    Channel(u64),
}

struct Started {
    from: From,
    typer: [u8; RANDOM_LEN],
    shower: [u8; RANDOM_LEN],
}

struct ShowerAttempt {
    from: From,
    peer_share: Vec<u8>,
    k: Zeroizing<[u8; 32]>,
    replies: Vec<Vec<u8>>,
    confirmed: bool,
    started: Instant,
    /// Step 5's two messages from the typer, as they come, and when the
    /// first of them came (D169).
    info: Option<Half>,
    kem: Option<Vec<u8>>,
    half_at: Option<Instant>,
}

/// What a message did, on the shower.
enum Heard {
    /// Answer with these, if anything.
    Answer(Vec<Vec<u8>>),
    /// The attempt on this channel failed: close it.
    Failed,
    /// Paired: send the last answers, and done.
    Done(Box<Paired>, Vec<Vec<u8>>),
}

/// The shower's side of the exchange, whatever carries it: one attempt at
/// a time, counting failures against the code.
struct ShowerState {
    code: PairingCode,
    local: LocalDevice,
    pw: Zeroizing<Vec<u8>>,
    failures: u32,
    starts: VecDeque<Started>,
    attempt: Option<ShowerAttempt>,
}

impl ShowerState {
    fn fail(&mut self) -> Result<(), ContactError> {
        self.failures += 1;
        if self.failures >= MAX_ATTEMPTS {
            return Err(ContactError::TooManyAttempts);
        }
        Ok(())
    }

    /// An attempt not finished in time counts as failed: one not
    /// confirmed in time, or one that has one of step 5's two messages and
    /// not the other within the same time (D169).
    fn expire(&mut self, now: Instant, within: Duration) -> Result<(), ContactError> {
        if self
            .deadline(within)
            .is_some_and(|deadline| deadline <= now)
        {
            self.attempt = None;
            self.fail()?;
        }
        Ok(())
    }

    fn deadline(&self, within: Duration) -> Option<Instant> {
        let a = self.attempt.as_ref()?;
        match (a.confirmed, a.half_at) {
            (false, _) => Some(a.started + within),
            (true, Some(at)) => Some(at + within),
            (true, None) => None,
        }
    }

    fn heard(&mut self, from: From, bytes: &[u8]) -> Result<Heard, ContactError> {
        let Some((op, rec)) = parse(bytes) else {
            return Ok(Heard::Answer(Vec::new()));
        };
        match op {
            OP_START => {
                let Ok(typer) = rec.bytes_n::<RANDOM_LEN>(1) else {
                    return Ok(Heard::Answer(Vec::new()));
                };
                // A start that does not say it speaks these labels, as
                // Cardinal 0.1's says nothing, is answered with nothing and
                // counts nothing: no guess was made (D313).
                if rec.opt_uint(2) != Ok(Some(LABELS)) {
                    return Ok(Heard::Answer(Vec::new()));
                }
                // The same start again: the same answer.
                if let Some(s) = self
                    .starts
                    .iter()
                    .find(|s| s.from == from && s.typer == typer)
                {
                    return Ok(Heard::Answer(vec![start_msg(&s.shower)]));
                }
                self.starts.retain(|s| s.from != from);
                if self.starts.len() >= MAX_STARTS {
                    self.starts.pop_front();
                }
                let shower: [u8; RANDOM_LEN] = random_bytes();
                self.starts.push_back(Started {
                    from,
                    typer,
                    shower,
                });
                Ok(Heard::Answer(vec![start_msg(&shower)]))
            }
            OP_SHARE => {
                let Ok(share) = rec.bytes(1) else {
                    return Ok(Heard::Answer(Vec::new()));
                };
                if let Some(a) = &self.attempt {
                    if a.from == from && a.peer_share == share {
                        return Ok(Heard::Answer(a.replies.clone()));
                    }
                }
                // A share only after a start, which gave the session id.
                let Some(s) = self.starts.iter().find(|s| s.from == from) else {
                    return Ok(Heard::Answer(Vec::new()));
                };
                let sid = session_id(self.code.channel, &s.shower, &s.typer);
                if self.attempt.take().is_some() {
                    // A new attempt abandons the old one, which counts as
                    // failed whether or not its tag was right: else one
                    // who knows the code could take attempts without end.
                    self.fail()?;
                }
                let cp = Cpace::start(CpaceRole::Responder, &self.pw, b"", &sid, b"");
                let own_share = *cp.share();
                let Ok(isk) = cp.finish(share, b"") else {
                    return Ok(Heard::Failed);
                };
                let k = isk.key32();
                let replies = vec![
                    msg(OP_SHARE, &own_share),
                    msg(OP_TAG, &confirm_tag(&k, &own_share)),
                ];
                self.attempt = Some(ShowerAttempt {
                    from,
                    peer_share: share.to_vec(),
                    k,
                    replies: replies.clone(),
                    confirmed: false,
                    started: Instant::now(),
                    info: None,
                    kem: None,
                    half_at: None,
                });
                Ok(Heard::Answer(replies))
            }
            OP_TAG => {
                let Some(a) = &mut self.attempt else {
                    return Ok(Heard::Answer(Vec::new()));
                };
                if a.from != from || a.confirmed {
                    return Ok(Heard::Answer(Vec::new()));
                }
                let Ok(tag) = rec.bytes(1) else {
                    return Ok(Heard::Answer(Vec::new()));
                };
                if ct_eq(tag, &confirm_tag(&a.k, &a.peer_share)) {
                    a.confirmed = true;
                    Ok(Heard::Answer(Vec::new()))
                } else {
                    self.attempt = None;
                    self.fail()?;
                    Ok(Heard::Failed)
                }
            }
            OP_INFO | OP_KEY => {
                let Some(a) = &mut self.attempt else {
                    return Ok(Heard::Answer(Vec::new()));
                };
                if a.from != from || !a.confirmed {
                    return Ok(Heard::Answer(Vec::new()));
                }
                if op == OP_INFO {
                    let Ok(half) = open_info(&a.k, &rec, PairRole::Typer) else {
                        return Ok(Heard::Answer(Vec::new()));
                    };
                    a.info = Some(half);
                } else {
                    let Ok(kem) = open_key(&a.k, &rec, PairRole::Typer) else {
                        return Ok(Heard::Answer(Vec::new()));
                    };
                    a.kem = Some(kem);
                }
                a.half_at.get_or_insert_with(Instant::now);
                let (Some(half), Some(kem)) = (&a.info, &a.kem) else {
                    return Ok(Heard::Answer(Vec::new()));
                };
                // Put together, the link key is checked as any is; one
                // that is not a key ends the attempt as a wrong tag does.
                let (peer, k) = (joined(half, kem, PairRole::Typer), a.k.clone());
                let Ok(peer) = peer else {
                    self.attempt = None;
                    self.fail()?;
                    return Ok(Heard::Failed);
                };
                if peer.identity.is_none() && self.local.identity.is_none() {
                    return Err(ContactError::NoIdentity);
                }
                // Without a power, or with another value, the attempt ends,
                // and the pairing with it: the person sees why.
                let joins_at = joins_at(&self.local, &peer)?;
                let reply = seal_info(&k, &self.local, PairRole::Shower);
                let link_secret = derive(Purpose::Invite, &k[..]);
                Ok(Heard::Done(
                    Box::new(Paired {
                        role: PairRole::Shower,
                        peer,
                        link_secret,
                        adds: None,
                        joins_at,
                        channel: None,
                    }),
                    reply,
                ))
            }
            _ => Ok(Heard::Answer(Vec::new())),
        }
    }
}

/// The showing side of a pairing.
pub struct Shower {
    socket: UdpSocket,
    code: PairingCode,
    local: LocalDevice,
    channels: Option<mpsc::Receiver<(BoxChannel, Vec<u8>)>>,
    /// How long an attempt may stay unfinished before it counts as failed.
    pub attempt_timeout: Duration,
    /// How long to give up entirely.
    pub overall_timeout: Duration,
}

/// A channel read to its next message.
type ChannelRead = (u64, BoxChannel, std::io::Result<Vec<u8>>);

impl Shower {
    /// Binds the pairing socket. Advertise [`local_addr`](Shower::local_addr)
    /// with [`crate::discovery::advertise_pairing`].
    pub async fn bind(
        local: LocalDevice,
        addr: SocketAddr,
        code: Option<PairingCode>,
    ) -> std::io::Result<Shower> {
        Ok(Shower {
            socket: UdpSocket::bind(addr).await?,
            code: code.unwrap_or_else(PairingCode::generate),
            local,
            channels: None,
            attempt_timeout: Duration::from_secs(10),
            overall_timeout: Duration::from_secs(600),
        })
    }

    /// Takes pairing over channels too, as they come, each with the first
    /// message already read from it ([`is_pairing_message`]): over
    /// Bluetooth, to the device advertising [`crate::ble::pairing_key`].
    /// The failed attempts on both carriers count against the one code.
    pub fn with_channels(mut self, channels: mpsc::Receiver<(BoxChannel, Vec<u8>)>) -> Shower {
        self.channels = Some(channels);
        self
    }

    /// The code to show.
    pub fn code(&self) -> &PairingCode {
        &self.code
    }

    /// The pairing socket's address.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Runs until a typer pairs, or the code has failed [`MAX_ATTEMPTS`]
    /// times ([`ContactError::TooManyAttempts`]: show a new code).
    pub async fn run(self) -> Result<Paired, ContactError> {
        let deadline = Instant::now() + self.overall_timeout;
        let within = self.attempt_timeout;
        let mut state = ShowerState {
            pw: Zeroizing::new(self.code.password()),
            code: self.code,
            local: self.local,
            failures: 0,
            starts: VecDeque::new(),
            attempt: None,
        };
        let socket = self.socket;
        let mut incoming = self.channels;
        let mut reads: tokio::task::JoinSet<ChannelRead> = tokio::task::JoinSet::new();
        let mut next_channel = 0u64;
        let mut buf = vec![0u8; MAX_MESSAGE];
        let read_next = |reads: &mut tokio::task::JoinSet<ChannelRead>, id, mut ch: BoxChannel| {
            reads.spawn(async move {
                let r = tokio::time::timeout(CHANNEL_QUIET, read_message(&mut ch)).await;
                let r = r.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()));
                (id, ch, r)
            });
        };
        loop {
            let wake = state.deadline(within).unwrap_or(deadline).min(deadline);
            tokio::select! {
                r = socket.recv_from(&mut buf) => {
                    let (n, from) = r?;
                    match state.heard(From::Udp(from), &buf[..n])? {
                        Heard::Answer(ms) => {
                            for m in ms {
                                let _ = socket.send_to(&m, from).await;
                            }
                        }
                        Heard::Failed => {}
                        Heard::Done(paired, reply) => {
                            for m in &reply {
                                let _ = socket.send_to(m, from).await;
                            }
                            // Keep answering retransmissions for a little while.
                            tokio::spawn(async move {
                                let mut b = vec![0u8; MAX_MESSAGE];
                                let end = Instant::now() + Duration::from_secs(5);
                                while let Ok(Ok((n, f))) =
                                    tokio::time::timeout_at(end, socket.recv_from(&mut b)).await
                                {
                                    let step5 = |(op, _): (u64, Record)| op == OP_INFO || op == OP_KEY;
                                    if f == from && parse(&b[..n]).is_some_and(step5) {
                                        for m in &reply {
                                            let _ = socket.send_to(m, f).await;
                                        }
                                    }
                                }
                            });
                            return Ok(*paired);
                        }
                    }
                }
                ch = async {
                    match incoming.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let Some((ch, first)) = ch else {
                        incoming = None;
                        continue;
                    };
                    if reads.len() >= MAX_CHANNELS {
                        continue; // dropped, and so closed
                    }
                    next_channel += 1;
                    // Its first message, as if it had just been read.
                    let id = next_channel;
                    reads.spawn(async move { (id, ch, Ok(first)) });
                }
                Some(r) = reads.join_next(), if !reads.is_empty() => {
                    let Ok((id, mut ch, read)) = r else { continue };
                    let Ok(m) = read else { continue };
                    match state.heard(From::Channel(id), &m)? {
                        Heard::Answer(ms) => {
                            if ms.is_empty() || write_messages(&mut ch, &ms).await.is_ok() {
                                read_next(&mut reads, id, ch);
                            }
                        }
                        Heard::Failed => {}
                        Heard::Done(paired, reply) => {
                            write_messages(&mut ch, &reply).await?;
                            let mut paired = *paired;
                            paired.channel = Some(ch);
                            return Ok(paired);
                        }
                    }
                }
                _ = tokio::time::sleep_until(wake) => {
                    if Instant::now() >= deadline {
                        return Err(ContactError::Timeout);
                    }
                    state.expire(Instant::now(), within)?;
                }
            }
        }
    }
}

/// A deadline that may be brought closer while it is waited for: by the
/// first of step 5's two messages (D169). Shared across an `await`, so
/// behind a lock.
struct Deadline(std::sync::Mutex<Instant>);

impl Deadline {
    fn new(at: Instant) -> Deadline {
        Deadline(std::sync::Mutex::new(at))
    }

    fn get(&self) -> Instant {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn closer(&self, at: Instant) {
        let mut d = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *d = (*d).min(at);
    }
}

/// What a typer speaks over: a UDP socket connected to the shower, or a
/// channel.
enum Wire<'a> {
    Udp(UdpSocket),
    Channel(&'a mut BoxChannel),
}

impl Wire<'_> {
    async fn send(&mut self, ms: &[Vec<u8>]) -> std::io::Result<()> {
        match self {
            Wire::Udp(s) => {
                for m in ms {
                    s.send(m).await?;
                }
                Ok(())
            }
            Wire::Channel(ch) => write_messages(ch, ms).await,
        }
    }

    /// The next message, or `None` once `until` passed.
    async fn recv(&mut self, until: Instant) -> std::io::Result<Option<Vec<u8>>> {
        match self {
            Wire::Udp(s) => {
                let mut b = vec![0u8; MAX_MESSAGE];
                match tokio::time::timeout_at(until, s.recv(&mut b)).await {
                    Ok(r) => {
                        b.truncate(r?);
                        Ok(Some(b))
                    }
                    Err(_) => Ok(None),
                }
            }
            Wire::Channel(ch) => match tokio::time::timeout_at(until, read_message(ch)).await {
                Ok(r) => r.map(Some),
                Err(_) => Ok(None),
            },
        }
    }

    /// Sends `ms`, then takes what comes until `take` has what it wants:
    /// over UDP sending again every [`RETRANSMIT`], over a channel once.
    async fn ask<T>(
        &mut self,
        ms: &[Vec<u8>],
        deadline: Instant,
        take: impl FnMut(u64, &Record) -> Result<Option<T>, ContactError>,
    ) -> Result<T, ContactError> {
        self.ask_until(ms, &Deadline::new(deadline), take).await
    }

    /// [`Wire::ask`], with a deadline `take` may bring closer.
    async fn ask_until<T>(
        &mut self,
        ms: &[Vec<u8>],
        deadline: &Deadline,
        mut take: impl FnMut(u64, &Record) -> Result<Option<T>, ContactError>,
    ) -> Result<T, ContactError> {
        let resend = matches!(self, Wire::Udp(_));
        loop {
            self.send(ms).await?;
            let round = Instant::now() + RETRANSMIT;
            loop {
                let until = match resend {
                    true => round.min(deadline.get()),
                    false => deadline.get(),
                };
                let Some(m) = self.recv(until).await? else {
                    break;
                };
                if let Some((op, rec)) = parse(&m) {
                    if let Some(t) = take(op, &rec)? {
                        return Ok(t);
                    }
                }
            }
            if Instant::now() >= deadline.get() {
                return Err(ContactError::Timeout);
            }
        }
    }
}

/// The typing side over UDP: pairs with the shower at `shower` using
/// `code`. Fails with [`ContactError::WrongCode`] if the codes differ.
pub async fn pair_typer(
    local: &LocalDevice,
    code: &PairingCode,
    shower: SocketAddr,
    timeout: Duration,
) -> Result<Paired, ContactError> {
    if local.identity.is_none() {
        return Err(ContactError::NoIdentity);
    }
    let mut wire = Wire::Udp(bind_toward(shower).await?);
    typer(local, code, &mut wire, timeout).await
}

/// The typing side over a channel to the shower (Bluetooth): the same
/// exchange, each message prefixed by its length. The channel then carries
/// the link session ([`Paired::target_on`]).
pub async fn pair_typer_on(
    local: &LocalDevice,
    code: &PairingCode,
    channel: &mut BoxChannel,
    timeout: Duration,
) -> Result<Paired, ContactError> {
    if local.identity.is_none() {
        return Err(ContactError::NoIdentity);
    }
    typer(local, code, &mut Wire::Channel(channel), timeout).await
}

async fn typer(
    local: &LocalDevice,
    code: &PairingCode,
    wire: &mut Wire<'_>,
    timeout: Duration,
) -> Result<Paired, ContactError> {
    let deadline = Instant::now() + timeout;
    // Step 1: each side's random value, for the session id, and the
    // labels each speaks (D313).
    let mine: [u8; RANDOM_LEN] = random_bytes();
    let theirs = wire
        .ask(&[start_msg(&mine)], deadline, |op, rec| {
            if op != OP_START {
                return Ok(None);
            }
            let Ok(theirs) = rec.bytes_n::<RANDOM_LEN>(1) else {
                return Ok(None);
            };
            match rec.opt_uint(2) {
                Ok(Some(LABELS)) => Ok(Some(theirs)),
                // Cardinal 0.1: it speaks other labels and says nothing of
                // them. No share is sent, so no attempt is spent.
                Ok(None) => Err(ContactError::BeforeFreshStart),
                Ok(Some(_)) => Err(ContactError::OtherLabels),
                Err(_) => Ok(None),
            }
        })
        .await?;
    let sid = session_id(code.channel, &theirs, &mine);
    let cp = Cpace::start(CpaceRole::Initiator, &code.password(), b"", &sid, b"");
    let own_share = *cp.share();

    // Step 2: our share out; their share and tag back.
    let mut cp = Some(cp);
    let mut k: Option<Zeroizing<[u8; 32]>> = None;
    let mut their_share = Vec::new();
    let mut their_tag: Option<Vec<u8>> = None;
    wire.ask(&[msg(OP_SHARE, &own_share)], deadline, |op, rec| {
        match op {
            OP_SHARE if k.is_none() => {
                if let Ok(share) = rec.bytes(1) {
                    let c = cp.take().expect("cpace");
                    let isk = c.finish(share, b"").map_err(|_| ContactError::WrongCode)?;
                    k = Some(isk.key32());
                    their_share = share.to_vec();
                }
            }
            OP_TAG => {
                if let Ok(t) = rec.bytes(1) {
                    their_tag = Some(t.to_vec());
                }
            }
            _ => {}
        }
        Ok((k.is_some() && their_tag.is_some()).then_some(()))
    })
    .await?;
    let k = k.expect("k");
    // Step 3: our tag, always, so a wrong code counts against the code.
    let tag_msg = msg(OP_TAG, &confirm_tag(&k, &own_share));
    wire.send(std::slice::from_ref(&tag_msg)).await?;
    if !ct_eq(
        their_tag.as_deref().unwrap_or_default(),
        &confirm_tag(&k, &their_share),
    ) {
        return Err(ContactError::WrongCode);
    }
    // Step 5: our information, with the power we add a new device at, and
    // the rest of our link key; then theirs, in two messages that must
    // both come within 10 seconds of the first (D169). Over UDP the tag
    // goes again with them, in case it was lost.
    let info = seal_info(&k, local, PairRole::Typer);
    let ms = match wire {
        Wire::Udp(_) => [vec![tag_msg], info].concat(),
        Wire::Channel(_) => info,
    };
    let until = Deadline::new(deadline);
    let (mut half, mut kem) = (None, None);
    let peer = wire
        .ask_until(&ms, &until, |op, rec| {
            match op {
                OP_INFO => half = open_info(&k, rec, PairRole::Shower).ok().or(half.take()),
                OP_KEY => kem = open_key(&k, rec, PairRole::Shower).ok().or(kem.take()),
                _ => return Ok(None),
            }
            if half.is_some() != kem.is_some() {
                let first = Instant::now() + HALF_WAIT;
                until.closer(first);
            }
            match (&half, &kem) {
                (Some(h), Some(m)) => joined(h, m, PairRole::Shower).map(Some),
                _ => Ok(None),
            }
        })
        .await?;
    let adds = match (peer.identity, local.identity) {
        (None, Some(id)) => Some(Adds {
            identity: id,
            // the power sent in field 7, which the new device signs for
            power: local.adds_at.ok_or(ContactError::BadProof)?,
            link_key: peer.link_key.clone(),
            name: peer.name.clone(),
            replaces: peer.removed_key,
        }),
        _ => None,
    };
    Ok(Paired {
        role: PairRole::Typer,
        peer,
        link_secret: derive(Purpose::Invite, &k[..]),
        adds,
        joins_at: None,
        channel: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ContactMessage;
    use cardinal_crypto::HybridKeyPair;

    fn device(n: u8, identity: Option<[u8; 32]>, adds_at: Option<u64>) -> LocalDevice {
        LocalDevice {
            identity,
            signing_key: Arc::new(DeviceKey::from_seed(&[n; 32])),
            link_key: HybridKeyPair::from_seed(&[n; 32]).public_key().clone(),
            link_endpoint: EndpointAddr::new(
                cardinal_link::CarrierKind::Tcp,
                "127.0.0.1:1".parse().unwrap(),
            ),
            name: format!("d{n}"),
            adds_at,
            removed_key: None,
        }
    }

    /// The enrolled device's proof is the identity's proof of possession:
    /// `binding || fingerprint(key) || varint(power) || link key`, under
    /// `cardinal 2 add key`.
    #[test]
    fn the_proof_is_the_identitys_proof_of_possession() {
        let d = device(3, None, None);
        let m = proof_message(&[7; 32], &d.signing_key.fingerprint(), 2, &d.link_key);
        let mut expect = [7u8; 32].to_vec();
        expect.extend_from_slice(&d.signing_key.fingerprint());
        expect.push(2);
        expect.extend_from_slice(&d.link_key.encode());
        assert_eq!(m, expect);
    }

    /// D201 (`contact.md#pairing`): the new device sends its whole key and
    /// proof in the session; the typer checks the proof against the link
    /// key and power of step 5, and refuses a key of the wrong length, a
    /// weak one, or a proof for anything else.
    #[test]
    fn the_typer_checks_the_device_the_session_brings() {
        let new = device(2, None, None);
        let adds = Adds {
            identity: [0xaa; 32],
            power: POWER_DEVICE,
            link_key: new.link_key.clone(),
            name: "phone".into(),
            replaces: None,
        };
        let ContactMessage::Device { key, proof } =
            device_message(&new, &[0xaa; 32], POWER_DEVICE).unwrap()
        else {
            panic!("a device message");
        };
        let nd = adds.device(&key, &proof).unwrap();
        assert_eq!(nd.key(), new.signing_key.fingerprint());
        assert!(nd.verify());
        // signed for admin power, where the typer named device power
        let ContactMessage::Device { proof: admin, .. } =
            device_message(&new, &[0xaa; 32], POWER_ADMIN).unwrap()
        else {
            panic!("a device message");
        };
        assert!(matches!(
            adds.device(&key, &admin),
            Err(ContactError::BadProof)
        ));
        // for another identity, or another link key
        let ContactMessage::Device { proof: other, .. } =
            device_message(&new, &[0xbb; 32], POWER_DEVICE).unwrap()
        else {
            panic!("a device message");
        };
        assert!(adds.device(&key, &other).is_err());
        let elsewhere = Adds {
            link_key: device(9, None, None).link_key,
            ..adds.clone()
        };
        assert!(elsewhere.device(&key, &proof).is_err());
        // a key of another length, or a weak one
        assert!(adds.device(&key[..1311], &proof).is_err());
        let mut weak = key.clone();
        weak[32..].fill(0);
        assert!(matches!(
            adds.device(&weak, &proof),
            Err(ContactError::Malformed(_))
        ));
        // and the message reads back as op 4
        let r = ContactMessage::Device {
            key: key.clone(),
            proof: proof.clone(),
        }
        .to_record();
        assert_eq!(r.uint(0).unwrap(), 4);
        assert_eq!(
            ContactMessage::from_record(&r).unwrap(),
            ContactMessage::Device { key, proof }
        );
    }

    #[test]
    fn the_session_id_takes_no_address() {
        let (a, b) = ([1; RANDOM_LEN], [2; RANDOM_LEN]);
        assert_eq!(session_id(4, &a, &b), session_id(4, &a, &b));
        assert_ne!(session_id(4, &a, &b), session_id(4, &b, &a));
        assert_ne!(session_id(4, &a, &b), session_id(5, &a, &b));
        let mut ch = Vec::new();
        write_varint(4, &mut ch);
        assert_eq!(
            session_id(4, &a, &b),
            hash_parts(&[b"cardinal 2 pair", &ch, &a, &b])
        );
    }

    #[test]
    fn pairing_messages_are_told_from_link_packets_by_their_first_byte() {
        assert!(is_pairing_message(&start_msg(&[0; RANDOM_LEN])));
        assert!(is_pairing_message(&msg(OP_SHARE, &[0; 32])));
        for t in 1..=4u8 {
            assert!(!is_pairing_message(&[t, 0, 0, 0]), "link packet type {t}");
        }
        assert!(!is_pairing_message(&[]));
    }

    /// The review of 2026-11-22: an attempt that passed its tag check and
    /// is then displaced by a new one counts as failed, as an unconfirmed
    /// one does, so even one who knows the code gets three attempts.
    #[test]
    fn a_displaced_confirmed_attempt_counts_as_failed() {
        let code = PairingCode::generate();
        let mut state = ShowerState {
            pw: Zeroizing::new(code.password()),
            code: code.clone(),
            local: device(2, None, None),
            failures: 0,
            starts: VecDeque::new(),
            attempt: None,
        };
        let confirmed = |state: &mut ShowerState, port: u16| -> Result<(), ContactError> {
            let from = From::Udp(SocketAddr::from(([127, 0, 0, 1], port)));
            let typer: [u8; RANDOM_LEN] = random_bytes();
            let Heard::Answer(a) = state.heard(from, &start_msg(&typer))? else {
                panic!("a start is answered")
            };
            let (_, r) = parse(&a[0]).unwrap();
            let shower = r.bytes_n::<RANDOM_LEN>(1).unwrap();
            let sid = session_id(code.channel, &shower, &typer);
            let cp = Cpace::start(CpaceRole::Initiator, &code.password(), b"", &sid, b"");
            let share = *cp.share();
            let Heard::Answer(a) = state.heard(from, &msg(OP_SHARE, &share))? else {
                panic!("a share is answered")
            };
            let (_, r) = parse(&a[0]).unwrap();
            let k = cp.finish(r.bytes(1).unwrap(), b"").unwrap().key32();
            state.heard(from, &msg(OP_TAG, &confirm_tag(&k, &share)))?;
            assert!(state.attempt.as_ref().unwrap().confirmed);
            Ok(())
        };
        confirmed(&mut state, 1).unwrap();
        assert_eq!(state.failures, 0);
        confirmed(&mut state, 2).unwrap();
        assert_eq!(state.failures, 1, "the first, displaced, failed");
        confirmed(&mut state, 3).unwrap();
        assert!(matches!(
            confirmed(&mut state, 4),
            Err(ContactError::TooManyAttempts)
        ));
    }

    /// Each side's information is sealed for its direction: the typer's
    /// sent back to it does not open as the shower's.
    #[test]
    fn pairing_information_is_sealed_for_its_direction() {
        let k = [7u8; 32];
        let local = device(3, Some([9; 32]), Some(POWER_DEVICE));
        let sent = seal_info(&k, &local, PairRole::Typer);
        let (_, rec) = parse(&sent[0]).unwrap();
        assert!(open_info(&k, &rec, PairRole::Typer).is_ok());
        assert!(open_info(&k, &rec, PairRole::Shower).is_err());
        // and the ML-KEM half under the key of its role
        let (op, rec) = parse(&sent[1]).unwrap();
        assert_eq!(op, OP_KEY);
        assert!(open_key(&k, &rec, PairRole::Typer).is_ok());
        assert!(open_key(&k, &rec, PairRole::Shower).is_err());
    }

    /// D169 (`contact.md#pairing`, step 5): the ML-KEM half goes alone,
    /// `{0: 5, 1: ciphertext}` under `derive("pair typer key", K)` or
    /// `derive("pair shower key", K)` with a zero nonce and nothing
    /// associated: 1206 bytes. The halves put together are the link key.
    #[test]
    fn the_ml_kem_half_is_sealed_alone_with_a_zero_nonce() {
        let k = [7u8; 32];
        let local = device(3, None, None);
        for (role, purpose) in [
            (PairRole::Typer, Purpose::PairTyperKey),
            (PairRole::Shower, Purpose::PairShowerKey),
        ] {
            let sent = seal_info(&k, &local, role);
            assert_eq!(sent[1].len(), 1206);
            let (_, rec) = parse(&sent[1]).unwrap();
            let plain = xchacha20poly1305_decrypt(
                &derive(purpose, &k),
                &[0; 24],
                b"",
                rec.bytes(1).unwrap(),
            )
            .unwrap();
            assert_eq!(plain, local.link_key.kem().as_bytes());
            let (_, info) = parse(&sent[0]).unwrap();
            let half = open_info(&k, &info, role).unwrap();
            assert_eq!(half.info.bytes(3).unwrap(), local.link_key.x25519());
            assert_eq!(
                joined(&half, &plain, role).unwrap().link_key,
                local.link_key
            );
        }
    }

    /// Step 5's information as a side seals it, with `plain` for its
    /// plaintext, as a peer that sends what it likes would.
    fn sealed(k: &[u8; 32], plain: Record, from: PairRole) -> Vec<u8> {
        let key = derive(Purpose::Pair, k);
        let (nonce, ct) = xchacha20poly1305_encrypt_random(&key, info_label(from), &plain.encode());
        Record::new()
            .with(0, OP_INFO)
            .with(1, nonce)
            .with(2, ct)
            .encode()
    }

    /// The plaintext `local` sends, with field 6 set to `six`.
    fn info_with_six(local: &LocalDevice, six: &[u8]) -> Record {
        Record::new()
            .with_opt(1, local.identity)
            .with(3, *local.link_key.x25519())
            .with(4, local.link_endpoint.to_record())
            .with(5, local.name.as_str())
            .with_opt(7, local.adds_at)
            .with(6, six.to_vec())
    }

    /// `vectors/pairing.json` (D270, `contact.md#pairing` step 5): each
    /// side's two step-5 messages under the pairing key of cpace.json's
    /// "pairing shape" case, with a fixed nonce, the shower pairing again
    /// and naming its removed key in field 6. Written with
    /// `CARDINAL2_WRITE_VECTORS=1`; otherwise the file must be what this
    /// computes, and each message must open to what it says.
    #[test]
    fn the_pairing_vectors() {
        use serde_json::json;
        let fixed = |label: &str, n: usize| -> Vec<u8> {
            let mut h = blake3::Hasher::new();
            h.update(b"cardinal test vector ");
            h.update(label.as_bytes());
            let mut out = vec![0; n];
            h.finalize_xof().fill(&mut out);
            out
        };
        let k: [u8; 32] =
            hex::decode("87efc13fe9acded9afd693756b5373449fb9c5efec906b7294bc1235b1a6b465")
                .unwrap()
                .try_into()
                .unwrap();
        let side = |role: &str, from: PairRole, local: &LocalDevice| {
            let removed = match from {
                PairRole::Shower => local.removed_key,
                PairRole::Typer => None,
            };
            let plain = Record::new()
                .with_opt(1, local.identity)
                .with(3, *local.link_key.x25519())
                .with(4, local.link_endpoint.to_record())
                .with(5, local.name.as_str())
                .with_opt(6, removed)
                .with_opt(7, local.adds_at)
                .encode();
            let nonce: [u8; 24] = fixed(&format!("pairing {role} nonce"), 24)
                .try_into()
                .unwrap();
            let ct = xchacha20poly1305_encrypt(
                &derive(Purpose::Pair, &k),
                &nonce,
                info_label(from),
                &plain,
            );
            let info = Record::new()
                .with(0, OP_INFO)
                .with(1, nonce)
                .with(2, ct)
                .encode();
            let key = seal_info(&k, local, from).pop().unwrap();
            // each opens to what it says
            let (_, r) = parse(&info).unwrap();
            let half = open_info(&k, &r, from).unwrap();
            let (_, kr) = parse(&key).unwrap();
            let kem = open_key(&k, &kr, from).unwrap();
            let peer = joined(&half, &kem, from).unwrap();
            assert_eq!(peer.link_key, local.link_key);
            assert_eq!(peer.removed_key, removed);
            json!({
                "associated_data": hex::encode(info_label(from)),
                "plaintext": hex::encode(&plain),
                "plaintext_text": cardinal_encoding::decode(&plain).unwrap().to_string(),
                "nonce": hex::encode(nonce),
                "info_message": hex::encode(&info),
                "key_message": hex::encode(&key),
            })
        };
        let link = |label: &str| {
            HybridKeyPair::from_seed(&fixed(label, 32))
                .public_key()
                .clone()
        };
        let at = |a: &str| EndpointAddr::new(cardinal_link::CarrierKind::Udp, a.parse().unwrap());
        let shower = LocalDevice {
            identity: None,
            signing_key: Arc::new(DeviceKey::from_seed(&[1; 32])),
            link_key: link("pairing shower link seed"),
            link_endpoint: at("0.0.0.0:7272"),
            name: "phone".into(),
            adds_at: None,
            removed_key: Some(fixed("pairing removed key", 32).try_into().unwrap()),
        };
        let typer = LocalDevice {
            identity: Some(fixed("pairing identity", 32).try_into().unwrap()),
            signing_key: Arc::new(DeviceKey::from_seed(&[2; 32])),
            link_key: link("pairing typer link seed"),
            link_endpoint: at("192.0.2.1:7272"),
            name: "laptop".into(),
            adds_at: Some(POWER_DEVICE),
            removed_key: None,
        };
        let v = json!({
            "description": "Pairing step 5 (contact.md#pairing): each side's two messages under \
                the pairing key K of cpace.json's \"pairing shape\" case. The information \
                message is {0: 3, 1: nonce, 2: XChaCha20-Poly1305 under derive(\"pair\", K) \
                with the sender's role as associated data, `associated_data`: the ASCII of \
                \"cardinal 2 pair shower\" or \"cardinal 2 pair typer\"}; the nonce is fixed(\"pairing \
                <role> nonce\", 24) here, where a device draws it at random. The key message is \
                {0: 5, 1: the ML-KEM half of its link key, encrypted under the role's key key \
                (derive(\"pair typer key\" or \"pair shower key\", K)) with a zero nonce and no \
                associated data} (D169). Link keys are HybridKeyPair::from_seed(fixed(label)). \
                The shower has no identity and pairs again: field 6 is the fingerprint of its \
                removed key, fixed(\"pairing removed key\") (D270). The typer has the identity \
                fixed(\"pairing identity\") and adds the shower as a device (field 7 = 1). Both \
                are reached over UDP, the shower at the address its packets come from (D360).",
            "pairing_key_K": hex::encode(k),
            "shower": side("shower", PairRole::Shower, &shower),
            "typer": side("typer", PairRole::Typer, &typer),
        });
        let text = serde_json::to_string_pretty(&v).unwrap() + "\n";
        let path = std::env::var_os("CARDINAL2_VECTORS")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
            })
            .join("pairing.json");
        if std::env::var_os("CARDINAL2_WRITE_VECTORS").is_some() {
            std::fs::write(&path, &text).unwrap();
            return;
        }
        let existing = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "{}: {e}; run with CARDINAL2_WRITE_VECTORS=1",
                path.display()
            )
        });
        assert!(existing == text, "{} is out of date", path.display());
    }

    /// D270 (`contact.md#pairing`, step 5, field 6): a shower pairing
    /// again sends the fingerprint of its removed key, the typer gets it;
    /// a typer never sends it.
    #[test]
    fn a_shower_pairing_again_names_its_removed_key_in_field_6() {
        let k = [7u8; 32];
        let mut shower = device(2, None, None);
        shower.removed_key = Some([0x5a; 32]);
        let sent = seal_info(&k, &shower, PairRole::Shower);
        let (_, info) = parse(&sent[0]).unwrap();
        let half = open_info(&k, &info, PairRole::Shower).unwrap();
        assert_eq!(half.info.bytes(6).unwrap(), &[0x5a; 32][..]);
        let kem = shower.link_key.kem().as_bytes().to_vec();
        let peer = joined(&half, &kem, PairRole::Shower).unwrap();
        assert_eq!(peer.removed_key, Some([0x5a; 32]));
        // a typer holding one sends none
        let mut typer = device(3, Some([9; 32]), Some(POWER_DEVICE));
        typer.removed_key = Some([0x5a; 32]);
        let sent = seal_info(&k, &typer, PairRole::Typer);
        let (_, info) = parse(&sent[0]).unwrap();
        let half = open_info(&k, &info, PairRole::Typer).unwrap();
        assert!(!half.info.contains(6));
    }

    /// D270: a field 6 that is not 32 bytes ends the attempt, on the
    /// typer; so does a field 6 from the typer, on the shower, and the
    /// attempt counts as failed.
    #[test]
    fn a_field_6_of_another_length_or_from_the_typer_ends_the_attempt() {
        let k = [7u8; 32];
        let shower = device(2, None, None);
        let kem = shower.link_key.kem().as_bytes().to_vec();
        for six in [&[0x5a; 31][..], &[0x5a; 33][..], &[][..]] {
            let m = sealed(&k, info_with_six(&shower, six), PairRole::Shower);
            let (_, info) = parse(&m).unwrap();
            let half = open_info(&k, &info, PairRole::Shower).unwrap();
            assert!(
                matches!(
                    joined(&half, &kem, PairRole::Shower),
                    Err(ContactError::Malformed(_))
                ),
                "{} bytes",
                six.len()
            );
        }
        // from the typer, even 32 bytes
        let typer = device(3, Some([9; 32]), Some(POWER_DEVICE));
        let tkem = typer.link_key.kem().as_bytes().to_vec();
        let m = sealed(&k, info_with_six(&typer, &[0x5a; 32]), PairRole::Typer);
        let (_, info) = parse(&m).unwrap();
        let half = open_info(&k, &info, PairRole::Typer).unwrap();
        assert!(matches!(
            joined(&half, &tkem, PairRole::Typer),
            Err(ContactError::Malformed(_))
        ));

        // on the shower, the attempt ends and counts as failed
        let code = PairingCode::generate();
        let mut state = ShowerState {
            pw: Zeroizing::new(code.password()),
            code: code.clone(),
            local: shower.clone(),
            failures: 0,
            starts: VecDeque::new(),
            attempt: None,
        };
        let from = From::Udp(SocketAddr::from(([127, 0, 0, 1], 1)));
        let typer_r: [u8; RANDOM_LEN] = random_bytes();
        let Ok(Heard::Answer(a)) = state.heard(from, &start_msg(&typer_r)) else {
            panic!("a start is answered")
        };
        let (_, r) = parse(&a[0]).unwrap();
        let shower_r = r.bytes_n::<RANDOM_LEN>(1).unwrap();
        let sid = session_id(code.channel, &shower_r, &typer_r);
        let cp = Cpace::start(CpaceRole::Initiator, &code.password(), b"", &sid, b"");
        let share = *cp.share();
        let Ok(Heard::Answer(a)) = state.heard(from, &msg(OP_SHARE, &share)) else {
            panic!("a share is answered")
        };
        let (_, r) = parse(&a[0]).unwrap();
        let k = cp.finish(r.bytes(1).unwrap(), b"").unwrap().key32();
        assert!(state
            .heard(from, &msg(OP_TAG, &confirm_tag(&k, &share)))
            .is_ok());
        let info = sealed(&k, info_with_six(&typer, &[0x5a; 32]), PairRole::Typer);
        let half = Record::new()
            .with(0, OP_KEY)
            .with(
                1,
                xchacha20poly1305_encrypt(&key_key(&k, PairRole::Typer), &[0; 24], b"", &tkem),
            )
            .encode();
        assert!(matches!(state.heard(from, &info), Ok(Heard::Answer(_))));
        assert!(matches!(state.heard(from, &half), Ok(Heard::Failed)));
        assert!(state.attempt.is_none());
        assert_eq!(state.failures, 1);
    }

    /// D313 (`contact.md#pairing` step 3): the shower's answer to a start
    /// says the labels it speaks, field 2 = 2. A start without field 2, as
    /// Cardinal 0.1 sends, is answered with nothing and counts nothing: no
    /// start is kept for it, so a share after it is not taken either.
    #[test]
    fn a_shower_answers_only_a_start_that_says_it_speaks_cardinal_2() {
        let code = PairingCode::generate();
        let mut state = ShowerState {
            pw: Zeroizing::new(code.password()),
            code: code.clone(),
            local: device(2, None, None),
            failures: 0,
            starts: VecDeque::new(),
            attempt: None,
        };
        let r: [u8; RANDOM_LEN] = random_bytes();
        let from_0_1 = From::Udp(SocketAddr::from(([127, 0, 0, 1], 1)));
        let bare = Record::new().with(0, OP_START).with(1, r.to_vec()).encode();
        for _ in 0..5 {
            let Ok(Heard::Answer(a)) = state.heard(from_0_1, &bare) else {
                panic!("nothing ends the code")
            };
            assert!(a.is_empty(), "a start without field 2 is answered");
        }
        assert!(state.starts.is_empty());
        let share = [9u8; 32];
        let Ok(Heard::Answer(a)) = state.heard(from_0_1, &msg(OP_SHARE, &share)) else {
            panic!("a share is passed over")
        };
        assert!(a.is_empty());
        assert!(state.attempt.is_none());
        assert_eq!(state.failures, 0);

        let from = From::Udp(SocketAddr::from(([127, 0, 0, 1], 2)));
        let speaks = Record::new()
            .with(0, OP_START)
            .with(1, r.to_vec())
            .with(2, 2u64)
            .encode();
        let Ok(Heard::Answer(a)) = state.heard(from, &speaks) else {
            panic!("a start is answered")
        };
        let (op, answer) = parse(&a[0]).unwrap();
        assert_eq!(op, OP_START);
        assert_eq!(answer.uint(2).unwrap(), 2, "the answer says its labels");
        assert_eq!(answer.bytes_n::<RANDOM_LEN>(1).unwrap().len(), RANDOM_LEN);
        assert_eq!(answer.keys().count(), 3);
    }

    /// D313: a typer says the labels it speaks in its start, and a shower
    /// that answers without field 2 is Cardinal 0.1: the attempt ends at
    /// once, told as such, and no share is sent, so nothing is guessed.
    #[tokio::test]
    async fn a_typer_answered_without_field_2_is_told_it_is_cardinal_0_1() {
        let shower = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = shower.local_addr().unwrap();
        let heard = tokio::spawn(async move {
            let mut ops = Vec::new();
            let mut b = vec![0u8; MAX_MESSAGE];
            let end = Instant::now() + Duration::from_secs(3);
            while let Ok(Ok((n, from))) =
                tokio::time::timeout_at(end, shower.recv_from(&mut b)).await
            {
                let (op, rec) = parse(&b[..n]).unwrap();
                ops.push((op, rec.opt_uint(2).unwrap()));
                if op == OP_START {
                    // what 0.1.31 answers: no field 2
                    let r: [u8; RANDOM_LEN] = random_bytes();
                    let _ = shower.send_to(&msg(OP_START, &r), from).await;
                }
            }
            ops
        });
        let code = PairingCode::generate();
        let began = Instant::now();
        let r = pair_typer(
            &device(3, Some([0xbb; 32]), Some(POWER_DEVICE)),
            &code,
            at,
            Duration::from_secs(10),
        )
        .await;
        assert!(matches!(r, Err(ContactError::BeforeFreshStart)), "{r:?}");
        assert!(began.elapsed() < Duration::from_secs(2), "at once");
        let ops = heard.await.unwrap();
        assert!(!ops.is_empty());
        for (op, labels) in ops {
            assert_eq!(
                (op, labels),
                (OP_START, Some(2)),
                "only starts, with field 2"
            );
        }
    }
}
