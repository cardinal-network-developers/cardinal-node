//! Call keys (`calls.md#call-keys`, `suites/space-2.md#group-calls`, D192,
//! D202): in a space of space suite 2 each device on a group call signs
//! its frames with a short-lived Ed25519 call key, bound to the device by a
//! call key statement its space key of the suite signs.
//!
//! This module holds what is pure: the statement and its signature, the
//! `key` signal, the frame with its key byte, which keys a device holds for
//! each voice and for how long, and when a device makes its next key. The
//! clock is given, an [`Instant`]: it counts through sleep and is never
//! set.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use cardinal_crypto::space2::{self, SpaceKey};
use cardinal_crypto::SigningKey;
use cardinal_encoding::{varint, Record, Value};

use crate::mesh::Voice;

/// A key signs for this long ([D202]).
pub const SIGNS_FOR: Duration = Duration::from_secs(20);
/// The next key's statement goes this long before its first frame.
pub const LEAD: Duration = Duration::from_secs(2);
/// A device takes a voice's frames under a key for this long after its
/// statement reached it (`suites/space-2.md#group-calls`).
pub const WINDOW: Duration = Duration::from_secs(30);
/// A newer statement of a voice is taken at most this often.
pub const TAKE_EVERY: Duration = Duration::from_secs(10);
/// One that comes back within this long of its last statement keeps its
/// key.
pub const KEEP_WITHIN: Duration = Duration::from_secs(10);
/// The most a `key` signal may be, encoded.
pub const MOST_KEY_SIGNAL: usize = 2700;
/// Statements kept for listings not yet held, a call.
pub const MOST_KEPT: usize = 16;
/// The signal kind of a `key`.
pub const KEY: u64 = 7;

/// The bytes before what a frame carries: voice, number, key, signature.
pub const HEADER: usize = 8 + 4 + 1 + 64;

/// A call key statement (`suites/space-2.md#group-calls`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    /// The device's identity id.
    pub identity: [u8; 32],
    /// The fingerprint of the device's space key of suite 2.
    pub space_key: [u8; 32],
    /// Counts the device's statements on the call.
    pub sequence: u64,
    /// The Ed25519 call key.
    pub call_key: [u8; 32],
    /// By the space key field 2 names, 2,420 bytes.
    pub signature: Vec<u8>,
}

/// What a statement's signature covers: `space id || call id ||
/// varint(sequence) || call key`.
pub fn signed_bytes(space: &[u8; 32], call: &[u8; 16], sequence: u64, key: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + 16 + 10 + 32);
    m.extend_from_slice(space);
    m.extend_from_slice(call);
    m.extend_from_slice(&varint::varint(sequence));
    m.extend_from_slice(key);
    m
}

impl Statement {
    /// A statement binding `call_key` to the device whose space key of
    /// suite 2 is `space_key`, signed by it (hedged, verified before
    /// release).
    pub fn sign(
        identity: [u8; 32],
        space_key: &SpaceKey,
        space: &[u8; 32],
        call: &[u8; 16],
        sequence: u64,
        call_key: [u8; 32],
    ) -> anyhow::Result<Statement> {
        let m = signed_bytes(space, call, sequence, &call_key);
        let signature = space_key
            .sign(space2::CALL_KEY_CONTEXT, &m)
            .map_err(|e| anyhow::anyhow!("signing a call key statement: {e}"))?;
        Ok(Statement {
            identity,
            space_key: space_key.fingerprint(),
            sequence,
            call_key,
            signature,
        })
    }

    /// Whether it is signed, for this space and call, by `public`, the
    /// whole space key its field 2 names, and binds a call key that is
    /// not of small order.
    pub fn verifies(&self, space: &[u8; 32], call: &[u8; 16], public: &[u8]) -> bool {
        if space2::fingerprint(public) != self.space_key
            || cardinal_crypto::sign::is_small_order(&self.call_key)
        {
            return false;
        }
        let m = signed_bytes(space, call, self.sequence, &self.call_key);
        space2::verify(public, space2::CALL_KEY_CONTEXT, &m, &self.signature).is_ok()
    }

    /// Its voice: `first8` of its field 2.
    pub fn voice(&self) -> Voice {
        self.space_key[..8].try_into().expect("8 bytes")
    }

    /// The record, exactly its five keys.
    pub fn to_record(&self) -> Record {
        Record::new()
            .with(1, self.identity)
            .with(2, self.space_key)
            .with(3, self.sequence)
            .with(4, self.call_key)
            .with(5, self.signature.clone())
    }

    /// Reads a statement: exactly the suite's keys, of their types and
    /// lengths, or nothing.
    pub fn from_record(r: &Record) -> Option<Statement> {
        if r.keys().any(|k| !(1..=5).contains(&k)) {
            return None;
        }
        let signature = r.bytes(5).ok()?.to_vec();
        if signature.len() != space2::SIGNATURE_LEN {
            return None;
        }
        Some(Statement {
            identity: r.bytes_n(1).ok()?,
            space_key: r.bytes_n(2).ok()?,
            sequence: r.get(3)?.as_uint()?,
            call_key: r.bytes_n(4).ok()?,
            signature,
        })
    }
}

/// A `key` signal, `{0: 7, 1: space, 2: call, 6: statement}`.
pub fn key_record(space: &[u8; 32], call: &[u8; 16], s: &Statement) -> Record {
    Record::new()
        .with(0, KEY)
        .with(1, *space)
        .with(2, *call)
        .with(6, Value::from(s.to_record()))
}

/// A `key` signal, encoded.
pub fn key_signal(space: &[u8; 32], call: &[u8; 16], s: &Statement) -> Vec<u8> {
    key_record(space, call, s).encode()
}

/// Reads a `key` signal: its space, call and statement. `None` for one
/// that is malformed: longer than 2,700 bytes, without field 6, or whose
/// field 6 is not a statement with exactly the suite's keys.
pub fn read_key_signal(b: &[u8]) -> Option<([u8; 32], [u8; 16], Statement)> {
    if b.len() > MOST_KEY_SIGNAL {
        return None;
    }
    let r = Record::decode(b).ok()?;
    if r.get(0)?.as_uint()? != KEY {
        return None;
    }
    let s = Statement::from_record(r.get(6)?.as_record()?)?;
    Some((r.bytes_n(1).ok()?, r.bytes_n(2).ok()?, s))
}

/// What a frame's signature covers: `"cardinal space 2 call frame" ||
/// call id || voice || number || key || payload`; for pictures, viewports
/// and camera words, their own strings (D202).
fn frame_bytes(
    what: &[u8],
    call: &[u8; 16],
    voice: &Voice,
    n: u32,
    key: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(what.len() + 16 + 13 + payload.len());
    m.extend_from_slice(what);
    m.extend_from_slice(call);
    m.extend_from_slice(voice);
    m.extend_from_slice(&n.to_be_bytes());
    m.push(key);
    m.extend_from_slice(payload);
    m
}

/// A frame of suite 2: `voice (8) || number (4) || key (1) || signature
/// (64) || payload`, signed by the call key whose sequence modulo 256 is
/// `key`, under `what` ([`space2::CALL_FRAME_CONTEXT`] for sound).
pub fn frame(
    what: &[u8],
    call_key: &SigningKey,
    key: u8,
    call: &[u8; 16],
    voice: &Voice,
    n: u32,
    payload: &[u8],
) -> Vec<u8> {
    let signature = call_key.sign(&frame_bytes(what, call, voice, n, key, payload));
    let mut out = Vec::with_capacity(HEADER + payload.len());
    out.extend_from_slice(voice);
    out.extend_from_slice(&n.to_be_bytes());
    out.push(key);
    out.extend_from_slice(&signature);
    out.extend_from_slice(payload);
    out
}

/// A frame of suite 2, read.
#[derive(Debug)]
pub struct Frame<'a> {
    pub voice: Voice,
    pub n: u32,
    pub key: u8,
    pub signature: [u8; 64],
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    pub fn parse(b: &'a [u8]) -> Option<Frame<'a>> {
        if b.len() < HEADER {
            return None;
        }
        Some(Frame {
            voice: b[..8].try_into().ok()?,
            n: u32::from_be_bytes(b[8..12].try_into().ok()?),
            key: b[12],
            signature: b[13..HEADER].try_into().ok()?,
            payload: &b[HEADER..],
        })
    }

    /// Whether it is signed by `call_key` under `what`.
    pub fn signed_by(&self, what: &[u8], call: &[u8; 16], call_key: &[u8; 32]) -> bool {
        let m = frame_bytes(what, call, &self.voice, self.n, self.key, self.payload);
        cardinal_crypto::sign::verify(call_key, &m, &self.signature).is_ok()
    }
}

/// A key held for a voice, and when its window opened.
#[derive(Clone, Debug)]
struct Held {
    sequence: u64,
    key: [u8; 32],
    opened: Instant,
    /// The statement, passed to a new link while its window is open.
    statement: Statement,
}

#[derive(Default)]
struct VoiceKeys {
    /// The newest sequence taken, and when.
    newest: Option<(u64, Instant)>,
    /// Whether the one before the newest was taken.
    before_taken: bool,
    /// At most two: the newest taken, and the one before it.
    held: Vec<Held>,
}

/// What a device makes of a statement that reached it (steps 2 and 3 of
/// "Taking").
#[derive(Debug, PartialEq, Eq)]
pub enum Consider {
    /// Old: ignored unread.
    Old,
    /// Newer, but the newest was taken less than 10 seconds ago: ignored
    /// unread.
    TooSoon,
    /// To be checked, and taken if it holds.
    Check,
}

/// The call keys a device holds on one call, by voice.
#[derive(Default)]
pub struct Keyring {
    voices: HashMap<Voice, VoiceKeys>,
}

impl Keyring {
    /// Steps 2 and 3: whether a statement of `voice` with `sequence` is
    /// to be checked.
    pub fn consider(&self, voice: &Voice, sequence: u64, now: Instant) -> Consider {
        let Some(v) = self.voices.get(voice) else {
            return Consider::Check;
        };
        let Some((newest, at)) = v.newest else {
            return Consider::Check;
        };
        if sequence > newest {
            if now.duration_since(at) < TAKE_EVERY {
                return Consider::TooSoon;
            }
            return Consider::Check;
        }
        if sequence + 1 == newest && !v.before_taken {
            return Consider::Check;
        }
        Consider::Old
    }

    /// Step 6: takes a checked statement's key for its voice, its window
    /// open from `now`. Holds only the newest and the one before it.
    pub fn take(&mut self, s: &Statement, now: Instant) {
        let v = self.voices.entry(s.voice()).or_default();
        match v.newest {
            Some((n, _)) if s.sequence < n => {
                // the one before the newest, late
                v.before_taken = true;
            }
            Some((n, _)) => {
                v.before_taken = s.sequence == n + 1;
                v.newest = Some((s.sequence, now));
            }
            None => v.newest = Some((s.sequence, now)),
        }
        v.held.retain(|h| h.sequence != s.sequence);
        v.held.push(Held {
            sequence: s.sequence,
            key: s.call_key,
            opened: now,
            statement: s.clone(),
        });
        v.held.sort_by_key(|h| std::cmp::Reverse(h.sequence));
        v.held.truncate(2);
        // a key older than the one before the newest is let go
        let newest = v.held[0].sequence;
        v.held.retain(|h| h.sequence + 1 >= newest);
    }

    /// The key a frame of `voice` with key byte `key` is checked against:
    /// one held whose sequence modulo 256 is `key`, window open.
    pub fn key_for(&self, voice: &Voice, key: u8, now: Instant) -> Option<[u8; 32]> {
        let v = self.voices.get(voice)?;
        v.held
            .iter()
            .find(|h| h.sequence as u8 == key && now.duration_since(h.opened) < WINDOW)
            .map(|h| h.key)
    }

    /// The statements held whose window is open, the newest of each voice
    /// last.
    pub fn open_statements(&self, voice: &Voice, now: Instant) -> Vec<Statement> {
        let Some(v) = self.voices.get(voice) else {
            return Vec::new();
        };
        let mut out: Vec<&Held> = v
            .held
            .iter()
            .filter(|h| now.duration_since(h.opened) < WINDOW)
            .collect();
        out.sort_by_key(|h| h.sequence);
        out.into_iter().map(|h| h.statement.clone()).collect()
    }

    /// Lets go every voice `keep` does not keep, as one whose device is no
    /// longer a member device.
    pub fn retain(&mut self, keep: impl Fn(&Voice) -> bool) {
        self.voices.retain(|v, _| keep(v));
    }

    /// Every voice with a key whose window is open.
    pub fn open_voices(&self, now: Instant) -> Vec<Voice> {
        self.voices
            .iter()
            .filter(|(_, v)| v.held.iter().any(|h| now.duration_since(h.opened) < WINDOW))
            .map(|(voice, _)| *voice)
            .collect()
    }
}

/// A device's own call keys on one call: the one it signs with, and the
/// next once made.
pub struct OwnKeys {
    current: (u64, SigningKey, Instant),
    next: Option<(u64, SigningKey)>,
}

impl OwnKeys {
    /// The first key, at `now`: its sequence the time in seconds since
    /// 1970.
    pub fn first(now: Instant) -> OwnKeys {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        OwnKeys::starting_at(secs, now)
    }

    /// The first key after `before`, a key this device signed with on the
    /// call earlier: its sequence the time, or one past `before` where the
    /// clock has not passed it.
    pub fn after(before: u64, now: Instant) -> OwnKeys {
        let mut k = OwnKeys::first(now);
        if k.current.0 <= before {
            k.current.0 = before + 1;
        }
        k
    }

    /// The first key with the given sequence: for tests.
    pub fn starting_at(sequence: u64, now: Instant) -> OwnKeys {
        OwnKeys {
            current: (sequence, SigningKey::generate(), now),
            next: None,
        }
    }

    /// The key to sign with now, and its sequence.
    pub fn signing(&self) -> (u64, &SigningKey) {
        (self.current.0, &self.current.1)
    }

    /// Moves the schedule on to `now`. Returns a key whose statement is to
    /// be sent now: the next, 18 seconds after the current began signing;
    /// it signs from 2 seconds after that.
    pub fn tick(&mut self, now: Instant) -> Option<(u64, [u8; 32])> {
        let began = self.current.2;
        if self.next.is_some() {
            if now.duration_since(began) >= SIGNS_FOR {
                let (seq, key) = self.next.take().expect("there");
                self.current = (seq, key, now);
            }
            return None;
        }
        if now.duration_since(began) >= SIGNS_FOR - LEAD {
            let seq = self.current.0 + 1;
            let key = SigningKey::generate();
            let public = key.public_key();
            self.next = Some((seq, key));
            return Some((seq, public));
        }
        None
    }

    /// The sequence of the last key made, the next where it is made.
    pub fn last_sequence(&self) -> u64 {
        self.next.as_ref().map_or(self.current.0, |(n, _)| *n)
    }

    /// The current key's sequence and public key: its statement.
    pub fn current(&self) -> (u64, [u8; 32]) {
        (self.current.0, self.current.1.public_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statement(seq: u64, space_key: &SpaceKey) -> Statement {
        let k = SigningKey::from_seed(&[seq as u8; 32]);
        Statement::sign([1; 32], space_key, &[2; 32], &[3; 16], seq, k.public_key()).unwrap()
    }

    /// `suites/space-2.md#group-calls`: the statement's fields, its
    /// signature under `cardinal space 2 call key` over `space id || call
    /// id || varint(sequence) || call key`, its size, and the `key` signal.
    #[test]
    fn a_statement_binds_a_call_key_to_the_space_key() {
        let sk = SpaceKey::from_seed(&[9; 32]);
        let s = statement(1_765_000_000, &sk);
        assert!(s.verifies(&[2; 32], &[3; 16], sk.public_key()));
        // another space, another call, another key: not this statement
        assert!(!s.verifies(&[4; 32], &[3; 16], sk.public_key()));
        assert!(!s.verifies(&[2; 32], &[4; 16], sk.public_key()));
        let other = SpaceKey::from_seed(&[8; 32]);
        assert!(!s.verifies(&[2; 32], &[3; 16], other.public_key()));
        // the message, as the suite gives it
        let mut m = vec![2u8; 32];
        m.extend_from_slice(&[3; 16]);
        m.extend_from_slice(&varint::varint(1_765_000_000));
        m.extend_from_slice(&s.call_key);
        assert!(space2::verify(
            sk.public_key(),
            b"cardinal space 2 call key",
            &m,
            &s.signature
        )
        .is_ok());
        // a call key of small order binds nothing
        let mut small = Statement::sign([1; 32], &sk, &[2; 32], &[3; 16], 5, [0; 32]).unwrap();
        assert!(!small.verifies(&[2; 32], &[3; 16], sk.public_key()));
        small.call_key = s.call_key;
        assert!(!small.verifies(&[2; 32], &[3; 16], sk.public_key()));
        // the record and the signal
        let r = s.to_record();
        assert_eq!(Statement::from_record(&r), Some(s.clone()));
        assert!(Statement::from_record(&r.clone().with(6, 1u64)).is_none());
        assert!(Statement::from_record(&r.clone().with(5, vec![0u8; 2419])).is_none());
        let sig = key_signal(&[2; 32], &[3; 16], &s);
        assert!(sig.len() <= MOST_KEY_SIGNAL, "{}", sig.len());
        assert_eq!(read_key_signal(&sig), Some(([2; 32], [3; 16], s.clone())));
        assert_eq!(s.voice(), s.space_key[..8]);
        eprintln!(
            "statement {} bytes, key signal {} bytes",
            r.encode().len(),
            sig.len()
        );
    }

    /// `calls.md#call-keys`, "Frames": the key byte, the signature by the
    /// call key under the suite's string, and nothing else.
    #[test]
    fn a_frame_names_its_key_and_is_signed_by_it() {
        let k = SigningKey::from_seed(&[5; 32]);
        let f = frame(
            space2::CALL_FRAME_CONTEXT,
            &k,
            7,
            &[3; 16],
            &[1; 8],
            42,
            b"sound",
        );
        assert_eq!(f.len(), HEADER + 5);
        let p = Frame::parse(&f).unwrap();
        assert_eq!(
            (p.voice, p.n, p.key, p.payload),
            ([1; 8], 42, 7, &b"sound"[..])
        );
        assert!(p.signed_by(space2::CALL_FRAME_CONTEXT, &[3; 16], &k.public_key()));
        assert!(!p.signed_by(space2::CALL_PICTURE_CONTEXT, &[3; 16], &k.public_key()));
        assert!(!p.signed_by(space2::CALL_FRAME_CONTEXT, &[4; 16], &k.public_key()));
        let mut m = b"cardinal space 2 call frame".to_vec();
        m.extend_from_slice(&[3; 16]);
        m.extend_from_slice(&[1; 8]);
        m.extend_from_slice(&42u32.to_be_bytes());
        m.push(7);
        m.extend_from_slice(b"sound");
        assert!(cardinal_crypto::sign::verify(&k.public_key(), &m, &p.signature).is_ok());
    }

    /// `calls.md#call-keys`, "Taking": old statements are ignored, a newer
    /// one at most once in 10 seconds, the one before the newest once; two
    /// keys held; a frame's key only while its window is open.
    #[test]
    fn a_voice_holds_two_keys_each_for_its_window() {
        let sk = SpaceKey::from_seed(&[9; 32]);
        let t0 = Instant::now();
        let mut ring = Keyring::default();
        let s10 = statement(10, &sk);
        let v = s10.voice();
        assert_eq!(ring.consider(&v, 10, t0), Consider::Check);
        ring.take(&s10, t0);
        assert_eq!(ring.consider(&v, 10, t0), Consider::Old);
        assert_eq!(ring.consider(&v, 8, t0), Consider::Old);
        assert_eq!(ring.consider(&v, 9, t0), Consider::Check, "the one before");
        assert_eq!(
            ring.consider(&v, 11, t0 + Duration::from_secs(5)),
            Consider::TooSoon
        );
        let t1 = t0 + Duration::from_secs(18);
        assert_eq!(ring.consider(&v, 11, t1), Consider::Check);
        let s11 = statement(11, &sk);
        ring.take(&s11, t1);
        assert_eq!(ring.key_for(&v, 10, t1), Some(s10.call_key));
        assert_eq!(ring.key_for(&v, 11, t1), Some(s11.call_key));
        assert_eq!(ring.key_for(&v, 12, t1), None);
        // 30 seconds after its statement came, a key's window closes
        assert_eq!(ring.key_for(&v, 10, t0 + Duration::from_secs(30)), None);
        assert_eq!(
            ring.key_for(&v, 11, t0 + Duration::from_secs(30)),
            Some(s11.call_key)
        );
        // a third: the oldest goes, window open or not
        let t2 = t1 + Duration::from_secs(10);
        ring.take(&statement(12, &sk), t2);
        assert_eq!(ring.key_for(&v, 10, t2), None);
        assert!(ring.key_for(&v, 11, t2).is_some());
        assert!(ring.key_for(&v, 12, t2).is_some());
        // the key byte is the sequence modulo 256
        let mut r = Keyring::default();
        let s = statement(256 + 3, &sk);
        r.take(&s, t0);
        assert_eq!(r.key_for(&v, 3, t0), Some(s.call_key));
    }

    /// `calls.md#call-keys`, "When keys change": the next key's statement
    /// 18 seconds after the current began signing, the switch 2 seconds
    /// later, sequences counting up.
    #[test]
    fn own_keys_change_every_20_seconds_with_a_lead() {
        let t0 = Instant::now();
        let mut own = OwnKeys::starting_at(100, t0);
        let first = own.current();
        assert_eq!(first.0, 100);
        assert_eq!(own.tick(t0 + Duration::from_secs(17)), None);
        let (seq, next) = own.tick(t0 + Duration::from_secs(18)).expect("the next");
        assert_eq!(seq, 101);
        assert_eq!(own.signing().0, 100, "still signs with the first");
        assert_eq!(own.tick(t0 + Duration::from_secs(19)), None);
        assert_eq!(own.tick(t0 + Duration::from_secs(20)), None);
        assert_eq!(own.signing().0, 101);
        assert_eq!(own.signing().1.public_key(), next);
        let (seq, _) = own
            .tick(t0 + Duration::from_secs(38))
            .expect("and the next");
        assert_eq!(seq, 102);
    }

    /// A statement's size and the median time to sign one (verified
    /// before release) and to check one, for the report: run by hand in a
    /// release build, `cargo test --release -p cardinald --lib
    /// callkeys::tests::measure -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn measure() {
        let sk = SpaceKey::from_seed(&[9; 32]);
        let (mut sign, mut check) = (Vec::new(), Vec::new());
        let mut s = statement(1, &sk);
        for i in 0..201 {
            let t = Instant::now();
            s = statement(i, &sk);
            sign.push(t.elapsed().as_secs_f64() * 1e3);
            let t = Instant::now();
            assert!(s.verifies(&[2; 32], &[3; 16], sk.public_key()));
            check.push(t.elapsed().as_secs_f64() * 1e3);
        }
        let median = |mut v: Vec<f64>| {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[v.len() / 2]
        };
        eprintln!(
            "statement {} bytes, key signal {} bytes; sign {:.3} ms, check {:.3} ms",
            s.to_record().encode().len(),
            key_signal(&[2; 32], &[3; 16], &s).len(),
            median(sign),
            median(check)
        );
    }
}
