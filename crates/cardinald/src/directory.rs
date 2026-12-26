//! The link's view of the identity layer: which static keys belong to this
//! person's devices. A snapshot, refreshed whenever the identity log
//! changes, so the link never waits on the daemon's locks.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use cardinal_crypto::{HybridPublicKey, KemPublicKey};
use cardinal_identity::IdentityState;
use cardinal_link::PeerDirectory;

/// A device a contact's log names: its full link key, its signing key, and
/// whose it says it is.
pub type Claim = (HybridPublicKey, [u8; 32], [u8; 32]);

#[derive(Default)]
struct Snapshot {
    identity: Option<[u8; 32]>,
    /// x25519 static key -> (full link key, signing key)
    devices: HashMap<[u8; 32], (HybridPublicKey, [u8; 32])>,
    /// The same for contacts' devices, with their identities. A log can name
    /// any link key, so a key may be claimed more than once: the handshake
    /// shows who holds it, and the proof which of them this is.
    others: HashMap<[u8; 32], Vec<Claim>>,
}

/// A [`PeerDirectory`] over this person's identity log.
#[derive(Default)]
pub struct Directory {
    inner: RwLock<Snapshot>,
    /// The devices the logs this device holds once listed and have since
    /// removed, this person's own and their contacts', by X25519 static
    /// key (D287): each may make its claim, and is sent its removal.
    removed: RwLock<HashMap<[u8; 32], Vec<Claim>>>,
    /// Of contacts' static keys listed with more than one ML-KEM key, what
    /// is known of which is true. In memory alone: a session shows it again.
    contested: Mutex<HashMap<[u8; 32], Contested>>,
}

/// A static key that contacts' logs list with different ML-KEM keys: a log
/// can name any X25519 key, so one of them may be someone else's.
#[derive(Default)]
struct Contested {
    /// The ML-KEM key of the last session whose device claim checked out:
    /// only who holds both halves makes one.
    proven: Option<KemPublicKey>,
    /// How many initiations were answered with none proven.
    turn: usize,
}

/// The `turn`th of `claims` to try: one of each identity in turn, so that
/// one that lists many keys delays another's device no more than one that
/// lists a single one.
fn in_turn(claims: &[Claim], turn: usize) -> Option<&Claim> {
    let mut by: Vec<Vec<&Claim>> = Vec::new();
    for c in claims {
        match by.iter_mut().find(|v| v[0].2 == c.2) {
            Some(v) => v.push(c),
            None => by.push(vec![c]),
        }
    }
    let of = by.get(turn % by.len().max(1))?;
    of.get(turn / by.len() % of.len()).copied()
}

/// The devices `log` once listed, with a link key, and has since removed:
/// each with its link key, its key and whose it was (D287).
pub fn removed_in(log: &cardinal_identity::IdentityLog) -> Vec<Claim> {
    let st = log.state();
    if st.held_unjudged() {
        return Vec::new();
    }
    let gone: std::collections::HashSet<&[u8; 32]> = st.removed().collect();
    log.entries()
        .filter(|e| e.identity() == log.id())
        .flat_map(|e| e.ops().to_vec())
        .filter_map(|o| match o.body() {
            cardinal_identity::OpBody::AddKey {
                key,
                link_key: Some(l),
                power,
                ..
            } if *power < 3 && gone.contains(key) && !st.keys.contains_key(key) => {
                Some((l.clone(), *key, log.id()))
            }
            _ => None,
        })
        .collect()
}

impl Directory {
    /// Replaces the snapshot with the devices in effect in `state`, and
    /// those of the other logs this device keeps.
    pub fn update(&self, state: Option<&IdentityState>, others: &[Arc<IdentityState>]) {
        let mut s = Snapshot::default();
        for o in others {
            for k in o.keys.values() {
                if let Some(l) = &k.link_key {
                    let claims = s.others.entry(*l.x25519()).or_default();
                    claims.push((l.clone(), k.key, o.identity));
                }
            }
        }
        if let Some(st) = state {
            s.identity = Some(st.identity);
            for k in st.keys.values() {
                if let Some(l) = &k.link_key {
                    s.devices.insert(*l.x25519(), (l.clone(), k.key));
                }
            }
        }
        *self.inner.write().expect("lock") = s;
    }

    /// Replaces the removed devices with `claims` ([`removed_in`] of each
    /// log held that may reach this device).
    pub fn set_removed(&self, claims: Vec<Claim>) {
        let mut m: HashMap<[u8; 32], Vec<Claim>> = HashMap::new();
        for c in claims {
            m.entry(*c.0.x25519()).or_default().push(c);
        }
        *self.removed.write().expect("lock") = m;
    }
}

impl PeerDirectory for Directory {
    fn link_key(&self, static_x25519: &[u8; 32]) -> Option<HybridPublicKey> {
        let s = self.inner.read().expect("lock");
        s.devices
            .get(static_x25519)
            .map(|(l, _)| l.clone())
            .or_else(|| {
                let claims = s.others.get(static_x25519)?;
                claims.first().map(|(l, _, _)| l.clone())
            })
    }

    /// This person's own device by their own log, whatever another says.
    /// Between contacts' logs that differ on the ML-KEM half, the one a
    /// session showed to be true; before any did, each in turn, so that one
    /// who lists another's X25519 half delays their sessions by a try and
    /// no more.
    fn link_key_to_answer(&self, static_x25519: &[u8; 32]) -> Option<HybridPublicKey> {
        let s = self.inner.read().expect("lock");
        let claims = match s.others.get(static_x25519) {
            Some(claims) if !s.devices.contains_key(static_x25519) => claims,
            _ => {
                drop(s);
                return self.link_key(static_x25519);
            }
        };
        let one = claims.iter().all(|c| c.0.kem() == claims[0].0.kem());
        if one {
            return claims.first().map(|c| c.0.clone());
        }
        let mut contested = self.contested.lock().expect("lock");
        let known = contested.entry(*static_x25519).or_default();
        let proven = known.proven.as_ref();
        if let Some(c) = proven.and_then(|k| claims.iter().find(|c| c.0.kem() == k)) {
            return Some(c.0.clone());
        }
        let turn = known.turn;
        known.turn = turn.wrapping_add(1);
        in_turn(claims, turn).map(|c| c.0.clone())
    }

    /// The key in effect in the identity's log, its link key the whole
    /// hybrid key the session used: the static as its X25519 half, and the
    /// ML-KEM key the handshake encapsulated to, if any, as its other half
    /// (D191).
    fn verify_device(
        &self,
        identity: &[u8; 32],
        signing_key: &[u8; 32],
        static_x25519: &[u8; 32],
        kem: Option<&KemPublicKey>,
    ) -> bool {
        let s = self.inner.read().expect("lock");
        let whole = |l: &HybridPublicKey| kem.is_none_or(|k| l.kem() == k);
        let own = s.identity.as_ref() == Some(identity)
            && s.devices
                .get(static_x25519)
                .is_some_and(|(l, k)| k == signing_key && whole(l));
        let by = |(l, k, i): &Claim| k == signing_key && i == identity && whole(l);
        let claims = s.others.get(static_x25519);
        let theirs = claims.is_some_and(|c| c.iter().any(by));
        if let (true, Some(kem), Some(true)) = (theirs, kem, claims.map(|c| c.len() > 1)) {
            let mut contested = self.contested.lock().expect("lock");
            contested.entry(*static_x25519).or_default().proven = Some(kem.clone());
        }
        own || theirs
    }

    fn removed_link_key(&self, static_x25519: &[u8; 32]) -> Option<HybridPublicKey> {
        let r = self.removed.read().expect("lock");
        r.get(static_x25519)?.first().map(|(l, _, _)| l.clone())
    }

    /// A key the claimed identity's log removed, its link key the whole
    /// hybrid key the session used, as [`PeerDirectory::verify_device`]
    /// checks one in effect (D287).
    fn removed_device(
        &self,
        identity: &[u8; 32],
        signing_key: &[u8; 32],
        static_x25519: &[u8; 32],
        kem: Option<&KemPublicKey>,
    ) -> bool {
        let r = self.removed.read().expect("lock");
        let whole = |l: &HybridPublicKey| kem.is_none_or(|k| l.kem() == k);
        r.get(static_x25519).is_some_and(|c| {
            c.iter()
                .any(|(l, k, i)| k == signing_key && i == identity && whole(l))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardinal_crypto::{DeviceKey, HybridKeyPair, RecoveryPhrase};
    use cardinal_identity::{DeviceKeys, IdentityLog, KeyRequest, Power};
    use cardinal_link::handshake::{
        finish_initiation, initiate, receive_initiation, respond, InitiationParams,
    };

    fn someone() -> (DeviceKeys, IdentityLog) {
        let keys = DeviceKeys::generate();
        let words = RecoveryPhrase::generate();
        let made = IdentityLog::create_with(words, &keys, HybridKeyPair::generate());
        (keys, made.unwrap().log)
    }

    /// Lists in `log` a device with the X25519 half of `of` and an ML-KEM
    /// half of its own, which nothing refuses.
    fn list_half_of(log: &mut IdentityLog, by: &DeviceKeys, of: &DeviceKeys) {
        let device = DeviceKey::generate();
        let own = HybridKeyPair::generate();
        let kem = own.public_key().kem().clone();
        let link_key = HybridPublicKey::new(*of.link.public_key().x25519(), kem);
        let proof = cardinal_identity::entry::add_key_proof(
            &device,
            &log.id(),
            Power::Device,
            Some(&link_key),
        );
        let request = KeyRequest {
            key: device.fingerprint(),
            public: device.public_key().to_vec(),
            power: Power::Device,
            link_key,
            proof: proof.unwrap(),
        };
        log.add_key(&by.signing, &request, None).unwrap();
    }

    /// `link.md#identity-binding`: a contact lists, three times, another
    /// contact's X25519 half with an ML-KEM half of their own. The other's
    /// device still opens sessions: at its second initiation at the latest,
    /// and at its first once one has been made.
    #[test]
    fn listing_anothers_x25519_half_does_not_keep_them_out() {
        let (alice, alices) = someone();
        let (mallory, mut mallorys) = someone();
        for _ in 0..3 {
            list_half_of(&mut mallorys, &mallory, &alice);
        }
        let bob = DeviceKeys::generate();
        let dir = Directory::default();
        dir.update(None, &[mallorys.state(), alices.state()]);
        // Alice opens a session to Bob, trying as often as `tries`
        let opens = |tries: u64| {
            (1..=tries).find(|n| {
                let p = InitiationParams {
                    local: &alice.link,
                    remote_x25519: *bob.link.public_key().x25519(),
                    remote_kem: Some(bob.link.public_key().kem()),
                    secret: None,
                    counter: *n,
                    sender_index: 7,
                };
                let sent = initiate(&p, &[1; 32], [0; 3], |k| k.encapsulate()).unwrap();
                let known = |k: &[u8; 32]| dir.link_key(k).is_some();
                let got = receive_initiation(&bob.link, sent.packet(), known, &[], false).unwrap();
                let to = dir.link_key_to_answer(&got.initiator_static).unwrap();
                let answer = respond(got, Some(to.kem()), 9, &[2; 32], |k| k.encapsulate());
                let (_, answer) = answer.unwrap();
                finish_initiation(sent, &alice.link, &answer[..]).is_ok()
                    && dir.verify_device(
                        &alices.id(),
                        &alice.key(),
                        alice.link.public_key().x25519(),
                        Some(to.kem()),
                    )
            })
        };
        assert!(opens(2).is_some(), "kept out");
        for _ in 0..5 {
            assert_eq!(opens(1), Some(1), "forgotten which is true");
        }
        // a device of Bob's own is his whatever a contact lists
        let own = Directory::default();
        own.update(Some(&alices.state()), &[mallorys.state()]);
        let whole = Some(alice.link.public_key().clone());
        assert_eq!(
            own.link_key_to_answer(alice.link.public_key().x25519()),
            whole
        );
    }
}
