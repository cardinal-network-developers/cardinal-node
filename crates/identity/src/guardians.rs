//! Guardians (`identity.md#guardians`): naming them by hidden commitments,
//! a guardian finding its own record, endorsing and confirming in its own
//! log, and the new device rebuilding the guardian key from the shares in
//! their confirmations (`identity.md#data-recovery`).
//!
//! What a set of entries means is decided by evaluation alone
//! ([`crate::log`]); this module writes entries and reads what they carry.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use cardinal_crypto::shamir::{self, Share};
use cardinal_crypto::{
    open, random_bytes, seal, HybridKeyPair, HybridPublicKey, IdentitySigner, RootKey, Sealed,
};
use cardinal_encoding::Record;
use zeroize::Zeroizing;

use crate::entry::{EntryBuilder, EntryId, IdentityEntry, IdentityOp, KeyId, OpBody};
use crate::log::{guardian_commitment, IdentityLog, RECOVERY_WRAP_CONTEXT};
use crate::Error;

/// Context prefix of a sealed guardian record and of a sealed share.
pub const RECOVERY_SHARE_CONTEXT: &[u8] = b"recovery share";

/// The recommended delay: seven days.
pub const DEFAULT_DELAY: u64 = 7 * 24 * 60 * 60;

/// The most guardians a policy may name: a share's x is one byte.
pub const MAX_GUARDIANS: usize = 32;

/// The most sets of shares tried when rebuilding a guardian key.
pub const MAX_COMBINATIONS: usize = 20_000;

fn context(prefix: &[u8], binding: &[u8; 32]) -> Vec<u8> {
    [prefix, binding].concat()
}

/// A guardian's record, sealed to the guardian in `set_recovery` field 4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianRecord {
    /// Position of the guardian's commitment, from 1.
    pub position: u64,
    /// The commitment's salt.
    pub salt: [u8; 32],
    /// The guardian's share of the guardian key, when the policy has one.
    pub share: Option<Share>,
}

fn share_record(s: &Share) -> Record {
    Record::new().with(1, s.x as u64).with(2, &s.y[..])
}

fn share_from(r: &Record) -> Result<Share, Error> {
    let x = r.uint(1)?;
    let x = u8::try_from(x).map_err(|_| Error::Malformed("share index"))?;
    let y: [u8; 32] = r.bytes_n(2)?;
    Ok(Share {
        x,
        y: Zeroizing::new(y),
    })
}

impl GuardianRecord {
    /// The record.
    pub fn to_record(&self) -> Record {
        Record::new()
            .with(1, self.position)
            .with(2, self.salt)
            .with_opt(3, self.share.as_ref().map(share_record))
    }

    /// Reads one.
    pub fn from_record(r: &Record) -> Result<GuardianRecord, Error> {
        Ok(GuardianRecord {
            position: r.uint(1)?,
            salt: r.bytes_n(2)?,
            share: match r.opt_record(3)? {
                Some(s) => Some(share_from(s)?),
                None => None,
            },
        })
    }
}

/// What a `set_recovery` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The entry it is in.
    pub entry: EntryId,
    /// One commitment per guardian.
    pub commitments: Vec<[u8; 32]>,
    /// The threshold.
    pub threshold: u64,
    /// The delay in seconds.
    pub delay: u64,
    /// Sealed guardian records, in the order of the commitments.
    pub records: Vec<Sealed>,
    /// The guardian public key, for data recovery.
    pub guardian_key: Option<HybridPublicKey>,
    /// The policy it changes.
    pub changes: Option<EntryId>,
}

impl Policy {
    /// Whether it names guardians.
    pub fn guarded(&self) -> bool {
        !self.commitments.is_empty()
    }
}

/// What a `recover` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    /// The entry.
    pub entry: EntryId,
    /// The new root key, by its fingerprint.
    pub root: KeyId,
    /// The new root key, whole: `recover` field 1.
    pub root_public: Vec<u8>,
    /// Keys kept.
    pub keep: Vec<KeyId>,
    /// The link key that receives shares.
    pub link_key: Option<HybridPublicKey>,
    /// The policy it acts under.
    pub policy: EntryId,
}

impl Recovery {
    /// The short fingerprint a guardian checks with the person before
    /// endorsing and confirming: of `recover` fields 1 and 3
    /// (`identity.md#how-guardians-act`). Five words from the BIP-39
    /// English list.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.root_public, self.link_key.as_ref())
    }
}

/// How many words a fingerprint has.
pub const FINGERPRINT_WORDS: usize = 5;

/// The fingerprint of a new root and the link key that receives shares:
/// the first 55 bits of `BLAKE3("cardinal recovery fingerprint" || field 1
/// || field 3)`, most significant bit first, as five 11-bit indexes into
/// the BIP-39 English list, in order, joined by single spaces. Field 1 is
/// the new root key, whole, its bytes (64 for root 1); field 3, a hybrid
/// public key record, is its canonical encoding, and nothing when it is
/// absent (`crypto.md#derivations`).
pub fn fingerprint(root: &[u8], link: Option<&HybridPublicKey>) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"cardinal recovery fingerprint");
    h.update(root);
    if let Some(l) = link {
        h.update(&l.encode());
    }
    let d = h.finalize();
    let first: [u8; 8] = d.as_bytes()[..8].try_into().expect("eight bytes");
    let bits = u64::from_be_bytes(first);
    (0..FINGERPRINT_WORDS)
        .map(|i| {
            let at = 64 - 11 * (i + 1);
            cardinal_crypto::bip39::word(((bits >> at) & 0x7ff) as u16)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Reads a fingerprint however it was typed: case does not matter, words
/// may be split by spaces, dashes or anything else that is not a letter,
/// and a word may be given by its first four letters or more, which tell
/// every BIP-39 word apart.
pub fn same_fingerprint(typed: &str, shown: &str) -> bool {
    let words = |s: &str| -> Vec<String> {
        s.split(|c: char| !c.is_ascii_alphabetic())
            .filter(|w| !w.is_empty())
            .map(str::to_ascii_lowercase)
            .collect()
    };
    let (typed, shown) = (words(typed), words(shown));
    typed.len() == FINGERPRINT_WORDS
        && typed.len() == shown.len()
        && typed
            .iter()
            .zip(&shown)
            .all(|(t, s)| t == s || (t.len() >= 4 && s.starts_with(t.as_str())))
}

/// A guardian's act about a decision, found in their log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Act {
    /// The guardian's identity.
    pub guardian: EntryId,
    /// The entry in the guardian's log.
    pub entry: EntryId,
    /// Position of the guardian's commitment.
    pub position: u64,
    /// A `confirm` (else an `endorse`).
    pub confirm: bool,
    /// The sealed share a `confirm` of a recovery carries.
    pub share: Option<Sealed>,
}

impl IdentityLog {
    /// The policy a `set_recovery` in `entry` sets.
    pub fn policy(&self, entry: &EntryId) -> Option<Policy> {
        let e = self.get(entry)?;
        e.ops().iter().find_map(|o| match o.body() {
            OpBody::SetRecovery {
                commitments,
                threshold,
                delay,
                guardian_records,
                guardian_key,
                changes,
                ..
            } => Some(Policy {
                entry: *entry,
                commitments: commitments.clone(),
                threshold: *threshold,
                delay: *delay,
                records: guardian_records.clone(),
                guardian_key: guardian_key.clone(),
                changes: *changes,
            }),
            _ => None,
        })
    }

    /// The policy in effect and not replaced. Where evaluation leaves more
    /// than one, the last in log order.
    pub fn current_policy(&self) -> Option<Policy> {
        let st = self.state();
        let current: HashSet<EntryId> = st.current_policies.iter().copied().collect();
        let last = self
            .entries()
            .map(|e| e.id())
            .filter(|id| current.contains(id))
            .last()?;
        self.policy(&last)
    }

    /// The `recover` in `entry`.
    pub fn recovery(&self, entry: &EntryId) -> Option<Recovery> {
        let e = self.get(entry)?;
        recovery_of(e)
    }

    /// Every `recover` entry held.
    pub fn recoveries(&self) -> Vec<Recovery> {
        self.entries().filter_map(recovery_of).collect()
    }

    /// Names guardians: a `set_recovery` changing the current policy, with
    /// a commitment and a sealed record for each of `guardians` (their
    /// identity and encryption key), `threshold`, and `delay`. With `data`,
    /// the policy has a guardian key whose shares the records carry, and
    /// a recovery wrap of `current`, the current encryption key, to it.
    ///
    /// Under a policy naming no guardians this is signed by its controller,
    /// a root; under one naming guardians, by any key, and the guardians
    /// decide.
    pub fn set_guardians(
        &mut self,
        author: &dyn IdentitySigner,
        guardians: &[(EntryId, HybridPublicKey)],
        threshold: u64,
        delay: u64,
        data: bool,
        current: Option<&HybridKeyPair>,
    ) -> Result<IdentityEntry, Error> {
        let n = guardians.len() as u64;
        if guardians.is_empty() || guardians.len() > MAX_GUARDIANS {
            return Err(Error::Malformed("between one and 32 guardians"));
        }
        if threshold * 2 <= n || threshold > n {
            return Err(Error::Malformed(
                "the threshold must be more than half of the guardians, and no more than all",
            ));
        }
        let distinct: BTreeSet<&EntryId> = guardians.iter().map(|(g, _)| g).collect();
        if distinct.len() != guardians.len() || distinct.contains(&self.id()) {
            return Err(Error::Malformed("each guardian once, and not oneself"));
        }
        let policy = self
            .current_policy()
            .ok_or(Error::NotAuthorized("no recovery policy is in effect"))?;
        let st = self.state();
        let me = author.fingerprint();
        if policy.guarded() {
            if st.power(&me).is_none() {
                return Err(Error::NotAuthorized("the key is not in effect"));
            }
        } else if !st.roots.contains_key(&me) {
            return Err(Error::NotAuthorized(
                "only the root, from the recovery words, names the first guardians",
            ));
        }
        let id = self.id();
        let g = Zeroizing::new(random_bytes::<32>());
        let shares = if data {
            Some(shamir::split(&g, threshold as usize, guardians.len()).expect("checked"))
        } else {
            None
        };
        let gk = HybridKeyPair::from_seed(&g[..]);
        let mut commitments = Vec::new();
        let mut records = Vec::new();
        for (i, (guardian, enc)) in guardians.iter().enumerate() {
            let salt: [u8; 32] = random_bytes();
            commitments.push(guardian_commitment(&salt, guardian));
            let record = GuardianRecord {
                position: i as u64 + 1,
                salt,
                share: shares.as_ref().map(|s| s[i].clone()),
            };
            records.push(seal(
                enc,
                &record.to_record().encode(),
                &context(RECOVERY_SHARE_CONTEXT, &id),
            ));
        }
        let mut wraps = Vec::new();
        if data {
            if let Some(cur) = current {
                if st.encryption_key.as_ref().map(|k| &k.public) != Some(cur.public_key()) {
                    return Err(Error::WrongKey);
                }
                wraps.push(seal(
                    gk.public_key(),
                    &cur.secret_bytes()[..],
                    &context(RECOVERY_WRAP_CONTEXT, &id),
                ));
            }
        }
        let op = IdentityOp::set_recovery(
            &commitments,
            threshold,
            delay,
            &records,
            data.then(|| gk.public_key()),
            &wraps,
            Some(policy.entry),
            None,
        );
        self.append(author, vec![op])
    }

    /// The guardian record sealed to `me` in `policy`, opened with one of
    /// `keys` (the guardian identity's encryption keys) and checked
    /// against its commitment.
    pub fn guardian_record(
        &self,
        policy: &Policy,
        me: &EntryId,
        keys: &[HybridKeyPair],
    ) -> Option<GuardianRecord> {
        let ctx = context(RECOVERY_SHARE_CONTEXT, &self.id());
        for sealed in &policy.records {
            for k in keys {
                let Ok(pt) = open(k, sealed, &ctx) else {
                    continue;
                };
                let Ok(r) = Record::decode(&pt) else { continue };
                let Ok(rec) = GuardianRecord::from_record(&r) else {
                    continue;
                };
                let at = rec.position as usize;
                if at >= 1
                    && at <= policy.commitments.len()
                    && policy.commitments[at - 1] == guardian_commitment(&rec.salt, me)
                {
                    return Some(rec);
                }
            }
        }
        None
    }

    /// Parents a guardian's device proposes for a `recover`: the latest
    /// valid entries, leaving out changes of the policy that are not in
    /// effect (`identity.md#how-guardians-act`), and every entry whose
    /// signature this software cannot check, with what descends from one
    /// ([`IdentityLog::parents_to_write`], D211).
    pub fn recovery_parents(&self) -> Vec<EntryId> {
        let st = self.state();
        let away = self.unchecked_entries();
        let current: HashSet<EntryId> = st.current_policies.iter().copied().collect();
        let pending = |e: &IdentityEntry| {
            !e.is_genesis()
                && e.ops()
                    .iter()
                    .any(|o| matches!(o.body(), OpBody::SetRecovery { .. }))
                && !current.contains(&e.id())
        };
        let candidates: HashSet<EntryId> = self
            .entries()
            .filter(|e| {
                (st.is_valid(&e.id()) || st.in_effect.contains(&e.id()) || e.is_genesis())
                    && !pending(e)
                    && !away.contains(&e.id())
            })
            .map(|e| e.id())
            .collect();
        let mut out: Vec<EntryId> = candidates
            .iter()
            .filter(|id| {
                !self
                    .dag()
                    .children(id)
                    .iter()
                    .any(|c| candidates.contains(c))
            })
            .copied()
            .collect();
        out.sort();
        out
    }

    /// A `recover` entry of this identity, signed by `new_root`.
    pub fn recover_entry(
        &self,
        parents: &[EntryId],
        new_root: &RootKey,
        keep: &[KeyId],
        link: &HybridPublicKey,
        policy: EntryId,
        recovery_key: &HybridPublicKey,
    ) -> Result<IdentityEntry, Error> {
        EntryBuilder::new(self.id(), parents)
            .op(IdentityOp::recover(
                new_root.public_key(),
                keep,
                link,
                policy,
                recovery_key,
            ))
            .sign(new_root)
    }

    /// What guardians of `policy` have done about `decision`, as far as
    /// the logs attached here and `others` show: each act whose commitment
    /// opens, in an entry valid in its own log.
    pub fn acts(&self, decision: &EntryId, policy: &Policy, others: &[&IdentityLog]) -> Vec<Act> {
        let mut out = Vec::new();
        let mut seen: HashSet<EntryId> = HashSet::new();
        for log in self.attached().chain(others.iter().copied()) {
            let st = log.state();
            for e in log.entries() {
                if !seen.insert(e.id()) || !st.is_valid(&e.id()) {
                    continue;
                }
                for op in e.ops() {
                    let (d, position, salt, confirm, share) = match op.body() {
                        OpBody::Endorse {
                            decision,
                            position,
                            salt,
                        } => (decision, *position, salt, false, None),
                        OpBody::Confirm {
                            decision,
                            position,
                            salt,
                            share,
                        } => (decision, *position, salt, true, share.clone()),
                        _ => continue,
                    };
                    let at = position as usize;
                    if d != decision
                        || at == 0
                        || at > policy.commitments.len()
                        || policy.commitments[at - 1] != guardian_commitment(salt, &log.id())
                    {
                        continue;
                    }
                    out.push(Act {
                        guardian: log.id(),
                        entry: e.id(),
                        position,
                        confirm,
                        share,
                    });
                }
            }
        }
        out
    }

    /// Guardians who endorsed or confirmed `decision` (a confirmation says a
    /// recovery is wanted too).
    pub fn endorsed_by(
        &self,
        decision: &EntryId,
        policy: &Policy,
        others: &[&IdentityLog],
    ) -> BTreeSet<EntryId> {
        self.acts(decision, policy, others)
            .into_iter()
            .map(|a| a.guardian)
            .collect()
    }

    /// Guardians who confirmed `decision`.
    pub fn confirmed_by(
        &self,
        decision: &EntryId,
        policy: &Policy,
        others: &[&IdentityLog],
    ) -> BTreeSet<EntryId> {
        self.acts(decision, policy, others)
            .into_iter()
            .filter(|a| a.confirm)
            .map(|a| a.guardian)
            .collect()
    }

    /// The decisions under `policy`: each `recover` acting under it and
    /// each `set_recovery` changing it.
    pub fn decisions_under(&self, policy: &EntryId) -> Vec<EntryId> {
        self.entries()
            .filter(|e| {
                e.ops().iter().any(|o| match o.body() {
                    OpBody::Recover { policy: p, .. } => p == policy,
                    OpBody::SetRecovery {
                        changes: Some(c), ..
                    } => c == policy,
                    _ => false,
                })
            })
            .map(|e| e.id())
            .collect()
    }

    /// Whether `decision`, under `policy`, is **dead**
    /// (`identity.md#guardian-decisions`, the chain rule): more than
    /// *n − t* of the policy's guardians have confirmed decisions under it
    /// that are concurrent with `decision`, where *n* is how many guardians
    /// it names and *t* its threshold. Guardians keeping to the chain rule
    /// never confirm it afterwards, so it can no longer reach its
    /// threshold. As far as the confirmations held here, and in `others`,
    /// show.
    pub fn is_dead(&self, decision: &EntryId, policy: &Policy, others: &[&IdentityLog]) -> bool {
        let n = policy.commitments.len() as u64;
        let room = n.saturating_sub(policy.threshold);
        let dag = self.dag();
        let mut confirmed: BTreeSet<EntryId> = BTreeSet::new();
        for y in self.decisions_under(&policy.entry) {
            if y == *decision || dag.is_ancestor(&y, decision) || dag.is_ancestor(decision, &y) {
                continue;
            }
            confirmed.extend(self.confirmed_by(&y, policy, others));
        }
        confirmed.len() as u64 > room
    }

    /// Seals a guardian's share to the link key a recovery names, for its
    /// `confirm`.
    pub fn seal_share(&self, recovery: &Recovery, share: &Share) -> Result<Sealed, Error> {
        let link = recovery
            .link_key
            .as_ref()
            .ok_or(Error::Malformed("the recovery names no link key"))?;
        Ok(seal(
            link,
            &share_record(share).encode(),
            &context(RECOVERY_SHARE_CONTEXT, &self.id()),
        ))
    }

    /// The new device's part: the guardian key of the policy `recovery`
    /// acts under, rebuilt from the shares in the guardians' confirmations,
    /// opened with `link`, the link key the recovery names.
    pub fn rebuild_guardian_key(
        &self,
        recovery: &Recovery,
        link: &HybridKeyPair,
    ) -> Result<HybridKeyPair, Error> {
        let policy = self
            .policy(&recovery.policy)
            .ok_or(Error::Malformed("the policy is not here"))?;
        let want = policy.guardian_key.clone().ok_or(Error::NoEncryptionKey)?;
        let ctx = context(RECOVERY_SHARE_CONTEXT, &self.id());
        // One share per guardian, at the guardian's own position: a share
        // claiming another position is not theirs to give. Shares come
        // only from confirmations; an endorsement carries none.
        let mut by_x: BTreeMap<u8, Share> = BTreeMap::new();
        let mut guardians: BTreeSet<EntryId> = BTreeSet::new();
        for act in self.acts(&recovery.entry, &policy, &[]) {
            if !act.confirm || guardians.contains(&act.guardian) {
                continue;
            }
            let Some(sealed) = act.share else { continue };
            let Ok(pt) = open(link, &sealed, &ctx) else {
                continue;
            };
            let Ok(r) = Record::decode(&pt) else { continue };
            let Ok(s) = share_from(&r) else { continue };
            if s.x as u64 != act.position || by_x.contains_key(&s.x) {
                continue;
            }
            guardians.insert(act.guardian);
            by_x.insert(s.x, s);
        }
        let shares: Vec<Share> = by_x.into_values().collect();
        let t = policy.threshold as usize;
        if shares.len() < t || t == 0 {
            return Err(Error::NoEncryptionKey);
        }
        // Any threshold of them rebuilds it; a wrong share spoils only the
        // sets it is in. With one share per guardian there are at most
        // C(n, t) sets; the search stops after MAX_COMBINATIONS anyway.
        let mut pick: Vec<usize> = (0..t).collect();
        let mut tried = 0usize;
        loop {
            tried += 1;
            if tried > MAX_COMBINATIONS {
                return Err(Error::WrongKey);
            }
            let chosen: Vec<Share> = pick.iter().map(|i| shares[*i].clone()).collect();
            if let Some(g) = shamir::combine(&chosen) {
                let kp = HybridKeyPair::from_seed(&g[..]);
                if kp.public_key() == &want {
                    return Ok(kp);
                }
            }
            // next combination
            let mut i = t;
            loop {
                if i == 0 {
                    return Err(Error::WrongKey);
                }
                i -= 1;
                if pick[i] < shares.len() - t + i {
                    pick[i] += 1;
                    for j in i + 1..t {
                        pick[j] = pick[j - 1] + 1;
                    }
                    break;
                }
            }
        }
    }

    /// Opens the newest encryption key wrapped to a guardian key: from the
    /// current key's recovery wraps, else from the policy's own wrap.
    pub fn open_with_guardian_key(
        &self,
        guardian_key: &HybridKeyPair,
        policy: &EntryId,
    ) -> Result<HybridKeyPair, Error> {
        let ctx = context(RECOVERY_WRAP_CONTEXT, &self.id());
        let try_open = |sealed: &[Sealed]| {
            sealed.iter().find_map(|s| {
                let pt = open(guardian_key, s, &ctx).ok()?;
                let secret: Zeroizing<[u8; cardinal_crypto::hybrid::SECRET_LEN]> =
                    Zeroizing::new(pt[..].try_into().ok()?);
                Some(HybridKeyPair::from_secret_bytes(&secret))
            })
        };
        let st = self.state();
        // newest first, in log order reversed
        let order: Vec<&IdentityEntry> = self.entries().collect();
        for e in order.iter().rev() {
            if !st.is_valid(&e.id()) && !st.in_effect.contains(&e.id()) {
                continue;
            }
            for op in e.ops() {
                let (sealed, public) = match op.body() {
                    OpBody::SetEncryptionKey {
                        recovery_wraps,
                        public,
                        ..
                    } => (recovery_wraps, Some(public)),
                    OpBody::SetRecovery { recovery_wraps, .. } if e.id() == *policy => {
                        (recovery_wraps, None)
                    }
                    _ => continue,
                };
                if let Some(kp) = try_open(sealed) {
                    if public.is_none_or(|p| p == kp.public_key()) {
                        return Ok(kp);
                    }
                }
            }
        }
        Err(Error::NoEncryptionKey)
    }
}

fn recovery_of(e: &IdentityEntry) -> Option<Recovery> {
    e.ops().iter().find_map(|o| match o.body() {
        OpBody::Recover {
            root,
            root_public,
            keep,
            link_key,
            policy,
            ..
        } => Some(Recovery {
            entry: e.id(),
            root: *root,
            root_public: root_public.clone(),
            keep: keep.clone(),
            link_key: link_key.clone(),
            policy: *policy,
        }),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::{evaluate_together, Created, DeviceKeys};
    use crate::Inserted;
    use crate::Power;
    #[allow(unused_imports)]
    use cardinal_crypto::suite::{Algorithm, IdentitySigner};
    use cardinal_crypto::RecoveryPhrase;
    #[allow(unused_imports)]
    use cardinal_crypto::RootKey;

    /// Five words, read off the digest's first 55 bits as a string of
    /// bits, eleven at a time, with no link key and with one.
    #[test]
    fn a_fingerprint_is_five_words_of_the_first_55_bits() {
        let root = [7u8; 32];
        let link = HybridKeyPair::generate();
        for link in [None, Some(link.public_key())] {
            let mut input = b"cardinal recovery fingerprint".to_vec();
            input.extend_from_slice(&root);
            if let Some(l) = link {
                input.extend_from_slice(&l.encode());
            }
            let digest = blake3::hash(&input);
            let bits: String = digest.as_bytes()[..7]
                .iter()
                .map(|b| format!("{b:08b}"))
                .collect();
            let words: Vec<&str> = (0..5)
                .map(|i| {
                    let n = u16::from_str_radix(&bits[i * 11..(i + 1) * 11], 2).unwrap();
                    cardinal_crypto::bip39::word(n)
                })
                .collect();
            let shown = fingerprint(&root, link);
            assert_eq!(shown, words.join(" "));
            // typed as it is read out
            let typed: Vec<String> = words
                .iter()
                .map(|w| w[..w.len().min(4)].to_uppercase())
                .collect();
            assert!(same_fingerprint(&typed.join("-"), &shown));
            assert!(!same_fingerprint(&words[..4].join(" "), &shown));
            assert!(!same_fingerprint(
                &words[..4].join(" ").replace(' ', ""),
                &shown
            ));
        }
        assert_ne!(
            fingerprint(&root, None),
            fingerprint(&root, Some(link.public_key()))
        );
    }

    struct Person {
        log: IdentityLog,
        device: DeviceKeys,
        enc: HybridKeyPair,
        phrase: RecoveryPhrase,
    }

    fn person(n: u8) -> Person {
        let device = DeviceKeys::generate();
        let Created {
            log,
            phrase,
            encryption,
        } = IdentityLog::create_with(
            RecoveryPhrase::from_entropy(&[n; 32]),
            &device,
            HybridKeyPair::generate(),
        )
        .unwrap();
        Person {
            log,
            device,
            enc: encryption,
            phrase,
        }
    }

    /// A person with three guardians, two of whom suffice, and a guardian key.
    fn guarded() -> (Person, Vec<Person>) {
        let mut p = person(1);
        let gs: Vec<Person> = (2..5).map(person).collect();
        let named: Vec<(EntryId, HybridPublicKey)> = gs
            .iter()
            .map(|g| (g.log.id(), g.enc.public_key().clone()))
            .collect();
        let root = p.phrase.root_signing_key();
        let enc = HybridKeyPair::from_secret_bytes(&p.enc.secret_bytes());
        p.log
            .set_guardians(&root, &named, 2, 60, true, Some(&enc))
            .unwrap();
        (p, gs)
    }

    /// `identity.md#contested-identities`, "Answering a theft": with
    /// guardians named, answering a replacement that was not the
    /// person's leaves the identity contested, for the guardians to
    /// decide, and not frozen. Root entries wait meanwhile.
    #[test]
    fn a_theft_answered_under_guardians_is_contested() {
        let (mut p, _gs) = guarded();
        let root = p.phrase.root_signing_key();
        let theirs = p
            .log
            .replace_root(&root, &RecoveryPhrase::from_entropy(&[40; 32]), None)
            .unwrap();
        let mine = p
            .log
            .replace_root(
                &root,
                &RecoveryPhrase::from_entropy(&[41; 32]),
                Some(&theirs.id()),
            )
            .unwrap();
        let st = p.log.state();
        assert!(st.contested && !st.frozen);
        assert_eq!(st.roots.len(), 2);
        assert!(st.is_valid(&mine.id()) && st.is_valid(&theirs.id()));
        // contested, not frozen: its encryption key is still the latest
        // before both roots (D154)
        let key = st.encryption_key.as_ref().expect("a current key");
        assert_eq!(&key.public, p.enc.public_key());
    }

    /// The recovery fingerprint reads `recover` field 1, the whole new
    /// root key (64 bytes: SLH-DSA, then Ed25519), not its fingerprint;
    /// and field 3, the link key, by its encoding
    /// (`identity.md#how-guardians-act`, step 2; `crypto.md#derivations`).
    #[test]
    fn the_recovery_fingerprint_reads_the_whole_new_root() {
        let (p, _gs) = guarded();
        let policy = p.log.current_policy().unwrap();
        let new = RecoveryPhrase::from_entropy(&[50; 32]);
        let root = new.root_signing_key();
        let link = HybridKeyPair::generate();
        let e = p
            .log
            .recover_entry(
                &p.log.heads(),
                &root,
                &[],
                link.public_key(),
                policy.entry,
                new.recovery_key_pair().public_key(),
            )
            .unwrap();
        let r = recovery_of(&e).unwrap();
        assert_eq!(root.public_key().len(), 64);
        let mut input = b"cardinal recovery fingerprint".to_vec();
        input.extend_from_slice(root.public_key());
        input.extend_from_slice(&link.public_key().encode());
        let digest = blake3::hash(&input);
        let bits = u64::from_be_bytes(digest.as_bytes()[..8].try_into().unwrap());
        let words: Vec<&str> = (0..5)
            .map(|i| cardinal_crypto::bip39::word(((bits >> (53 - 11 * i)) & 0x7ff) as u16))
            .collect();
        assert_eq!(r.fingerprint(), words.join(" "));
        assert_eq!(
            fingerprint(root.public_key(), Some(link.public_key())),
            r.fingerprint()
        );
    }

    #[test]
    fn the_first_guardians_take_effect_at_once_and_stay_hidden() {
        let (p, gs) = guarded();
        let policy = p.log.current_policy().unwrap();
        assert!(policy.guarded());
        assert_eq!(
            (policy.commitments.len(), policy.threshold, policy.delay),
            (3, 2, 60)
        );
        // the log names nobody: each guardian finds its own record
        for (i, g) in gs.iter().enumerate() {
            let rec = p
                .log
                .guardian_record(&policy, &g.log.id(), std::slice::from_ref(&g.enc))
                .unwrap();
            assert_eq!(rec.position, i as u64 + 1);
            assert!(rec.share.is_some());
        }
        let stranger = person(9);
        assert!(p
            .log
            .guardian_record(&policy, &stranger.log.id(), &[stranger.enc])
            .is_none());
        // another guardian's key does not open a record as someone else
        assert!(p
            .log
            .guardian_record(&policy, &gs[0].log.id(), std::slice::from_ref(&gs[1].enc))
            .is_none());
    }

    #[test]
    fn only_the_root_names_the_first_guardians_and_only_a_majority() {
        let mut p = person(1);
        let g = person(2);
        let h = person(3);
        let named = vec![
            (g.log.id(), g.enc.public_key().clone()),
            (h.log.id(), h.enc.public_key().clone()),
        ];
        let enc = HybridKeyPair::from_secret_bytes(&p.enc.secret_bytes());
        assert!(matches!(
            p.log
                .set_guardians(&p.device.signing, &named, 2, 0, true, Some(&enc)),
            Err(Error::NotAuthorized(_))
        ));
        let root = p.phrase.root_signing_key();
        assert!(p
            .log
            .set_guardians(&root, &named, 1, 0, true, Some(&enc))
            .is_err());
        assert!(p
            .log
            .set_guardians(&root, &named, 3, 0, true, Some(&enc))
            .is_err());
        assert!(p
            .log
            .set_guardians(&root, &named, 2, 0, true, Some(&enc))
            .is_ok());
    }

    #[test]
    fn a_new_encryption_key_is_wrapped_to_the_guardian_key() {
        let (mut p, _) = guarded();
        let new = HybridKeyPair::generate();
        let cur = HybridKeyPair::from_secret_bytes(&p.enc.secret_bytes());
        p.log
            .set_encryption_key(&p.device.signing, &new, std::slice::from_ref(&cur))
            .unwrap();
        let st = p.log.state();
        let e = p
            .log
            .get(&st.encryption_key.as_ref().unwrap().entry)
            .unwrap();
        let n = e
            .ops()
            .iter()
            .find_map(|o| match o.body() {
                OpBody::SetEncryptionKey { recovery_wraps, .. } => Some(recovery_wraps.len()),
                _ => None,
            })
            .unwrap();
        assert_eq!(n, 2, "to the phrase and to the guardian key");
    }

    /// Guardian `g` acts on `decision` in its own log, with its record.
    fn act(
        g: &mut Person,
        p: &IdentityLog,
        decision: &EntryId,
        confirm: bool,
    ) -> Vec<IdentityEntry> {
        let policy = p.current_policy().unwrap();
        let rec = p
            .guardian_record(&policy, &g.log.id(), std::slice::from_ref(&g.enc))
            .unwrap();
        let op = if confirm {
            let r = p.recovery(decision).unwrap();
            let share = p.seal_share(&r, rec.share.as_ref().unwrap()).unwrap();
            IdentityOp::confirm(*decision, rec.position, rec.salt, Some(&share))
        } else {
            IdentityOp::endorse(*decision, rec.position, rec.salt)
        };
        g.log
            .append(&g.phrase.root_signing_key(), vec![op])
            .unwrap();
        g.log.entries().cloned().collect()
    }

    /// D137 (`identity.md#operations`): a `recover` without the link key
    /// of the device that will receive shares (field 3), or without the
    /// new root's recovery public key (field 5), is allowed to no key. A
    /// threshold of guardians confirming it changes nothing.
    #[test]
    fn a_recover_without_its_keys_is_never_in_effect() {
        use cardinal_encoding::Value;
        for left_out in [3u64, 5] {
            let (mut p, mut gs) = guarded();
            let old_root = p.phrase.root_signing_key().fingerprint();
            let phrase = RecoveryPhrase::from_entropy(&[43; 32]);
            let new_root = phrase.root_signing_key();
            let link = HybridKeyPair::generate();
            let policy = p.log.current_policy().unwrap();
            let mut r = Record::new()
                .with(0, 6u32)
                .with(1, new_root.public_key())
                .with(2, Value::list(std::iter::empty::<Value>()))
                .with(4, policy.entry);
            if left_out != 3 {
                r = r.with(3, link.public_key().to_record());
            }
            if left_out != 5 {
                r = r.with(5, phrase.recovery_key_pair().public_key().to_record());
            }
            let op = IdentityOp::from_record(r);
            assert_eq!(op.body(), &OpBody::Malformed, "field {left_out}");
            let rec = EntryBuilder::new(p.log.id(), &p.log.recovery_parents())
                .op(op)
                .sign(&new_root)
                .unwrap();
            let decision = rec.id();
            // It names no key, so nothing in the log signed it: it is not
            // kept (judged before storing).
            assert!(p.log.insert(rec).is_err(), "field {left_out}");
            for g in gs.iter_mut().take(2) {
                let rec = p
                    .log
                    .guardian_record(&policy, &g.log.id(), std::slice::from_ref(&g.enc))
                    .unwrap();
                let op = IdentityOp::confirm(decision, rec.position, rec.salt, None);
                g.log
                    .append(&g.phrase.root_signing_key(), vec![op])
                    .unwrap();
                for e in g.log.entries().cloned().collect::<Vec<_>>() {
                    let _ = p.log.attach(e);
                }
            }
            let st = p.log.state();
            assert!(!st.in_effect.contains(&decision), "field {left_out}");
            assert_eq!(st.roots.keys().copied().collect::<Vec<_>>(), [old_root]);
            assert!(!st.contested && !st.frozen);
            assert!(p.log.recovery(&decision).is_none());
        }
    }

    /// D137: a `set_recovery` whose guardian records (field 4) are not as
    /// many as its commitments (field 1) is allowed to no key; with as
    /// many, the same change takes effect.
    #[test]
    fn a_policy_with_a_record_too_few_is_no_policy() {
        let mut p = person(1);
        let root = p.phrase.root_signing_key();
        let before = p.log.current_policy().unwrap();
        let commitments: Vec<[u8; 32]> = (0..3).map(|_| random_bytes()).collect();
        let to = p.enc.public_key();
        let records: Vec<Sealed> = (0..3).map(|_| seal(to, b"record", b"test")).collect();
        let change = |n: usize| {
            IdentityOp::set_recovery(
                &commitments,
                2,
                0,
                &records[..n],
                None,
                &[],
                Some(before.entry),
                None,
            )
        };
        for n in [0, 2] {
            let op = change(n);
            assert_eq!(op.body(), &OpBody::Malformed, "{n} records");
            let e = p.log.append(&root, vec![op]).unwrap();
            assert!(!p.log.state().in_effect.contains(&e.id()));
            assert_eq!(p.log.current_policy().unwrap().entry, before.entry);
        }
        let e = p.log.append(&root, vec![change(3)]).unwrap();
        assert_eq!(p.log.current_policy().unwrap().entry, e.id());
    }

    #[test]
    fn guardians_recover_an_identity_and_its_data() {
        let (mut p, mut gs) = guarded();
        let old_root = p.phrase.root_signing_key().fingerprint();
        let enc_public = p.log.state().encryption_key.clone().unwrap().public;
        // the new device
        let phrase = RecoveryPhrase::from_entropy(&[42; 32]);
        let new_root = phrase.root_signing_key();
        let link = HybridKeyPair::generate();
        let policy = p.log.current_policy().unwrap();
        let parents = p.log.recovery_parents();
        let rec = p
            .log
            .recover_entry(
                &parents,
                &new_root,
                &[],
                link.public_key(),
                policy.entry,
                phrase.recovery_key_pair().public_key(),
            )
            .unwrap();
        let decision = rec.id();
        p.log.insert(rec).unwrap();
        let r = p.log.recovery(&decision).unwrap();
        assert_eq!(r.fingerprint().split(' ').count(), FINGERPRINT_WORDS);
        assert!(same_fingerprint(
            &r.fingerprint().to_uppercase(),
            &r.fingerprint()
        ));
        // nothing happens until a threshold confirms
        assert!(p.log.state().roots.contains_key(&old_root));
        for g in gs.iter_mut() {
            for e in act(g, &p.log, &decision, false) {
                let _ = p.log.attach(e);
            }
        }
        assert_eq!(p.log.endorsed_by(&decision, &policy, &[]).len(), 3);
        assert!(p.log.state().roots.contains_key(&old_root));
        for e in act(&mut gs[0], &p.log, &decision, true) {
            let _ = p.log.attach(e);
        }
        assert!(
            p.log.state().roots.contains_key(&old_root),
            "one is not enough"
        );
        assert!(p.log.rebuild_guardian_key(&r, &link).is_err());
        // the second arrives out of order: confirmation before genesis
        let mut second = act(&mut gs[1], &p.log, &decision, true);
        second.reverse();
        for e in second {
            let _ = p.log.attach(e);
        }
        let st = p.log.state();
        assert_eq!(
            st.roots.keys().copied().collect::<Vec<_>>(),
            vec![new_root.fingerprint()]
        );
        assert!(st.keys.is_empty(), "no key was kept: {:?}", st.keys);
        assert_eq!(p.log.confirmed_by(&decision, &policy, &[]).len(), 2);
        // and the data: the guardian key from the shares opens the
        // encryption key
        let gk = p.log.rebuild_guardian_key(&r, &link).unwrap();
        let enc = p.log.open_with_guardian_key(&gk, &policy.entry).unwrap();
        assert_eq!(enc.public_key(), &enc_public);
        // the new root adds the new device
        let device = DeviceKeys::generate();
        p.log
            .add_key(
                &new_root,
                &device.request(&p.log.id(), Power::Admin).unwrap(),
                Some(&enc),
            )
            .unwrap();
        assert_eq!(p.log.state().power(&device.key()), Some(Power::Admin));
        // evaluated beside the guardians' own logs, the same
        let logs: Vec<&IdentityLog> = vec![&p.log, &gs[0].log, &gs[1].log];
        let together = evaluate_together(&logs);
        assert_eq!(together[0].roots, p.log.state().roots);
        assert_eq!(together[0].keys, p.log.state().keys);
    }

    /// D296 (`link.md#identity-binding`): an old device removed by a
    /// recovery is sent the log as far as the `recover`, and of the
    /// guardians' logs only the confirmations it rests on with their past:
    /// not a guardian's endorsement alone, not what a guardian wrote after
    /// confirming, not the new device's addition after it.
    #[test]
    fn a_device_a_recovery_removed_is_sent_only_what_the_recovery_rests_on() {
        let (mut p, mut gs) = guarded();
        let old_device = p.device.key();
        let phrase = RecoveryPhrase::from_entropy(&[44; 32]);
        let new_root = phrase.root_signing_key();
        let link = HybridKeyPair::generate();
        let policy = p.log.current_policy().unwrap();
        let parents = p.log.recovery_parents();
        let rec = p
            .log
            .recover_entry(
                &parents,
                &new_root,
                &[],
                link.public_key(),
                policy.entry,
                phrase.recovery_key_pair().public_key(),
            )
            .unwrap();
        let decision = rec.id();
        p.log.insert(rec).unwrap();
        for e in act(&mut gs[2], &p.log, &decision, false) {
            let _ = p.log.attach(e);
        }
        for g in gs.iter_mut().take(2) {
            for e in act(g, &p.log, &decision, true) {
                let _ = p.log.attach(e);
            }
        }
        assert!(p.log.state().is_removed(&old_device));
        // after it: a guardian writes again, and the new root adds a device
        let g0_root = gs[0].phrase.root_signing_key();
        let later = gs[0]
            .log
            .append(&g0_root, vec![IdentityOp::wrap(&[])])
            .unwrap();
        let _ = p.log.attach(later.clone());
        let gk = p
            .log
            .rebuild_guardian_key(&p.log.recovery(&decision).unwrap(), &link);
        let enc = p
            .log
            .open_with_guardian_key(&gk.unwrap(), &policy.entry)
            .unwrap();
        let device = DeviceKeys::generate();
        let added = p
            .log
            .add_key(
                &new_root,
                &device.request(&p.log.id(), Power::Admin).unwrap(),
                Some(&enc),
            )
            .unwrap()
            .id();
        let (sent, removals) = p.log.removal_past(&old_device, &[]);
        assert_eq!(removals, vec![decision]);
        let ids: HashSet<EntryId> = sent.iter().map(|e| e.id()).collect();
        assert!(ids.contains(&decision));
        assert!(ids.contains(&p.log.id()), "the person's genesis");
        assert!(!ids.contains(&added), "the addition after the recovery");
        assert!(!ids.contains(&later.id()), "a guardian's later entry");
        for g in &gs[..2] {
            assert!(ids.contains(&g.log.id()), "a confirming guardian's past");
        }
        assert!(
            gs[2].log.entries().all(|e| !ids.contains(&e.id())),
            "a guardian who only endorsed"
        );
        // the device sent only these judges itself removed
        let mut fresh = IdentityLog::from_genesis(sent[0].clone()).unwrap();
        for e in &sent[1..] {
            if e.identity() == fresh.id() {
                fresh.insert(e.clone()).unwrap();
            } else {
                let _ = fresh.attach(e.clone());
            }
        }
        assert!(fresh.state().is_removed(&old_device));
        // a key nobody removed is sent nothing
        assert!(p.log.removal_past(&device.key(), &[]).0.is_empty());
    }

    /// `identity.md#frozen-identities`: guardians acting under a policy the
    /// person had already replaced freeze the identity, and the cut is the
    /// last agreed state: their decision alone. The change in its past is
    /// agreed, so what the person wrote on it stands (D146, amended
    /// 2026-12-09).
    #[test]
    fn a_late_decision_cuts_alone_and_what_was_written_on_the_change_stands() {
        let (mut p, mut gs) = guarded();
        let old = p.log.current_policy().unwrap();
        let root = p.phrase.root_signing_key();
        // the person names new guardians; the old ones approve the change
        let hs: Vec<Person> = (5..8).map(person).collect();
        let named: Vec<(EntryId, HybridPublicKey)> = hs
            .iter()
            .map(|h| (h.log.id(), h.enc.public_key().clone()))
            .collect();
        let enc = HybridKeyPair::from_secret_bytes(&p.enc.secret_bytes());
        let change = p
            .log
            .set_guardians(&root, &named, 2, 60, true, Some(&enc))
            .unwrap()
            .id();
        for g in gs.iter_mut().take(2) {
            for e in act(g, &p.log, &change, false) {
                let _ = p.log.attach(e);
            }
            let rec = p
                .log
                .guardian_record(&old, &g.log.id(), std::slice::from_ref(&g.enc))
                .unwrap();
            let op = IdentityOp::confirm(change, rec.position, rec.salt, None);
            g.log
                .append(&g.phrase.root_signing_key(), vec![op])
                .unwrap();
            for e in g.log.entries().cloned().collect::<Vec<_>>() {
                let _ = p.log.attach(e);
            }
        }
        assert_eq!(p.log.current_policy().unwrap().entry, change);
        // the person writes on the change
        let on = p
            .log
            .append(&p.device.signing, vec![IdentityOp::wrap(&[])])
            .unwrap()
            .id();
        assert!(p.log.dag().is_ancestor(&change, &on));
        // the old guardians then recover under the policy the change replaced
        let phrase = RecoveryPhrase::from_entropy(&[44; 32]);
        let link = HybridKeyPair::generate();
        let late = p
            .log
            .recover_entry(
                &[change],
                &phrase.root_signing_key(),
                &[],
                link.public_key(),
                old.entry,
                phrase.recovery_key_pair().public_key(),
            )
            .unwrap();
        let decision = late.id();
        p.log.insert(late).unwrap();
        let r = p.log.recovery(&decision).unwrap();
        for g in gs.iter_mut().take(2) {
            let rec = p
                .log
                .guardian_record(&old, &g.log.id(), std::slice::from_ref(&g.enc))
                .unwrap();
            let share = p.log.seal_share(&r, rec.share.as_ref().unwrap()).unwrap();
            let op = IdentityOp::confirm(decision, rec.position, rec.salt, Some(&share));
            g.log
                .append(&g.phrase.root_signing_key(), vec![op])
                .unwrap();
            for e in g.log.entries().cloned().collect::<Vec<_>>() {
                let _ = p.log.attach(e);
            }
        }
        let st = p.log.state();
        assert!(st.frozen && st.in_effect.contains(&decision), "frozen");
        assert!(st.is_past_cut(&decision));
        // the change, and what the person wrote on it, are before the cut
        assert!(!st.is_past_cut(&change) && !st.is_past_cut(&on));
        assert!(st.signs_at(&p.device.key(), &on));
        assert!(!st.signs_at(&p.device.key(), &decision));
        // a head that holds the decision is past it
        let both = p
            .log
            .append(&p.device.signing, vec![IdentityOp::wrap(&[])])
            .unwrap()
            .id();
        let st = p.log.state();
        assert!(p.log.dag().is_ancestor(&decision, &both));
        assert!(st.is_past_cut(&both) && !st.is_past_cut(&on));
    }

    /// A guardian who confirms with shares at other guardians' positions
    /// spoils nothing: only the share at its own position is its own.
    #[test]
    fn a_share_at_another_guardians_position_is_not_taken() {
        let (mut p, mut gs) = guarded();
        // the bad one is the guardian whose log is read first
        gs.sort_by_key(|g| g.log.id());
        let enc_public = p.log.state().encryption_key.clone().unwrap().public;
        let phrase = RecoveryPhrase::from_entropy(&[42; 32]);
        let link = HybridKeyPair::generate();
        let policy = p.log.current_policy().unwrap();
        let rec = p
            .log
            .recover_entry(
                &p.log.recovery_parents(),
                &phrase.root_signing_key(),
                &[],
                link.public_key(),
                policy.entry,
                phrase.recovery_key_pair().public_key(),
            )
            .unwrap();
        let decision = rec.id();
        p.log.insert(rec).unwrap();
        let r = p.log.recovery(&decision).unwrap();
        let mut positions = Vec::new();
        for g in &gs {
            let rec = p
                .log
                .guardian_record(&policy, &g.log.id(), std::slice::from_ref(&g.enc))
                .unwrap();
            positions.push((rec.position, rec.salt));
        }
        // the bad guardian: junk at each honest guardian's position
        let (own, salt) = positions[0];
        let mut ops = Vec::new();
        for (x, _) in &positions[1..] {
            let junk = Share {
                x: *x as u8,
                y: Zeroizing::new([9; 32]),
            };
            let sealed = p.log.seal_share(&r, &junk).unwrap();
            ops.push(IdentityOp::confirm(decision, own, salt, Some(&sealed)));
        }
        let bad = &mut gs[0];
        for op in ops {
            bad.log
                .append(&bad.phrase.root_signing_key(), vec![op])
                .unwrap();
        }
        for e in gs[0].log.entries().cloned().collect::<Vec<_>>() {
            let _ = p.log.attach(e);
        }
        for g in gs.iter_mut().skip(1) {
            for e in act(g, &p.log, &decision, true) {
                let _ = p.log.attach(e);
            }
        }
        assert!(p.log.state().in_effect.contains(&decision));
        let gk = p.log.rebuild_guardian_key(&r, &link).unwrap();
        let enc = p.log.open_with_guardian_key(&gk, &policy.entry).unwrap();
        assert_eq!(enc.public_key(), &enc_public);
    }

    /// `identity.md#hidden-guardians`: "an op that fails the check counts
    /// for nothing". A guardian revealed by one act does not make its other
    /// acts count: a `confirm` whose own position and salt do not open the
    /// commitment is no vote, here or evaluated beside the guardian's log.
    /// D186 (`identity.md#operations`, ops 7 and 8): `endorse` and
    /// `confirm` are signed by the root of the guardian's persona. Signed
    /// by a device key they are allowed to no key: the entry is invalid,
    /// and a threshold of them changes nothing.
    #[test]
    fn a_guardian_acts_only_with_its_root() {
        let (mut p, mut gs) = guarded();
        let old_root = p.phrase.root_signing_key().fingerprint();
        let phrase = RecoveryPhrase::from_entropy(&[42; 32]);
        let link = HybridKeyPair::generate();
        let policy = p.log.current_policy().unwrap();
        let rec = p
            .log
            .recover_entry(
                &p.log.recovery_parents(),
                &phrase.root_signing_key(),
                &[],
                link.public_key(),
                policy.entry,
                phrase.recovery_key_pair().public_key(),
            )
            .unwrap();
        let decision = rec.id();
        p.log.insert(rec).unwrap();
        let r = p.log.recovery(&decision).unwrap();
        for g in gs.iter_mut() {
            let rec = p
                .log
                .guardian_record(&policy, &g.log.id(), std::slice::from_ref(&g.enc))
                .unwrap();
            let share = p.log.seal_share(&r, rec.share.as_ref().unwrap()).unwrap();
            for op in [
                IdentityOp::endorse(decision, rec.position, rec.salt),
                IdentityOp::confirm(decision, rec.position, rec.salt, Some(&share)),
            ] {
                let e = EntryBuilder::new(g.log.id(), &g.log.heads())
                    .op(op)
                    .sign(&g.device.signing)
                    .unwrap();
                g.log.insert(e).unwrap();
            }
            for e in g.log.entries().cloned().collect::<Vec<_>>() {
                let _ = p.log.attach(e);
            }
        }
        assert!(p.log.endorsed_by(&decision, &policy, &[]).is_empty());
        assert!(p.log.confirmed_by(&decision, &policy, &[]).is_empty());
        let st = p.log.state();
        assert_eq!(st.roots.keys().copied().collect::<Vec<_>>(), [old_root]);
        assert!(!st.in_effect.contains(&decision));
    }

    /// `identity.md#guardian-decisions` with
    /// `evolution.md#a-base-a-device-does-not-know` (round 1216e): a
    /// confirmation counts only where the guardian's log can be judged as
    /// of it. A guardian whose log moved to a base this software does not
    /// know, in the confirmation's own causal past, cannot be judged
    /// there: as for a key of an algorithm the device lacks
    /// (`confirm_held`, D211), the device holds the guarded log unjudged
    /// rather than judge it in part. A guardian whose log moved only after
    /// it confirmed is judged as of the confirmation, and its vote counts.
    #[test]
    fn a_guardian_whose_log_names_an_unknown_base_holds_the_guarded_log() {
        for moved_first in [true, false] {
            let (mut p, mut gs) = guarded();
            let phrase = RecoveryPhrase::from_entropy(&[44; 32]);
            let link = HybridKeyPair::generate();
            let policy = p.log.current_policy().unwrap();
            let rec = p
                .log
                .recover_entry(
                    &p.log.recovery_parents(),
                    &phrase.root_signing_key(),
                    &[],
                    link.public_key(),
                    policy.entry,
                    phrase.recovery_key_pair().public_key(),
                )
                .unwrap();
            let decision = rec.id();
            p.log.insert(rec).unwrap();
            let unknown = crate::Protocol { base: [9; 32] };
            let root = gs[0].phrase.root_signing_key();
            if moved_first {
                gs[0]
                    .log
                    .append(&root, vec![IdentityOp::set_protocol(&unknown)])
                    .unwrap();
            }
            let mut first = act(&mut gs[0], &p.log, &decision, true);
            if !moved_first {
                gs[0]
                    .log
                    .append(&root, vec![IdentityOp::set_protocol(&unknown)])
                    .unwrap();
                // an act after it, so that the move is kept with the rest
                first = act(&mut gs[0], &p.log, &decision, false);
            }
            let second = act(&mut gs[1], &p.log, &decision, true);
            for e in first.into_iter().chain(second) {
                let _ = p.log.attach(e);
            }
            let st = p.log.state();
            assert_eq!(st.held_unjudged(), moved_first, "{moved_first}");
            assert_eq!(st.in_effect.contains(&decision), !moved_first);
            let logs: Vec<&IdentityLog> = vec![&p.log, &gs[0].log, &gs[1].log];
            assert_eq!(evaluate_together(&logs)[0].held_unjudged(), moved_first);
        }
    }

    /// `identity.md#guardian-decisions`, the chain rule: a change is dead
    /// once more than n − t of the policy's guardians have confirmed
    /// decisions under the policy concurrent with it. With three guardians
    /// and a threshold of two, one such guardian is not enough, two are;
    /// confirmations of the change itself, or of what descends from it, do
    /// not count.
    #[test]
    fn a_change_is_dead_once_more_than_n_minus_t_confirmed_others() {
        let (mut p, mut gs) = guarded();
        let policy = p.log.current_policy().unwrap();
        let before = p.log.recovery_parents();
        let named: Vec<(EntryId, HybridPublicKey)> = gs
            .iter()
            .map(|g| (g.log.id(), g.enc.public_key().clone()))
            .collect();
        let root = p.phrase.root_signing_key();
        let change = p
            .log
            .set_guardians(&root, &named[..2], 2, 60, false, None)
            .unwrap()
            .id();
        // a recovery concurrent with it
        let phrase = RecoveryPhrase::from_entropy(&[45; 32]);
        let link = HybridKeyPair::generate();
        let rec = p
            .log
            .recover_entry(
                &before,
                &phrase.root_signing_key(),
                &[],
                link.public_key(),
                policy.entry,
                phrase.recovery_key_pair().public_key(),
            )
            .unwrap();
        let recovery = rec.id();
        p.log.insert(rec).unwrap();
        assert_eq!(p.log.decisions_under(&policy.entry).len(), 2);
        // the first guardian confirms the change
        let own = p
            .log
            .guardian_record(&policy, &gs[0].log.id(), std::slice::from_ref(&gs[0].enc))
            .unwrap();
        let g = &mut gs[0];
        g.log
            .append(
                &g.phrase.root_signing_key(),
                vec![IdentityOp::confirm(change, own.position, own.salt, None)],
            )
            .unwrap();
        for e in gs[0].log.entries().cloned().collect::<Vec<_>>() {
            let _ = p.log.attach(e);
        }
        assert!(
            !p.log.is_dead(&change, &policy, &[]),
            "nobody confirmed another"
        );
        // the second confirms the recovery: one of n − t = 1, not more
        for e in act(&mut gs[1], &p.log, &recovery, true) {
            let _ = p.log.attach(e);
        }
        assert!(!p.log.is_dead(&change, &policy, &[]));
        assert!(!p.log.is_dead(&recovery, &policy, &[]));
        // the third too: two, more than n − t
        for e in act(&mut gs[2], &p.log, &recovery, true) {
            let _ = p.log.attach(e);
        }
        assert!(p.log.is_dead(&change, &policy, &[]));
        assert!(
            !p.log.is_dead(&recovery, &policy, &[]),
            "only one confirmed the change"
        );
    }

    #[test]
    fn a_confirm_that_fails_its_own_check_counts_for_nothing() {
        let (mut p, mut gs) = guarded();
        let phrase = RecoveryPhrase::from_entropy(&[42; 32]);
        let link = HybridKeyPair::generate();
        let policy = p.log.current_policy().unwrap();
        let rec = p
            .log
            .recover_entry(
                &p.log.recovery_parents(),
                &phrase.root_signing_key(),
                &[],
                link.public_key(),
                policy.entry,
                phrase.recovery_key_pair().public_key(),
            )
            .unwrap();
        let decision = rec.id();
        p.log.insert(rec).unwrap();
        let r = p.log.recovery(&decision).unwrap();
        // the first guardian confirms with a salt that opens nothing, then
        // endorses with its own, which reveals it
        let own = p
            .log
            .guardian_record(&policy, &gs[0].log.id(), std::slice::from_ref(&gs[0].enc))
            .unwrap();
        let share = p.log.seal_share(&r, own.share.as_ref().unwrap()).unwrap();
        let g = &mut gs[0];
        g.log
            .append(
                &g.phrase.root_signing_key(),
                vec![IdentityOp::confirm(
                    decision,
                    own.position,
                    [7; 32],
                    Some(&share),
                )],
            )
            .unwrap();
        g.log
            .append(
                &g.phrase.root_signing_key(),
                vec![IdentityOp::endorse(decision, own.position, own.salt)],
            )
            .unwrap();
        for e in gs[0].log.entries().cloned().collect::<Vec<_>>() {
            let _ = p.log.attach(e);
        }
        assert_eq!(p.log.endorsed_by(&decision, &policy, &[]).len(), 1);
        // a second guardian confirms as it should: one vote of the two
        for e in act(&mut gs[1], &p.log, &decision, true) {
            let _ = p.log.attach(e);
        }
        assert!(
            !p.log.state().in_effect.contains(&decision),
            "a confirm that opens no commitment was counted"
        );
        let logs: Vec<&IdentityLog> = vec![&p.log, &gs[0].log, &gs[1].log];
        assert!(!evaluate_together(&logs)[0].in_effect.contains(&decision));
        // the third makes two
        for e in act(&mut gs[2], &p.log, &decision, true) {
            let _ = p.log.attach(e);
        }
        assert!(p.log.state().in_effect.contains(&decision));
    }

    /// Other identities' entries are kept under a log's label only as the
    /// past of a guardian's act on it: unrelated logs, and acts of those
    /// who are not guardians, are not kept, evaluated, or waited for, and
    /// what waits is bounded.
    #[test]
    fn only_a_guardians_act_and_its_past_are_kept() {
        let (mut p, mut gs) = guarded();
        let before = p.log.state();
        for n in 10..40u8 {
            let mut x = person(n);
            x.log
                .append(&x.device.signing, vec![IdentityOp::wrap(&[])])
                .unwrap();
            for e in x.log.entries().cloned().collect::<Vec<_>>() {
                assert!(matches!(p.log.attach(e), Ok(Inserted::Held(_))));
            }
        }
        // entries whose genesis never comes
        let mut far = person(50);
        for _ in 0..(crate::log::MAX_PENDING + 10) {
            far.log
                .append(&far.device.signing, vec![IdentityOp::wrap(&[])])
                .unwrap();
        }
        for e in far.log.entries().skip(1).cloned().collect::<Vec<_>>() {
            let _ = p.log.attach(e);
        }
        assert_eq!(p.log.attached().count(), 0);
        assert!(!p.log.is_waiting());
        assert_eq!(p.log.state().keys, before.keys);
        assert!(p.log.take_attached().is_empty());
        // a guardian's endorsement, its genesis last, is kept with its past
        let phrase = RecoveryPhrase::from_entropy(&[42; 32]);
        let policy = p.log.current_policy().unwrap();
        let rec = p
            .log
            .recover_entry(
                &p.log.recovery_parents(),
                &phrase.root_signing_key(),
                &[],
                HybridKeyPair::generate().public_key(),
                policy.entry,
                phrase.recovery_key_pair().public_key(),
            )
            .unwrap();
        let decision = rec.id();
        p.log.insert(rec).unwrap();
        let mut entries = act(&mut gs[0], &p.log, &decision, false);
        entries.reverse();
        for e in entries {
            let _ = p.log.attach(e);
        }
        assert_eq!(p.log.attached().count(), 1);
        assert_eq!(p.log.take_attached().len(), gs[0].log.len());
        assert!(!p.log.is_waiting());
    }

    #[test]
    fn a_guardian_without_the_record_reveals_nothing() {
        let (mut p, _) = guarded();
        let phrase = RecoveryPhrase::from_entropy(&[42; 32]);
        let link = HybridKeyPair::generate();
        let policy = p.log.current_policy().unwrap();
        let rec = p
            .log
            .recover_entry(
                &p.log.recovery_parents(),
                &phrase.root_signing_key(),
                &[],
                link.public_key(),
                policy.entry,
                phrase.recovery_key_pair().public_key(),
            )
            .unwrap();
        let decision = rec.id();
        p.log.insert(rec).unwrap();
        // someone who is not a guardian claims a position
        let mut s = person(7);
        s.log
            .append(
                &s.phrase.root_signing_key(),
                vec![IdentityOp::confirm(decision, 1, [0; 32], None)],
            )
            .unwrap();
        for e in s.log.entries().cloned().collect::<Vec<_>>() {
            let _ = p.log.attach(e);
        }
        assert!(p.log.endorsed_by(&decision, &policy, &[]).is_empty());
    }
}
