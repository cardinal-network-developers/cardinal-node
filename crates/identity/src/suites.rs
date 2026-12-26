//! Space suites by name (D136, `evolution.md#declaring-what-you-speak`,
//! `identity.md#space-keys`).
//!
//! A space's genesis names its space suite in its protocol record, field
//! 3, by the hash of the suite's document; until the freeze, by its draft
//! name, `BLAKE3("cardinal draft space suite: " || short name)`. This
//! software reads space suites 1 (`suites/space-1.md`) and 2
//! (`suites/space-2.md`) and no other: a space of another suite is held
//! unjudged, as one of a base it does not know is.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use cardinal_crypto::space2::SpaceKey;
use cardinal_crypto::SigningKey;

/// Space suite 1's name until the freeze, `BLAKE3("cardinal draft space
/// suite: 1")`, written in every genesis this software makes, as the zero
/// base is (`suites/space-1.md`).
pub fn space_suite_1() -> [u8; 32] {
    static NAME: OnceLock<[u8; 32]> = OnceLock::new();
    *NAME.get_or_init(|| *blake3::hash(b"cardinal draft space suite: 1").as_bytes())
}

/// Space suite 2's name until it is published, `BLAKE3("cardinal draft
/// space suite: 2")` (`suites/space-2.md`).
pub fn space_suite_2() -> [u8; 32] {
    static NAME: OnceLock<[u8; 32]> = OnceLock::new();
    *NAME.get_or_init(|| *blake3::hash(b"cardinal draft space suite: 2").as_bytes())
}

/// Whether this software reads space suite 2. On, unless a test makes
/// this process stand for software without it
/// ([`set_reads_space_suite_2`]).
static READS_2: AtomicBool = AtomicBool::new(true);

/// Makes this process read space suite 2 or not: for tests that stand for
/// software without the suite (the service reads a switch from its
/// environment as it starts). Affects the whole process.
pub fn set_reads_space_suite_2(on: bool) {
    READS_2.store(on, Ordering::Relaxed);
}

/// Whether this process reads space suite 2.
pub fn reads_space_suite_2() -> bool {
    READS_2.load(Ordering::Relaxed)
}

/// Whether this software reads the space suite named `suite`: space
/// suites 1 and 2, and no other.
pub fn reads_space_suite(suite: &[u8; 32]) -> bool {
    *suite == space_suite_1() || (*suite == space_suite_2() && reads_space_suite_2())
}

/// The space suites this software implements that sign with a space key,
/// each listed for every device or admin key it acts as (D187).
pub fn space_suites() -> Vec<[u8; 32]> {
    let mut v = vec![space_suite_1()];
    if reads_space_suite_2() {
        v.push(space_suite_2());
    }
    v
}

/// The number of a space suite's document in core `suites/`, as the
/// interface names a suite (`interface.md#space-suites`, D206): 1 or 2, of
/// the suites this software knows by name.
pub fn space_suite_number(suite: &[u8; 32]) -> Option<u64> {
    if *suite == space_suite_1() {
        Some(1)
    } else if *suite == space_suite_2() {
        Some(2)
    } else {
        None
    }
}

/// The space suite whose document in core `suites/` has the number `n`,
/// where this software reads it (D206).
pub fn space_suite_numbered(n: u64) -> Option<[u8; 32]> {
    let suite = match n {
        1 => space_suite_1(),
        2 => space_suite_2(),
        _ => return None,
    };
    reads_space_suite(&suite).then_some(suite)
}

/// Whether the document of space suite `new` lists `old` among the suites
/// it replaces, so that a successor of a space of suite `old` in suite
/// `new`, written by its owner, is a suite move (D190,
/// `spaces.md#moving-to-a-stronger-suite`). Space suite 2 replaces space
/// suite 1 (`suites/space-2.md#what-it-replaces`); space suite 1 replaces
/// none.
pub fn space_suite_replaces(new: &[u8; 32], old: &[u8; 32]) -> bool {
    *new == space_suite_2() && *old == space_suite_1()
}

/// How a space key of `suite` is named, in a signature record's field 1
/// and in `keep` field 1: space suite 1 by its 32 bytes, space suite 2 by
/// `BLAKE3` of its 1,312 bytes (`suites/space-2.md#how-a-key-is-named`).
/// Of a suite this software does not read, by its bytes.
pub fn space_key_name(suite: &[u8; 32], public: &[u8]) -> Vec<u8> {
    if *suite == space_suite_2() {
        cardinal_crypto::space2::fingerprint(public).to_vec()
    } else {
        public.to_vec()
    }
}

/// The space key of space suite 2 this implementation gives a device whose
/// space key of suite 1 is `space1`: an ML-DSA-44 key whose seed `ξ` is
/// derived from `space1`'s Ed25519 seed, so that whatever holds the one
/// holds the other and nothing new is stored. The suite says only that
/// each device has one (`suites/space-2.md#how-a-key-is-named`). Whoever
/// breaks Ed25519 learns the scalar the seed hashes to, not the seed, so
/// this key does not fall with suite 1. Kept, once made, for the process.
pub fn space_2_key_of(space1: &SigningKey) -> Arc<SpaceKey> {
    static KEYS: OnceLock<Mutex<HashMap<[u8; 32], Arc<SpaceKey>>>> = OnceLock::new();
    let keys = KEYS.get_or_init(Default::default);
    let mut keys = keys.lock().unwrap_or_else(|e| e.into_inner());
    keys.entry(space1.public_key())
        .or_insert_with(|| {
            let xi = cardinal_crypto::Zeroizing::new(blake3::derive_key(
                "cardinal reference service 2026-12-14 space suite 2 key from the suite 1 seed",
                &space1.seed()[..],
            ));
            Arc::new(SpaceKey::from_seed(&xi))
        })
        .clone()
}

/// Whether the suite `suite` refuses `public` as a space key of its own
/// (`identity.md#space-keys`): then the op lists no key, and its entry
/// stays valid. Space suite 1 refuses a key of another length than 32
/// bytes, and one of small order (`suites/space-1.md#add_space_key`);
/// space suite 2 one of another length than 1,312 bytes, and a weak key
/// (`suites/space-2.md#add_space_key`); of a suite this software does not
/// read, nothing can be checked, so nothing is refused here.
pub fn refuses_space_key(suite: &[u8; 32], public: &[u8]) -> bool {
    if *suite == space_suite_2() && reads_space_suite_2() {
        return cardinal_crypto::space2::refuses(public);
    }
    if *suite != space_suite_1() {
        return false;
    }
    match <[u8; 32]>::try_from(public) {
        Ok(k) => cardinal_crypto::sign::is_small_order(&k),
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_suite_1_by_its_draft_name() {
        assert_eq!(
            space_suite_1(),
            *blake3::hash(b"cardinal draft space suite: 1").as_bytes()
        );
        assert!(reads_space_suite(&space_suite_1()));
        assert!(!reads_space_suite(&[0; 32]));
        assert!(reads_space_suite(
            blake3::hash(b"cardinal draft space suite: 2").as_bytes()
        ));
        assert!(!reads_space_suite(
            blake3::hash(b"cardinal draft space suite: 3").as_bytes()
        ));
    }

    /// `suites/space-2.md#what-it-replaces`: suite 2 replaces suite 1, and
    /// nothing moves back.
    #[test]
    fn suite_2_replaces_suite_1_and_not_the_other_way() {
        let (one, two) = (space_suite_1(), space_suite_2());
        assert!(space_suite_replaces(&two, &one));
        assert!(!space_suite_replaces(&one, &two));
        assert!(!space_suite_replaces(&one, &one));
        assert!(!space_suite_replaces(&two, &two));
    }

    /// `suites/space-2.md#add_space_key`, `#how-a-key-is-named`.
    #[test]
    fn a_suite_2_key_is_refused_unless_whole_and_strong_and_named_by_its_hash() {
        let two = space_suite_2();
        let k = space_2_key_of(&SigningKey::from_seed(&[3; 32]));
        assert!(!refuses_space_key(&two, k.public_key()));
        assert!(refuses_space_key(&two, &[1; 32]));
        assert!(refuses_space_key(&two, &vec![0; 1312]));
        assert_eq!(
            space_key_name(&two, k.public_key()),
            blake3::hash(k.public_key()).as_bytes().to_vec()
        );
        assert_eq!(space_key_name(&space_suite_1(), &[7; 32]), vec![7; 32]);
        // the same suite 1 key always gives the same suite 2 key
        let again = space_2_key_of(&SigningKey::from_seed(&[3; 32]));
        assert_eq!(k.public_key(), again.public_key());
        let other = space_2_key_of(&SigningKey::from_seed(&[4; 32]));
        assert_ne!(k.public_key(), other.public_key());
    }
}
