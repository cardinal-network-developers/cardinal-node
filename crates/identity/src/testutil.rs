//! Locating the specification checkout, for tests.

use std::path::PathBuf;

/// The path of `rel` inside the specification repository (`core`), if it
/// can be found: `$CARDINAL2_CORE`, or a `core` directory next to any
/// ancestor of this crate.
pub fn core_path(rel: &str) -> Option<PathBuf> {
    if let Ok(c) = std::env::var("CARDINAL2_CORE") {
        let p = PathBuf::from(c).join(rel);
        return p.exists().then_some(p);
    }
    let mut dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        let p = dir.join("core").join(rel);
        if p.exists() {
            return Some(p);
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// Says why a test cannot run here, before it returns: a skip, said; or,
/// in the release tier (`CARDINAL2_TEST_STRICT=1`, set by
/// `scripts/test-tier release`), a failure, since a release run must run
/// every test it counts.
pub fn skipping(why: &str) {
    let strict = std::env::var_os("CARDINAL2_TEST_STRICT").is_some_and(|v| v == "1");
    assert!(!strict, "cannot run in the release tier: {why}");
    eprintln!("skipping: {why}");
}

/// A frozen identity that is not contested, from real entries: its
/// guardians decided both ways (`identity.md#frozen-identities`, F1), as
/// when the old guardians approve a change of guardians and then confirm a
/// recovery under the policy that change replaced. Neither decision is
/// applied, so the person's own root is the one root in effect, and
/// nothing waits on a contest (D146, amended 2026-12-09).
pub struct FrozenLate {
    /// The person's log, with the guardians' logs attached.
    pub log: crate::IdentityLog,
    /// The person's own words: the one root in effect.
    pub words: cardinal_crypto::RecoveryPhrase,
    /// The recovery's decision, in effect, not applied, and past the cut.
    pub decision: crate::EntryId,
}

/// [`FrozenLate`].
pub fn frozen_by_a_late_decision() -> FrozenLate {
    use crate::{Created, DeviceKeys, EntryId, IdentityLog, IdentityOp};
    use cardinal_crypto::{HybridKeyPair, HybridPublicKey, RecoveryPhrase};
    struct Someone {
        log: IdentityLog,
        enc: HybridKeyPair,
        phrase: RecoveryPhrase,
    }
    let someone = |n: u8| {
        let device = DeviceKeys::generate();
        let Created {
            log, encryption, ..
        } = IdentityLog::create_with(
            RecoveryPhrase::from_entropy(&[n; 32]),
            &device,
            HybridKeyPair::generate(),
        )
        .expect("a log");
        Someone {
            log,
            enc: encryption,
            phrase: RecoveryPhrase::from_entropy(&[n; 32]),
        }
    };
    let phrase = RecoveryPhrase::from_entropy(&[1; 32]);
    let device = DeviceKeys::generate();
    let Created {
        mut log,
        encryption,
        ..
    } = IdentityLog::create_with(
        RecoveryPhrase::from_entropy(&[1; 32]),
        &device,
        HybridKeyPair::generate(),
    )
    .expect("a log");
    let root = phrase.root_signing_key();
    let named = |gs: &[Someone]| -> Vec<(EntryId, HybridPublicKey)> {
        gs.iter()
            .map(|g| (g.log.id(), g.enc.public_key().clone()))
            .collect()
    };
    let mut gs: Vec<Someone> = (2..5).map(someone).collect();
    let enc = HybridKeyPair::from_secret_bytes(&encryption.secret_bytes());
    log.set_guardians(&root, &named(&gs), 2, 60, true, Some(&enc))
        .expect("first guardians");
    let old = log.current_policy().expect("a policy");
    // the old guardians approve a change of guardians
    let hs: Vec<Someone> = (5..8).map(someone).collect();
    let change = log
        .set_guardians(&root, &named(&hs), 2, 60, true, Some(&enc))
        .expect("a change")
        .id();
    for g in gs.iter_mut().take(2) {
        let rec = log
            .guardian_record(&old, &g.log.id(), std::slice::from_ref(&g.enc))
            .expect("a record");
        let op = IdentityOp::confirm(change, rec.position, rec.salt, None);
        g.log
            .append(&g.phrase.root_signing_key(), vec![op])
            .expect("confirm");
        for e in g.log.entries().cloned().collect::<Vec<_>>() {
            let _ = log.attach(e);
        }
    }
    // then confirm a recovery under the policy it replaced
    let theirs = RecoveryPhrase::from_entropy(&[44; 32]);
    let link = HybridKeyPair::generate();
    let late = log
        .recover_entry(
            &[change],
            &theirs.root_signing_key(),
            &[],
            link.public_key(),
            old.entry,
            theirs.recovery_key_pair().public_key(),
        )
        .expect("a recovery");
    let decision = late.id();
    log.insert(late).expect("inserted");
    let r = log.recovery(&decision).expect("the recovery");
    for g in gs.iter_mut().take(2) {
        let rec = log
            .guardian_record(&old, &g.log.id(), std::slice::from_ref(&g.enc))
            .expect("a record");
        let share = log
            .seal_share(&r, rec.share.as_ref().expect("a share"))
            .expect("sealed");
        let op = IdentityOp::confirm(decision, rec.position, rec.salt, Some(&share));
        g.log
            .append(&g.phrase.root_signing_key(), vec![op])
            .expect("confirm");
        for e in g.log.entries().cloned().collect::<Vec<_>>() {
            let _ = log.attach(e);
        }
    }
    let st = log.state();
    assert!(st.frozen && !st.contested, "frozen, not contested");
    assert!(st.in_effect.contains(&decision));
    assert!(
        st.roots.contains_key(&root.fingerprint()),
        "the person's root"
    );
    FrozenLate {
        log,
        words: RecoveryPhrase::from_entropy(&[1; 32]),
        decision,
    }
}
