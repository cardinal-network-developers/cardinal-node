//! The recovery words in place of an admin device
//! (`identity.md#recovery-phrase`). Entered on any of the person's
//! devices, they recreate the root key, which may add and remove devices
//! and admin devices. It signs the entries asked for and is dropped; it is
//! never stored.

use cardinal_crypto::{Error, MnemonicError, RecoveryPhrase, RootKey};
use cardinal_identity::Power;

use crate::daemon::Daemon;

/// An action this device lacks the power for, which the recovery words
/// can approve instead. The control socket replies `needs_words: true`,
/// and the command line asks for them and tries again.
#[derive(Debug)]
pub struct NeedsWords(pub String);

impl std::fmt::Display for NeedsWords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NeedsWords {}

/// The root key from typed recovery words, checked against this identity.
pub fn root_from_words(d: &Daemon, words: &str) -> anyhow::Result<RootKey> {
    let phrase = RecoveryPhrase::parse(words).map_err(|e| anyhow::anyhow!(plain(&e)))?;
    let root = phrase.root_signing_key();
    let core = d.core();
    let ident = core
        .identity
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone"))?;
    if let Some(why) = why_not_root(&ident.log, &root.fingerprint()) {
        anyhow::bail!(why);
    }
    Ok(root)
}

/// The fingerprint of a root that recovery words would act as now, for
/// this device's person: what a preview of an action that would ask for
/// the words is checked as, since it signs nothing and so needs none
/// (D310). Refused as words naming any root in effect would be.
pub fn root_in_effect(d: &Daemon) -> anyhow::Result<cardinal_identity::KeyId> {
    let core = d.core();
    let ident = core
        .identity
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone"))?;
    let roots: Vec<cardinal_identity::KeyId> = ident.log.state().roots.keys().copied().collect();
    let mut refused = None;
    for k in &roots {
        match why_not_root(&ident.log, k) {
            None => return Ok(*k),
            Some(why) => refused = refused.or(Some(why)),
        }
    }
    anyhow::bail!(refused.unwrap_or_else(|| "no recovery words act for you now".to_owned()))
}

/// Why the root `key`, from words the person typed, cannot act for the
/// identity of `log`, in words; `None` where it can.
///
/// A root that a replacement signed by it has since removed is told as
/// such (`identity.md#contested-identities`, "Answering a theft"): the
/// software holding the root finds it replaced by an entry it did not
/// write, and MUST tell the person. While the identity is contested a
/// root's entries wait, and only then: frozen, its own log goes on as the
/// person likes, though nothing in it past the cut counts for anyone else
/// (D146, amended 2026-12-09), which [`frozen_note`] tells them.
pub fn why_not_root(
    log: &cardinal_identity::IdentityLog,
    key: &cardinal_identity::KeyId,
) -> Option<String> {
    let st = log.state();
    if st.roots.contains_key(key) {
        if st.contested {
            // a contest no guardians can settle is frozen too, and says so
            let why = match st.frozen {
                true => crate::core::Untrusted::Frozen,
                false => crate::core::Untrusted::Contested,
            };
            return Some(why.said_of_own());
        }
        return None;
    }
    if let Some(e) = log.replacement_of(key) {
        return Some(format!(
            "these were your recovery words, but they have been replaced by new ones (entry \
             {}), signed with these. If you did not replace them, someone else has these \
             words",
            hex::encode(&e[..4])
        ));
    }
    Some(
        "these are not your recovery words: they are real recovery words, but not the ones \
         for your identity"
            .to_owned(),
    )
}

/// What the person is told before their words change their identity while
/// it is frozen: their own devices go by it, their contacts do not
/// (D146, amended 2026-12-09: ambiguity is how others treat an identity,
/// not a rule on its own log). `None` where it is not frozen.
pub fn frozen_note(st: &cardinal_identity::IdentityState) -> Option<String> {
    st.frozen.then(|| {
        "Two people replaced your recovery words and nobody can decide which is you: what \
         you change with them now counts on your own devices, and none of it for your \
         contacts."
            .to_owned()
    })
}

/// Why the device `name`, of power `target`, cannot be removed now, as
/// this device knows the identity; `None` where its removal may go ahead.
///
/// Only a root removes an admin, and while the identity is contested a
/// root's entries wait, so an admin device stays until the guardians'
/// recovery, which removes every key it does not keep and what each wrote
/// meanwhile (`identity.md#contested-identities`, D146 amended
/// 2026-12-09). A stolen admin device is a reason to ask them now. Frozen
/// and contested, no guardians can settle it, and nothing removes it.
/// Frozen alone, the root removes it as ever, for the person's own
/// devices.
pub fn admin_stays(d: &Daemon, target: Option<Power>, name: &str) -> Option<String> {
    let st = d.core().identity.as_ref()?.state();
    admin_stays_in(&st, target, name)
}

/// [`admin_stays`], of the identity as `st` gives it.
pub fn admin_stays_in(
    st: &cardinal_identity::IdentityState,
    target: Option<Power>,
    name: &str,
) -> Option<String> {
    if target < Some(Power::Admin) || !st.contested {
        return None;
    }
    if st.frozen {
        Some(format!(
            "{name} manages your other devices, and nothing can remove it now. {}",
            crate::core::Untrusted::Frozen.said_of_own()
        ))
    } else {
        Some(format!(
            "{name} manages your other devices, and while you are contested only your \
             guardians' recovery can remove it: such a device is removed only with your \
             recovery words, and what they sign waits. If {name} was stolen, ask your \
             guardians now to recover you, starting on a new device: the \
             recovery removes every device it does not keep, and what each wrote meanwhile"
        ))
    }
}

/// What is wrong with typed words, in plain words.
fn plain(e: &Error) -> String {
    match e {
        Error::Mnemonic(MnemonicError::WordCount { expected, found }) => {
            format!("that is {found} words; there are {expected}")
        }
        Error::Mnemonic(MnemonicError::UnknownWord { position }) => format!(
            "word {} is not a recovery word; check its spelling",
            position + 1
        ),
        Error::Mnemonic(MnemonicError::Checksum) => {
            "the words do not fit together: one is wrong or out of place".to_owned()
        }
        e => e.to_string(),
    }
}

/// The key to sign an action with: none (this device's own) when its
/// power is `enough`; else the root key from `words`; else [`NeedsWords`]
/// with `why`.
pub fn signer(
    d: &Daemon,
    words: Option<&str>,
    enough: impl FnOnce(Option<Power>) -> bool,
    why: impl FnOnce() -> String,
) -> anyhow::Result<Option<RootKey>> {
    let mine = d
        .core()
        .identity
        .as_ref()
        .and_then(|i| i.state().power(&d.keys.key()));
    if enough(mine) {
        return Ok(None);
    }
    match words {
        Some(w) => root_from_words(d, w).map(Some),
        None => {
            // frozen, the person is told before they give the words
            let st = d.core().identity.as_ref().map(|i| i.state());
            let why = match st.as_deref().and_then(frozen_note) {
                Some(note) => format!("{}. {note}", why().trim_end_matches('.')),
                None => why(),
            };
            Err(NeedsWords(why).into())
        }
    }
}

/// A test switch, in debug builds only (DEVIATIONS.md): with
/// `CARDINAL2_TEST_CONTEST` set to `contested` or `frozen`, a
/// `recovery-check` with this person's words, while one root is in effect,
/// writes what a thief with the words and the person's answer would: two
/// replacements of that root, apart (`identity.md#contested-identities`,
/// "Answering a theft"), so that a test drives a real service to a contest
/// or a freeze through the ordinary requests. With guardians named the
/// person is then contested, and without, frozen: `contested` first names
/// two stand-in guardians nobody holds where none are named, and `frozen`
/// refuses where some are. What is written goes to the person's devices
/// and contacts like any change to their log. Unset, it does nothing.
#[cfg(debug_assertions)]
pub fn test_contest(d: &std::sync::Arc<Daemon>, root: &RootKey) -> anyhow::Result<()> {
    let Ok(how) = std::env::var("CARDINAL2_TEST_CONTEST") else {
        return Ok(());
    };
    contest(d, root, &how)
}

/// [`test_contest`], `how` it says.
#[cfg(debug_assertions)]
pub(crate) fn contest(d: &std::sync::Arc<Daemon>, root: &RootKey, how: &str) -> anyhow::Result<()> {
    let written = {
        let mut core = d.core();
        let mut written = Vec::new();
        let ident = core
            .identity
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone"))?;
        let guarded = ident.log.current_policy().is_some_and(|p| p.guarded());
        match (how, guarded) {
            ("contested", true) | ("frozen", false) => {}
            ("contested", false) => {
                let named: Vec<([u8; 32], cardinal_crypto::HybridPublicKey)> = (0..2)
                    .map(|_| {
                        let k = cardinal_crypto::HybridKeyPair::generate();
                        (cardinal_crypto::random_bytes(), k.public_key().clone())
                    })
                    .collect();
                let enc = ident
                    .enc
                    .first()
                    .map(|k| cardinal_crypto::HybridKeyPair::from_secret_bytes(&k.secret_bytes()));
                let e = ident
                    .log
                    .set_guardians(root, &named, 2, 0, true, enc.as_ref())?;
                ident.record_own(&e)?;
                written.push(e.encode());
                core.identity_updated();
            }
            ("frozen", true) => anyhow::bail!(
                "CARDINAL2_TEST_CONTEST=frozen: this person has guardians, who would settle \
                 it; a freeze is made where none are named"
            ),
            (other, _) => {
                anyhow::bail!("CARDINAL2_TEST_CONTEST is contested or frozen, not {other:?}")
            }
        }
        let thief = RecoveryPhrase::generate();
        written.extend(core.replace_root(root, &thief, None)?);
        let hostile = core
            .identity
            .as_ref()
            .and_then(|i| i.log.replacement_of(&root.fingerprint()))
            .ok_or_else(|| anyhow::anyhow!("the thief's replacement is not in the log"))?;
        let mine = RecoveryPhrase::generate();
        written.extend(core.replace_root(root, &mine, Some(&hostile))?);
        written
    };
    tracing::warn!("CARDINAL2_TEST_CONTEST: two replacements of the root written, apart");
    d.identity_changed();
    d.push_identity(written);
    d.bump();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardinal_identity::DeviceKeys;

    /// D146, amended 2026-12-09 (`identity.md#contested-identities`,
    /// "Its entries from the cut on are held"): ambiguity is how others
    /// treat an identity, not a rule on its own log. Frozen and not
    /// contested, its root in effect acts as ever: its words are taken,
    /// an admin device may be removed with them, and what they sign is
    /// valid in the person's own log and past the cut, so it counts for
    /// nobody else. The person is told so before giving them. Contested,
    /// a root's entries wait, and its words are still refused.
    #[test]
    fn a_frozen_identitys_words_still_act_on_its_own_log() {
        let mut f = cardinal_identity::testutil::frozen_by_a_late_decision();
        let root = f.words.root_signing_key();
        let st = f.log.state();
        assert!(st.frozen && !st.contested);
        assert_eq!(why_not_root(&f.log, &root.fingerprint()), None);
        assert_eq!(admin_stays_in(&st, Some(Power::Admin), "Laptop"), None);
        let note = frozen_note(&st).unwrap();
        assert!(note.contains("none of it for your contacts"), "{note}");
        // what the root signs counts in its own log, past the cut
        let admin = DeviceKeys::generate();
        let id = f.log.id();
        let added = f
            .log
            .add_key(&root, &admin.request(&id, Power::Admin).unwrap(), None)
            .unwrap();
        let st = f.log.state();
        assert!(st.is_valid(&added.id()) && st.is_past_cut(&added.id()));
        assert_eq!(st.power(&admin.key()), Some(Power::Admin));
        // and removes an admin device
        let gone = f
            .log
            .append(
                &root,
                vec![cardinal_identity::IdentityOp::remove_key(admin.key())],
            )
            .unwrap();
        let st = f.log.state();
        assert!(st.is_valid(&gone.id()) && st.power(&admin.key()).is_none());
        assert!(st.is_past_cut(&f.decision));
    }

    /// Contested, a root's entries wait (D146): the words are refused, an
    /// admin device stays, and where no guardians can settle the contest,
    /// it is frozen too and says so.
    #[test]
    fn a_contested_identitys_words_wait() {
        use cardinal_crypto::{HybridKeyPair, RecoveryPhrase};
        let device = DeviceKeys::generate();
        let cardinal_identity::Created { mut log, .. } =
            cardinal_identity::IdentityLog::create_with(
                RecoveryPhrase::from_entropy(&[70; 32]),
                &device,
                HybridKeyPair::generate(),
            )
            .unwrap();
        let root = RecoveryPhrase::from_entropy(&[70; 32]).root_signing_key();
        let theirs = log
            .replace_root(&root, &RecoveryPhrase::from_entropy(&[71; 32]), None)
            .unwrap();
        let mine = RecoveryPhrase::from_entropy(&[72; 32]);
        log.replace_root(&root, &mine, Some(&theirs.id())).unwrap();
        let st = log.state();
        assert!(st.contested && st.frozen, "no guardians to settle it");
        let why = why_not_root(&log, &mine.root_signing_key().fingerprint()).unwrap();
        assert!(
            why.starts_with("Your contacts can no longer trust what comes from you"),
            "{why}"
        );

        let why = admin_stays_in(&st, Some(Power::Admin), "Laptop").unwrap();
        assert!(why.contains("nothing can remove it now"), "{why}");
        assert_eq!(admin_stays_in(&st, Some(Power::Device), "Phone"), None);
    }
}
