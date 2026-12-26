//! A contest starts a new epoch at once (`spaces.md#a-contest`, D138).
//!
//! When this device learns that a member of a space it shares is
//! contested, and by its record the current epoch may still wrap them, it
//! starts a new epoch that leaves them out, without waiting for its next
//! write. Where another device started the current epoch, that device is
//! asked first for the contested members' identity logs: it may have seen
//! the contest end, and then nothing is rotated out. It is asked over a
//! session already open, or else reached as any device of theirs is: at
//! the addresses known for it and its hosts, then, for a trusted contact,
//! through the hosts their reach node names. One not reached within
//! [`REACH_WITHIN`] is not waited for.

use std::sync::Arc;
use std::time::Duration;

use cardinal_space::account;
use cardinal_sync::identity_log_label;

use crate::core::short;
use crate::daemon::Daemon;
use crate::net;

/// How long the device that started an epoch is given to answer.
const ASK_WITHIN: Duration = Duration::from_secs(20);
/// How long reaching it may take, where no session with it is open.
const REACH_WITHIN: Duration = Duration::from_secs(20);

/// After an identity log changed: every space where a contest calls for a
/// new epoch gets one, its writer asked first where it is another device.
pub fn settle(d: &Arc<Daemon>) {
    let due = d.core().contests();
    if due.is_empty() {
        return;
    }
    let d = d.clone();
    tokio::spawn(async move {
        for (space, contest) in due {
            if let Some((device, author)) = contest.ask {
                ask(&d, &device, &author, &contest.who).await;
                d.core().asked_of_contest(&space);
            }
            let rotated = d.core().rotate_if_due(&space);
            match rotated {
                Ok(Some(entry)) => d.push(&space, vec![entry]),
                Ok(None) => {}
                Err(e) => tracing::warn!("no new keys yet for {}: {e:#}", short(&space)),
            }
        }
    });
}

/// Reconciles the logs of `who` with `device`, of `author`, over a session
/// open with it, or one opened now.
async fn ask(d: &Arc<Daemon>, device: &[u8; 32], author: &[u8; 32], who: &[[u8; 32]]) {
    let link = {
        let core = d.core();
        let own = core.identity.as_ref().filter(|i| i.id() == *author);
        let state = match own {
            Some(i) => Some(i.state()),
            None => core.others.get(author).map(|o| o.log.state()),
        };
        state.and_then(|st| st.keys.get(device)?.link_key.clone())
    };
    let Some(link) = link else {
        tracing::debug!(
            "a contest: {} started the epoch, and has no link key",
            short(device)
        );
        return;
    };
    let x = *link.x25519();
    let mut s = d.session(&x);
    if s.is_none() {
        let reaching = reach(d, device, author, link);
        if tokio::time::timeout(REACH_WITHIN, reaching).await.is_err() {
            tracing::debug!("a contest: reaching {} took too long", short(device));
        }
        s = in_place(d, &x).await;
    }
    let Some(mut s) = s else {
        tracing::debug!(
            "a contest: {} started the epoch and is not reached now",
            short(device)
        );
        return;
    };
    for w in who {
        let asked = async {
            loop {
                let r = net::reconcile(d, &s, identity_log_label(w)).await;
                // Both dialled at once, and a newer session took the place
                // of this one: the device is reached, and asked over that.
                let replaced = s.close_reason().is_some_and(|r| r.is_replaced());
                if r.is_ok() || !replaced {
                    return r;
                }
                match in_place(d, &x).await {
                    Some(newer) => s = newer,
                    None => return r,
                }
            }
        };
        match tokio::time::timeout(ASK_WITHIN, asked).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::debug!("asking {} of {}: {e:#}", short(device), short(w)),
            Err(_) => tracing::debug!("asking {} of {}: no answer", short(device), short(w)),
        }
    }
}

/// The session open with the device of link key `x`; where one has just
/// taken the place of another, it may be a moment before it is there.
pub(crate) async fn in_place(d: &Daemon, x: &[u8; 32]) -> Option<cardinal_link::Session> {
    for _ in 0..20 {
        if let Some(s) = d.session(x) {
            return Some(s);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    d.session(x)
}

/// Tries to open a session with `device`, of `author`, as any device of
/// theirs is reached: one of this person's own, or of a trusted contact's
/// (connections follow trust, D50). The devices of anyone else are not
/// dialled.
async fn reach(
    d: &Arc<Daemon>,
    device: &[u8; 32],
    author: &[u8; 32],
    link: cardinal_crypto::HybridPublicKey,
) {
    let (own, contact) = {
        let core = d.core();
        let own = core.identity.as_ref().is_some_and(|i| i.id() == *author);
        let contacts = core.contacts();
        let contact = account::connects(&contacts, author)
            .then(|| {
                contacts
                    .iter()
                    .find(|c| c.identity == *author)
                    .map(|c| c.space)
            })
            .flatten();
        (own, contact)
    };
    if !own && contact.is_none() {
        tracing::debug!(
            "a contest: {} started the epoch, and is not a device this one dials",
            short(device)
        );
        return;
    }
    // where it was seen, and what its hosts give
    if d.try_device(*device, link.clone()).await || d.session(link.x25519()).is_some() {
        return;
    }
    // and then through their hosts
    if let Some(space) = contact {
        crate::rendezvous::reach_now(d, *author, space).await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use cardinal_crypto::{HybridKeyPair, HybridPublicKey, RecoveryPhrase, RootKey};
    use cardinal_identity::{IdentityEntry, IdentityLog, IdentityOp};
    use cardinal_space::account::Regard;
    use cardinal_space::SpaceId;

    use super::*;
    use crate::core::{Core, Untrusted};
    use crate::net::Access;

    async fn a_daemon(dir: &std::path::Path) -> Arc<Daemon> {
        let (paths, config) = crate::testing::set_up(dir);
        let x = Daemon::start(paths, config).await.unwrap();
        // dialling nobody on a timer: only the contest dials
        x.conditions.tell(crate::conditions::Told {
            plugged_in: false,
            metered: false,
        });
        tokio::spawn(x.clone().run());
        x
    }

    fn id_of(d: &Daemon) -> [u8; 32] {
        d.core().identity.as_ref().unwrap().id()
    }

    /// Waits up to `secs` seconds for `what`.
    async fn until(secs: u64, what: impl Fn() -> bool) -> bool {
        for _ in 0..secs * 10 {
            if what() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        what()
    }

    /// Someone with no service running: what their devices write is
    /// carried by hand.
    struct Someone {
        _dir: tempfile::TempDir,
        core: Core,
        root: RootKey,
    }

    impl Someone {
        fn new() -> Someone {
            let dir = tempfile::tempdir().unwrap();
            let paths = crate::paths::Paths::at(dir.path());
            let p = crate::setup::prepare(&paths).unwrap();
            let root = p.phrase().root_signing_key();
            crate::setup::install(&paths, p, &crate::config::Config::default(), "Me").unwrap();
            let keys = crate::keys::Keys::load_or_create(&paths.device_key()).unwrap();
            let core = Core::load(&paths, Arc::new(keys)).unwrap();
            Someone {
                _dir: dir,
                core,
                root,
            }
        }

        fn id(&self) -> [u8; 32] {
            self.core.identity.as_ref().unwrap().id()
        }

        fn log(&self) -> Vec<Vec<u8>> {
            self.core.identity.as_ref().unwrap().all_entries()
        }

        fn enc(&self) -> HybridPublicKey {
            let ident = self.core.identity.as_ref().unwrap();
            ident.enc.first().unwrap().public_key().clone()
        }

        /// This person names `guardian` theirs, alone.
        fn names_guardian(&mut self, guardian: &Someone) {
            let named = [(guardian.id(), guardian.enc())];
            let ident = self.core.identity.as_mut().unwrap();
            let enc = ident
                .enc
                .first()
                .map(|k| HybridKeyPair::from_secret_bytes(&k.secret_bytes()));
            let e = ident
                .log
                .set_guardians(&self.root, &named, 1, 0, true, enc.as_ref())
                .unwrap();
            ident.record_own(&e).unwrap();
            self.core.identity_updated();
        }

        /// A thief with this person's words replaces the root, and the
        /// person answers apart from it: contested. Returns the log.
        fn is_contested(&mut self) -> Vec<Vec<u8>> {
            let root = self.root.clone();
            let theirs = RecoveryPhrase::from_entropy(&[52; 32]);
            self.core.replace_root(&root, &theirs, None).unwrap();
            let ident = self.core.identity.as_ref().unwrap();
            let hostile = ident.log.replacement_of(&root.fingerprint()).unwrap();
            let mine = RecoveryPhrase::from_entropy(&[53; 32]);
            self.core
                .replace_root(&root, &mine, Some(&hostile))
                .unwrap();
            assert_eq!(self.core.untrusted(&self.id()), Some(Untrusted::Contested));
            self.log()
        }

        /// The guardian recovers the identity, keeping this device, which
        /// then takes a fresh encryption key: the contest ends. Returns
        /// what another's copy of the log takes.
        fn is_recovered(&mut self, guardian: &mut Someone) -> Vec<Vec<u8>> {
            let me = self.core.keys.device.key();
            let link = self.core.keys.device.link.public_key().clone();
            let (policy, rec) = {
                let log = &self.core.identity.as_ref().unwrap().log;
                let policy = log.current_policy().unwrap();
                let phrase = RecoveryPhrase::from_entropy(&[54; 32]);
                let rec = log
                    .recover_entry(
                        &log.recovery_parents(),
                        &phrase.root_signing_key(),
                        &[me],
                        &link,
                        policy.entry,
                        phrase.recovery_key_pair().public_key(),
                    )
                    .unwrap();
                (policy, rec)
            };
            let r = {
                let log = &self.core.identity.as_ref().unwrap().log;
                let enc = &guardian.core.identity.as_ref().unwrap().enc;
                log.guardian_record(&policy, &guardian.id(), enc).unwrap()
            };
            let op = IdentityOp::confirm(rec.id(), r.position, r.salt, None);
            let gi = guardian.core.identity.as_mut().unwrap();
            let e = gi.log.append(&guardian.root, vec![op]).unwrap();
            gi.record_own(&e).unwrap();
            guardian.core.identity_updated();
            let mut all = vec![rec.encode()];
            all.extend(guardian.log());
            self.core.ingest_identity(&all, None).unwrap();
            let st = self.core.identity.as_ref().unwrap().state();
            assert!(!st.contested, "recovered");
            // the fresh key, written on a copy of the log
            let mine = self.log();
            let genesis = IdentityEntry::decode(&mine[0]).unwrap();
            let mut copy = IdentityLog::from_genesis(genesis).unwrap();
            for b in mine[1..].iter().chain(&all) {
                let _ = copy.insert_any(IdentityEntry::decode(b).unwrap());
            }
            let ident = self.core.identity.as_ref().unwrap();
            let fresh = copy
                .set_encryption_key(
                    &self.core.keys.device.signing,
                    &HybridKeyPair::generate(),
                    &ident.enc,
                )
                .unwrap()
                .encode();
            all.push(fresh.clone());
            self.core.ingest_identity(&[fresh], None).unwrap();
            let mut out = self.log();
            out.extend(all);
            out
        }
    }

    /// Ana and Bo, contacts with services running; Cy, whose guardian is
    /// Dee, carried by hand. Ana makes a group of the three, so its epoch
    /// is hers, and Bo takes it. Then the session between Ana's device and
    /// Bo's closes, and neither knows where to dial the other.
    struct Garden {
        _dirs: [tempfile::TempDir; 2],
        ana: Arc<Daemon>,
        bo: Arc<Daemon>,
        cy: Someone,
        dee: Someone,
        g: SpaceId,
    }

    impl Garden {
        async fn new() -> Garden {
            let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
            let ana = a_daemon(dirs[0].path()).await;
            let bo = a_daemon(dirs[1].path()).await;
            let ana_id = id_of(&ana);
            let met = account::Met {
                how: account::MET_THEIR_INVITATION,
                ..Default::default()
            };
            let code = crate::contacts::invite(&ana, None, Some("Ana"), Regard::default(), None)
                .unwrap()
                .code;
            crate::contacts::accept(&bo, &code, None, Regard::default(), met, true)
                .await
                .unwrap();
            let bo_id = id_of(&bo);
            let listed = || ana.core().contacts().iter().any(|c| c.identity == bo_id);
            assert!(until(30, listed).await, "contacts");
            let (mut cy, dee) = (Someone::new(), Someone::new());
            cy.names_guardian(&dee);
            for x in [&ana, &bo] {
                x.core().ingest_other(dee.id(), &dee.log()).unwrap();
                x.core().ingest_other(cy.id(), &cy.log()).unwrap();
                let log = x.core().identity.as_ref().unwrap().all_entries();
                cy.core.ingest_other(id_of(x), &log).unwrap();
            }
            let members = [(bo_id, "Bo".to_owned()), (cy.id(), "Cy".to_owned())];
            let g = ana
                .core()
                .create_group("Garden club", "Ana", &members)
                .unwrap();
            let all = sealed(&ana, &g);
            bo.core().ingest_space(g, &all).unwrap();
            cy.core.ingest_space(g, &all).unwrap();
            // Bo's word there accepts it: his device may start epochs
            let hi = {
                let core = bo.core();
                let sp = core.spaces[&g].space.as_ref().unwrap();
                let c = cardinal_space::relationship::conversation(sp).unwrap();
                cardinal_space::relationship::create_message(c, "hi")
            };
            bo.core().write_entry(&g, vec![hi]).unwrap();
            let (_, by) = bo.core().spaces[&g]
                .space
                .as_ref()
                .unwrap()
                .epoch_started_by()
                .unwrap();
            assert_eq!(by, ana_id, "the epoch is Ana's");
            let link = *ana.keys.device.link.public_key().x25519();
            bo.session(&link).unwrap().close("the test");
            let back = *bo.keys.device.link.public_key().x25519();
            let closed = || bo.session(&link).is_none() && ana.session(&back).is_none();
            assert!(until(30, closed).await, "the session closes");
            Garden {
                _dirs: dirs,
                ana,
                bo,
                cy,
                dee,
                g,
            }
        }

        fn ana_link(&self) -> [u8; 32] {
            *self.ana.keys.device.link.public_key().x25519()
        }

        /// The current epoch of the group on Bo's device, and who began it.
        fn bos_epoch(&self) -> (Option<cardinal_space::EpochId>, [u8; 32]) {
            let core = self.bo.core();
            let sp = core.spaces[&self.g].space.as_ref().unwrap();
            (sp.current_epoch(), sp.epoch_started_by().unwrap().1)
        }

        /// Cy's device takes what Bo's holds of the group: the epoch it then
        /// has.
        fn cy_takes_what_bo_has(&mut self) -> Option<cardinal_space::EpochId> {
            for x in [&self.ana, &self.bo] {
                let log = x.core().identity.as_ref().unwrap().all_entries();
                self.cy.core.ingest_other(id_of(x), &log).unwrap();
            }
            let all = sealed(&self.bo, &self.g);
            self.cy.core.ingest_space(self.g, &all).unwrap();
            let sp = self.cy.core.spaces[&self.g].space.as_ref().unwrap();
            sp.current_epoch()
        }

        /// Bo's device learns, by hand, that Cy is contested.
        fn bo_learns_the_contest(&self, contested: Vec<Vec<u8>>) {
            let label = identity_log_label(&self.cy.id());
            self.bo
                .ingest(label, contested, Access::Other(self.cy.id()))
                .unwrap();
        }

        fn stop(self) {
            for x in [&self.ana, &self.bo] {
                let _ = x.stopping.send(true);
            }
        }
    }

    /// `d`'s person writes a message in the group.
    fn says(d: &Daemon, g: &SpaceId, text: &str) {
        let op = {
            let core = d.core();
            let sp = core.spaces[g].space.as_ref().unwrap();
            let c = cardinal_space::relationship::conversation(sp).unwrap();
            cardinal_space::relationship::create_message(c, text)
        };
        d.core().write_entry(g, vec![op]).unwrap();
    }

    fn sealed(d: &Daemon, g: &SpaceId) -> Vec<Vec<u8>> {
        let core = d.core();
        let sp = core.spaces[g].space.as_ref().unwrap();
        sp.sealed_entries().map(|(_, s)| s.encode()).collect()
    }

    /// `hosts.md#with-a-contacts-help` (D341): a contact answers the root key
    /// in effect in that person's log, in that session, and no other; and
    /// nobody while they are contested.
    #[test]
    fn only_the_words_in_effect_are_answered_and_none_in_a_contest() {
        use cardinal_encoding::{Record, Value};
        let mut ana = Someone::new();
        let mut cy = Someone::new();
        cy.names_guardian(&Someone::new());
        let cy_id = cy.id();
        ana.core.ingest_other(cy_id, &cy.log()).unwrap();
        let proof = |root: &RootKey, hash: &[u8; 32]| {
            let signed = root.sign(crate::host::RESTORE_CONTEXT, hash).unwrap();
            let r = Record::new().with(0, crate::host::OP_PROVE);
            Value::Record(r.with(1, root.public_key().to_vec()).with(2, signed))
        };
        let taken = |ana: &Someone, v: &Value| {
            crate::helped::proved(&ana.core, &[7; 32], &cy_id, v).is_some()
        };
        assert!(taken(&ana, &proof(&cy.root, &[7; 32])));
        assert!(!taken(&ana, &proof(&ana.root, &[7; 32])), "another's words");
        assert!(!taken(&ana, &proof(&cy.root, &[8; 32])), "another session");
        assert!(!taken(&ana, &Value::Record(Record::new())), "no proof");
        let contested = cy.is_contested();
        ana.core.ingest_other(cy_id, &contested).unwrap();
        assert_eq!(ana.core.untrusted(&cy_id), Some(Untrusted::Contested));
        for words in [51, 52, 53] {
            let root = RecoveryPhrase::from_entropy(&[words; 32]).root_signing_key();
            assert!(!taken(&ana, &proof(&root, &[7; 32])));
        }
        assert!(!taken(&ana, &proof(&cy.root, &[7; 32])));
    }

    /// `spaces.md#a-contest` (D138): Bo's device learns that Cy is
    /// contested. The epoch is Ana's, and no session with her device is
    /// open, so his device reaches it as any of hers, at the address it
    /// knows; it learns there of the recovery that ended the contest, and
    /// leaves Cy out of nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_device_that_began_the_epoch_is_reached_and_asked() {
        let mut t = Garden::new().await;
        let contested = t.cy.is_contested();
        let recovered = {
            let dee = &mut t.dee;
            t.cy.is_recovered(dee)
        };
        // Ana's device saw it all at once: never contested there.
        let mut both = contested.clone();
        both.extend(recovered);
        let cy_id = t.cy.id();
        t.ana.core().ingest_other(cy_id, &both).unwrap();
        assert_eq!(t.ana.core().untrusted(&cy_id), None);

        // Bo's device knows where hers is, and has no session with it.
        let at = t.ana.endpoint.tcp_addr().unwrap();
        let ana_key = t.ana.keys.key();
        t.bo.learn_addr(&ana_key, at);
        assert!(t.bo.session(&t.ana_link()).is_none());
        t.bo_learns_the_contest(contested);
        let bo = t.bo.clone();
        assert!(
            until(30, || bo.core().untrusted(&cy_id).is_none()).await,
            "Bo learns that the contest ended"
        );
        assert!(t.bo.session(&t.ana_link()).is_some(), "by dialling her");
        // Asked and settled: whatever epoch Bo's device holds now, Cy
        // opens it.
        let g = t.g;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (epoch, _) = t.bos_epoch();
        for x in [&t.ana, &t.bo] {
            let log = x.core().identity.as_ref().unwrap().all_entries();
            t.cy.core.ingest_other(id_of(x), &log).unwrap();
        }
        let all = sealed(&t.bo, &g);
        t.cy.core.ingest_space(g, &all).unwrap();
        let cys = t.cy.core.spaces[&g].space.as_ref().unwrap().current_epoch();
        assert_eq!(cys, epoch, "Cy was rotated out");
        t.stop();
    }

    /// The same, where Bo's device has a session with Ana's and is fetching
    /// Cy's log over it when it learns of the contest. It asks as well, and
    /// the answer to that is on its way already: it waits for it, and leaves
    /// Cy out of nothing. Where that fetch fails it asks itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_being_fetched_is_waited_for_before_anyone_is_left_out() {
        for fails in [0, 1] {
            let mut t = Garden::new().await;
            let contested = t.cy.is_contested();
            let mut both = contested.clone();
            both.extend(t.cy.is_recovered(&mut t.dee));
            let cy_id = t.cy.id();
            t.ana.core().ingest_other(cy_id, &both).unwrap();
            let label = identity_log_label(&cy_id);
            let late = Duration::from_millis(700);
            let trouble = &t.bo.fetch_trouble;
            *trouble.late.lock().unwrap() = Some((label, late));
            trouble
                .fail
                .store(fails, std::sync::atomic::Ordering::SeqCst);

            let link = t.ana.keys.device.link.public_key().clone();
            let (ana_key, at) = (t.ana.keys.key(), t.ana.endpoint.tcp_addr().unwrap());
            t.bo.learn_addr(&ana_key, at);
            assert!(t.bo.try_device(ana_key, link).await);
            let ana = t.ana_link();
            let bo = t.bo.clone();
            let fetching = || bo.spread.lock().unwrap().being_fetched(&label, ana);
            assert!(until(30, fetching).await, "the session's own round asks");
            let (before, _) = t.bos_epoch();
            t.bo_learns_the_contest(contested);
            assert_eq!(bo.core().untrusted(&cy_id), Some(Untrusted::Contested));

            assert!(until(30, || bo.core().untrusted(&cy_id).is_none()).await);
            // his new key calls for a new epoch, which is his too
            assert!(until(30, || t.bos_epoch().0 != before).await);
            tokio::time::sleep(Duration::from_millis(500)).await;
            let opened = t.cy_takes_what_bo_has();
            assert_eq!(opened, t.bos_epoch().0, "left out, {fails} fetches failing");
            t.stop();
        }
    }

    /// The same, where another session with Ana's device takes the place of
    /// the one it is asked over, as when both dial at once: she is not out
    /// of reach, and is asked over the new one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_question_goes_on_over_the_session_that_replaces_its_own() {
        let mut t = Garden::new().await;
        let contested = t.cy.is_contested();
        let mut both = contested.clone();
        both.extend(t.cy.is_recovered(&mut t.dee));
        let cy_id = t.cy.id();
        t.ana.core().ingest_other(cy_id, &both).unwrap();
        let label = identity_log_label(&cy_id);
        let late = Duration::from_millis(1500);
        *t.bo.fetch_trouble.late.lock().unwrap() = Some((label, late));

        let link = t.ana.keys.device.link.public_key().clone();
        let (ana_key, at) = (t.ana.keys.key(), t.ana.endpoint.tcp_addr().unwrap());
        t.bo.learn_addr(&ana_key, at);
        assert!(t.bo.try_device(ana_key, link.clone()).await);
        let ana = t.ana_link();
        let bo = t.bo.clone();
        let fetching = || bo.spread.lock().unwrap().being_fetched(&label, ana);
        assert!(until(30, fetching).await, "the session's own round asks");
        let first = bo.session(&ana).unwrap();
        let (before, _) = t.bos_epoch();
        t.bo_learns_the_contest(contested);
        assert!(t.bo.try_device(ana_key, link).await);
        let replaced = || first.close_reason().is_some_and(|r| r.is_replaced());
        assert!(until(30, replaced).await, "a newer session");

        assert!(until(30, || bo.core().untrusted(&cy_id).is_none()).await);
        assert!(until(30, || t.bos_epoch().0 != before).await);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let opened = t.cy_takes_what_bo_has();
        assert_eq!(opened, t.bos_epoch().0, "left out");
        t.stop();
    }

    /// Bo's device could ask nobody, and left Cy out of an epoch though the
    /// contest was over. Cy cannot open it. Nobody writes under it who knows
    /// that Cy recovered, Ana, who was never told of a contest, no more than
    /// Bo once he hears of it: the epoch says which key of Cy's its writer
    /// knew (D354), so the next write starts another, and Cy opens that and
    /// what was written before it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_left_out_by_mistake_opens_everything_after_the_next_write() {
        for ana_writes in [true, false] {
            let mut t = Garden::new().await;
            let g = t.g;
            let contested = t.cy.is_contested();
            let mut both = contested.clone();
            both.extend(t.cy.is_recovered(&mut t.dee));
            let cy_id = t.cy.id();
            t.ana.core().ingest_other(cy_id, &both).unwrap();
            let (before, _) = t.bos_epoch();
            t.bo_learns_the_contest(contested);
            assert!(
                until(45, || t.bos_epoch().0 != before).await,
                "Cy is left out"
            );
            says(&t.bo, &g, "under the epoch without Cy");
            let (without, by) = t.bos_epoch();
            assert_eq!(by, id_of(&t.bo));
            assert_ne!(t.cy_takes_what_bo_has(), without);
            let judged = t.cy.core.judge_locked_out(&g, true).unwrap();
            assert!(judged.newly.is_some(), "Cy's device sees it");

            // the two meet, and Bo's device hears that Cy recovered
            let link = t.ana.keys.device.link.public_key().clone();
            let (ana_key, at) = (t.ana.keys.key(), t.ana.endpoint.tcp_addr().unwrap());
            t.bo.learn_addr(&ana_key, at);
            assert!(t.bo.try_device(ana_key, link).await);
            let bo = t.bo.clone();
            assert!(until(30, || bo.core().untrusted(&cy_id).is_none()).await);
            let anas = || t.ana.core().spaces[&g].space.as_ref()?.current_epoch();
            assert!(until(10, || anas() == without).await);
            // nobody answers for the person: it waits for someone to write
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert_eq!((anas(), t.bos_epoch().0), (without, without));

            let writer = if ana_writes { &t.ana } else { &t.bo };
            says(writer, &g, "hello");
            for e in sealed(writer, &g) {
                let _ = t.cy.core.ingest_space(g, &[e]);
            }
            let sp = t.cy.core.spaces[&g].space.as_ref().unwrap();
            let read: Vec<String> = cardinal_space::relationship::messages(sp)
                .into_iter()
                .map(|m| m.text)
                .collect();
            assert_eq!(read, ["hi", "under the epoch without Cy", "hello"]);
            let judged = t.cy.core.judge_locked_out(&g, true).unwrap();
            assert!(judged.ended, "Cy's device says no more of it");
            t.stop();
        }
    }

    /// The same, where Ana's device cannot be reached: the address Bo's
    /// knows takes the call and never answers. His device tries it, and
    /// once that has failed, within the bound, rotates Cy out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_device_that_began_the_epoch_and_is_not_reached_is_not_waited_for() {
        let mut t = Garden::new().await;
        let contested = t.cy.is_contested();
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = silent.local_addr().unwrap();
        let (called, mut dialled) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((c, _)) = silent.accept().await {
                let _ = called.send(Instant::now());
                held.push(c);
            }
        });
        let ana_key = t.ana.keys.key();
        t.bo.learn_addr(&ana_key, at);
        let _ = t.ana.stopping.send(true);
        let (before, by) = t.bos_epoch();
        assert_eq!(by, id_of(&t.ana));
        let started = Instant::now();
        t.bo_learns_the_contest(contested);
        let rotated = || {
            let (now, by) = t.bos_epoch();
            now != before && by == id_of(&t.bo)
        };
        let first = tokio::time::timeout(Duration::from_secs(10), dialled.recv())
            .await
            .expect("Bo's device dials hers")
            .unwrap();
        assert!(!rotated(), "rotated before it was asked");
        assert!(until(30, rotated).await, "Cy is rotated out");
        let took = started.elapsed();
        assert!(first > started);
        assert!(
            took < REACH_WITHIN + Duration::from_secs(5),
            "bounded: {took:?}"
        );
        t.stop();
    }
}
