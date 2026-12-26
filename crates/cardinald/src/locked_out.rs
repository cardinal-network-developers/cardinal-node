//! A member who cannot open an epoch (`spaces.md#a-member-who-cannot-open-an-epoch`,
//! D144), as the service acts on it: judged after each reconciliation of a
//! space, and after entries arrive, what is written then pushed; its
//! person told in `status` and in `locked-out`; and `refresh`, the
//! person's yes. What is judged, and how, is the core's
//! ([`crate::core::Judged`]).

use std::sync::Arc;
use std::time::Duration;

use cardinal_link::Session;
use cardinal_space::SpaceId;

use crate::api::{self, typed::Reference, Ref};
use crate::core::short;
use crate::daemon::Daemon;

/// How long a device waits for its person's own log before it takes itself
/// to be locked out all the same: a peer that does not answer must not keep
/// from the person that they are.
const OWN_LOG_WITHIN: Duration = Duration::from_secs(10);

/// After `label` was reconciled with `s`: whether this device is locked out
/// of an epoch of it. An epoch it cannot open may be wrapped for a key of
/// its own person's that it has not heard of: another of their devices
/// removed one, and what that wrote in the space came before the log that
/// gives the key. So the log is brought up to date first, with `s` and with
/// the person's own devices, and only what cannot be opened then counts.
/// Not only to spare a false alarm: what this device writes to say it is
/// locked out witnesses all it has seen of its person's
/// (`spaces.md#authors`), and before it knows of the removal that is what a
/// thief did with the lost device too, which would then stand unasked.
pub fn settled(d: &Arc<Daemon>, s: &Session, label: &SpaceId) {
    if !d.core().finds_itself_locked_out(label) {
        judge(d, label, true);
        return;
    }
    if !d.own_log_asked.lock().unwrap().insert(*label) {
        // judged once the asking for it ends
        return;
    }
    let (d, s, label) = (d.clone(), s.clone(), *label);
    tokio::spawn(async move {
        let answered = bring_own_log(&d, &s).await;
        d.own_log_asked.lock().unwrap().remove(&label);
        // with every session gone nobody was asked: the next
        // reconciliation of the space looks again
        if answered {
            judge(&d, &label, true);
        }
    });
}

/// Reconciles the person's own log with `s` and with their own devices in
/// session, all at once. Says whether one of them answered, or was given
/// [`OWN_LOG_WITHIN`] to.
async fn bring_own_log(d: &Arc<Daemon>, s: &Session) -> bool {
    let Some(log) = d.core().identity_label() else {
        return true;
    };
    let mut ask = d.own_sessions();
    if ask.iter().all(|o| o.peer_static() != s.peer_static()) {
        ask.push(s.clone());
    }
    let mut asked = tokio::task::JoinSet::new();
    for s in ask {
        let d = d.clone();
        asked.spawn(async move {
            let done = async {
                if test_own_log().as_deref() == Some("never") {
                    std::future::pending::<()>().await;
                }
                crate::net::reconcile(&d, &s, log).await.is_ok()
            };
            // one that is too slow was asked all the same
            tokio::time::timeout(OWN_LOG_WITHIN, done)
                .await
                .unwrap_or(true)
        });
    }
    let mut answered = false;
    while let Some(one) = asked.join_next().await {
        answered |= one.unwrap_or(false);
    }
    answered
}

/// Debug builds only: what the file `CARDINAL2_TEST_OWN_LOG` names says of
/// the person's own log, while it is there. `asked`: it is taken only where
/// this device asks for it before it judges itself locked out, as when it
/// comes later than everything else. `never`: not even then.
fn test_own_log() -> Option<String> {
    if !cfg!(debug_assertions) {
        return None;
    }
    let file = std::env::var_os("CARDINAL2_TEST_OWN_LOG")?;
    let says = std::fs::read_to_string(file).ok()?;
    Some(says.trim().to_owned())
}

/// Whether what came of `label` is dropped for a test ([`test_own_log`]).
pub(crate) fn test_keeps_back(d: &Daemon, label: &SpaceId) -> bool {
    let Some(says) = test_own_log() else {
        return false;
    };
    if d.core().identity_label() != Some(*label) {
        return false;
    }
    says != "asked" || d.own_log_asked.lock().unwrap().is_empty()
}

/// After a reconciliation of `label` ended (`settled`), or entries of it
/// arrived: whether this device is locked out of an epoch of it, and what
/// it says of it there, pushed.
pub fn judge(d: &Arc<Daemon>, label: &SpaceId, settled: bool) {
    let judged = {
        let mut core = d.core();
        if !core.spaces.contains_key(label) {
            return;
        }
        match core.judge_locked_out(label, settled) {
            Ok(j) => {
                if let Some(l) = &j.newly {
                    tracing::warn!(
                        "space {}: this device cannot open epoch {} of {}, and tells the others",
                        short(label),
                        &l.epoch[..8.min(l.epoch.len())],
                        core.space_called(label)
                    );
                } else if j.ended {
                    tracing::info!("space {}: this device can read it again", short(label));
                }
                j
            }
            Err(e) => {
                tracing::warn!("space {}: saying it is locked out: {e:#}", short(label));
                return;
            }
        }
    };
    let told = judged.newly.is_some() || judged.ended;
    if let Some(entry) = judged.wrote {
        d.push(label, vec![entry]);
    }
    if told {
        d.bump();
    }
}

/// A space held, by a group's name, or its id or the start of it.
fn space_ref(d: &Daemon, r: Ref<'_>) -> anyhow::Result<SpaceId> {
    if let Ref::Typed(t) = r {
        let core = d.core();
        let named: Vec<SpaceId> = core
            .spaces
            .iter()
            .filter(|(_, h)| {
                h.space.as_ref().is_some_and(|sp| {
                    sp.profile() == cardinal_space::group::GROUP
                        && cardinal_space::group::name(sp) == t
                })
            })
            .map(|(id, _)| *id)
            .collect();
        match named[..] {
            [one] => return Ok(one),
            [] => {}
            _ => anyhow::bail!("more than one group is called {t}: use its id"),
        }
    }
    crate::control::space_held_ref(d, r)
}

/// `locked-out`: the members who say they cannot read a space, and the
/// spaces this device cannot read itself.
pub fn list(d: &Daemon, space: Option<&Reference>) -> anyhow::Result<api::LockedOutReply> {
    let only = match space {
        Some(Reference::Typed(t)) if t.is_empty() => None,
        Some(s) => Some(space_ref(d, s.as_ref())?),
        None => None,
    };
    let core = d.core();
    let you = core
        .locked_out_here()
        .into_iter()
        .filter(|(id, _)| only.is_none_or(|o| o == *id))
        .filter_map(|(id, l)| {
            Some(api::LockedOutShown {
                epoch: l.epoch_id()?,
                name: core.space_called(&id),
                since: l.since,
                space: id,
            })
        })
        .collect();
    let notices = core
        .locked_out_notices(only.as_ref())
        .into_iter()
        .map(|n| api::LockedOutNotice {
            contested: n.untrusted == Some(crate::core::Untrusted::Contested),
            current: n.current,
            epoch: n.epoch,
            frozen: n.untrusted == Some(crate::core::Untrusted::Frozen),
            identity: n.who,
            may_rotate: n.may_rotate,
            name: core.member_called(&n.space, &n.who),
            owner: n.owner,
            said_at: n.said_at,
            space: n.space,
            space_name: core.space_called(&n.space),
            started_at: n.started_by.and_then(|(_, t)| t),
            started_by: n.started_by.map(|(w, _)| w),
            started_by_name: n.started_by.map(|(w, _)| core.member_called(&n.space, &w)),
            why_not: n.why_not,
        })
        .collect();
    Ok(api::LockedOutReply { notices, you })
}

/// `refresh`: the person's yes to the notices of a space, an ordinary
/// `rotate`, pushed.
pub fn refresh(d: &Arc<Daemon>, space: &Reference) -> anyhow::Result<api::RefreshReply> {
    let id = space_ref(d, space.as_ref())?;
    let (epoch, entry, left_out) = {
        let mut core = d.core();
        let (epoch, entry, out) = core.refresh(&id)?;
        let names = out.iter().map(|w| core.member_called(&id, w)).collect();
        (epoch, entry, names)
    };
    d.push(&id, vec![entry]);
    d.bump();
    Ok(api::RefreshReply {
        epoch,
        left_out,
        space: id,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use cardinal_crypto::HybridPublicKey;
    use cardinal_space::account::{self, Regard};
    use cardinal_space::relationship;

    use super::*;

    async fn a_daemon(dir: &std::path::Path) -> Arc<Daemon> {
        let (paths, config) = crate::testing::set_up(dir);
        let x = Daemon::start(paths, config).await.unwrap();
        tokio::spawn(x.clone().run());
        x
    }

    fn id_of(d: &Daemon) -> [u8; 32] {
        d.core().identity.as_ref().unwrap().id()
    }

    /// Waits up to ten seconds for `what`.
    async fn until(what: impl Fn() -> bool) -> bool {
        for _ in 0..100 {
            if what() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        what()
    }

    /// D144 end to end, on the space two contacts share: Ana's device
    /// starts an epoch that leaves Bo out, and pushes it. Bo's device
    /// concludes nothing from the push, but asks Ana's about it at once
    /// (D339); once it has reconciled the space with hers it tells Bo, in
    /// `status` and `locked-out`, and says so in his reach node, which
    /// reaches Ana. She sees the notice, with herself as the epoch's
    /// starter, and her `refresh` lets Bo read again; his device clears the
    /// field, and the notice goes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_contact_left_out_is_told_says_so_and_is_let_back_in() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let ana = a_daemon(dirs[0].path()).await;
        let bo = a_daemon(dirs[1].path()).await;
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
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
        let shared = || {
            let contacts = ana.core().contacts();
            contacts
                .iter()
                .find(|c| c.identity == bo_id)
                .map(|c| c.space)
        };
        assert!(until(|| shared().is_some()).await, "contacts");
        let space = shared().unwrap();
        let both_open = || {
            [(&ana, ana_id), (&bo, bo_id)].iter().all(|(x, me)| {
                let core = x.core();
                let sp = core.spaces.get(&space).and_then(|h| h.space.as_ref());
                sp.is_some_and(|sp| sp.accepted_by(me) && sp.role_of(&bo_id).is_some())
            })
        };
        assert!(until(both_open).await, "both hold the space");

        // Ana's device leaves Bo out of a new epoch (a test hook: no
        // software of hers does this by itself).
        let entry = {
            let mut core = ana.core();
            let crate::core::Core {
                identity,
                spaces,
                keys,
                ..
            } = &mut *core;
            let ident = identity.as_ref().unwrap();
            let mine: HybridPublicKey = ident.enc.first().unwrap().public_key().clone();
            let sp = spaces.get_mut(&space).unwrap().space.as_mut().unwrap();
            let signing = &keys.device.space;
            let (sealed, _) = sp
                .rotate(&ident.log, signing, &[&mine], vec![], Some(1))
                .unwrap();
            sealed.encode()
        };
        // kept as any entry written is
        ana.ingest(space, vec![entry.clone()], crate::net::Access::Full)
            .unwrap();
        let e = ana.core().spaces[&space]
            .space
            .as_ref()
            .unwrap()
            .current_epoch()
            .unwrap();
        ana.push(&space, vec![entry]);
        let pending = || !bo.core().spaces[&space].pending().is_empty();
        assert!(until(pending).await, "the push reaches Bo");
        // That entry, under a key he does not have, says nothing by itself
        // (`core.rs` tests that); it has his device ask Ana's at once, and
        // once they are reconciled he is told, and his reach node says so.
        let told = || !bo.core().locked_out_here().is_empty();
        assert!(until(told).await, "Bo's device asks, and tells him");
        let here = bo.core().locked_out_here();
        assert_eq!(here.len(), 1);
        assert_eq!(here[0].1.epoch_id(), Some(e));
        let status = crate::control::status_reply(&bo);
        let shown = status.spaces.iter().find(|x| x.locked_out.is_some());
        assert_eq!(shown.and_then(|x| x.locked_out), Some(e));
        assert!(shown
            .unwrap()
            .name
            .as_deref()
            .is_some_and(|n| n.contains("Ana")));
        let mine = list(&bo, None).unwrap();
        assert_eq!((mine.you.len(), mine.notices.len()), (1, 0));
        let says = |x: &Daemon| {
            let core = x.core();
            let sp = core.spaces[&space].space.as_ref().unwrap();
            relationship::locked_out_of(sp.state(), &bo_id)
        };
        assert!(
            until(|| says(&ana).len() == 1).await,
            "Ana holds Bo's notice"
        );

        // Ana sees it, as its starter; nothing rotates by itself.
        let seen = list(&ana, None).unwrap();
        assert_eq!(seen.notices.len(), 1);
        let n = &seen.notices[0];
        assert_eq!(
            (n.identity, n.epoch, n.started_by),
            (bo_id, e, Some(ana_id))
        );
        assert!(n.may_rotate && n.current, "{n:?}");
        assert_eq!(n.started_at, Some(1));
        assert_eq!(ana.core().rotate_if_due(&space).unwrap(), None);

        // Her yes lets him read again; his device clears the field.
        let asked = Reference::Typed(hex::encode(&space[..8]));
        let fresh = refresh(&ana, &asked).unwrap();
        assert_ne!(fresh.epoch, e);
        let reads = || bo.core().spaces[&space].pending().is_empty();
        assert!(until(reads).await, "Bo reads every entry again");
        assert!(until(|| bo.core().locked_out_here().is_empty()).await);
        assert!(until(|| says(&ana).is_empty()).await, "the notice goes");
        assert!(list(&ana, None).unwrap().notices.is_empty());
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }
}
