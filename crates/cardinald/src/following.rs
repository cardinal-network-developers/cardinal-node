//! Succession over the network (`spaces.md#succession`): what the core
//! writes and follows ([`crate::core::Core::succeed`],
//! [`crate::core::Core::follow`]), sent to whoever holds the spaces.
//!
//! A device reconciles a space with a peer before it sends anyone a
//! `succeed` for it, so that one which was away does not unseat what the
//! others moved to (`spaces.md#ending-a-space`). Here that is done before
//! the `succeed` is written: if the space ended meanwhile, this device
//! follows, and does there what the person asked.

use std::sync::Arc;

use cardinal_space::SpaceId;

use crate::core::{short, Succeeded};
use crate::daemon::Daemon;

/// Follows every successor that stands and can be checked, and sends
/// what that wrote.
///
/// What this device holds of a space it has just followed is fetched from
/// the members in touch, whatever they wrote there before it came; and so
/// is the old space's set where it ended and the successor's genesis is
/// not here.
///
/// A persona's service, or a recovery helper's, run inside this person's
/// device, does none of it: it holds relationships and copies for the
/// guardians' work, and nothing of a group's.
pub fn follow(d: &Arc<Daemon>) {
    if d.config().this_run.inside() {
        return;
    }
    let open = |d: &Daemon| -> Vec<SpaceId> {
        let core = d.core();
        let held = core.spaces.iter().filter(|(_, h)| h.space.is_some());
        held.map(|(id, _)| *id).collect()
    };
    let before = open(d);
    let written = d.core().follow(&*d.store);
    let any = !written.is_empty();
    for (space, entries) in written {
        d.push(&space, entries);
    }
    fetch_initial(d);
    let mut new: Vec<SpaceId> = open(d)
        .into_iter()
        .filter(|s| !before.contains(s))
        .collect();
    // and the trail of a space that ended, where it is not all here
    new.extend(d.core().trail_wanted());
    if !new.is_empty() {
        let d2 = d.clone();
        d.rt.spawn(async move {
            for space in new {
                reconcile_with_peers(&d2, &space).await;
            }
        });
    }
    // A successor is reconciled with a peer once it is followed: who is in
    // it is known only then.
    let unsynced = d.core().unsynced_successors();
    for space in unsynced {
        {
            let mut busy = SYNCING.lock().unwrap_or_else(|e| e.into_inner());
            if busy.contains(&space) {
                continue;
            }
            busy.push(space);
        }
        let d2 = d.clone();
        d.rt.spawn(async move {
            let heard = reconcile_with_peers(&d2, &space).await;
            SYNCING
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|s| *s != space);
            if heard {
                d2.core().mark_synced(&space);
                let d3 = d2.clone();
                let _ = tokio::task::spawn_blocking(move || follow(&d3)).await;
            }
        });
    }
    // One that the old space leads to again, and whose genesis waits for its
    // `keep` (D334): until now nobody was in it here, so what was offered
    // of it was not taken, and nobody offers it again.
    let waiting = {
        let core = d.core();
        let held = core.spaces.keys().copied();
        let waiting = held.filter(|id| !core.waits_for_keep(id).is_empty());
        waiting.collect::<Vec<SpaceId>>()
    };
    for space in waiting {
        {
            let mut busy = WAITING.lock().unwrap_or_else(|e| e.into_inner());
            if busy.contains(&space) {
                continue;
            }
            busy.push(space);
        }
        let d2 = d.clone();
        d.rt.spawn(async move {
            reconcile_with_peers(&d2, &space).await;
            let mut busy = WAITING.lock().unwrap_or_else(|e| e.into_inner());
            busy.retain(|s| *s != space);
        });
    }
    if any {
        d.bump();
    }
}

/// The successors being reconciled once followed.
static SYNCING: std::sync::Mutex<Vec<SpaceId>> = std::sync::Mutex::new(Vec::new());

/// Those being reconciled as they wait for the `keep` of their genesis.
static WAITING: std::sync::Mutex<Vec<SpaceId>> = std::sync::Mutex::new(Vec::new());

/// The successors whose initial state is being fetched.
static FETCHING: std::sync::Mutex<Vec<SpaceId>> = std::sync::Mutex::new(Vec::new());

/// Fetches the initial state of each successor held here that waits for
/// it and whose old space is not held, from whoever has it in touch, and
/// opens the successor on it.
fn fetch_initial(d: &Arc<Daemon>) {
    let wanted = d.core().initial_wanted();
    for (space, reference) in wanted {
        {
            let mut busy = FETCHING.lock().unwrap_or_else(|e| e.into_inner());
            if busy.contains(&space) {
                continue;
            }
            busy.push(space);
        }
        let d2 = d.clone();
        d.rt.spawn_blocking(move || {
            let got = fetch_blob(&d2, &reference);
            match got.and_then(|bytes| d2.core().take_initial(&space, &bytes)) {
                Ok(()) => {
                    tracing::info!("space {}: opened on its initial state", short(&space));
                    d2.bump();
                }
                Err(e) => tracing::debug!("space {}: its initial state: {e:#}", short(&space)),
            }
            let mut busy = FETCHING.lock().unwrap_or_else(|e| e.into_inner());
            busy.retain(|s| *s != space);
        });
    }
}

/// A whole blob, from this person's devices or a contact's in touch.
pub(crate) fn fetch_blob(
    d: &Arc<Daemon>,
    reference: &cardinal_encoding::Record,
) -> anyhow::Result<Vec<u8>> {
    use cardinal_link::Priority;
    let blob = cardinal_blob::BlobRef::from_record(reference)
        .map_err(|e| anyhow::anyhow!("not a blob reference: {e}"))?;
    let contacts: Vec<[u8; 32]> = d.contacts_in_touch().into_iter().map(|(w, _)| w).collect();
    let mut last = anyhow::anyhow!("nobody who has it is in touch");
    for who in [None].into_iter().chain(contacts.into_iter().map(Some)) {
        let fetch = match who {
            Some(w) => crate::fetch::Fetcher::from_contact(d, Priority::Background, w),
            None => crate::fetch::Fetcher::new(d, Priority::Background),
        };
        let mut reader = cardinal_blob::BlobReader::new(&*d.store, &fetch, blob);
        let mut out = Vec::new();
        match std::io::copy(&mut reader, &mut out) {
            Ok(_) => return Ok(out),
            Err(e) => last = e.into(),
        }
    }
    Err(last)
}

/// Sends again into `space` the work of this device's that it did not
/// carry, its person having said so (D106). Gives how many entries it
/// wrote.
pub fn post_held_back(d: &Arc<Daemon>, space: &SpaceId) -> anyhow::Result<usize> {
    let written = d.core().send_again(space)?;
    let n = written.len();
    if n > 0 {
        d.push(space, written);
    }
    d.bump();
    Ok(n)
}

/// Reconciles `space` with every peer in touch that holds it: this
/// person's own devices, and members who are. Says whether one answered.
pub(crate) async fn reconcile_with_peers(d: &Arc<Daemon>, space: &SpaceId) -> bool {
    // this person's own devices, a host of theirs among them, whether or
    // not anyone else is in it, and members in touch
    let mut sessions = crate::groups::member_sessions(d, space);
    if sessions.is_empty() {
        sessions = d.own_sessions();
    }
    let mut any = false;
    for s in sessions {
        let done = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            crate::net::reconcile(d, &s, *space),
        )
        .await;
        if matches!(done, Ok(Ok(()))) {
            any = true;
        }
    }
    any
}

/// Whether this person has a device besides this one: only another of the
/// owner's devices can have named a rival successor.
fn has_other_devices(d: &Daemon) -> bool {
    let core = d.core();
    let Some(ident) = core.identity.as_ref() else {
        return false;
    };
    let st = ident.state();
    let here = d.keys.key();
    let mut keys: Vec<_> = st
        .effective_at()
        .map(|(k, _)| *k)
        .filter(|k| *k != here && !st.is_removed(k))
        .collect();
    keys.sort();
    keys.dedup();
    !keys.is_empty()
}

/// Whether anyone but this person is a member of `space` who accepted it
/// and has not left: their devices hold it. One only offered it holds it
/// for reading the offer alone (`spaces.md#holding-a-space`), and is not
/// waited for.
fn has_other_members(d: &Daemon, space: &SpaceId) -> bool {
    let core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    sp.is_some_and(|sp| {
        sp.present()
            .into_iter()
            .any(|m| Some(m) != me && sp.accepted_by(&m))
    })
}

/// Whether a `succeed` may go: only once the space was reconciled with a
/// peer that holds it, any holder, a host included; where others hold it
/// and none is in touch, this device waits and says why; where nobody else
/// holds it, there is nothing to check and it goes on
/// (`spaces.md#succession`, D175). A suite move is not held back: its
/// genesis decides it, whatever the old space holds (D190); this software
/// has one suite, so what it writes never is one.
fn may_succeed(holders: bool, reconciled: bool, suite_move: bool) -> anyhow::Result<()> {
    anyhow::ensure!(
        suite_move || reconciled || !holders,
        "nobody else who holds it is in touch, so this device cannot check that it is still \
         open: try again when one is"
    );
    Ok(())
}

/// Succeeds `space` with one naming `named` (`who` and role, this person as
/// owner among them), once it is known to be open: reconciled with a peer
/// that holds it, where another of this person's devices could have ended
/// it, or another member's ([`may_succeed`]). Where it has ended meanwhile, this device follows first, and does
/// it in the space that stands: `named` reads the members and roles to
/// name from the space that is succeeded. Sends what was written.
pub async fn succeed(
    d: &Arc<Daemon>,
    space: &SpaceId,
    named: impl Fn(&cardinal_space::Space) -> anyhow::Result<Vec<([u8; 32], u64)>>,
) -> anyhow::Result<Succeeded> {
    succeed_or_start_fresh(d, space, Some(named)).await
}

/// Starts `space` fresh ([`Core::start_fresh`], D294), once it is known to
/// be open, as [`succeed`] does. Sends what was written.
pub async fn start_fresh(d: &Arc<Daemon>, space: &SpaceId) -> anyhow::Result<Succeeded> {
    type Named = fn(&cardinal_space::Space) -> anyhow::Result<Vec<([u8; 32], u64)>>;
    succeed_or_start_fresh(d, space, None::<Named>).await
}

async fn succeed_or_start_fresh(
    d: &Arc<Daemon>,
    space: &SpaceId,
    named: Option<impl Fn(&cardinal_space::Space) -> anyhow::Result<Vec<([u8; 32], u64)>>>,
) -> anyhow::Result<Succeeded> {
    anyhow::ensure!(
        !d.config().this_run.inside(),
        "a persona's service succeeds nothing"
    );
    let holders = has_other_devices(d) || has_other_members(d, space);
    let reconciled = reconcile_with_peers(d, space).await;
    // what this software writes is in the suite of the space it ends:
    // never a suite move (D190)
    may_succeed(holders, reconciled, false)?;
    follow(d);
    let done = {
        let mut core = d.core();
        let now = core.current(space);
        let sp = core.spaces.get(&now).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        match named {
            Some(named) => {
                let named = named(sp)?;
                core.succeed(&*d.store, &now, &named)?
            }
            None => core.start_fresh(&*d.store, &now)?,
        }
    };
    let from = {
        let core = d.core();
        let sp = core.spaces.get(&done.new).and_then(|h| h.space.as_ref());
        sp.and_then(|s| s.succeeds())
    };
    if let Some(from) = from {
        d.push(&from, done.old_entries.clone());
    }
    d.push(&done.new, done.new_entries.clone());
    if let Some((acc, entries)) = &done.account {
        d.push(acc, entries.clone());
    }
    d.bump();
    Ok(done)
}

/// Moves `space`, which this person owns, to the stronger space suite
/// `suite` ([`Core::move_to_suite`], D190), and sends what was written.
/// A move is never held back for a reconciliation (D190).
pub fn move_to_suite(
    d: &Arc<Daemon>,
    space: &SpaceId,
    suite: &[u8; 32],
) -> anyhow::Result<Succeeded> {
    follow(d);
    let done = {
        let mut core = d.core();
        let now = core.current(space);
        core.move_to_suite(&*d.store, &now, suite)?
    };
    let from = {
        let core = d.core();
        let sp = core.spaces.get(&done.new).and_then(|h| h.space.as_ref());
        sp.and_then(|s| s.succeeds())
    };
    if let Some(from) = from {
        d.push(&from, done.old_entries.clone());
    }
    d.push(&done.new, done.new_entries.clone());
    if let Some((acc, entries)) = &done.account {
        d.push(acc, entries.clone());
    }
    d.bump();
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D175 #4: a `succeed` waits for a reconciliation with any holder of
    /// the space, another member's device included, not only the person's
    /// own; with nobody else holding it, it goes on.
    #[test]
    fn a_succeed_waits_for_any_holder_and_goes_on_with_none() {
        assert!(may_succeed(false, false, false).is_ok());
        assert!(may_succeed(true, true, false).is_ok());
        let e = may_succeed(true, false, false).unwrap_err().to_string();
        assert!(e.contains("try again"), "{e}");
        // D190: a suite move is not held back
        assert!(may_succeed(true, false, true).is_ok());
    }
}
