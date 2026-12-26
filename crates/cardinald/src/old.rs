//! An account that turns up later (`profiles.md#an-account-that-turns-up-later`,
//! D341): the person lost everything, came back with a contact's help, and a
//! new account was started; then a friend who stores for them is reached, or
//! an old device of theirs is paired again, and the old account comes. What
//! is done with one that is here is in [`crate::core`]'s `old.rs`; this asks
//! those who store for it, and tends it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cardinal_link::Session;
use cardinal_sync::{identity_log_label, stored_pieces_label};

use crate::core::short;
use crate::daemon::{Daemon, PeerKind};

/// How long a device that gave nothing is left alone: one that stores says
/// no until it has this person's log as it is now.
const AGAIN: Duration = Duration::from_secs(60);
/// How often one that gave nothing is asked, in one run of the service: a
/// contact who stores nothing is not asked for ever.
const TRIES: u32 = 10;

/// A contact's device asked in this run.
#[derive(Clone, Copy)]
struct One {
    last: Instant,
    tries: u32,
    /// Everything it keeps came.
    done: bool,
    /// It keeps something for this person.
    keeps: bool,
}

/// The contacts' devices asked in this run, by their link key.
#[derive(Default)]
pub(crate) struct Asked(Mutex<HashMap<[u8; 32], One>>);

impl Asked {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], One>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `key` is to be asked now, which is then noted.
    fn due(&self, key: [u8; 32]) -> bool {
        let mut all = self.lock();
        let one = all.entry(key).or_insert_with(One::new);
        let soon = one.tries > 0 && one.last.elapsed() < AGAIN;
        if one.done || one.tries >= TRIES || soon {
            return false;
        }
        (one.last, one.tries) = (Instant::now(), one.tries + 1);
        true
    }

    fn note(&self, key: [u8; 32], change: impl FnOnce(&mut One)) {
        change(self.lock().entry(key).or_insert_with(One::new));
    }

    /// The devices that said they keep something for this person. Whether
    /// their storing stands may wait for the person's review, and what is
    /// in the files they gave back is asked of them all the same.
    pub(crate) fn keep_things(&self) -> Vec<[u8; 32]> {
        let all = self.lock();
        all.iter()
            .filter(|(_, o)| o.keeps)
            .map(|(k, _)| *k)
            .collect()
    }
}

impl One {
    fn new() -> One {
        One {
            last: Instant::now(),
            tries: 0,
            done: false,
            keeps: false,
        }
    }
}

/// Asks each contact's device in session what it keeps for this person, where
/// their account was started again and it was not asked yet.
pub(crate) fn look(d: &Arc<Daemon>) {
    if !d.core().account_started_again() {
        return;
    }
    let contacts = d.core().contacts();
    for c in contacts.iter().filter(|c| c.connects()) {
        for s in d.sessions_of(&c.identity) {
            let key = s.peer_static();
            let theirs = matches!(d.session_kind(&key), Some(PeerKind::Contact(..)));
            if !theirs || !d.old_asked.due(key) {
                continue;
            }
            let d = d.clone();
            tokio::spawn(async move {
                if let Err(e) = bring(&d, &s).await {
                    tracing::debug!("asking for what was kept: {e:#}");
                }
            });
        }
    }
}

/// Brings here every set the device at `s` keeps for this person that is not
/// here, but one the account let go of. Done before anything is dropped
/// there: a device that stores is told to let go of what the person's
/// devices do not hold (`filling.rs`).
pub(crate) async fn bring(d: &Arc<Daemon>, s: &Session) -> anyhow::Result<()> {
    let me = d.core().me();
    let me = me.ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
    let not_a_space = [identity_log_label(&me), stored_pieces_label(&me)];
    let sets = crate::filling::list(s).await?;
    let key = s.peer_static();
    d.old_asked.note(key, |o| o.keeps = !sets.is_empty());
    let mut came = false;
    for set in sets.iter().filter(|x| !not_a_space.contains(&x.label)) {
        let wanted = {
            let core = d.core();
            !core.spaces.contains_key(&set.label)
                && !core.was_let_go(&set.label)
                && !core.refuses(&set.label)
        };
        if !wanted {
            continue;
        }
        // one that cannot be read whole is no reason to leave out the rest
        match crate::filling::bring(d, s, set.label).await {
            Ok(()) => came = true,
            Err(e) => {
                anyhow::ensure!(!s.is_closed(), e);
                tracing::warn!("bringing back {}: {e:#}", short(&set.label));
            }
        }
    }
    d.old_asked.note(key, |o| o.done = true);
    if came {
        tracing::info!("what a contact kept for this person has come");
        tend(d);
        d.bump();
    }
    Ok(())
}

/// Lists each old space that came in the account, and takes in each the
/// person has gone through.
pub(crate) fn tend(d: &Arc<Daemon>) {
    let (written, took) = {
        let mut core = d.core();
        if core.old_spaces().is_empty() {
            return;
        }
        let mut written = core.list_old().unwrap_or_else(|e| {
            tracing::warn!("listing what turned up: {e:#}");
            Vec::new()
        });
        let before = core.old_spaces().len();
        match core.take_in_old() {
            Ok(w) => written.extend(w),
            Err(e) => tracing::warn!("copying what was kept of the old account: {e:#}"),
        }
        (written, core.old_spaces().len() < before)
    };
    for (space, bytes) in written {
        d.push(&space, vec![bytes]);
    }
    if !took {
        return;
    }
    // Those it lists are the person's again: the relationships stand, and
    // their devices are looked for.
    crate::recovering::tend_recovered(d);
    d.peers_changed();
    d.bump();
    let d = d.clone();
    d.rt.clone().spawn(async move { d.connect_all().await });
}
