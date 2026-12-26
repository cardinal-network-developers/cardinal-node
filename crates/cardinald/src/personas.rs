//! Every device of a person acting as each of their personas
//! (`identity.md#personas`, D265, D266, D274).
//!
//! A persona's entropy is in a persona node of the person's account, so
//! every device of theirs holds it. Each device that holds the node acts
//! as the persona: it makes the persona's root from the entropy, adds a
//! device key of its own to the persona's log at admin power, signed by
//! that root, and runs the persona's service (`helper.rs`), which answers
//! the guarded person's requests (`guardians.rs`).
//!
//! What ties the persona's devices together is the person's own devices,
//! which are in touch with each other already (D274). The persona's
//! services never meet each other:
//!
//! - **The persona's log** is carried between the person's own devices
//!   under the persona's label, as a log of someone else's is: each device
//!   keeps the persona's log as its service holds it, and gives its
//!   service what the others wrote. That is how a device just added, which
//!   wrote its own `add_key`, becomes one of the persona's devices on the
//!   others, and how the chain rule sees what another device confirmed.
//! - **The persona's account and the spaces its purpose makes** (its
//!   relationships with the person it guards and with recovery helpers)
//!   are carried the same way, each under its own label: each device holds
//!   them sealed among its person's spaces, which it cannot open, so they
//!   go wherever the person's own sessions go and nowhere else, and gives
//!   its service each one that the service's keys open.
//! - **A device the person removes** stops acting as their personas: it
//!   stops their services and removes them, and nothing more (D279). Its
//!   key stays in each persona's log: it holds the persona's entropy, and
//!   so its root, so removing the key would protect nothing. Nothing says
//!   which key in a persona's log is whose; a `person device` setting that
//!   an earlier node wrote in the persona's account is ignored.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cardinal_identity::{EntryId, IdentityEntry};
use cardinal_space::account;
use cardinal_sync::identity_log_label;

use crate::core::short;
use crate::daemon::Daemon;
use crate::helper::Helper;
use crate::net::{self, Access};

/// When this device last tried to join each persona: tried again only
/// after [`AGAIN`].
static TRIED: Mutex<Option<HashMap<[u8; 32], Instant>>> = Mutex::new(None);

/// How long before trying again.
const AGAIN: Duration = Duration::from_secs(10);

fn due(what: &[u8; 32]) -> bool {
    let mut t = TRIED.lock().unwrap_or_else(|e| e.into_inner());
    let t = t.get_or_insert_with(HashMap::new);
    let now = Instant::now();
    match t.get(what) {
        Some(at) if now.duration_since(*at) < AGAIN => false,
        _ => {
            t.insert(*what, now);
            true
        }
    }
}

/// The persona's log as this device knows it without running it: what its
/// own devices carried here, and what the person wrote of it in the
/// relationship with whom it guards.
pub fn known_entries(d: &Daemon, p: &account::PersonaRecord) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = {
        let core = d.core();
        core.others
            .get(&p.identity)
            .map(|o| crate::core::log_bytes(&o.log))
            .unwrap_or_default()
    };
    if let Some(node) = crate::guardians::persona_node_log(d, p) {
        let have: HashSet<EntryId> = out
            .iter()
            .filter_map(|b| IdentityEntry::decode(b).ok())
            .map(|e| e.id())
            .collect();
        out.extend(node.into_iter().filter(|b| {
            IdentityEntry::decode(b)
                .ok()
                .is_some_and(|e| !have.contains(&e.id()))
        }));
    }
    out
}

/// One round: joins each persona this device does not act as yet, stops
/// those it no longer should, and carries each running persona's log, its
/// spaces. Called from the guardians' tending loop.
pub async fn tend(d: &Arc<Daemon>, personas: &[account::PersonaRecord]) {
    // A device the person removed acts as none of their personas.
    if d.core().removed() {
        let running: Vec<[u8; 32]> = d
            .personas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect();
        for id in running {
            crate::helper::stop_persona(d, &id, true).await;
            tracing::info!(
                "this device was removed: it no longer acts as persona {}",
                short(&id)
            );
        }
        return;
    }
    // A device made, for a test, to act as none of its person's personas:
    // it carries what its own devices give it, and nothing more.
    let acts =
        !(cfg!(debug_assertions) && std::env::var_os("CARDINAL2_TEST_NO_PERSONAS").is_some());
    for p in personas.iter().filter(|_| acts) {
        let here = crate::core::has_identity(&crate::helper::persona_paths(&d.paths, &p.identity));
        if !here && due(&p.identity) {
            join(d, p).await;
        }
    }
    // A persona burned, or no longer in the account, stops here too,
    // whichever device burned it.
    let wanted: HashSet<[u8; 32]> = personas.iter().map(|p| p.identity).collect();
    let running: Vec<(EntryId, Arc<Helper>)> = d
        .personas
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(k, h)| (*k, h.clone()))
        .collect();
    let burned: HashSet<[u8; 32]> = {
        let core = d.core();
        core.account()
            .and_then(|a| a.space.as_ref())
            .map(|s| {
                account::personas(s.state())
                    .into_iter()
                    .filter(|p| p.burned)
                    .map(|p| p.identity)
                    .collect()
            })
            .unwrap_or_default()
    };
    for (id, _) in running.iter().filter(|(id, _)| !wanted.contains(id)) {
        if burned.contains(id) {
            if let Some((_, h)) = running.iter().find(|(r, _)| r == id) {
                drop_carried(d, h);
            }
            crate::helper::stop_persona(d, id, true).await;
            tracing::info!("persona {} was burned: stopped here", short(id));
        }
    }
    for p in personas {
        let Some((_, h)) = running.iter().find(|(id, _)| *id == p.identity) else {
            continue;
        };
        // its key removed from the persona's log, as no device of this node
        // does now (D279), but another might
        let removed = {
            let pc = h.d.core();
            pc.removed()
        };
        if removed {
            crate::helper::stop_persona(d, &p.identity, true).await;
            tracing::info!(
                "this device's key was removed from persona {}: stopped here",
                short(&p.identity)
            );
            continue;
        }
        carry_log(d, p, h).await;
        carry_spaces(d, p, h).await;
    }
}

/// Makes this device one of persona `p`'s, from the log as it knows it.
async fn join(d: &Arc<Daemon>, p: &account::PersonaRecord) {
    let entries = known_entries(d, p);
    if entries.is_empty() {
        return;
    }
    let (d2, entropy, id) = (d.clone(), p.entropy, p.identity);
    let r = tokio::task::spawn_blocking(move || {
        crate::helper::join_persona(&d2, &entropy, &id, &entries)
    })
    .await;
    match r {
        Ok(Ok(_)) => tracing::info!(
            "this device now acts as persona {}, its key added by the persona's root",
            short(&p.identity)
        ),
        Ok(Err(e)) => tracing::debug!("cannot act as persona {} yet: {e:#}", short(&p.identity)),
        Err(e) => tracing::warn!("acting as persona {}: {e}", short(&p.identity)),
    }
}

/// The persona's log as its service here holds it, with its heads.
fn service_log(h: &Helper) -> Option<(Vec<Vec<u8>>, HashSet<EntryId>)> {
    let pc = h.d.core();
    let i = pc.identity.as_ref()?;
    Some((
        crate::core::log_bytes(&i.log),
        i.log.all_heads().into_iter().collect(),
    ))
}

/// Carries the persona's log between its service here and what this
/// device keeps of it under the persona's label: what the service wrote
/// goes to the person's other devices, and what they carried here goes to
/// the service.
pub async fn carry_log(d: &Arc<Daemon>, p: &account::PersonaRecord, h: &Arc<Helper>) {
    let label = identity_log_label(&p.identity);
    let Some((mine, heads)) = service_log(h) else {
        return;
    };
    let kept: HashSet<EntryId> = d.core().heads(&label).into_iter().collect();
    if kept == heads {
        return;
    }
    // the service's, kept here and sent to the person's devices in touch
    let before: HashSet<EntryId> = {
        let core = d.core();
        core.others
            .get(&p.identity)
            .map(|o| o.log.entries().map(|e| e.id()).collect())
            .unwrap_or_default()
    };
    let changed = match d.core().ingest_other(p.identity, &mine) {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!("keeping persona {}'s log: {e:#}", short(&p.identity));
            false
        }
    };
    if changed {
        d.take_late();
        let new: Vec<Vec<u8>> = mine
            .iter()
            .filter(|b| {
                IdentityEntry::decode(b)
                    .ok()
                    .is_some_and(|e| !before.contains(&e.id()))
            })
            .cloned()
            .collect();
        if !new.is_empty() {
            for s in d.own_sessions() {
                let new = new.clone();
                tokio::spawn(async move {
                    let sent = tokio::time::timeout(
                        Duration::from_secs(10),
                        net::send_objects(&s, label, new),
                    )
                    .await;
                    if !matches!(sent, Ok(Ok(()))) {
                        tracing::debug!("carrying a persona's log to {}", short(&s.peer_static()));
                    }
                });
            }
        }
    }
    // what the person's other devices carried here, to the service
    let theirs: Vec<Vec<u8>> = {
        let have: HashSet<EntryId> = mine
            .iter()
            .filter_map(|b| IdentityEntry::decode(b).ok())
            .map(|e| e.id())
            .collect();
        let core = d.core();
        core.others
            .get(&p.identity)
            .map(|o| {
                o.log
                    .entries()
                    .filter(|e| !have.contains(&e.id()))
                    .map(IdentityEntry::encode)
                    .collect()
            })
            .unwrap_or_default()
    };
    if !theirs.is_empty() {
        let r = h
            .on(move |pd| async move { pd.ingest(label, theirs, Access::Full).map(|_| ()) })
            .await;
        if let Err(e) = r {
            tracing::debug!("giving persona {} its log: {e:#}", short(&p.identity));
        }
    }
}

/// The persona's spaces its service here has opened, each with the ids it
/// holds: its account and the spaces its purpose made.
fn service_spaces(h: &Helper) -> Vec<([u8; 32], HashSet<[u8; 32]>)> {
    let pc = h.d.core();
    pc.spaces
        .iter()
        .filter(|(_, x)| x.space.is_some())
        .map(|(l, x)| (*l, x.set.iter().copied().collect()))
        .collect()
}

/// The objects of `label` that `core` holds, but for `skip`.
fn objects_of(
    core: &crate::core::Core,
    label: &[u8; 32],
    skip: &HashSet<[u8; 32]>,
) -> Vec<Vec<u8>> {
    core.set(label)
        .iter()
        .filter(|id| !skip.contains(*id))
        .filter_map(|id| core.get(label, id))
        .collect()
}

/// What this device last offered each persona's service of a space it
/// holds sealed and does not know to be the persona's: by persona and
/// label, how many objects it held then. Offered again once it holds more.
static OFFERED: Mutex<Option<Offered>> = Mutex::new(None);

/// By persona and label, how many objects of it were offered.
type Offered = HashMap<([u8; 32], [u8; 32]), usize>;

/// Carries the persona's spaces between its service here and the person's
/// own devices (D274): what the service holds, this device holds too,
/// sealed among its person's spaces, and sends what is new to its devices
/// in touch; what they carried here goes to the service. A space this
/// device holds sealed that its service does not hold yet is given to it
/// where its keys open it, as its account and its relationships, which
/// can come here from another device before this one acts as the persona.
pub async fn carry_spaces(d: &Arc<Daemon>, p: &account::PersonaRecord, h: &Arc<Helper>) {
    let theirs = service_spaces(h);
    for (label, ids) in &theirs {
        // the service's, kept here and sent to the person's devices
        let held: HashSet<[u8; 32]> = d.core().set(label).iter().copied().collect();
        let new: Vec<Vec<u8>> = if ids.iter().any(|i| !held.contains(i)) {
            objects_of(&h.d.core(), label, &held)
        } else {
            Vec::new()
        };
        if !new.is_empty() {
            let kept = {
                let mut core = d.core();
                core.ingest_space(*label, &new)
            };
            match kept {
                Ok(_) => send_own(d, *label, new),
                Err(e) => tracing::debug!(
                    "keeping persona {}'s space {}: {e:#}",
                    short(&p.identity),
                    short(label)
                ),
            }
        }
        // what the person's devices carried here, to the service
        let more = {
            let core = d.core();
            match core.set(label).iter().any(|i| !ids.contains(i)) {
                true => objects_of(&core, label, ids),
                false => Vec::new(),
            }
        };
        give(p, h, *label, more).await;
    }
    // a space carried here that the service does not hold yet
    let known: HashSet<[u8; 32]> = theirs.iter().map(|(l, _)| *l).collect();
    let sealed: Vec<([u8; 32], usize)> = {
        let core = d.core();
        core.spaces
            .iter()
            .filter(|(l, x)| x.space.is_none() && !known.contains(*l))
            .map(|(l, x)| (*l, x.set.iter().count()))
            .collect()
    };
    for (label, n) in sealed {
        let fresh = {
            let mut o = OFFERED.lock().unwrap_or_else(|e| e.into_inner());
            let o = o.get_or_insert_with(HashMap::new);
            o.insert((p.identity, label), n) != Some(n)
        };
        if !fresh {
            continue;
        }
        let objects = objects_of(&d.core(), &label, &HashSet::new());
        if h.d.core().could_open(&label, &objects) {
            give(p, h, label, objects).await;
        }
    }
}

/// Gives the persona's service objects of one of its spaces.
async fn give(p: &account::PersonaRecord, h: &Arc<Helper>, label: [u8; 32], objects: Vec<Vec<u8>>) {
    if objects.is_empty() {
        return;
    }
    let r = h
        .on(move |pd| async move {
            tokio::task::spawn_blocking(move || pd.ingest(label, objects, Access::Full).map(|_| ()))
                .await?
        })
        .await;
    if let Err(e) = r {
        tracing::debug!(
            "giving persona {} its space {}: {e:#}",
            short(&p.identity),
            short(&label)
        );
    }
}

/// Sends objects of `label` to each of the person's devices in touch.
fn send_own(d: &Arc<Daemon>, label: [u8; 32], objects: Vec<Vec<u8>>) {
    for s in d.own_sessions() {
        let objects = objects.clone();
        tokio::spawn(async move {
            let sent = tokio::time::timeout(
                Duration::from_secs(10),
                net::send_objects(&s, label, objects),
            )
            .await;
            if !matches!(sent, Ok(Ok(()))) {
                tracing::debug!("carrying a persona's space to {}", short(&s.peer_static()));
            }
        });
    }
}

/// Takes off this device what it held sealed for a persona its service
/// held: the persona's spaces, once it is burned.
fn drop_carried(d: &Arc<Daemon>, h: &Helper) {
    let labels: Vec<[u8; 32]> = service_spaces(h).into_iter().map(|(l, _)| l).collect();
    let mut core = d.core();
    for l in labels {
        if core.spaces.get(&l).is_some_and(|x| x.space.is_none()) {
            core.drop_held(&l);
        }
    }
}

/// Before confirming (`identity.md#guardian-decisions`, the chain rule):
/// reconciles the persona's log and its account with each of the person's
/// own devices in touch, briefly, waiting for none that cannot be reached,
/// and gives the service what came.
pub async fn sync_before_confirming(d: &Arc<Daemon>, p: &account::PersonaRecord, h: &Arc<Helper>) {
    carry_log(d, p, h).await;
    carry_spaces(d, p, h).await;
    let labels: Vec<[u8; 32]> = std::iter::once(identity_log_label(&p.identity))
        .chain(h.d.core().account_id())
        .collect();
    for s in d.own_sessions() {
        for l in &labels {
            let r = tokio::time::timeout(Duration::from_secs(10), net::reconcile(d, &s, *l)).await;
            if !matches!(r, Ok(Ok(()))) {
                tracing::debug!("syncing a persona with {}", short(&s.peer_static()));
            }
        }
    }
    carry_log(d, p, h).await;
    carry_spaces(d, p, h).await;
}

/// The identity whose log `objects` are entries of, if the log's label is
/// `label`.
pub fn log_of_label(objects: &[Vec<u8>], label: &[u8; 32]) -> Option<[u8; 32]> {
    objects
        .iter()
        .filter_map(|b| IdentityEntry::decode(b).ok())
        .map(|e| e.identity())
        .find(|id| identity_log_label(id) == *label)
}

/// How many devices act as the persona, as its log held here names them:
/// every key in effect but its root.
pub fn device_count(log: &cardinal_identity::IdentityLog) -> u64 {
    let st = log.state();
    st.keys
        .keys()
        .filter(|k| {
            st.power(k)
                .is_some_and(|p| p != cardinal_identity::Power::Root)
        })
        .count() as u64
}
