//! Light holders (`state.md#light-holders`): a device short on room holds
//! a space from a checkpoint of its own, and what follows it, keeping of
//! the history before it only what validity needs and the sealed ids.
//!
//! **Whose word.** The account says which of the person's devices are
//! light in which space: field 4 of this device's placement under the
//! space's node (`profiles.md#account`). `cardinal2 light <space> on` writes
//! it, creating the space node and the placement where there is none, and
//! `off` clears it.
//!
//! **Who writes checkpoints, and when (the policy).** The light device
//! itself, as it starts, while it still holds the whole history, or the
//! state at its last checkpoint and everything since: it writes a
//! `checkpoint` of the state at its valid heads, on them, and starts there.
//! Again whenever [`RETRIM`] entries have come since its checkpoint, the
//! same way, so what it holds whole stays bounded. A person whose role
//! there does not let them write keeps a checkpoint of their own, written
//! nowhere (`DEVIATIONS.md`). No other device has to do anything: every
//! full device of the person is a full holder already.
//!
//! **Starting from another device's checkpoint.** Where a valid
//! checkpoint of this person's, written by any of their devices, gives its
//! state blob (field 3) and has fewer than [`RETRIM`] entries after it, the
//! device starts there instead: it fetches the blob, checks it against
//! the state root (field 2), and starts from it without working the state
//! out itself. What it needs of the history before the checkpoint to judge
//! what comes after it still comes by reconciling, as for any holder.
//!
//! **When it fetches.** When its state may no longer be the space's
//! ([`Stale`]), and when its person makes it full again:
//! what it holds by id leaves its set, reconciling with any holder fetches
//! it, and once all of it is here the device is a full holder again. Where
//! its person still wants it light, the next pass starts it again from a
//! new checkpoint.
//!
//! **The warning.** A space none of the person's devices holds whole has
//! no full holder of theirs: `light` says so (`no_full_holder`), and the
//! service says it in its log whenever it makes a device light there.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use cardinal_encoding::Record;
use cardinal_identity::EntryId;
use cardinal_space::{account, SpaceId, Stale};

use crate::api::typed::Reference;
use crate::api::{LightArgs, LightReply};
use crate::daemon::Daemon;

/// How many entries held whole after its checkpoint make a light holder
/// start again from a new one.
pub const RETRIM: usize = 1024;

/// The spaces the account says this device is a light holder of, by
/// whether it is.
fn wanted(d: &Daemon) -> HashMap<SpaceId, bool> {
    let core = d.core();
    let me = d.keys.key();
    let Some(acc) = core.account().and_then(|h| h.space.as_ref()) else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for rec in account::spaces(acc.state()) {
        for p in rec.placements.iter().filter(|p| p.device == me) {
            let e = out.entry(rec.space).or_insert(false);
            *e |= p.light;
        }
    }
    out
}

/// The names of the person's devices that hold `space` whole, as the
/// account says: each but those whose placement there says light.
fn full_holders(d: &Daemon, space: &SpaceId) -> Vec<String> {
    let core = d.core();
    let Some(acc) = core.account().and_then(|h| h.space.as_ref()) else {
        return Vec::new();
    };
    let st = acc.state();
    let light: Vec<[u8; 32]> = account::spaces(st)
        .into_iter()
        .filter(|r| r.space == *space)
        .flat_map(|r| r.placements)
        .filter(|p| p.light)
        .map(|p| p.device)
        .collect();
    account::devices(st)
        .into_iter()
        .filter(|dev| !light.contains(&dev.key))
        .map(|dev| dev.name)
        .collect()
}

/// One pass over the spaces held: each this device should be light in
/// and is not becomes so, each whose state may no longer be the space's,
/// or that should be full again, fetches its whole history, and each with
/// [`RETRIM`] entries since its checkpoint starts again from a new one.
pub fn tick(d: &Arc<Daemon>) {
    let wanted = wanted(d);
    let mut written: Vec<(SpaceId, Vec<Vec<u8>>)> = Vec::new();
    let mut fetching: Vec<SpaceId> = Vec::new();
    let mut starting: Vec<(SpaceId, EntryId, Record)> = Vec::new();
    {
        let mut core = d.core();
        let ids: Vec<SpaceId> = core.spaces.keys().copied().collect();
        for id in ids {
            let want = wanted.get(&id).copied().unwrap_or(false);
            let h = &core.spaces[&id];
            let Some(sp) = h.space.as_ref() else {
                continue;
            };
            let light = sp.light();
            let busy = h.fetching;
            let step = match (want, light) {
                (true, None) if !busy && !sp.ended() && !sp.heads().is_empty() => Step::Start,
                (true, Some(l)) if l.stale.is_some() && !busy => Step::Fetch,
                (true, Some(l)) if l.stale.is_none() && !busy => {
                    let since = sp.dag().len().saturating_sub(l.before);
                    if since >= RETRIM && !sp.ended() {
                        Step::Start
                    } else {
                        Step::Nothing
                    }
                }
                (false, Some(_)) if !busy => Step::Fetch,
                _ => Step::Nothing,
            };
            // another device of this person's checkpoint, where there is
            // one to start from, before one of its own
            let received = match step {
                Step::Start => core
                    .received_checkpoint(&id, RETRIM)
                    .filter(|(cp, _)| !lock(&REFUSED).contains(&(id, *cp))),
                _ => None,
            };
            if let Some((cp, blob)) = received {
                if !lock(&STARTING).contains(&id) {
                    lock(&STARTING).push(id);
                    starting.push((id, cp, blob));
                }
                continue;
            }
            match step {
                Step::Nothing => {}
                Step::Start => match core.go_light(&*d.store, &id) {
                    Ok(w) => {
                        tracing::info!(
                            "space {}: a light holder from a checkpoint now",
                            crate::core::short(&id)
                        );
                        written.push((id, w));
                    }
                    Err(e) => tracing::warn!(
                        "space {}: cannot start from a checkpoint: {e:#}",
                        crate::core::short(&id)
                    ),
                },
                Step::Fetch => {
                    if core.fetch_whole(&id) {
                        fetching.push(id);
                    }
                }
            }
        }
    }
    for (id, w) in written {
        if full_holders(d, &id).is_empty() {
            tracing::warn!(
                "space {}: none of your devices holds it whole now; if nobody else does, its \
                 history is lost with them",
                crate::core::short(&id)
            );
        }
        d.push(&id, w);
    }
    for (id, cp, blob) in starting {
        let d2 = d.clone();
        d.rt.spawn_blocking(move || {
            start_from(&d2, &id, &cp, &blob);
            lock(&STARTING).retain(|s| *s != id);
        });
    }
    for id in fetching {
        let d2 = d.clone();
        tokio::spawn(async move {
            for s in holders(&d2, &id) {
                let done = tokio::time::timeout(
                    std::time::Duration::from_secs(60),
                    crate::net::reconcile(&d2, &s, id),
                )
                .await;
                if !matches!(done, Ok(Ok(()))) {
                    tracing::debug!("space {}: fetching the history", crate::core::short(&id));
                }
            }
        });
    }
    d.bump();
}

/// The spaces starting from another device's checkpoint now.
static STARTING: Mutex<Vec<SpaceId>> = Mutex::new(Vec::new());

/// The checkpoints a light holder could not start from: their state blob
/// could not be fetched, or did not match their state root. It writes one
/// of its own instead.
static REFUSED: Mutex<Vec<(SpaceId, EntryId)>> = Mutex::new(Vec::new());

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Starts as a light holder of `space` from `checkpoint`, another device
/// of this person's, fetching its state blob (`state.md#light-holders`):
/// from this device's store, or this person's devices or the space's
/// members in touch. Where the blob cannot be had, or does not match the
/// state root, the checkpoint is not tried again, and the next pass
/// writes one of this device's own.
fn start_from(d: &Arc<Daemon>, space: &SpaceId, checkpoint: &EntryId, blob: &Record) {
    let got = crate::following::fetch_blob(d, blob);
    let done = got.and_then(|bytes| d.core().go_light_from(space, checkpoint, &bytes));
    match done {
        Ok(()) => {
            tracing::info!(
                "space {}: a light holder from another of your devices' checkpoint now",
                crate::core::short(space)
            );
            if full_holders(d, space).is_empty() {
                tracing::warn!(
                    "space {}: none of your devices holds it whole now; if nobody else does, \
                     its history is lost with them",
                    crate::core::short(space)
                );
            }
        }
        Err(e) => {
            tracing::warn!(
                "space {}: cannot start from another of your devices' checkpoint: {e:#}",
                crate::core::short(space)
            );
            lock(&REFUSED).push((*space, *checkpoint));
        }
    }
    d.bump();
}

/// The sessions with devices that may hold `space`: this person's own
/// other devices, and those of its other members in touch.
fn holders(d: &Daemon, space: &SpaceId) -> Vec<cardinal_link::Session> {
    let members: Vec<[u8; 32]> = {
        let core = d.core();
        let me = core.identity.as_ref().map(|i| i.id());
        let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
        sp.map(|sp| {
            sp.present()
                .into_iter()
                .filter(|m| Some(*m) != me)
                .collect()
        })
        .unwrap_or_default()
    };
    let mut out = d.own_sessions();
    for (who, s) in d.contacts_in_touch() {
        if members.contains(&who) {
            out.push(s);
        }
    }
    out
}

enum Step {
    Nothing,
    Start,
    Fetch,
}

/// Records in the account whether this device is a light holder of
/// `space`: its placement there, made where there is none.
fn record(d: &Arc<Daemon>, space: &SpaceId, on: bool) -> anyhow::Result<()> {
    let me = d.keys.key();
    let (acc, rec) = {
        let core = d.core();
        let acc = core
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("no account space here yet"))?;
        let st = core.spaces[&acc]
            .space
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("the account space is not open yet"))?
            .state();
        let rec = account::spaces(st).into_iter().find(|r| r.space == *space);
        (acc, rec)
    };
    let retention = crate::setup::retention(&d.config(), space);
    // history for a number of days says how many, or is no placement
    let days = crate::setup::history_days(&d.config(), space);
    let mine = rec
        .as_ref()
        .and_then(|r| r.placements.iter().find(|p| p.device == me).cloned());
    let ops = match (rec, mine) {
        (Some(_), Some(p)) if p.light == on => Vec::new(),
        (Some(_), Some(p)) => vec![account::set_field(p.node, 4, on)],
        (Some(r), None) => vec![account::create_placement_keeping(
            r.node, &me, retention, days, None, on,
        )],
        (None, _) if !on => Vec::new(),
        // no local name: the person gave it none, and one given here would
        // be what an application is told the space is called
        (None, _) => vec![
            account::create_space(space, ""),
            account::create_placement_under(0, &me, retention, days, on),
        ],
    };
    if !ops.is_empty() {
        d.write_and_push(&acc, ops)?;
    }
    Ok(())
}

/// `light`: this device a light holder of a space, or a full one again,
/// and what it is there now.
pub fn answer(d: &Arc<Daemon>, a: &LightArgs) -> anyhow::Result<LightReply> {
    let space = match a.space.as_ref() {
        Some(Reference::Typed(t)) if t.is_empty() => anyhow::bail!("name a space"),
        Some(s) => crate::control::space_held_ref(d, s.as_ref())?,
        None => anyhow::bail!("name a space"),
    };
    if let Some(on) = a.on {
        record(d, &space, on)?;
        tick(d);
    }
    Ok(report(d, &space))
}

/// What this device is to `space`.
pub fn report(d: &Daemon, space: &SpaceId) -> LightReply {
    let light = wanted(d).get(space).copied().unwrap_or(false);
    let full = full_holders(d, space);
    let core = d.core();
    let h = core.spaces.get(space);
    let sp = h.and_then(|h| h.space.as_ref());
    let status = sp.and_then(|s| s.light());
    let stale = status.as_ref().and_then(|l| l.stale).map(|s| {
        match s {
            Stale::NotAfter(_) => "not after",
            Stale::Validity(_) => "validity",
            Stale::Succeeded => "succeeded",
        }
        .to_owned()
    });
    LightReply {
        space: *space,
        light,
        started: status.is_some(),
        checkpoint: status.as_ref().and_then(|l| l.checkpoint),
        entries: sp.map_or(0, |s| s.sealed_entries().count() as u64),
        skeletons: status.as_ref().map_or(0, |l| l.skeletons as u64),
        by_id: status.as_ref().map_or(0, |l| l.by_id as u64),
        bytes: h.map_or(0, |h| h.bytes_here()),
        stale,
        fetching: h.is_some_and(|h| h.fetching),
        no_full_holder: full.is_empty(),
        full_holders: full,
    }
}
