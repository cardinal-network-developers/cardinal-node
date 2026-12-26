//! Storing for a trusted contact, as the two people agree it (D331,
//! `hosts.md#storing-for-a-contact`).
//!
//! A person offers, in the relationship they share, to keep a trusted
//! contact's data on some of their devices, sealed: each device's grant
//! says how much it keeps at most, and how long it goes on keeping what it
//! is told to let go. The contact says yes there; either ends it there, at
//! any time; nothing undoes an end. It is an offer of its own beside the
//! one to host them for reach (`hosting.rs`): a yes to one is no yes to the
//! other.
//!
//! What a device that stores does is in [`crate::stored`], and how a
//! person's own devices fill it in [`crate::filling`].

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use cardinal_identity::KeyId;
use cardinal_space::grant::{Endpoint, Grant, Quota, STORAGE};
use cardinal_space::relationship::{self, Hosting};
use cardinal_space::{NodeId, SpaceId, SpaceOp};

use crate::api::{self, Ref};
use crate::core::{short, Core};
use crate::daemon::Daemon;
use crate::hosting::{after_message, can_host, device_name, offers_in, signed_grants_in, Able};

/// How long a device goes on keeping what it is told to let go, unless its
/// person says otherwise.
pub const RETENTION_DAYS: u64 = 30;
/// Bytes a day a device serves the members of a contact's spaces, unless
/// its person says otherwise.
pub const SERVED_BYTES: u64 = 1_000_000_000;

/// What the person offered is told, before a yes, that the devices see.
pub const SEES: &str = "Each of these devices keeps a copy of your things, locked: nobody there \
     can open it. The device sees how much you keep, how many spaces you have and how big the \
     history of each is, when things change, and the addresses your devices come from; never \
     names, contents, or who is in a space. If it stores for someone else you share a space \
     with, it can tell that you share it. They may stop at any time.";
/// What the person who offers is told, before they do.
pub const KEEPS: &str =
    "Your device keeps their things locked. You cannot look at them, so you go \
     by knowing this person. Where they name your device in a space, the people in it learn its \
     address and fetch from it, and your device sees where they come from and what they fetch.";

/// Whether a grant is one to store: the storage role and no other, how much
/// it keeps at most, and how long it keeps what it lets go. Any other under
/// an offer to store is malformed, and serves nothing.
fn stores(g: &Grant) -> bool {
    g.services == [STORAGE] && g.storage_bytes.is_some() && g.retention_days.is_some()
}

/// The grants of an offer to store that hold.
fn grants_in(core: &Core, host: &[u8; 32], served: &[u8; 32], h: &Hosting) -> Vec<(NodeId, Grant)> {
    let mut gs = signed_grants_in(core, host, served, h);
    gs.retain(|(_, g)| stores(g));
    gs
}

fn all_in(core: &Core) -> Vec<([u8; 32], SpaceId, bool, Hosting)> {
    offers_in(core, relationship::storings)
}

/// A contact this device stores for, or did.
#[derive(Clone, Debug)]
pub(crate) struct For {
    pub who: [u8; 32],
    pub space: SpaceId,
    pub node: NodeId,
    pub grant: Grant,
    /// It stores for them now. Otherwise it ended, or this person no longer
    /// trusts them.
    pub active: bool,
}

/// The contacts this device stores for, or did: for each, the offer that
/// stands, else the last one they said yes to.
pub(crate) fn stored_for_in(core: &Core, here: &[u8; 32]) -> Vec<For> {
    let Some(me) = core.me() else {
        return Vec::new();
    };
    let mut out: Vec<For> = Vec::new();
    for (who, space, trusted, h) in all_in(core) {
        if h.host != me || !h.accepted {
            continue;
        }
        for (node, grant) in grants_in(core, &me, &who, &h) {
            if grant.link_key.x25519() != here {
                continue;
            }
            let one = For {
                who,
                space,
                node,
                grant,
                active: trusted && !h.ended,
            };
            match out.iter_mut().find(|o| o.who == who) {
                Some(o) if o.active && !one.active => {}
                Some(o) => *o = one,
                None => out.push(one),
            }
        }
    }
    out
}

/// The grants by which this person's devices store for `who`: those that
/// stand, else those of the last agreement that ended.
pub(crate) fn given_to(core: &Core, who: &[u8; 32]) -> Vec<Grant> {
    let me = core.me().unwrap_or_default();
    let ours: Vec<Hosting> = all_in(core)
        .into_iter()
        .filter(|(w, _, _, h)| w == who && h.host == me && h.accepted)
        .map(|(_, _, _, h)| h)
        .collect();
    let stands = ours.iter().rfind(|h| !h.ended).or(ours.last());
    let grants = stands.map(|h| grants_in(core, &me, who, h));
    let grants = grants.unwrap_or_default().into_iter();
    grants.map(|(_, g)| g).collect()
}

/// A device of a contact's that stores for this person now.
#[derive(Clone, Debug)]
pub(crate) struct By {
    pub who: [u8; 32],
    /// The relationship the agreement is in.
    pub space: SpaceId,
    pub grant: Grant,
}

impl By {
    pub fn key(&self) -> [u8; 32] {
        *self.grant.link_key.x25519()
    }

    pub fn limit(&self) -> u64 {
        self.grant.storage_bytes.unwrap_or(0)
    }
}

/// The contacts' devices that store for this person now.
pub(crate) fn stored_by_in(core: &Core) -> Vec<By> {
    let Some(me) = core.me() else {
        return Vec::new();
    };
    let mut out: Vec<By> = Vec::new();
    for (who, space, trusted, h) in all_in(core) {
        if h.host != who || !h.accepted || h.ended || !trusted {
            continue;
        }
        for (_, grant) in grants_in(core, &who, &me, &h) {
            let by = By { who, space, grant };
            // a later offer from the same device takes the place of one before
            out.retain(|o| o.key() != by.key());
            out.push(by);
        }
    }
    out
}

/// The static keys of every contact's device that stores for this person or
/// did: it gives back what it still keeps.
pub(crate) fn ever_by_in(core: &Core) -> HashSet<[u8; 32]> {
    let Some(me) = core.me() else {
        return HashSet::new();
    };
    let mut out = HashSet::new();
    for (who, _, _, h) in all_in(core) {
        if h.host == who && h.accepted {
            let gs = grants_in(core, &who, &me, &h);
            out.extend(gs.iter().map(|(_, g)| *g.link_key.x25519()));
        }
    }
    out
}

/// Who ended what this person stored for `who`, if it was accepted once and
/// nothing stands now.
pub(crate) fn ended_in(core: &Core, who: &[u8; 32]) -> Option<[u8; 32]> {
    let me = core.me()?;
    let theirs = all_in(core).into_iter();
    let all: Vec<Hosting> = theirs
        .filter(|(w, _, _, h)| w == who && h.host == me && h.accepted)
        .map(|(_, _, _, h)| h)
        .collect();
    match all.iter().any(|h| !h.ended) {
        true => None,
        false => all.last()?.ended_by,
    }
}

/// What of an agreement to store each side writes again in a relationship
/// that moved, as for hosting (`contact.md#moving-a-relationship`): a yes
/// where they had said yes, and with `all` the offer that stands, with its
/// grants.
pub(crate) fn standing_ops(
    was: &cardinal_space::Space,
    now: &cardinal_space::Space,
    me: &[u8; 32],
    them: &[u8; 32],
    all: bool,
) -> Vec<SpaceOp> {
    let (before, after) = (relationship::storings(was), relationship::storings(now));
    let mut ops = Vec::new();
    let said_yes = |h: &Hosting| h.host == *them && h.accepted && !h.ended;
    if before.iter().any(said_yes) {
        for h in &after {
            if h.host == *them && !h.accepted && !h.ended {
                ops.push(relationship::create_host_accept(h.offer));
            }
        }
    }
    let offered = before.iter().rfind(|h| h.host == *me && !h.ended);
    if let Some(h) = offered.filter(|_| all && !after.iter().any(|a| a.host == *me)) {
        let grants: Vec<Vec<u8>> = h.serving.iter().map(|(_, g)| g.clone()).collect();
        if !grants.is_empty() {
            ops.extend(relationship::create_storage_offer(&grants));
        }
    }
    ops
}

/// Keeps this device's grants to store at the addresses it can be reached
/// at now, as a host keeps its own; and ends every agreement to store with
/// someone no longer trusted, whichever of the two stores.
pub(crate) fn keep_current(d: &Arc<Daemon>) {
    let here = *d.keys.link.public_key().x25519();
    let (untrusted, serving) = {
        let core = d.core();
        let ends: Vec<(SpaceId, NodeId)> = all_in(&core)
            .into_iter()
            .filter(|(_, _, trusted, h)| !trusted && !h.ended)
            .map(|(_, space, _, h)| (space, h.offer))
            .collect();
        (ends, stored_for_in(&core, &here))
    };
    for (space, offer) in untrusted {
        match d.write_and_push(&space, vec![relationship::create_host_end(offer)]) {
            Ok(_) => tracing::info!(
                "{} ends storing between this person and someone no longer trusted",
                short(&space)
            ),
            Err(e) => tracing::debug!("ending an offer to store: {e:#}"),
        }
    }
    let own = crate::host::own_grant(d).filter(|g| g.endpoints.iter().any(Endpoint::usable));
    // never a host name alone (D142)
    let own = own.and_then(|g| d.names.beside_known(&g.endpoints));
    let endpoints = own.unwrap_or_default();
    for f in serving.into_iter().filter(|f| f.active) {
        if f.grant.endpoints == endpoints {
            continue;
        }
        let grant = Grant {
            endpoints: endpoints.clone(),
            ..f.grant
        };
        let Ok(signed) = grant.sign(&*d.keys.signing) else {
            continue;
        };
        let op = relationship::set_host_serving(f.node, &signed);
        if let Err(e) = d.write_and_push(&f.space, vec![op]) {
            tracing::debug!("keeping a grant to store for {}: {e:#}", short(&f.who));
        }
    }
}

/// How often to look at what storing asks of this device.
const LOOK_EVERY: Duration = Duration::from_secs(10);

/// Keeps storing going, both ways, whenever something may have changed.
pub fn start(d: Arc<Daemon>) {
    tokio::spawn(async move {
        let mut changed = d.changed.subscribe();
        let mut every = tokio::time::interval(LOOK_EVERY);
        loop {
            tokio::select! {
                _ = every.tick() => {}
                _ = changed.changed() => {}
                _ = d.storing.poke.notified() => {}
            }
            if d.core().identity.is_none() {
                continue;
            }
            keep_current(&d);
            crate::stored::keep(&d).await;
            let host = d.config().host;
            d.endpoint
                .set_allow_restore(host || crate::returning::answers(&d));
            crate::filling::look(&d);
            crate::old::look(&d);
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
}

// ---- What the person asks ----

/// What a person sets of an offer to store; what is left out stays as it
/// is, or is the default on a new offer.
#[derive(Clone, Copy, Debug, Default)]
pub struct Terms {
    /// The most each device keeps, in bytes. A new offer has to say.
    pub bytes: Option<u64>,
    /// Megabytes a day each device serves the members of their spaces.
    pub serve_mb: Option<u64>,
    /// Days it goes on keeping what it is told to let go.
    pub days: Option<u64>,
}

fn me(d: &Daemon) -> anyhow::Result<[u8; 32]> {
    d.core()
        .me()
        .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone"))
}

/// The devices named, of those that can store; an error for one that
/// cannot.
fn named(d: &Daemon, able: &[Able], names: &[String]) -> anyhow::Result<Vec<Able>> {
    let one = |name: &String| {
        let found = able
            .iter()
            .find(|a| device_name(d, &a.key).eq_ignore_ascii_case(name));
        found.cloned().ok_or_else(|| {
            anyhow::anyhow!(
                "{name} cannot store for anyone now: it is not plugged in on a network that is \
                 not metered, and it is not a host"
            )
        })
    };
    names.iter().map(one).collect()
}

/// Offers to store for a trusted contact on this person's devices that can
/// (`devices`, by name; all of them if none is named). Where an offer
/// stands, adds the devices named and sets what `terms` gives on all of
/// them, with no new yes.
pub fn offer(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    devices: &[String],
    terms: Terms,
) -> anyhow::Result<api::StoreOfferReply> {
    let contact = crate::contacts::find_ref(d, who)?;
    let name = &contact.petname;
    anyhow::ensure!(
        contact.connects(),
        "you can only store for someone you trust: trust {name} first"
    );
    let me = me(d)?;
    let able = can_host(d);
    let standing = standing_offer(d, &me, &contact.identity);
    let have: Vec<(NodeId, Grant)> = standing.as_ref().map_or_else(Vec::new, |(_, h)| {
        grants_in(&d.core(), &me, &contact.identity, h)
    });
    let chosen = match (devices.is_empty(), &standing) {
        (true, Some(_)) => Vec::new(),
        (true, None) => {
            anyhow::ensure!(!able.is_empty(), "{WHY_NOT}");
            able
        }
        (false, _) => named(d, &able, devices)?,
    };
    let was = have.first().map(|(_, g)| g);
    let bytes = terms.bytes.or(was.and_then(|g| g.storage_bytes));
    let bytes = bytes.ok_or_else(|| {
        anyhow::anyhow!("say how much room each device may give {name}, such as 100 GB")
    })?;
    anyhow::ensure!(
        bytes > 0 && bytes < 1 << 60,
        "{bytes} bytes is not an amount of room a device can give"
    );
    let days = terms.days.or(was.and_then(|g| g.retention_days));
    let days = days.unwrap_or(RETENTION_DAYS);
    anyhow::ensure!(
        (1..=36_500).contains(&days),
        "a device keeps what it lets go of for at least a day, and at most 36500"
    );
    let served = match terms.serve_mb {
        Some(mb) => crate::hosting::relay_bytes(mb)?,
        None => was
            .and_then(|g| g.quota.as_ref()?.relay_bytes)
            .unwrap_or(SERVED_BYTES),
    };
    let grant_for = |endpoints: &[Endpoint], link_key: &cardinal_crypto::HybridPublicKey| {
        let grant = Grant {
            host: me,
            served: contact.identity,
            services: vec![STORAGE],
            quota: Some(Quota {
                relay_bytes: Some(served),
                ..Quota::default()
            }),
            storage_bytes: Some(bytes),
            retention_days: Some(days),
            endpoints: endpoints.to_vec(),
            link_key: link_key.clone(),
        };
        let signed = grant.sign(&*d.keys.signing);
        signed.map(|signed| (grant, signed))
    };
    let mut ops = Vec::new();
    match &standing {
        None => {
            let mut signed = Vec::new();
            for a in &chosen {
                signed.push(grant_for(&a.endpoints, &a.link_key)?.1);
            }
            ops = relationship::create_storage_offer(&signed);
        }
        Some((_, h)) => {
            for (node, g) in &have {
                let (new, signed) = grant_for(&g.endpoints, &g.link_key)?;
                if new != *g {
                    ops.push(relationship::set_host_serving(*node, &signed));
                }
            }
            for a in &chosen {
                if !have.iter().any(|(_, g)| g.link_key == a.link_key) {
                    let (_, signed) = grant_for(&a.endpoints, &a.link_key)?;
                    ops.push(relationship::create_host_serving(h.offer, &signed));
                }
            }
        }
    }
    if !ops.is_empty() {
        d.write_and_push(&contact.space, ops)?;
    }
    let shown = list(d).storing;
    let on = shown
        .into_iter()
        .rfind(|s| s.mine && !s.ended && s.who == contact.identity)
        .map(|s| s.devices)
        .unwrap_or_default();
    Ok(api::StoreOfferReply {
        on,
        sees: SEES.into(),
        keeps: KEEPS.into(),
        bytes,
        days,
    })
}

/// This person's offer to store for `who` that has not ended, if any.
fn standing_offer(d: &Daemon, me: &[u8; 32], who: &[u8; 32]) -> Option<(SpaceId, Hosting)> {
    all_in(&d.core())
        .into_iter()
        .filter(|(w, _, _, h)| w == who && h.host == *me && !h.ended)
        .map(|(_, space, _, h)| (space, h))
        .next_back()
}

/// The person says yes to a contact's offer to store for them.
pub fn accept(d: &Arc<Daemon>, who: Ref<'_>) -> anyhow::Result<api::StoreAcceptReply> {
    let contact = crate::contacts::find_ref(d, who)?;
    let name = &contact.petname;
    anyhow::ensure!(contact.connects(), "you do not trust {name}");
    let me = me(d)?;
    let (space, offer, usable) = {
        let core = d.core();
        all_in(&core)
            .into_iter()
            .filter(|(w, _, _, h)| *w == contact.identity && h.host == *w && !h.ended)
            .map(|(w, space, _, h)| {
                let usable = !grants_in(&core, &w, &me, &h).is_empty();
                (space, h, usable)
            })
            .next_back()
            .ok_or_else(|| anyhow::anyhow!("{name} has not offered to store for you"))?
    };
    anyhow::ensure!(
        usable || offer.accepted,
        "{name}'s offer to store for you names no device that can: ask them to offer it again"
    );
    if !offer.accepted {
        d.write_and_push(&space, vec![relationship::create_host_accept(offer.offer)])?;
    }
    Ok(api::StoreAcceptReply { sees: SEES.into() })
}

/// Which of the two an end is for, where each may store for the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// What this person stores for the contact.
    Mine,
    /// What the contact stores for this person.
    Theirs,
}

/// Either side ends storing, or an offer not yet answered. With `delete`,
/// what this device keeps for the contact is deleted now, not when its days
/// are up: a device is its own person's, and nobody can be made to go on.
pub fn end(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    whose: Option<Whose>,
    delete: bool,
) -> anyhow::Result<api::StoreEndReply> {
    let contact = crate::contacts::find_ref(d, who)?;
    let name = &contact.petname;
    let me = me(d)?;
    let open: Vec<(SpaceId, Hosting)> = all_in(&d.core())
        .into_iter()
        .filter(|(w, _, _, h)| *w == contact.identity && !h.ended)
        .map(|(_, space, _, h)| (space, h))
        .collect();
    let mine = open.iter().any(|(_, h)| h.host == me);
    let theirs = open.iter().any(|(_, h)| h.host == contact.identity);
    let whose = match whose {
        Some(w) => w,
        None if mine && theirs => anyhow::bail!(
            "you and {name} each store for the other: say whether to end what you store for \
             them, or what they store for you"
        ),
        None if theirs && !delete => Whose::Theirs,
        None => Whose::Mine,
    };
    anyhow::ensure!(
        !delete || whose == Whose::Mine,
        "only what this device stores for {name} can be deleted here"
    );
    let host = match whose {
        Whose::Mine => me,
        Whose::Theirs => contact.identity,
    };
    let mut ended = false;
    for (space, h) in open.into_iter().filter(|(_, h)| h.host == host) {
        d.write_and_push(&space, vec![relationship::create_host_end(h.offer)])?;
        ended = true;
    }
    let deleted = match delete {
        true => d.stored.delete(&contact.identity)?,
        false => None,
    };
    anyhow::ensure!(
        ended || deleted.is_some(),
        "{}",
        match whose {
            Whose::Mine => format!("you do not store for {name}"),
            Whose::Theirs => format!("{name} does not store for you"),
        }
    );
    Ok(api::StoreEndReply { ended, deleted })
}

/// Whom this person stores for, who stores for them, and the offers
/// between, ended ones too, in the order they were offered, with the
/// devices that can store, or why none can.
pub fn list(d: &Daemon) -> api::StoringReply {
    let here = *d.keys.link.public_key().x25519();
    let (all, contacts, me, mine) = {
        let core = d.core();
        let me = core.me().unwrap_or_default();
        let all: Vec<_> = all_in(&core)
            .into_iter()
            .map(|(who, space, _, h)| {
                let served = if h.host == me { who } else { me };
                let gs = grants_in(&core, &h.host, &served, &h);
                (who, space, h, gs)
            })
            .collect();
        let mine: HashMap<[u8; 32], KeyId> =
            core.identity.as_ref().map_or_else(HashMap::new, |i| {
                let st = i.state();
                let keys = st.keys.values();
                keys.filter_map(|k| Some((*k.link_key.as_ref()?.x25519(), k.key)))
                    .collect()
            });
        (all, core.contacts(), me, mine)
    };
    let name_of = |who: &[u8; 32]| {
        contacts
            .iter()
            .find(|c| c.identity == *who)
            .map_or_else(|| short(who), |c| c.petname.clone())
    };
    let mut storing = Vec::new();
    for (who, space, h, gs) in all {
        let by_me = h.host == me;
        let served = if by_me { who } else { me };
        let devices = gs.iter().map(|(_, g)| {
            let key = *g.link_key.x25519();
            let name = match mine.get(&key) {
                Some(k) if by_me => device_name(d, k),
                _ => hex::encode(&key[..4]),
            };
            let held = match by_me {
                true if key == here => d.stored.held(&who),
                true => None,
                false => d.storing.held(&key),
            };
            api::StoringDevice {
                name,
                outside: g.endpoints.iter().any(Endpoint::usable),
                held,
            }
        });
        let devices: Vec<api::StoringDevice> = devices.collect();
        let first = gs.first().map(|(_, g)| g);
        let after = h.place.as_ref().and_then(|p| after_message(d, &space, p));
        storing.push(api::Storing {
            who,
            name: name_of(&who),
            mine: by_me,
            accepted: h.accepted,
            ended: h.ended,
            declined: h.ended && !h.accepted && h.ended_by == Some(served),
            bytes: first.and_then(|g| g.storage_bytes),
            days: first.and_then(|g| g.retention_days),
            serve_bytes: first.and_then(|g| g.quota.as_ref()?.relay_bytes),
            devices,
            sees: SEES.into(),
            keeps: KEEPS.into(),
            offered_at: h.offered_at,
            accepted_at: h.accepted_at.filter(|_| h.accepted),
            ended_at: h.ended_at,
            ended_by: h.ended_by,
            after,
        });
    }
    let can: Vec<String> = can_host(d).iter().map(|a| device_name(d, &a.key)).collect();
    let why_not = can.is_empty().then_some(WHY_NOT);
    api::StoringReply {
        storing,
        can,
        why_not: why_not.map(Into::into),
        sees: Some(SEES.into()),
        keeps: Some(KEEPS.into()),
    }
}

/// Why none of this person's devices can store for anyone now.
pub const WHY_NOT: &str = "None of your devices can store for anyone now: none is plugged in on \
     a network that is not metered, and none is a host. Leave one plugged in at home, or set up \
     a host.";

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hosting::tests::{plugged_in, Two};

    pub(crate) const GB: u64 = 1_000_000_000;

    fn storings(h: &Two) -> Vec<Hosting> {
        let core = h.d.core();
        relationship::storings(core.spaces[&h.rel].space.as_ref().unwrap())
    }

    /// This device offers to store for Bo, and he says yes.
    pub(crate) fn stores_for_bo(h: &mut Two, bytes: u64) {
        plugged_in(&h.d, true);
        let terms = Terms {
            bytes: Some(bytes),
            ..Terms::default()
        };
        offer(&h.d, Ref::Typed("Bo"), &[], terms).unwrap();
        h.bo_hears();
        let offer = storings(h).last().unwrap().offer;
        h.bo_writes(vec![relationship::create_host_accept(offer)]);
        assert!(for_bo(h).unwrap().active);
    }

    fn for_bo(h: &Two) -> Option<For> {
        let here = *h.d.keys.link.public_key().x25519();
        stored_for_in(&h.d.core(), &here).into_iter().next()
    }

    fn set(h: &Two, bytes: Option<u64>, days: Option<u64>) -> anyhow::Result<api::StoreOfferReply> {
        let terms = Terms {
            bytes,
            days,
            serve_mb: None,
        };
        offer(&h.d, Ref::Typed("Bo"), &[], terms)
    }

    /// The offer says how much room there is and how long what is let go
    /// stays; both change with no new yes; and it is no offer to host.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_offer_to_store_is_its_own_and_its_limit_changes() {
        let mut h = Two::new().await;
        plugged_in(&h.d, false);
        let none = set(&h, Some(GB), None).unwrap_err();
        assert_eq!(none.to_string(), WHY_NOT);
        plugged_in(&h.d, true);
        let how_much = set(&h, None, None).unwrap_err().to_string();
        assert!(how_much.starts_with("say how much room"), "{how_much}");
        assert!(set(&h, Some(0), None).is_err());
        assert!(set(&h, Some(GB), Some(0)).is_err());
        assert!(storings(&h).is_empty(), "nothing is offered");

        stores_for_bo(&mut h, 5 * GB);
        assert!(crate::hosting::serving(&h.d).is_empty(), "no yes to reach");
        let f = for_bo(&h).unwrap();
        assert_eq!(f.grant.services, [STORAGE]);
        assert_eq!(f.grant.storage_bytes, Some(5 * GB));
        assert_eq!(f.grant.retention_days, Some(RETENTION_DAYS));

        set(&h, Some(2 * GB), None).unwrap();
        set(&h, None, Some(7)).unwrap();
        let f = for_bo(&h).unwrap();
        assert!(f.active, "no new yes is needed");
        assert_eq!(f.grant.storage_bytes, Some(2 * GB));
        assert_eq!(f.grant.retention_days, Some(7));
        assert_eq!(storings(&h).len(), 1);

        let shown = &list(&h.d).storing[0];
        assert!(shown.mine && shown.accepted && !shown.ended);
        assert_eq!((shown.bytes, shown.days), (Some(2 * GB), Some(7)));

        end(&h.d, Ref::Typed("Bo"), None, false).unwrap();
        assert!(!for_bo(&h).unwrap().active);
        let me = h.d.core().me();
        assert_eq!(ended_in(&h.d.core(), &h.bo_id), me);
        let again = end(&h.d, Ref::Typed("Bo"), None, false).unwrap_err();
        assert_eq!(again.to_string(), "you do not store for Bo");
    }

    /// A grant that does not say all it has to, or gives more than storage,
    /// serves nothing; and storage under an offer to host serves nothing
    /// either (`hosts.md#storing-for-a-contact`).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_malformed_grant_stores_nothing() {
        let mut h = Two::new().await;
        let grant = Grant {
            host: h.bo_id,
            served: h.d.core().me().unwrap(),
            services: vec![STORAGE],
            quota: None,
            storage_bytes: Some(GB),
            retention_days: Some(30),
            endpoints: Vec::new(),
            link_key: h.bo_keys.link.public_key().clone(),
        };
        let with = |f: &dyn Fn(&mut Grant)| {
            let mut g = grant.clone();
            f(&mut g);
            g.sign(&*h.bo_keys.signing).unwrap()
        };
        let bad = [
            with(&|g| g.storage_bytes = None),
            with(&|g| g.retention_days = None),
            with(&|g| g.services = vec![5, STORAGE]),
            with(&|g| g.services = vec![5]),
        ];
        let good = with(&|_| {});
        let anew = good.clone();
        let yes = |h: &Two| {
            let bo = Ref::Typed("Bo");
            accept(&h.d, bo).map(|_| ()).map_err(|e| e.to_string())
        };
        assert_eq!(yes(&h).unwrap_err(), "Bo has not offered to store for you");
        h.bo_writes(relationship::create_storage_offer(&bad));
        assert!(yes(&h).unwrap_err().contains("names no device that can"));
        // the storage role, under an offer to host
        h.bo_writes(relationship::create_host_offer(std::slice::from_ref(&good)));
        crate::hosting::accept(&h.d, Ref::Typed("Bo")).unwrap();
        assert!(crate::hosting::my_hosts(&h.d).is_empty());
        assert!(stored_by_in(&h.d.core()).is_empty());

        h.bo_writes(relationship::create_storage_offer(&[good]));
        yes(&h).unwrap();
        let by = stored_by_in(&h.d.core());
        assert_eq!(by.len(), 1);
        assert_eq!((by[0].who, by[0].limit()), (h.bo_id, GB));

        // one that ended is none to count or fill, whoever ended it
        let offer = |h: &Two| storings(h).last().unwrap().offer;
        let over = offer(&h);
        h.bo_writes(vec![relationship::create_host_end(over)]);
        assert!(stored_by_in(&h.d.core()).is_empty());
        assert!(ever_by_in(&h.d.core()).contains(h.bo_keys.link.public_key().x25519()));
        h.bo_writes(relationship::create_storage_offer(&[anew]));
        yes(&h).unwrap();
        assert_eq!(stored_by_in(&h.d.core()).len(), 1);

        // and it ends as soon as Bo is trusted no longer
        h.trusts_bo(false);
        assert!(stored_by_in(&h.d.core()).is_empty());
        keep_current(&h.d);
        assert!(storings(&h).iter().all(|s| s.ended));
        h.trusts_bo(true);
        assert!(stored_by_in(&h.d.core()).is_empty(), "nothing undoes it");
    }
}
