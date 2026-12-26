//! Becoming contacts from a shared space (D324, node round 1220c).
//!
//! A member writes, in a space they share with someone who is not their
//! contact, an **invitation node** for that one member
//! ([`cardinal_space::shared::INVITATION`]): an ordinary invitation with
//! field 8 naming them, sealed to their identity's encryption key under a
//! context that names the space, so that only they can read or use it. The
//! invitation itself is kept in the inviter's account as any is, with field
//! 13 naming the space and the node there, so that every device of theirs
//! answers it, lists it and can withdraw it.
//!
//! The invitee's devices find it by opening each invitation node of a space
//! they share with its writer. The person is told once for each inviter,
//! on whichever device first finds one: the journal's `invited by` node
//! says so to every device of theirs. A newer one from the same inviter
//! takes the older's place and tells them nothing. A no tells the inviter
//! nothing and leaves it listed, declined, to be taken up later. An
//! inviter this person refused, or who is their contact already, is not
//! listed. Taking it up is using the invitation as any is used, `met`
//! naming the space (field 10: how 1 or 2, field 3 the space).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use cardinal_contact::Invitation;
use cardinal_encoding::Record;
use cardinal_space::account::{self, Met, Regard};
use cardinal_space::journal;
use cardinal_space::shared;
use cardinal_space::{NodeId, Profile, SpaceId, SpaceOp};

use crate::api::{self, Ref};
use crate::core::{now_ms, Core};
use crate::daemon::Daemon;

/// An invitation node a member wrote for this person, opened.
#[derive(Clone, Debug)]
pub struct Found {
    pub space: SpaceId,
    pub node: NodeId,
    pub inviter: [u8; 32],
    pub invitation: Invitation,
    /// When the entry that wrote it says it was.
    pub created: Option<u64>,
}

/// What opening an invitation node gave, by this person, space and node:
/// opening one costs a decapsulation, and the nodes do not change.
type Opened = HashMap<([u8; 32], SpaceId, NodeId), Option<Record>>;

fn opened() -> &'static Mutex<Opened> {
    static OPENED: OnceLock<Mutex<Opened>> = OnceLock::new();
    OPENED.get_or_init(Default::default)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The person's name for a space: the one their account gives it, or a
/// group's own.
pub(crate) fn space_name(core: &Core, id: &SpaceId) -> String {
    let named = crate::apps::local_name(core, id);
    if !named.is_empty() {
        return named;
    }
    let sp = core.spaces.get(id).and_then(|h| h.space.as_ref());
    sp.filter(|sp| sp.profile() == cardinal_space::group::GROUP)
        .map(cardinal_space::group::name)
        .unwrap_or_default()
}

/// Whether `space` is one where this person may write or be written an
/// invitation: open here, joined, not ended, and they a member who has not
/// left; never the account, the journal or a relationship.
fn shared_here(core: &Core, me: &[u8; 32], space: &SpaceId) -> bool {
    let Some(sp) = core.spaces.get(space).and_then(|h| h.space.as_ref()) else {
        return false;
    };
    !matches!(
        sp.profile(),
        Profile::ACCOUNT | Profile::JOURNAL | Profile::RELATIONSHIP
    ) && core.is_joined(space)
        && !core.is_superseded(space)
        && !sp.ended()
        && sp.present().contains(me)
        && !sp.has_left(me)
        && sp.present().iter().any(|w| w != me)
}

/// Opens the invitation `node` holds for this person, where it is one: a
/// sealed record that opens with one of their identity's encryption keys
/// under the space's context, an invitation that names its writer as the
/// inviter and this person in field 8, and no recovery's.
fn open_one(core: &Core, space: &SpaceId, n: &shared::InvitationNode) -> Option<Invitation> {
    let ident = core.identity.as_ref()?;
    let me = ident.id();
    let key = (me, *space, n.node);
    let record = {
        let cached = lock(opened()).get(&key).cloned();
        match cached {
            Some(r) => r,
            None => {
                let ctx = shared::invitation_context(space);
                let sealed = cardinal_crypto::Sealed::from_record(&n.sealed).ok();
                let r = sealed.and_then(|s| {
                    ident
                        .enc
                        .iter()
                        .find_map(|k| cardinal_crypto::open(k, &s, &ctx).ok())
                        .and_then(|plain| Record::decode(&plain).ok())
                });
                lock(opened()).insert(key, r.clone());
                r
            }
        }
    }?;
    let inv = Invitation::from_record(&record).ok()?;
    (inv.inviter == n.creator && inv.for_identity == Some(me) && inv.recovery_of.is_none())
        .then_some(inv)
}

/// Every invitation written for this person in the spaces they share, by
/// members who are not their contacts (or refused), and not contested or
/// frozen: of several from one inviter, the newest alone, by the time its
/// entry gives and then its node.
pub fn found(core: &Core) -> Vec<Found> {
    let Some(me) = core.me() else {
        return Vec::new();
    };
    let contacts = core.contacts();
    let known = |w: &[u8; 32]| contacts.iter().any(|c| c.identity == *w);
    let mut all: Vec<Found> = Vec::new();
    for (id, h) in &core.spaces {
        if !shared_here(core, &me, id) {
            continue;
        }
        let sp = h.space.as_ref().expect("shared_here holds it open");
        for n in shared::invitations(sp) {
            if n.creator == me
                || known(&n.creator)
                || core.untrusted(&n.creator).is_some()
                || !sp.present().contains(&n.creator)
                || sp.has_left(&n.creator)
            {
                continue;
            }
            if let Some(invitation) = open_one(core, id, &n) {
                all.push(Found {
                    space: *id,
                    node: n.node,
                    inviter: n.creator,
                    invitation,
                    created: n.created,
                });
            }
        }
    }
    all.sort_by_key(|f| (f.created, f.node));
    let mut newest: Vec<Found> = Vec::new();
    for f in all.into_iter().rev() {
        if !newest.iter().any(|n| n.inviter == f.inviter) {
            newest.push(f);
        }
    }
    newest
}

/// The `invited by` nodes of every journal read (D324).
fn told(core: &Core) -> Vec<journal::Invited> {
    core.journal_states()
        .into_iter()
        .flat_map(journal::invited_in)
        .collect()
}

/// The person's invitations written in shared spaces, outstanding: each
/// account record, the space and node, and whom it is for.
fn mine(core: &Core) -> Vec<(account::InvitationRecord, SpaceId, NodeId, [u8; 32])> {
    let Some(acc) = core.account().and_then(|a| a.space.as_ref()) else {
        return Vec::new();
    };
    account::invitations(acc.state())
        .into_iter()
        .filter(|r| !r.cancelled && r.used == 0)
        .filter_map(|r| {
            let (space, node) = r.in_space?;
            let inv = Invitation::from_record(&r.invitation).ok()?;
            let who = inv.for_identity?;
            Some((r, space, node, who))
        })
        .collect()
}

/// `space-invite`: an invitation for `who`, a member of `space` who is not
/// this person's contact, written there sealed to their identity's
/// encryption key. This person's older ones for them are withdrawn: a
/// newer one takes their place.
pub fn invite(
    d: &Arc<Daemon>,
    space: Ref<'_>,
    who: Ref<'_>,
) -> anyhow::Result<api::SpaceInviteReply> {
    let id =
        crate::groups::joined_id(d, space).or_else(|_| crate::control::space_held_ref(d, space))?;
    let (them, key) = {
        let core = d.core();
        let me = core
            .me()
            .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone yet"))?;
        anyhow::ensure!(
            shared_here(&core, &me, &id),
            "that is no space you share with others here"
        );
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        let sp = sp.expect("shared_here holds it open");
        let them = member_ref(&core, sp, who)?;
        anyhow::ensure!(them != me, "that is you");
        anyhow::ensure!(
            sp.present().contains(&them) && !sp.has_left(&them),
            "they are not in it"
        );
        let contacts = core.contacts();
        anyhow::ensure!(!account::refused(&contacts, &them), "you have refused them");
        anyhow::ensure!(
            !contacts.iter().any(|c| c.identity == them),
            "they are your contact already"
        );
        (them, core.encryption_key_of(&them)?)
    };
    let met = Met {
        how: account::MET_MY_INVITATION,
        introducer: None,
        group: Some(id),
        via: None,
    };
    let invitation =
        crate::contacts::invite_for(d, None, None, Regard::default(), Some(them), Some(&met))?;
    let sealed = cardinal_crypto::seal(
        &key,
        &invitation.to_record().encode(),
        &shared::invitation_context(&id),
    );
    let written = d.write_and_push(&id, vec![shared::create_invitation(sealed.to_record())])?;
    let node = written
        .first()
        .map(|entry| cardinal_space::files::created_node(entry, 0))
        .ok_or_else(|| anyhow::anyhow!("nothing was written"))?;
    // the account's record names where it went, and the older ones for
    // them go
    let (acc, ops, gone) = {
        let core = d.core();
        let acc = core
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        let mut ops = Vec::new();
        let mut gone = Vec::new();
        for (r, space, n, who) in mine(&core) {
            if who == them {
                ops.push(account::cancel_invitation(r.node));
                gone.push((space, n));
            }
        }
        let acc_space = core.account().and_then(|a| a.space.as_ref());
        let acc_space = acc_space.ok_or_else(|| anyhow::anyhow!("the account is not open"))?;
        let made = account::invitations(acc_space.state())
            .into_iter()
            .find(|r| {
                Invitation::from_record(&r.invitation).is_ok_and(|i| i.secret == invitation.secret)
            })
            .ok_or_else(|| anyhow::anyhow!("the invitation was not kept"))?;
        ops.push(account::set_in_space(made.node, &id, &node));
        (acc, ops, gone)
    };
    d.write_and_push(&acc, ops)?;
    for (space, n) in gone {
        if n != node {
            let _ = d.write_and_push(&space, vec![SpaceOp::delete(n)]);
        }
    }
    d.bump();
    Ok(api::SpaceInviteReply { id: node })
}

/// A member of `sp` by a `ref`: the start of their id, or the name this
/// person sees them by (their petname, or the name they are shown by in a
/// group).
fn member_ref(core: &Core, sp: &cardinal_space::Space, who: Ref<'_>) -> anyhow::Result<[u8; 32]> {
    let mut all: Vec<[u8; 32]> = sp.present();
    all.sort();
    all.dedup();
    let me = core.me().unwrap_or_default();
    let found: Vec<[u8; 32]> = match who {
        asked @ Ref::Id(_) => all.into_iter().filter(|w| asked.is_id(w)).collect(),
        Ref::Typed(t) => {
            let t = t.trim();
            let contacts = core.contacts();
            let members = cardinal_space::group::members(sp);
            let named: Vec<[u8; 32]> = all
                .iter()
                .copied()
                .filter(|w| crate::groups::name_of(&me, &contacts, &members, w) == t)
                .collect();
            match named.is_empty() {
                false => named,
                true => {
                    let hex = t.to_ascii_lowercase();
                    let by_id = |w: &[u8; 32]| !hex.is_empty() && hex::encode(w).starts_with(&hex);
                    all.into_iter().filter(by_id).collect()
                }
            }
        }
    };
    match found.as_slice() {
        [one] => Ok(*one),
        [] => anyhow::bail!("nobody in it is called that"),
        _ => anyhow::bail!("more than one in it is called that: give their id"),
    }
}

/// `space-invitations`: this person's outstanding ones, and those written
/// for them ([`found`]), each with whether they said no and when they were
/// first told.
pub fn list(d: &Daemon) -> api::SpaceInvitationsReply {
    let core = d.core();
    let Some(me) = core.me() else {
        return api::SpaceInvitationsReply {
            invitations: Vec::new(),
            more: false,
            next: None,
        };
    };
    let contacts = core.contacts();
    let mut out = Vec::new();
    for (_, space, node, who) in mine(&core) {
        let sp = core.spaces.get(&space).and_then(|h| h.space.as_ref());
        let members = sp.map(cardinal_space::group::members).unwrap_or_default();
        out.push(api::SpaceInvitation {
            id: node,
            space,
            space_name: space_name(&core, &space),
            identity: who,
            name: crate::groups::name_of(&me, &contacts, &members, &who),
            mine: true,
            declined: None,
            told: None,
            shared: None,
        });
    }
    let told = told(&core);
    for f in found(&core) {
        let of = told.iter().filter(|t| t.inviter == f.inviter);
        let declined = of.clone().any(|t| t.declined);
        let at = of.map(|t| t.told).min();
        let shared: Vec<String> = core
            .spaces
            .iter()
            .filter(|(id, h)| {
                **id != f.space
                    && shared_here(&core, &me, id)
                    && h.space.as_ref().is_some_and(|sp| {
                        sp.present().contains(&f.inviter) && !sp.has_left(&f.inviter)
                    })
            })
            .map(|(id, _)| space_name(&core, id))
            .filter(|n| !n.is_empty())
            .collect();
        out.push(api::SpaceInvitation {
            id: f.node,
            space: f.space,
            space_name: space_name(&core, &f.space),
            identity: f.inviter,
            name: f.invitation.name.clone().unwrap_or_default(),
            mine: false,
            declined: declined.then_some(true),
            told: at,
            shared: Some(shared),
        });
    }
    api::SpaceInvitationsReply {
        invitations: out,
        more: false,
        next: None,
    }
}

/// The invitation written for this person that a `ref` names, by its node.
fn found_ref(core: &Core, id: Ref<'_>) -> anyhow::Result<Found> {
    let all = found(core);
    let hit: Vec<&Found> = all.iter().filter(|f| node_is(id, &f.node)).collect();
    match hit.as_slice() {
        [one] => Ok((*one).clone()),
        [] => anyhow::bail!("no invitation for you here has that id"),
        _ => anyhow::bail!("more than one invitation starts with that: give it whole"),
    }
}

fn node_is(id: Ref<'_>, node: &NodeId) -> bool {
    match id {
        Ref::Typed(t) => {
            let t = t.trim().to_ascii_lowercase();
            !t.is_empty() && hex::encode(node).starts_with(&t)
        }
        asked @ Ref::Id(_) => asked.is_id(node),
    }
}

/// `space-invitation-accept`: uses an invitation written for this person,
/// as any invitation is used, `met` naming the space it came through.
pub async fn accept(
    d: &Arc<Daemon>,
    id: Ref<'_>,
    name: Option<&str>,
) -> anyhow::Result<api::SpaceInvitationAcceptReply> {
    let f = found_ref(&d.core(), id)?;
    let met = Met {
        how: account::MET_THEIR_INVITATION,
        introducer: None,
        group: Some(f.space),
        via: None,
    };
    let r = crate::contacts::accept(
        d,
        &f.invitation.to_text(),
        name,
        Regard::default(),
        met,
        false,
    )
    .await?;
    // told now, if not before: no device of theirs tells them of it after
    note_told(d, &f, false);
    Ok(api::SpaceInvitationAcceptReply {
        name: r.name,
        own: r.own,
        suggested: r.suggested,
        same_name: r.same_name,
    })
}

/// `space-invitation-decline`: the person says no. Nothing is written
/// where the inviter can see it; the journal says so to every device of
/// theirs, and the invitation stays listed, declined.
pub fn decline(d: &Arc<Daemon>, id: Ref<'_>) -> anyhow::Result<api::Done> {
    let f = found_ref(&d.core(), id)?;
    note_told(d, &f, true);
    d.bump();
    Ok(api::Done {})
}

/// Writes in the journal that the person was told of `f`'s inviter, and
/// with `declined`, that they said no: on a node of its own where none
/// names that inviter, else on each that does.
fn note_told(d: &Arc<Daemon>, f: &Found, declined: bool) {
    let written = d.core().write_journal(|st| {
        let of: Vec<journal::Invited> = journal::invited_in(st)
            .into_iter()
            .filter(|i| i.inviter == f.inviter)
            .collect();
        match (of.is_empty(), declined) {
            (true, _) => vec![journal::create_invited(&f.inviter, now_ms(), declined)],
            (false, true) => of
                .iter()
                .filter(|i| !i.declined)
                .map(|i| journal::set_declined(i.node))
                .collect(),
            (false, false) => Vec::new(),
        }
    });
    match written {
        Ok(w) => {
            for (space, bytes) in w {
                d.push(&space, vec![bytes]);
            }
        }
        Err(e) => tracing::warn!("noting an invitation in the journal: {e:#}"),
    }
}

/// `space-invitation-withdraw`: one of this person's, by its node: its
/// node there deleted, and the invitation cancelled on every device.
pub fn withdraw(d: &Arc<Daemon>, id: Ref<'_>) -> anyhow::Result<api::Done> {
    let (acc, record, space, node) = {
        let core = d.core();
        let hit: Vec<_> = mine(&core)
            .into_iter()
            .filter(|(_, _, n, _)| node_is(id, n))
            .collect();
        let acc = core
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        match hit.as_slice() {
            [(r, space, node, _)] => (acc, r.node, *space, *node),
            [] => anyhow::bail!("no invitation of yours here has that id"),
            _ => anyhow::bail!("more than one invitation starts with that: give it whole"),
        }
    };
    d.write_and_push(&acc, vec![account::cancel_invitation(record)])?;
    let _ = d.write_and_push(&space, vec![SpaceOp::delete(node)]);
    d.bump();
    Ok(api::Done {})
}

/// Tells the person of each inviter's invitation once, and takes out of
/// the spaces this person's own that were used or cancelled, whenever
/// something changes.
pub fn start(d: Arc<Daemon>) {
    tokio::spawn(async move {
        let mut changed = d.changed.subscribe();
        loop {
            if changed.changed().await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            changed.borrow_and_update();
            tell_new(&d);
            tidy(&d);
        }
    });
}

/// Of the newest invitation from each inviter, those whose inviter no
/// journal node names yet: one written now, and the person told.
fn tell_new(d: &Arc<Daemon>) {
    let new: Vec<(Found, String)> = {
        let core = d.core();
        if core.journal_id().is_none() {
            return;
        }
        let told = told(&core);
        found(&core)
            .into_iter()
            .filter(|f| !told.iter().any(|t| t.inviter == f.inviter))
            .map(|f| {
                let name = space_name(&core, &f.space);
                (f, name)
            })
            .collect()
    };
    for (f, space_name) in new {
        note_told(d, &f, false);
        let mut start = [0u8; 8];
        start.copy_from_slice(&f.inviter[..8]);
        d.tell(api::Event::Invited(api::Invited {
            identity: start,
            name: f.invitation.name.clone().unwrap_or_default(),
            space: f.space,
            space_name,
            id: f.node,
        }));
    }
}

/// This person's invitation nodes whose invitation was used or cancelled,
/// on any device of theirs, deleted where they still stand: a used one
/// has done its work, and one withdrawn elsewhere goes here too.
fn tidy(d: &Arc<Daemon>) {
    let gone: Vec<(SpaceId, NodeId)> = {
        let core = d.core();
        let Some(me) = core.me() else { return };
        let Some(acc) = core.account().and_then(|a| a.space.as_ref()) else {
            return;
        };
        account::invitations(acc.state())
            .into_iter()
            .filter(|r| r.cancelled || r.used > 0)
            .filter_map(|r| r.in_space)
            .filter(|(space, node)| {
                core.spaces
                    .get(space)
                    .and_then(|h| h.space.as_ref())
                    .and_then(|sp| sp.state().node(node).map(|n| (sp, n)))
                    .is_some_and(|(sp, n)| !n.deleted && n.creator == me && !sp.ended())
            })
            .collect()
    };
    for (space, node) in gone {
        if let Err(e) = d.write_and_push(&space, vec![SpaceOp::delete(node)]) {
            tracing::debug!("taking an invitation out: {e:#}");
        }
    }
}
