//! Groups (`profiles.md#group`): a space with one owner, whoever made it,
//! and any number of members, each offered it through a relationship they
//! already have, and a conversation everyone in it reads.
//!
//! A group only grows. Its owner and its admins add people; nobody is taken
//! out of it in place, and no role is lowered in place. Taking someone out,
//! or making an admin an ordinary member again, is the owner succeeding the
//! group with one whose genesis says so (`spaces.md#succession`): everyone
//! else's devices follow, and the group goes on under another id. A group
//! is found by any id it has had: the old one names the group that stands
//! in its place.
//!
//! Leaving is a member's own statement (`spaces.md#members-and-roles`). It
//! changes nothing about what is valid. Whoever left stops using the group
//! and ends the tokens they gave out in it; the others see that they left,
//! send them nothing more, and whoever writes next starts a new key that
//! is not wrapped for them.
//!
//! Software asks before a leave (D89): an owner names who looks after the
//! group if nobody else does, and whoever's devices have been passing
//! messages between two members who name no host there is told they may
//! not reach each other after. Each member's own device says whom nothing
//! connects it with. A leave takes no role away, so an owner or admin who
//! left can come back.
//!
//! A member who is not a trusted contact of another reaches them through a
//! member connected to both, who passes on what they write, or through their
//! hosts (`spaces.md#holding-a-space`): being in a group opens no connection.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cardinal_blob::BlobRef;
use cardinal_link::Priority;
use cardinal_space::account::ContactRecord;
use cardinal_space::group::{self, Member};
use cardinal_space::{relationship, Space, SpaceId, SpaceOp};
#[cfg(any(test, debug_assertions, feature = "by-name"))]
use serde_json::{json, Value as Json};

use crate::api::{self, Ref};
use crate::contacts::{self, identity};
use crate::core::{now_ms, Core, OwnEnd};
use crate::daemon::Daemon;

/// How long after one offered group was asked for it is asked for again,
/// where it did not come: twice as long each time, up to
/// [`FETCH_GAP_MOST`], and from the start once whoever offered it is back
/// in touch.
const FETCH_GAP: Duration = Duration::from_secs(2);
const FETCH_GAP_MOST: Duration = Duration::from_secs(600);

/// A group this device holds, by its id, a prefix of it, or its name.
#[derive(Clone)]
struct Found {
    id: SpaceId,
    name: String,
    joined: bool,
}

/// A group held here. One this person started with a device since lost has
/// no name that counts until they take it up again, and goes by the one it
/// is offered by ([`Core::own_offered_back`]).
fn found(core: &Core, id: &SpaceId, sp: &Space) -> Found {
    Found {
        id: *id,
        name: match group::name(sp) {
            n if n.is_empty() => core.own_offered_back(id).map_or(n, |o| o.name),
            n => n,
        },
        joined: core.is_joined(id),
    }
}

/// The person says yes to a space they started with a device since lost,
/// offered them again (D341): it is listed in their account first, so that
/// another of their devices, or this one after a stop, finishes; then what
/// others rest on there is kept, and it stands again for everyone in it.
/// Nothing for any other space.
pub(crate) fn take_up_own(d: &Arc<Daemon>, space: &SpaceId, name: &str) -> anyhow::Result<()> {
    let account = {
        let core = d.core();
        if core.own_offered_back(space).is_none() {
            return Ok(());
        }
        core.account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?
    };
    let op = cardinal_space::account::create_space(space, name);
    d.write_and_push(&account, vec![op])?;
    let kept = d.core().take_up_own(space)?;
    if let Some(bytes) = kept {
        d.push(space, vec![bytes]);
    }
    crate::following::follow(d);
    Ok(())
}

fn find(d: &Daemon, group: &str) -> anyhow::Result<Found> {
    find_among(d, api::reference(group), false)
}

/// [`find`], or with `in_it` among the groups this person is in alone:
/// what they write goes to a group they joined, whatever they have been
/// offered under the same name since.
fn find_among(d: &Daemon, group: Ref<'_>, in_it: bool) -> anyhow::Result<Found> {
    let me = identity(d)?;
    let core = d.core();
    let mut all: Vec<Found> = Vec::new();
    // what an id this group had before stands for
    let mut was: Vec<(SpaceId, SpaceId)> = Vec::new();
    for (id, h) in &core.spaces {
        let Some(sp) = h.space.as_ref() else {
            continue;
        };
        // A group this person left is not theirs to find, until someone
        // adds them again.
        if sp.profile() != group::GROUP || sp.has_left(&me) {
            continue;
        }
        if core.is_superseded(id) {
            was.push((*id, core.current(id)));
            continue;
        }
        all.push(found(&core, id, sp));
    }
    all.retain(|g| g.joined || !in_it);
    // given as bytes: the group whose id it is, or the one in its place
    let group = match group {
        Ref::Typed(t) => t,
        asked @ Ref::Id(_) => {
            let now = was
                .iter()
                .find(|(old, _)| asked.is_id(old))
                .map(|(_, now)| *now);
            let id = now.or_else(|| all.iter().find(|g| asked.is_id(&g.id)).map(|g| g.id));
            return id
                .and_then(|id| all.into_iter().find(|g| g.id == id))
                .ok_or_else(|| anyhow::anyhow!("there is no group {asked}"));
        }
    };
    let start = group.to_ascii_lowercase();
    if group.len() >= 8 {
        let now = was
            .iter()
            .filter(|(old, _)| hex::encode(old).starts_with(&start));
        let now: Vec<SpaceId> = now.map(|(_, now)| *now).collect();
        if let Some(g) = now.first().and_then(|n| all.iter().find(|g| g.id == *n)) {
            return Ok(g.clone());
        }
    }
    pick(all, group, &core.declined())
}

/// Which of the groups held is meant by `asked`: its id, the start of its
/// id in eight hex digits or more, or its name. An id is nobody's to
/// choose and a name is its admins', so a group found by its id is that
/// group, whatever another is called. By name, a group this person said no
/// to is not meant.
fn pick(all: Vec<Found>, asked: &str, declined: &[SpaceId]) -> anyhow::Result<Found> {
    // given as bytes: the group whose id it is, and nothing else
    if let id @ Ref::Id(_) = api::reference(asked) {
        return all
            .into_iter()
            .find(|g| id.is_id(&g.id))
            .ok_or_else(|| anyhow::anyhow!("there is no group {}", api::shown(asked)));
    }
    let start = asked.to_ascii_lowercase();
    let by_id = |g: &Found| asked.len() >= 8 && hex::encode(g.id).starts_with(&start);
    let (mut ids, named): (Vec<Found>, Vec<Found>) = all.into_iter().partition(by_id);
    match ids.len() {
        0 => {}
        1 => return Ok(ids.remove(0)),
        _ => anyhow::bail!("more than one group's id starts with {asked}: give more of it"),
    }
    let called = |g: &Found| g.name == asked && !declined.contains(&g.id);
    let mut found: Vec<Found> = named.into_iter().filter(called).collect();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => anyhow::bail!("there is no group {asked}"),
        _ => anyhow::bail!("more than one group is called {asked}: use its id"),
    }
}

/// [`pick`], by a `ref` as it came.
fn pick_ref(all: Vec<Found>, asked: Ref<'_>, declined: &[SpaceId]) -> anyhow::Result<Found> {
    match asked {
        Ref::Typed(t) => pick(all, t, declined),
        id @ Ref::Id(_) => all
            .into_iter()
            .find(|g| id.is_id(&g.id))
            .ok_or_else(|| anyhow::anyhow!("there is no group {id}")),
    }
}

/// A joined group, to write in.
fn joined(d: &Daemon, group: &str) -> anyhow::Result<Found> {
    match find_among(d, api::reference(group), true) {
        Ok(g) => {
            // one that ended and has nothing here in its place
            if let (Some(why), _) = d.core().succession_news(&g.id) {
                anyhow::bail!("{} has ended: {why}", g.name);
            }
            Ok(g)
        }
        // say which it is: not there at all, or there and not joined
        Err(none) => match find(d, group) {
            Ok(g) => anyhow::bail!("you have not joined {}", g.name),
            Err(_) => Err(none),
        },
    }
}

/// The id of a group this person joined, by a `ref` as it came.
pub(crate) fn joined_id(d: &Daemon, group: Ref<'_>) -> anyhow::Result<SpaceId> {
    joined_ref(d, group).map(|g| g.id)
}

/// [`joined`], by a `ref` as it came.
fn joined_ref(d: &Daemon, group: Ref<'_>) -> anyhow::Result<Found> {
    match find_among(d, group, true) {
        Ok(g) => {
            // one that ended and has nothing here in its place
            if let (Some(why), _) = d.core().succession_news(&g.id) {
                anyhow::bail!("{} has ended: {why}", g.name);
            }
            Ok(g)
        }
        // say which it is: not there at all, or there and not joined
        Err(none) => match find_among(d, group, false) {
            Ok(g) => anyhow::bail!("you have not joined {}", g.name),
            Err(_) => Err(none),
        },
    }
}

/// The space whose answer about this person's hosts `group-reach` changes:
/// a group they joined, or any space of an application they joined, by
/// its id (D182).
fn reach_ref(d: &Daemon, group: Ref<'_>) -> anyhow::Result<Found> {
    match joined_ref(d, group) {
        Ok(g) => Ok(g),
        Err(not_a_group) => application_ref(d, group).map_err(|_| not_a_group),
    }
}

/// Whether this person may add to a group and change what it is called: its
/// owner, and its admins.
fn may_manage(sp: &Space, me: &[u8; 32]) -> bool {
    group::role_of(sp, me).is_some_and(|r| r >= group::ADMIN)
}

/// Contacts by what this person calls them; refused ones are not offered
/// anything.
fn people(d: &Daemon, who: &[api::typed::Reference]) -> anyhow::Result<Vec<ContactRecord>> {
    who.iter()
        .map(|w| contacts::listed_ref(d, w.as_ref()))
        .collect()
}

/// The name the others in a group are shown for a contact, unless the adder
/// says another (`profiles.md#group`, D143): the public name this person
/// saved for them, or else the one they suggest for themselves, or else the
/// start of their id. Never the petname unasked: it is this person's own,
/// a claim they make to themselves.
fn offered_as(c: &ContactRecord) -> String {
    c.public_name
        .clone()
        .or_else(|| c.suggested.clone())
        .unwrap_or_else(|| cardinal_space::account::short_key(&c.identity))
}

/// Puts an offer of a group in the relationship space with each of `to`.
fn offer(d: &Arc<Daemon>, id: &SpaceId, name: &str, to: &[ContactRecord]) -> anyhow::Result<()> {
    for c in to {
        let op = group::create_offer(id, name, 4);
        d.write_and_push(&c.space, vec![op])?;
    }
    Ok(())
}

/// Offers the group `id` to each of `who` who is a contact of this
/// person's (and not refused): those a succession named back in it, who
/// hold nothing that leads to it.
pub(crate) fn offer_to(d: &Arc<Daemon>, id: &SpaceId, who: &[[u8; 32]]) -> anyhow::Result<()> {
    let (name, to) = {
        let core = d.core();
        let sp = core.spaces.get(id).and_then(|h| h.space.as_ref());
        let name = sp.map(group::name).unwrap_or_default();
        let to: Vec<ContactRecord> = core
            .contacts()
            .into_iter()
            .filter(|c| who.contains(&c.identity) && !c.refused && c.recovery_of.is_none())
            .collect();
        (name, to)
    };
    offer(d, id, &name, &to)
}

/// Offers `who`, a contact just reached again, every space the two are both
/// in that no offer of this person's to them names yet: they may have lost
/// their account, and with it the list of their groups
/// (`contact.md#reaching-a-contact-again`, D341). Whoever has one already
/// is shown nothing. A group they started with a device since lost counts
/// for nobody until they keep it, and is offered all the same.
pub(crate) fn offer_again(d: &Arc<Daemon>, who: &[u8; 32]) {
    let ops: Vec<(SpaceId, SpaceOp)> = {
        let core = d.core();
        let Some(me) = core.me() else { return };
        let mut contacts = core.contacts().into_iter();
        let to = contacts.find(|c| c.identity == *who && !c.refused && c.recovery_of.is_none());
        let Some(to) = to else { return };
        let Some(rel) = core.spaces.get(&to.space).and_then(|h| h.space.as_ref()) else {
            return;
        };
        let offers = group::offers(rel.state());
        let mut ops = Vec::new();
        for (id, h) in &core.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            let profile = sp.profile();
            let kind =
                profile == group::GROUP || matches!(profile, cardinal_space::Profile::Named(_));
            if !kind || !core.links_for(id) || !core.shares(who, id) {
                continue;
            }
            let of_it = || offers.iter().filter(|o| o.space == *id);
            if of_it().any(|o| o.from == me) {
                continue;
            }
            // by the name it has, or had when the person made it: that entry
            // counts for nobody until they keep it
            let had = || [group::founding_name(sp), group::name_once_offered(rel, id)];
            let mut names = std::iter::once(group::name(sp))
                .chain(of_it().map(|o| o.name.clone()))
                .chain(std::iter::once_with(had).flatten());
            let name = names.find(|n| !n.is_empty()).unwrap_or_default();
            ops.push((to.space, group::create_offer_of(id, &name, profile)));
        }
        ops
    };
    for (space, op) in ops {
        if let Err(e) = d.write_and_push(&space, vec![op]) {
            tracing::debug!("offering a group again: {e:#}");
        }
    }
}

/// Makes a group of this person and `who`, and offers it to each of them.
/// With `for_call` it is one [made for a call](`profiles.md#a-group-made-for-a-call`).
/// Every group shares its history with those added later (D111).
pub fn create(
    d: &Arc<Daemon>,
    name: &str,
    who: &[api::typed::Reference],
    for_call: bool,
) -> anyhow::Result<api::GroupCreateReply> {
    create_in(d, name, who, for_call, None)
}

/// The space suite a window asked for by number, or, left out, the one
/// this service chooses: suite 1 (Daniel, 2026-12-14; the specification
/// sets no default, `interface.md#space-suites`, D206). Refused where this
/// software does not read the suite asked for.
pub(crate) fn suite_asked(suite: Option<u64>) -> anyhow::Result<[u8; 32]> {
    match suite {
        None => Ok(cardinal_identity::suites::space_suite_1()),
        Some(n) => cardinal_identity::suites::space_suite_numbered(n)
            .ok_or_else(|| anyhow::anyhow!("suite {n} is a format this app doesn't speak")),
    }
}

/// [`create`] in the space suite numbered `suite`, or the one this
/// service chooses ([`suite_asked`]); the reply says which (D206).
pub fn create_in(
    d: &Arc<Daemon>,
    name: &str,
    who: &[api::typed::Reference],
    for_call: bool,
    suite: Option<u64>,
) -> anyhow::Result<api::GroupCreateReply> {
    let in_suite = suite_asked(suite)?;
    let name = name.trim();
    anyhow::ensure!(!name.is_empty(), "a group needs a name");
    let theirs = people(d, who)?;
    let me_as = crate::names::my_name(d);
    let members: Vec<([u8; 32], String)> =
        theirs.iter().map(|c| (c.identity, offered_as(c))).collect();
    let id = d
        .core()
        .create_group_in(name, &me_as, &members, for_call, &in_suite)?;
    let genesis = {
        let core = d.core();
        let open = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        open.and_then(|s| s.sealed(&id).map(|s| s.encode()))
    };
    offer(d, &id, name, &theirs)?;
    if let Some(g) = genesis {
        d.push(&id, vec![g]);
    }
    d.bump();
    Ok(api::GroupCreateReply {
        group: id,
        name: name.to_owned(),
        same_name: added_same_name(d, &members),
        shared: None,
        waiting: None,
        suite: cardinal_identity::suites::space_suite_number(&in_suite),
    })
}

/// `group-create`: [`create`], and the creator's answer about naming their
/// hosts in it, asked as they make it where they have a host; left out, a
/// no written as theirs (D182, `hosts.md#telling-others-where-to-reach-you`).
pub async fn create_answering(
    d: &Arc<Daemon>,
    name: &str,
    who: &[api::typed::Reference],
    for_call: bool,
    reach: Option<bool>,
    suite: Option<u64>,
) -> anyhow::Result<api::GroupCreateReply> {
    let mut made = create_in(d, name, who, for_call, suite)?;
    // said only where there was something to answer: a host, or an answer
    let asked = reach.is_some() || d.core().telling(&made.group).has_hosts();
    let (shared, waiting) = answer_reach(d, &made.group, reach).await?;
    if asked {
        made.shared = Some(shared);
        made.waiting = Some(waiting);
    }
    d.bump();
    Ok(made)
}

/// The person's answer about naming their hosts in `space`, given as they
/// make, join or accept it: a yes shares them, or waits where a host could
/// not be reached for a token; no answer is a no (D166, D182), written as
/// theirs where they have a host. With no host and nothing said there is
/// nothing to say (D75). Gives whether they are named, and whether a yes
/// waits.
pub(crate) async fn answer_reach(
    d: &Arc<Daemon>,
    space: &SpaceId,
    reach: Option<bool>,
) -> anyhow::Result<(bool, bool)> {
    let t = d.core().telling(space);
    let share = t.joins_sharing(reach);
    let no = !share && (t.has_hosts() || reach == Some(false));
    let shared = match share || no {
        true => crate::mailbox::say_reach(d, space, share).await?,
        false => false,
    };
    let waiting = share && !shared && t.hosted;
    if waiting {
        d.core().keep_yes(space);
    }
    Ok((shared, waiting))
}

/// The same-name warning for those added to a group, each by the name the
/// group gives them (D141): whoever else this device remembers by it.
fn added_same_name(d: &Daemon, members: &[([u8; 32], String)]) -> Option<Vec<api::SameName>> {
    let index = d.core().name_index();
    let all: Vec<api::SameName> = members
        .iter()
        .flat_map(|(who, name)| crate::names::warning_for(&index, who, &[name]))
        .flatten()
        .collect();
    (!all.is_empty()).then_some(all)
}

/// Adds contacts to a group, with the names the others will see, and offers
/// it to them.
pub fn add(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    who: &[api::typed::Reference],
    shown: Option<&str>,
) -> anyhow::Result<api::GroupAddReply> {
    if let Some(n) = shown {
        crate::names::travels(n.trim())?;
    }
    let g = joined_ref(d, group)?;
    let me = identity(d)?;
    {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        anyhow::ensure!(
            may_manage(sp, &me),
            "only an admin of {} can add people",
            g.name
        );
    }
    let theirs = people(d, who)?;
    let members: Vec<([u8; 32], String)> = theirs
        .iter()
        .map(|c| {
            let name = shown.filter(|_| theirs.len() == 1).map(str::to_owned);
            (c.identity, name.unwrap_or_else(|| offered_as(c)))
        })
        .collect();
    let bytes = d.core().add_to_group(&g.id, &members)?;
    d.push(&g.id, vec![bytes]);
    offer(d, &g.id, &g.name, &theirs)?;
    d.bump();
    Ok(api::GroupAddReply {
        same_name: added_same_name(d, &members),
    })
}

/// [`member_named`], by a `ref` as it came.
/// The identity of `who`, a member of `group`, as `group-member` finds
/// them, and the group's members, for naming them.
pub(crate) fn member_id(
    d: &Daemon,
    group: Ref<'_>,
    who: Ref<'_>,
) -> anyhow::Result<([u8; 32], Vec<Member>)> {
    let g = find_among(d, group, false)?;
    let core = d.core();
    let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let id = member_named_ref(&core.contacts(), sp, who)?;
    Ok((id, group::members(sp)))
}

fn member_named_ref(
    contacts: &[ContactRecord],
    sp: &Space,
    who: Ref<'_>,
) -> anyhow::Result<[u8; 32]> {
    let in_it = |id: &[u8; 32]| sp.validity().members.iter().any(|m| m.identity == *id);
    let who = match who {
        Ref::Typed(t) => t,
        asked @ Ref::Id(_) => {
            // one identity may be named with several roles
            let mut found: Vec<[u8; 32]> =
                sp.validity().members.iter().map(|m| m.identity).collect();
            found.retain(|id| asked.is_id(id));
            found.sort();
            found.dedup();
            return match found.as_slice() {
                [id] => Ok(*id),
                [] => anyhow::bail!("nobody in it has the id {asked}"),
                _ => anyhow::bail!("more than one in it has an id starting {asked}: give it whole"),
            };
        }
    };
    if let Some(c) = contacts
        .iter()
        .find(|c| c.petname == who && in_it(&c.identity))
    {
        return Ok(c.identity);
    }
    let found: Vec<Member> = group::members(sp)
        .into_iter()
        .filter(|m| m.name.as_deref() == Some(who))
        .collect();
    match found.as_slice() {
        [m] => Ok(m.identity),
        [] => anyhow::bail!("nobody in it is called {who}"),
        _ => anyhow::bail!("more than one in it is called {who}"),
    }
}

/// The members a successor of a group names when it is to leave `out` out
/// and give `lowered` the role with it: everyone else in it who has not
/// left, each with the highest role they hold. Someone who left is not
/// named: the next key is not theirs either (`spaces.md#members-and-roles`).
pub(crate) fn staying(
    sp: &Space,
    out: Option<&[u8; 32]>,
    lowered: Option<(&[u8; 32], u64)>,
) -> Vec<([u8; 32], u64)> {
    let mut named = Vec::new();
    for m in group::members(sp) {
        if Some(&m.identity) == out || m.left {
            continue;
        }
        let role = match lowered {
            Some((who, role)) if *who == m.identity => role,
            _ => m.role,
        };
        named.push((m.identity, role));
    }
    named
}

/// Takes someone out of a group. Nothing in a space removes a member: the
/// owner succeeds the group with one that leaves them out, and the others'
/// devices follow (`profiles.md#group`). The group goes on under a new id;
/// the old one still finds it here.
pub async fn remove(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    who: &api::typed::Reference,
) -> anyhow::Result<api::GroupRemoveReply> {
    let g = joined_ref(d, group)?;
    let me = identity(d)?;
    let (them, owner) = {
        let core = d.core();
        let contacts = core.contacts();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        (member_named_ref(&contacts, sp, who.as_ref())?, sp.owner())
    };
    anyhow::ensure!(them != me, "to leave {}, leave it", g.name);
    anyhow::ensure!(
        owner == Some(me),
        "only the owner of {} can take someone out of it",
        g.name
    );
    // An old oddity, kept to the byte (DEVIATIONS.md, Old oddities kept):
    // they are named as the way by name held them, NUL first as bytes.
    let held = who.held();
    let done = crate::following::succeed(d, &g.id, |sp| {
        anyhow::ensure!(
            sp.role_of(&them).is_some(),
            "{held} is not in {} any more",
            g.name
        );
        Ok(staying(sp, Some(&them), None))
    })
    .await?;
    Ok(api::GroupRemoveReply {
        group: done.new,
        left_out: done.left_out,
        was: g.id,
    })
}

/// The role a client names, as `group-members` says them: `reader`,
/// `member` (a writer), or `admin`, and nothing else.
fn role_named(role: &str) -> anyhow::Result<u64> {
    match role {
        "reader" => Ok(group::READER),
        "member" => Ok(group::WRITER),
        "admin" => Ok(group::ADMIN),
        "owner" => anyhow::bail!("a group has one owner, whoever made it, for good"),
        _ => anyhow::bail!("a role is reader, member or admin"),
    }
}

/// Gives a member of a group a role. A higher one is given in place, by an
/// admin or the owner, as an addition is: roles are only given. A lower one
/// is the owner succeeding the group with one that names them with it
/// (`profiles.md#group`, "Making an admin an ordinary member again").
pub async fn set_role(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    who: &api::typed::Reference,
    role: &str,
) -> anyhow::Result<api::GroupRoleReply> {
    let role = role_named(role)?;
    let g = joined_ref(d, group)?;
    let me = identity(d)?;
    let (them, now, owner, mine) = {
        let core = d.core();
        let contacts = core.contacts();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        let them = member_named_ref(&contacts, sp, who.as_ref())?;
        // Someone who left comes back by `group-add` or `group-rejoin`,
        // never by being given a role (`interface.md`, `group-role`).
        anyhow::ensure!(
            !sp.has_left(&them),
            "{} has left {}: a role is not given to someone who left. They come back by being \
             added again, or by rejoining",
            who.as_ref(),
            g.name
        );
        (them, sp.role_of(&them), sp.owner(), sp.role_of(&me))
    };
    anyhow::ensure!(them != me, "you cannot change your own role");
    // An old oddity, kept to the byte (DEVIATIONS.md, Old oddities kept):
    // they are named as the way by name held them, NUL first as bytes.
    let now = now.ok_or_else(|| anyhow::anyhow!("{} is not in {}", who.held(), g.name))?;
    if role == now {
        return Ok(cardinal_interface::new!(api::GroupRoleReply {
            group: g.id
        }));
    }
    if role > now {
        anyhow::ensure!(
            mine.is_some_and(|r| r >= group::ADMIN),
            "only an admin of {} can give someone a role",
            g.name
        );
        d.write_and_push(&g.id, vec![SpaceOp::add_member(them, role)])?;
        d.bump();
        return Ok(cardinal_interface::new!(api::GroupRoleReply {
            group: g.id
        }));
    }
    anyhow::ensure!(
        owner == Some(me),
        "only the owner of {} can lower someone's role",
        g.name
    );
    let done = crate::following::succeed(d, &g.id, |sp| Ok(staying(sp, None, Some((&them, role)))))
        .await?;
    Ok(api::GroupRoleReply {
        group: done.new,
        was: Some(g.id),
    })
}

/// Sends again in a group the work this device wrote that it did not
/// carry: its person says to (`spaces.md#what-the-successor-does-not-carry`,
/// D106). Each is a new entry written now.
pub fn post_again(d: &Arc<Daemon>, group: Ref<'_>) -> anyhow::Result<api::GroupPostAgainReply> {
    let g = joined_ref(d, group)?;
    let (held, cannot) = {
        let core = d.core();
        (core.held_back(&g.id), core.not_sendable(&g.id))
    };
    anyhow::ensure!(
        held > 0 || cannot == 0,
        "what you wrote cannot be sent again in {}: you may not write there, or it changed \
         something of somebody else's that is not there",
        g.name
    );
    anyhow::ensure!(held > 0, "nothing of yours was left out of {}", g.name);
    let n = crate::following::post_held_back(d, &g.id)?;
    Ok(api::GroupPostAgainReply { posted: n as u64 })
}

/// Leaves a group: says so in it, and in the same entry sets this person's
/// reach node to an empty list, so that the group stops naming their hosts
/// to whoever is in it or comes to it later
/// (`spaces.md#members-and-roles`). It ends the tokens they gave out
/// there. The empty list is all that is left of what they said about
/// their hosts there: an offer of the group asks afresh. From then on this
/// device does nothing with the group, and the others send it nothing
/// more.
///
/// Software asks first (D89). An owner leaves others behind only with
/// someone among them who looks after it: `admins` are made admins, in
/// the entry that leaves, and without one where nobody else is, leaving
/// is refused with the question. And whoever's devices have lately been
/// passing messages between two others who name no host there is told so
/// by name, and leaves only `anyway`.
pub fn leave(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    admins: &[api::typed::Reference],
    anyway: bool,
) -> anyhow::Result<api::GroupLeaveReply> {
    let g = joined_ref(d, group)?;
    let admins = leave_found(d, &g, admins, anyway, || Ok(()))?;
    Ok(api::GroupLeaveReply { admins })
}

/// Deletes an application's space for this person
/// (`spaces.md#deleting-a-space`, D369), by its id or the start of it, and
/// leaves it first where others are in it, as [`leave`] leaves a group
/// (`apps.md#approvals`, D321): its id, whether it was left, and whom
/// leaving made admins.
pub(crate) fn leave_application_space(
    d: &Arc<Daemon>,
    space: Ref<'_>,
    admins: &[api::typed::Reference],
    anyway: bool,
) -> anyhow::Result<(SpaceId, bool, Vec<String>)> {
    let g = application_ref(d, space)?;
    let account = d.core().account_id();
    let account = account.ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    // decided as it is written, since someone may join meanwhile
    let alone = d.write_and_push_with(&account, |core| {
        let alone = !core.in_with_others(&g.id);
        Ok(alone.then(|| vec![crate::deleted::deletion_of(core, &g.id)]))
    })?;
    let made = match alone {
        Some(_) => Vec::new(),
        // The deletion first: it does not stand until the leave is there,
        // and a crash between the two leaves the person in it, asked again.
        None => leave_found(d, &g, admins, anyway, || {
            let op = crate::deleted::deletion_of(&d.core(), &g.id);
            d.write_and_push(&account, vec![op]).map(|_| ())
        })?,
    };
    d.deleted.poke();
    Ok((g.id, alone.is_none(), made))
}

/// The space `space` names, as [`leave_application_space`] takes it, but
/// not one the person left.
pub(crate) fn application_space(d: &Daemon, space: Ref<'_>) -> anyhow::Result<SpaceId> {
    let g = application_ref(d, space)?;
    anyhow::ensure!(g.joined, "you left {}", g.name);
    Ok(g.id)
}

/// An application's space this person has and has not deleted, by its id
/// or the start of it, at least 8 hex digits, as `group-reach` names one:
/// one they are in, one that ended, and one they left before there were
/// deletions.
fn application_ref(d: &Daemon, space: Ref<'_>) -> anyhow::Result<Found> {
    let me = identity(d)?;
    let core = d.core();
    let is = |id: &SpaceId| match space {
        Ref::Id(_) => space.is_id(id),
        Ref::Typed(t) => {
            let t = t.to_ascii_lowercase();
            t.len() >= 8 && hex::encode(id).starts_with(&t)
        }
    };
    // An approval of one space names it by the id it had when it was
    // approved: once it has moved on, the one that goes on.
    let is = |id: &SpaceId| is(id) || core.chain(id).iter().any(is);
    let found: Vec<SpaceId> = core
        .spaces
        .iter()
        .filter(|(id, h)| {
            h.space.as_ref().is_some_and(|sp| {
                matches!(sp.profile(), cardinal_space::Profile::Named(_))
                    && (core.is_joined(id) || (sp.has_left(&me) && !core.is_deleted(id)))
                    && !core.is_superseded(id)
            }) && is(id)
        })
        .map(|(id, _)| *id)
        .collect();
    match found[..] {
        [id] => Ok(Found {
            id,
            name: crate::apps::local_name(&core, &id),
            joined: core.is_joined(&id),
        }),
        [] => anyhow::bail!("you are in no application's space {space}"),
        _ => anyhow::bail!("more than one application's space is {space}: give its id"),
    }
}

/// [`leave`], of a space found; `first` once nothing is left to ask, before
/// anything is written.
fn leave_found(
    d: &Arc<Daemon>,
    g: &Found,
    admins: &[api::typed::Reference],
    anyway: bool,
    first: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<Vec<String>> {
    let me = identity(d)?;
    let (made, names) = {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        anyhow::ensure!(sp.role_of(&me).is_some(), "you are not in {}", g.name);
        let contacts = core.contacts();
        let members = group::members(sp);
        let mut made: Vec<[u8; 32]> = Vec::new();
        for who in admins {
            let them = member_named_ref(&contacts, sp, who.as_ref())?;
            anyhow::ensure!(them != me, "you are leaving {}: name someone else", g.name);
            // An old oddity, kept to the byte (DEVIATIONS.md, Old oddities
            // kept): named as the way by name held them, NUL first as bytes.
            anyhow::ensure!(
                !sp.has_left(&them),
                "{} has left {}: name someone still in it",
                who.held(),
                g.name
            );
            if !made.contains(&them) {
                made.push(them);
            }
        }
        anyhow::ensure!(
            made.is_empty() || may_manage(sp, &me),
            "only an admin of {} can make someone an admin",
            g.name
        );
        let names: Vec<String> = made
            .iter()
            .map(|m| name_of(&me, &contacts, &members, m))
            .collect();
        let left = Leaving::of(&core, &g.id, sp, &me);
        if left.choose_admin && made.is_empty() {
            let others: Vec<String> = left.others.iter().map(|(_, n)| n.clone()).collect();
            let why = format!(
                "Who looks after {name}? You own it, and once you leave nobody in it can add \
                 anyone, you included. Choose one or more of {who} to be its admins as you \
                 leave.",
                name = g.name,
                who = others.join(", "),
            );
            let choose_admins = left.others.iter().map(someone).collect();
            return Err(LeaveAsks {
                why,
                choose_admins,
                relayed_for: Vec::new(),
            }
            .into());
        }
        if !left.relayed_for.is_empty() && !anyway {
            let why = format!(
                "{} Introduce them to each other first, or leave anyway.",
                relayed_warning(&left.relayed_for, &g.name),
            );
            return Err(LeaveAsks {
                why,
                choose_admins: Vec::new(),
                relayed_for: relayed_for_shown(&left.relayed_for),
            }
            .into());
        }
        (made, names)
    };
    let mut ops: Vec<SpaceOp> = made
        .iter()
        .map(|m| SpaceOp::add_member(*m, group::ADMIN))
        .collect();
    ops.extend(relationship::leave_ops(&me));
    first()?;
    d.write_and_push(&g.id, ops)?;
    // The account's nodes for it and for each it succeeds go, and with them
    // any "no hosts here" or "not this host here": an offer made again asks
    // afresh (D75).
    let gone = {
        let core = d.core();
        let chain = core.chain(&g.id);
        let acc = core
            .account()
            .and_then(|a| a.space.as_ref().map(|s| (a.id, s)));
        acc.map(|(id, st)| {
            let nodes = cardinal_space::account::spaces(st.state()).into_iter();
            let ops: Vec<_> = nodes
                .filter(|r| chain.contains(&r.space) && !r.declined)
                .map(|r| SpaceOp::delete(r.node))
                .collect();
            (id, ops)
        })
    };
    if let Some((account, ops)) = gone.filter(|(_, ops)| !ops.is_empty()) {
        d.write_and_push(&account, ops)?;
    }
    crate::mailbox::revoke_left(d, &g.id);
    d.bump();
    Ok(names)
}

/// How what this person writes in a group gets to another member, as
/// their own device sees it (D89): only what this device itself can tell.
/// It knows whom its person's devices talk to, and who names a host in the
/// group; whether two others are each other's contacts lives in their own
/// relationships, which the group never sees, and is nothing it guesses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Way {
    /// A trusted contact: their devices talk.
    Contact,
    /// They name a host in the group's reach node.
    Host,
    /// Not directly, but what this person writes goes to this member, a
    /// contact or one who names a host, who holds the group and passes it
    /// on. Whether it reaches them from there is not this device's to know.
    Through([u8; 32]),
    /// Nothing at all carries it from here: they are not a contact and name
    /// no host, and nobody else in the group is either.
    None,
}

/// What this device knows of a group's members, for [`Way`]: its own
/// person, whom the person's devices talk to, who names a host, and who is
/// in it, joined and not left.
pub(crate) struct Seen {
    pub me: [u8; 32],
    pub others: Vec<[u8; 32]>,
    pub contacts: Vec<[u8; 32]>,
    pub hosted: Vec<[u8; 32]>,
}

impl Seen {
    pub fn of(core: &Core, sp: &Space, me: &[u8; 32]) -> Seen {
        let all = core.contacts();
        let others: Vec<[u8; 32]> = sp
            .present()
            .into_iter()
            .filter(|m| m != me && sp.accepted_by(m))
            .collect();
        let contacts = others
            .iter()
            .filter(|m| cardinal_space::account::connects(&all, m))
            .copied()
            .collect();
        let mut hosted: Vec<[u8; 32]> = others.clone();
        hosted.push(*me);
        hosted.retain(|m| !relationship::reach_of(sp, m).is_empty());
        Seen {
            me: *me,
            others,
            contacts,
            hosted,
        }
    }

    /// How what this person writes gets to `who`.
    pub fn way_to(&self, who: &[u8; 32]) -> Way {
        if self.contacts.contains(who) {
            return Way::Contact;
        }
        if self.hosted.contains(who) {
            return Way::Host;
        }
        let carries =
            |m: &&[u8; 32]| *m != who && (self.contacts.contains(m) || self.hosted.contains(m));
        match self.others.iter().find(carries) {
            Some(m) => Way::Through(*m),
            None => Way::None,
        }
    }

    /// Whether anything could carry what `who` writes to this person: they
    /// are a contact, or this person names a host there, or some other
    /// contact of theirs is in it to pass it on. Without any of these
    /// nothing does, for certain.
    pub fn reaches_me(&self, who: &[u8; 32]) -> bool {
        self.contacts.contains(who)
            || self.hosted.contains(&self.me)
            || self.contacts.iter().any(|m| m != who)
    }
}

/// Two members, by identity and by what this person calls them.
type Named = ([u8; 32], String);

/// Two others this person's devices have been passing messages between.
pub(crate) struct RelayedFor {
    pub a: Named,
    pub b: Named,
}

/// What leaving a group would leave behind (D89).
pub(crate) struct Leaving {
    /// The others still in it, offered or joined.
    pub others: Vec<Named>,
    /// Those among them who look after it: its owner and admins.
    pub admins: Vec<Named>,
    /// Whether this person must choose someone to look after it first: they
    /// own it, others are in it, and none of them is an admin.
    pub choose_admin: bool,
    /// Pairs of others still in it whom this person's devices passed
    /// messages between lately ([`crate::core::RELAYED_FOR_MS`]), neither
    /// of whom names a host there: they may not reach each other once
    /// this person goes. A leaver cannot know whether two others are
    /// contacts; this is only what their devices saw.
    pub relayed_for: Vec<RelayedFor>,
}

impl Leaving {
    pub fn of(core: &Core, id: &SpaceId, sp: &Space, me: &[u8; 32]) -> Leaving {
        let contacts = core.contacts();
        let members = group::members(sp);
        let named = |id: &[u8; 32]| (*id, name_of(me, &contacts, &members, id));
        let others: Vec<&Member> = members
            .iter()
            .filter(|m| m.identity != *me && !m.left)
            .collect();
        let admins: Vec<Named> = others
            .iter()
            .filter(|m| m.role >= group::ADMIN)
            .map(|m| named(&m.identity))
            .collect();
        let owner = sp.owner() == Some(*me);
        let seen = Seen::of(core, sp, me);
        let relayed_for = core
            .relayed_for(id)
            .into_iter()
            .filter(|(a, b)| {
                let here = |m: &[u8; 32]| seen.others.contains(m) && !seen.hosted.contains(m);
                here(a) && here(b)
            })
            .map(|(a, b)| RelayedFor {
                a: named(&a),
                b: named(&b),
            })
            .collect();
        Leaving {
            choose_admin: owner && !others.is_empty() && admins.is_empty(),
            others: others.iter().map(|m| named(&m.identity)).collect(),
            admins,
            relayed_for,
        }
    }
}

/// A leaving refused to ask first (D89, D321), as `group-leave` and
/// `app-leave` refuse it: the question in words, and, as fields of the
/// error (`interface.md`, What an error says), whom the person may choose
/// to look after it or whom their devices have been passing messages
/// between, so that a window need not read them out of the words.
#[derive(Debug)]
pub struct LeaveAsks {
    pub why: String,
    pub choose_admins: Vec<api::Someone>,
    pub relayed_for: Vec<api::RelayedFor>,
}

impl std::fmt::Display for LeaveAsks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for LeaveAsks {}

impl LeaveAsks {
    /// What the error says besides why.
    pub fn more(&self) -> api::ErrorMore {
        api::ErrorMore {
            choose_admins: (!self.choose_admins.is_empty()).then(|| self.choose_admins.clone()),
            relayed_for: (!self.relayed_for.is_empty()).then(|| self.relayed_for.clone()),
            ..api::ErrorMore::new()
        }
    }
}

/// Someone named, as a request may name them.
fn someone((id, name): &Named) -> api::Someone {
    api::Someone {
        id: api::short_id(id),
        name: name.clone(),
    }
}

/// Pairs of members passed messages between, as a reply gives them.
fn relayed_for_shown(pairs: &[RelayedFor]) -> Vec<api::RelayedFor> {
    pairs
        .iter()
        .map(|o| api::RelayedFor {
            a: o.a.1.clone(),
            a_id: api::short_id(&o.a.0),
            b: o.b.1.clone(),
            b_id: api::short_id(&o.b.0),
        })
        .collect()
}

/// What the question a program's `leave` puts to the person carries (D367):
/// what [`leave_found`] would ask, ahead of the answer.
pub(crate) struct LeavingAsked {
    /// Whether nobody else is in it, whether it ended, and what coming back
    /// takes (D369).
    pub what: api::Leaving,
    /// Whom the person may choose to look after it, where they must.
    pub choose_admins: Vec<api::Someone>,
    pub relayed_for: Vec<api::RelayedFor>,
    /// [`Self::relayed_for`] in words; empty where there is none.
    pub warning: String,
}

/// [`LeavingAsked`] of a space, as things are now. Of one not open here,
/// what claims nothing: that others keep it.
pub(crate) fn leaving_asked(d: &Daemon, id: &SpaceId) -> LeavingAsked {
    let core = d.core();
    let what = leaving_shown(&core, id);
    let sp = core.spaces.get(id).and_then(|h| h.space.as_ref());
    let Some((sp, me)) = sp.zip(core.me()) else {
        return LeavingAsked {
            what,
            choose_admins: Vec::new(),
            relayed_for: Vec::new(),
            warning: String::new(),
        };
    };
    let mut l = Leaving::of(&core, id, sp, &me);
    if what.alone {
        l.choose_admin = false;
        l.relayed_for.clear();
    }
    let choose = l.others.iter().filter(|_| l.choose_admin);
    LeavingAsked {
        choose_admins: choose.map(someone).collect(),
        warning: relayed_warning(&l.relayed_for, &crate::apps::local_name(&core, id)),
        relayed_for: relayed_for_shown(&l.relayed_for),
        what,
    }
}

/// What leaving `space` does as things are now, as a window that asks says
/// it (D369).
fn leaving_shown(core: &Core, id: &SpaceId) -> api::Leaving {
    use crate::core::Back;
    let days = Some(crate::deleted::DAYS);
    let sp = core.spaces.get(id).and_then(|h| h.space.as_ref());
    let Some((sp, me)) = sp.zip(core.me()) else {
        return api::Leaving {
            alone: false,
            ended: false,
            days,
            ask: None,
        };
    };
    let alone = !core.in_with_others(id);
    // left before there were deletions, it comes back as any left does
    let comes_back = match alone {
        true => core.back_from_deletion(id) != Back::Ask,
        false => may_manage(sp, &me),
    };
    api::Leaving {
        alone,
        ended: alone && sp.ended(),
        days: days.filter(|_| comes_back),
        ask: (!comes_back).then(|| crate::deleted::who_could_add(core, id)),
    }
}

/// What leaving a group would leave behind, for a client to ask about
/// before it leaves (D89): who looks after it, whether the person must
/// choose someone to, and whom their devices have been passing messages
/// between.
pub fn leaving(d: &Daemon, group: Ref<'_>) -> anyhow::Result<api::GroupLeavingReply> {
    let g = joined_ref(d, group)?;
    let me = identity(d)?;
    let core = d.core();
    let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let l = Leaving::of(&core, &g.id, sp, &me);
    let relayed_for = relayed_for_shown(&l.relayed_for);
    Ok(api::GroupLeavingReply {
        group: g.id,
        name: g.name,
        admins: l.admins.iter().map(|(_, n)| n.clone()).collect(),
        choose_admin: l.choose_admin,
        relayed_for,
    })
}

/// What a person leaving is told of those their devices have been passing
/// messages between (D89).
fn relayed_warning(pairs: &[RelayedFor], group: &str) -> String {
    let each: Vec<String> = pairs
        .iter()
        .map(|p| {
            format!(
                "Your devices have been passing messages between {} and {}, and neither has \
                 named a host in {group}. They may not reach each other once you leave.",
                p.a.1, p.b.1
            )
        })
        .collect();
    each.join(" ")
}

/// The groups this person left and may add themselves back to: they own
/// them, or were an admin, and this device still holds them (D89).
fn left_groups(core: &Core, me: &[u8; 32]) -> Vec<Found> {
    let mut out = Vec::new();
    for (id, h) in &core.spaces {
        let Some(sp) = h.space.as_ref() else {
            continue;
        };
        if sp.profile() != group::GROUP || !sp.has_left(me) || core.is_superseded(id) {
            continue;
        }
        if may_manage(sp, me) && !sp.ended() {
            out.push(Found {
                id: *id,
                name: group::name(sp),
                joined: false,
            });
        }
    }
    out
}

/// The groups [`rejoin`] can take this person back to, for `groups`.
fn rejoinable(core: &Core, me: &[u8; 32]) -> Vec<api::Rejoin> {
    left_groups(core, me)
        .into_iter()
        .map(|g| {
            let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
            let members = sp.map_or(0, |sp| sp.present().len()) as u64;
            api::Rejoin {
                group: g.id,
                members,
                name: g.name,
            }
        })
        .collect()
}

/// An owner, or an admin, who left a group comes back: a leave takes no
/// role away, so they add themselves again, by an `add_member` that
/// descends from their leave, and have accepted it by doing so
/// (`spaces.md#holding-a-space`). Leaving is not a no (D280): where the
/// last answer they gave there before leaving named their hosts, they are
/// named again; otherwise their reach node stays the empty list the leave
/// left there until they share their host again. Whoever writes next in it
/// starts a key that is theirs too, and with it they read what was written
/// while they were away.
pub async fn rejoin(
    d: &Arc<Daemon>,
    group: &api::typed::Reference,
) -> anyhow::Result<api::GroupCreateReply> {
    let (held, group) = (group.held(), group.as_ref());
    let me = identity(d)?;
    let (found, left_some) = {
        let core = d.core();
        let found = pick_ref(left_groups(&core, &me), group, &[]);
        (found, left_any(&core, &me, group))
    };
    let g = match found {
        Ok(g) => g,
        Err(e) => {
            if let Ok(g) = find_among(d, group, false) {
                anyhow::bail!("you are in {} already", g.name);
            }
            // left, and not one who looks after it; an old oddity, kept to
            // the byte (DEVIATIONS.md, Old oddities kept): the group named
            // as the way by name held it, NUL first as bytes
            anyhow::ensure!(
                !left_some,
                "only an owner or admin of {held} can add themselves back: ask one of them \
                 to add you"
            );
            return Err(e);
        }
    };
    {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    }
    come_back(d, &g.id, &g.name).await?;
    d.bump();
    // It answers as `group-create` does (`interface.md`, D273): where the
    // person has a host, whether their hosts are named in it and whether a
    // yes waits, as the group stands. Nothing is asked again here.
    let (t, suite, mine) = {
        let core = d.core();
        // the name the group gives this person, which they come back by
        let mine = core
            .spaces
            .get(&g.id)
            .and_then(|h| h.space.as_ref())
            .and_then(|sp| group::members(sp).into_iter().find(|m| m.identity == me))
            .and_then(|m| m.name);
        let t = core.telling(&g.id);
        (t, core.space_suite_number_of(&g.id), mine)
    };
    // and, as `group-create` warns of the names it gives, whoever else
    // this device remembers by that name (D141, D283)
    let same_name = mine.and_then(|n| added_same_name(d, &[(me, n)]));
    Ok(api::GroupCreateReply {
        group: g.id,
        name: g.name,
        same_name,
        shared: t.has_hosts().then_some(t.shared),
        waiting: t.has_hosts().then_some(t.waiting),
        suite,
    })
}

/// Writes that this person is back in `space`, which they left and look
/// after ([`rejoin`]).
pub(crate) async fn come_back(d: &Arc<Daemon>, space: &SpaceId, name: &str) -> anyhow::Result<()> {
    let me = identity(d)?;
    d.write_and_push(space, vec![SpaceOp::add_member(me, group::ADMIN)])?;
    share_again(d, space, &me).await;
    unasked_again(d, space, name);
    Ok(())
}

/// Whether this person's answer in `sp` before they last left it was a
/// yes: whether the last list their own entries set in their reach node,
/// but for the empty one each leave writes, named hosts (D280). No answer
/// is a no, and so is an empty list.
fn shared_before_leaving(sp: &Space, me: &[u8; 32]) -> bool {
    use cardinal_space::entry::SpaceOpBody;
    let node = cardinal_space::state::reach_node_id(me);
    let mut yes = false;
    for id in sp.dag().log_order() {
        let Some(e) = sp.entry(id).filter(|e| e.author() == *me) else {
            continue;
        };
        if !sp.validity().is_valid(id) {
            continue;
        }
        let ops = e.ops();
        if ops.iter().any(|o| matches!(o.body(), SpaceOpBody::Leave)) {
            continue;
        }
        for o in ops {
            if let SpaceOpBody::Set {
                node: n,
                key: 1,
                value,
                ..
            } = o.body()
            {
                if *n == node {
                    yes = value
                        .as_ref()
                        .and_then(|v| v.as_list())
                        .is_some_and(|l| !l.is_empty());
                }
            }
        }
    }
    yes
}

/// After a rejoin, or joining again when added back: where this person
/// had said no to introducing unasked in the group when they left it, the
/// no is written again, since the leave took the account's node for it
/// (D75) and leaving is not a change of mind (as D280 keeps a yes to
/// sharing). A failure is logged, and the joining stands.
fn unasked_again(d: &Arc<Daemon>, space: &SpaceId, name: &str) {
    let write = {
        let core = d.core();
        let (Some(id), Some(acc)) = (
            core.account_id(),
            core.account().and_then(|h| h.space.as_ref()),
        ) else {
            return;
        };
        let st = acc.state();
        let dag = acc.dag();
        let no_now = !cardinal_space::account::introduces_unasked_in(st, &[*space]);
        let no_before =
            cardinal_space::account::left_saying_no_unasked(st, space, |e| dag.position(e));
        (no_before && !no_now).then(|| {
            (
                id,
                cardinal_space::account::introduce_unasked_ops(st, space, name, false),
            )
        })
    };
    if let Some((account, ops)) = write {
        if let Err(e) = d.write_and_push(&account, ops) {
            tracing::warn!(
                "keeping the no to introducing unasked in {}: {e:#}",
                crate::core::short(space)
            );
        }
    }
}

/// After a rejoin: names this person's hosts in `space` again where their
/// answer before leaving was a yes (D280). One that cannot be named now is
/// kept, as any yes is; a failure is logged, and the rejoin stands.
async fn share_again(d: &Arc<Daemon>, space: &SpaceId, me: &[u8; 32]) {
    let yes = {
        let core = d.core();
        let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
        sp.is_some_and(|sp| shared_before_leaving(sp, me))
    };
    if !yes {
        return;
    }
    match crate::mailbox::share_reach(d, space).await {
        Ok(_) => d.core().told_of_all(space),
        Err(e) => tracing::warn!(
            "naming the hosts again in {}: {e:#}",
            crate::core::short(space)
        ),
    }
}

/// `group-hand-on` (D293): the owner asks `who`, a member, to take the
/// group on, by field 4 of their member node, which every member's device
/// holds (as round 1217f reads it); with `ask` false, withdraws an ask not
/// yet taken up. Refused where this person does not own it, `who` is not a
/// member who has not left, or is this person, or is frozen.
pub fn hand_on_ask(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    who: Ref<'_>,
    ask: bool,
) -> anyhow::Result<api::Done> {
    let g = joined_ref(d, group)?;
    let me = identity(d)?;
    let ops = {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        anyhow::ensure!(
            sp.owner() == Some(me),
            "only the owner of {} can hand it on",
            g.name
        );
        anyhow::ensure!(!sp.ended(), "{} has ended already", g.name);
        let them = member_named_ref(&core.contacts(), sp, who)?;
        anyhow::ensure!(them != me, "you own it already");
        anyhow::ensure!(
            sp.role_of(&them).is_some() && !sp.has_left(&them),
            "they are not in {}",
            g.name
        );
        anyhow::ensure!(
            core.untrusted(&them) != Some(crate::core::Untrusted::Frozen),
            "they can no longer be trusted: nothing is handed to them"
        );
        let m = group::members(sp).into_iter().find(|m| m.identity == them);
        let node = m.as_ref().and_then(|m| m.node);
        let asked = m.as_ref().is_some_and(|m| m.asked_to_take_on.is_some());
        match (node, ask) {
            _ if asked == ask => Vec::new(),
            (Some(node), _) => vec![group::set_take_on(node, ask)],
            (None, true) => {
                let named = group::members(sp);
                let shown = name_of(&me, &core.contacts(), &named, &them);
                vec![group::create_member_asked(&them, &shown)]
            }
            (None, false) => Vec::new(),
        }
    };
    if !ops.is_empty() {
        d.write_and_push(&g.id, ops)?;
    }
    d.bump();
    Ok(api::Done {})
}

/// `group-take-on` (D293): this person answers the owner's ask to take
/// the group on. A yes makes the group they will own, every member in it
/// as they are and its owner as an admin, whose sealed genesis goes in the
/// group's set, where the owner's device finds it and hands the group on;
/// a no is kept in the person's journal, for all their devices, and the
/// owner is not told (D311).
pub fn take_on(d: &Arc<Daemon>, group: Ref<'_>, yes: bool) -> anyhow::Result<api::Done> {
    let g = joined_ref(d, group)?;
    if !yes {
        let written = d.core().decline_take_on(&g.id)?;
        for (space, bytes) in written {
            d.push(&space, vec![bytes]);
        }
        d.bump();
        return Ok(api::Done {});
    }
    let (s, genesis) = {
        let mut core = d.core();
        anyhow::ensure!(
            core.take_on_asked(&g.id).is_some(),
            "nobody asked you to take {} on",
            g.name
        );
        let me = core.me().ok_or_else(|| anyhow::anyhow!("no identity"))?;
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        let owner = sp.owner();
        let named: Vec<([u8; 32], u64)> = sp
            .present()
            .into_iter()
            .filter(|w| *w != me)
            .filter_map(|w| {
                let r = sp.role_of(&w)?;
                Some((w, if Some(w) == owner { group::ADMIN } else { r }))
            })
            .collect();
        core.make_handed(&*d.store, &g.id, &named)?
    };
    tracing::info!("made {} to take {} on", crate::core::short(&s), g.name);
    // in the group's set, which its holders reconcile: a notice alone
    // does not bring a sealed genesis of another space
    d.push(&g.id, vec![genesis]);
    let (d2, space) = (d.clone(), g.id);
    d.rt.spawn(async move {
        crate::following::reconcile_with_peers(&d2, &space).await;
    });
    d.bump();
    Ok(api::Done {})
}

/// `group-start-fresh` (D294): the owner starts the group fresh, every
/// member and role kept, holding what is current and nothing deleted.
/// Answers the successor.
pub async fn start_fresh(
    d: &Arc<Daemon>,
    group: Ref<'_>,
) -> anyhow::Result<api::GroupStartFreshReply> {
    let g = joined_ref(d, group)?;
    let me = identity(d)?;
    {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        anyhow::ensure!(
            sp.owner() == Some(me),
            "only the owner of {} can start it fresh",
            g.name
        );
    }
    let done = crate::following::start_fresh(d, &g.id).await?;
    d.bump();
    Ok(api::GroupStartFreshReply { group: done.new })
}

/// `group-move` (D206): the owner moves a group to the stronger space
/// suite numbered `suite` (`spaces.md#moving-to-a-stronger-suite`).
/// Refused, with nothing written, where this person does not own it,
/// where the suite does not replace the group's, or where this software
/// lacks it. Answers the group it moved to, and the one it left.
pub fn group_move(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    suite: u64,
) -> anyhow::Result<api::GroupMoveReply> {
    let g = joined_ref(d, group)?;
    let to = cardinal_identity::suites::space_suite_numbered(suite)
        .ok_or_else(|| anyhow::anyhow!("suite {suite} is a format this app doesn't speak"))?;
    let done = crate::following::move_to_suite(d, &g.id, &to)?;
    let was = {
        let core = d.core();
        let sp = core.spaces.get(&done.new).and_then(|h| h.space.as_ref());
        sp.and_then(|s| s.succeeds()).unwrap_or(g.id)
    };
    Ok(api::GroupMoveReply {
        group: done.new,
        was,
    })
}

/// Whether this person left a group `group` names, whatever their role.
fn left_any(core: &Core, me: &[u8; 32], group: Ref<'_>) -> bool {
    let all: Vec<Found> = core
        .spaces
        .iter()
        .filter_map(|(id, h)| {
            let sp = h.space.as_ref()?;
            (sp.profile() == group::GROUP && sp.has_left(me) && !core.is_superseded(id)).then(
                || Found {
                    id: *id,
                    name: group::name(sp),
                    joined: false,
                },
            )
        })
        .collect();
    pick_ref(all, group, &[]).is_ok()
}

/// What is said of this person's reach node in a group, for a client to
/// show: the members by the names this person sees.
fn telling_of(core: &Core, id: &SpaceId, me: &[u8; 32]) -> api::GroupReach {
    let t = core.telling(id);
    let contacts = core.contacts();
    let open = core.spaces.get(id).and_then(|h| h.space.as_ref());
    let members = open.map(group::members).unwrap_or_default();
    let names = |who: &[[u8; 32]]| -> Vec<String> {
        who.iter()
            .map(|m| name_of(me, &contacts, &members, m))
            .collect()
    };
    api::GroupReach {
        shared: t.shared,
        ask: t.ask(),
        who: names(&t.who),
        added: names(t.added()),
        waiting: t.waiting,
        said_no: t.said_no,
        set: t.set,
        what: t.what,
    }
}

/// The groups where someone this person refuses still reads where their
/// hosts are, for a client to ask about as part of refusing: each group's
/// id and name, and what is seen there.
pub fn naming_hosts_shown(core: &Core, who: &[u8; 32]) -> Vec<api::GroupShown> {
    let groups = core.groups_naming_hosts_to(who).into_iter();
    groups
        .filter_map(|id| {
            let sp = core.spaces.get(&id)?.space.as_ref()?;
            let name = group::name(sp);
            Some(api::GroupShown {
                group: id,
                name,
                what: core.telling(&id).what,
            })
        })
        .collect()
}

/// [`naming_hosts_shown`] as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn naming_hosts_to_by_name(core: &Core, who: &[u8; 32]) -> Json {
    let groups = core.groups_naming_hosts_to(who).into_iter();
    let all: Vec<Json> = groups
        .filter_map(|id| {
            let sp = core.spaces.get(&id)?.space.as_ref()?;
            let name = group::name(sp);
            Some(json!({"group": hex::encode(id), "name": name, "what": core.telling(&id).what}))
        })
        .collect();
    json!(all)
}

/// Joins a group offered to this person with a first entry of theirs there
/// (`profiles.md#group`): their reach node set to their hosts, or to an
/// empty list where they do not want every member to have them, which the
/// account records as their no (D75). With no host to name, and no no,
/// the list is left unset and the entry is empty. Where they have a host,
/// among contacts too, that is theirs to say (D166): `reach` is their
/// answer, and with none it is a no, written as theirs.
/// `shared` in what comes back says whether the list names a host.
pub async fn join(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    reach: Option<bool>,
) -> anyhow::Result<api::GroupJoinReply> {
    let g = find_among(d, group, false)?;
    join_found(d, g, reach).await
}

/// [`join`], of the group whose id is exactly `id`, and no other: not the
/// one in its place, nor one found by name, as answering a call there joins
/// that group alone (`calls.md#someone-only-offered-the-group`).
pub(crate) async fn join_exact(
    d: &Arc<Daemon>,
    id: &SpaceId,
    reach: Option<bool>,
) -> anyhow::Result<api::GroupJoinReply> {
    let me = identity(d)?;
    let g = {
        let core = d.core();
        let sp = core.spaces.get(id).and_then(|h| h.space.as_ref());
        let sp = sp.filter(|sp| sp.profile() == group::GROUP && !sp.has_left(&me));
        let sp = sp.filter(|_| !core.is_superseded(id));
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not here to join"))?;
        found(&core, id, sp)
    };
    join_found(d, g, reach).await
}

/// Why a space offered to `me` is not joined, where whoever added them
/// there is contested or frozen: contacts SHOULD NOT accept new space
/// memberships from a contested identity
/// (`identity.md#contested-identities`), and a frozen one can no longer
/// be trusted (`#frozen-identities`). In words, naming them.
pub(crate) fn offered_by_untrusted(core: &Core, space: &SpaceId, me: &[u8; 32]) -> Option<String> {
    // A successor offered in place of a group this person is in is no new
    // membership: it is shown as a space handed on, which they accept or
    // decline, a frozen owner's included (`spaces.md#following`).
    // One they were left out of and are added to again is.
    let offer = core.offered_successor(space);
    if offer.is_some_and(|o| o.why != crate::core::Offered::AddedAgain) {
        return None;
    }
    let sp = core.spaces.get(space)?.space.as_ref()?;
    let by = sp.added_by(me).filter(|by| by != me)?;
    let why = core.untrusted(&by)?;
    let name = name_of(me, &core.contacts(), &group::members(sp), &by);
    Some(format!("not joined: {}", why.said_of(&name)))
}

async fn join_found(
    d: &Arc<Daemon>,
    g: Found,
    reach: Option<bool>,
) -> anyhow::Result<api::GroupJoinReply> {
    if g.joined {
        return Ok(api::GroupJoinReply::new());
    }
    let me = identity(d)?;
    if let Some(why) = offered_by_untrusted(&d.core(), &g.id, &me) {
        anyhow::bail!(why);
    }
    take_up_own(d, &g.id, &g.name)?;
    // Their answer, asked as they join; no answer is a no (D166), which is
    // written as theirs where they have a host. With no host and nothing
    // said, there is nothing to say, and joining leaves the list unset
    // (D75). A yes with a host that could not be reached for a token is
    // kept on this device, against the list as it is, and finished later.
    let (shared, waiting) = answer_reach(d, &g.id, reach).await?;
    // Joining always writes an entry (D162): where the reach node said
    // nothing, one with no ops, which changes nothing in the state and
    // tells every member, and this person's own devices, that they joined.
    accept_with_an_entry(d, &g.id, &me)?;
    if !d.core().is_joined(&g.id) {
        // The joining is kept in the account too, as a node for the space
        // (D75).
        let account = d
            .core()
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        // a successor offered in place of a group they were in takes its
        // place in the account, as one followed does
        let ops = d.core().joining_ops(&g.id, &g.name);
        d.write_and_push(&account, ops)?;
    }
    unasked_again(d, &g.id, &g.name);
    d.bump();
    Ok(api::GroupJoinReply {
        group: Some(g.id),
        name: Some(g.name),
        shared: Some(shared),
        waiting: Some(waiting),
    })
}

/// Writes the joining owed in every space this person joined before it
/// opened here: open now, recorded in their account as joined, their own
/// role there, and no entry of theirs yet (`spaces.md#holding-a-space`,
/// D170). Another device of theirs may have joined it, or this one before
/// the key arrived; a second empty entry from another of their devices
/// changes nothing.
pub(crate) fn write_owed_joins(d: &Arc<Daemon>) {
    let (me, owed) = {
        let core = d.core();
        let Some(me) = core.me() else {
            return;
        };
        if core.untrusted(&me).is_some() {
            return;
        }
        let owed: Vec<SpaceId> = core
            .spaces
            .iter()
            .filter_map(|(id, h)| {
                let sp = h.space.as_ref()?;
                let owed = !sp.accepted_by(&me)
                    && sp.role_of(&me).is_some()
                    && !sp.has_left(&me)
                    && !sp.ended();
                (owed && core.is_joined(id)).then_some(*id)
            })
            .collect();
        (me, owed)
    };
    for id in owed {
        if let Err(e) = accept_with_an_entry(d, &id, &me) {
            tracing::debug!("joining {} now it is open: {e:#}", crate::core::short(&id));
        }
    }
}

/// Writes an entry with no ops in `space`, where `me` has written none
/// that counts there yet: a join with nothing else to say
/// (`spaces.md#holding-a-space`, D162). Acceptance is any valid entry.
pub(crate) fn accept_with_an_entry(
    d: &Arc<Daemon>,
    space: &SpaceId,
    me: &[u8; 32],
) -> anyhow::Result<()> {
    let written = {
        let mut core = d.core();
        let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
        let Some(sp) = sp else {
            // not open here yet: the first entry written once it is
            // accepts it
            tracing::debug!(
                "space {} not open: no entry to join it yet",
                crate::core::short(space)
            );
            return Ok(());
        };
        if sp.accepted_by(me) {
            return Ok(());
        }
        core.write_entry(space, Vec::new())?
    };
    d.push(space, vec![written.1]);
    d.bump();
    Ok(())
}

/// Says whether the members of a group have where this person's hosts are,
/// by setting their reach node there: to their hosts, or to an empty list.
/// The list is their answer, and nothing else keeps one. A person may say
/// no anywhere, among contacts too, and no device of theirs then fills it
/// in again. A yes where the hosts are named already writes nothing in
/// the group. Either way the person has now been told of everyone added
/// there, and this device notes it: `added` is empty here afterwards.
/// With no host a yes has nothing to share, and fails saying so: nothing
/// is kept for when there is one. With a host that cannot be reached now
/// the yes is kept on this device, and `waiting` says so.
pub async fn set_reach(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    share: bool,
) -> anyhow::Result<api::GroupReachReply> {
    use crate::mailbox::Shared;
    let g = reach_ref(d, group)?;
    if !share {
        // Written even where the list is empty already: a yes that
        // another of their devices keeps for later gives way to a list
        // set after it, and to nothing else.
        crate::mailbox::say_reach(d, &g.id, false).await?;
        d.core().drop_yes(&g.id);
        d.core().told_of_all(&g.id);
        d.bump();
        return Ok(api::GroupReachReply {
            shared: Some(false),
            waiting: Some(false),
            taken_out: None,
        });
    }
    let waiting = match crate::mailbox::share_reach(d, &g.id).await? {
        Shared::Named => false,
        Shared::Waiting => true,
        Shared::NoHost => anyhow::bail!(
            "you have no always-on device, so there is nothing to share with {}. Nothing was \
             changed, and nothing is kept for later: say so again once you have one",
            g.name
        ),
    };
    d.core().told_of_all(&g.id);
    d.bump();
    Ok(api::GroupReachReply {
        shared: Some(!waiting),
        waiting: Some(waiting),
        taken_out: None,
    })
}

/// The person takes one host of theirs out of a group's list (D75): the
/// account records "not this host here", so it does not name itself there
/// again until they say `share`.
pub async fn no_host(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    host: &str,
) -> anyhow::Result<api::GroupReachReply> {
    let g = reach_ref(d, group)?;
    let key = crate::mailbox::host_by_name(d, host)?;
    let named = crate::mailbox::take_out_host(d, &g.id, &key).await?;
    d.bump();
    Ok(api::GroupReachReply {
        shared: None,
        waiting: None,
        taken_out: Some(named),
    })
}

/// Says no to a group offered to this person. Nothing is written in it, and
/// it is not offered again.
pub fn decline(d: &Arc<Daemon>, group: Ref<'_>) -> anyhow::Result<()> {
    let g = find_among(d, group, false)?;
    anyhow::ensure!(!g.joined, "you are in {}: leave it instead", g.name);
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let op = cardinal_space::account::create_declined(&g.id, &g.name);
    // A call there that rings stops: a ring in a declined group does not
    // ring (`calls.md#someone-only-offered-the-group`). The person's other devices stop
    // once the decline reaches them. Before it is written, or what looks at
    // every change could find it first, and take it for another device's.
    crate::calls::stop_ringing_in(d, &g.id, true);
    d.write_and_push(&account, vec![op])?;
    d.bump();
    Ok(())
}

/// What this person calls a member: themselves, a contact's petname, or the
/// name the group shows.
/// The members of a group and those taken out of it, for naming whoever
/// wrote what is there: someone taken out is still shown by the name the
/// others saw (`group::taken_out`).
fn named_in(sp: &Space) -> Vec<Member> {
    let mut all = group::members(sp);
    all.extend(group::taken_out(sp));
    all
}

/// How a client names a role.
pub(crate) fn role_name(role: u64) -> &'static str {
    match role {
        group::OWNER => "owner",
        group::ADMIN => "admin",
        group::READER => "reader",
        _ => "member",
    }
}

/// The successions this person made of the group `id`, or of the one it
/// succeeds (`was`), that did not stand, each with the group it left: what
/// the old group alone says of them, their successor held here or not.
fn fell_here(core: &Core, id: &SpaceId, was: Option<SpaceId>) -> Vec<(SpaceId, OwnEnd)> {
    let of = |s: SpaceId| core.fallen_successions(&s).into_iter().map(move |e| (s, e));
    of(*id).chain(was.into_iter().flat_map(of)).collect()
}

/// One of this person's own successions, as a window shows it: the *group
/// change* of the `succeed` `e` in `old`, with the group it left and the one
/// it moved to, the device of theirs that made it, whom it left out, what
/// roles it changed where its successor is held, and whom it handed the
/// group on to (D334).
fn own_change(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    named: &[Member],
    old: &SpaceId,
    e: &OwnEnd,
) -> api::GroupChange {
    let mut all: Vec<Member> = named.to_vec();
    if let Some(o) = core.spaces.get(old).and_then(|h| h.space.as_ref()) {
        all.extend(named_in(o));
    }
    let name = |w: &[u8; 32]| name_of(me, contacts, &all, w);
    let mut c = change_of(core, me, contacts, &all, &e.to);
    if core.changes_of(&e.to).is_none() {
        c.taken_out = e.left_out.iter().map(name).collect();
    }
    c.group = Some(*old);
    c.to = Some(e.to);
    c.by = Some(name(me));
    c.at = e.time;
    c.seen = core.spaces.get(&e.to).and_then(|h| h.notes().first_seen_ms);
    // a device since removed is named by its deleted node
    c.device = device_called(core, &e.device);
    c.id = Some(e.entry);
    c.handed_to = e
        .new_owner
        .map(|o| o.map_or_else(|| "nobody".to_owned(), |o| name(&o)));
    c
}

/// [`own_change`] of a succession that does not count, or would not were
/// the device that made it removed as lost now: whether it waits for the
/// person's review, or, handed on, for a yes of its own, which `waits` does
/// not say.
fn lost_change(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    named: &[Member],
    old: &SpaceId,
    e: &OwnEnd,
) -> api::GroupChange {
    let mut c = own_change(core, me, contacts, named, old, e);
    // read from what was kept (D282): its entry is work of a removed key
    // that was not kept. A device removed as no longer used had its work
    // kept first, and one still in use wrote one that fell otherwise
    let lost = core.is_set_aside(old, &e.entry);
    c.lost = Some(lost);
    c.waits = Some(lost && core.moves_awaiting(old).iter().any(|w| w.entry == e.entry));
    c
}

/// The moves of the group `id` among the person's work that awaits their
/// review (D334), each a *group change*: until they answer, its members are
/// back in `id`.
pub(crate) fn changes_awaiting(core: &Core, id: &SpaceId) -> Vec<api::GroupChange> {
    let Some(me) = core.me() else {
        return Vec::new();
    };
    let contacts = core.contacts();
    let ends = core.moves_awaiting(id);
    ends.iter()
        .map(|e| lost_change(core, &me, &contacts, &[], id, e))
        .collect()
}

/// What the device `key`, removed as lost or about to be, did to this
/// person's groups that will not count: each succession of its that nothing
/// vouched for or kept, and that the review, or a yes of its own where it
/// hands the group on, may bring back (D334).
pub(crate) fn changes_not_counting(
    core: &Core,
    key: &cardinal_identity::KeyId,
) -> Vec<api::GroupChange> {
    let Some(me) = core.me() else {
        return Vec::new();
    };
    let contacts = core.contacts();
    let mut out = Vec::new();
    for (id, h) in &core.spaces {
        let Some(sp) = h.space.as_ref().filter(|s| s.profile() == group::GROUP) else {
            continue;
        };
        for e in core.own_ends(id).iter().filter(|e| e.device == *key) {
            if !core.is_set_aside(id, &e.entry) && !sp.not_yet_witnessed(&e.entry) {
                continue;
            }
            let mut c = lost_change(core, &me, &contacts, &[], id, e);
            c.lost = Some(true);
            c.waits = Some(e.new_owner.is_none());
            c.name = Some(core.space_called(id));
            out.push(c);
        }
    }
    out
}

/// A *group change* as the way by name gives it.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
fn group_change_json(c: &api::GroupChange) -> Json {
    let mut v = json!({
        "taken_out": c.taken_out,
        "roles": c.roles.iter().map(|r| json!({
            "name": r.name,
            "from": r.from,
            "to": r.to,
        })).collect::<Vec<_>>(),
        "group": c.group.map(hex::encode),
        "to": c.to.map(hex::encode),
        "by": c.by,
        "at": c.at,
        "seen": c.seen,
        "device": c.device,
        "id": c.id.map(hex::encode),
    });
    if let Some(l) = c.lost {
        v["lost"] = json!(l);
    }
    if let Some(w) = c.waits {
        v["waits"] = json!(w);
    }
    if let Some(h) = &c.handed_to {
        v["handed_to"] = json!(h);
    }
    if let Some(n) = &c.name {
        v["name"] = json!(n);
    }
    if c.fresh == Some(true) {
        v["fresh"] = json!(true);
    }
    v
}

/// Who moved a group to `succ`, by what this person calls them: this person
/// where a `succeed` of theirs names it, else whoever made it.
fn mover(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    named: &[Member],
    succ: &SpaceId,
    sp: &cardinal_space::Space,
) -> (String, Option<OwnEnd>) {
    let ends = sp.succeeds().map(|o| core.own_ends(&o)).unwrap_or_default();
    let own = ends.into_iter().find(|e| e.to == *succ);
    let who = own.as_ref().map_or(sp.creator(), |_| *me);
    (name_of(me, contacts, named, &who), own)
}

/// What the person calls the device of theirs whose key is `key`: none
/// where it is this one.
pub(crate) fn device_called(core: &Core, key: &cardinal_identity::KeyId) -> Option<String> {
    if *key == core.keys.key() {
        return None;
    }
    let acc = core.account().and_then(|a| a.space.as_ref())?;
    cardinal_space::account::device_name_ever(acc.state(), key)
}

/// Who made the successor `succ`, by what this person calls them, where
/// it is held here.
fn made_by(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    named: &[Member],
    succ: &SpaceId,
) -> Option<String> {
    let sp = core.spaces.get(succ)?.space.as_ref()?;
    Some(name_of(me, contacts, named, &sp.creator()))
}

/// What a successor changed, as this person names those it concerns:
/// `taken_out`, names, and `roles`, each `{name, from, to}`.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
fn change_json(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    named: &[Member],
    succ: &SpaceId,
) -> Json {
    let Some((out, roles)) = core.changes_of(succ) else {
        let mut c = json!({"taken_out": [], "roles": []});
        if was_fresh(core, succ) {
            c["fresh"] = json!(true);
        }
        return c;
    };
    // the old space knows them all by name
    let old = core
        .spaces
        .get(succ)
        .and_then(|h| h.space.as_ref()?.succeeds());
    let old = old.and_then(|o| core.spaces.get(&o)?.space.as_ref());
    let mut all: Vec<Member> = named.to_vec();
    if let Some(o) = old {
        all.extend(named_in(o));
    }
    let name = |w: &[u8; 32]| name_of(me, contacts, &all, w);
    let mut c = json!({
        "taken_out": out.iter().map(name).collect::<Vec<_>>(),
        "roles": roles.iter().map(|(w, from, to)| json!({
            "name": name(w),
            "from": role_name(*from),
            "to": role_name(*to),
        })).collect::<Vec<_>>(),
    });
    if was_fresh(core, succ) {
        c["fresh"] = json!(true);
    }
    c
}

/// Whether the successor `succ`, held here, is a fresh start (D294): its
/// *group change* says so (`fresh`, D305), so that a window says what was
/// deleted was left behind.
fn was_fresh(core: &Core, succ: &SpaceId) -> bool {
    core.spaces
        .get(succ)
        .and_then(|h| h.space.as_ref())
        .and_then(|sp| sp.succession())
        .is_some_and(|s| s.fresh_start)
}

/// [`change_json`], typed: what a group's move changed, by the names this
/// person sees.
fn change_of(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    named: &[Member],
    succ: &SpaceId,
) -> api::GroupChange {
    let mut c = cardinal_interface::new!(api::GroupChange {
        roles: Vec::new(),
        taken_out: Vec::new()
    });
    c.fresh = was_fresh(core, succ).then_some(true);
    let Some((out, roles)) = core.changes_of(succ) else {
        return c;
    };
    // the old space knows them all by name
    let old = core
        .spaces
        .get(succ)
        .and_then(|h| h.space.as_ref()?.succeeds());
    let old = old.and_then(|o| core.spaces.get(&o)?.space.as_ref());
    let mut all: Vec<Member> = named.to_vec();
    if let Some(o) = old {
        all.extend(named_in(o));
    }
    let name = |w: &[u8; 32]| name_of(me, contacts, &all, w);
    c.taken_out = out.iter().map(name).collect();
    c.roles = roles
        .iter()
        .map(|(w, from, to)| api::RoleChange {
            name: name(w),
            from: role_name(*from).into(),
            to: role_name(*to).into(),
        })
        .collect();
    c
}

/// A group change that stands though the device that made it was lost (D84,
/// D334): another device vouched for it, or the person kept it, before the
/// loss or in their review, and it is listed for the person to undo if they
/// do not recognise it. `group`, the group it left, and `to`, the
/// one it moved to (what `recover-undo` takes); who and which device, when,
/// what it changed, who it was handed on to if it was, whether undo can
/// put it right and what undo does, in words, and `undone`, the group an
/// undo made.
pub(crate) fn kept_change_of(
    core: &Core,
    old: &SpaceId,
    new: &SpaceId,
    undone: Option<&str>,
) -> Option<api::KeptChange> {
    let me = core.me()?;
    let contacts = core.contacts();
    let sp = core.spaces.get(new)?.space.as_ref()?;
    let mut all = named_in(sp);
    if let Some(o) = core.spaces.get(old).and_then(|h| h.space.as_ref()) {
        all.extend(named_in(o));
    }
    let c = change_of(core, &me, &contacts, &all, new);
    let name = |w: &[u8; 32]| name_of(&me, &contacts, &all, w);
    let group_name = group::name(sp);
    let handed = sp.owner().filter(|o| *o != me).map(|o| name(&o));
    let undo = match &handed {
        Some(h) => format!(
            "Undo cannot take {group_name} back: it was handed on to {h}, who holds it now. \
             Only they can hand it back."
        ),
        None if c.taken_out.is_empty() && c.roles.is_empty() => {
            format!("There is nothing to undo: nobody in {group_name} was taken out by it.")
        }
        None => {
            let mut parts = Vec::new();
            if !c.taken_out.is_empty() {
                parts.push(format!("adds back {}", c.taken_out.join(", ")));
            }
            for r in &c.roles {
                parts.push(format!("gives {} back the role of {}", r.name, r.from));
            }
            format!(
                "Undo moves {group_name} on again: it {}.",
                parts.join(", and ")
            )
        }
    };
    // the group an undo made, kept in hex: one not in hex this software
    // never writes, and is left out
    let undone = undone.and_then(|u| {
        let id = hex::decode(u)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        if id.is_none() {
            tracing::error!("the group an undo made, {u:?}, is not one");
        }
        id
    });
    Some(api::KeptChange {
        group: *old,
        to: *new,
        name: group_name,
        by: mover(core, &me, &contacts, &all, new, sp).0,
        at: sp.entry(new).and_then(|g| g.time()),
        device: core.moved_by_device(new),
        can_undo: handed.is_none() && !(c.taken_out.is_empty() && c.roles.is_empty()),
        handed_to: handed,
        undo,
        undone,
        roles: c.roles,
        taken_out: c.taken_out,
    })
}

/// [`kept_change_of`] as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub(crate) fn kept_change_json(
    core: &Core,
    old: &SpaceId,
    new: &SpaceId,
    undone: Option<&str>,
) -> Option<Json> {
    let me = core.me()?;
    let contacts = core.contacts();
    let sp = core.spaces.get(new)?.space.as_ref()?;
    let mut all = named_in(sp);
    if let Some(o) = core.spaces.get(old).and_then(|h| h.space.as_ref()) {
        all.extend(named_in(o));
    }
    let mut c = change_json(core, &me, &contacts, &all, new);
    // a *kept change* says nothing of a fresh start, as main had it
    if let Some(o) = c.as_object_mut() {
        o.remove("fresh");
    }
    let name = |w: &[u8; 32]| name_of(&me, &contacts, &all, w);
    let group_name = group::name(sp);
    let handed = sp.owner().filter(|o| *o != me).map(|o| name(&o));
    let nothing = [&c["taken_out"], &c["roles"]]
        .iter()
        .all(|v| v.as_array().is_none_or(|a| a.is_empty()));
    let undo = match &handed {
        Some(h) => format!(
            "Undo cannot take {group_name} back: it was handed on to {h}, who holds it now. \
             Only they can hand it back."
        ),
        None if nothing => {
            format!("There is nothing to undo: nobody in {group_name} was taken out by it.")
        }
        None => {
            let mut parts = Vec::new();
            let out: Vec<String> = c["taken_out"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            if !out.is_empty() {
                parts.push(format!("adds back {}", out.join(", ")));
            }
            for r in c["roles"].as_array().into_iter().flatten() {
                parts.push(format!(
                    "gives {} back the role of {}",
                    r["name"].as_str().unwrap_or("Someone"),
                    r["from"].as_str().unwrap_or("member")
                ));
            }
            format!(
                "Undo moves {group_name} on again: it {}.",
                parts.join(", and ")
            )
        }
    };
    c["group"] = json!(hex::encode(old));
    c["to"] = json!(hex::encode(new));
    c["name"] = json!(group_name);
    c["by"] = json!(mover(core, &me, &contacts, &all, new, sp).0);
    c["at"] = json!(sp.entry(new).and_then(|g| g.time()));
    c["device"] = json!(core.moved_by_device(new));
    c["handed_to"] = json!(handed);
    c["can_undo"] = json!(handed.is_none() && !nothing);
    c["undo"] = json!(undo);
    c["undone"] = json!(undone);
    Some(c)
}

/// How long the note of how a group moved stays, unless cleared first.
const MOVED_FOR_MS: u64 = 7 * 24 * 3600 * 1000;

/// That this person may write in a group: a writer, an admin or its owner.
/// A reader reads.
fn may_write_in(d: &Daemon, g: &Found) -> anyhow::Result<()> {
    let me = identity(d)?;
    let core = d.core();
    let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let role = sp.role_of(&me);
    anyhow::ensure!(
        role.is_some_and(|r| r >= group::WRITER),
        "you can read {} but not write in it: its owner made you a reader",
        g.name
    );
    Ok(())
}

/// The person cleared the note of how a group moved.
/// `group-refused-seen` (D179): the person has seen that someone they
/// refuse was added to the group; `groups` says it no longer.
pub fn refused_seen(d: &Daemon, group: Ref<'_>) -> anyhow::Result<api::Done> {
    let g = find_among(d, group, false)?;
    d.core().refused_seen(&g.id);
    d.bump();
    Ok(api::Done {})
}

/// `group-not-added-seen` (D305): the person puts aside the note of whom
/// the move to a group left out; `groups` gives them no longer.
pub fn not_added_seen(d: &Daemon, group: Ref<'_>) -> anyhow::Result<api::Done> {
    let g = find_among(d, group, false)?;
    d.core().not_added_seen(&g.id);
    d.bump();
    Ok(api::Done {})
}

pub fn moved_seen(d: &Daemon, group: Ref<'_>) -> anyhow::Result<api::Done> {
    let g = find_among(d, group, false)?;
    d.core().moved_seen(&g.id);
    d.bump();
    Ok(api::Done {})
}

/// The person's OK to a group another of their devices handed on
/// (`spaces.md#a-succession-by-a-device-that-is-later-removed`, "A hand-on
/// is confirmed on purpose", D334): keeps each hand-on `moves` names (by the
/// earlier group it left, and in `to`, beside it, the group it moved to,
/// as `to_confirm` gives them, or `did_not_stand_changes` one that fell with
/// a lost device) that still awaits their word, a `keep` of the `succeed`,
/// and clears the note as [`moved_seen`] does. A move the person was not shown, one that arrived
/// after, is not kept. Without `to`, a move is named by the group it left
/// alone, which is refused where the person's devices moved that group to
/// two places. Answers how many entries it wrote.
pub fn confirm_move(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    moves: &[bytes::Bytes],
    to: &[bytes::Bytes],
) -> anyhow::Result<api::GroupConfirmMoveReply> {
    let g = find_among(d, group, false)?;
    anyhow::ensure!(
        !moves.is_empty(),
        "say which moves the person saw (moves: the groups to_confirm gives)"
    );
    anyhow::ensure!(
        to.is_empty() || to.len() == moves.len(),
        "to names where each move went, one for each of moves"
    );
    let id_of = |m: &bytes::Bytes| -> anyhow::Result<SpaceId> {
        let id: Option<SpaceId> = m[..].try_into().ok();
        id.ok_or_else(|| anyhow::anyhow!("a move is a group id in hex: {}", hex::encode(m)))
    };
    let seen = moves
        .iter()
        .map(id_of)
        .collect::<anyhow::Result<Vec<_>>>()?;
    let written = if to.is_empty() {
        d.core().confirm_moves(&g.id, &seen)?
    } else {
        let to = to.iter().map(id_of).collect::<anyhow::Result<Vec<_>>>()?;
        let pairs: Vec<(SpaceId, SpaceId)> = seen.into_iter().zip(to).collect();
        d.core().confirm_moves_to(&g.id, &pairs)?
    };
    let kept = written.len() as u64;
    for (space, bytes) in written {
        d.push(&space, vec![bytes]);
    }
    // one that fell stands again now
    crate::following::follow(d);
    crate::recovering::said_theirs(d, moves, to);
    d.bump();
    Ok(api::GroupConfirmMoveReply { kept })
}

/// The hand-ons that await the person's word, on the way to group `id` or
/// of `id` itself ([`Core::moves_to_confirm`]), each a *group change*.
fn to_confirm_of(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    named: &[Member],
    id: &SpaceId,
) -> Vec<api::GroupChange> {
    let mut out = Vec::new();
    for (old, new) in core.moves_to_confirm(id) {
        let ends = core.own_ends(&old);
        if let Some(e) = ends.iter().find(|e| e.to == new) {
            out.push(own_change(core, me, contacts, named, &old, e));
        }
    }
    out
}

/// How a group moved to `id`, held here as `sp`: who moved it, what that
/// changed, and, where this person did, whom it was handed on to.
fn moved_of(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    named: &[Member],
    id: &SpaceId,
    sp: &cardinal_space::Space,
) -> api::GroupChange {
    let (by, own) = mover(core, me, contacts, named, id, sp);
    let mut c = change_of(core, me, contacts, named, id);
    c.by = Some(by);
    if let Some((e, old)) = own.as_ref().zip(sp.succeeds()) {
        c.handed_to = own_change(core, me, contacts, named, &old, e).handed_to;
    }
    c
}

/// The succession of this person's to `succ` that did not stand, as
/// `groups` tells it: what it did, by which device, and whether it waits
/// for them. `fell` is what the old groups say of them ([`fell_here`]).
fn did_not_stand(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    named: &[Member],
    fell: &[(SpaceId, OwnEnd)],
    succ: &SpaceId,
) -> api::GroupChange {
    let Some((old, e)) = fell.iter().find(|(_, e)| e.to == *succ) else {
        // the old group does not say: what the successor does, if held
        return api::GroupChange {
            group: Some(*succ),
            lost: Some(false),
            device: core.moved_by_device(succ),
            by: made_by(core, me, contacts, named, succ),
            ..change_of(core, me, contacts, named, succ)
        };
    };
    let mut c = lost_change(core, me, contacts, named, old, e);
    // named by the group it would have moved to, as `did_not_stand` is
    c.group = Some(*succ);
    c
}

pub(crate) fn name_of(
    me: &[u8; 32],
    contacts: &[ContactRecord],
    members: &[Member],
    who: &[u8; 32],
) -> String {
    if who == me {
        return "You".into();
    }
    // two records of one contact: refused if either is (the cautious
    // answer), and then not named by this person's name for them
    if !cardinal_space::account::refused(contacts, who) {
        if let Some(c) = contacts.iter().find(|c| c.identity == *who) {
            return c.petname.clone();
        }
    }
    let shown = members
        .iter()
        .find(|m| m.identity == *who)
        .and_then(|m| m.name.clone());
    shown.unwrap_or_else(|| "Someone".into())
}

/// The members of group `id` this device knows to be frozen, but for this
/// person, as `groups` shows them
/// (`spaces.md#a-member-who-can-no-longer-be-trusted`): `None` where there
/// are none.
fn frozen_shown(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    members: &[Member],
    id: &SpaceId,
) -> Option<Vec<api::FrozenMember>> {
    let out: Vec<api::FrozenMember> = core
        .frozen_members(id)
        .into_iter()
        .filter(|f| f.who != *me)
        .map(|f| api::FrozenMember {
            added: f
                .added
                .iter()
                .map(|a| name_of(me, contacts, members, a))
                .collect(),
            id: api::short_id(&f.who),
            name: name_of(me, contacts, members, &f.who),
            owner: f.owner,
        })
        .collect();
    (!out.is_empty()).then_some(out)
}

/// How many people this person refuses are in group `id`, where any are:
/// counted, not named (`contact.md#who-a-person-knows`).
fn refused_count(core: &Core, id: &SpaceId) -> Option<u64> {
    let n = core.refused_in(id).len() as u64;
    (n > 0).then_some(n)
}

/// Where group `id` is offered in place of one this person is in, handed
/// on or moved by an owner known here to be frozen (`spaces.md#following`):
/// what a window says of it, and the group it takes the place of.
fn handed_on(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    members: &[Member],
    id: &SpaceId,
) -> Option<(String, SpaceId)> {
    let o = core.offered_successor(id)?;
    let old = core.spaces.get(&o.old).and_then(|h| h.space.as_ref());
    let new = core.spaces.get(id).and_then(|h| h.space.as_ref());
    let group = old.or(new).map(group::name).unwrap_or_default();
    let from = o
        .from
        .map(|f| name_of(me, contacts, members, &f))
        .unwrap_or_else(|| "Its owner".into());
    let text = match (o.why, o.to) {
        // an offer like any other, from whoever added them
        (crate::core::Offered::AddedAgain, _) => return None,
        (crate::core::Offered::FrozenOwner, _) => {
            format!("{from} moved {group} here, and can no longer be trusted")
        }
        (crate::core::Offered::HandedOn, Some(to)) if to == *me => {
            format!("{from} handed {group} to you")
        }
        (crate::core::Offered::HandedOn, Some(to)) => {
            format!(
                "{from} handed {group} to {}",
                name_of(me, contacts, members, &to)
            )
        }
        (crate::core::Offered::HandedOn, None) => {
            format!("{from} handed {group} on, with no owner")
        }
    };
    Some((text, o.old))
}

/// Whether `node` was carried by a successor this device opened unchecked,
/// as `carried` (`Core::carried_unchecked`): `Some(true)`, or left out.
pub(crate) fn carried_mark(
    carried: Option<&crate::core::CarriedOver>,
    node: &cardinal_space::NodeId,
) -> Option<bool> {
    carried
        .is_some_and(|c| c.nodes.contains_key(node))
        .then_some(true)
}

/// Where this device opened group `id` on a state it could not check, who
/// wrote it, by what this person calls them (`spaces.md#what-comes-across`).
fn carried_by(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    members: &[Member],
    id: &SpaceId,
) -> Option<String> {
    let c = core.carried_unchecked(id)?;
    Some(name_of(me, contacts, members, &c.by))
}

/// The groups this person is in, most recent first, those offered to them,
/// and those they left and can come back to: all of them, which the
/// request's page is cut from.
pub fn list(d: &Daemon) -> api::GroupsReply {
    list_of(&d.core())
}

/// [`list`], from what a device holds: each group and each offer says
/// what this person's reach node tells there and whom.
pub fn list_of(core: &Core) -> api::GroupsReply {
    let mut out = api::GroupsReply {
        groups: Vec::new(),
        offers: Vec::new(),
        // the page says
        more: false,
        next: None,
        rejoin: None,
    };
    let Some(me) = core.identity.as_ref().map(|i| i.id()) else {
        return out;
    };
    let declined = core.declined();
    let contacts = core.contacts();
    let mut groups: Vec<(Option<u64>, api::Group)> = Vec::new();
    for (id, h) in &core.spaces {
        let Some(sp) = h.space.as_ref().filter(|s| s.profile() == group::GROUP) else {
            continue;
        };
        // Another stands in its place, and is listed instead.
        if sp.has_left(&me) || core.is_superseded(id) {
            continue;
        }
        let members = group::members(sp);
        let named = named_in(sp);
        let in_it = members.iter().any(|m| m.identity == me);
        // how many are in it: someone who has left is not
        let how_many = members.iter().filter(|m| !m.left).count() as u64;
        let name = group::name(sp);
        if !core.is_joined(id) {
            let back = core.own_offered_back(id);
            if let Some(o) = back.filter(|_| !in_it) {
                // one they started themselves, with a device since lost
                out.offers.push(api::Offer {
                    group: *id,
                    from: name_of(&me, &contacts, &members, &o.from),
                    members: core.own_fallen_with(id).len() as u64 + 1,
                    reach: telling_of(core, id, &me),
                    for_call: Some(group::for_call(sp)),
                    last_call: core.last_call_typed(id),
                    name: o.name,
                    was: None,
                    handed_on: None,
                });
                continue;
            }
            if in_it && !declined.contains(id) {
                let from = sp.added_by(&me).unwrap_or(sp.creator());
                let handed = handed_on(core, &me, &contacts, &members, id);
                out.offers.push(api::Offer {
                    group: *id,
                    from: name_of(&me, &contacts, &members, &from),
                    members: how_many,
                    reach: telling_of(core, id, &me),
                    for_call: Some(group::for_call(sp)),
                    last_call: core.last_call_typed(id),
                    name,
                    was: handed.as_ref().map(|(_, was)| *was),
                    handed_on: handed.map(|(text, _)| text),
                });
            }
            continue;
        }
        if !in_it {
            continue;
        }
        let said = relationship::messages(sp);
        let read = core.read_here(id, &said);
        let unread = said
            .iter()
            .zip(read)
            .filter(|(m, read)| m.author != me && !read && !m.taken_down)
            .count() as u64;
        let last = said.iter().rfind(|m| !m.taken_down).cloned();
        let when = last.as_ref().and_then(|m| m.time).map(|t| t.min(now_ms()));
        let since = core.group_since(id);
        let (ended, mut lost) = core.succession_news(id);
        // what did not stand is noted in the space it would have succeeded
        if let Some(o) = sp.succeeds() {
            lost.extend(core.succession_news(&o).1);
        }
        // who moved it here, and what that changed, until it is cleared or
        // a week has gone
        let notes = core.spaces.get(id).map(|h| h.notes());
        let at = sp.entry(id).and_then(|g| g.time());
        // aged from when this device first held it, not by the mover's clock
        let seen = notes.and_then(|n| n.first_seen_ms);
        let fresh = seen.is_none_or(|t| now_ms().saturating_sub(t) < MOVED_FOR_MS);
        // what another device of the person's moved, until they say OK
        let to_confirm = to_confirm_of(core, &me, &contacts, &named, id);
        let confirm: Vec<[u8; 32]> = to_confirm.iter().filter_map(|c| c.group).collect();
        let told = fresh && !notes.is_some_and(|n| n.moved_seen);
        let moved =
            (sp.succeeds().is_some() && (told || !confirm.is_empty())).then(|| api::GroupChange {
                at,
                seen,
                device: core.moved_by_device(id),
                ..moved_of(core, &me, &contacts, &named, id, sp)
            });
        // each with what it did, and the device of the person's that made
        // it, a lost one's among them: "Your lost phone removed Cy from
        // Garden club. That waits for you.", or "That was undone." (D334)
        let fell = fell_here(core, id, sp.succeeds());
        let did_not_stand_changes = lost
            .iter()
            .map(|l| did_not_stand(core, &me, &contacts, &named, &fell, l))
            .collect();
        // whom this person added after the cut, not held here (D295); the
        // owner's ask to take it on, and whom the owner asked (D293)
        let not_added = core.not_added(id);
        let asked = core.asked_take_on(id);
        let names = |v: &[[u8; 32]]| -> Option<Vec<String>> {
            (!v.is_empty()).then(|| {
                v.iter()
                    .map(|w| name_of(&me, &contacts, &named, w))
                    .collect()
            })
        };
        let ids = |v: &[[u8; 32]]| -> Option<Vec<[u8; 8]>> {
            (!v.is_empty()).then(|| v.iter().map(api::short_id).collect())
        };
        let group = api::Group {
            not_added: names(&not_added),
            not_added_ids: ids(&not_added),
            take_on: core
                .take_on_asked(id)
                .and_then(|_| sp.owner())
                .map(|o| name_of(&me, &contacts, &named, &o)),
            asked_take_on: names(&asked),
            asked_take_on_ids: ids(&asked),
            ended,
            moved,
            confirm: Some(confirm),
            to_confirm: Some(to_confirm),
            did_not_stand: lost,
            did_not_stand_changes,
            held_back: core.held_back(id) as u64,
            not_posted: core.not_sendable(id) as u64,
            was: sp.succeeds(),
            group: *id,
            name,
            members: how_many,
            reach: telling_of(core, id, &me),
            admin: may_manage(sp, &me),
            role: sp.role_of(&me).map(|r| role_name(r).into()),
            introductions: group::introductions(sp),
            for_call: Some(group::for_call(sp)),
            last_call: core.last_call_typed(id),
            frozen: frozen_shown(core, &me, &contacts, &members, id),
            refused: refused_count(core, id),
            // to an owner or admin, their own setting (D167, D182)
            introduce_unasked: may_manage(sp, &me).then(|| core.introduces_unasked(id)),
            // its space suite, by its document's number (D206)
            suite: cardinal_identity::suites::space_suite_number(&sp.space_suite()),
            // of a group this person owns, the suite a move would go to
            // (D290)
            move_to: (sp.role_of(&me) == Some(group::OWNER))
                .then(|| core.move_to(id))
                .flatten(),
            refused_added: core.spaces.get(id).and_then(|h| h.notes().refused_added),
            moved_by_frozen: core.moved_by_frozen(id).then_some(true),
            carried_by: carried_by(core, &me, &contacts, &members, id),
            since,
            unread,
            last: last.map(|m| api::Last {
                mine: m.author == me,
                author: (m.author != me).then(|| api::short_id(&m.author)),
                from: Some(name_of(&me, &contacts, &named, &m.author)),
                text: m.text,
                time: m.time,
            }),
        };
        groups.push((when.max(since), group));
    }
    groups.sort_by_key(|(when, _)| std::cmp::Reverse(*when));
    out.groups = groups.into_iter().map(|(_, g)| g).collect();
    out.rejoin = Some(rejoinable(core, &me));
    out
}

/// Who is in a group, as this person sees them, and whoever was taken out
/// of it: all of them, which the request's page is cut from.
pub fn members(d: &Daemon, group: Ref<'_>) -> anyhow::Result<api::GroupMembersReply> {
    let g = find_among(d, group, false)?;
    members_of(d, g)
}

/// `app-members`: who is in an application's space this person took, by
/// its id, as [`members`] gives a group's (round 1220d): a window offers
/// "Add as a contact" on those who are not contacts (D324).
/// With it, what leaving it does.
pub fn app_members(
    d: &Daemon,
    space: Ref<'_>,
) -> anyhow::Result<(api::GroupMembersReply, api::Leaving)> {
    let g = application_ref(d, space)?;
    let leaving = leaving_shown(&d.core(), &g.id);
    Ok((members_of(d, g)?, leaving))
}

fn members_of(d: &Daemon, g: Found) -> anyhow::Result<api::GroupMembersReply> {
    let me = identity(d)?;
    let core = d.core();
    let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let members = group::members(sp);
    let contacts = core.contacts();
    let seen = Seen::of(&core, sp, &me);
    // every name remembered, worked out once for the list (D141)
    let index = core.name_index();
    // and everyone seen, for the name each gave themselves (D283)
    let seen_people = core.seen();
    let gave = |who: &[u8; 32]| crate::core::last_self_given(&seen_people, who);
    let mut out: Vec<api::Member> = members
        .iter()
        .map(|m| {
            let known = contacts
                .iter()
                .find(|c| c.identity == m.identity && !c.refused);
            let mut v = member_of(&me, &contacts, &members, m);
            // what carries what this person writes to them, and theirs back
            // (D89): for someone in it who has joined, not this person
            if seen.others.contains(&m.identity) {
                let (reach, through) = match seen.way_to(&m.identity) {
                    Way::Contact => ("contact", None),
                    Way::Host => ("host", None),
                    Way::Through(t) => ("through", Some(name_of(&me, &contacts, &members, &t))),
                    Way::None => ("none", None),
                };
                v.reach = Some(reach.to_owned());
                v.through = through;
                v.reaches_you = Some(seen.reaches_me(&m.identity));
            }
            let mut v = known_as_contact(d, &me, &contacts, &members, known, v);
            // of every member, contact or not, the last name they gave
            // themselves that this device saw, as `names` gives it (D283)
            if v.suggested.is_none() && m.identity != me {
                v.suggested = gave(&m.identity);
            }
            v.same_name = member_same_name(&index, &m.identity, &v.name, v.shown.as_deref());
            if m.identity != me {
                let untrust = crate::names::untrust(&core, &m.identity, &v.name);
                v.untrusted = untrust.text;
                v.contested = untrust.contested;
                v.frozen = untrust.frozen;
            }
            v
        })
        .collect();
    // and whoever was taken out when it moved, marked: by the name the
    // others saw
    let named = named_in(sp);
    for m in group::taken_out(sp) {
        let name = name_of(&me, &contacts, &named, &m.identity);
        out.push(api::Member {
            same_name: member_same_name(&index, &m.identity, &name, m.name.as_deref()),
            suggested: contacts
                .iter()
                .find(|c| c.identity == m.identity && !c.refused)
                .and_then(|c| c.suggested.clone())
                .or_else(|| (m.identity != me).then(|| gave(&m.identity)).flatten()),
            taken_out: Some(true),
            shown: m.name.clone(),
            ..cardinal_interface::new!(api::Member {
                contact: contacts
                    .iter()
                    .any(|c| c.identity == m.identity && !c.refused),
                id: api::short_id(&m.identity),
                introduce: false,
                left: false,
                name,
                role: "taken out".into(),
                you: m.identity == me
            })
        });
    }
    order_members(&mut out);
    Ok(api::GroupMembersReply {
        group: g.id,
        members: out,
        name: g.name,
        // the page says
        more: false,
        next: None,
    })
}

/// The order `group-members` gives, the same from run to run: those in
/// the group before whoever was taken out; of each, this person first,
/// then by the name this person sees, ignoring case, then by id.
fn order_members(members: &mut [api::Member]) {
    members.sort_by_cached_key(|m| {
        (
            m.taken_out == Some(true),
            !m.you,
            m.name.to_lowercase(),
            m.name.clone(),
            m.id,
        )
    });
}

/// The same-name warning of a member, by what this person sees for them
/// and the name the group gives them (D141).
fn member_same_name(
    index: &crate::core::NameIndex,
    who: &[u8; 32],
    name: &str,
    shown: Option<&str>,
) -> Option<Vec<api::SameName>> {
    let names: Vec<&str> = std::iter::once(name).chain(shown).collect();
    crate::names::warning_for(index, who, &names)
}

/// A *member* as `group-members` gives one, without how they are reached.
fn member_of(
    me: &[u8; 32],
    contacts: &[ContactRecord],
    members: &[Member],
    m: &Member,
) -> api::Member {
    let contact = contacts
        .iter()
        .any(|c| c.identity == m.identity && !c.refused);
    api::Member {
        name: name_of(me, contacts, members, &m.identity),
        shown: m.name.clone(),
        id: api::short_id(&m.identity),
        you: m.identity == *me,
        contact,
        role: match m.role {
            group::OWNER => "owner",
            group::ADMIN => "admin",
            group::READER => "reader",
            _ => "member",
        }
        .into(),
        introduce: m.introduce,
        left: m.left,
        own: None,
        picture: None,
        suggested: None,
        taken_out: None,
        reach: None,
        reaches_you: None,
        through: None,
        same_name: None,
        untrusted: None,
        public_name: None,
        contested: None,
        frozen: None,
    }
}

/// A *member* as `group-members` gives one, with what this person calls
/// them where they are a contact.
fn known_as_contact(
    d: &Daemon,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    members: &[Member],
    known: Option<&ContactRecord>,
    mut m: api::Member,
) -> api::Member {
    if let Some(c) = known {
        m.own = Some(c.own);
        m.suggested = c.suggested.clone();
        m.picture = crate::names::picture(d, c);
        m.name = name_of(me, contacts, members, &c.identity);
        m.public_name = c.public_name.clone();
    }
    m
}

/// What a ringing or live call in a group says of it (`interface.md`, *call*):
/// `name`, the group's; `for_call`; `admins`, its owner and its admins who
/// have not left, the owner first, each a *member* without how they are
/// reached; `caller`, who rang, as one, where given; and where the group is
/// only offered to this person, `joins` true and the offer's `reach`.
pub(crate) fn call_about(
    d: &Daemon,
    space: &SpaceId,
    caller: Option<&[u8; 32]>,
) -> Option<CallAbout> {
    let me = identity(d).ok()?;
    let core = d.core();
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref())?;
    let members = group::members(sp);
    let contacts = core.contacts();
    let person = |m: &Member| {
        let known = contacts
            .iter()
            .find(|c| c.identity == m.identity && !c.refused);
        let v = member_of(&me, &contacts, &members, m);
        known_as_contact(d, &me, &contacts, &members, known, v)
    };
    let mut admins: Vec<&Member> = members
        .iter()
        .filter(|m| m.role >= group::ADMIN && !m.left)
        .collect();
    admins.sort_by_key(|m| std::cmp::Reverse(m.role == group::OWNER));
    let admins: Vec<api::Member> = admins.into_iter().map(person).collect();
    let caller = caller.and_then(|c| members.iter().find(|m| m.identity == *c).map(person));
    let joins = !core.is_joined(space);
    Some(CallAbout {
        name: group::name(sp),
        for_call: group::for_call(sp),
        admins,
        caller,
        joins,
        reach: joins.then(|| telling_of(&core, space, &me)),
    })
}

/// What a call in a group says of the group (D92, D93), for [`call_about`].
pub(crate) struct CallAbout {
    pub name: String,
    pub for_call: bool,
    pub admins: Vec<api::Member>,
    pub caller: Option<api::Member>,
    pub joins: bool,
    pub reach: Option<api::GroupReach>,
}

/// This person turned to a group: its members who are trusted contacts are
/// in use, and so looked for (`sync.md#neighbours`).
pub(crate) fn use_members(d: &Daemon, id: &SpaceId) {
    let core = d.core();
    let Some(sp) = core.spaces.get(id).and_then(|h| h.space.as_ref()) else {
        return;
    };
    let contacts = core.contacts();
    for m in sp.present() {
        if contacts.iter().any(|c| c.identity == m && c.connects()) {
            d.rendezvous.use_contact(&m);
        }
    }
}

/// Writes a message to a group.
pub async fn say(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    text: &str,
    reply_to: Option<Ref<'_>>,
    attach: &[String],
) -> anyhow::Result<()> {
    let g = joined_ref(d, group)?;
    may_write_in(d, &g)?;
    use_members(d, &g.id);
    let to = match reply_to {
        Some(id) => Some(message_in(d, &g.id, id)?.id),
        None => None,
    };
    let attachments = contacts::encode_attachments(d, &g.id, attach).await?;
    let conversation = {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        sp.and_then(relationship::conversation)
    };
    let conversation = conversation.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let mut ops = vec![relationship::create_with(
        conversation,
        text,
        to,
        &attachments,
    )];
    ops.extend(relationship::shared_files(&attachments, Some(now_ms())));
    d.write_and_push(&g.id, ops)?;
    Ok(())
}

/// Why nothing but what the owner of a group took down is put back.
pub(crate) const NOT_PUT_BACK: &str =
    "only what the owner of a group removed can be put back, and only by them";

/// A message of a group that is shown: one its owner took down has nothing
/// to answer, react to, change or save.
fn message_in(d: &Daemon, space: &SpaceId, id: Ref<'_>) -> anyhow::Result<relationship::Message> {
    let m = any_message_in(d, space, id)?;
    anyhow::ensure!(!m.taken_down, "the group's owner removed that message");
    Ok(m)
}

/// A message of a group, one its owner took down among them, emptied.
fn any_message_in(
    d: &Daemon,
    space: &SpaceId,
    id: Ref<'_>,
) -> anyhow::Result<relationship::Message> {
    let id = contacts::message_id(id).ok_or_else(|| anyhow::anyhow!("that is not a message"))?;
    let core = d.core();
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    // a message posted again has a new id, and the old one names it
    let now = sp.state().now_called(&id).unwrap_or(id);
    let found = relationship::messages(sp).into_iter().find(|m| m.id == now);
    found.ok_or_else(|| anyhow::anyhow!("there is no such message"))
}

/// The conversation of a group, oldest first, with who said each thing and
/// how many of the others have read what this person said. All of it: the
/// request's page is cut from it.
pub fn messages(
    d: &Daemon,
    group: Ref<'_>,
    before: Option<Ref<'_>>,
) -> anyhow::Result<api::MessagesReply> {
    let g = find_among(d, group, false)?;
    use_members(d, &g.id);
    let me = identity(d)?;
    let core = d.core();
    let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let all = relationship::messages(sp);
    let members = group::members(sp);
    let named = named_in(sp);
    // someone who left reads nothing more, and is not waited for
    let others: Vec<[u8; 32]> = members
        .iter()
        .filter(|m| m.identity != me && !m.left)
        .map(|m| m.identity)
        .collect();
    let mut read_by: HashMap<[u8; 32], Vec<bool>> = HashMap::new();
    for m in &others {
        read_by.insert(*m, relationship::read_by(sp, m, &all));
    }
    let contacts = core.contacts();
    // what keys since removed wrote, set aside: shown marked (D212), in
    // place (D230)
    let aside = crate::review::set_aside(sp);
    let named_aside = crate::review::aside_named(&aside, before);
    let upto = match named_aside {
        Some(_) => all.len(),
        None => contacts::upto(sp, &all, before)?,
    };
    let order = crate::review::in_place(sp, &all, 0, &aside);
    let cut = crate::review::shown_before(&order, named_aside, upto);
    let carried = core.carried_unchecked(&g.id);
    let mut counted: Vec<Option<api::Message>> = all
        .into_iter()
        .enumerate()
        .map(|(i, m)| {
            let mine = m.author == me;
            let read = others.iter().filter(|o| read_by[*o][i]).count();
            let picture = contacts
                .iter()
                .find(|c| c.identity == m.author && !c.refused && !mine)
                .and_then(|c| crate::names::picture(d, c));
            let state = if read == others.len() && !others.is_empty() {
                "read"
            } else {
                "sent"
            };
            Some(api::Message {
                copy: crate::sent_copies::shown(&core, &g.id, &m),
                picture,
                id: m.id,
                mine,
                from: Some(name_of(&me, &contacts, &named, &m.author)),
                // who wrote it, by id, so that two shown by one name are
                // told apart (D283)
                author: (!mine).then(|| api::short_id(&m.author)),
                state: mine.then_some(state.into()),
                read_by: mine.then_some(read as u64),
                reply_to: m.reply_to,
                attachments: contacts::attachments_of(&m),
                edited: m.edited,
                reactions: contacts::reactions_of(&m, Some(me)),
                carried: carried_mark(carried.as_ref(), &m.id),
                text: m.text,
                time: m.time,
                unconfirmed: None,
                not_theirs: None,
                taken_down: m.taken_down.then_some(true),
            })
        })
        .collect();
    let mut set_aside: Vec<Option<api::Message>> = Vec::with_capacity(aside.len());
    for (m, not_theirs) in aside {
        let mut shown = api::Message {
            picture: None,
            id: m.id,
            mine: m.author == me,
            from: Some(name_of(&me, &contacts, &named, &m.author)),
            author: (m.author != me).then(|| api::short_id(&m.author)),
            state: None,
            read_by: None,
            reply_to: m.reply_to,
            attachments: contacts::attachments_of(&m),
            edited: false,
            reactions: Vec::new(),
            carried: None,
            text: m.text,
            time: m.time,
            unconfirmed: None,
            not_theirs: None,
            taken_down: m.taken_down.then_some(true),
            copy: None,
        };
        crate::review::marked(&mut shown, not_theirs);
        set_aside.push(Some(shown));
    }
    let messages: Vec<api::Message> = order[..cut]
        .iter()
        .filter_map(|s| match *s {
            crate::review::Shown::Counts(i) => counted[i].take(),
            crate::review::Shown::Aside(j) => set_aside[j].take(),
        })
        .collect();
    Ok(api::MessagesReply {
        group: Some(g.id),
        name: Some(g.name),
        messages,
        // the page says
        more: false,
        next: None,
        parts: None,
    })
}

/// Saves a file that came with a message in a group, fetching it from the
/// members in touch: its sender if they are, or anyone else who has it.
pub async fn save_attachment(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    id: Ref<'_>,
    index: usize,
    to: &str,
) -> anyhow::Result<api::SaveReply> {
    let g = find_among(d, group, false)?;
    let m = message_in(d, &g.id, id)?;
    let a = m.attachments.get(index);
    let a = a.ok_or_else(|| anyhow::anyhow!("that message has no such attachment"))?;
    let blob = BlobRef::from_record(&a.blob)
        .map_err(|_| anyhow::anyhow!("that attachment cannot be read"))?;
    let members: Vec<[u8; 32]> = {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        sp.map(|sp| sp.present()).unwrap_or_default()
    };
    let in_touch = d.people_in_touch();
    let mut from: Vec<[u8; 32]> = members
        .into_iter()
        .filter(|w| in_touch.contains(w))
        .collect();
    // The sender first.
    from.sort_by_key(|w| *w != m.author);
    let shown = to.to_owned();
    let to = std::path::PathBuf::from(to);
    let mut last = anyhow::anyhow!("nobody who has it is in touch right now");
    for who in from.into_iter().map(Some).chain([None]) {
        let (d, written) = (d.clone(), to.clone());
        let got = tokio::task::spawn_blocking(move || -> anyhow::Result<u64> {
            let fetch = match who {
                Some(w) => crate::fetch::Fetcher::from_contact(&d, Priority::Interactive, w),
                None => crate::fetch::Fetcher::new(&d, Priority::Interactive),
            };
            let mut reader = cardinal_blob::BlobReader::new(&*d.store, &fetch, blob);
            contacts::write_new(&written, |out| contacts::write_out(&mut reader, out))
        })
        .await?;
        match got {
            Ok(size) => return Ok(api::SaveReply { path: shown, size }),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// A message of this person's own in a group: only that can be changed or
/// taken back.
fn own_message(d: &Daemon, space: &SpaceId, id: Ref<'_>) -> anyhow::Result<relationship::Message> {
    let m = message_in(d, space, id)?;
    anyhow::ensure!(
        m.author == identity(d)?,
        "only what you wrote can be changed"
    );
    Ok(m)
}

/// Changes what a message of this person's in a group says.
pub fn edit_message(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    id: Ref<'_>,
    text: &str,
) -> anyhow::Result<()> {
    let g = joined_ref(d, group)?;
    may_write_in(d, &g)?;
    let m = own_message(d, &g.id, id)?;
    anyhow::ensure!(!text.trim().is_empty(), "a message cannot be empty");
    d.write_and_push(&g.id, vec![relationship::edit_message(m.id, text)])?;
    Ok(())
}

/// Takes back a message of this person's in a group; or, where they own
/// the group, takes down somebody else's for everyone, or with `back` puts
/// it back (`state.md#what-the-owner-takes-down`, D335).
pub fn delete_message(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    id: Ref<'_>,
    back: bool,
) -> anyhow::Result<()> {
    let g = joined_ref(d, group)?;
    may_write_in(d, &g)?;
    let m = any_message_in(d, &g.id, id)?;
    let ops = delete_ops(d, &g.id, &m, back)?;
    d.write_and_push(&g.id, ops)?;
    Ok(())
}

/// What [`delete_message`] writes. What the owner takes down goes with the
/// copies its writer's software put in the group's folder, which are
/// deleted as any file is, and come back with it.
fn delete_ops(
    d: &Daemon,
    space: &SpaceId,
    m: &relationship::Message,
    back: bool,
) -> anyhow::Result<Vec<SpaceOp>> {
    let me = identity(d)?;
    if m.author == me {
        anyhow::ensure!(!back, NOT_PUT_BACK);
        return Ok(vec![SpaceOp::delete(m.id)]);
    }
    let core = d.core();
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    if sp.owner() != Some(me) {
        anyhow::ensure!(!back, NOT_PUT_BACK);
        anyhow::bail!("only what you wrote can be changed");
    }
    match back {
        true => anyhow::ensure!(m.taken_down, "that message is not removed"),
        false => anyhow::ensure!(!m.taken_down, "you removed that message already"),
    }
    let mut ops = vec![match back {
        true => SpaceOp::restore(m.id),
        false => SpaceOp::delete(m.id),
    }];
    // a copy whoever else deleted stays deleted
    let mine = |n: &cardinal_space::Node| {
        let by = sp.state().deleted_in(n).and_then(|x| sp.entry(&x));
        by.is_none_or(|e| e.author() == me)
    };
    let copies = relationship::folder_copies(sp, &m.id).into_iter();
    ops.extend(copies.filter_map(|n| match (back, n.deleted) {
        (true, true) if mine(n) => Some(SpaceOp::restore(n.id)),
        (false, false) => Some(SpaceOp::delete(n.id)),
        _ => None,
    }));
    Ok(ops)
}

/// Reacts to a message in a group, replacing this person's reaction, or
/// taking it away with nothing.
pub fn react(d: &Arc<Daemon>, group: Ref<'_>, id: Ref<'_>, text: &str) -> anyhow::Result<()> {
    let g = joined_ref(d, group)?;
    may_write_in(d, &g)?;
    let m = message_in(d, &g.id, id)?;
    let text = text.trim();
    anyhow::ensure!(
        text.chars().count() <= 16,
        "that is too long for a reaction"
    );
    let me = identity(d)?;
    let mine: Vec<&relationship::Reaction> =
        m.reactions.iter().filter(|r| r.author == me).collect();
    let mut ops: Vec<SpaceOp> = Vec::new();
    match (mine.last(), text.is_empty()) {
        (Some(_), true) => ops.extend(mine.iter().map(|r| SpaceOp::delete(r.id))),
        (Some(r), false) => {
            ops.extend(mine[..mine.len() - 1].iter().map(|r| SpaceOp::delete(r.id)));
            if r.text != text {
                ops.push(relationship::set_reaction(r.id, text));
            }
        }
        (None, true) => {}
        (None, false) => ops.push(relationship::create_reaction(m.id, text)),
    }
    if !ops.is_empty() {
        d.write_and_push(&g.id, ops)?;
    }
    Ok(())
}

/// Marks a group's conversation read up to its last message from anyone else.
pub fn mark_read(d: &Arc<Daemon>, group: Ref<'_>) -> anyhow::Result<api::MarkReadReply> {
    let g = joined_ref(d, group)?;
    contacts::mark_read_in(d, &g.id, &g.name)
}

/// Renames a group, or says whether its members are introduced through it.
pub fn set(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    name: Option<&str>,
    introductions: Option<bool>,
    for_call: Option<bool>,
) -> anyhow::Result<()> {
    // Only a genesis makes a group one made for a call: refused before
    // anything is written.
    anyhow::ensure!(
        for_call != Some(true),
        "only a new group is made for a call: make one with group-create"
    );
    let g = joined_ref(d, group)?;
    let me = identity(d)?;
    let ops = {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        anyhow::ensure!(
            may_manage(sp, &me),
            "only an admin of {} can change it",
            g.name
        );
        let c = relationship::conversation(sp)
            .ok_or_else(|| anyhow::anyhow!("that group has no conversation"))?;
        let mut ops = Vec::new();
        if let Some(n) = name.map(str::trim).filter(|n| !n.is_empty()) {
            ops.push(group::rename(c, n));
        }
        if let Some(on) = introductions {
            ops.push(group::set_introductions(c, on));
        }
        // "Keep this group": where it is not one made for a call, nothing
        if for_call == Some(false) && group::for_call(sp) {
            ops.push(group::keep_group(c));
        }
        ops
    };
    if !ops.is_empty() {
        d.write_and_push(&g.id, ops)?;
    }
    d.bump();
    Ok(())
}

/// Says whether this person's software, as an admin or owner of a group,
/// makes the introductions its members ask for without asking them
/// (`profiles.md#group`, D167): field 7 of the group's space node in their
/// account, synced to their devices and never seen by the group:
/// `group-set` field 5 (D182).
pub(crate) fn set_introduce_unasked(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    unasked: bool,
) -> anyhow::Result<()> {
    let g = joined_ref(d, group)?;
    let (account, ops) = {
        let core = d.core();
        let account = core
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        let acc = core.account().and_then(|h| h.space.as_ref());
        let acc = acc.ok_or_else(|| anyhow::anyhow!("the account space is not open yet"))?;
        let ops =
            cardinal_space::account::introduce_unasked_ops(acc.state(), &g.id, &g.name, unasked);
        (account, ops)
    };
    d.write_and_push(&account, ops)?;
    d.bump();
    Ok(())
}

/// Why a group was not renamed.
#[derive(Debug)]
pub enum NotAdmin {
    /// Only its owner and its admins name it.
    No(anyhow::Error),
    /// Anything else.
    Other(anyhow::Error),
}

/// Renames a group, by its id: what renaming its folder does (D88). Anyone
/// but its owner and its admins is refused, and says so.
pub fn rename(d: &Arc<Daemon>, group: &SpaceId, name: &str) -> Result<(), NotAdmin> {
    let me = identity(d).map_err(NotAdmin::Other)?;
    if name.trim().is_empty() {
        return Err(NotAdmin::Other(anyhow::anyhow!("a group needs a name")));
    }
    {
        let core = d.core();
        let sp = core.spaces.get(group).and_then(|h| h.space.as_ref());
        let sp =
            sp.ok_or_else(|| NotAdmin::Other(anyhow::anyhow!("that group is not open yet")))?;
        if !may_manage(sp, &me) {
            let called = group::name(sp);
            return Err(NotAdmin::No(anyhow::anyhow!(
                "only an admin of {called} can rename it"
            )));
        }
    }
    let id = hex::encode(group);
    set(d, Ref::Typed(&id), Some(name), None, None).map_err(NotAdmin::Other)?;
    Ok(())
}

/// Changes what the others see a member called, or whether they are
/// introduced through the group.
pub fn set_member(
    d: &Arc<Daemon>,
    group: Ref<'_>,
    who: &api::typed::Reference,
    shown: Option<&str>,
    introduce: Option<bool>,
) -> anyhow::Result<()> {
    if let Some(n) = shown {
        crate::names::travels(n.trim())?;
    }
    let g = joined_ref(d, group)?;
    let me = identity(d)?;
    let ops = {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        anyhow::ensure!(
            may_manage(sp, &me),
            "only an admin of {} can change that",
            g.name
        );
        let them = member_named_ref(&core.contacts(), sp, who.as_ref())?;
        let node = group::members(sp)
            .into_iter()
            .find(|m| m.identity == them)
            .and_then(|m| m.node);
        let mut ops = Vec::new();
        match node {
            Some(node) => {
                if let Some(n) = shown {
                    ops.push(group::set_member_name(node, n));
                }
                if let Some(i) = introduce {
                    ops.push(group::set_member_introduce(node, i));
                }
            }
            // An old oddity, kept to the byte (DEVIATIONS.md, Old oddities
            // kept): without `shown`, the member is shown by the ref as the
            // way by name held it, NUL and hex where it came as bytes.
            None => ops.push(group::create_member(
                &them,
                shown.unwrap_or(&who.held()),
                introduce.unwrap_or(true),
            )),
        }
        ops
    };
    d.write_and_push(&g.id, ops)?;
    d.bump();
    Ok(())
}

/// That this person may write in a group they are in, by its id, and its
/// members are being reached: before files are put in its folder.
pub(crate) fn ready_to_write(d: &Daemon, id: &SpaceId) -> anyhow::Result<()> {
    let g = joined(d, &hex::encode(id))?;
    may_write_in(d, &g)?;
    use_members(d, &g.id);
    Ok(())
}

/// A group this person is in, by id or name, with its name: for a call.
pub(crate) fn joined_group(d: &Daemon, group: &str) -> anyhow::Result<(SpaceId, String)> {
    let g = joined(d, group)?;
    Ok((g.id, g.name))
}

/// [`joined_group`], by a `ref` as it came.
pub(crate) fn joined_group_ref(d: &Daemon, group: Ref<'_>) -> anyhow::Result<(SpaceId, String)> {
    let g = joined_ref(d, group)?;
    Ok((g.id, g.name))
}

/// The name of a group this person joined that `who` is in, if `space` is
/// one: what a call in it is called.
pub(crate) fn shared_group(d: &Daemon, space: &SpaceId, who: &[u8; 32]) -> Option<String> {
    identity(d).ok()?;
    let core = d.core();
    let sp = core.spaces.get(space)?.space.as_ref()?;
    let ours = sp.profile() == group::GROUP
        && core.is_joined(space)
        && sp.role_of(who).is_some()
        && !sp.has_left(who);
    ours.then(|| group::name(sp))
}

/// Those `call-start` `ring` names in group `space`, as contacts: each a
/// member who has not left, not this person, and their contact, not
/// refused. Where any is not, the request is refused, saying who and why
/// (`interface.md`, `call-start`).
pub(crate) fn to_ring(
    d: &Daemon,
    space: &SpaceId,
    named: &[api::typed::Reference],
) -> anyhow::Result<Vec<ContactRecord>> {
    anyhow::ensure!(!named.is_empty(), "`ring` names someone to ring");
    let me = identity(d)?;
    let core = d.core();
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let contacts = core.contacts();
    let mut out: Vec<ContactRecord> = Vec::new();
    for who in named {
        let who = who.as_ref();
        let shown = who;
        let them = member_named_ref(&contacts, sp, who)
            .map_err(|e| anyhow::anyhow!("{shown} cannot be rung: {e}"))?;
        anyhow::ensure!(them != me, "{shown} is you: you are not rung");
        anyhow::ensure!(
            !sp.has_left(&them),
            "{shown} has left {}, and is not rung",
            group::name(sp)
        );
        let c = contacts
            .iter()
            .find(|c| c.identity == them && !c.refused && c.recovery_of.is_none())
            .ok_or_else(|| {
                anyhow::anyhow!("{shown} is not a contact of yours: only your contacts are rung")
            })?;
        if !out.iter().any(|o| o.identity == them) {
            out.push(c.clone());
        }
    }
    Ok(out)
}

/// Where a `ring` in `space`, a group this person has been offered and has
/// not accepted, rings (`calls.md#someone-only-offered-the-group`, "Someone only offered
/// the group"): `from` is a contact, not refused, who wrote an offer of it
/// in the relationship the two share, and whose entry added this person in
/// the space that offer names; `space` is that space, or the successor of
/// it that this device follows, since an offer of a group is an offer of
/// the group that succeeds it, and nothing stands in its place here: a
/// ring naming a space that has ended does not ring; the person has not
/// declined it, nor joined it; and this device holds it open, showing them
/// both as members who have not left. Then the group's name. `None` where
/// any of that does not hold, as before the offer or the group has come.
///
/// An offer node alone says only that its author wrote it, which any
/// member who is a contact can do: who added this person is read from the
/// group itself.
pub(crate) fn offered_ring(d: &Daemon, space: &SpaceId, from: &[u8; 32]) -> Option<String> {
    let me = identity(d).ok()?;
    let core = d.core();
    core.contacts()
        .into_iter()
        .find(|c| c.identity == *from && !c.refused && c.recovery_of.is_none())?;
    if core.is_superseded(space) || core.is_declined(space) || core.is_joined(space) {
        return None;
    }
    let sp = core.spaces.get(space)?.space.as_ref()?;
    let member = |sp: &Space, w: &[u8; 32]| sp.role_of(w).is_some() && !sp.has_left(w);
    if sp.profile() != group::GROUP || sp.ended() || !member(sp, &me) || !member(sp, from) {
        return None;
    }
    // offers_from leaves out what was declined
    let offered = core.offers_from(from).into_iter().any(|o| {
        let named = core.spaces.get(&o.space).and_then(|h| h.space.as_ref());
        let added = named.is_some_and(|n| n.added_by_and_not_left(&me, from));
        added && core.current(&o.space) == *space && !core.is_declined(&o.space)
    });
    offered.then(|| group::name(sp))
}

/// Whether `space` could still become a group whose ring from `from` rings
/// here: it is not one this person declined, or joined, or holds open as
/// something else, or holds as one that has ended. A ring for it is kept a
/// while (`calls.md#someone-only-offered-the-group`).
pub(crate) fn may_be_offered(d: &Daemon, space: &SpaceId, from: &[u8; 32]) -> bool {
    let core = d.core();
    let contact = core
        .contacts()
        .into_iter()
        .any(|c| c.identity == *from && !c.refused && c.recovery_of.is_none());
    if !contact || core.is_declined(space) || core.is_joined(space) {
        return false;
    }
    if core.is_superseded(space) {
        return false;
    }
    match core.spaces.get(space).and_then(|h| h.space.as_ref()) {
        Some(sp) => sp.profile() == group::GROUP && !sp.ended(),
        None => true,
    }
}

/// Whether `space` is a group held here that this person has not joined.
pub(crate) fn only_offered(d: &Daemon, space: &SpaceId) -> bool {
    is_group(d, space) && !d.core().is_joined(space)
}

/// Whether `space` is a group held and open here, joined or not.
pub(crate) fn is_group(d: &Daemon, space: &SpaceId) -> bool {
    let core = d.core();
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    sp.is_some_and(|sp| sp.profile() == group::GROUP)
}

/// The sessions with the devices of a group's members: the other members',
/// and this person's own other devices.
pub(crate) fn member_sessions(d: &Daemon, space: &SpaceId) -> Vec<cardinal_link::Session> {
    let members: Vec<[u8; 32]> = {
        let core = d.core();
        let me = core.identity.as_ref().map(|i| i.id());
        let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
        let mut members: Vec<[u8; 32]> = sp
            .map(|sp| {
                let present = sp.present().into_iter();
                present.filter(|m| Some(*m) != me).collect()
            })
            .unwrap_or_default();
        // what the person started before a recovery, which nobody is in
        // here until it stands again
        members.extend(core.own_fallen_with(space));
        // and one that waits for the `keep` of its genesis (D334)
        let named = core.waits_for_keep(space).into_iter();
        members.extend(named.filter(|m| Some(*m) != me));
        members
    };
    if members.is_empty() {
        return Vec::new();
    }
    let mut out = d.own_sessions();
    for (who, s) in d.contacts_in_touch() {
        if members.contains(&who) {
            out.push(s);
        }
    }
    out
}

/// Whether a group is one this person has not joined: nothing of theirs is
/// written in it until they do (`spaces.md#holding-a-space`).
pub fn not_joined(d: &Daemon, space: &SpaceId) -> bool {
    let core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    match (sp, me) {
        (Some(sp), Some(_)) => sp.profile() == group::GROUP && !core.is_joined(space),
        _ => false,
    }
}

/// Fetches each group offered to this person that is not here yet from
/// whoever offered it, whenever something changes: the offer and the group
/// arrive separately, in either order. What does not come is asked for
/// again, whether or not anything changes meanwhile.
pub fn start(d: Arc<Daemon>) {
    tokio::spawn(async move {
        let mut changed = d.changed.subscribe();
        let mut asked = HashMap::new();
        loop {
            let again = asked.values().map(|a: &Asked| a.again).min();
            let due = async {
                match again {
                    Some(t) => tokio::time::sleep_until(t.into()).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                c = changed.changed() => if c.is_err() { return },
                _ = due => {}
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            fetch_offered(&d, &mut asked).await;
        }
    });
}

/// When a space offered to this person is asked for again.
struct Asked {
    again: Instant,
    gap: Duration,
}

/// Asks whoever offered them for the groups offered and not here, and for
/// the identity logs those need, each no sooner than its time in `asked`.
/// What nobody in touch could be asked for is not put there: whoever offered
/// it comes into touch with a change.
async fn fetch_offered(d: &Arc<Daemon>, asked: &mut HashMap<SpaceId, Asked>) {
    let wanted: Vec<(SpaceId, [u8; 32])> = {
        let core = d.core();
        let contacts = core.contacts();
        let mut v = Vec::new();
        for c in contacts.iter().filter(|c| !c.refused) {
            for o in core.offers_from(&c.identity) {
                let open = core.spaces.get(&o.space).is_some_and(|h| h.space.is_some());
                if !open {
                    v.push((o.space, c.identity));
                }
            }
            // and the logs of everyone it names that are not here:
            // without the owner's, the group cannot be judged, nor
            // the offer shown (`spaces.md#holding-a-space`)
            for w in core.offer_logs(&c.identity) {
                if !core.others.contains_key(&w) {
                    v.push((cardinal_sync::identity_log_label(&w), c.identity));
                }
            }
        }
        v
    };
    asked.retain(|space, _| wanted.iter().any(|(w, _)| w == space));
    let now = Instant::now();
    let mut done: Vec<SpaceId> = Vec::new();
    for (space, from) in wanted {
        if !done.contains(&space) && asked.get(&space).is_some_and(|a| now < a.again) {
            continue;
        }
        let sessions = d.sessions_of(&from);
        if sessions.is_empty() {
            // nobody to ask: nothing to wait for but their coming
            if !done.contains(&space) {
                asked.remove(&space);
            }
            continue;
        }
        if !done.contains(&space) {
            let gap = asked
                .get(&space)
                .map_or(FETCH_GAP, |a| (a.gap * 2).min(FETCH_GAP_MOST));
            asked.insert(
                space,
                Asked {
                    again: Instant::now() + gap,
                    gap,
                },
            );
            done.push(space);
        }
        for s in sessions {
            if let Err(e) = crate::net::reconcile(d, &s, space).await {
                tracing::debug!("fetching an offered group: {e:#}");
            }
        }
    }
}

#[cfg(test)]
mod tests {

    /// `group-members` gives one order from run to run, whatever order the
    /// ids fall in: this person first, then by the name this person sees,
    /// ignoring case; whoever was taken out last (the GTK round saw "Cy,
    /// You, Bo" and "You, Cy, Bo").
    #[test]
    fn group_members_come_in_one_order() {
        let m = |name: &str, id: u8, you: bool, out: bool| api::Member {
            taken_out: out.then_some(true),
            ..cardinal_interface::new!(api::Member {
                contact: true,
                id: [id; 8],
                introduce: true,
                left: false,
                name: name.into(),
                role: "member".into(),
                you
            })
        };
        let want = ["You", "bo", "Cy", "Dee", "Al"];
        let mut all = vec![
            m("Al", 1, false, true),
            m("Cy", 2, false, false),
            m("Dee", 3, false, false),
            m("You", 9, true, false),
            m("bo", 5, false, false),
        ];
        for turn in 0..all.len() {
            all.rotate_left(1);
            let mut these = all.clone();
            order_members(&mut these);
            let names: Vec<&str> = these.iter().map(|m| m.name.as_str()).collect();
            assert_eq!(names, want, "turn {turn}");
        }
    }
    use super::*;

    /// D170 #6 (`spaces.md#holding-a-space`): joining a space whose key
    /// has not arrived writes the join entry when it opens. Bo's account
    /// records that he joined Family, as another of his devices that
    /// could not open it yet did; when the group next brings this device
    /// something, it writes his joining there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_join_recorded_before_the_group_opened_is_written_once_it_has() {
        let dir = tempfile::tempdir().unwrap();
        let running = |name: &'static str| {
            let (paths, config) = crate::testing::set_up(&dir.path().join(name));
            async move {
                let d = Daemon::start(paths, config).await.unwrap();
                tokio::spawn(d.clone().run());
                crate::names::me(&d, Some(name)).unwrap();
                d
            }
        };
        let until = |what: &'static str, now: &dyn Fn() -> bool| {
            for _ in 0..300 {
                if now() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            panic!("{what} did not happen");
        };
        let ana = running("Ana").await;
        let bo = running("Bo").await;
        let code = contacts::invite(&bo, None, Some("Bo"), Default::default(), None)
            .unwrap()
            .code;
        let met = cardinal_space::account::Met {
            how: cardinal_space::account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        contacts::accept(&ana, &code, Some("Bo"), Default::default(), met, false)
            .await
            .unwrap();
        let bo_ref = [api::typed::Reference::Typed("Bo".into())];
        let g = create(&ana, "Family", &bo_ref, false).unwrap().group;
        let me = identity(&bo).unwrap();
        let open = || bo.core().spaces.get(&g).is_some_and(|h| h.space.is_some());
        until("the group opens on Bo's device", &open);
        let joined = || {
            let core = bo.core();
            let sp = core.spaces.get(&g).and_then(|h| h.space.as_ref());
            sp.is_some_and(|sp| sp.accepted_by(&me))
        };
        assert!(!joined(), "only offered yet");
        let account = bo.core().account_id().unwrap();
        // In one hold of the core: whatever the group brings after it, the
        // rest of its making included, may have his joining written.
        let entries = {
            let mut core = bo.core();
            let ops = core.joining_ops(&g, "Family");
            let written = core.write(&account, ops).unwrap();
            let sp = core.spaces[&g].space.as_ref().unwrap();
            assert!(core.is_joined(&g) && !sp.accepted_by(&me));
            written.into_iter().map(|(_, b)| b).collect()
        };
        bo.push(&account, entries);
        bo.bump();
        let gref = hex::encode(g);
        say(&ana, Ref::Typed(&gref), "hello", None, &[])
            .await
            .unwrap();
        until("Bo's joining is written", &joined);
    }

    /// D283: people named by id where a window acts on them. Ana calls Bo
    /// "Sam", and Cy calls himself "Sam": in Porch, which she makes with
    /// both, their messages are both from "Sam", told apart by `author`,
    /// the start of each writer's identity as `group-members` gives `id`;
    /// her own carries none, and the group's last message says its writer
    /// too. On Bo's device Cy is no contact, yet his member row says the
    /// name he gave himself, as `names` does. And Ana, coming back to
    /// Porch after leaving it, is warned of whoever else goes by the name
    /// the group gives her, as `group-create` warns.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_members_shown_by_one_name_are_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        let running = |name: &'static str| {
            let (paths, config) = crate::testing::set_up(&dir.path().join(name));
            async move {
                let d = Daemon::start(paths, config).await.unwrap();
                tokio::spawn(d.clone().run());
                crate::names::me(&d, Some(name)).unwrap();
                d
            }
        };
        let until = |what: &'static str, now: &dyn Fn() -> bool| {
            for _ in 0..300 {
                if now() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            panic!("{what} did not happen");
        };
        let ana = running("Ana").await;
        let bo = running("Bo").await;
        let cy = running("Sam").await;
        let met = || cardinal_space::account::Met {
            how: cardinal_space::account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        for (them, theirs, name) in [(&bo, "Bo", Some("Sam")), (&cy, "Sam", None)] {
            let code = contacts::invite(them, None, Some(theirs), Default::default(), None)
                .unwrap()
                .code;
            contacts::accept(&ana, &code, name, Default::default(), met(), false)
                .await
                .unwrap();
        }
        let (bo_id, cy_id) = (identity(&bo).unwrap(), identity(&cy).unwrap());
        let short = api::short_id;
        let by_id = |id: &[u8; 32]| api::typed::Reference::Id(short(id).to_vec());
        let g = create(&ana, "Porch", &[by_id(&bo_id), by_id(&cy_id)], false)
            .unwrap()
            .group;
        let gref = hex::encode(g);
        for (d, text) in [(&bo, "from bo"), (&cy, "from cy")] {
            let open = || d.core().spaces.get(&g).is_some_and(|h| h.space.is_some());
            until("the group opens", &open);
            join(d, Ref::Typed(&gref), Some(false)).await.unwrap();
            say(d, Ref::Typed(&gref), text, None, &[]).await.unwrap();
        }
        let read = || messages(&ana, Ref::Typed(&gref), None).unwrap().messages;
        until("ana reads both", &|| read().len() >= 2);
        say(&ana, Ref::Typed(&gref), "from ana", None, &[])
            .await
            .unwrap();
        let said: Vec<(String, Option<String>, Option<[u8; 8]>)> = read()
            .into_iter()
            .map(|m| (m.text, m.from, m.author))
            .collect();
        let sam = || Some("Sam".to_owned());
        assert!(
            said.contains(&("from bo".into(), sam(), Some(short(&bo_id)))),
            "{said:?}"
        );
        assert!(
            said.contains(&("from cy".into(), sam(), Some(short(&cy_id)))),
            "{said:?}"
        );
        assert!(
            said.contains(&("from ana".into(), Some("You".into()), None)),
            "{said:?}"
        );
        // the last message: Ana's own, with no author; then Cy's
        let last = |d: &Daemon| {
            let groups = list(d).groups;
            groups
                .into_iter()
                .find(|x| x.group == g)
                .unwrap()
                .last
                .unwrap()
        };
        assert_eq!(last(&ana).author, None);
        let open = || cy.core().spaces.get(&g).is_some_and(|h| h.space.is_some());
        until("cy holds the group", &open);
        until("cy reads ana's", &|| last(&cy).text == "from ana");
        let l = last(&cy);
        assert_eq!(l.author, Some(short(&identity(&ana).unwrap())), "{l:?}");

        // On Bo's device, Cy is no contact; the name he gave himself is told
        bo.core()
            .saw_self_name(&cy_id, "Sam himself", crate::core::Heard::Hello);
        let rows = members(&bo, Ref::Typed(&gref)).unwrap().members;
        let row = rows.iter().find(|m| m.id == short(&cy_id)).unwrap();
        assert!(!row.contact, "{row:?}");
        assert_eq!(row.suggested.as_deref(), Some("Sam himself"), "{row:?}");
        let cy_ref = by_id(&cy_id);
        let named = crate::names::names(&bo, cy_ref.as_ref(), Some(Ref::Typed(&gref))).unwrap();
        assert_eq!(named.self_given.as_deref(), Some("Sam himself"));

        // Ana leaves and comes back: warned of whoever goes by her name
        // there ("Ana"), here Bo, who once called himself that
        ana.core()
            .saw_self_name(&bo_id, "Ana", crate::core::Heard::Hello);
        leave(&ana, Ref::Typed(&gref), &[by_id(&bo_id)], true).unwrap();
        let back = rejoin(&ana, &api::typed::Reference::Typed(gref.clone()))
            .await
            .unwrap();
        let warned: Vec<([u8; 8], String)> = back
            .same_name
            .unwrap_or_default()
            .into_iter()
            .map(|w| (w.identity, w.name))
            .collect();
        assert_eq!(warned, [(short(&bo_id), "Ana".to_owned())]);
    }

    /// P12. A group's id is nobody's to choose, and its name is its
    /// admins'. So a group found by its id is that group, whatever another
    /// is called: someone who offers a group named after the id of one of
    /// this person's does not make theirs unaddressable.
    #[test]
    fn a_group_named_after_another_s_id_does_not_hide_it() {
        let (mine, theirs, other) = (
            [0xa1; 32],
            [0xb2; 32],
            [0xa1, 0xa1, 0xa1, 0xa1, 0xff, 0, 0, 0],
        );
        let mut second = [0u8; 32];
        second[..8].copy_from_slice(&other);
        let all = || {
            let group = |id: SpaceId, name: &str, joined: bool| Found {
                id,
                name: name.to_owned(),
                joined,
            };
            vec![
                group(mine, "Choir", true),
                group(theirs, &hex::encode(mine), false),
                group(second, "Band", true),
                group([0xc3; 32], "Club", false),
            ]
        };
        let found = |asked: &str, declined: &[SpaceId]| pick(all(), asked, declined).map(|g| g.id);
        let id = hex::encode(mine);
        assert_eq!(found(&id, &[]).unwrap(), mine);
        assert_eq!(found(&id.to_uppercase(), &[]).unwrap(), mine);
        assert_eq!(found(&id[..16], &[]).unwrap(), mine);
        assert_eq!(found("Choir", &[]).unwrap(), mine);
        // theirs is still found, by its own id
        assert_eq!(found(&hex::encode(theirs)[..8], &[]).unwrap(), theirs);
        // a prefix that two ids share names neither
        let why = found(&id[..8], &[]).unwrap_err().to_string();
        assert!(
            why.contains("more than one group's id starts with"),
            "{why}"
        );
        // fewer than eight digits are a name, and nothing is called that
        assert!(found(&id[..6], &[]).is_err());
        // a group this person said no to is not meant by its name
        assert_eq!(found("Club", &[]).unwrap(), [0xc3; 32]);
        assert!(found("Club", &[[0xc3; 32]]).is_err());
        assert_eq!(
            found(&hex::encode([0xc3u8; 32]), &[[0xc3; 32]]).unwrap(),
            [0xc3; 32]
        );
    }

    fn seen(me: u8, others: &[u8], contacts: &[u8], hosted: &[u8]) -> Seen {
        let id = |n: &u8| [*n; 32];
        Seen {
            me: [me; 32],
            others: others.iter().map(id).collect(),
            contacts: contacts.iter().map(id).collect(),
            hosted: hosted.iter().map(id).collect(),
        }
    }

    /// D89, Test Group, as Kids (2) sees it: Daniel (1) is a contact, and
    /// Claude (3) is not and names no host. While Daniel is in it, what
    /// Kids writes goes to him, who passes it on; once he has left,
    /// nothing carries it either way, and that is certain.
    #[test]
    fn a_member_sees_whom_nothing_connects_them_with() {
        let s = seen(2, &[1, 3], &[1], &[]);
        assert_eq!(s.way_to(&[1; 32]), Way::Contact);
        assert_eq!(s.way_to(&[3; 32]), Way::Through([1; 32]));
        assert!(s.reaches_me(&[3; 32]));
        // Daniel has left
        let s = seen(2, &[3], &[], &[]);
        assert_eq!(s.way_to(&[3; 32]), Way::None);
        assert!(!s.reaches_me(&[3; 32]));
        // Claude names a host: Kids reaches him there, and hears nothing
        // back, since Kids names none
        let s = seen(2, &[3], &[], &[3]);
        assert_eq!(s.way_to(&[3; 32]), Way::Host);
        assert!(!s.reaches_me(&[3; 32]));
        // Kids names one too
        let s = seen(2, &[3], &[], &[2, 3]);
        assert!(s.reaches_me(&[3; 32]));
        // someone else who names a host may pass it on
        let s = seen(2, &[3, 4], &[], &[4]);
        assert_eq!(s.way_to(&[3; 32]), Way::Through([4; 32]));
    }
}

// ---- The handlers as they were by name ----
//
// What main had, whole, kept only to show that the typed handlers send the
// same bytes (`control::typed::answering`, `api/same_bytes.rs`), and to
// measure the two. They go with the way by name.

/// `find` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn find_by_name(d: &Daemon, group: &str) -> anyhow::Result<Found> {
    find_among_by_name(d, group, false)
}

/// `find_among` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn find_among_by_name(d: &Daemon, group: &str, in_it: bool) -> anyhow::Result<Found> {
    let me = identity(d)?;
    let core = d.core();
    let mut all: Vec<Found> = Vec::new();
    // what an id this group had before stands for
    let mut was: Vec<(SpaceId, SpaceId)> = Vec::new();
    for (id, h) in &core.spaces {
        let Some(sp) = h.space.as_ref() else {
            continue;
        };
        // A group this person left is not theirs to find, until someone
        // adds them again.
        if sp.profile() != group::GROUP || sp.has_left(&me) {
            continue;
        }
        if core.is_superseded(id) {
            was.push((*id, core.current(id)));
            continue;
        }
        all.push(found(&core, id, sp));
    }
    all.retain(|g| g.joined || !in_it);
    // given as bytes: the group whose id it is, or the one in its place
    if let asked @ Ref::Id(_) = api::reference(group) {
        let now = was
            .iter()
            .find(|(old, _)| asked.is_id(old))
            .map(|(_, now)| *now);
        let id = now.or_else(|| all.iter().find(|g| asked.is_id(&g.id)).map(|g| g.id));
        return id
            .and_then(|id| all.into_iter().find(|g| g.id == id))
            .ok_or_else(|| anyhow::anyhow!("there is no group {}", api::shown(group)));
    }
    let start = group.to_ascii_lowercase();
    if group.len() >= 8 {
        let now = was
            .iter()
            .filter(|(old, _)| hex::encode(old).starts_with(&start));
        let now: Vec<SpaceId> = now.map(|(_, now)| *now).collect();
        if let Some(g) = now.first().and_then(|n| all.iter().find(|g| g.id == *n)) {
            return Ok(g.clone());
        }
    }
    pick(all, group, &core.declined())
}

/// `joined` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn joined_by_name(d: &Daemon, group: &str) -> anyhow::Result<Found> {
    match find_among_by_name(d, group, true) {
        Ok(g) => {
            // one that ended and has nothing here in its place
            if let (Some(why), _) = d.core().succession_news(&g.id) {
                anyhow::bail!("{} has ended: {why}", g.name);
            }
            Ok(g)
        }
        // say which it is: not there at all, or there and not joined
        Err(none) => match find_by_name(d, group) {
            Ok(g) => anyhow::bail!("you have not joined {}", g.name),
            Err(_) => Err(none),
        },
    }
}

/// `joined_group` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn joined_group_by_name(d: &Daemon, group: &str) -> anyhow::Result<(SpaceId, String)> {
    let g = joined_by_name(d, group)?;
    Ok((g.id, g.name))
}

/// `telling_json` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn telling_json_by_name(core: &Core, id: &SpaceId, me: &[u8; 32]) -> Json {
    let t = core.telling(id);
    let contacts = core.contacts();
    let open = core.spaces.get(id).and_then(|h| h.space.as_ref());
    let members = open.map(group::members).unwrap_or_default();
    let names = |who: &[[u8; 32]]| -> Vec<String> {
        who.iter()
            .map(|m| name_of(me, &contacts, &members, m))
            .collect()
    };
    json!({
        "shared": t.shared,
        "ask": t.ask(),
        "who": names(&t.who),
        "what": t.what,
        "added": names(t.added()),
        "waiting": t.waiting,
        "said_no": t.said_no,
        "set": t.set,
    })
}

/// `member_fields` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn member_fields_by_name(
    me: &[u8; 32],
    contacts: &[ContactRecord],
    members: &[Member],
    m: &Member,
) -> Json {
    let contact = contacts
        .iter()
        .any(|c| c.identity == m.identity && !c.refused);
    json!({
        "name": name_of(me, contacts, members, &m.identity),
        "shown": m.name,
        "id": hex::encode(&m.identity[..8]),
        "you": m.identity == *me,
        "contact": contact,
        "role": match m.role {
            group::OWNER => "owner",
            group::ADMIN => "admin",
            group::READER => "reader",
            _ => "member",
        },
        "introduce": m.introduce,
        "left": m.left,
    })
}

/// `call_json` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn call_json_by_name(d: &Daemon, space: &SpaceId, caller: Option<&[u8; 32]>) -> Json {
    let Ok(me) = identity(d) else {
        return json!({});
    };
    let core = d.core();
    let Some(sp) = core.spaces.get(space).and_then(|h| h.space.as_ref()) else {
        return json!({});
    };
    let members = group::members(sp);
    let contacts = core.contacts();
    let person = |m: &Member| {
        let known = contacts
            .iter()
            .find(|c| c.identity == m.identity && !c.refused);
        let v = member_fields_by_name(&me, &contacts, &members, m);
        shown_as_contact_by_name(d, &me, &contacts, &members, known, &m.identity, v)
    };
    let mut admins: Vec<&Member> = members
        .iter()
        .filter(|m| m.role >= group::ADMIN && !m.left)
        .collect();
    admins.sort_by_key(|m| std::cmp::Reverse(m.role == group::OWNER));
    let admins: Vec<Json> = admins.into_iter().map(person).collect();
    let caller = caller.and_then(|c| members.iter().find(|m| m.identity == *c).map(person));
    let joins = !core.is_joined(space);
    json!({
        "name": group::name(sp),
        "for_call": group::for_call(sp),
        "admins": admins,
        "caller": caller,
        "joins": joins.then_some(true),
        "reach": joins.then(|| telling_json_by_name(&core, space, &me)),
    })
}

/// `messages` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn messages_by_name(d: &Daemon, group: &str, before: Option<&str>) -> anyhow::Result<Json> {
    let g = find_by_name(d, group)?;
    use_members(d, &g.id);
    let me = identity(d)?;
    let core = d.core();
    let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let all = relationship::messages(sp);
    let members = group::members(sp);
    let named = named_in(sp);
    // someone who left reads nothing more, and is not waited for
    let others: Vec<[u8; 32]> = members
        .iter()
        .filter(|m| m.identity != me && !m.left)
        .map(|m| m.identity)
        .collect();
    let mut read_by: HashMap<[u8; 32], Vec<bool>> = HashMap::new();
    for m in &others {
        read_by.insert(*m, relationship::read_by(sp, m, &all));
    }
    let contacts = core.contacts();
    let aside = crate::review::set_aside(sp);
    let named_aside = crate::review::aside_named(&aside, before.map(crate::api::reference));
    let upto = match named_aside {
        Some(_) => all.len(),
        None => contacts::upto_by_name(sp, &all, before)?,
    };
    let order = crate::review::in_place(sp, &all, 0, &aside);
    let cut = crate::review::shown_before(&order, named_aside, upto);
    let carried = core.carried_unchecked(&g.id);
    let counted: Vec<Json> = all
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let mine = m.author == me;
            let read = others.iter().filter(|o| read_by[*o][i]).count();
            let picture = contacts
                .iter()
                .find(|c| c.identity == m.author && !c.refused && !mine)
                .and_then(|c| crate::names::shown_by_name(d, c).remove("picture"));
            json!({
                "copy": crate::sent_copies::shown_by_name(&core, &g.id, m),
                "picture": picture,
                "id": hex::encode(m.id),
                "mine": mine,
                "from": name_of(&me, &contacts, &named, &m.author),
                "author": (!mine).then(|| hex::encode(&m.author[..8])),
                "text": m.text,
                "time": m.time,
                "state": mine.then_some(if read == others.len() && !others.is_empty() { "read" } else { "sent" }),
                "read_by": mine.then_some(read),
                "reply_to": m.reply_to.map(hex::encode),
                "attachments": m.attachments.iter().map(|a| json!({
                    "name": a.name,
                    "type": a.media_type,
                    "size": BlobRef::from_record(&a.blob).map(|b| b.size).ok(),
                })).collect::<Vec<_>>(),
                "edited": m.edited,
                "reactions": contacts::reactions_of_by_name(m, Some(me)),
                "carried": carried_mark(carried.as_ref(), &m.id),
                "taken_down": m.taken_down.then_some(true),
            })
        })
        .collect();
    let marked: Vec<Json> = aside
        .iter()
        .map(|(m, not_theirs)| {
            let from = name_of(&me, &contacts, &named, &m.author);
            let mut j = crate::review::aside_by_name(m, m.author == me, Some(from), *not_theirs);
            if m.author != me {
                j["author"] = json!(hex::encode(&m.author[..8]));
            }
            if m.taken_down {
                j["taken_down"] = json!(true);
            }
            j
        })
        .collect();
    let said: Vec<Json> = order[..cut]
        .iter()
        .map(|s| match *s {
            crate::review::Shown::Counts(i) => counted[i].clone(),
            crate::review::Shown::Aside(j) => marked[j].clone(),
        })
        .collect();
    Ok(json!({"group": hex::encode(g.id), "name": g.name, "messages": said}))
}

/// `to_ring` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn to_ring_by_name(
    d: &Daemon,
    space: &SpaceId,
    named: &[String],
) -> anyhow::Result<Vec<ContactRecord>> {
    anyhow::ensure!(!named.is_empty(), "`ring` names someone to ring");
    let me = identity(d)?;
    let core = d.core();
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let contacts = core.contacts();
    let mut out: Vec<ContactRecord> = Vec::new();
    for who in named {
        let shown = api::shown(who);
        let them = member_named_by_name(&contacts, sp, who)
            .map_err(|e| anyhow::anyhow!("{shown} cannot be rung: {e}"))?;
        anyhow::ensure!(them != me, "{shown} is you: you are not rung");
        anyhow::ensure!(
            !sp.has_left(&them),
            "{shown} has left {}, and is not rung",
            group::name(sp)
        );
        let c = contacts
            .iter()
            .find(|c| c.identity == them && !c.refused && c.recovery_of.is_none())
            .ok_or_else(|| {
                anyhow::anyhow!("{shown} is not a contact of yours: only your contacts are rung")
            })?;
        if !out.iter().any(|o| o.identity == them) {
            out.push(c.clone());
        }
    }
    Ok(out)
}

/// `people` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn people_by_name(d: &Daemon, who: &[String]) -> anyhow::Result<Vec<ContactRecord>> {
    who.iter().map(|w| contacts::listed_by_name(d, w)).collect()
}

/// `create` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn create_by_name(
    d: &Arc<Daemon>,
    name: &str,
    who: &[String],
    for_call: bool,
) -> anyhow::Result<Json> {
    let name = name.trim();
    anyhow::ensure!(!name.is_empty(), "a group needs a name");
    let theirs = people_by_name(d, who)?;
    let me_as = crate::names::my_name(d);
    let members: Vec<([u8; 32], String)> =
        theirs.iter().map(|c| (c.identity, offered_as(c))).collect();
    let id = d
        .core()
        .create_group_with(name, &me_as, &members, for_call)?;
    let genesis = {
        let core = d.core();
        let open = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        open.and_then(|s| s.sealed(&id).map(|s| s.encode()))
    };
    offer(d, &id, name, &theirs)?;
    if let Some(g) = genesis {
        d.push(&id, vec![g]);
    }
    d.bump();
    let same_name = crate::names::warning_by_name(added_same_name(d, &members));
    // the suite this service chooses (D206)
    Ok(json!({"group": hex::encode(id), "name": name, "same_name": same_name, "suite": 1}))
}

/// `add` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn add_by_name(
    d: &Arc<Daemon>,
    group: &str,
    who: &[String],
    shown: Option<&str>,
) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    let me = identity(d)?;
    {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        anyhow::ensure!(
            may_manage(sp, &me),
            "only an admin of {} can add people",
            g.name
        );
    }
    let theirs = people_by_name(d, who)?;
    let members: Vec<([u8; 32], String)> = theirs
        .iter()
        .map(|c| {
            let name = shown.filter(|_| theirs.len() == 1).map(str::to_owned);
            (c.identity, name.unwrap_or_else(|| offered_as(c)))
        })
        .collect();
    let bytes = d.core().add_to_group(&g.id, &members)?;
    d.push(&g.id, vec![bytes]);
    offer(d, &g.id, &g.name, &theirs)?;
    d.bump();
    let same_name = crate::names::warning_by_name(added_same_name(d, &members));
    Ok(json!({"same_name": same_name}))
}

/// `member_named` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn member_named_by_name(
    contacts: &[ContactRecord],
    sp: &Space,
    who: &str,
) -> anyhow::Result<[u8; 32]> {
    let in_it = |id: &[u8; 32]| sp.validity().members.iter().any(|m| m.identity == *id);
    if let asked @ Ref::Id(_) = api::reference(who) {
        // one identity may be named with several roles
        let mut found: Vec<[u8; 32]> = sp.validity().members.iter().map(|m| m.identity).collect();
        found.retain(|id| asked.is_id(id));
        found.sort();
        found.dedup();
        let who = api::shown(who);
        return match found.as_slice() {
            [id] => Ok(*id),
            [] => anyhow::bail!("nobody in it has the id {who}"),
            _ => anyhow::bail!("more than one in it has an id starting {who}: give it whole"),
        };
    }
    if let Some(c) = contacts
        .iter()
        .find(|c| c.petname == who && in_it(&c.identity))
    {
        return Ok(c.identity);
    }
    let found: Vec<Member> = group::members(sp)
        .into_iter()
        .filter(|m| m.name.as_deref() == Some(who))
        .collect();
    match found.as_slice() {
        [m] => Ok(m.identity),
        [] => anyhow::bail!("nobody in it is called {who}"),
        _ => anyhow::bail!("more than one in it is called {who}"),
    }
}

/// `remove` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn remove_by_name(d: &Arc<Daemon>, group: &str, who: &str) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    let me = identity(d)?;
    let (them, owner) = {
        let core = d.core();
        let contacts = core.contacts();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        (member_named_by_name(&contacts, sp, who)?, sp.owner())
    };
    anyhow::ensure!(them != me, "to leave {}, leave it", g.name);
    anyhow::ensure!(
        owner == Some(me),
        "only the owner of {} can take someone out of it",
        g.name
    );
    let done = crate::following::succeed(d, &g.id, |sp| {
        anyhow::ensure!(
            sp.role_of(&them).is_some(),
            "{who} is not in {} any more",
            g.name
        );
        Ok(staying(sp, Some(&them), None))
    })
    .await?;
    Ok(json!({
        "group": hex::encode(done.new),
        "was": hex::encode(g.id),
        "left_out": done.left_out.iter().map(hex::encode).collect::<Vec<_>>(),
    }))
}

/// `set_role` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn set_role_by_name(
    d: &Arc<Daemon>,
    group: &str,
    who: &str,
    role: &str,
) -> anyhow::Result<Json> {
    let role = role_named(role)?;
    let g = joined_by_name(d, group)?;
    let me = identity(d)?;
    let (them, now, owner, mine) = {
        let core = d.core();
        let contacts = core.contacts();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        let them = member_named_by_name(&contacts, sp, who)?;
        // Someone who left comes back by `group-add` or `group-rejoin`,
        // never by being given a role (`interface.md`, `group-role`).
        anyhow::ensure!(
            !sp.has_left(&them),
            "{} has left {}: a role is not given to someone who left. They come back by being \
             added again, or by rejoining",
            api::shown(who),
            g.name
        );
        (them, sp.role_of(&them), sp.owner(), sp.role_of(&me))
    };
    anyhow::ensure!(them != me, "you cannot change your own role");
    let now = now.ok_or_else(|| anyhow::anyhow!("{who} is not in {}", g.name))?;
    if role == now {
        return Ok(json!({"group": hex::encode(g.id)}));
    }
    if role > now {
        anyhow::ensure!(
            mine.is_some_and(|r| r >= group::ADMIN),
            "only an admin of {} can give someone a role",
            g.name
        );
        d.write_and_push(&g.id, vec![SpaceOp::add_member(them, role)])?;
        d.bump();
        return Ok(json!({"group": hex::encode(g.id)}));
    }
    anyhow::ensure!(
        owner == Some(me),
        "only the owner of {} can lower someone's role",
        g.name
    );
    let done = crate::following::succeed(d, &g.id, |sp| Ok(staying(sp, None, Some((&them, role)))))
        .await?;
    Ok(json!({"group": hex::encode(done.new), "was": hex::encode(g.id)}))
}

/// `leave` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn leave_by_name(
    d: &Arc<Daemon>,
    group: &str,
    admins: &[String],
    anyway: bool,
) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    let me = identity(d)?;
    let (made, names) = {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        anyhow::ensure!(sp.role_of(&me).is_some(), "you are not in {}", g.name);
        let contacts = core.contacts();
        let members = group::members(sp);
        let mut made: Vec<[u8; 32]> = Vec::new();
        for who in admins {
            let them = member_named_by_name(&contacts, sp, who)?;
            anyhow::ensure!(them != me, "you are leaving {}: name someone else", g.name);
            anyhow::ensure!(
                !sp.has_left(&them),
                "{who} has left {}: name someone still in it",
                g.name
            );
            if !made.contains(&them) {
                made.push(them);
            }
        }
        anyhow::ensure!(
            made.is_empty() || may_manage(sp, &me),
            "only an admin of {} can make someone an admin",
            g.name
        );
        let names: Vec<String> = made
            .iter()
            .map(|m| name_of(&me, &contacts, &members, m))
            .collect();
        let left = Leaving::of(&core, &g.id, sp, &me);
        if left.choose_admin && made.is_empty() {
            let others: Vec<String> = left.others.iter().map(|(_, n)| n.clone()).collect();
            let why = format!(
                "Who looks after {name}? You own it, and once you leave nobody in it can add \
                 anyone, you included. Choose one or more of {who} to be its admins as you \
                 leave.",
                name = g.name,
                who = others.join(", "),
            );
            let choose_admins = left.others.iter().map(someone).collect();
            return Err(LeaveAsks {
                why,
                choose_admins,
                relayed_for: Vec::new(),
            }
            .into());
        }
        if !left.relayed_for.is_empty() && !anyway {
            let why = format!(
                "{} Introduce them to each other first, or leave anyway.",
                relayed_warning(&left.relayed_for, &g.name),
            );
            return Err(LeaveAsks {
                why,
                choose_admins: Vec::new(),
                relayed_for: relayed_for_shown(&left.relayed_for),
            }
            .into());
        }
        (made, names)
    };
    let mut ops: Vec<SpaceOp> = made
        .iter()
        .map(|m| SpaceOp::add_member(*m, group::ADMIN))
        .collect();
    ops.extend(relationship::leave_ops(&me));
    d.write_and_push(&g.id, ops)?;
    // The account's node for it goes, and with it any "no hosts here" or
    // "not this host here": an offer made again asks afresh (D75).
    let gone = {
        let core = d.core();
        let acc = core
            .account()
            .and_then(|a| a.space.as_ref().map(|s| (a.id, s)));
        acc.map(|(id, st)| {
            let nodes = cardinal_space::account::spaces(st.state()).into_iter();
            let ops: Vec<_> = nodes
                .filter(|r| r.space == g.id && !r.declined)
                .map(|r| SpaceOp::delete(r.node))
                .collect();
            (id, ops)
        })
    };
    if let Some((account, ops)) = gone.filter(|(_, ops)| !ops.is_empty()) {
        d.write_and_push(&account, ops)?;
    }
    crate::mailbox::revoke_left(d, &g.id);
    d.bump();
    Ok(json!({"admins": names}))
}

/// `left_any` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn left_any_by_name(core: &Core, me: &[u8; 32], group: &str) -> bool {
    let all: Vec<Found> = core
        .spaces
        .iter()
        .filter_map(|(id, h)| {
            let sp = h.space.as_ref()?;
            (sp.profile() == group::GROUP && sp.has_left(me) && !core.is_superseded(id)).then(
                || Found {
                    id: *id,
                    name: group::name(sp),
                    joined: false,
                },
            )
        })
        .collect();
    pick(all, group, &[]).is_ok()
}

/// `rejoin` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn rejoin_by_name(d: &Arc<Daemon>, group: &str) -> anyhow::Result<Json> {
    let me = identity(d)?;
    let (found, left_some) = {
        let core = d.core();
        let found = pick(left_groups(&core, &me), group, &[]);
        (found, left_any_by_name(&core, &me, group))
    };
    let g = match found {
        Ok(g) => g,
        Err(e) => {
            if let Ok(g) = find_by_name(d, group) {
                anyhow::bail!("you are in {} already", g.name);
            }
            // left, and not one who looks after it
            anyhow::ensure!(
                !left_some,
                "only an owner or admin of {group} can add themselves back: ask one of them \
                 to add you"
            );
            return Err(e);
        }
    };
    {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    }
    d.write_and_push(&g.id, vec![SpaceOp::add_member(me, group::ADMIN)])?;
    share_again(d, &g.id, &me).await;
    unasked_again(d, &g.id, &g.name);
    d.bump();
    let suite = d.core().space_suite_number_of(&g.id);
    let mine = d
        .core()
        .spaces
        .get(&g.id)
        .and_then(|h| h.space.as_ref())
        .and_then(|sp| group::members(sp).into_iter().find(|m| m.identity == me))
        .and_then(|m| m.name);
    let same_name =
        crate::names::warning_by_name(mine.and_then(|n| added_same_name(d, &[(me, n)])));

    Ok(
        json!({"group": hex::encode(g.id), "name": g.name, "same_name": same_name,
              "suite": suite}),
    )
}

/// `join` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn join_by_name(
    d: &Arc<Daemon>,
    group: &str,
    reach: Option<bool>,
) -> anyhow::Result<Json> {
    let g = find_by_name(d, group)?;
    join_found_by_name(d, g, reach).await
}

/// `join_exact` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) async fn join_exact_by_name(
    d: &Arc<Daemon>,
    id: &SpaceId,
    reach: Option<bool>,
) -> anyhow::Result<Json> {
    let me = identity(d)?;
    let g = {
        let core = d.core();
        let sp = core.spaces.get(id).and_then(|h| h.space.as_ref());
        let sp = sp.filter(|sp| sp.profile() == group::GROUP && !sp.has_left(&me));
        let sp = sp.filter(|_| !core.is_superseded(id));
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not here to join"))?;
        found(&core, id, sp)
    };
    join_found_by_name(d, g, reach).await
}

/// `join_found` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
async fn join_found_by_name(
    d: &Arc<Daemon>,
    g: Found,
    reach: Option<bool>,
) -> anyhow::Result<Json> {
    if g.joined {
        return Ok(json!({}));
    }
    let me = identity(d)?;
    take_up_own(d, &g.id, &g.name)?;
    let t = d.core().telling(&g.id);
    // no answer is a no (D166)
    let share = t.joins_sharing(reach);
    let no = !share && (t.has_hosts() || reach == Some(false));
    let shared = match share || no {
        true => crate::mailbox::say_reach(d, &g.id, share).await?,
        false => false,
    };
    // Joining always writes an entry (D162).
    accept_with_an_entry(d, &g.id, &me)?;
    if !d.core().is_joined(&g.id) {
        // The joining is kept in the account too, as a node for the space
        // (D75).
        let account = d
            .core()
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        let op = cardinal_space::account::create_space(&g.id, &g.name);
        d.write_and_push(&account, vec![op])?;
    }
    // A yes with a host that could not be reached for a token is kept on
    // this device, against the list as it is, and finished later.
    let waiting = share && !shared && t.hosted;
    if waiting {
        d.core().keep_yes(&g.id);
    }
    d.bump();
    let (group, name) = (hex::encode(g.id), g.name);
    Ok(json!({"group": group, "name": name, "shared": shared, "waiting": waiting}))
}

/// `set_reach` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn set_reach_by_name(d: &Arc<Daemon>, group: &str, share: bool) -> anyhow::Result<Json> {
    use crate::mailbox::Shared;
    let g = joined_by_name(d, group)?;
    if !share {
        // Written even where the list is empty already: a yes that
        // another of their devices keeps for later gives way to a list
        // set after it, and to nothing else.
        crate::mailbox::say_reach(d, &g.id, false).await?;
        d.core().drop_yes(&g.id);
        d.core().told_of_all(&g.id);
        d.bump();
        return Ok(json!({"shared": false, "waiting": false}));
    }
    let waiting = match crate::mailbox::share_reach(d, &g.id).await? {
        Shared::Named => false,
        Shared::Waiting => true,
        Shared::NoHost => anyhow::bail!(
            "you have no always-on device, so there is nothing to share with {}. Nothing was \
             changed, and nothing is kept for later: say so again once you have one",
            g.name
        ),
    };
    d.core().told_of_all(&g.id);
    d.bump();
    Ok(json!({"shared": !waiting, "waiting": waiting}))
}

/// `no_host` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn no_host_by_name(d: &Arc<Daemon>, group: &str, host: &str) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    let key = crate::mailbox::host_by_name(d, host)?;
    let named = crate::mailbox::take_out_host(d, &g.id, &key).await?;
    d.bump();
    Ok(json!({"taken_out": named}))
}

/// `decline` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn decline_by_name(d: &Arc<Daemon>, group: &str) -> anyhow::Result<Json> {
    let g = find_by_name(d, group)?;
    anyhow::ensure!(!g.joined, "you are in {}: leave it instead", g.name);
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let op = cardinal_space::account::create_declined(&g.id, &g.name);
    // A call there that rings stops: a ring in a declined group does not
    // ring (`calls.md#someone-only-offered-the-group`). The person's other devices stop
    // once the decline reaches them. Before it is written, or what looks at
    // every change could find it first, and take it for another device's.
    crate::calls::stop_ringing_in(d, &g.id, true);
    d.write_and_push(&account, vec![op])?;
    d.bump();
    Ok(json!({}))
}

/// `set` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn set_by_name(
    d: &Arc<Daemon>,
    group: &str,
    name: Option<&str>,
    introductions: Option<bool>,
    for_call: Option<bool>,
) -> anyhow::Result<Json> {
    // Only a genesis makes a group one made for a call: refused before
    // anything is written.
    anyhow::ensure!(
        for_call != Some(true),
        "only a new group is made for a call: make one with group-create"
    );
    let g = joined_by_name(d, group)?;
    let me = identity(d)?;
    let ops = {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        anyhow::ensure!(
            may_manage(sp, &me),
            "only an admin of {} can change it",
            g.name
        );
        let c = relationship::conversation(sp)
            .ok_or_else(|| anyhow::anyhow!("that group has no conversation"))?;
        let mut ops = Vec::new();
        if let Some(n) = name.map(str::trim).filter(|n| !n.is_empty()) {
            ops.push(group::rename(c, n));
        }
        if let Some(on) = introductions {
            ops.push(group::set_introductions(c, on));
        }
        // "Keep this group": where it is not one made for a call, nothing
        if for_call == Some(false) && group::for_call(sp) {
            ops.push(group::keep_group(c));
        }
        ops
    };
    if !ops.is_empty() {
        d.write_and_push(&g.id, ops)?;
    }
    d.bump();
    Ok(json!({}))
}

/// `set_member` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn set_member_by_name(
    d: &Arc<Daemon>,
    group: &str,
    who: &str,
    shown: Option<&str>,
    introduce: Option<bool>,
) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    let me = identity(d)?;
    let ops = {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
        anyhow::ensure!(
            may_manage(sp, &me),
            "only an admin of {} can change that",
            g.name
        );
        let them = member_named_by_name(&core.contacts(), sp, who)?;
        let node = group::members(sp)
            .into_iter()
            .find(|m| m.identity == them)
            .and_then(|m| m.node);
        let mut ops = Vec::new();
        match node {
            Some(node) => {
                if let Some(n) = shown {
                    ops.push(group::set_member_name(node, n));
                }
                if let Some(i) = introduce {
                    ops.push(group::set_member_introduce(node, i));
                }
            }
            None => ops.push(group::create_member(
                &them,
                shown.unwrap_or(who),
                introduce.unwrap_or(true),
            )),
        }
        ops
    };
    d.write_and_push(&g.id, ops)?;
    d.bump();
    Ok(json!({}))
}

/// `say` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn say_by_name(
    d: &Arc<Daemon>,
    group: &str,
    text: &str,
    reply_to: Option<&str>,
    attach: &[String],
) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    may_write_in(d, &g)?;
    use_members(d, &g.id);
    let to = match reply_to {
        Some(id) => Some(message_in_by_name(d, &g.id, id)?.id),
        None => None,
    };
    let attachments = contacts::encode_attachments(d, &g.id, attach).await?;
    let conversation = {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        sp.and_then(relationship::conversation)
    };
    let conversation = conversation.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let mut ops = vec![relationship::create_with(
        conversation,
        text,
        to,
        &attachments,
    )];
    ops.extend(relationship::shared_files(&attachments, Some(now_ms())));
    d.write_and_push(&g.id, ops)?;
    Ok(json!({}))
}

/// `message_in` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn message_in_by_name(
    d: &Daemon,
    space: &SpaceId,
    id: &str,
) -> anyhow::Result<relationship::Message> {
    let m = any_message_in_by_name(d, space, id)?;
    anyhow::ensure!(!m.taken_down, "the group's owner removed that message");
    Ok(m)
}

/// `any_message_in`, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn any_message_in_by_name(
    d: &Daemon,
    space: &SpaceId,
    id: &str,
) -> anyhow::Result<relationship::Message> {
    let id = hex::decode(api::id_hex(id)).ok();
    let id = id.and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok());
    let id = id.ok_or_else(|| anyhow::anyhow!("that is not a message"))?;
    let core = d.core();
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    // a message posted again has a new id, and the old one names it
    let now = sp.state().now_called(&id).unwrap_or(id);
    let found = relationship::messages(sp).into_iter().find(|m| m.id == now);
    found.ok_or_else(|| anyhow::anyhow!("there is no such message"))
}

/// `save_attachment` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn save_attachment_by_name(
    d: &Arc<Daemon>,
    group: &str,
    id: &str,
    index: usize,
    to: &str,
) -> anyhow::Result<Json> {
    let g = find_by_name(d, group)?;
    let m = message_in_by_name(d, &g.id, id)?;
    let a = m.attachments.get(index);
    let a = a.ok_or_else(|| anyhow::anyhow!("that message has no such attachment"))?;
    let blob = BlobRef::from_record(&a.blob)
        .map_err(|_| anyhow::anyhow!("that attachment cannot be read"))?;
    let members: Vec<[u8; 32]> = {
        let core = d.core();
        let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
        sp.map(|sp| sp.present()).unwrap_or_default()
    };
    let in_touch = d.people_in_touch();
    let mut from: Vec<[u8; 32]> = members
        .into_iter()
        .filter(|w| in_touch.contains(w))
        .collect();
    // The sender first.
    from.sort_by_key(|w| *w != m.author);
    let to = std::path::PathBuf::from(to);
    let mut last = anyhow::anyhow!("nobody who has it is in touch right now");
    for who in from.into_iter().map(Some).chain([None]) {
        let (d, written) = (d.clone(), to.clone());
        let got = tokio::task::spawn_blocking(move || -> anyhow::Result<u64> {
            let fetch = match who {
                Some(w) => crate::fetch::Fetcher::from_contact(&d, Priority::Interactive, w),
                None => crate::fetch::Fetcher::new(&d, Priority::Interactive),
            };
            let mut reader = cardinal_blob::BlobReader::new(&*d.store, &fetch, blob);
            contacts::write_new(&written, |out| contacts::write_out(&mut reader, out))
        })
        .await?;
        match got {
            Ok(size) => return Ok(json!({"path": to, "size": size})),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// `own_message` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn own_message_by_name(
    d: &Daemon,
    space: &SpaceId,
    id: &str,
) -> anyhow::Result<relationship::Message> {
    let m = message_in_by_name(d, space, id)?;
    anyhow::ensure!(
        m.author == identity(d)?,
        "only what you wrote can be changed"
    );
    Ok(m)
}

/// `edit_message` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn edit_message_by_name(
    d: &Arc<Daemon>,
    group: &str,
    id: &str,
    text: &str,
) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    may_write_in(d, &g)?;
    let m = own_message_by_name(d, &g.id, id)?;
    anyhow::ensure!(!text.trim().is_empty(), "a message cannot be empty");
    d.write_and_push(&g.id, vec![relationship::edit_message(m.id, text)])?;
    Ok(json!({}))
}

/// `delete_message` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn delete_message_by_name(
    d: &Arc<Daemon>,
    group: &str,
    id: &str,
    back: bool,
) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    may_write_in(d, &g)?;
    let m = any_message_in_by_name(d, &g.id, id)?;
    let ops = delete_ops(d, &g.id, &m, back)?;
    d.write_and_push(&g.id, ops)?;
    Ok(json!({}))
}

/// `react` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn react_by_name(d: &Arc<Daemon>, group: &str, id: &str, text: &str) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    may_write_in(d, &g)?;
    let m = message_in_by_name(d, &g.id, id)?;
    let text = text.trim();
    anyhow::ensure!(
        text.chars().count() <= 16,
        "that is too long for a reaction"
    );
    let me = identity(d)?;
    let mine: Vec<&relationship::Reaction> =
        m.reactions.iter().filter(|r| r.author == me).collect();
    let mut ops: Vec<SpaceOp> = Vec::new();
    match (mine.last(), text.is_empty()) {
        (Some(_), true) => ops.extend(mine.iter().map(|r| SpaceOp::delete(r.id))),
        (Some(r), false) => {
            ops.extend(mine[..mine.len() - 1].iter().map(|r| SpaceOp::delete(r.id)));
            if r.text != text {
                ops.push(relationship::set_reaction(r.id, text));
            }
        }
        (None, true) => {}
        (None, false) => ops.push(relationship::create_reaction(m.id, text)),
    }
    if !ops.is_empty() {
        d.write_and_push(&g.id, ops)?;
    }
    Ok(json!({}))
}

/// `mark_read` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn mark_read_by_name(d: &Arc<Daemon>, group: &str) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    contacts::mark_read_in_by_name(d, &g.id, &g.name)
}

/// `members` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn members_by_name(d: &Daemon, group: &str) -> anyhow::Result<Json> {
    let g = find_by_name(d, group)?;
    let me = identity(d)?;
    let core = d.core();
    let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let members = group::members(sp);
    let contacts = core.contacts();
    let seen = Seen::of(&core, sp, &me);
    let index = core.name_index();
    let seen_people = core.seen();
    let gave = |who: &[u8; 32]| crate::core::last_self_given(&seen_people, who);
    let out: Vec<Json> = members
        .iter()
        .map(|m| {
            let known = contacts
                .iter()
                .find(|c| c.identity == m.identity && !c.refused);
            let mut v = member_fields_by_name(&me, &contacts, &members, m);
            // what carries what this person writes to them, and theirs back
            // (D89): for someone in it who has joined, not this person
            if seen.others.contains(&m.identity) {
                let (reach, through) = match seen.way_to(&m.identity) {
                    Way::Contact => ("contact", None),
                    Way::Host => ("host", None),
                    Way::Through(t) => ("through", Some(name_of(&me, &contacts, &members, &t))),
                    Way::None => ("none", None),
                };
                v["reach"] = json!(reach);
                v["through"] = json!(through);
                v["reaches_you"] = json!(seen.reaches_me(&m.identity));
            }
            let mut v =
                shown_as_contact_by_name(d, &me, &contacts, &members, known, &m.identity, v);
            if v["suggested"].is_null() && m.identity != me {
                v["suggested"] = json!(gave(&m.identity));
            }
            let name = v["name"].as_str().unwrap_or_default().to_owned();
            let shown = v["shown"].as_str().map(str::to_owned);
            let same = member_same_name(&index, &m.identity, &name, shown.as_deref());
            v["same_name"] = crate::names::warning_by_name(same);
            if m.identity != me {
                let untrust = crate::names::untrust(&core, &m.identity, &name);
                v["untrusted"] = json!(untrust.text);
                v["contested"] = json!(untrust.contested);
                v["frozen"] = json!(untrust.frozen);
            }
            if let Some(c) = known {
                v["public_name"] = json!(c.public_name);
            }
            v
        })
        .collect();
    // and whoever was taken out when it moved, marked: by the name the
    // others saw
    let named = named_in(sp);
    let mut out = out;
    for m in group::taken_out(sp) {
        let name = name_of(&me, &contacts, &named, &m.identity);
        let same = member_same_name(&index, &m.identity, &name, m.name.as_deref());
        let suggested = contacts
            .iter()
            .find(|c| c.identity == m.identity && !c.refused)
            .and_then(|c| c.suggested.clone())
            .or_else(|| (m.identity != me).then(|| gave(&m.identity)).flatten());
        out.push(json!({
            "same_name": crate::names::warning_by_name(same),
            "suggested": suggested,
            "name": name,
            "shown": m.name,
            "id": hex::encode(&m.identity[..8]),
            "you": m.identity == me,
            "contact": contacts.iter().any(|c| c.identity == m.identity && !c.refused),
            "role": "taken out",
            "taken_out": true,
            "introduce": false,
            "left": false,
        }));
    }
    // in the order the typed reply gives (`order_members`)
    out.sort_by_cached_key(|v| {
        let name = v["name"].as_str().unwrap_or_default().to_owned();
        (
            v["taken_out"].as_bool() == Some(true),
            v["you"].as_bool() != Some(true),
            name.to_lowercase(),
            name,
            v["id"].as_str().unwrap_or_default().to_owned(),
        )
    });
    Ok(json!({"group": hex::encode(g.id), "name": g.name, "members": out}))
}

/// `shown_as_contact` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn shown_as_contact_by_name(
    d: &Daemon,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    members: &[Member],
    known: Option<&ContactRecord>,
    who: &[u8; 32],
    v: Json,
) -> Json {
    match known {
        Some(c) => {
            let mut v = {
                let mut v = v;
                if let Some(o) = v.as_object_mut() {
                    o.extend(crate::names::shown_by_name(d, c));
                }
                v
            };
            v["name"] = json!(name_of(me, contacts, members, who));
            v
        }
        None => v,
    }
}

/// `list` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn list_by_name(d: &Daemon) -> Json {
    list_of_by_name(&d.core())
}

/// `list_of` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn list_of_by_name(core: &Core) -> Json {
    let Some(me) = core.identity.as_ref().map(|i| i.id()) else {
        return json!({"groups": [], "offers": []});
    };
    let declined = core.declined();
    let contacts = core.contacts();
    let mut groups: Vec<(Option<u64>, Json)> = Vec::new();
    let mut offered: Vec<Json> = Vec::new();
    for (id, h) in &core.spaces {
        let Some(sp) = h.space.as_ref().filter(|s| s.profile() == group::GROUP) else {
            continue;
        };
        // Another stands in its place, and is listed instead.
        if sp.has_left(&me) || core.is_superseded(id) {
            continue;
        }
        let members = group::members(sp);
        let named = named_in(sp);
        let in_it = members.iter().any(|m| m.identity == me);
        // how many are in it: someone who has left is not
        let how_many = members.iter().filter(|m| !m.left).count();
        let name = group::name(sp);
        if !core.is_joined(id) {
            let back = core.own_offered_back(id);
            if let Some(o) = back.filter(|_| !in_it) {
                // one they started themselves, with a device since lost
                offered.push(json!({
                    "group": hex::encode(id),
                    "name": o.name,
                    "from": name_of(&me, &contacts, &members, &o.from),
                    "members": core.own_fallen_with(id).len() + 1,
                    "reach": telling_json_by_name(core, id, &me),
                    "for_call": group::for_call(sp),
                    "last_call": core.last_call(id),
                    "handed_on": Json::Null,
                    "was": Json::Null,
                }));
                continue;
            }
            if in_it && !declined.contains(id) {
                let from = sp.added_by(&me).unwrap_or(sp.creator());
                let handed = handed_on(core, &me, &contacts, &members, id);
                offered.push(json!({
                    "group": hex::encode(id),
                    "name": name,
                    "from": name_of(&me, &contacts, &members, &from),
                    "members": how_many,
                    "reach": telling_json_by_name(core, id, &me),
                    "for_call": group::for_call(sp),
                    "last_call": core.last_call(id),
                    "handed_on": handed.as_ref().map(|(text, _)| text.clone()),
                    "was": handed.as_ref().map(|(_, was)| hex::encode(was)),
                }));
            }
            continue;
        }
        if !in_it {
            continue;
        }
        let said = relationship::messages(sp);
        let read = core.read_here(id, &said);
        let unread = said
            .iter()
            .zip(read)
            .filter(|(m, read)| m.author != me && !read && !m.taken_down)
            .count();
        let last = said.iter().rfind(|m| !m.taken_down).cloned();
        let when = last.as_ref().and_then(|m| m.time).map(|t| t.min(now_ms()));
        let since = core.group_since(id);
        let (ended, mut lost) = core.succession_news(id);
        // what did not stand is noted in the space it would have succeeded
        if let Some(o) = sp.succeeds() {
            lost.extend(core.succession_news(&o).1);
        }
        // who moved it here, and what that changed, until it is cleared or
        // a week has gone
        let notes = core.spaces.get(id).map(|h| h.notes());
        let at = sp.entry(id).and_then(|g| g.time());
        // aged from when this device first held it, not by the mover's clock
        let seen = notes.and_then(|n| n.first_seen_ms);
        let fresh = seen.is_none_or(|t| now_ms().saturating_sub(t) < MOVED_FOR_MS);
        // what another device of the person's moved, until they say OK
        let to_confirm = to_confirm_json_by_name(core, &me, &contacts, &named, id);
        let confirm: Vec<Json> = to_confirm.iter().map(|c| c["group"].clone()).collect();
        let told = fresh && !notes.is_some_and(|n| n.moved_seen);
        let moved = (sp.succeeds().is_some() && (told || !confirm.is_empty())).then(|| {
            let c = moved_of(core, &me, &contacts, &named, id, sp);
            let mut c = group_change_json(&c);
            c["at"] = json!(at);
            c["seen"] = json!(seen);
            c["device"] = json!(core.moved_by_device(id));
            c
        });
        let fell = fell_here(core, id, sp.succeeds());
        let lost_ids: Vec<String> = lost.iter().map(hex::encode).collect();
        let lost: Vec<Json> = lost
            .iter()
            .map(|l| group_change_json(&did_not_stand(core, &me, &contacts, &named, &fell, l)))
            .collect();
        let not_added = core.not_added(id);
        let asked = core.asked_take_on(id);
        let names = |v: &[[u8; 32]]| -> Option<Vec<String>> {
            (!v.is_empty()).then(|| {
                v.iter()
                    .map(|w| name_of(&me, &contacts, &named, w))
                    .collect()
            })
        };
        let ids = |v: &[[u8; 32]]| -> Option<Vec<String>> {
            (!v.is_empty()).then(|| v.iter().map(|w| hex::encode(&w[..8])).collect())
        };
        let group = json!({
            "not_added": names(&not_added),
            "not_added_ids": ids(&not_added),
            "take_on": core
                .take_on_asked(id)
                .and_then(|_| sp.owner())
                .map(|o| name_of(&me, &contacts, &named, &o)),
            "asked_take_on": names(&asked),
            "asked_take_on_ids": ids(&asked),
            "ended": ended,
            "moved": moved,
            "confirm": confirm,
            "to_confirm": to_confirm,
            "did_not_stand": lost_ids,
            "did_not_stand_changes": lost,
            "held_back": core.held_back(id),
            "not_posted": core.not_sendable(id),
            "was": sp.succeeds().map(hex::encode),
            "group": hex::encode(id),
            "name": name,
            "members": how_many,
            "reach": telling_json_by_name(core, id, &me),
            "admin": may_manage(sp, &me),
            "role": sp.role_of(&me).map(role_name),
            "introductions": group::introductions(sp),
            "for_call": group::for_call(sp),
            "last_call": core.last_call(id),
            "frozen": frozen_shown(core, &me, &contacts, &members, id).map(|all| {
                all.into_iter()
                    .map(|f| json!({
                        "added": f.added,
                        "id": hex::encode(f.id),
                        "name": f.name,
                        "owner": f.owner,
                    }))
                    .collect::<Vec<Json>>()
            }),
            "refused": refused_count(core, id),
            "refused_added": core.spaces.get(id).and_then(|h| h.notes().refused_added),
            "introduce_unasked": may_manage(sp, &me).then(|| core.introduces_unasked(id)),
            "suite": cardinal_identity::suites::space_suite_number(&sp.space_suite()),
            "move_to": (sp.role_of(&me) == Some(group::OWNER))
                .then(|| core.move_to(id))
                .flatten(),
            "moved_by_frozen": core.moved_by_frozen(id).then_some(true),
            "carried_by": carried_by(core, &me, &contacts, &members, id),
            "since": since,
            "unread": unread,
            "last": last.map(|m| json!({
                "mine": m.author == me,
                "from": name_of(&me, &contacts, &named, &m.author),
                "author": (m.author != me).then(|| hex::encode(&m.author[..8])),
                "text": m.text,
                "time": m.time,
            })),
        });
        groups.push((when.max(since), group));
    }
    groups.sort_by_key(|(when, _)| std::cmp::Reverse(*when));
    let groups: Vec<Json> = groups.into_iter().map(|(_, g)| g).collect();
    let rejoin = rejoinable_json_by_name(core, &me);
    json!({"groups": groups, "offers": offered, "rejoin": rejoin})
}

/// `to_confirm_json` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn to_confirm_json_by_name(
    core: &Core,
    me: &[u8; 32],
    contacts: &[ContactRecord],
    named: &[Member],
    id: &SpaceId,
) -> Vec<Json> {
    let all = to_confirm_of(core, me, contacts, named, id);
    all.iter().map(group_change_json).collect()
}

/// `rejoinable_json` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn rejoinable_json_by_name(core: &Core, me: &[u8; 32]) -> Vec<Json> {
    left_groups(core, me)
        .into_iter()
        .map(|g| {
            let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
            let members = sp.map_or(0, |sp| sp.present().len());
            json!({"group": hex::encode(g.id), "name": g.name, "members": members})
        })
        .collect()
}

/// `post_again` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn post_again_by_name(d: &Arc<Daemon>, group: &str) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    let (held, cannot) = {
        let core = d.core();
        (core.held_back(&g.id), core.not_sendable(&g.id))
    };
    anyhow::ensure!(
        held > 0 || cannot == 0,
        "what you wrote cannot be sent again in {}: you may not write there, or it changed \
         something of somebody else's that is not there",
        g.name
    );
    anyhow::ensure!(held > 0, "nothing of yours was left out of {}", g.name);
    let n = crate::following::post_held_back(d, &g.id)?;
    Ok(json!({"posted": n}))
}

/// `leaving` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn leaving_by_name(d: &Daemon, group: &str) -> anyhow::Result<Json> {
    let g = joined_by_name(d, group)?;
    let me = identity(d)?;
    let core = d.core();
    let sp = core.spaces.get(&g.id).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not open yet"))?;
    let l = Leaving::of(&core, &g.id, sp, &me);
    let pairs: Vec<Json> = l
        .relayed_for
        .iter()
        .map(|o| {
            json!({
                "a": o.a.1, "a_id": hex::encode(&o.a.0[..8]),
                "b": o.b.1, "b_id": hex::encode(&o.b.0[..8]),
            })
        })
        .collect();
    let admins: Vec<&String> = l.admins.iter().map(|(_, n)| n).collect();
    Ok(json!({
        "group": hex::encode(g.id),
        "name": g.name,
        "admins": admins,
        "choose_admin": l.choose_admin,
        "relayed_for": pairs,
    }))
}

/// `moved_seen` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn moved_seen_by_name(d: &Daemon, group: &str) -> anyhow::Result<Json> {
    let g = find_by_name(d, group)?;
    d.core().moved_seen(&g.id);
    d.bump();
    Ok(json!({}))
}

/// `confirm_move` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn confirm_move_by_name(
    d: &Arc<Daemon>,
    group: &str,
    moves: &[String],
    to: &[String],
) -> anyhow::Result<Json> {
    let g = find_by_name(d, group)?;
    anyhow::ensure!(
        !moves.is_empty(),
        "say which moves the person saw (moves: the groups to_confirm gives)"
    );
    anyhow::ensure!(
        to.is_empty() || to.len() == moves.len(),
        "to names where each move went, one for each of moves"
    );
    let id_of = |m: &String| -> anyhow::Result<SpaceId> {
        let id: Option<SpaceId> = hex::decode(m).ok().and_then(|b| b.try_into().ok());
        id.ok_or_else(|| anyhow::anyhow!("a move is a group id in hex: {m}"))
    };
    let seen = moves
        .iter()
        .map(id_of)
        .collect::<anyhow::Result<Vec<_>>>()?;
    let written = if to.is_empty() {
        d.core().confirm_moves(&g.id, &seen)?
    } else {
        let to = to.iter().map(id_of).collect::<anyhow::Result<Vec<_>>>()?;
        let pairs: Vec<(SpaceId, SpaceId)> = seen.into_iter().zip(to).collect();
        d.core().confirm_moves_to(&g.id, &pairs)?
    };
    let kept = written.len();
    for (space, bytes) in written {
        d.push(&space, vec![bytes]);
    }
    crate::following::follow(d);
    d.bump();
    Ok(json!({ "kept": kept }))
}
