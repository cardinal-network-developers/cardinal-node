//! Introductions (`contact.md#introductions`), and those a group makes
//! (`profiles.md#group`).
//!
//! Carol introduces Ana to Ben with a node in her space with Ben. If Ben says
//! yes, his device puts an invitation for Ana alone in it, and Carol's devices
//! pass it to Ana in her space with Ana, who uses it if she says yes too.
//!
//! In a group the admin is the introducer. A member who would like to meet
//! another asks with a node in their space with an admin, naming the group;
//! the admin's devices make the introduction unasked, unless the group or
//! either member says not to, and pass Ben's invitation back in that node,
//! which Ana's device then uses, since she asked.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use cardinal_contact::Invitation;
use cardinal_space::account::{self, ContactRecord, Met, Regard};
use cardinal_space::group;
use cardinal_space::relationship::{self, Introduction};
use cardinal_space::{SpaceId, SpaceOp};
#[cfg(any(test, debug_assertions, feature = "by-name"))]
use serde_json::{json, Value as Json};

use crate::api::Ref;
use crate::contacts::{self, identity};
use crate::daemon::Daemon;

/// A trusted contact, and someone this person may introduce or be
/// introduced through: not refused, and not set to no introductions, by
/// every record this person has of them (two devices that made one at
/// once made one contact, read the cautious way: `profiles.md#account`).
fn introduces(contacts: &[ContactRecord], c: &ContactRecord) -> bool {
    let all = cardinal_space::account::nodes_of(contacts, &c.identity);
    let all = if all.is_empty() { vec![c] } else { all };
    all.iter().all(|n| n.connects() && n.regard.introductions)
}

/// Whether an introduction `c` makes or asks for, or answers, is heard: `c`
/// introduces ([`introduces`]), and is not an identity this device knows
/// to be contested or frozen, whose introductions are refused silently
/// (D173, `identity.md#contested-identities`).
fn heard(core: &crate::core::Core, contacts: &[ContactRecord], c: &ContactRecord) -> bool {
    introduces(contacts, c) && core.untrusted(&c.identity).is_none()
}

/// An introduction's invitation, if it is what it must be: made by `from`,
/// for `to` alone. Anyone in the space can write one in, so it is checked
/// before it is passed on or used.
fn invitation_from(
    record: Option<&cardinal_encoding::Record>,
    from: &[u8; 32],
    to: &[u8; 32],
) -> Option<cardinal_encoding::Record> {
    let record = record?;
    let inv = Invitation::from_record(record).ok()?;
    // never a recovery's (`guardians.rs`)
    (inv.inviter == *from && inv.for_identity == Some(*to) && inv.recovery_of.is_none())
        .then(|| record.clone())
}

fn met_through(introducer: [u8; 32], group: Option<SpaceId>) -> Met {
    Met {
        how: account::MET_INTRODUCED,
        introducer: Some(introducer),
        group,
        via: None,
    }
}

/// The names an introduction of `c` carries, each with who claims it
/// (D143): this person's own claim, the name `given` as they introduce
/// them or else the public name they saved for them (field 14); and the
/// name `c` gives themselves, as last heard (field 12). Never the
/// petname, which is a claim this person makes to themselves.
fn names_for<'a>(
    c: &'a ContactRecord,
    given: Option<&'a str>,
) -> (Option<&'a str>, Option<&'a str>) {
    let given = given.map(str::trim).filter(|n| !n.is_empty());
    (given.or(c.public_name.as_deref()), c.suggested.as_deref())
}

/// Introduces the contact `who` to the contact `to`, by the name `name`
/// where this person gives one.
pub fn introduce(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    to: Ref<'_>,
    note: Option<&str>,
    name: Option<&str>,
) -> anyhow::Result<crate::api::Done> {
    let me = identity(d)?;
    let x = contacts::listed_ref(d, who)?;
    let b = contacts::listed_ref(d, to)?;
    anyhow::ensure!(x.identity != b.identity, "that is one person");
    let all = d.core().contacts();
    for c in [&x, &b] {
        anyhow::ensure!(
            introduces(&all, c),
            "you do not introduce {}: they are not trusted, or set to no introductions",
            c.petname
        );
    }
    if let Some(n) = name {
        crate::names::travels(n.trim())?;
    }
    let (claim, own) = names_for(&x, name);
    let op = relationship::create_introduction(&me, &x.identity, claim, own, note, None, None);
    d.write_and_push(&b.space, vec![op])?;
    Ok(crate::api::Done {})
}

/// Asks to meet a member of a group, through an admin of it who knows both.
pub fn ask_in_group(
    d: &Arc<Daemon>,
    asked: Ref<'_>,
    person: Ref<'_>,
    note: Option<&str>,
) -> anyhow::Result<crate::api::GroupConnectReply> {
    let me = identity(d)?;
    // An old oddity, kept to the byte (DEVIATIONS.md, Old oddities kept):
    // past the group's members, the two are named as the way by name held
    // them, an id given as bytes NUL first.
    let held = |r: Ref<'_>| match r {
        Ref::Typed(t) => t.to_owned(),
        Ref::Id(id) => format!("{}{}", crate::api::EXACT, id.hex()),
    };
    let (held_group, held_who) = (held(asked), held(person));
    let (space, them, shown, admins) = {
        let core = d.core();
        let groups = core.spaces.iter().filter_map(|(id, h)| {
            let sp = h.space.as_ref()?;
            (sp.profile() == group::GROUP).then_some((id, sp))
        });
        // the group as text, what was typed; as bytes, its id
        let group_name = match asked {
            Ref::Typed(g) => g,
            Ref::Id(_) => "",
        };
        let found: Vec<_> = groups
            .filter(|(id, sp)| match asked {
                Ref::Id(_) => asked.is_id(id.as_slice()),
                Ref::Typed(_) => {
                    group::name(sp) == group_name
                        || (group_name.len() >= 8 && hex::encode(id).starts_with(group_name))
                }
            })
            .collect();
        // named as they came: text as typed, an id in hex
        let (group_name, who) = (asked.to_string(), person.to_string());
        let [(id, sp)] = found.as_slice() else {
            anyhow::bail!("there is no one group {group_name}");
        };
        let members = group::members(sp);
        let them = members
            .iter()
            .find(|m| {
                let meant = match person {
                    Ref::Id(_) => person.is_id(&m.identity),
                    Ref::Typed(_) => m.name.as_deref() == Some(who.as_str()),
                };
                meant && m.identity != me
            })
            .ok_or_else(|| anyhow::anyhow!("nobody in it is called {who}"))?;
        anyhow::ensure!(
            group::introductions(sp),
            "{group_name} does not introduce its members"
        );
        anyhow::ensure!(
            them.introduce,
            "{who} is not introduced through {group_name}"
        );
        let admins: Vec<[u8; 32]> = members
            .iter()
            .filter(|m| m.role >= group::ADMIN && m.identity != me)
            .map(|m| m.identity)
            .collect();
        (
            **id,
            them.identity,
            them.name.clone().unwrap_or_default(),
            admins,
        )
    };
    anyhow::ensure!(
        !d.core().contacts().iter().any(|c| c.identity == them),
        "you know {held_who} already"
    );
    let contacts = d.core().contacts();
    let admin = contacts
        .iter()
        .find(|c| admins.contains(&c.identity) && introduces(&contacts, c))
        .ok_or_else(|| {
            anyhow::anyhow!("no admin of {held_group} that you know can introduce you")
        })?;
    // Asked already, and not answered: asking again changes nothing.
    let asked = {
        let core = d.core();
        let sp = core.spaces.get(&admin.space).and_then(|h| h.space.as_ref());
        sp.is_some_and(|sp| {
            relationship::introductions(sp).iter().any(|i| {
                i.creator == me && i.introduced == them && i.group == Some(space) && !i.declined
            })
        })
    };
    if asked {
        return Ok(crate::api::GroupConnectReply { asked: Some(true) });
    }
    // the name the group's admins give them there: theirs, not this
    // person's (D143)
    let op = relationship::create_introduction(
        &admin.identity,
        &them,
        Some(&shown),
        None,
        note,
        Some(&space),
        None,
    );
    d.write_and_push(&admin.space, vec![op])?;
    Ok(crate::api::GroupConnectReply { asked: None })
}

/// Asks the contact `via` to introduce this person again to `person`, who
/// is their contact already, naming no group (D244, `contact.md#introductions`):
/// after a recovery, to reach a contact they have no other way to reach.
/// An introduction node of theirs in their relationship with `via`,
/// without field 6, whose field 3 is this person's own name for whom they
/// mean. `via`'s software never makes it unasked: `via` decides, and
/// introduces them by hand (`introduce`) or says no.
pub fn ask_again(
    d: &Arc<Daemon>,
    via: Ref<'_>,
    person: Ref<'_>,
    note: Option<&str>,
) -> anyhow::Result<crate::api::GroupConnectReply> {
    let me = identity(d)?;
    let asked_of = contacts::listed_ref(d, via)?;
    let them = contacts::listed_ref(d, person)?;
    anyhow::ensure!(
        asked_of.identity != them.identity,
        "that is one person: ask someone else to introduce you to {}",
        them.petname
    );
    anyhow::ensure!(!them.refused, "you have refused {}", them.petname);
    let all = d.core().contacts();
    anyhow::ensure!(
        introduces(&all, &asked_of),
        "{} does not introduce you: they are not trusted, or set to no introductions",
        asked_of.petname
    );
    // Asked already, and not answered: asking again changes nothing.
    let asked = {
        let core = d.core();
        let sp = core
            .spaces
            .get(&asked_of.space)
            .and_then(|h| h.space.as_ref());
        sp.is_some_and(|sp| {
            relationship::introductions(sp).iter().any(|i| {
                i.creator == me
                    && i.introducer == asked_of.identity
                    && i.introduced == them.identity
                    && i.group.is_none()
                    && i.invitation.is_none()
                    && !i.declined
            })
        })
    };
    if asked {
        return Ok(crate::api::GroupConnectReply { asked: Some(true) });
    }
    let op = relationship::create_introduction(
        &asked_of.identity,
        &them.identity,
        Some(&them.petname),
        None,
        note,
        None,
        None,
    );
    d.write_and_push(&asked_of.space, vec![op])?;
    Ok(crate::api::GroupConnectReply { asked: None })
}

/// Reintroductions this person asked for (D244) whose invitation this
/// device used, or tried lately, by this person and the request's node:
/// a contact's invitation is used once, and tried again only after
/// [`TRY_AGAIN`] where it did not reach them.
static USED_AGAIN: std::sync::Mutex<Vec<UsedAgain>> = std::sync::Mutex::new(Vec::new());

/// This person, the request's node, and when its invitation was last tried
/// (none once it reached them).
type UsedAgain = ([u8; 32], [u8; 16], Option<std::time::Instant>);

/// How long after a reintroduction's invitation did not reach its maker
/// it is tried again.
const TRY_AGAIN: Duration = Duration::from_secs(60);

/// Whether to use the invitation of the reintroduction `node` this person
/// (`me`) asked for now, noting the try ([`USED_AGAIN`]).
fn try_again(me: &[u8; 32], node: &[u8; 16]) -> bool {
    let mut used = USED_AGAIN.lock().unwrap_or_else(|e| e.into_inner());
    match used.iter_mut().find(|(m, n, _)| m == me && n == node) {
        Some((_, _, None)) => false,
        Some((_, _, Some(at))) if at.elapsed() < TRY_AGAIN => false,
        Some((_, _, at)) => {
            *at = Some(std::time::Instant::now());
            true
        }
        None => {
            used.push((*me, *node, Some(std::time::Instant::now())));
            true
        }
    }
}

/// The reintroduction `node`'s invitation reached its maker: never used
/// again.
fn used_again(me: &[u8; 32], node: &[u8; 16]) {
    let mut used = USED_AGAIN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(u) = used.iter_mut().find(|(m, n, _)| m == me && n == node) {
        u.2 = None;
    }
}

/// An introduction this person may answer, where it is, and what it is.
struct Waiting {
    space: SpaceId,
    from: ContactRecord,
    intro: Introduction,
    /// The one introduced is this person's contact already (D257).
    known: bool,
}

/// The introductions waiting for this person to answer: someone would like
/// them to meet someone, or has introduced them to someone who said yes.
fn waiting(d: &Daemon) -> Vec<Waiting> {
    let Ok(me) = identity(d) else {
        return Vec::new();
    };
    let core = d.core();
    let contacts = core.contacts();
    let mut out = Vec::new();
    for c in contacts.iter().filter(|c| heard(&core, &contacts, c)) {
        let Some(sp) = core.spaces.get(&c.space).and_then(|h| h.space.as_ref()) else {
            continue;
        };
        for mut i in relationship::introductions(sp) {
            let theirs = i.introducer == c.identity && i.creator == c.identity;
            let known = contacts.iter().any(|k| k.identity == i.introduced);
            // One this person said yes to holds their own invitation: the
            // other side answers it, not them.
            let answered = i
                .invitation
                .as_ref()
                .is_some_and(|r| Invitation::from_record(r).is_ok_and(|inv| inv.inviter == me));
            // Only theirs, for this person, is anything to connect with.
            i.invitation = invitation_from(i.invitation.as_ref(), &i.introduced, &me);
            // One of a contact already, naming no group, is someone asking
            // to reach this person again (D244): shown, as theirs. Once it
            // carries the other's yes, only while that contact is still to
            // reach after a recovery here (D242): one answered both ways
            // made them a contact, or reached them, and is not shown again.
            let again = known
                && i.group.is_none()
                && (i.invitation.is_none()
                    || crate::recovering::unreached_identity(d, &i.introduced));
            if theirs && !i.declined && (!known || again) && !answered && i.introduced != me {
                let known = contacts.iter().any(|k| k.identity == i.introduced);
                out.push(Waiting {
                    space: c.space,
                    from: c.clone(),
                    intro: i,
                    known,
                });
            }
        }
    }
    out
}

/// The requests waiting for this person: a contact asks them to introduce
/// them to someone (an introduction node the asker wrote, naming this
/// person as its introducer), not yet answered nor declined. This person's
/// devices answer one unasked where it names a member of the group it
/// comes through who may be introduced ([`tend`]); any other waits for the
/// person to introduce them by hand or say no. Listing them shows whom the
/// asker means beside whom the request names.
fn asked(d: &Daemon) -> Vec<Waiting> {
    let Ok(me) = identity(d) else {
        return Vec::new();
    };
    let dismissed = dismissed(d);
    let core = d.core();
    let contacts = core.contacts();
    let mut out = Vec::new();
    for c in contacts.iter().filter(|c| heard(&core, &contacts, c)) {
        let Some(sp) = core.spaces.get(&c.space).and_then(|h| h.space.as_ref()) else {
            continue;
        };
        for i in relationship::introductions(sp) {
            let asks = i.creator == c.identity && i.introducer == me;
            let open = !i.declined && i.invitation.is_none() && !dismissed.contains(&i.node);
            if asks && open && i.introduced != c.identity && i.introduced != me {
                let known = contacts.iter().any(|k| k.identity == i.introduced);
                out.push(Waiting {
                    space: c.space,
                    from: c.clone(),
                    intro: i,
                    known,
                });
            }
        }
    }
    out
}

/// What this person calls `who`, whom a request names: their petname, or
/// else the name they give themselves (not this person's own), or else the
/// name `group` gives them, or the start of their id; whether it is this
/// person's own; and whether they are a contact.
fn own_name_for(d: &Daemon, who: &[u8; 32], group: Option<SpaceId>) -> (String, bool, bool) {
    let core = d.core();
    let known = core
        .contacts()
        .into_iter()
        .find(|c| c.identity == *who && c.recovery_of.is_none());
    if let Some(c) = known {
        return (c.petname, c.own, !c.refused);
    }
    let names = core.names_of(who);
    let theirs = names.past_self_given.last().map(|s| s.name.clone());
    let grouped = || {
        let g = group?;
        let (_, n) = names.groups.iter().find(|(x, _)| *x == g)?;
        n.clone()
    };
    let name = theirs
        .or_else(grouped)
        .unwrap_or_else(|| account::short_key(who));
    (name, false, false)
}

/// What this person calls their contact `who`, and whether it is their
/// own petname, as `contacts` gives `name` and `own`: for an introduction
/// of someone who is their contact already (D257).
fn contact_called(d: &Daemon, who: &[u8; 32]) -> Option<(String, bool)> {
    let core = d.core();
    let all = core.contacts();
    let c = all
        .iter()
        .find(|c| c.identity == *who && c.recovery_of.is_none())?;
    Some((c.petname.clone(), c.own))
}

/// The introduction of `asker` this person made in their space with the
/// contact `target`, the one a request names, that `target` has answered
/// neither way: made by hand, by a yes to the request, or by their devices
/// unasked. Its node. One `target` said yes to (its invitation written)
/// is answered, as one they said no to is (D286).
fn made_for(d: &Daemon, asker: &[u8; 32], target: &[u8; 32]) -> Option<[u8; 16]> {
    let me = identity(d).ok()?;
    let core = d.core();
    let all = core.contacts();
    all.iter()
        .filter(|c| c.identity == *target && c.recovery_of.is_none())
        .filter_map(|c| core.spaces.get(&c.space)?.space.as_ref())
        .flat_map(relationship::introductions)
        .find(|i| {
            i.creator == me
                && i.introducer == me
                && i.introduced == *asker
                && !i.declined
                && i.invitation.is_none()
        })
        .map(|i| i.node)
}

/// Whether this person introduced `asker` to the contact `target`, the
/// one a request names, and `target` said no (D286,
/// `profiles.md#group`): the request is answered on this side, and no
/// introduction is made again. The asker is not told.
fn refused_by(d: &Daemon, asker: &[u8; 32], target: &[u8; 32]) -> bool {
    let Ok(me) = identity(d) else {
        return false;
    };
    let core = d.core();
    let all = core.contacts();
    all.iter()
        .filter(|c| c.identity == *target && c.recovery_of.is_none())
        .filter_map(|c| core.spaces.get(&c.space)?.space.as_ref())
        .flat_map(relationship::introductions)
        .any(|i| i.creator == me && i.introducer == me && i.introduced == *asker && i.declined)
}

/// The requests waiting for this person, as a window shows them: each
/// asker's name for whom they mean beside this person's own, with whoever
/// else this device remembers by the asker's name (D141).
fn requests(d: &Daemon) -> Vec<crate::api::IntroductionRequest> {
    asked(d)
        .into_iter()
        .map(|w| {
            let who = w.intro.introduced;
            let (name, own, contact) = own_name_for(d, &who, w.intro.group);
            let asked_for = w.intro.claim.clone().unwrap_or_default();
            // introduced, and the other has not answered yet
            let introduced = made_for(d, &w.from.identity, &who).is_some();
            // introduced, and the other said no: answered here (D286)
            let refused = !introduced && refused_by(d, &w.from.identity, &who);
            crate::api::IntroductionRequest {
                introduced: introduced.then_some(true),
                refused: refused.then_some(true),
                same_name: crate::names::same_name(d, &who, &asked_for),
                from: w.from.petname,
                group: group_name(d, w.intro.group),
                id: w.intro.node,
                asked_for,
                identity: crate::api::short_id(&who),
                name,
                own,
                contact,
                note: w.intro.note,
            }
        })
        .collect()
}

/// The same-name warning of the names an introduction gives whom it
/// introduces, the introducer's and their own as passed on (D141).
fn introduced_same_name(
    index: &crate::core::NameIndex,
    i: &Introduction,
) -> Option<Vec<crate::api::SameName>> {
    let names = [i.claim.as_deref(), i.self_given.as_deref()];
    let names: Vec<&str> = names.into_iter().flatten().collect();
    crate::names::warning_for(index, &i.introduced, &names)
}

fn group_name(d: &Daemon, g: Option<SpaceId>) -> Option<String> {
    let core = d.core();
    let sp = core.spaces.get(&g?)?.space.as_ref()?;
    Some(group::name(sp))
}

/// The introductions waiting for this person, as a window shows them.
pub fn list(d: &Daemon) -> crate::api::IntroductionsReply {
    let index = d.core().name_index();
    let introductions = waiting(d)
        .into_iter()
        .map(|w| {
            // one of this person's contacts introduced again (D257), and
            // what this person calls them
            let called = w
                .known
                .then(|| contact_called(d, &w.intro.introduced))
                .flatten();
            let (contact_name, contact_own) = called.unzip();
            crate::api::Introduction {
                contact_name,
                contact_own,
                same_name: introduced_same_name(&index, &w.intro),
                contact: w.known.then_some(true),
                from: w.from.petname,
                group: group_name(d, w.intro.group),
                id: w.intro.node,
                // `meet`: say whether to meet them; `introduced`: they said
                // yes already, and this connects.
                kind: if w.intro.invitation.is_some() {
                    "introduced"
                } else {
                    "meet"
                }
                .into(),
                name: w.intro.claim.unwrap_or_default(),
                note: w.intro.note,
                self_given: w.intro.self_given,
            }
        })
        .collect();
    let requests = requests(d);
    crate::api::IntroductionsReply {
        requests: (!requests.is_empty()).then_some(requests),
        introductions,
        // the page says
        more: false,
        next: None,
    }
}

fn find(d: &Daemon, id: Ref<'_>) -> anyhow::Result<Waiting> {
    // an id whole: as text, in hex as `introductions` gives it; a request
    // too, which only `decline` takes
    let found = waiting(d).into_iter().chain(asked(d)).find(|w| match id {
        Ref::Typed(t) => hex::encode(w.intro.node) == t,
        Ref::Id(given) => given.bytes().is_some_and(|b| *b == w.intro.node),
    });
    found.ok_or_else(|| anyhow::anyhow!("there is no such introduction"))
}

/// Whether `w` is a request: the asker's, naming this person as its
/// introducer.
fn is_request(w: &Waiting) -> bool {
    w.intro.introducer != w.from.identity
}

/// A yes to a request: this person introduces the asker to the one it
/// names, as a group's introductions are made (`interface.md`,
/// `introductions`), and their devices answer the request with the other's
/// yes when it comes (`tend`). Introduced already, and not refused, it
/// writes nothing again. Only a contact of this person's who takes
/// introductions can be introduced: an introduction is carried in this
/// person's space with each (`contact.md#introductions`), and with anyone
/// else there is none, so a request naming a member of the group who is
/// no contact is refused, saying so, and only a no is left.
fn introduce_for(d: &Arc<Daemon>, w: &Waiting) -> anyhow::Result<()> {
    let me = identity(d)?;
    let asker = &w.from;
    let target = w.intro.introduced;
    if made_for(d, &asker.identity, &target).is_some() {
        return Ok(());
    }
    // the other said no: the request is answered, and not offered again
    // (D286)
    if refused_by(d, &asker.identity, &target) {
        let (name, _, _) = own_name_for(d, &target, w.intro.group);
        anyhow::bail!(
            "{name} said no to meeting {}: this request is answered",
            asker.petname
        );
    }
    let all = d.core().contacts();
    let Some(t) = all
        .iter()
        .find(|c| c.identity == target && c.recovery_of.is_none())
    else {
        let (name, _, _) = own_name_for(d, &target, w.intro.group);
        anyhow::bail!(
            "{name} is not your contact, so you cannot introduce {} to them: \
             say no instead, or meet {name} first",
            asker.petname
        );
    };
    anyhow::ensure!(
        introduces(&all, t),
        "you do not introduce {}: they are not trusted, or set to no introductions",
        t.petname
    );
    // as a group's introduction is made: the name the group's admins give
    // the asker there, or this person's public name for them; and the name
    // they give themselves (D143). Never the asker's name for whom they
    // meant.
    let shown = w.intro.group.and_then(|g| {
        let core = d.core();
        let sp = core.spaces.get(&g)?.space.as_ref()?;
        group::members(sp)
            .into_iter()
            .find(|m| m.identity == asker.identity)?
            .name
    });
    let (claim, own) = names_for(asker, shown.as_deref());
    let op = relationship::create_introduction(
        &me,
        &asker.identity,
        claim,
        own,
        w.intro.note.as_deref(),
        w.intro.group.as_ref(),
        None,
    );
    d.write_and_push(&t.space, vec![op])?;
    Ok(())
}

/// Says yes to an introduction: an invitation for the one introduced, or,
/// once they said yes too, using theirs.
pub async fn accept(
    d: &Arc<Daemon>,
    id: Ref<'_>,
) -> anyhow::Result<crate::api::IntroductionAcceptReply> {
    let w = find(d, id)?;
    if is_request(&w) {
        introduce_for(d, &w)?;
        return Ok(crate::api::IntroductionAcceptReply {
            name: None,
            recovery_of: None,
            own: None,
            suggested: None,
            same_name: None,
        });
    }
    let met = met_through(w.from.identity, w.intro.group);
    match &w.intro.invitation {
        None => {
            let me_as = crate::names::my_name(d);
            let invitation = contacts::invite_for(
                d,
                None,
                Some(&me_as),
                Regard::default(),
                Some(w.intro.introduced),
                Some(&met),
            )?;
            let ops = relationship::answer_introduction(w.intro.node, invitation.to_record(), None);
            d.write_and_push(&w.space, ops)?;
            Ok(crate::api::IntroductionAcceptReply {
                name: None,
                recovery_of: None,
                own: None,
                suggested: None,
                same_name: None,
            })
        }
        Some(record) => {
            let r = use_invitation(d, record, met).await?;
            Ok(crate::api::IntroductionAcceptReply {
                name: Some(r.name),
                recovery_of: r.recovery_of,
                own: r.own,
                suggested: r.suggested,
                same_name: r.same_name,
            })
        }
    }
}

/// Uses the invitation an introduction carries. No name of the
/// introduction's becomes the petname: the introducer's is their claim, not
/// this person's (D143). The contact is recorded as any invitation's is
/// without a name given: with no petname, shown by the name the
/// invitation's maker gives themselves, as theirs (D141).
async fn use_invitation(
    d: &Arc<Daemon>,
    record: &cardinal_encoding::Record,
    met: Met,
) -> anyhow::Result<crate::api::AcceptReply> {
    let invitation = Invitation::from_record(record)
        .map_err(|_| anyhow::anyhow!("that invitation cannot be read"))?;
    // A recovery's invitation is never an introduction's (`guardians.rs`).
    anyhow::ensure!(
        invitation.recovery_of.is_none(),
        "that introduction carries a recovery invitation, which is never used for one"
    );
    let r = contacts::accept(
        d,
        &invitation.to_text(),
        None,
        Regard::default(),
        met,
        false,
    )
    .await?;
    Ok(r)
}

/// The journal setting by which the person dismissed a request whose
/// introduction the other refused (D286, D301): `introductions: dismissed
/// <id>` = true, `<id>` the request's node in lower-case hex, so that none
/// of their devices lists it again, and nothing is written the asker sees.
pub const DISMISSED_SETTING: &str = cardinal_space::journal::DISMISSED;

/// The requests this person dismissed, by node ([`DISMISSED_SETTING`]),
/// as the journal holds them: one not of the setting's shape counts as
/// not written (D311).
fn dismissed(d: &Daemon) -> HashSet<[u8; 16]> {
    let settings = d.core().journal_settings(DISMISSED_SETTING);
    cardinal_space::journal::flagged::<16>(settings, DISMISSED_SETTING)
        .into_iter()
        .collect()
}

/// Says no to an introduction. The introducer sees that. A request whose
/// introduction the one it names refused is only dismissed, on this
/// person's devices: the asker is told nothing (D286), so no decline is
/// written in their space ([`DISMISSED_SETTING`]).
pub fn decline(d: &Arc<Daemon>, id: Ref<'_>) -> anyhow::Result<crate::api::Done> {
    let w = find(d, id)?;
    if is_request(&w)
        && made_for(d, &w.from.identity, &w.intro.introduced).is_none()
        && refused_by(d, &w.from.identity, &w.intro.introduced)
    {
        let name = format!("{DISMISSED_SETTING}{}", hex::encode(w.intro.node));
        crate::journal::write(d, |_| {
            vec![cardinal_space::journal::create_setting(&name, true)]
        })?;
        return Ok(crate::api::Done {});
    }
    d.write_and_push(
        &w.space,
        vec![relationship::decline_introduction(w.intro.node)],
    )?;
    Ok(crate::api::Done {})
}

/// What this person's devices do of themselves: pass on the yes of someone
/// they introduced, introduce the members of their groups who ask, and use
/// the invitation that comes back for one this person asked for.
async fn tend(d: &Arc<Daemon>) {
    let Ok(me) = identity(d) else {
        return;
    };
    let contacts = d.core().contacts();
    let mut writes: Vec<(SpaceId, Vec<SpaceOp>)> = Vec::new();
    let mut uses: Vec<(cardinal_encoding::Record, Met)> = Vec::new();
    let mut again: Vec<(cardinal_encoding::Record, [u8; 16], Met)> = Vec::new();
    {
        let core = d.core();
        let intros_of = |c: &ContactRecord| -> Vec<Introduction> {
            let sp = core.spaces.get(&c.space).and_then(|h| h.space.as_ref());
            sp.map(relationship::introductions).unwrap_or_default()
        };
        for b in contacts.iter().filter(|c| heard(&core, &contacts, c)) {
            for n in intros_of(b) {
                // Ben said yes to one this person made: Ana hears of it.
                if n.creator == me && n.introducer == me {
                    // Only an answer: theirs, for the one introduced.
                    let answer = invitation_from(n.invitation.as_ref(), &b.identity, &n.introduced);
                    let (Some(invitation), Some(x)) = (
                        answer,
                        contacts
                            .iter()
                            .find(|c| c.identity == n.introduced && introduces(&contacts, c)),
                    ) else {
                        continue;
                    };
                    let there = intros_of(x);
                    let done = there
                        .iter()
                        .any(|m| m.invitation.as_ref() == Some(&invitation));
                    if done {
                        continue;
                    }
                    let asked = there.iter().find(|m| {
                        m.creator == x.identity
                            && m.introducer == me
                            && m.introduced == b.identity
                            && m.invitation.is_none()
                    });
                    // Ben's names, each with who claims it (D143)
                    let (claim, own) = names_for(b, None);
                    let ops = match asked {
                        Some(m) => relationship::answer_introduction(m.node, invitation, None),
                        None => vec![relationship::create_introduction(
                            &me,
                            &b.identity,
                            claim,
                            own,
                            n.note.as_deref(),
                            n.group.as_ref(),
                            Some(invitation),
                        )],
                    };
                    writes.push((x.space, ops));
                }
                // A member of a group asks this person, its admin, to meet
                // another: done unasked, only where the request names a
                // member of that group who may be introduced, and the
                // person has not said otherwise for the group (D167). Any
                // other is neither answered nor declined: it waits, listed,
                // for the person to decide (`profiles.md#group`,
                // "Introductions").
                if n.creator == b.identity
                    && n.introducer == me
                    && n.invitation.is_none()
                    && !n.declined
                {
                    let Some(g) = n.group else {
                        continue;
                    };
                    let target = contacts
                        .iter()
                        .find(|c| c.identity == n.introduced && introduces(&contacts, c));
                    let allowed = target.is_some() && {
                        let sp = core.spaces.get(&g).and_then(|h| h.space.as_ref());
                        sp.is_some_and(|sp| {
                            let members = group::members(sp);
                            let ok = |who: &[u8; 32]| {
                                members.iter().any(|m| m.identity == *who && m.introduce)
                            };
                            let admin = group::role_of(sp, &me).is_some_and(|r| r >= group::ADMIN);
                            admin
                                && group::introductions(sp)
                                && core.introduces_unasked(&g)
                                && ok(&b.identity)
                                && ok(&n.introduced)
                        })
                    };
                    let Some(t) = target.filter(|_| allowed) else {
                        continue;
                    };
                    let made = intros_of(t).iter().any(|m| {
                        m.creator == me && m.introduced == b.identity && m.group == Some(g)
                    });
                    if !made {
                        // the group's name for them, which its admins
                        // gave, or this person's public name for them; and
                        // the name they give themselves (D143)
                        let shown = core
                            .spaces
                            .get(&g)
                            .and_then(|h| h.space.as_ref())
                            .and_then(|sp| {
                                group::members(sp)
                                    .into_iter()
                                    .find(|m| m.identity == b.identity)
                            })
                            .and_then(|m| m.name);
                        let (claim, own) = names_for(b, shown.as_deref());
                        let op = relationship::create_introduction(
                            &me,
                            &b.identity,
                            claim,
                            own,
                            n.note.as_deref(),
                            Some(&g),
                            None,
                        );
                        writes.push((t.space, vec![op]));
                    }
                }
                // One this person asked for came back with an invitation.
                if n.creator == me && n.introducer == b.identity {
                    let known = contacts.iter().any(|c| c.identity == n.introduced);
                    // Only one from whom this person asked to meet, for them.
                    let theirs = invitation_from(n.invitation.as_ref(), &n.introduced, &me);
                    match (theirs, known) {
                        (Some(invitation), false) => {
                            uses.push((invitation, met_through(b.identity, n.group)));
                        }
                        // a contact already, asked for with no group: their
                        // invitation reaches them again in the same
                        // conversation, once (D244, `contact.md#accepting`)
                        (Some(invitation), true)
                            if n.group.is_none() && try_again(&me, &n.node) =>
                        {
                            again.push((invitation, n.node, met_through(b.identity, None)));
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    for (space, ops) in writes {
        if let Err(e) = d.write_and_push(&space, ops) {
            tracing::debug!("introducing: {e:#}");
        }
    }
    for (invitation, met) in uses {
        if let Err(e) = use_invitation(d, &invitation, met).await {
            tracing::debug!("using an introduction's invitation: {e:#}");
        }
    }
    // how they met stays as it was: the contact is known already, and
    // nothing is made (`contact.md#reaching-a-contact-again`)
    for (invitation, node, met) in again {
        match use_invitation(d, &invitation, met).await {
            Ok(_) => {
                used_again(&me, &node);
                tracing::info!("reached a contact again through an introduction");
            }
            Err(e) => tracing::debug!("using a reintroduction's invitation: {e:#}"),
        }
    }
}

/// Keeps tending introductions whenever something changes.
pub fn start(d: Arc<Daemon>) {
    tokio::spawn(async move {
        let mut changed = d.changed.subscribe();
        loop {
            if changed.changed().await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            tend(&d).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardinal_contact::EndpointAddr;
    use cardinal_link::CarrierKind;
    use cardinal_space::account;
    use cardinal_space::NodeId;

    /// D244 (`contact.md#introductions`): a person asks a contact to
    /// introduce them to someone who is their contact already, naming no
    /// group: a request node in their relationship with the one asked,
    /// without field 6, whose field 3 is their own name for whom they mean.
    /// Asking again changes nothing; one cannot ask someone to introduce
    /// them to themselves, nor ask for someone refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_contact_is_asked_to_introduce_the_person_again() {
        use cardinal_space::account::Regard;
        let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
        let (paths, config) = crate::testing::set_up(dirs[0].path());
        let d = Daemon::start(paths, config).await.unwrap();
        let me = d.core().me().unwrap();
        let mut rels = Vec::new();
        let mut ids = Vec::new();
        for (dir, name) in dirs[1..].iter().zip(["Carol", "Ben", "Dan"]) {
            let (paths, _) = crate::testing::set_up(dir.path());
            let keys = crate::keys::Keys::load_or_create(&paths.device_key()).unwrap();
            let them = crate::core::Core::load(&paths, Arc::new(keys)).unwrap();
            let (who, log) = (
                them.me().unwrap(),
                them.identity.as_ref().unwrap().all_entries(),
            );
            d.core().ingest_other(who, &log).unwrap();
            let (rel, _) = d.core().create_relationship(&who).unwrap();
            let acc = d.core().account_id().unwrap();
            let c = account::create_contact(&who, name, &rel, Regard::default());
            d.write_and_push(&acc, vec![c]).unwrap();
            rels.push(rel);
            ids.push(who);
        }
        let (carol, ben) = (ids[0], ids[1]);
        // asked as a window asks: `group-connect` (81) with `via` (D256)
        let typed = |req: serde_json::Value| {
            let d = d.clone();
            async move {
                let (_, msg) = crate::api::encode_request(&req).unwrap();
                let reply = crate::control::typed::reply(&d, &msg).await.unwrap();
                crate::api::typed::read_reply::<crate::api::GroupConnectArgs>(&reply).unwrap()
            }
        };
        let r = typed(serde_json::json!({
            "cmd": "group-connect", "via": "Carol", "who": "Ben", "note": "lost my phone"
        }))
        .await
        .unwrap();
        assert_eq!(r.asked, None);
        // one of group and via, never both: malformed
        let (_, msg) = crate::api::encode_request(&serde_json::json!({
            "cmd": "group-connect", "via": "Carol", "group": "Kin", "who": "Ben"
        }))
        .unwrap();
        let reply = crate::control::typed::reply(&d, &msg).await.unwrap();
        let r = cardinal_encoding::Record::decode(&reply).unwrap();
        assert_eq!(
            r.get(0).and_then(|v| v.as_uint()),
            Some(crate::api::status::MALFORMED)
        );
        let asked = {
            let core = d.core();
            let sp = core.spaces[&rels[0]].space.as_ref().unwrap();
            relationship::introductions(sp)
        };
        assert_eq!(asked.len(), 1);
        let i = &asked[0];
        assert_eq!(
            (i.creator, i.introducer, i.introduced, i.group),
            (me, carol, ben, None)
        );
        assert_eq!(i.claim.as_deref(), Some("Ben"));
        assert_eq!(i.note.as_deref(), Some("lost my phone"));
        assert!(i.invitation.is_none());
        let again =
            typed(serde_json::json!({"cmd": "group-connect", "via": "Carol", "who": "Ben"}))
                .await
                .unwrap();
        assert_eq!(again.asked, Some(true), "asked once");
        assert!(ask_again(&d, Ref::Typed("Ben"), Ref::Typed("Ben"), None).is_err());
        crate::contacts::set(&d, Ref::Typed("Dan"), "refuse").unwrap();
        assert!(ask_again(&d, Ref::Typed("Carol"), Ref::Typed("Dan"), None).is_err());
        let _ = d.stopping.send(true);
    }

    fn record(node: u8, who: u8, introductions: bool, refused: bool) -> ContactRecord {
        ContactRecord {
            node: [node; 16],
            identity: [who; 32],
            petname: format!("p{node}"),
            own: true,
            suggested: None,
            public_name: None,
            picture: None,
            space: [node; 32],
            regard: cardinal_space::account::Regard {
                trusted: true,
                introductions,
            },
            refused,
            category: "People".into(),
            met: None,
            guardian: false,
            recovery_of: None,
        }
    }

    /// The review of 2026-11-22: two records of one contact, made on two
    /// devices at once, are read the cautious way. One that takes no
    /// introductions, or refuses them, decides for both.
    #[test]
    fn two_records_of_one_contact_give_the_cautious_answer() {
        let yes = record(1, 7, true, false);
        let no = record(2, 7, false, false);
        let other = record(3, 8, true, false);
        let all = [yes.clone(), no.clone(), other.clone()];
        assert!(!introduces(&all, &yes) && !introduces(&all, &no));
        assert!(introduces(&all, &other));
        let refused = [yes.clone(), record(4, 7, true, true)];
        assert!(!introduces(&refused, &yes));
        assert!(introduces(std::slice::from_ref(&yes), &yes));
        // and in a group, a refused record means their own name is not shown
        let me = [9; 32];
        assert_eq!(
            crate::groups::name_of(&me, &refused, &[], &[7; 32]),
            "Someone"
        );
        assert_eq!(crate::groups::name_of(&me, &[yes], &[], &[7; 32]), "p1");
    }

    /// Only the person introduced may connect by an introduction, with an
    /// invitation of the other's made for them: one written in by anyone else,
    /// or for anyone else, is nothing.
    /// A recovery invitation is never used for an introduction, by the
    /// person's tending or by their saying yes, and `accept` takes one only
    /// when asked to, and then only as a guardian: nothing is dialled.
    #[tokio::test]
    async fn a_recovery_invitation_is_never_an_introductions() {
        let at = EndpointAddr::new(CarrierKind::Udp, "127.0.0.1:1".parse().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let me = d.core().me().unwrap();
        let (ben, ana) = ([1u8; 32], [2u8; 32]);
        let mut inv = Invitation::new(ben, [9; 32], at);
        inv.for_identity = Some(me);
        inv.recovery_of = Some(ana);
        let r = inv.to_record();
        assert_eq!(invitation_from(Some(&r), &ben, &me), None);
        let e = use_invitation(&d, &r, met_through(ben, None))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("never used"), "{e}");
        let met = Met::default();
        let e = contacts::accept(
            &d,
            &inv.to_text(),
            None,
            Regard::default(),
            met.clone(),
            false,
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("only you"), "{e}");
        // one for whomever the guardian names, taken up without saying whom
        let mut anyone = inv.clone();
        anyone.recovery_of = Some(crate::recovering::ANYONE);
        let e = contacts::accept(
            &d,
            &anyone.to_text(),
            None,
            Regard::default(),
            Met::default(),
            true,
        )
        .await
        .unwrap_err();
        assert!(e.is::<contacts::NeedsFor>(), "{e}");
        // asked, but this person guards nobody
        let e = contacts::accept(&d, &inv.to_text(), None, Regard::default(), met, true)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("not one of their guardians"), "{e}");
    }

    async fn until(what: &str, now: impl Fn() -> bool) {
        for _ in 0..300 {
            if now() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{what} did not happen");
    }

    /// A device of its own, running, whose person calls themselves `name`.
    async fn running(dir: &std::path::Path, name: &str) -> Arc<Daemon> {
        let (paths, config) = crate::testing::set_up(&dir.join(name));
        let d = Daemon::start(paths, config).await.unwrap();
        tokio::spawn(d.clone().run());
        crate::names::me(&d, Some(name)).unwrap();
        d
    }

    /// `d` takes up an invitation of `x`'s, which gives `x` the name
    /// `theirs`, and calls them `petname`. Their identity.
    async fn befriend(d: &Arc<Daemon>, x: &Arc<Daemon>, theirs: &str, petname: &str) -> [u8; 32] {
        let code = contacts::invite(x, None, Some(theirs), Regard::default(), None)
            .unwrap()
            .code;
        let met = Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        contacts::accept(d, &code, Some(petname), Regard::default(), met, false)
            .await
            .unwrap();
        identity(x).unwrap()
    }

    /// The introductions of `who` this person's devices wrote in their space
    /// with `to`, with every field as written.
    fn written(d: &Daemon, to: &[u8; 32], who: &[u8; 32]) -> Vec<(Introduction, String)> {
        let core = d.core();
        let c = core
            .contacts()
            .into_iter()
            .find(|c| c.identity == *to)
            .unwrap();
        let sp = core.spaces.get(&c.space).unwrap().space.as_ref().unwrap();
        relationship::introductions(sp)
            .into_iter()
            .filter(|i| i.introduced == *who)
            .map(|i| {
                let fields = format!("{:?}", sp.state().node(&i.node).unwrap().fields);
                (i, fields)
            })
            .collect()
    }

    /// D143: a petname is a claim its person makes to themselves, and is
    /// never sent. Carol calls Ana "Sis"; her introduction of Ana to Ben
    /// carries the name Ana gives herself (field 8) and none of Carol's,
    /// and, once Ana's own name is not on record, no name at all. Field 3
    /// is Carol's claim: the public name she saved for Ana, or the one she
    /// gives as she introduces her. Ben is shown each with who gave it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_introduction_sends_claims_and_never_a_petname() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        let ben = running(dir.path(), "Ben").await;
        let ana_id = befriend(&carol, &ana, "Ana Lima", "Sis").await;
        let ben_id = befriend(&carol, &ben, "Ben", "Benny").await;
        let ana_ref = Ref::Typed("Sis");
        let ben_ref = Ref::Typed("Benny");

        // the one introduction of Ana's Carol made last
        let mut seen: Vec<NodeId> = Vec::new();
        let mut made = || {
            let w = written(&carol, &ben_id, &ana_id);
            let mut new = w.into_iter().filter(|(i, _)| !seen.contains(&i.node));
            let one = new.next().expect("an introduction made");
            assert!(new.next().is_none());
            seen.push(one.0.node);
            one
        };

        // Ana's own name on record, none of Carol's
        introduce(&carol, ana_ref, ben_ref, None, None).unwrap();
        let (i, fields) = made();
        assert!(!fields.contains("Sis"), "the petname crossed: {fields}");
        assert_eq!(i.claim, None, "{fields}");
        assert_eq!(i.self_given.as_deref(), Some("Ana Lima"), "{fields}");

        // Ana's own name not on record: nothing is said of her name
        let account = carol.core().account_id().unwrap();
        let ops = carol
            .core()
            .contact_ops(&ana_id, &[(account::SUGGESTED, None)]);
        carol.write_and_push(&account, ops).unwrap();
        introduce(&carol, ana_ref, ben_ref, None, None).unwrap();
        let (i, fields) = made();
        assert!(!fields.contains("Sis"), "the petname crossed: {fields}");
        assert_eq!((&i.claim, &i.self_given), (&None, &None), "{fields}");

        // her public name for Ana is her claim; one given now is, instead
        contacts::set_public_name(&carol, ana_ref, "Ana from the choir").unwrap();
        introduce(&carol, ana_ref, ben_ref, None, None).unwrap();
        assert_eq!(made().0.claim.as_deref(), Some("Ana from the choir"));
        introduce(&carol, ana_ref, ben_ref, Some("note"), Some(" Ana L. ")).unwrap();
        let (i, fields) = made();
        assert_eq!(i.claim.as_deref(), Some("Ana L."), "{fields}");
        assert!(!fields.contains("Sis"), "{fields}");
        // and cleared, there is none again
        let cleared = contacts::set_public_name(&carol, ana_ref, "").unwrap();
        assert_eq!(cleared.public_name, None);
        assert!(carol
            .core()
            .contacts()
            .iter()
            .all(|c| c.public_name.is_none()));

        // Ben sees each name with who gave it: Carol's claim as hers, by
        // what he calls Carol, and Ana's own as hers.
        until("Ben has Carol's introductions", || {
            list(&ben).introductions.len() == 4
        })
        .await;
        let shown = list(&ben).introductions;
        assert!(shown.iter().all(|i| i.from == "Carol"), "{shown:?}");
        let pairs: Vec<(String, Option<String>)> = shown
            .iter()
            .map(|i| (i.name.clone(), i.self_given.clone()))
            .collect();
        for want in [
            (String::new(), Some("Ana Lima".to_owned())),
            (String::new(), None),
            ("Ana from the choir".to_owned(), None),
            ("Ana L.".to_owned(), None),
        ] {
            assert!(pairs.contains(&want), "{want:?} in {pairs:?}");
        }
        assert!(!format!("{shown:?}").contains("Sis"), "{shown:?}");
        // Ben's device keeps them apart, each with Carol as its source
        let names = ben.core().names_of(&ana_id);
        assert!(names
            .introduced_as
            .contains(&(identity(&carol).unwrap(), "Ana L.".into())));
        assert_eq!(
            names.passed_on,
            [(identity(&carol).unwrap(), "Ana Lima".to_owned())]
        );
        assert_eq!(names.petname, None);
        let m = ben.core().name_matches(&[0; 32], "ana lima");
        assert!(
            m.iter().any(|m| m.identity == ana_id
                && m.source == crate::core::Source::PassedOn(identity(&carol).unwrap())),
            "{m:?}"
        );

        // Ben says yes to one: Carol passes it on to Ana with Ben's own name,
        // never "Benny".
        let first = shown.iter().find(|i| i.self_given.is_some()).unwrap();
        accept(&ben, Ref::Typed(&hex::encode(first.id)))
            .await
            .unwrap();
        until("Carol passes Ben's yes to Ana", || {
            !written(&carol, &ana_id, &ben_id).is_empty()
        })
        .await;
        let w = written(&carol, &ana_id, &ben_id);
        let (i, fields) = &w[0];
        assert!(!fields.contains("Benny"), "the petname crossed: {fields}");
        assert_eq!(i.self_given.as_deref(), Some("Ben"), "{fields}");
        assert_eq!(i.claim, None, "{fields}");
        // and Ana, saying yes, takes no name of Carol's for Ben's petname
        until("Ana hears Ben said yes", || {
            list(&ana)
                .introductions
                .iter()
                .any(|i| i.kind == "introduced")
        })
        .await;
        let i = list(&ana).introductions.pop().unwrap();
        assert_eq!(
            (i.name.as_str(), i.self_given.as_deref()),
            ("", Some("Ben"))
        );
        let r = accept(&ana, Ref::Typed(&hex::encode(i.id))).await.unwrap();
        // nor any at all: Ben has no petname, and is shown by his own name,
        // as his (`contact.md#accepting`, step 6)
        assert_eq!(
            (r.name.as_deref(), r.own, r.suggested.as_deref()),
            (Some("Ben"), Some(false), Some("Ben"))
        );
        let b = ana
            .core()
            .contacts()
            .into_iter()
            .find(|c| c.identity == ben_id)
            .unwrap();
        assert_eq!((b.petname.as_str(), b.own), ("Ben", false));
        assert_eq!(ana.core().names_of(&ben_id).petname, None);
        assert_eq!(b.met.unwrap().introducer, Some(identity(&carol).unwrap()));
        // and Ben, whose invitation it used, gives Ana none either
        until("Ben lists Ana", || {
            ben.core().contacts().iter().any(|c| c.identity == ana_id)
        })
        .await;
        let a = ben.core().contacts();
        let a = a.iter().find(|c| c.identity == ana_id).unwrap();
        assert_eq!((a.petname.as_str(), a.own), ("Ana", false));

        // `names`, as a window asks it when Ben taps Ana's picture
        // (interface round of 2026-12-09): each name with its source, none
        // merged into another, and Carol's claims as hers
        let names = asked_names(&ben, &hex::encode(&ana_id[..8])).await;
        let carol_id = crate::api::short_id(&identity(&carol).unwrap());
        assert!(names.contact);
        assert_eq!(names.identity, crate::api::short_id(&ana_id));
        assert_eq!(names.petname, None);
        assert_eq!(names.self_given.as_deref(), Some("Ana"));
        assert_eq!(names.name, "Ana");
        let claim = |name: &str| crate::api::Claim {
            by: "Carol".into(),
            by_id: carol_id,
            name: name.into(),
        };
        assert!(names.introduced_as.contains(&claim("Ana L.")), "{names:?}");
        assert!(
            names.introduced_as.contains(&claim("Ana from the choir")),
            "{names:?}"
        );
        assert_eq!(names.passed_on, [claim("Ana Lima")]);
        assert!(names.asked_as.is_empty());
        assert_eq!(
            names.met.as_ref().map(|m| m.by.as_deref()),
            Some(Some("Carol"))
        );
        // the names she gave herself that Ben's device has seen: hers now
        assert!(
            names.past_names.iter().any(|p| p.name == "Ana"),
            "{names:?}"
        );
        assert!(names
            .past_names
            .iter()
            .all(|p| p.name != "Ana Lima" && p.name != "Ana L."));
    }

    /// `names`, as a window asks it: typed, and, where the tests run,
    /// beside the answer by name, which has none.
    async fn asked_names(d: &Arc<Daemon>, who: &str) -> crate::api::NamesReply {
        use crate::api::typed::Ask;
        let msg = crate::api::NamesArgs {
            who: Some(crate::api::typed::Reference::Typed(who.into())),
            ..crate::api::NamesArgs::new()
        }
        .encode()
        .unwrap();
        let bytes = crate::control::typed::reply(d, &msg).await.unwrap();
        crate::api::typed::read_reply::<crate::api::NamesArgs>(&bytes)
            .unwrap()
            .unwrap()
    }

    /// D143 and `profiles.md#group`: adding someone to a group offers the
    /// public name this person saved for them, or else the name they give
    /// themselves, never this person's petname unasked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn adding_to_a_group_never_offers_the_petname() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        let ana_id = befriend(&carol, &ana, "Ana Lima", "Sis").await;
        let sis = || vec![crate::api::typed::Reference::Typed("Sis".into())];
        let member_name = |g: &SpaceId| {
            let core = carol.core();
            let sp = core.spaces.get(g).unwrap().space.as_ref().unwrap();
            group::members(sp)
                .into_iter()
                .find(|m| m.identity == ana_id)
                .and_then(|m| m.name)
        };
        // her own name
        let g = crate::groups::create(&carol, "Choir", &sis(), false)
            .unwrap()
            .group;
        assert_eq!(member_name(&g).as_deref(), Some("Ana Lima"));
        // no name of her own on record: not the petname
        let account = carol.core().account_id().unwrap();
        let ops = carol
            .core()
            .contact_ops(&ana_id, &[(account::SUGGESTED, None)]);
        carol.write_and_push(&account, ops).unwrap();
        let g = crate::groups::create(&carol, "Book club", &sis(), false)
            .unwrap()
            .group;
        let shown = member_name(&g);
        assert_ne!(shown.as_deref(), Some("Sis"));
        assert_eq!(shown, Some(account::short_key(&ana_id)));
        // the public name, saved
        contacts::set_public_name(&carol, Ref::Typed("Sis"), "Ana from the choir").unwrap();
        let g = crate::groups::create(&carol, "Walks", &[], false)
            .unwrap()
            .group;
        crate::groups::add(&carol, Ref::Typed(&hex::encode(g)), &sis(), None).unwrap();
        assert_eq!(member_name(&g).as_deref(), Some("Ana from the choir"));
        // and what she says, asked
        let g = crate::groups::create(&carol, "Family", &[], false)
            .unwrap()
            .group;
        crate::groups::add(&carol, Ref::Typed(&hex::encode(g)), &sis(), Some("Sis")).unwrap();
        assert_eq!(member_name(&g).as_deref(), Some("Sis"));
    }

    /// `introductions`, as a window asks it: typed, and, where the tests
    /// run, checked against the answer by name.
    async fn listed(d: &Arc<Daemon>) -> crate::api::IntroductionsReply {
        use crate::api::typed::Ask;
        let msg = crate::api::IntroductionsArgs::new().encode().unwrap();
        let bytes = crate::control::typed::reply(d, &msg).await.unwrap();
        crate::api::typed::read_reply::<crate::api::IntroductionsArgs>(&bytes)
            .unwrap()
            .unwrap()
    }

    /// D173: introductions someone contested or frozen asks for or makes
    /// are refused silently. Ana asks Carol to meet someone; Carol lists
    /// the request, until her device learns Ana's identity is contested.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_contested_persons_requests_are_not_heard() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let (ana, contest, _) =
            crate::contacts::tests::a_daemon_and_its_contest(&dir.path().join("ana")).await;
        crate::names::me(&ana, Some("Ana")).unwrap();
        let ana_id = befriend(&carol, &ana, "Ana", "Ana").await;
        let carol_id = identity(&carol).unwrap();
        let with_carol = || {
            let contacts = ana.core().contacts();
            let c = contacts.iter().find(|c| c.identity == carol_id);
            c.map(|c| c.space)
        };
        until("Ana lists Carol", || with_carol().is_some()).await;
        let op = relationship::create_introduction(
            &carol_id,
            &[7; 32],
            Some("Jo"),
            None,
            None,
            None,
            None,
        );
        ana.write_and_push(&with_carol().unwrap(), vec![op])
            .unwrap();
        let mut shown = false;
        for _ in 0..300 {
            if listed(&carol).await.requests.is_some_and(|r| !r.is_empty()) {
                shown = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(shown, "Carol lists Ana's request");
        let mut hers = ana.core().identity.as_ref().unwrap().all_entries();
        hers.extend(contest);
        carol.core().ingest_other(ana_id, &hers).unwrap();
        assert!(carol.core().untrusted(&ana_id).is_some());
        let now = listed(&carol).await;
        assert!(
            now.requests.as_ref().is_none_or(|r| r.is_empty()),
            "{now:?}"
        );
    }

    /// `contact.md#introductions`: Ana asks Carol, the admin of a group
    /// they share, to meet Jane, but names her "Mom" in her request (field
    /// 3). Carol is shown Ana's name beside her own for whom it names, "Jane
    /// Smith", and warned that "Mom" is the name she gives someone else.
    /// Carol's device keeps "Mom" as Ana's claim, never Carol's; and the
    /// introduction it makes carries Carol's own claim, never Ana's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_request_shows_whom_the_asker_means_beside_whom_it_names() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        let jane = running(dir.path(), "Jane").await;
        let mom = running(dir.path(), "Mum").await;
        let ana_id = befriend(&carol, &ana, "Ana", "Ana").await;
        let jane_id = befriend(&carol, &jane, "Jane", "Jane Smith").await;
        let mom_id = befriend(&carol, &mom, "Mum", "Mom").await;
        let carol_id = identity(&carol).unwrap();
        let refs = |names: &[&str]| -> Vec<crate::api::typed::Reference> {
            names
                .iter()
                .map(|n| crate::api::typed::Reference::Typed((*n).into()))
                .collect()
        };
        let g = crate::groups::create(&carol, "Family", &refs(&["Ana", "Jane Smith"]), false)
            .unwrap()
            .group;
        let with_carol = || {
            let contacts = ana.core().contacts();
            let c = contacts.iter().find(|c| c.identity == carol_id);
            c.map(|c| c.space)
        };
        until("Ana lists Carol", || with_carol().is_some()).await;
        // Ana's request, naming Jane, whom she calls "Mom"
        let op = relationship::create_introduction(
            &carol_id,
            &jane_id,
            Some("Mom"),
            None,
            Some("hello"),
            Some(&g),
            None,
        );
        ana.write_and_push(&with_carol().unwrap(), vec![op])
            .unwrap();

        // Carol sees it, beside her own name for Jane, and is warned.
        let mut shown = None;
        for _ in 0..300 {
            if let Some(r) = listed(&carol).await.requests {
                shown = Some(r);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let shown = shown.expect("Carol lists Ana's request");
        assert_eq!(shown.len(), 1, "{shown:?}");
        let r = &shown[0];
        assert_eq!(
            (r.from.as_str(), r.asked_for.as_str(), r.name.as_str()),
            ("Ana", "Mom", "Jane Smith")
        );
        assert!(r.own && r.contact, "{r:?}");
        assert_eq!(r.identity, crate::api::short_id(&jane_id));
        assert_eq!(r.group.as_deref(), Some("Family"));
        assert_eq!(r.note.as_deref(), Some("hello"));
        let warned: Vec<([u8; 8], &str, &str)> = r
            .same_name
            .iter()
            .flatten()
            .map(|m| (m.identity, m.name.as_str(), m.source.as_ref()))
            .collect();
        assert_eq!(
            warned,
            [(crate::api::short_id(&mom_id), "Mom", "petname")],
            "{r:?}"
        );
        // not among the introductions Carol answers herself
        assert!(listed(&carol).await.introductions.is_empty());

        // "Mom" is Ana's claim on Carol's device, never Carol's.
        let names = carol.core().names_of(&jane_id);
        assert_eq!(names.asked_as, [(ana_id, "Mom".to_owned())]);
        assert!(names.introduced_as.is_empty(), "{names:?}");
        let m = carol.core().name_matches(&[0; 32], "MOM");
        assert!(
            m.iter()
                .any(|m| m.identity == jane_id && m.source == crate::core::Source::Asker(ana_id)),
            "{m:?}"
        );
        assert!(
            !m.iter()
                .any(|m| matches!(m.source, crate::core::Source::Introducer(_))),
            "{m:?}"
        );

        // Carol's device introduces Ana to Jane with its own claim, never
        // Ana's "Mom"; Jane never sees it.
        until("Carol introduces Ana to Jane", || {
            !written(&carol, &jane_id, &ana_id).is_empty()
        })
        .await;
        for (i, fields) in written(&carol, &jane_id, &ana_id) {
            assert!(!fields.contains("Mom"), "Ana's claim crossed: {fields}");
            assert_eq!(i.claim.as_deref(), Some("Ana"), "{fields}");
        }
        until("Jane hears of it", || !list(&jane).introductions.is_empty()).await;
        let to_jane = list(&jane).introductions;
        assert!(!format!("{to_jane:?}").contains("Mom"), "{to_jane:?}");

        // Jane says yes: Carol answers Ana's request with Jane's invitation
        // and writes no claim of her own for Jane, nor passes Ana's on; the
        // request is no longer waiting.
        accept(&jane, Ref::Typed(&hex::encode(to_jane[0].id)))
            .await
            .unwrap();
        until("Ana meets Jane", || {
            ana.core().contacts().iter().any(|c| c.identity == jane_id)
        })
        .await;
        let in_anas = written(&carol, &ana_id, &jane_id);
        assert!(
            in_anas.iter().all(|(i, _)| i.creator == ana_id),
            "{in_anas:?}"
        );
        let mut gone = false;
        for _ in 0..300 {
            if listed(&carol).await.requests.is_none() {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(gone, "the request is answered");
        for x in [carol, ana, jane, mom] {
            let _ = x.stopping.send(true);
        }
    }

    /// D167 (`profiles.md#group`, "Introductions"): whether an admin's
    /// software introduces unasked is theirs to say for each group, true
    /// if they have said nothing. Told not to, Carol's device shows Ana's
    /// request instead of answering it; told to again, it answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_admin_told_not_to_introduce_unasked_shows_the_request() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        let jane = running(dir.path(), "Jane").await;
        let ana_id = befriend(&carol, &ana, "Ana", "Ana").await;
        let jane_id = befriend(&carol, &jane, "Jane", "Jane").await;
        let carol_id = identity(&carol).unwrap();
        let refs: Vec<crate::api::typed::Reference> = ["Ana", "Jane"]
            .iter()
            .map(|n| crate::api::typed::Reference::Typed((*n).into()))
            .collect();
        let g = crate::groups::create(&carol, "Family", &refs, false)
            .unwrap()
            .group;
        let gref = hex::encode(g);
        assert!(carol.core().introduces_unasked(&g), "true if absent");
        crate::groups::set_introduce_unasked(&carol, Ref::Typed(&gref), false).unwrap();
        assert!(!carol.core().introduces_unasked(&g));
        let with_carol = || {
            let contacts = ana.core().contacts();
            let c = contacts.iter().find(|c| c.identity == carol_id);
            c.map(|c| c.space)
        };
        until("Ana lists Carol", || with_carol().is_some()).await;
        let ask = relationship::create_introduction(
            &carol_id,
            &jane_id,
            Some("Jane"),
            None,
            None,
            Some(&g),
            None,
        );
        ana.write_and_push(&with_carol().unwrap(), vec![ask])
            .unwrap();
        until("Carol lists the request", || {
            !written(&carol, &ana_id, &jane_id).is_empty()
        })
        .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            written(&carol, &jane_id, &ana_id).is_empty(),
            "introduced unasked"
        );
        let shown = listed(&carol).await.requests.unwrap_or_default();
        assert_eq!(shown.len(), 1, "{shown:?}");
        assert_eq!(shown[0].asked_for, "Jane");
        // told to again, it answers on its own
        crate::groups::set_introduce_unasked(&carol, Ref::Typed(&gref), true).unwrap();
        until("Carol introduces Ana to Jane", || {
            !written(&carol, &jane_id, &ana_id).is_empty()
        })
        .await;
    }

    /// gtk2-9 (node 5): Carol says no to introducing unasked in Family,
    /// leaves it and comes back; her no stands, as a yes to sharing does
    /// after a rejoin (D280), though the leave took the account's node for
    /// it (D75).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_no_to_introducing_unasked_stands_after_a_rejoin() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        let ana_id = befriend(&carol, &ana, "Ana", "Ana").await;
        let refs = vec![crate::api::typed::Reference::Typed("Ana".into())];
        let g = crate::groups::create(&carol, "Family", &refs, false)
            .unwrap()
            .group;
        let gref = hex::encode(g);
        crate::groups::set_introduce_unasked(&carol, Ref::Typed(&gref), false).unwrap();
        assert!(!carol.core().introduces_unasked(&g));
        let ana_ref = crate::api::typed::Reference::Id(ana_id[..8].to_vec());
        crate::groups::leave(&carol, Ref::Typed(&gref), &[ana_ref], true).unwrap();
        crate::groups::rejoin(&carol, &crate::api::typed::Reference::Typed(gref.clone()))
            .await
            .unwrap();
        assert!(!carol.core().introduces_unasked(&g), "the no stands");
        let shown = crate::groups::list(&carol)
            .groups
            .into_iter()
            .find(|x| x.group == g)
            .unwrap();
        assert_eq!(shown.introduce_unasked, Some(false));
        // and a yes after it is a yes, through a second leave and rejoin
        crate::groups::set_introduce_unasked(&carol, Ref::Typed(&gref), true).unwrap();
        let ana_ref = crate::api::typed::Reference::Id(ana_id[..8].to_vec());
        crate::groups::leave(&carol, Ref::Typed(&gref), &[ana_ref], true).unwrap();
        crate::groups::rejoin(&carol, &crate::api::typed::Reference::Typed(gref.clone()))
            .await
            .unwrap();
        assert!(carol.core().introduces_unasked(&g));
        for x in [carol, ana] {
            let _ = x.stopping.send(true);
        }
    }

    /// `profiles.md#group`, "Introductions": a group's introductions stay
    /// automatic, only for a request that names a member of that group who
    /// may be introduced. Ana asks Carol, the group's admin, in one write,
    /// to meet Jane, a member; Zed, Carol's trusted contact but no member;
    /// and Ben, a member not to be introduced. Carol's device introduces
    /// Ana to Jane unasked. The other two it neither answers nor declines:
    /// they wait, listed for Carol to decide, and a no is hers to say.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_request_for_someone_the_group_may_not_introduce_waits_for_the_person() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        let jane = running(dir.path(), "Jane").await;
        let ben = running(dir.path(), "Ben").await;
        let zed = running(dir.path(), "Zed").await;
        let ana_id = befriend(&carol, &ana, "Ana", "Ana").await;
        let jane_id = befriend(&carol, &jane, "Jane", "Jane").await;
        let ben_id = befriend(&carol, &ben, "Ben", "Ben").await;
        let zed_id = befriend(&carol, &zed, "Zed", "Zed").await;
        let carol_id = identity(&carol).unwrap();
        let refs = |names: &[&str]| -> Vec<crate::api::typed::Reference> {
            names
                .iter()
                .map(|n| crate::api::typed::Reference::Typed((*n).into()))
                .collect()
        };
        let g = crate::groups::create(&carol, "Family", &refs(&["Ana", "Jane", "Ben"]), false)
            .unwrap()
            .group;
        let gref = hex::encode(g);
        crate::groups::set_member(
            &carol,
            Ref::Typed(&gref),
            &refs(&["Ben"])[0],
            None,
            Some(false),
        )
        .unwrap();
        let with_carol = || {
            let contacts = ana.core().contacts();
            let c = contacts.iter().find(|c| c.identity == carol_id);
            c.map(|c| c.space)
        };
        until("Ana lists Carol", || with_carol().is_some()).await;
        // Ana's requests, written as any device of hers could
        let ops = [(&jane_id, "Jane"), (&zed_id, "Zed"), (&ben_id, "Ben")]
            .into_iter()
            .map(|(who, name)| {
                relationship::create_introduction(
                    &carol_id,
                    who,
                    Some(name),
                    None,
                    None,
                    Some(&g),
                    None,
                )
            })
            .collect();
        ana.write_and_push(&with_carol().unwrap(), ops).unwrap();
        // the one for Jane is made unasked, in the same pass as the others
        until("Carol introduces Ana to Jane", || {
            !written(&carol, &jane_id, &ana_id).is_empty()
        })
        .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            written(&carol, &zed_id, &ana_id).is_empty(),
            "Zed is no member"
        );
        assert!(
            written(&carol, &ben_id, &ana_id).is_empty(),
            "Ben is not introduced"
        );
        let requests = |d: &Daemon| -> Vec<Introduction> {
            written(d, &ana_id, &zed_id)
                .into_iter()
                .chain(written(d, &ana_id, &ben_id))
                .map(|(i, _)| i)
                .collect()
        };
        let open = requests(&carol);
        assert_eq!(open.len(), 2, "{open:?}");
        assert!(
            open.iter().all(|i| !i.declined && i.invitation.is_none()),
            "answered unasked: {open:?}"
        );
        // listed for Carol, by whom Ana means and whom Carol knows, beside
        // Jane's, which waits for Jane's yes
        let shown = listed(&carol).await.requests.unwrap_or_default();
        let mut pairs: Vec<(&str, &str)> = shown
            .iter()
            .map(|r| (r.asked_for.as_str(), r.name.as_str()))
            .collect();
        pairs.sort();
        assert_eq!(
            pairs,
            [("Ben", "Ben"), ("Jane", "Jane"), ("Zed", "Zed")],
            "{shown:?}"
        );
        // a yes to a request is an introduction made by hand, Carol's to
        // decide, though the group says not to introduce Ben
        let ben_request = shown.iter().find(|r| r.asked_for == "Ben").unwrap();
        accept(&carol, Ref::Typed(&hex::encode(ben_request.id)))
            .await
            .unwrap();
        assert_eq!(written(&carol, &ben_id, &ana_id).len(), 1);
        let zed_request = shown.iter().find(|r| r.asked_for == "Zed").unwrap();
        // and a no is Carol's to say
        decline(&carol, Ref::Typed(&hex::encode(zed_request.id))).unwrap();
        let after = requests(&carol);
        let declined: Vec<[u8; 32]> = after
            .iter()
            .filter(|i| i.declined)
            .map(|i| i.introduced)
            .collect();
        assert_eq!(declined, [zed_id]);
        let shown = listed(&carol).await.requests.unwrap_or_default();
        let mut left: Vec<&str> = shown.iter().map(|r| r.asked_for.as_str()).collect();
        left.sort();
        assert_eq!(left, ["Ben", "Jane"], "{shown:?}");
        for x in [carol, ana, jane, ben, zed] {
            let _ = x.stopping.send(true);
        }
    }

    /// D257 (gtk2-6, node 1): an introduction of someone who is this
    /// person's contact already says what this person calls them, so that
    /// a window says "This is your contact Annie" whole, by their own name,
    /// never the introducer's claim.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_introduction_of_a_contact_says_what_this_person_calls_them() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        let ben = running(dir.path(), "Ben").await;
        befriend(&carol, &ana, "Ana", "Ana").await;
        befriend(&carol, &ben, "Ben", "Ben").await;
        let ana_id = befriend(&ben, &ana, "Ana", "Annie").await;
        let carol_id = identity(&carol).unwrap();
        until("Ben lists Carol", || {
            ben.core().contacts().iter().any(|c| c.identity == carol_id)
        })
        .await;
        introduce(&carol, Ref::Typed("Ana"), Ref::Typed("Ben"), None, None).unwrap();
        until("Ben hears of Ana", || !list(&ben).introductions.is_empty()).await;
        let shown = listed(&ben).await.introductions;
        assert_eq!(shown.len(), 1, "{shown:?}");
        let i = &shown[0];
        assert_eq!((i.kind.as_ref(), i.contact), ("meet", Some(true)), "{i:?}");
        assert_eq!(i.contact_name.as_deref(), Some("Annie"), "{i:?}");
        assert_eq!(i.contact_own, Some(true), "{i:?}");
        assert!(ben.core().contacts().iter().any(|c| c.identity == ana_id));
        for x in [carol, ana, ben] {
            let _ = x.stopping.send(true);
        }
    }

    /// gtk2-6, nodes 2 and 3: a yes to a request (`introduction-accept` of
    /// its id) introduces the asker to whom it names, as the group's
    /// introduction would have been made, and the request says it is
    /// introduced until the other answers; a second yes writes nothing
    /// more. A request naming someone who is not this person's contact
    /// cannot be said yes to, and says why. Jane's yes answers the request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_yes_to_a_request_introduces_them_and_the_request_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        let jane = running(dir.path(), "Jane").await;
        let ana_id = befriend(&carol, &ana, "Ana", "Ana").await;
        let jane_id = befriend(&carol, &jane, "Jane", "Jane").await;
        let carol_id = identity(&carol).unwrap();
        let refs: Vec<crate::api::typed::Reference> = ["Ana", "Jane"]
            .iter()
            .map(|n| crate::api::typed::Reference::Typed((*n).into()))
            .collect();
        let g = crate::groups::create(&carol, "Family", &refs, false)
            .unwrap()
            .group;
        crate::groups::set_introduce_unasked(&carol, Ref::Typed(&hex::encode(g)), false).unwrap();
        let with_carol = || {
            let contacts = ana.core().contacts();
            let c = contacts.iter().find(|c| c.identity == carol_id);
            c.map(|c| c.space)
        };
        until("Ana lists Carol", || with_carol().is_some()).await;
        let stranger = [7u8; 32];
        let ops = [(&jane_id, "Jane"), (&stranger, "Zed")]
            .into_iter()
            .map(|(who, name)| {
                relationship::create_introduction(
                    &carol_id,
                    who,
                    Some(name),
                    None,
                    Some("from choir"),
                    Some(&g),
                    None,
                )
            })
            .collect();
        ana.write_and_push(&with_carol().unwrap(), ops).unwrap();
        let mut shown = Vec::new();
        for _ in 0..300 {
            shown = listed(&carol).await.requests.unwrap_or_default();
            if shown.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(shown.len(), 2, "{shown:?}");
        assert!(shown.iter().all(|r| r.introduced.is_none()), "{shown:?}");
        let id_of = |shown: &[crate::api::IntroductionRequest], name: &str| {
            hex::encode(shown.iter().find(|r| r.asked_for == name).unwrap().id)
        };
        // no contact: no yes, and it says why
        let why = accept(&carol, Ref::Typed(&id_of(&shown, "Zed")))
            .await
            .unwrap_err()
            .to_string();
        assert!(why.contains("is not your contact"), "{why}");
        // a yes, as a window asks it
        use crate::api::typed::Ask;
        let yes = |id: String| {
            let carol = carol.clone();
            async move {
                let msg = crate::api::IntroductionAcceptArgs {
                    id: Some(crate::api::typed::Reference::Typed(id)),
                }
                .encode()
                .unwrap();
                let bytes = crate::control::typed::reply(&carol, &msg).await.unwrap();
                crate::api::typed::read_reply::<crate::api::IntroductionAcceptArgs>(&bytes)
                    .unwrap()
                    .unwrap()
            }
        };
        yes(id_of(&shown, "Jane")).await;
        let made = written(&carol, &jane_id, &ana_id);
        assert_eq!(made.len(), 1, "{made:?}");
        let (i, fields) = &made[0];
        assert_eq!((i.creator, i.introducer), (carol_id, carol_id));
        assert_eq!(i.group, Some(g), "as the group's");
        assert_eq!(i.note.as_deref(), Some("from choir"));
        assert!(!fields.contains("Jane\""), "Ana's claim crossed: {fields}");
        let now = listed(&carol).await.requests.unwrap_or_default();
        let r = now.iter().find(|r| r.asked_for == "Jane").unwrap();
        assert_eq!(r.introduced, Some(true), "{r:?}");
        let r = now.iter().find(|r| r.asked_for == "Zed").unwrap();
        assert_eq!(r.introduced, None, "{r:?}");
        // a second yes writes nothing more
        yes(id_of(&now, "Jane")).await;
        assert_eq!(written(&carol, &jane_id, &ana_id).len(), 1);
        // Jane says yes: Ana meets her, and the request is answered
        until("Jane hears of it", || !list(&jane).introductions.is_empty()).await;
        let to_jane = list(&jane).introductions;
        accept(&jane, Ref::Typed(&hex::encode(to_jane[0].id)))
            .await
            .unwrap();
        until("Ana meets Jane", || {
            ana.core().contacts().iter().any(|c| c.identity == jane_id)
        })
        .await;
        let mut left = Vec::new();
        for _ in 0..300 {
            left = listed(&carol).await.requests.unwrap_or_default();
            if left.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let left: Vec<&str> = left.iter().map(|r| r.asked_for.as_str()).collect();
        assert_eq!(left, ["Zed"]);
        // Ana asks again to be put in touch with Jane (D244): the
        // introduction Jane said yes to is answered, so this one is not
        // said to be introduced (gtk2-7, node 1)
        let again = relationship::create_introduction(
            &carol_id,
            &jane_id,
            Some("Jane"),
            None,
            None,
            None,
            None,
        );
        ana.write_and_push(&with_carol().unwrap(), vec![again])
            .unwrap();
        let mut now = Vec::new();
        for _ in 0..300 {
            now = listed(&carol).await.requests.unwrap_or_default();
            if now.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let r = now.iter().find(|r| r.asked_for == "Jane").unwrap();
        assert_eq!(r.introduced, None, "{r:?}");
        for x in [carol, ana, jane] {
            let _ = x.stopping.send(true);
        }
    }

    /// D290: a group's `move_to` is the suite a move would go to, suite 2,
    /// which replaces suite 1 and for which every member's devices list a
    /// space key, and only for its owner; once moved there is none. D291:
    /// `space-usage` gives each space's kind as `status` does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_group_says_where_a_move_would_go_and_storage_its_kind() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        befriend(&carol, &ana, "Ana", "Ana").await;
        let refs = vec![crate::api::typed::Reference::Typed("Ana".into())];
        let g = crate::groups::create(&carol, "Family", &refs, false)
            .unwrap()
            .group;
        let move_to = |d: &Arc<Daemon>| {
            crate::groups::list(d)
                .groups
                .iter()
                .find(|x| x.group == g || x.name == "Family")
                .map(|x| x.move_to)
        };
        until("Carol's devices know Ana's space keys", || {
            move_to(&carol) == Some(Some(2))
        })
        .await;
        let id = hex::encode(g);
        until("Ana joins", || {
            crate::groups::list(&ana)
                .offers
                .iter()
                .any(|o| o.name == "Family")
        })
        .await;
        crate::groups::join(&ana, Ref::Typed(&id), None)
            .await
            .unwrap();
        until("Ana is in it", || move_to(&ana).is_some()).await;
        assert_eq!(move_to(&ana), Some(None), "not hers to move");
        crate::groups::group_move(&carol, Ref::Typed(&id), 2).unwrap();
        until("moved, nothing further", || move_to(&carol) == Some(None)).await;
        // storage names each space's kind
        let used = crate::cleanup::usage_of(&carol).unwrap();
        let kinds: Vec<&str> = used
            .spaces
            .iter()
            .filter_map(|u| u.kind.as_deref())
            .collect();
        for k in ["account", "files", "journal", "other"] {
            assert!(kinds.contains(&k), "{k} in {kinds:?}");
        }
        for x in [carol, ana] {
            let _ = x.stopping.send(true);
        }
    }

    /// D297: Carol's window sets a node of a kind named by hash in her
    /// conversation with Ana (`basic-set`), author-owned; Ana's device
    /// reads it (`basic-nodes`), Carol's, not hers; Ana may neither change
    /// nor delete it, nor use a kind the base defines; Carol deletes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_basics_node_set_on_one_device_is_read_on_the_contacts() {
        use crate::api::BasicField;
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        let ana_id = befriend(&carol, &ana, "Ana", "Ana").await;
        // Ana's side names the conversation by its id, the same on both
        let rel = carol
            .core()
            .contacts()
            .into_iter()
            .find(|c| c.identity == ana_id)
            .unwrap()
            .space;
        let rel = hex::encode(rel);
        let kind = [7u8; 32];
        let text = |t: &str| cardinal_encoding::Value::from(t).encode().into();
        let field = |t: &str| {
            vec![BasicField {
                key: 1,
                value: text(t),
            }]
        };
        let made = crate::basics::set(
            &carol,
            Ref::Typed("Ana"),
            &kind,
            None,
            None,
            &field("hi"),
            None,
        )
        .unwrap()
        .node;
        let mine = crate::basics::nodes(&carol, Ref::Typed("Ana"), &kind).unwrap();
        assert_eq!(mine.nodes.len(), 1);
        assert!(mine.nodes[0].mine && mine.nodes[0].id == made);
        assert_eq!(mine.nodes[0].fields, field("hi"), "field 15 is not given");
        until("Ana's device reads it", || {
            crate::basics::nodes(&ana, Ref::Typed(&rel), &kind).is_ok_and(|r| r.nodes.len() == 1)
        })
        .await;
        let theirs = crate::basics::nodes(&ana, Ref::Typed(&rel), &kind).unwrap();
        let n = &theirs.nodes[0];
        assert!(!n.mine);
        assert_eq!(n.author, crate::api::short_id(&carol.core().me().unwrap()));
        assert_eq!(n.fields, field("hi"));
        // not hers to change or delete
        let e = crate::basics::set(
            &ana,
            Ref::Typed(&rel),
            &kind,
            Some(made),
            None,
            &field("no"),
            None,
        )
        .unwrap_err();
        assert!(e.to_string().contains("not yours"), "{e}");
        assert!(crate::basics::delete(&ana, Ref::Typed(&rel), made).is_err());
        // a kind the base defines, field 15, or no encoding
        assert!(crate::basics::nodes(&ana, Ref::Typed(&rel), &[1]).is_err());
        let fifteen = vec![BasicField {
            key: 15,
            value: text("x"),
        }];
        assert!(
            crate::basics::set(&ana, Ref::Typed(&rel), &kind, None, None, &fifteen, None).is_err()
        );
        let junk = vec![BasicField {
            key: 2,
            value: vec![0xff, 0xff].into(),
        }];
        assert!(
            crate::basics::set(&ana, Ref::Typed(&rel), &kind, None, None, &junk, None).is_err()
        );
        // Carol changes it, then deletes it
        crate::basics::set(
            &carol,
            Ref::Typed("Ana"),
            &kind,
            Some(made),
            None,
            &field("bye"),
            None,
        )
        .unwrap();
        until("Ana reads the change", || {
            crate::basics::nodes(&ana, Ref::Typed(&rel), &kind)
                .is_ok_and(|r| r.nodes.first().is_some_and(|n| n.fields == field("bye")))
        })
        .await;
        crate::basics::delete(&carol, Ref::Typed("Ana"), made).unwrap();
        until("Ana sees it gone", || {
            crate::basics::nodes(&ana, Ref::Typed(&rel), &kind).is_ok_and(|r| r.nodes.is_empty())
        })
        .await;
        for x in [carol, ana] {
            let _ = x.stopping.send(true);
        }
    }

    /// D311: `basic-nodes` is paged by `after` and `limit`, as `contacts`
    /// is, in the order the nodes were made, which is log order, so that a
    /// window takes the first of a letter's headings as the first given
    /// (`basics/mail.md`; round 1220b): eight nodes made one after another,
    /// whose ids fall in another order, asked three at a time, come in
    /// three pages, each saying whether there is `more` and where the
    /// `next` begins; and all at once without a limit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_basics_nodes_come_in_pages_in_log_order() {
        use crate::api::typed::{read_reply, Ask, Reference};
        use crate::api::{BasicField, BasicNodesArgs};
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        befriend(&carol, &ana, "Ana", "Ana").await;
        let kind = [7u8; 32];
        let mut made = Vec::new();
        for i in 0..8u64 {
            let field = vec![BasicField {
                key: 1,
                value: cardinal_encoding::Value::from(i).encode().into(),
            }];
            let r = crate::basics::set(&carol, Ref::Typed("Ana"), &kind, None, None, &field, None);
            made.push(r.unwrap().node);
        }
        let page = |after: Option<u64>, limit: Option<u64>| {
            let carol = carol.clone();
            async move {
                let msg = BasicNodesArgs {
                    space: Some(Reference::Typed("Ana".into())),
                    kind: Some(kind.to_vec().into()),
                    after,
                    limit,
                }
                .encode()
                .unwrap();
                let bytes = crate::control::typed::reply(&carol, &msg).await.unwrap();
                read_reply::<BasicNodesArgs>(&bytes).unwrap().unwrap()
            }
        };
        let ids =
            |r: &crate::api::BasicNodesReply| r.nodes.iter().map(|n| n.id).collect::<Vec<_>>();
        let first = page(None, Some(3)).await;
        assert_eq!(ids(&first), made[..3]);
        assert!(first.more);
        let second = page(first.next, Some(3)).await;
        assert_eq!(ids(&second), made[3..6]);
        assert!(second.more);
        let last = page(second.next, Some(3)).await;
        assert_eq!(ids(&last), made[6..]);
        assert!(!last.more && last.next.is_none());
        let all = page(None, None).await;
        assert_eq!(ids(&all), made);
        assert!(!all.more);
        for x in [carol, ana] {
            let _ = x.stopping.send(true);
        }
    }

    /// D298: `basic-set` with `text` writes a message and the Basic's node
    /// under it in one entry, as `basics/links.md` needs; the reply names
    /// the message, which Ana's device reads in the conversation, with the
    /// node under it. With `reply_to`, the message replies to another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_basics_node_goes_under_a_message_written_with_it() {
        use crate::api::BasicField;
        use crate::basics::WithMessage;
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        let ana_id = befriend(&carol, &ana, "Ana", "Ana").await;
        let space = carol
            .core()
            .contacts()
            .into_iter()
            .find(|c| c.identity == ana_id)
            .unwrap()
            .space;
        let rel = hex::encode(space);
        let kind = [9u8; 32];
        let fields = vec![BasicField {
            key: 1,
            value: cardinal_encoding::Value::from("https://example.org")
                .encode()
                .into(),
        }];
        let with = |text: &'static str, reply_to| Some(WithMessage { text, reply_to });
        let r = crate::basics::set(
            &carol,
            Ref::Typed("Ana"),
            &kind,
            None,
            None,
            &fields,
            with("look at this", None),
        )
        .unwrap();
        let message = r.message.expect("the message written");
        let entry_of = |d: &Arc<Daemon>, n: &[u8; 16]| {
            let core = d.core();
            let sp = core.spaces.get(&space).unwrap().space.as_ref().unwrap();
            let x = sp.state().node(n).unwrap();
            (x.created_in, x.parent)
        };
        let (m_in, _) = entry_of(&carol, &message);
        let (n_in, under) = entry_of(&carol, &r.node);
        assert_eq!(m_in, n_in, "one entry");
        assert_eq!(under, message, "the node under the message");
        let carol_is = hex::encode(&identity(&carol).unwrap()[..8]);
        until("Ana reads the message and the node", || {
            let said = crate::contacts::messages(&ana, Ref::Typed(&carol_is), None)
                .is_ok_and(|m| m.messages.iter().any(|x| x.id == message));
            let node = crate::basics::nodes(&ana, Ref::Typed(&rel), &kind).is_ok_and(|n| {
                n.nodes
                    .iter()
                    .any(|x| x.id == r.node && x.parent == message)
            });
            said && node
        })
        .await;
        // a reply, with a node of its own
        let again = crate::basics::set(
            &carol,
            Ref::Typed("Ana"),
            &kind,
            None,
            None,
            &fields,
            with("and this", Some(message)),
        )
        .unwrap();
        let replied = crate::contacts::messages(&carol, Ref::Typed("Ana"), None)
            .unwrap()
            .messages
            .into_iter()
            .find(|x| Some(x.id) == again.message)
            .unwrap();
        assert_eq!(replied.reply_to, Some(message));
        // refused: with `node` or `parent`, an empty text, or a reply to
        // no message; nothing is written
        let before = crate::basics::nodes(&carol, Ref::Typed("Ana"), &kind)
            .unwrap()
            .nodes
            .len();
        for (node, parent, w) in [
            (Some(r.node), None, with("x", None)),
            (None, Some(message), with("x", None)),
            (None, None, with("", None)),
            (None, None, with("x", Some([3u8; 16]))),
        ] {
            assert!(
                crate::basics::set(&carol, Ref::Typed("Ana"), &kind, node, parent, &fields, w)
                    .is_err()
            );
        }
        let after = crate::basics::nodes(&carol, Ref::Typed("Ana"), &kind)
            .unwrap()
            .nodes
            .len();
        assert_eq!(before, after);
        for x in [carol, ana] {
            let _ = x.stopping.send(true);
        }
    }

    /// D293 (`spaces.md#following`, "Handed on"), as round 1217f reads it:
    /// Carol asks Ana to take Family on (`group-hand-on`), which Ana's
    /// `groups` lists until she answers; Ana says yes (`group-take-on`),
    /// her device makes the group she owns, and Carol's hands Family on to
    /// it on its own. Then Ana starts it fresh (`group-start-fresh`, D294).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_owner_hands_a_group_on_to_a_member_who_agrees() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        befriend(&carol, &ana, "Ana", "Ana").await;
        let refs = vec![crate::api::typed::Reference::Typed("Ana".into())];
        let g = crate::groups::create(&carol, "Family", &refs, false)
            .unwrap()
            .group;
        let id = hex::encode(g);
        until("Ana is offered it", || {
            crate::groups::list(&ana)
                .offers
                .iter()
                .any(|o| o.name == "Family")
        })
        .await;
        crate::groups::join(&ana, Ref::Typed(&id), None)
            .await
            .unwrap();
        let family = |d: &Arc<Daemon>| {
            crate::groups::list(d)
                .groups
                .into_iter()
                .find(|x| x.name == "Family")
        };
        until("Carol sees Ana in it", || {
            family(&carol).is_some_and(|x| x.members == 2)
        })
        .await;
        // only the owner asks, and asks a member
        assert!(crate::groups::take_on(&ana, Ref::Typed(&id), true).is_err());
        assert!(
            crate::groups::hand_on_ask(&ana, Ref::Typed(&id), Ref::Typed("Carol"), true).is_err()
        );
        crate::groups::hand_on_ask(&carol, Ref::Typed(&id), Ref::Typed("Ana"), true).unwrap();
        let carols = family(&carol).unwrap();
        assert_eq!(carols.asked_take_on, Some(vec!["Ana".to_owned()]));
        until("Ana is asked", || {
            family(&ana).is_some_and(|x| x.take_on.is_some())
        })
        .await;
        // withdrawn, and asked again
        crate::groups::hand_on_ask(&carol, Ref::Typed(&id), Ref::Typed("Ana"), false).unwrap();
        assert_eq!(family(&carol).unwrap().asked_take_on, None);
        until("Ana is asked no more", || {
            family(&ana).is_some_and(|x| x.take_on.is_none())
        })
        .await;
        crate::groups::hand_on_ask(&carol, Ref::Typed(&id), Ref::Typed("Ana"), true).unwrap();
        until("Ana is asked again", || {
            family(&ana).is_some_and(|x| x.take_on.is_some())
        })
        .await;
        crate::groups::take_on(&ana, Ref::Typed(&id), true).unwrap();
        assert!(
            family(&ana).is_some_and(|x| x.take_on.is_none()),
            "answered"
        );
        until("Carol's device hands it on, and Ana owns it", || {
            family(&ana).is_some_and(|x| x.group != g && x.role.as_deref() == Some("owner"))
        })
        .await;
        // Carol, who handed it on, is offered it as everyone is (D311), and
        // joins it as an admin
        let offer = || {
            crate::groups::list(&carol)
                .offers
                .into_iter()
                .find(|o| o.name == "Family" && o.group != g)
        };
        until("Carol is offered it", || offer().is_some()).await;
        let handed = offer().unwrap();
        assert_eq!(handed.was, Some(g));
        crate::groups::join(&carol, Ref::Typed(&hex::encode(handed.group)), None)
            .await
            .unwrap();
        until("Carol is in it as an admin", || {
            family(&carol).is_some_and(|x| x.group != g && x.role.as_deref() == Some("admin"))
        })
        .await;
        // Ana starts it fresh: every member kept
        let now = family(&ana).unwrap().group;
        let fresh = crate::groups::start_fresh(&ana, Ref::Typed(&hex::encode(now)))
            .await
            .unwrap()
            .group;
        assert_ne!(fresh, now);
        until("Carol follows the fresh start", || {
            family(&carol).is_some_and(|x| x.group == fresh && x.role.as_deref() == Some("admin"))
        })
        .await;
        assert!(
            crate::groups::start_fresh(&carol, Ref::Typed(&hex::encode(fresh)))
                .await
                .is_err()
        );
        for x in [carol, ana] {
            let _ = x.stopping.send(true);
        }
    }

    /// Ana asks Carol, through Carol's group, to meet Jane; Carol
    /// introduces her and Jane says no (D286): Carol, Ana and Jane once
    /// Carol lists the request as refused, its id (hex), and Ana's and
    /// Jane's identities.
    async fn a_request_the_other_refused(
        dir: &std::path::Path,
    ) -> (
        Arc<Daemon>,
        Arc<Daemon>,
        Arc<Daemon>,
        String,
        [u8; 32],
        [u8; 32],
    ) {
        let carol = running(dir, "Carol").await;
        let ana = running(dir, "Ana").await;
        let jane = running(dir, "Jane").await;
        let ana_id = befriend(&carol, &ana, "Ana", "Ana").await;
        let jane_id = befriend(&carol, &jane, "Jane", "Jane").await;
        let carol_id = identity(&carol).unwrap();
        let refs: Vec<crate::api::typed::Reference> = ["Ana", "Jane"]
            .iter()
            .map(|n| crate::api::typed::Reference::Typed((*n).into()))
            .collect();
        let g = crate::groups::create(&carol, "Family", &refs, false)
            .unwrap()
            .group;
        crate::groups::set_introduce_unasked(&carol, Ref::Typed(&hex::encode(g)), false).unwrap();
        let with_carol = || {
            let contacts = ana.core().contacts();
            let c = contacts.iter().find(|c| c.identity == carol_id);
            c.map(|c| c.space)
        };
        until("Ana lists Carol", || with_carol().is_some()).await;
        let op = relationship::create_introduction(
            &carol_id,
            &jane_id,
            Some("Jane"),
            None,
            None,
            Some(&g),
            None,
        );
        ana.write_and_push(&with_carol().unwrap(), vec![op])
            .unwrap();
        let mut shown = Vec::new();
        for _ in 0..300 {
            shown = listed(&carol).await.requests.unwrap_or_default();
            if shown.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(shown.len(), 1, "{shown:?}");
        let id = hex::encode(shown[0].id);
        accept(&carol, Ref::Typed(&id)).await.unwrap();
        assert_eq!(written(&carol, &jane_id, &ana_id).len(), 1);
        // Jane says no
        until("Jane hears of it", || !list(&jane).introductions.is_empty()).await;
        let to_jane = list(&jane).introductions;
        decline(&jane, Ref::Typed(&hex::encode(to_jane[0].id))).unwrap();
        let mut now = Vec::new();
        for _ in 0..300 {
            now = listed(&carol).await.requests.unwrap_or_default();
            if now.iter().any(|r| r.refused == Some(true)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(now.len(), 1, "{now:?}");
        assert_eq!(now[0].refused, Some(true), "{now:?}");
        assert_eq!(now[0].introduced, None, "{now:?}");
        assert_eq!(now[0].name, "Jane");
        (carol, ana, jane, id, ana_id, jane_id)
    }

    /// D286 (`profiles.md#group`): Carol introduces Ana, who asked, to
    /// Jane, who says no. The request is answered on Carol's side: listed
    /// as refused, not as introduced, and a yes to it again writes
    /// nothing, saying why. Ana is not told: her request stands undeclined
    /// in her space with Carol, and she meets nobody.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_request_the_other_refused_is_answered_here_and_untold() {
        let dir = tempfile::tempdir().unwrap();
        let (carol, ana, jane, id, ana_id, jane_id) = a_request_the_other_refused(dir.path()).await;
        let carol_id = identity(&carol).unwrap();
        let with_carol = || {
            let contacts = ana.core().contacts();
            let c = contacts.iter().find(|c| c.identity == carol_id);
            c.map(|c| c.space)
        };
        // not offered again: a yes writes nothing, and says why
        let why = accept(&carol, Ref::Typed(&id))
            .await
            .unwrap_err()
            .to_string();
        assert!(why.contains("Jane said no"), "{why}");
        assert_eq!(written(&carol, &jane_id, &ana_id).len(), 1);
        // and Ana is not told: her request is not declined, and she meets
        // nobody
        tokio::time::sleep(Duration::from_secs(1)).await;
        let space = with_carol().unwrap();
        let mine: Vec<Introduction> = {
            let core = ana.core();
            let sp = core.spaces.get(&space).unwrap().space.as_ref().unwrap();
            relationship::introductions(sp)
                .into_iter()
                .filter(|i| i.creator == ana_id)
                .collect()
        };
        assert_eq!(mine.len(), 1, "{mine:?}");
        assert!(!mine[0].declined && mine[0].invitation.is_none());
        assert!(!ana.core().contacts().iter().any(|c| c.identity == jane_id));
        // Carol's no thanks closes it on her side only: no longer listed,
        // and still no decline in Ana's space (gtk2-9, node 2)
        decline(&carol, Ref::Typed(&id)).unwrap();
        assert!(listed(&carol).await.requests.is_none());
        tokio::time::sleep(Duration::from_secs(1)).await;
        let declined = {
            let core = ana.core();
            let sp = core.spaces.get(&space).unwrap().space.as_ref().unwrap();
            relationship::introductions(sp)
                .into_iter()
                .filter(|i| i.creator == ana_id)
                .any(|i| i.declined)
        };
        assert!(!declined, "Ana was told");
        for x in [carol, ana, jane] {
            let _ = x.stopping.send(true);
        }
    }

    /// D301 (`profiles.md#journal-settings`): Carol's no thanks to a
    /// request whose introduction Jane refused is kept in her journal, as
    /// `introductions: dismissed <id>` = true, and nothing of it in her
    /// account; read from there, the request is not listed again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dismissed_request_is_kept_in_the_journal_not_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let (carol, ana, jane, id, _, _) = a_request_the_other_refused(dir.path()).await;
        decline(&carol, Ref::Typed(&id)).unwrap();
        let name = format!("introductions: dismissed {id}");
        assert_eq!(
            crate::testing::journal_settings(&carol, "introductions: "),
            [(name, cardinal_encoding::Value::from(true))]
        );
        assert!(crate::testing::account_settings(&carol, "introductions: ").is_empty());
        assert!(listed(&carol).await.requests.is_none());
        for x in [carol, ana, jane] {
            let _ = x.stopping.send(true);
        }
    }

    /// D141 in introductions: Ben calls Zed "Ana", and Ana calls Zed
    /// "Ben". Carol introduces Ana to Ben: Ben's `introductions` warns that
    /// "Ana" is his name for Zed. Once Ben says yes, Ana's warns that "Ben"
    /// is hers for Zed, and so does `introduction-accept` as it makes Ben
    /// her contact.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_introduction_warns_of_a_name_someone_else_has() {
        let dir = tempfile::tempdir().unwrap();
        let carol = running(dir.path(), "Carol").await;
        let ana = running(dir.path(), "Ana").await;
        let ben = running(dir.path(), "Ben").await;
        let zed = running(dir.path(), "Zed").await;
        let ana_id = befriend(&carol, &ana, "Ana", "Ana").await;
        let ben_id = befriend(&carol, &ben, "Ben", "Ben").await;
        let zed_id = befriend(&ben, &zed, "Zed", "Ana").await;
        befriend(&ana, &zed, "Zed", "Ben").await;
        let short = crate::api::short_id;
        let warned = |same: &Option<Vec<crate::api::SameName>>| -> Vec<([u8; 8], String, String)> {
            same.iter()
                .flatten()
                .map(|m| (m.identity, m.name.clone(), m.source.to_string()))
                .collect()
        };
        until("Ben lists Carol", || {
            ben.core()
                .contacts()
                .iter()
                .any(|c| c.identity == identity(&carol).unwrap())
        })
        .await;
        until("Ana lists Carol", || {
            ana.core()
                .contacts()
                .iter()
                .any(|c| c.identity == identity(&carol).unwrap())
        })
        .await;
        introduce(&carol, Ref::Typed("Ana"), Ref::Typed("Ben"), None, None).unwrap();

        until("Ben hears of Ana", || !list(&ben).introductions.is_empty()).await;
        let shown = listed(&ben).await.introductions;
        assert_eq!(shown.len(), 1, "{shown:?}");
        assert_eq!(shown[0].self_given.as_deref(), Some("Ana"));
        assert_eq!(
            warned(&shown[0].same_name),
            [(short(&zed_id), "Ana".to_owned(), "petname".to_owned())]
        );
        let said = accept(&ben, Ref::Typed(&hex::encode(shown[0].id)))
            .await
            .unwrap();
        assert_eq!(said.same_name, None, "no contact made yet");

        until("Ana hears Ben said yes", || {
            list(&ana)
                .introductions
                .iter()
                .any(|i| i.kind == "introduced")
        })
        .await;
        let shown = listed(&ana).await.introductions;
        let i = shown.iter().find(|i| i.kind == "introduced").unwrap();
        assert_eq!(
            warned(&i.same_name),
            [(short(&zed_id), "Ben".to_owned(), "petname".to_owned())]
        );
        // as a window asks it
        use crate::api::typed::Ask;
        let msg = crate::api::IntroductionAcceptArgs {
            id: Some(crate::api::typed::Reference::Typed(hex::encode(i.id))),
        }
        .encode()
        .unwrap();
        let bytes = crate::control::typed::reply(&ana, &msg).await.unwrap();
        let r = crate::api::typed::read_reply::<crate::api::IntroductionAcceptArgs>(&bytes)
            .unwrap()
            .unwrap();
        assert_eq!((r.name.as_deref(), r.own), (Some("Ben"), Some(false)));
        assert_eq!(
            warned(&r.same_name),
            [(short(&zed_id), "Ben".to_owned(), "petname".to_owned())]
        );
        assert!(ana.core().contacts().iter().any(|c| c.identity == ben_id));
        let _ = ana_id;
        for x in [carol, ana, ben, zed] {
            let _ = x.stopping.send(true);
        }
    }

    #[test]
    fn an_introductions_invitation_is_checked_before_use() {
        let at = EndpointAddr::new(CarrierKind::Udp, "127.0.0.1:7171".parse().unwrap());
        let (ben, ana, eve) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let mut theirs = Invitation::new(ben, [9; 32], at.clone());
        theirs.for_identity = Some(ana);
        let r = theirs.to_record();
        assert_eq!(invitation_from(Some(&r), &ben, &ana), Some(r.clone()));
        assert_eq!(
            invitation_from(Some(&r), &eve, &ana),
            None,
            "not from whom asked"
        );
        assert_eq!(
            invitation_from(Some(&r), &ben, &eve),
            None,
            "not for this one"
        );
        let mut open = Invitation::new(ben, [9; 32], at);
        open.for_identity = None;
        assert_eq!(
            invitation_from(Some(&open.to_record()), &ben, &ana),
            None,
            "for anyone"
        );
        assert_eq!(invitation_from(None, &ben, &ana), None);
    }
}

/// `list` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn list_by_name(d: &Daemon) -> Json {
    let index = d.core().name_index();
    let all: Vec<Json> = waiting(d)
        .into_iter()
        .map(|w| {
            let called = w
                .known
                .then(|| contact_called(d, &w.intro.introduced))
                .flatten();
            json!({
                "same_name": crate::names::warning_by_name(introduced_same_name(&index, &w.intro)),
                "id": hex::encode(w.intro.node),
                "from": w.from.petname,
                "name": w.intro.claim.clone().unwrap_or_default(),
                "note": w.intro.note,
                "self_given": w.intro.self_given,
                "group": group_name(d, w.intro.group),
                // `meet`: say whether to meet them; `introduced`: they said
                // yes already, and this connects.
                "kind": if w.intro.invitation.is_some() { "introduced" } else { "meet" },
                "contact": w.known.then_some(true),
                "contact_name": called.as_ref().map(|c| c.0.clone()),
                "contact_own": called.as_ref().map(|c| c.1),
            })
        })
        .collect();
    let requests: Vec<Json> = requests(d)
        .into_iter()
        .map(|r| {
            json!({
                "from": r.from,
                "group": r.group,
                "id": hex::encode(r.id),
                "asked_for": r.asked_for,
                "identity": hex::encode(r.identity),
                "name": r.name,
                "own": r.own,
                "contact": r.contact,
                "note": r.note,
                "same_name": crate::names::warning_by_name(r.same_name),
                "introduced": r.introduced,
                "refused": r.refused,
            })
        })
        .collect();
    let requests = (!requests.is_empty()).then_some(requests);
    json!({"introductions": all, "requests": requests})
}

/// `introduce` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn introduce_by_name(
    d: &Arc<Daemon>,
    who: &str,
    to: &str,
    note: Option<&str>,
    name: Option<&str>,
) -> anyhow::Result<Json> {
    let me = identity(d)?;
    let x = contacts::listed_by_name(d, who)?;
    let b = contacts::listed_by_name(d, to)?;
    anyhow::ensure!(x.identity != b.identity, "that is one person");
    let all = d.core().contacts();
    for c in [&x, &b] {
        anyhow::ensure!(
            introduces(&all, c),
            "you do not introduce {}: they are not trusted, or set to no introductions",
            c.petname
        );
    }
    let (claim, own) = names_for(&x, name);
    let op = relationship::create_introduction(&me, &x.identity, claim, own, note, None, None);
    d.write_and_push(&b.space, vec![op])?;
    Ok(json!({}))
}

/// `ask_in_group` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn ask_in_group_by_name(
    d: &Arc<Daemon>,
    group_name: &str,
    who: &str,
    note: Option<&str>,
) -> anyhow::Result<Json> {
    let me = identity(d)?;
    let (space, them, shown, admins) = {
        let core = d.core();
        let groups = core.spaces.iter().filter_map(|(id, h)| {
            let sp = h.space.as_ref()?;
            (sp.profile() == group::GROUP).then_some((id, sp))
        });
        // as bytes, the group and the member whose ids they are
        let (asked, person) = (
            crate::api::reference(group_name),
            crate::api::reference(who),
        );
        let found: Vec<_> = groups
            .filter(|(id, sp)| match asked {
                Ref::Id(_) => asked.is_id(id.as_slice()),
                Ref::Typed(_) => {
                    group::name(sp) == group_name
                        || (group_name.len() >= 8 && hex::encode(id).starts_with(group_name))
                }
            })
            .collect();
        let (group_name, who) = (crate::api::shown(group_name), crate::api::shown(who));
        let [(id, sp)] = found.as_slice() else {
            anyhow::bail!("there is no one group {group_name}");
        };
        let members = group::members(sp);
        let them = members
            .iter()
            .find(|m| {
                let meant = match person {
                    Ref::Id(_) => person.is_id(&m.identity),
                    Ref::Typed(_) => m.name.as_deref() == Some(who),
                };
                meant && m.identity != me
            })
            .ok_or_else(|| anyhow::anyhow!("nobody in it is called {who}"))?;
        anyhow::ensure!(
            group::introductions(sp),
            "{group_name} does not introduce its members"
        );
        anyhow::ensure!(
            them.introduce,
            "{who} is not introduced through {group_name}"
        );
        let admins: Vec<[u8; 32]> = members
            .iter()
            .filter(|m| m.role >= group::ADMIN && m.identity != me)
            .map(|m| m.identity)
            .collect();
        (
            **id,
            them.identity,
            them.name.clone().unwrap_or_default(),
            admins,
        )
    };
    anyhow::ensure!(
        !d.core().contacts().iter().any(|c| c.identity == them),
        "you know {who} already"
    );
    let contacts = d.core().contacts();
    let admin = contacts
        .iter()
        .find(|c| admins.contains(&c.identity) && introduces(&contacts, c))
        .ok_or_else(|| {
            anyhow::anyhow!("no admin of {group_name} that you know can introduce you")
        })?;
    // Asked already, and not answered: asking again changes nothing.
    let asked = {
        let core = d.core();
        let sp = core.spaces.get(&admin.space).and_then(|h| h.space.as_ref());
        sp.is_some_and(|sp| {
            relationship::introductions(sp).iter().any(|i| {
                i.creator == me && i.introduced == them && i.group == Some(space) && !i.declined
            })
        })
    };
    if asked {
        return Ok(json!({"asked": true}));
    }
    // the name the group's admins give them there: theirs, not this
    // person's (D143)
    let op = relationship::create_introduction(
        &admin.identity,
        &them,
        Some(&shown),
        None,
        note,
        Some(&space),
        None,
    );
    d.write_and_push(&admin.space, vec![op])?;
    Ok(json!({}))
}

/// `find` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn find_by_name(d: &Daemon, id: &str) -> anyhow::Result<Waiting> {
    let id = crate::api::id_hex(id);
    let found = waiting(d)
        .into_iter()
        .chain(asked(d))
        .find(|w| hex::encode(w.intro.node) == id);
    found.ok_or_else(|| anyhow::anyhow!("there is no such introduction"))
}

/// `accept` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn accept_by_name(d: &Arc<Daemon>, id: &str) -> anyhow::Result<Json> {
    let w = find_by_name(d, id)?;
    if is_request(&w) {
        introduce_for(d, &w)?;
        return Ok(json!({}));
    }
    let met = met_through(w.from.identity, w.intro.group);
    match &w.intro.invitation {
        None => {
            let me_as = crate::names::my_name(d);
            let invitation = contacts::invite_for(
                d,
                None,
                Some(&me_as),
                Regard::default(),
                Some(w.intro.introduced),
                Some(&met),
            )?;
            let ops = relationship::answer_introduction(w.intro.node, invitation.to_record(), None);
            d.write_and_push(&w.space, ops)?;
            Ok(json!({}))
        }
        Some(record) => {
            let r = use_invitation(d, record, met).await?;
            Ok(json!({
                "name": r.name,
                "own": r.own,
                "recovery_of": r.recovery_of.map(hex::encode),
                "suggested": r.suggested,
                "same_name": crate::names::warning_by_name(r.same_name),
            }))
        }
    }
}

/// `decline` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn decline_by_name(d: &Arc<Daemon>, id: &str) -> anyhow::Result<Json> {
    let w = find_by_name(d, id)?;
    d.write_and_push(
        &w.space,
        vec![relationship::decline_introduction(w.intro.node)],
    )?;
    Ok(json!({}))
}
