//! After a loss the person reviews each space (D212,
//! `spaces.md#after-a-loss-the-person-reviews-each-space`): `review` (177)
//! lists the spaces where their work from keys since removed awaits their
//! word, and `review-keep` (178) writes it. Nothing is kept until the person
//! says so for a space: a `keep` cannot be taken back.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use cardinal_identity::EntryId;
use cardinal_space::entry::{derived_id, NodeKind};
use cardinal_space::{relationship, Space, SpaceId, SpaceOpBody};

use crate::api::{self, Ref};
use crate::daemon::Daemon;
use crate::setup::FILES_NAMED;

mod did;
pub(crate) use did::by_itself;

/// `review`: each space held where the person's work from removed keys
/// awaits their review, with the latest of it, those where a move of the
/// group waits first (D334); and, after a recovery by
/// guardians, each space the returned account lists that is not here yet,
/// reviewed when it arrives (`held` false, as it is for one still
/// arriving).
pub fn list(d: &Arc<Daemon>) -> anyhow::Result<api::ReviewReply> {
    let unheld = crate::recovering::recovered_by_guardians(d);
    let core = d.core();
    anyhow::ensure!(core.identity.is_some(), "this device has no identity yet");
    let mut spaces = Vec::new();
    for (id, latest) in core.to_review() {
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        let Some(sp) = sp else { continue };
        // The journal is one line: nobody can judge a list of people seen
        // entry by entry (D258).
        // What arrives after a review of the space is asked about again
        // (D347), so while the space is still arriving it is one to come:
        // she is asked once for all of it (D334: the change of a group may
        // be the last of it)
        let held = !core.spaces[&id].arriving();
        // nor an old account, a list of people and settings (D341).
        let journal = core.is_journal_space(&id)
            || [
                cardinal_space::Profile::JOURNAL,
                cardinal_space::Profile::ACCOUNT,
            ]
            .contains(&sp.profile());
        spaces.push(api::Review {
            space: id,
            name: name_of(&core, &id, Some(sp)),
            group: sp.profile() == cardinal_space::group::GROUP,
            latest: match journal || !held {
                true => Vec::new(),
                false => latest_shown(&core, &id, sp, &latest),
            },
            held,
            who: contact_of(&core, &id),
            // the moves of the group among it, whose members wait (D334)
            changes: Some(crate::groups::changes_awaiting(&core, &id))
                .filter(|c| held && !c.is_empty()),
        });
    }
    if unheld {
        let declined = core.declined();
        let relationships: Vec<SpaceId> = core.contacts().iter().map(|c| c.space).collect();
        let mut journals = core.journals_named();
        // an old journal, named no more since the recovery (D246)
        journals.extend(crate::recovering::old_journals(d));
        let files_missing = core.files_id().is_none();
        let named = |id: &SpaceId| crate::apps::local_name(&core, id);
        for id in core.listed_in_account() {
            let open = core.spaces.get(&id).is_some_and(|h| h.space.is_some());
            if open || declined.contains(&id) {
                continue;
            }
            spaces.push(api::Review {
                space: id,
                name: match journals.contains(&id) {
                    true => "Your journal".into(),
                    // none is held whose kind says so, and it has the name
                    // each account gives its files space
                    false if files_missing && named(&id) == FILES_NAMED => "Your files".into(),
                    false => name_of(&core, &id, None),
                },
                group: !relationships.contains(&id) && !journals.contains(&id),
                latest: Vec::new(),
                held: false,
                who: contact_of(&core, &id),
                changes: None,
            });
        }
    }
    Ok(api::ReviewReply {
        spaces,
        // the page says
        more: false,
        next: None,
    })
}

/// `review-keep`: the person's word on `space`, keeping everything of
/// theirs there that awaits review but each entry of `not_me` ("not me
/// from here") and what descends from it. Each of `not_me` is an entry id,
/// or a message's id as `messages` and `review` give it.
pub fn keep(
    d: &Arc<Daemon>,
    space: Ref<'_>,
    not_me: &[bytes::Bytes],
) -> anyhow::Result<api::ReviewKeepReply> {
    let id = crate::control::space_held_ref(d, space)?;
    let (written, kept) = {
        let mut core = d.core();
        anyhow::ensure!(
            !core.spaces.get(&id).is_some_and(|h| h.arriving()),
            "that is still arriving here: try again in a moment"
        );
        let entries = {
            let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
            let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here yet"))?;
            not_me
                .iter()
                .map(|b| entry_named(sp, b))
                .collect::<anyhow::Result<Vec<EntryId>>>()?
        };
        core.review_keep(&id, &entries)?
    };
    for (space, bytes) in written {
        d.push(&space, vec![bytes]);
    }
    // What the review kept may name spaces not asked for yet, such as a
    // group the person offered in a relationship: asked of the contacts
    // again.
    crate::recovering::reviewed(d);
    // an old journal reviewed is taken in at once (D258)
    crate::journal::take_in_old(d);
    // and an old account, or its files (D341)
    crate::old::tend(d);
    crate::following::follow(d);
    d.bump();
    Ok(api::ReviewKeepReply { kept: kept as u64 })
}

/// The entry `b` names in `sp`: an entry id, or the id of a node a set-aside
/// entry created, as a message's.
fn entry_named(sp: &Space, b: &[u8]) -> anyhow::Result<EntryId> {
    if let Ok(id) = EntryId::try_from(b) {
        return Ok(id);
    }
    let node: [u8; 16] = b
        .try_into()
        .map_err(|_| anyhow::anyhow!("not_me takes entry ids or message ids"))?;
    let dag = sp.dag();
    sp.validity()
        .unwitnessed
        .iter()
        .find(|x| {
            dag.get(x)
                .is_some_and(|e| (0..e.ops().len().max(1)).any(|i| derived_id(x, i) == node))
        })
        .copied()
        .ok_or_else(|| anyhow::anyhow!("no message {} awaits your review here", hex::encode(node)))
}

/// Of a relationship, the start of the contact's identity, as `contacts`
/// gives it; none for any other space.
fn contact_of(core: &crate::core::Core, id: &SpaceId) -> Option<[u8; 8]> {
    core.contacts()
        .into_iter()
        .find(|c| c.space == *id && c.recovery_of.is_none())
        .map(|c| api::short_id(&c.identity))
}

/// What the person called `id`, where the entry of their account that says so
/// awaits review itself, as that of a list made on the lost device does: read
/// for this one line, and shown to nobody else. The last name written there;
/// a contact's where it is a conversation.
fn name_set_aside(core: &crate::core::Core, id: &SpaceId) -> Option<String> {
    use cardinal_space::account::{CONTACT, CONTACT_SPACE, PETNAME, SPACE, SPACE_NAME};
    let mut name = None;
    for (account, h) in &core.spaces {
        let Some(sp) = h.space.as_ref() else { continue };
        if sp.profile() != cardinal_space::Profile::ACCOUNT {
            continue;
        }
        let dag = sp.dag();
        let mut waiting: Vec<EntryId> = core
            .awaiting_review(account)
            .into_values()
            .flatten()
            .collect();
        waiting.sort_by_key(|x| dag.position(x));
        // each node of the space, and the field with its name
        let mut nodes = HashMap::new();
        for x in &waiting {
            let ops = dag.get(x).map_or(&[][..], |e| e.ops());
            for (i, op) in ops.iter().enumerate() {
                let said = match op.body() {
                    SpaceOpBody::Create { kind, fields, .. } => {
                        let (of, named) = match kind {
                            NodeKind::Uint(SPACE) => (1, SPACE_NAME),
                            NodeKind::Uint(CONTACT) => (CONTACT_SPACE, PETNAME),
                            _ => continue,
                        };
                        if fields.get(of).and_then(|v| v.as_bytes()) != Some(&id[..]) {
                            continue;
                        }
                        nodes.insert(derived_id(x, i), named);
                        fields.get(named)
                    }
                    SpaceOpBody::Set {
                        node, key, value, ..
                    } if nodes.get(node) == Some(key) => value.as_ref(),
                    _ => continue,
                };
                let said = said.and_then(|v| v.as_text());
                let said = said.map(|t| did::plain(t, 60));
                name = said.filter(|t| !t.is_empty()).or(name);
            }
        }
    }
    name
}

/// What a space is called for its review.
pub(crate) fn name_of(core: &crate::core::Core, id: &SpaceId, sp: Option<&Space>) -> String {
    if let Some(old) = core.old_name(id) {
        return old.into();
    }
    if core.account_id() == Some(*id) {
        return "Your account".into();
    }
    if core.is_journal_space(id) {
        return "Your journal".into();
    }
    // the account calls it as the window does, by the name of the program
    if core.files_id() == Some(*id) {
        return "Your files".into();
    }
    // one that only an account from before lists has no name here yet
    let title = || sp.and_then(cardinal_space::application::title_at_start);
    let with_somebody = || {
        let is = sp?.profile() == cardinal_space::Profile::RELATIONSHIP;
        is.then(|| "A conversation, from before".to_owned())
    };
    crate::inspect::label_of(core, id, sp)
        .or_else(|| name_set_aside(core, id))
        .or_else(|| title().map(|t| format!("{}, from before", crate::apps::plain_name(&t))))
        .or_else(with_somebody)
        .unwrap_or_else(|| format!("A space ({})", crate::core::short(id)))
}

/// The latest entries of `sp` awaiting review, each as a message. One that
/// wrote none says by name what it did, and what came before it, since that
/// is all a window has to show of it.
pub(crate) fn latest_shown(
    core: &crate::core::Core,
    id: &SpaceId,
    sp: &Space,
    latest: &[EntryId],
) -> Vec<api::Message> {
    let waiting: Vec<EntryId> = core.awaiting_review(id).into_values().flatten().collect();
    let mut lines = did::lines(sp, latest, &waiting).unwrap_or_default();
    let shown = |x: &EntryId| {
        let (mut m, wrote) = shown(sp, x)?;
        if !wrote {
            let line = lines.remove(x);
            m.text = line.unwrap_or_else(|| did::SOMETHING.to_owned());
        }
        Some(m)
    };
    latest.iter().filter_map(shown).collect()
}

/// An entry awaiting review, as a message, and whether it wrote one in words:
/// a file or a copy sent with none is told as what it is.
fn shown(sp: &Space, x: &EntryId) -> Option<(api::Message, bool)> {
    let e = sp.dag().get(x)?;
    let conversation = relationship::conversation(sp);
    let mut text = None;
    let mut id = derived_id(x, 0);
    let mut reply_to = None;
    for (i, o) in e.ops().iter().enumerate() {
        if let SpaceOpBody::Create {
            kind,
            parent,
            fields,
            ..
        } = o.body()
        {
            if *kind == NodeKind::Uint(relationship::MESSAGE) && Some(*parent) == conversation {
                text = fields.get(1).and_then(|v| v.as_text()).map(str::to_owned);
                reply_to = fields
                    .get(3)
                    .and_then(|v| v.as_bytes())
                    .and_then(|b| <[u8; 16]>::try_from(b).ok());
                id = derived_id(x, i);
                break;
            }
        }
    }
    let text = text.filter(|t| !t.trim().is_empty());
    let wrote = text.is_some();
    let shown = api::Message {
        attachments: Vec::new(),
        edited: false,
        from: None,
        id,
        mine: true,
        picture: None,
        reactions: Vec::new(),
        read_by: None,
        reply_to,
        state: None,
        text: text.unwrap_or_default(),
        time: e.time(),
        carried: None,
        unconfirmed: Some(true),
        not_theirs: None,
        taken_down: None,
        author: None,
        copy: None,
    };
    Some((shown, wrote))
}

/// The messages set aside in `sp` that a conversation shows marked, never
/// hidden (`spaces.md#authors`, D212), oldest first after the rest: each
/// with whether its author's review left it out (`not_theirs`), else it
/// is not confirmed yet (`unconfirmed`), as one that came after the review
/// is (D347).
pub fn set_aside(sp: &Space) -> Vec<(relationship::Message, bool)> {
    let mut left_out: HashMap<[u8; 32], HashSet<EntryId>> = HashMap::new();
    relationship::set_aside_messages(sp)
        .into_iter()
        .map(|m| {
            let of = left_out.entry(m.author);
            let not_theirs = of.or_insert_with(|| sp.left_out_by(&m.author));
            let not_theirs = not_theirs.contains(&m.entry);
            (m, not_theirs)
        })
        .collect()
}

/// The index of the set-aside message `before` names, if it names one.
pub fn aside_named(
    aside: &[(relationship::Message, bool)],
    before: Option<Ref<'_>>,
) -> Option<usize> {
    let b = before?;
    let named = |m: &relationship::Message| match b {
        Ref::Id(_) => b.is_id(&m.id),
        Ref::Typed(t) => {
            let t = t.trim();
            let t = t.strip_prefix(crate::api::EXACT).unwrap_or(t);
            !t.is_empty() && hex::encode(m.id).starts_with(t)
        }
    };
    aside.iter().position(|(m, _)| named(m))
}

/// A message as a conversation shows it: one that counts, by its index
/// among those, or one set aside, by its index among those.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shown {
    Counts(usize),
    Aside(usize),
}

/// The messages that count, `counted` as shown in `sp`, from `from` on
/// (those before are another part's), with the set-aside ones of `sp`
/// shown in place, where each was written (`spaces.md#authors`, D230):
/// after the last message that counts whose entry is in its past, never
/// gathered at the end; those at one place in log order, as `aside` gives
/// them. Every device holding the same entries orders them alike.
pub fn in_place(
    sp: &Space,
    counted: &[relationship::Message],
    from: usize,
    aside: &[(relationship::Message, bool)],
) -> Vec<Shown> {
    let dag = sp.dag();
    // the place of each: how many that count come before it
    let at: Vec<usize> = aside
        .iter()
        .map(|(a, _)| {
            let past = dag.past(&[a.entry]);
            counted[from..]
                .iter()
                .rposition(|c| past.contains(&c.entry))
                .map_or(from, |i| from + i + 1)
        })
        .collect();
    let mut out = Vec::with_capacity(counted.len() + aside.len());
    for i in 0..=counted.len() {
        for (j, _) in at.iter().enumerate().filter(|(_, p)| **p == i) {
            out.push(Shown::Aside(j));
        }
        if i < counted.len() {
            out.push(Shown::Counts(i));
        }
    }
    out
}

/// How many of `shown` a page before `before` holds: up to the set-aside
/// message it names, or up to the message that counts `upto` names (all
/// of them where that is every one), so that a page cut among either
/// pages on in the same order.
pub fn shown_before(shown: &[Shown], aside: Option<usize>, upto: usize) -> usize {
    let found = match aside {
        Some(j) => shown.iter().position(|s| *s == Shown::Aside(j)),
        None => shown.iter().position(|s| *s == Shown::Counts(upto)),
    };
    found.unwrap_or(shown.len())
}

/// A set-aside message as a conversation shows it, marked.
pub fn marked(m: &mut api::Message, not_theirs: bool) {
    m.state = None;
    m.read_by = None;
    if not_theirs {
        m.not_theirs = Some(true);
    } else {
        m.unconfirmed = Some(true);
    }
}

/// A set-aside message as the way by name gives it ([`marked`]).
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub fn aside_by_name(
    m: &relationship::Message,
    mine: bool,
    from: Option<String>,
    not_theirs: bool,
) -> serde_json::Value {
    let mut v = serde_json::json!({
        "id": hex::encode(m.id),
        "mine": mine,
        "text": m.text,
        "time": m.time,
        "reply_to": m.reply_to.map(hex::encode),
        "attachments": m.attachments.iter().map(|a| serde_json::json!({
            "name": a.name,
            "type": a.media_type,
            "size": cardinal_blob::BlobRef::from_record(&a.blob).map(|b| b.size).ok(),
        })).collect::<Vec<_>>(),
        "edited": false,
        "reactions": [],
    });
    if let Some(from) = from {
        v["from"] = from.into();
    }
    let mark = if not_theirs {
        "not_theirs"
    } else {
        "unconfirmed"
    };
    v[mark] = true.into();
    v
}
