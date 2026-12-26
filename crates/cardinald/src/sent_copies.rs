//! Copies of a space of an application, or of one thing in it, sent to
//! someone to keep (`basics/copies.md`, D368): made and sent when a
//! program asked and the person said yes (`apps.rs` asks), shown with the
//! message, and kept where the person says. The form is
//! [`cardinal_space::copy`]'s.

use std::io::Write;
use std::sync::Arc;

use cardinal_blob::{BlobReader, BlobWriter};
use cardinal_encoding::{Record, Value};
use cardinal_link::Priority;
use cardinal_space::copy::{self, Content, Making, Sent};
use cardinal_space::entry::{Profile, SpaceOp};
use cardinal_space::files::BlobRef as Reference;
use cardinal_space::{account, application, journal, looks, relationship, NodeId, SpaceId};

use crate::api::{self, Ref};
use crate::apps::{local_name, secret};
use crate::core::{Core, MAX_ENTRY_OPS_BYTES};
use crate::daemon::Daemon;
use crate::fetch::{blob_ref, Fetcher};

/// `copy: kept <id>` = `{1: space id; 2: for one thing, its node there}`,
/// `<id>` the message in lower-case hex: a journal setting, so that every
/// device of the person's shows a copy as kept, and keeps it once.
const KEPT: &str = "copy: kept ";

/// What a copy would hold, as the person is asked about it, and where it
/// may go.
#[derive(Clone, Debug)]
pub struct Asked {
    pub space: SpaceId,
    pub node: Option<NodeId>,
    pub called: String,
    pub holds: Option<String>,
    /// How many files it holds, and their size.
    pub files: u64,
    pub size: u64,
    /// The conversations and groups it may go to, as a proposed message's.
    pub targets: Vec<(SpaceId, String, bool)>,
}

impl Asked {
    /// What it is called: of a whole space, the person's name for it now,
    /// which they may change while they are asked (D370).
    pub fn called_now(&self, core: &Core) -> String {
        let now = self
            .node
            .is_none()
            .then(|| line(&local_name(core, &self.space)));
        now.flatten().unwrap_or_else(|| self.called.clone())
    }

    /// As a window is given it.
    pub fn shown(&self, core: &Core) -> api::CopyAsked {
        api::CopyAsked {
            called: self.called_now(core),
            holds: self.holds.clone(),
            thing: self.node.is_some(),
            files: self.files,
            size: self.size,
        }
    }
}

/// A name for a space as a copy goes by it, one that may be longer or have
/// more lines; none where nothing is left of it.
fn line(name: &str) -> Option<String> {
    let name: String = name.chars().filter(|c| !c.is_control()).collect();
    let name: String = name.chars().take(copy::MOST_WORDS).collect();
    copy::words_ok(&name).then_some(name)
}

/// What the space, or the node, holds now, with its files.
fn taken(
    d: &Daemon,
    space: &SpaceId,
    node: Option<&NodeId>,
) -> Result<(Content, Vec<Reference>), String> {
    let core = d.core();
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or("that space is not open here")?;
    if !core.is_joined(space) {
        return Err("that space is not one of yours any more".into());
    }
    let Profile::Named(root) = sp.profile() else {
        return Err("only a space of an application is copied".into());
    };
    let mut docs = application::documents_in(sp.state()).into_iter();
    let doc = docs.find(|x| x.name == root);
    let doc = doc.ok_or("that space's application document is not here yet")?;
    Content::take(sp, &doc, node)
}

/// What to ask the person of a copy of `space`, or of `node` in it, which
/// the program says is `called` so; or why there can be none.
pub fn asked(
    d: &Daemon,
    space: &SpaceId,
    node: Option<NodeId>,
    called: Option<String>,
    holds: Option<String>,
) -> Result<Asked, String> {
    let (content, _) = taken(d, space, node.as_ref())?;
    let called = called.unwrap_or_else(|| {
        let name = line(&local_name(&d.core(), space));
        name.unwrap_or_else(|| content.document.title.chars().take(60).collect())
    });
    Ok(Asked {
        space: *space,
        node,
        called,
        holds,
        files: content.files.len() as u64,
        size: content.files.iter().sum(),
        targets: crate::apps::targets(d),
    })
}

/// Whose devices to ask for what `space` holds, `first` before the others,
/// and this person's own alone last.
fn sources(d: &Daemon, space: &SpaceId, first: Option<[u8; 32]>) -> Vec<Option<[u8; 32]>> {
    let members = {
        let core = d.core();
        let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
        sp.map(|sp| sp.present()).unwrap_or_default()
    };
    let near = d.people_in_touch();
    let mut from: Vec<_> = members.into_iter().filter(|w| near.contains(w)).collect();
    from.sort_by_key(|w| Some(*w) != first);
    from.into_iter().map(Some).chain([None]).collect()
}

/// Brings all of a blob here, from whoever of `from` has it.
fn bring(d: &Arc<Daemon>, blob: &Reference, from: &[Option<[u8; 32]>]) -> anyhow::Result<()> {
    let mut last = None;
    for who in from {
        let fetch = match who {
            Some(w) => Fetcher::from_contact(d, Priority::Interactive, *w),
            None => Fetcher::new(d, Priority::Interactive),
        };
        match BlobReader::new(&*d.store, &fetch, blob_ref(blob)).fetch_all() {
            Ok(_) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    tracing::debug!("fetching for a copy: {last:?}");
    anyhow::bail!("not all of it is here, and nobody who has the rest is in touch right now")
}

/// Hands `to` the bytes of what is here, from `at`, `len` of them.
fn read_out(
    d: &Arc<Daemon>,
    blob: &Reference,
    at: u64,
    len: u64,
    mut to: impl FnMut(&[u8]) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let none = cardinal_blob::NoFetch;
    let mut reader = BlobReader::new(&*d.store, &none, blob_ref(blob));
    let end = at + len;
    let mut at = at;
    while at < end {
        let piece = reader.read_range(at, (end - at).min(1 << 20) as usize)?;
        anyhow::ensure!(!piece.is_empty(), "part of it is missing");
        to(&piece)?;
        at += piece.len() as u64;
    }
    Ok(())
}

/// The look a space brings, for the copy of it: none that is wrong.
fn brings(d: &Daemon, a: &Asked, content: &Content) -> Option<Vec<u8>> {
    let core = d.core();
    let sp = core.spaces.get(&a.space)?.space.as_ref()?;
    // one of an application that has it among its things goes with those
    let looks::Look::Encoded(look) = looks::look(sp, &content.document)? else {
        return None;
    };
    let ok = crate::apps::look_ok(&content.document, look).is_ok();
    ok.then(|| look.to_vec())
}

/// Makes the copy asked about, of what is there now, and sends it to
/// `to`, a conversation or a group.
pub async fn send(d: &Arc<Daemon>, asked: &Asked, to: &SpaceId) -> anyhow::Result<()> {
    let (dd, a, to) = (d.clone(), asked.clone(), *to);
    tokio::task::spawn_blocking(move || {
        let d = &dd;
        let (content, files) =
            taken(d, &a.space, a.node.as_ref()).map_err(|e| anyhow::anyhow!(e))?;
        let from = sources(d, &a.space, None);
        for f in &files {
            bring(d, f, &from)?;
        }
        let key = secret(d, &to)?;
        let mut w = BlobWriter::new(&key, &*d.store);
        w.write_all(&content.head())?;
        for f in &files {
            read_out(d, f, 0, f.size, |piece| Ok(w.write_all(piece)?))?;
        }
        let (blob, _) = w.finish()?;
        let blob = Reference::from_record(&blob.to_record());
        let called = a.called_now(&d.core());
        let sent = Sent {
            called: called.clone(),
            holds: a.holds.clone(),
            application: content.document.name,
            thing: a.node.is_some(),
            look: a.node.is_none().then(|| brings(d, &a, &content)).flatten(),
            content: blob.ok_or_else(|| anyhow::anyhow!("it could not be stored"))?,
        };
        let text = match &a.holds {
            Some(h) => format!("A copy of {called}, {h}"),
            None => format!("A copy of {called}"),
        };
        crate::apps::post(d, &to, &text, copy::kind(), sent.to_record(), &[])
    })
    .await?
}

/// Where a copy was kept, and stands: the space as it is now, and of one
/// thing its node there.
fn kept(core: &Core, message: &NodeId) -> Vec<(SpaceId, Option<NodeId>)> {
    let name = format!("{KEPT}{}", hex::encode(message));
    let noted = core.journal_settings(&name).into_iter();
    let mut out: Vec<(SpaceId, Option<NodeId>)> = Vec::new();
    for (_, v) in noted.filter(|(n, _)| *n == name) {
        let Some(r) = v.as_record() else { continue };
        let space = r.get(1).and_then(Value::as_bytes);
        let Some(space) = space.and_then(|b| SpaceId::try_from(b).ok()) else {
            continue;
        };
        let node = match r.get(2) {
            None => None,
            Some(v) => match v.as_bytes().and_then(|b| NodeId::try_from(b).ok()) {
                Some(n) => Some(n),
                None => continue,
            },
        };
        let now = core.current(&space);
        let sp = core.spaces.get(&now).and_then(|h| h.space.as_ref());
        let Some(sp) = sp.filter(|_| core.is_joined(&now)) else {
            continue;
        };
        if node.is_none_or(|n| sp.state().is_visible(&n)) {
            out.push((now, node));
        }
    }
    out
}

/// The person's spaces of an application that something may be added to,
/// by name.
fn places(core: &Core, root: &[u8; 32]) -> Vec<(SpaceId, String)> {
    let Some(me) = core.me() else {
        return Vec::new();
    };
    let mut out: Vec<(SpaceId, String)> = Vec::new();
    for (id, h) in &core.spaces {
        let Some(sp) = h.space.as_ref() else { continue };
        if sp.profile() == Profile::Named(*root)
            && core.is_joined(id)
            && !core.is_superseded(id)
            && !sp.ended()
            && !sp.has_left(&me)
            && sp.role_of(&me).unwrap_or(0) >= cardinal_space::group::WRITER
        {
            out.push((*id, local_name(core, id)));
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    out
}

fn app_space(core: &Core, id: &SpaceId) -> api::AppSpace {
    api::AppSpace {
        name: local_name(core, id),
        space: *id,
        group: None,
        given: None,
    }
}

/// The copy a message of `space` carries, as a window is given it.
pub fn shown(
    core: &Core,
    space: &SpaceId,
    m: &relationship::Message,
) -> Option<Box<api::MessageCopy>> {
    if m.taken_down {
        return None;
    }
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref())?;
    let (_, sent) = Sent::under(sp.state(), &m.id, &m.author)?;
    let spaces = sent.thing.then(|| {
        let all = places(core, &sent.application).into_iter();
        all.map(|(id, _)| app_space(core, &id)).collect()
    });
    let kept = kept(core, &m.id);
    Some(Box::new(api::MessageCopy {
        called: sent.called,
        holds: sent.holds,
        thing: sent.thing,
        size: sent.content.size,
        application: sent.application,
        kept: kept.last().map(|(id, _)| app_space(core, id)),
        spaces,
    }))
}

/// [`shown`], by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code)]
pub fn shown_by_name(
    core: &Core,
    space: &SpaceId,
    m: &relationship::Message,
) -> Option<serde_json::Value> {
    use serde_json::json;
    let c = shown(core, space, m)?;
    let place = |s: &api::AppSpace| json!({"name": s.name, "space": hex::encode(s.space)});
    let spaces = c.spaces.as_ref();
    let spaces: Option<Vec<_>> = spaces.map(|all| all.iter().map(place).collect());
    Some(
        json!({"called": c.called, "holds": c.holds, "thing": c.thing, "size": c.size,
               "application": hex::encode(c.application), "kept": c.kept.as_ref().map(place),
               "spaces": spaces}),
    )
}

/// A copy found: the space its message is in, who sent it, and what its
/// node says.
struct Found {
    space: SpaceId,
    author: [u8; 32],
    message: NodeId,
    sent: Sent,
}

/// The copy the message `id` carries, in `space` or, of a conversation
/// that moved, in one it was in before.
fn find(core: &Core, space: &SpaceId, id: &NodeId) -> anyhow::Result<Found> {
    let before = core.moved_from_at(space).into_iter().map(|p| p.0);
    for space in std::iter::once(*space).chain(before) {
        let Some(sp) = core.spaces.get(&space).and_then(|h| h.space.as_ref()) else {
            continue;
        };
        let all = relationship::messages(sp);
        let Some(m) = all.into_iter().find(|m| m.id == *id && !m.taken_down) else {
            continue;
        };
        let (_, sent) = Sent::under(sp.state(), &m.id, &m.author)
            .ok_or_else(|| anyhow::anyhow!("that message has no copy with it"))?;
        return Ok(Found {
            space,
            author: m.author,
            message: m.id,
            sent,
        });
    }
    anyhow::bail!("there is no such message: it may have been deleted")
}

/// Where a copy is to go.
#[derive(Debug, PartialEq)]
enum Goes {
    /// A space of its own.
    New,
    Into(SpaceId),
}

/// Where the person said, or what goes without saying.
fn goes(core: &Core, sent: &Sent, into: Option<Ref<'_>>, new: bool) -> anyhow::Result<Goes> {
    if !sent.thing {
        anyhow::ensure!(
            into.is_none(),
            "a copy of a whole space is kept as one of its own"
        );
        return Ok(Goes::New);
    }
    let all = places(core, &sent.application);
    if let Some(want) = into {
        anyhow::ensure!(!new, "say into, or new, not both");
        let (named, low) = match want {
            Ref::Typed(t) => (t.to_owned(), t.to_ascii_lowercase()),
            Ref::Id(b) => (String::new(), b.hex().to_ascii_lowercase()),
        };
        anyhow::ensure!(!low.is_empty(), "say where to keep it");
        let mut found = all
            .iter()
            .filter(|(id, name)| *name == named || hex::encode(id).starts_with(&low));
        return match (found.next(), found.next()) {
            (Some((id, _)), None) => Ok(Goes::Into(*id)),
            (None, _) => anyhow::bail!("nothing of yours it could go in is called that"),
            _ => anyhow::bail!("more than one of yours is called that: give its id"),
        };
    }
    match &all[..] {
        _ if new => Ok(Goes::New),
        [] => Ok(Goes::New),
        [(id, _)] => Ok(Goes::Into(*id)),
        _ => anyhow::bail!("say which of yours to keep it in"),
    }
}

/// `copy-keep`: keeps the copy a message carries.
pub async fn keep(d: &Arc<Daemon>, a: &api::CopyKeepArgs) -> anyhow::Result<api::CopyKeepReply> {
    let missing = |what: &str| anyhow::anyhow!("missing argument {what}");
    let space = a.space.as_ref().ok_or_else(|| missing("space"))?;
    let message = a.message.as_ref().ok_or_else(|| missing("message"))?;
    let space = crate::basics::space_of(d, space.as_ref(), true)?;
    let id = crate::contacts::message_id(message.as_ref());
    let id = id.ok_or_else(|| anyhow::anyhow!("that is not a message"))?;
    let new = a.new == Some(true);
    // what is asked is settled before anything is fetched, and again once
    // it is here: this waits on others, and the person may have more than
    // one window
    let settle = |core: &Core| -> anyhow::Result<(Found, Result<Goes, api::CopyKeepReply>)> {
        let f = find(core, &space, &id)?;
        let kept = kept(core, &f.message);
        let already = |(now, node): &(SpaceId, Option<NodeId>)| api::CopyKeepReply {
            space: *now,
            name: local_name(core, now),
            already: Some(true),
            node: *node,
        };
        if let Some(k) = kept.last().filter(|_| a.into.is_none() && !new) {
            let k = already(k);
            return Ok((f, Err(k)));
        }
        let to = goes(core, &f.sent, a.into.as_ref().map(|i| i.as_ref()), new)?;
        if let Goes::Into(s) = &to {
            if let Some(k) = kept.iter().find(|k| k.0 == *s) {
                let k = already(k);
                return Ok((f, Err(k)));
            }
        }
        Ok((f, Ok(to)))
    };
    let (found, to) = settle(&d.core())?;
    if let Err(already) = to {
        return Ok(already);
    }
    let content = {
        let (d, sent) = (d.clone(), found.sent.clone());
        let from = sources(&d, &found.space, Some(found.author));
        tokio::task::spawn_blocking(move || here(&d, &sent, &from)).await??
    };
    let _one = d.apps.keeping_copy.lock().await;
    let (found, to) = settle(&d.core())?;
    let to = match to {
        Err(already) => return Ok(already),
        Ok(to) => to,
    };
    let dd = d.clone();
    let reply = tokio::task::spawn_blocking(move || make(&dd, &found, &content, to)).await??;
    d.bump();
    Ok(reply)
}

/// Fetches all of a copy, and reads and checks what it says it is.
fn here(d: &Arc<Daemon>, sent: &Sent, from: &[Option<[u8; 32]>]) -> anyhow::Result<Content> {
    let wrong = |e: String| anyhow::anyhow!(e);
    let blob = &sent.content;
    anyhow::ensure!(blob.size > 4, "this copy is malformed: it is empty");
    bring(d, blob, from)?;
    let read = |at: u64, len: u64| {
        let mut out = Vec::with_capacity(len as usize);
        read_out(d, blob, at, len, |p| {
            out.extend_from_slice(p);
            Ok(())
        })?;
        anyhow::Ok(out)
    };
    let first: [u8; 4] = read(0, 4)?.try_into().expect("4 bytes");
    let len = Content::record_len(first, blob.size).map_err(wrong)?;
    Content::read(&read(4, len as u64)?, blob.size, sent).map_err(wrong)
}

/// Makes what is kept, and writes down where. Of a whole space nothing is
/// listed, nor told to any other device, before all of it is there.
fn make(
    d: &Arc<Daemon>,
    found: &Found,
    content: &Content,
    to: Goes,
) -> anyhow::Result<api::CopyKeepReply> {
    let root = content.document.name;
    let (space, name, node) = match to {
        Goes::Into(space) => {
            let (node, written) = fill(d, &found.sent, content, &space, true)?;
            d.push(&space, written);
            (space, local_name(&d.core(), &space), node)
        }
        Goes::New => {
            let account = d.core().account_id();
            let account =
                account.ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
            let name = match found.sent.thing {
                true => content.document.title.clone(),
                false => found.sent.called.clone(),
            };
            let doc = &content.document;
            let mut genesis = vec![SpaceOp::from_record(application::document_node(doc))];
            let look = found.sent.look.as_deref().filter(|_| !found.sent.thing);
            let made = look.map(|l| crate::apps::with_look(doc, l, |l| looks::create(doc, l)));
            genesis.extend(made.and_then(Result::ok));
            let space = d.core().create_app_space(root, genesis)?;
            let made = fill(d, &found.sent, content, &space, false).and_then(|made| {
                d.write_and_push(&account, vec![account::create_space(&space, &name)])?;
                Ok(made)
            });
            let (node, mut written) = match made {
                Ok(made) => made,
                Err(e) => {
                    d.core().forget_space(&space);
                    return Err(e);
                }
            };
            let sealed = {
                let core = d.core();
                let sp = core.spaces.get(&space).and_then(|h| h.space.as_ref());
                sp.and_then(|sp| sp.sealed(&space).map(|s| s.encode()))
            };
            written.splice(0..0, sealed);
            d.push(&space, written);
            // given to the person's programs, as one they accept is (D320)
            if let Err(e) = crate::apps::record_taken(d, &space, &root) {
                tracing::warn!("a copy kept is not given to programs yet: {e:#}");
            }
            (space, name, node)
        }
    };
    let node = node.filter(|_| found.sent.thing);
    let value = Record::new().with(1, space).with_opt(2, node);
    let noted = crate::journal::write(d, |st| {
        let setting = format!("{KEPT}{}", hex::encode(found.message));
        let held = journal::settings_starting(st, &setting).into_iter();
        let mut held = held.filter(|(_, n, _)| *n == setting).map(|(id, _, _)| id);
        match held.next_back() {
            Some(id) => vec![SpaceOp::set(id, 2, Some(value.into()))],
            None => vec![journal::create_setting(&setting, value)],
        }
    });
    if let Err(e) = noted {
        tracing::warn!("where a copy was kept is not noted: {e:#}");
    }
    Ok(api::CopyKeepReply {
        space,
        name,
        already: None,
        node,
    })
}

/// Stores a copy's files for `space` and writes its things there, each
/// entry checked as a program's write is; where it is `listed` already, only
/// while it is one of those it could go in, which it may have stopped being
/// while this was fetched. The first thing's node, and the entries, which
/// nobody was told of yet.
fn fill(
    d: &Arc<Daemon>,
    sent: &Sent,
    content: &Content,
    space: &SpaceId,
    listed: bool,
) -> anyhow::Result<(Option<NodeId>, Vec<Vec<u8>>)> {
    let key = secret(d, space)?;
    let mut at = sent.content.size - content.files.iter().sum::<u64>();
    let mut files = Vec::with_capacity(content.files.len());
    for size in &content.files {
        let mut w = BlobWriter::new(&key, &*d.store);
        read_out(d, &sent.content, at, *size, |p| Ok(w.write_all(p)?))?;
        at += size;
        let blob = Reference::from_record(&w.finish()?.0.to_record());
        files.push(blob.ok_or_else(|| anyhow::anyhow!("it could not be stored"))?);
    }
    let wrong = |e: String| anyhow::anyhow!("it cannot be kept: {e}");
    let mut making = Making::new(content, &files, MAX_ENTRY_OPS_BYTES).map_err(wrong)?;
    let mut written = Vec::new();
    // held throughout, so that nobody sees half of it
    let mut core = d.core();
    let me = core.me();
    let me = me.ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
    let all = places(&core, &content.document.name);
    anyhow::ensure!(
        !listed || all.iter().any(|(id, _)| id == space),
        "it can no longer be kept there"
    );
    loop {
        let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        let Some(ops) = making.next(sp.state(), &me).map_err(wrong)? else {
            break;
        };
        let ops = ops.into_iter().map(SpaceOp::from_record).collect();
        let (entry, bytes) = core.write_entry(space, ops)?;
        making.wrote(&entry);
        written.push(bytes);
    }
    Ok((making.first(), written))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosting::tests::Two;
    use cardinal_space::entry::NodeKind;
    use cardinal_space::state::ROOT;
    use cardinal_space::Space;

    fn field(key: u64, ty: u64, list: bool) -> Value {
        let f = Record::new().with(1, key).with(2, "f").with(3, ty);
        Value::Record(f.with_opt(4, list.then_some(true)))
    }

    /// Recipes (1), steps (2) and comments (3) under them, and notes (4)
    /// at the top, each its author's own.
    fn doc(title: &str) -> application::Document {
        let kind = |n: u64, under: u64, own: bool, fields: Vec<Value>| {
            let k = Record::new().with(1, n).with(2, format!("kind {n}"));
            let k = k.with(3, Value::list([Value::from(under)]));
            let k = k.with_opt(4, own.then_some(true));
            Value::Record(k.with(5, Value::List(fields)))
        };
        let recipe = vec![
            field(1, 1, false),
            field(2, 8, false),
            field(3, 8, true),
            field(4, 7, false),
            field(5, 6, true),
            field(6, 6, false),
            field(7, 9, false),
            field(8, 4, false),
        ];
        let words = || vec![field(1, 1, false)];
        let doc = Record::new()
            .with(0, application::DOCUMENT)
            .with(1, title)
            .with(2, "What you cook.")
            .with(4, Record::new().with(1, true).with(2, 1u64))
            .with(
                5,
                Value::list([
                    kind(1, 0, false, recipe),
                    kind(2, 1, false, words()),
                    kind(3, 1, true, words()),
                    kind(4, 0, true, words()),
                ]),
            )
            .with(6, "A recipe has steps.\n");
        application::Document::parse(&doc.encode()).unwrap()
    }

    /// A space of `doc` of this person's, called `name`.
    fn space(d: &Arc<Daemon>, doc: &application::Document, name: &str) -> SpaceId {
        let genesis = SpaceOp::from_record(application::document_node(doc));
        let id = d.core().create_app_space(doc.name, vec![genesis]).unwrap();
        let account = d.core().account_id().unwrap();
        d.write_and_push(&account, vec![account::create_space(&id, name)])
            .unwrap();
        id
    }

    fn create(kind: u64, under: NodeId, fields: Record) -> SpaceOp {
        SpaceOp::create(NodeKind::Uint(kind), under, "", fields)
    }

    fn write(d: &Arc<Daemon>, id: &SpaceId, ops: Vec<SpaceOp>) -> Vec<NodeId> {
        let n = ops.len();
        let e = d.write_and_push(id, ops).unwrap();
        (0..n)
            .map(|i| cardinal_space::entry::derived_id(&e[0], i))
            .collect()
    }

    fn put(d: &Daemon, id: &SpaceId, bytes: &[u8]) -> Reference {
        let key = secret(d, id).unwrap();
        let b = cardinal_blob::encode_bytes(bytes, &key, &*d.store).unwrap();
        Reference::from_record(&b.to_record()).unwrap()
    }

    fn bytes_of(d: &Daemon, b: &Reference) -> Vec<u8> {
        let none = cardinal_blob::NoFetch;
        let mut r = BlobReader::new(&*d.store, &none, blob_ref(b));
        r.read_range(0, b.size as usize).unwrap()
    }

    fn named(name: &str) -> Record {
        Record::new().with(1, name)
    }

    fn keep_args(rel: &SpaceId, m: &NodeId) -> api::CopyKeepArgs {
        api::CopyKeepArgs {
            space: Some(api::typed::Reference::Id(rel.to_vec())),
            message: Some(api::typed::Reference::Id(m.to_vec())),
            into: None,
            new: None,
        }
    }

    fn with_space<T>(d: &Daemon, id: &SpaceId, f: impl FnOnce(&Space) -> T) -> T {
        f(d.core().spaces[id].space.as_ref().unwrap())
    }

    /// The messages of `rel` that carry a copy, as a window is given them.
    fn copies(d: &Daemon, rel: &SpaceId) -> Vec<(NodeId, api::MessageCopy)> {
        let all = with_space(d, rel, relationship::messages);
        let core = d.core();
        let shown = |m: &relationship::Message| Some((m.id, *shown(&core, rel, m)?));
        all.iter().filter_map(shown).collect()
    }

    /// Every space of an application this device holds.
    fn app_spaces(d: &Daemon) -> usize {
        let core = d.core();
        let all = core.spaces.values().filter_map(|h| h.space.as_ref());
        all.filter(|s| matches!(s.profile(), Profile::Named(_)))
            .count()
    }

    /// A copy brings the look of its space (D372), where that is one: a wrong
    /// one is neither sent nor taken, and the rest of the copy is kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_copy_brings_its_look() {
        let mut h = Two::new().await;
        let (d, rel) = (&h.d.clone(), h.rel);
        let doc = doc("Recipes");
        let id = space(d, &doc, "Suppers");
        write(d, &id, vec![create(1, ROOT, named("Pie"))]);
        let known = look::Document::decode(&doc.bytes).unwrap();
        let written = r#"{"home": {"each": "kind 1", "show": {"text": "f"}}}"#;
        let good = look::carry::encode(written, &known).unwrap();
        let wears = |d: &Daemon, id: &SpaceId| {
            with_space(d, id, |sp| match looks::look(sp, &doc) {
                Some(looks::Look::Encoded(b)) => Some(b.to_vec()),
                _ => None,
            })
        };
        let wear = |look: &[u8]| {
            let op = looks::create(&doc, looks::Look::Encoded(look));
            write(d, &id, vec![op]);
        };
        let mut last = NodeId::default();
        for (look, want) in [
            (None, None),
            (Some(&good[..]), Some(good.clone())),
            (Some(&b"no look"[..]), None),
        ] {
            look.into_iter().for_each(wear);
            // one is newer than another by its time
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            let a = asked(d, &id, None, None, None).unwrap();
            send(d, &a, &rel).await.unwrap();
            let all = copies(d, &rel);
            let (m, _) = all
                .iter()
                .max_by_key(|(m, _)| {
                    with_space(d, &rel, |sp| {
                        copy::made_order(sp, sp.state().node(m).unwrap())
                    })
                })
                .unwrap();
            assert_ne!(*m, last);
            last = *m;
            let r = keep(d, &keep_args(&rel, m)).await.unwrap();
            assert_eq!(wears(d, &r.space), want);
            assert_eq!(taken(d, &r.space, None).unwrap().0.len(), 1);
        }
        // and one somebody else made up
        let sent = {
            let core = d.core();
            let sp = core.spaces[&rel].space.as_ref().unwrap();
            let node = sp.state().children(&last)[0];
            Sent::of(node).unwrap()
        };
        assert!(sent.look.is_none());
        let conversation = with_space(d, &rel, |sp| relationship::conversation(sp).unwrap());
        for wrong in [
            Value::from(&good[..9]),
            Value::from("words"),
            Value::from(vec![0u8; 40_000]),
        ] {
            h.bo_writes(vec![
                relationship::create_with(conversation, "A copy", None, &[]),
                SpaceOp::create_under(
                    NodeKind::Named(copy::kind()),
                    0,
                    "",
                    sent.to_record().with(6, wrong).with(15, 1u64),
                ),
            ]);
        }
        let theirs: Vec<_> = copies(d, &rel)
            .into_iter()
            .filter(|(_, c)| c.kept.is_none())
            .collect();
        assert_eq!(theirs.len(), 3);
        for (m, _) in theirs {
            let r = keep(d, &keep_args(&rel, &m)).await.unwrap();
            assert_eq!(wears(d, &r.space), None);
        }
    }

    /// All a space shows goes, in its order, over many entries: photos,
    /// what names other things, before and after it, and what is large.
    /// What a copy leaves out stays: deleted things, comments, members,
    /// what the document does not declare and what is beneath it, a
    /// reference within a record, and earlier values.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_kept_copy_is_what_was_there_and_nothing_else() {
        let h = Two::new().await;
        let (d, rel) = (&h.d, h.rel);
        let doc = doc("Recipes");
        let id = space(d, &doc, "Suppers");
        let photo: Vec<u8> = (0..3_000_000u32)
            .map(|i| (i.wrapping_mul(i) >> 7) as u8)
            .collect();
        let (big, small, empty) = (
            put(d, &id, &photo),
            put(d, &id, b"a small one"),
            put(d, &id, b""),
        );
        let me = d.core().me().unwrap();
        let first = write(
            d,
            &id,
            vec![
                create(1, ROOT, named("Pie").with(2, big.to_record()).with(4, me)),
                create(1, ROOT, named("Bread").with(2, small.to_record())),
                create(1, ROOT, named("Gone")),
                // not declared, and what stands beneath it
                create(9, ROOT, named("Odd")),
            ],
        );
        let [pie, bread, gone, odd] = first[..] else {
            panic!()
        };
        let own = |r: Record| r.with(cardinal_space::state::AUTHOR_OWNED_FIELD, 1u64);
        write(
            d,
            &id,
            vec![
                create(2, pie, named("Peel")),
                create(2, pie, named("Bake")),
                create(3, pie, own(named("Too sweet"))),
                create(4, ROOT, own(named("Mine"))),
                create(2, gone, named("Lost")),
                create(2, odd, named("Lost")),
                SpaceOp::delete(gone),
                SpaceOp::set(bread, 1, Some("White bread".into())),
                // each names the other, and one that is gone
                SpaceOp::set(pie, 5, Some(Value::list([Value::from(bread), gone.into()]))),
                SpaceOp::set(bread, 6, Some(pie.into())),
                SpaceOp::set(
                    bread,
                    3,
                    Some(Value::list([
                        Value::Record(small.to_record()),
                        Value::Record(empty.to_record()),
                    ])),
                ),
                SpaceOp::set(pie, 7, Some(Record::new().with(3, "kept").into())),
                SpaceOp::set(
                    bread,
                    7,
                    Some(Record::new().with(3, small.to_record()).into()),
                ),
            ],
        );
        // a thing whose fields together are more than one entry
        let large = vec![9u8; 70_000];
        write(d, &id, vec![SpaceOp::set(bread, 8, Some(large.into()))]);
        write(
            d,
            &id,
            vec![SpaceOp::set(bread, 1, Some("b".repeat(60_000).into()))],
        );
        for n in 0..40 {
            let words = format!("{n} {}", "x".repeat(9_000));
            write(d, &id, vec![create(2, bread, named(&words))]);
        }

        let a = asked(d, &id, None, None, Some("2 recipes".into())).unwrap();
        assert_eq!((a.called.as_str(), a.files), ("Suppers", 3));
        assert_eq!(a.size, 3_000_011);
        assert!(a.targets.iter().any(|t| t.0 == rel && t.1 == "Bo"));
        send(d, &a, &rel).await.unwrap();
        // what is changed after it went is no part of it
        write(d, &id, vec![create(1, ROOT, named("Later"))]);

        let all = copies(d, &rel);
        let (m, c) = &all[0];
        assert_eq!((c.called.as_str(), c.thing), ("Suppers", false));
        assert!(c.kept.is_none() && c.spaces.is_none() && c.size > 3_000_011);
        let text = with_space(d, &rel, relationship::messages);
        assert_eq!(text[0].text, "A copy of Suppers, 2 recipes");
        assert!(text[0].attachments.is_empty());

        let r = keep(d, &keep_args(&rel, m)).await.unwrap();
        assert_eq!(
            (r.name.as_str(), r.already, r.node),
            ("Suppers", None, None)
        );
        assert_ne!(r.space, id);
        let (was, _) = taken(d, &id, None).unwrap();
        let (now, files) = taken(d, &r.space, None).unwrap();
        // all but the one made later, and in the same order
        assert_eq!(now.len(), 2 + 2 + 40);
        assert_eq!(was.len(), now.len() + 1);
        assert_eq!(now.files, was.files);
        assert_eq!(bytes_of(d, &files[0]), photo);
        assert!(files.iter().all(|f| *f != big && *f != small));
        with_space(d, &r.space, |sp| {
            let st = sp.state();
            let mut top = st.children(&ROOT);
            top.sort_by_key(|n| copy::made_order(sp, n));
            let kinds: Vec<_> = top.iter().map(|n| n.kind).collect();
            assert_eq!(kinds[1..], [NodeKind::Uint(1), NodeKind::Uint(1)]);
            let (pie, bread) = (top[1], top[2]);
            assert_eq!(pie.field(1).and_then(Value::as_text), Some("Pie"));
            assert_eq!(pie.field(4), None, "no member");
            assert_eq!(pie.field(5), Some(&Value::list([Value::from(bread.id)])));
            assert_eq!(bread.field(6), Some(&pie.id.into()));
            assert!(pie.field(7).is_some() && bread.field(7).is_none());
            assert_eq!(bread.field(8).unwrap().as_bytes().unwrap().len(), 70_000);
            assert_eq!(bread.field(1).unwrap().as_text().unwrap().len(), 60_000);
            let mut steps = st.children(&bread.id);
            steps.sort_by_key(|n| copy::made_order(sp, n));
            for (i, s) in steps.iter().enumerate() {
                let words = s.field(1).and_then(Value::as_text).unwrap();
                assert!(words.starts_with(&format!("{i} ")), "the {i}th");
            }
            // nothing was ever there of what was left out
            assert_eq!(
                st.nodes().filter(|n| n.kind == NodeKind::Uint(3)).count(),
                0
            );
        });
        // on this device alone it is kept once; deleted, it may be kept again
        let again = keep(d, &keep_args(&rel, m)).await.unwrap();
        assert_eq!((again.space, again.already), (r.space, Some(true)));
        assert_eq!(copies(d, &rel)[0].1.kept.as_ref().unwrap().space, r.space);
        d.write_and_push(&r.space, vec![SpaceOp::leave()]).unwrap();
        assert!(copies(d, &rel)[0].1.kept.is_none());
        let third = keep(d, &keep_args(&rel, m)).await.unwrap();
        assert!(third.already.is_none() && third.space != r.space);
        assert_eq!(
            copies(d, &rel)[0].1.kept.as_ref().unwrap().space,
            third.space
        );
    }

    /// Recipes and steps under them, both with a place in the list, and
    /// notes that have none.
    fn listed() -> application::Document {
        let text = |key: u64, name: &str| {
            Value::Record(Record::new().with(1, key).with(2, name).with(3, 1u64))
        };
        let kind = |n: u64, under: u64, fields: Vec<Value>| {
            let k = Record::new().with(1, n).with(2, format!("kind {n}"));
            let k = k.with(3, Value::list([Value::from(under)]));
            Value::Record(k.with(5, Value::List(fields)))
        };
        let placed = || vec![text(1, "name"), text(9, "order")];
        let doc = Record::new()
            .with(0, application::DOCUMENT)
            .with(1, "Lists")
            .with(2, "What you cook.")
            .with(4, Record::new().with(1, true).with(2, 1u64))
            .with(
                5,
                Value::list([
                    kind(1, 0, placed()),
                    kind(2, 1, placed()),
                    kind(3, 0, vec![text(1, "name")]),
                ]),
            )
            .with(6, "A recipe has steps.\n");
        application::Document::parse(&doc.encode()).unwrap()
    }

    /// What is of a kind in a thing, as they were made: the name, the place
    /// written and the time of each, and where the windows' own rule puts it.
    fn list(
        sp: &Space,
        doc: &application::Document,
        kind: u64,
        under: &NodeId,
    ) -> (Vec<(String, String, u64)>, Vec<String>) {
        let doc = look::Document::decode(&doc.bytes).unwrap();
        let mut all = sp.state().children(under);
        all.retain(|n| n.kind == NodeKind::Uint(kind) && !n.gone());
        all.sort_by_key(|n| copy::made_order(sp, n));
        let text = |n: &cardinal_space::state::Node, key| {
            let v = n.field(key).and_then(Value::as_text);
            v.unwrap_or_default().to_owned()
        };
        let things: Vec<look::Thing> = all
            .iter()
            .map(|n| look::Thing {
                id: hex::encode(n.id),
                kind,
                within: hex::encode(under),
                by: String::new(),
                time: n.created.unwrap() as i64,
                fields: [1, 9]
                    .map(|key| (key, look::Value::Text(text(n, key))))
                    .to_vec(),
            })
            .collect();
        let mut stand: Vec<&look::Thing> = things.iter().collect();
        look::order::sort(doc.kind(kind).unwrap(), &mut stand);
        (
            all.iter()
                .map(|n| (text(n, 1), text(n, 9), n.created.unwrap()))
                .collect(),
            stand.iter().map(|t| t.text(1).to_owned()).collect(),
        )
    }

    /// A copy stands as the list it is of does: what was never moved, what
    /// was, and what came in with a place; in a thing as in the space. It
    /// says of none when it was made or moved. What is added later comes
    /// after all of it, and a copy of the copy stands the same. One thing
    /// alone comes after what is there, and what is in it as it was.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_copy_stands_as_the_list_it_is_of() {
        const MANY: usize = 16;
        let h = Two::new().await;
        let (d, rel) = (&h.d, h.rel);
        let doc = listed();
        let id = space(d, &doc, "Suppers");
        let later = || tokio::time::sleep(std::time::Duration::from_millis(3));
        // one at a time, so that there is a right order for those not moved
        let (mut made, mut steps) = (Vec::new(), Vec::new());
        for i in 0..MANY {
            let name = named(&format!("Dish {i}"));
            made.extend(write(d, &id, vec![create(1, ROOT, name)]));
            later().await;
        }
        for dish in [made[3], made[9]] {
            for i in 0..MANY {
                let name = named(&format!("Step {i}"));
                steps.extend(write(d, &id, vec![create(2, dish, name)]));
                later().await;
            }
        }
        write(d, &id, vec![create(3, ROOT, named("A note"))]);
        let time = |n: usize| {
            with_space(d, &id, |sp| {
                let at = |i: usize| sp.state().node(&made[i]).unwrap().created.unwrap();
                format!("{:012x}8", at(n))
            })
        };
        // to the front, between two that were not moved, and to the end; two
        // in one place; and one whose place is none
        let moves = [
            (made[12], "0000000000008".into()),
            (made[2], time(7)),
            (made[5], "ff8".into()),
            (made[14], time(3)),
            (made[15], time(3)),
            (made[6], "Not a place".into()),
            (steps[11], "0008".into()),
            (steps[0], "ff".into()),
            (steps[MANY + 4], "0004".into()),
        ];
        let set = |(n, p): (NodeId, String)| SpaceOp::set(n, 9, Some(p.into()));
        write(d, &id, moves.into_iter().map(set).collect());

        let of = |space: &SpaceId, kind: u64, under: &NodeId| {
            with_space(d, space, |sp| list(sp, &doc, kind, under))
        };
        let called = |space: &SpaceId, name: &str| {
            with_space(d, space, |sp| {
                let all = sp.state().children(&ROOT);
                let is = |n: &&&cardinal_space::state::Node| {
                    n.field(1).and_then(Value::as_text) == Some(name)
                };
                all.iter().find(is).unwrap().id
            })
        };
        let was = of(&id, 1, &ROOT);
        assert_eq!(was.1[0], "Dish 12");
        assert_eq!(was.1[MANY - 1], "Dish 5");
        assert_ne!(was.1, was.0.iter().map(|t| t.0.clone()).collect::<Vec<_>>());
        let dishes = ["Dish 3", "Dish 9"];
        let within = dishes.map(|n| of(&id, 2, &called(&id, n)).1);
        assert_eq!(
            (&within[0][0][..], &within[1][0][..]),
            ("Step 11", "Step 4")
        );

        let mut from = id;
        for _ in 0..2 {
            let a = asked(d, &from, None, None, None).unwrap();
            send(d, &a, &rel).await.unwrap();
            let mut all = copies(d, &rel);
            let (m, _) = all.remove(all.iter().position(|(_, c)| c.kept.is_none()).unwrap());
            let kept = keep(d, &keep_args(&rel, &m)).await.unwrap().space;
            let now = of(&kept, 1, &ROOT);
            assert_eq!(now.1, was.1);
            assert_eq!(dishes.map(|n| of(&kept, 2, &called(&kept, n)).1), within);
            // listed as they were made, which is how groups stand
            let names = |all: &[(String, String, u64)]| -> Vec<String> {
                all.iter().map(|t| t.0.clone()).collect()
            };
            assert_eq!(names(&now.0), names(&was.0));
            let times: std::collections::HashSet<u64> = now.0.iter().map(|t| t.2).collect();
            assert!(times.len() < 3, "or this would show nothing: {times:?}");
            for (i, name) in was.1.iter().enumerate() {
                let (_, place, _) = now.0.iter().find(|t| t.0 == *name).unwrap();
                assert_eq!(*place, format!("{i:011x}8"), "it only counts");
            }
            assert_eq!(of(&kept, 3, &ROOT).0[0].1, "", "a kind with no place");
            from = kept;
        }
        write(d, &from, vec![create(1, ROOT, named("New"))]);
        assert_eq!(of(&from, 1, &ROOT).1.last().unwrap(), "New");

        // one that was moved to the front, sent alone
        write(d, &id, vec![SpaceOp::set(made[3], 9, Some("01".into()))]);
        let a = asked(d, &id, Some(made[3]), Some("Dish 3".into()), None).unwrap();
        send(d, &a, &rel).await.unwrap();
        let mut all = copies(d, &rel);
        let (m, _) = all.remove(all.iter().position(|(_, c)| c.thing).unwrap());
        let args = api::CopyKeepArgs {
            into: Some(api::typed::Reference::Id(from.to_vec())),
            ..keep_args(&rel, &m)
        };
        let r = keep(d, &args).await.unwrap();
        assert_eq!(r.space, from);
        let now = of(&from, 1, &ROOT);
        assert_eq!(now.1[MANY..], ["New", "Dish 3"]);
        assert_eq!(now.0.last().unwrap().1, "");
        assert_eq!(of(&from, 2, &r.node.unwrap()).1, within[0]);
    }

    /// One thing goes with what is beneath it, and is kept where the
    /// person's others are: in the one there is, in the one named where
    /// there are more, and in one of its own where there is none.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_thing_goes_where_the_others_are() {
        let mut h = Two::new().await;
        let rel = h.rel;
        let doc = doc("Recipes");
        let id = space(&h.d, &doc, "Suppers");
        let made = write(
            &h.d,
            &id,
            vec![create(1, ROOT, named("Pie")), create(1, ROOT, named("Tea"))],
        );
        let step = write(&h.d, &id, vec![create(2, made[0], named("Bake"))]);
        write(
            &h.d,
            &id,
            vec![
                SpaceOp::set(made[0], 5, Some(Value::list([Value::from(made[1])]))),
                SpaceOp::set(made[0], 6, Some(made[1].into())),
            ],
        );
        let one = |n: NodeId| asked(&h.d, &id, Some(n), Some("Pie".into()), None);
        // a step cannot stand alone, and what is not there cannot go
        let e = one(step[0]).unwrap_err();
        assert!(e.contains("cannot be sent alone"), "{e}");
        assert!(one([9; 16]).is_err());
        let a = one(made[0]).unwrap();
        // it goes to Bo, and Bo sends the same back
        send(&h.d, &a, &rel).await.unwrap();
        let (_, mine) = copies(&h.d, &rel).remove(0);
        assert!(mine.thing);
        let node = with_space(&h.d, &rel, |sp| {
            let m = relationship::messages(sp).remove(0);
            Sent::under(sp.state(), &m.id, &m.author).unwrap().1
        });
        let ops = |node: &Sent| {
            let conversation = with_space(&h.d, &rel, relationship::conversation).unwrap();
            let fields = node.to_record().with(15, 1u64);
            vec![
                relationship::create_with(conversation, "A copy of Pie", None, &[]),
                SpaceOp::create_under(NodeKind::Named(copy::kind()), 0, "", fields),
            ]
        };
        let ops = ops(&node);
        h.bo_hears();
        h.bo_writes(ops);
        let d = &h.d;
        let (m, c) = copies(d, &rel).pop().unwrap();
        assert_eq!(c.spaces.as_ref().unwrap().len(), 1);
        assert!(c.kept.is_none());
        // one place: there, without a question
        let r = keep(d, &keep_args(&rel, &m)).await.unwrap();
        assert_eq!((r.space, r.name.as_str()), (id, "Suppers"));
        let pie = r.node.unwrap();
        assert!(!made.contains(&pie));
        with_space(d, &id, |sp| {
            let st = sp.state();
            let n = st.node(&pie).unwrap();
            assert_eq!(n.field(1).and_then(Value::as_text), Some("Pie"));
            // what it named was not sent
            assert_eq!(n.field(5), Some(&Value::List(vec![])));
            assert_eq!(n.field(6), None);
            assert_eq!(st.children(&pie).len(), 1);
        });
        let twice = keep(d, &keep_args(&rel, &m)).await.unwrap();
        assert_eq!((twice.node, twice.already), (Some(pie), Some(true)));
        // several: which, or it is not kept
        let other = space(d, &doc, "Cakes");
        // another application's, and one only to read, are no places for it
        space(d, &super::tests::doc("Recipes 2"), "Newer");
        write(d, &id, vec![SpaceOp::delete(pie)]);
        let (_, c) = copies(d, &rel).pop().unwrap();
        let names: Vec<_> = c.spaces.unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["Cakes", "Suppers"]);
        assert!(c.kept.is_none(), "it was deleted there");
        let e = keep(d, &keep_args(&rel, &m)).await.unwrap_err();
        assert!(e.to_string().contains("which"), "{e}");
        let into = |s: &str| api::CopyKeepArgs {
            into: Some(api::typed::Reference::Typed(s.into())),
            ..keep_args(&rel, &m)
        };
        assert!(keep(d, &into("Newer")).await.is_err());
        assert!(keep(d, &into("")).await.is_err());
        let r = keep(d, &into("Cakes")).await.unwrap();
        assert_eq!((r.space, r.already), (other, None));
        assert_eq!(keep(d, &into("Cakes")).await.unwrap().already, Some(true));
        // in another besides, and as one of its own
        let r = keep(d, &into(&hex::encode(id))).await.unwrap();
        assert_eq!((r.space, r.already), (id, None));
        let before = app_spaces(d);
        let new = api::CopyKeepArgs {
            new: Some(true),
            ..keep_args(&rel, &m)
        };
        let r = keep(d, &new).await.unwrap();
        assert_eq!((r.name.as_str(), r.already), ("Recipes", None));
        assert_eq!(app_spaces(d), before + 1);
        // two at once on one device are one after the other
        write(d, &r.space, vec![SpaceOp::delete(r.node.unwrap())]);
        let (a, b) = (into("Suppers"), into("Suppers"));
        write(d, &id, vec![SpaceOp::set(made[1], 1, Some("Tea 2".into()))]);
        let (a, b) = tokio::join!(keep(d, &a), keep(d, &b));
        assert_eq!(a.unwrap().node, b.unwrap().node);
    }

    /// Whatever a contact sends that is no copy keeps nothing, and leaves
    /// nothing behind; a message whose node does not count carries none.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn garbage_keeps_nothing() {
        let mut h = Two::new().await;
        let rel = h.rel;
        let doc = doc("Recipes");
        let id = space(&h.d, &doc, "Suppers");
        write(&h.d, &id, vec![create(1, ROOT, named("Pie"))]);
        let (content, _) = taken(&h.d, &id, None).unwrap();
        let good = content.head();
        let conversation = with_space(&h.d, &rel, relationship::conversation).unwrap();
        h.bo_hears();
        let before = app_spaces(&h.d);
        let listed = |d: &Daemon| {
            let core = d.core();
            account::spaces(core.account().unwrap().space.as_ref().unwrap().state()).len()
        };
        let had = listed(&h.d);
        let long = [&good[..], b"more"].concat();
        let huge = [&u32::MAX.to_be_bytes()[..], &good[4..]].concat();
        for (bytes, why) in [
            (&b""[..], "empty"),
            (&b"abc"[..], "shorter than a length"),
            (&b"\xff\xd8\xff\xe0 a photo, and no copy"[..], "a photo"),
            (&good[..good.len() - 1], "cut short"),
            (&long, "longer than it says"),
            (&huge, "a record of 4 GB"),
        ] {
            let sent = Sent {
                called: "Suppers".into(),
                holds: None,
                application: doc.name,
                thing: false,
                content: put(&h.d, &rel, bytes),
                look: None,
            };
            h.bo_writes(vec![
                relationship::create_with(conversation, "A copy", None, &[]),
                SpaceOp::create_under(
                    NodeKind::Named(copy::kind()),
                    0,
                    "",
                    sent.to_record().with(15, 1u64),
                ),
            ]);
            let (m, _) = copies(&h.d, &rel).pop().unwrap();
            let e = keep(&h.d, &keep_args(&rel, &m)).await.unwrap_err();
            assert!(e.to_string().contains("malformed"), "{why}: {e}");
        }
        // one nobody has the rest of, or that says it is larger than it is
        let real = put(&h.d, &rel, &good);
        for (content, why) in [
            (
                Reference {
                    id: [7; 32],
                    ..real.clone()
                },
                "not all of it is here",
            ),
            (
                Reference {
                    size: (1 << 60) - 1,
                    ..real.clone()
                },
                "",
            ),
        ] {
            let sent = Sent {
                called: "Suppers".into(),
                holds: None,
                application: doc.name,
                thing: false,
                content,
                look: None,
            };
            h.bo_writes(vec![
                relationship::create_with(conversation, "A copy", None, &[]),
                SpaceOp::create_under(
                    NodeKind::Named(copy::kind()),
                    0,
                    "",
                    sent.to_record().with(15, 1u64),
                ),
            ]);
            let (m, _) = copies(&h.d, &rel).pop().unwrap();
            let e = keep(&h.d, &keep_args(&rel, &m)).await.unwrap_err();
            assert!(e.to_string().contains(why), "{why}: {e}");
        }
        // nodes that do not count
        let n = copies(&h.d, &rel).len();
        let sent = Sent {
            called: "Suppers".into(),
            holds: Some("1 recipe".into()),
            application: doc.name,
            thing: false,
            content: real,
            look: None,
        };
        let r = || sent.to_record().with(15, 1u64);
        let two = vec![r(), r()];
        for nodes in [
            vec![sent.to_record()],
            vec![r().without(&[1])],
            vec![r().with(1, "two\nlines")],
            vec![r().with(2, 5u64)],
            vec![r().with(3, [1u8; 16])],
            vec![r().with(4, 2u64)],
            vec![r().with(5, "a photo")],
            two,
        ] {
            let mut ops = vec![relationship::create_with(conversation, "no", None, &[])];
            for f in nodes {
                ops.push(SpaceOp::create_under(
                    NodeKind::Named(copy::kind()),
                    0,
                    "",
                    f,
                ));
            }
            let said = format!("{ops:?}");
            h.bo_writes(ops);
            assert_eq!(copies(&h.d, &rel).len(), n, "{said}");
            let last = with_space(&h.d, &rel, relationship::messages)
                .pop()
                .unwrap();
            let e = keep(&h.d, &keep_args(&rel, &last.id)).await.unwrap_err();
            assert!(e.to_string().contains("no copy with it"), "{e}");
        }
        // put under someone else's message, it is not theirs
        let mine = SpaceOp::create(
            NodeKind::Uint(relationship::MESSAGE),
            conversation,
            "",
            Record::new().with(1, "hello").with(15, 1u64),
        );
        let m = write(&h.d, &rel, vec![mine])[0];
        h.bo_hears();
        h.bo_writes(vec![SpaceOp::create(
            NodeKind::Named(copy::kind()),
            m,
            "",
            r(),
        )]);
        assert_eq!(copies(&h.d, &rel).len(), n);
        // nothing came of any of it
        assert_eq!((app_spaces(&h.d), listed(&h.d)), (before, had));
        // and what there is nothing of cannot be sent
        let e = asked(&h.d, &space(&h.d, &doc, "Empty"), None, None, None).unwrap_err();
        assert!(e.contains("nothing in it"), "{e}");
        assert!(asked(&h.d, &rel, None, None, None).is_err());
    }

    /// A message taken back before it was kept has nothing to keep; after,
    /// what was kept is the keeper's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_is_kept_does_not_rest_on_the_message() {
        let h = Two::new().await;
        let (d, rel) = (&h.d, h.rel);
        let doc = doc("Recipes");
        let id = space(d, &doc, "Suppers");
        let photo = put(d, &id, b"a photo");
        write(
            d,
            &id,
            vec![create(1, ROOT, named("Pie").with(2, photo.to_record()))],
        );
        let a = asked(d, &id, None, None, None).unwrap();
        for _ in 0..2 {
            send(d, &a, &rel).await.unwrap();
        }
        let all = copies(d, &rel);
        let (first, second) = (all[0].0, all[1].0);
        let r = keep(d, &keep_args(&rel, &first)).await.unwrap();
        d.write_and_push(&rel, vec![SpaceOp::delete(first), SpaceOp::delete(second)])
            .unwrap();
        assert!(copies(d, &rel).is_empty());
        let e = keep(d, &keep_args(&rel, &second)).await.unwrap_err();
        assert!(e.to_string().contains("no such message"), "{e}");
        assert!(keep(d, &keep_args(&rel, &first)).await.is_err());
        let (_, files) = taken(d, &r.space, None).unwrap();
        assert_eq!(bytes_of(d, &files[0]), b"a photo");
        // nothing the message held is live any more, and the kept photo is
        let live = |s: &SpaceId| with_space(d, s, |sp| crate::fetch::state_blobs(sp).len());
        assert_eq!((live(&rel), live(&r.space)), (0, 1));
    }
}
