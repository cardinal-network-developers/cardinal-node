//! Who the person says they are, and what they call others (D71,
//! `profiles.md#account`).
//!
//! The name a person suggests for themselves is the account's self node,
//! not this device's name: invitations, the hello, introductions and groups
//! carry it. An account made before there was one has none until its
//! person sets their name, and until then this device's name is suggested,
//! as it always was.
//!
//! A contact's picture is this person's own: a copy of a file, kept as a
//! blob in the account space. Windows are given a file on this device to
//! open: [`start`] keeps one under the data directory for each picture. Where
//! they set none, the one the contact gives is shown (`cards.rs`, D371).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cardinal_blob::{BlobReader, BlobRef, NoFetch};
use cardinal_encoding::Value;
use cardinal_link::Priority;
use cardinal_space::account::{self, ContactRecord};
#[cfg(any(test, debug_assertions, feature = "by-name"))]
use serde_json::{json, Value as Json};

use crate::api::{ContactReply, Ref};
use crate::daemon::Daemon;
use crate::fetch::Fetcher;

/// The most a picture may be. It is copied whole into the account space,
/// which every device of the person keeps, so a photo straight from a
/// camera is about the most it is for.
pub(crate) const PICTURE_AT_MOST: u64 = 16 << 20;

/// The name the person suggests for themselves: the self node's, or, for
/// an account made before there was one, this device's name.
pub fn my_name(d: &Daemon) -> String {
    let set = d.core().self_name();
    set.unwrap_or_else(|| d.config().name.clone())
}

/// Refuses a name that would travel and is longer than 256 bytes of UTF-8
/// (D181): never cut short to fit. The person gives a shorter form.
pub fn travels(name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        cardinal_encoding::name_fits(name),
        "that name is too long to send: {} bytes, and a name others see holds at most {}; give \
         a shorter form of it",
        name.len(),
        cardinal_encoding::MAX_NAME_BYTES
    );
    Ok(())
}

/// Sets the self node's name, and in the same entry the card that tells the
/// person's contacts of it (D371). Writes nothing where it is that already.
fn set_name(d: &Arc<Daemon>, name: &str) -> anyhow::Result<()> {
    let acc = (d.core().account_id())
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    d.write_and_push_with(&acc, |core| {
        let st = core
            .account()
            .and_then(|a| a.space.as_ref())
            .map(|s| s.state());
        let op = match st.and_then(account::self_node) {
            Some((_, now)) if now == name => return Ok(None),
            Some((node, _)) => account::set_field(node, 1, name),
            None => account::create_self(name),
        };
        let picture = crate::cards::mine(core).and_then(|c| c.picture);
        let mut ops = vec![op];
        ops.extend(crate::cards::choose(core, Some(name.to_owned()), picture));
        Ok(Some(ops))
    })?;
    Ok(())
}

/// `me`: the name the person suggests for themselves, and with `name`
/// sets it, creating the self node where the account has none.
pub fn me(d: &Arc<Daemon>, name: Option<&str>) -> anyhow::Result<crate::api::MeReply> {
    let Some(name) = name else {
        let set = d.core().self_name();
        let name = my_name(d);
        return Ok(crate::api::MeReply {
            name,
            set: set.is_some(),
        });
    };
    let name = name.trim();
    anyhow::ensure!(!name.is_empty(), "a name cannot be empty");
    anyhow::ensure!(!name.contains('\n'), "a name is one line");
    travels(name)?;
    set_name(d, name)?;
    Ok(crate::api::MeReply {
        name: name.to_owned(),
        set: true,
    })
}

/// What a window is given of a contact's name and picture: `name`, the
/// petname or else the name they suggest; `own`, whether it is this
/// person's petname; `suggested`; and `picture`, a file on this device,
/// where there is one and it is here.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub fn shown(d: &Daemon, c: &ContactRecord) -> serde_json::Map<String, Json> {
    let mut m = serde_json::Map::new();
    m.insert("name".into(), json!(c.petname));
    m.insert("own".into(), json!(c.own));
    m.insert("suggested".into(), json!(c.suggested));
    if let Some(p) = picture(d, c) {
        m.insert("picture".into(), json!(p));
    }
    m
}

/// Refuses `name` as this person's petname for `who` where it matches
/// another of their own petnames, once each is put in NFC and default case
/// folded (D141): two contacts they named alike is a mistake they can mend
/// at once. A match with any other name, such as the name someone gives
/// themselves, is a warning only ([`same_name`],
/// `contact.md#who-a-person-knows`).
pub fn own_petname_clash(d: &Daemon, who: &[u8; 32], name: &str) -> anyhow::Result<()> {
    let key = crate::core::match_key(name);
    if key.is_empty() {
        return Ok(());
    }
    let taken = d.core().contacts().into_iter().any(|c| {
        c.identity != *who
            && c.own
            && c.recovery_of.is_none()
            && crate::core::match_key(&c.petname) == key
    });
    anyhow::ensure!(!taken, "you already call someone else {name:?}");
    Ok(())
}

/// The same-name warning (D141, `contact.md#who-a-person-knows`): the
/// other identities this device remembers by a name that matches `name`,
/// each with the name and its source. `None` where there are none.
pub fn same_name(d: &Daemon, who: &[u8; 32], name: &str) -> Option<Vec<crate::api::SameName>> {
    let found = d.core().name_matches(who, name);
    warning(found)
}

/// What a window is told of someone whose identity this device knows to be
/// contested or frozen (`identity.md#contested-identities`,
/// `#frozen-identities`), shown by `name`: what is said of it, and which it
/// is. Each is left out where it says nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Untrust {
    /// What is said of them, in words a window shows as they are.
    pub text: Option<String>,
    /// Their identity is contested.
    pub contested: Option<bool>,
    /// Their identity is frozen.
    pub frozen: Option<bool>,
}

/// [`Untrust`] of `who`, as this device knows them, by `name`.
pub fn untrust(core: &crate::core::Core, who: &[u8; 32], name: &str) -> Untrust {
    use crate::core::Untrusted;
    let Some(why) = core.untrusted(who) else {
        return Untrust::default();
    };
    Untrust {
        text: Some(why.said_of(name)),
        contested: (why == Untrusted::Contested).then_some(true),
        frozen: (why == Untrusted::Frozen).then_some(true),
    }
}

/// A name someone gave themselves that this device saw, as the interface
/// gives it.
pub(crate) fn past_name(s: &crate::core::SelfName) -> crate::api::PastName {
    use crate::core::Heard;
    crate::api::PastName {
        first_seen: s.first_seen_ms,
        heard: match s.heard {
            Heard::Hello => "hello",
            Heard::Invitation => "invitation",
            Heard::Card => "card",
        }
        .into(),
        name: s.name.clone(),
        old_devices: s.old_devices.then_some(true),
    }
}

/// Whom `who` names, for `names` without a group: a contact, as
/// [`crate::contacts::find_ref`] finds one, refused or not; or else anyone
/// else this device remembers having seen ([`crate::core::Core::people_seen`]),
/// by the start of their identity as `contacts` gives it, typed in hex or
/// given as bytes, or by their identity whole as bytes, never by a name
/// (D148). The second is whether they were found as someone seen.
fn person_ref(d: &Daemon, who: Ref<'_>) -> anyhow::Result<([u8; 32], bool)> {
    let not_found = match crate::contacts::find_ref(d, who) {
        Ok(c) => return Ok((c.identity, false)),
        Err(e) => e,
    };
    let is = |id: &[u8; 32]| match who {
        Ref::Id(_) => who.is_id(id),
        Ref::Typed(t) => starts_id(t, id),
    };
    let core = d.core();
    // an id a contact has too, and that `find_ref` did not take, is
    // nobody's alone: never someone else's for it
    if core.contacts().iter().any(|c| is(&c.identity)) {
        return Err(not_found);
    }
    let seen: Vec<[u8; 32]> = core.people_seen().into_iter().filter(is).collect();
    match seen.as_slice() {
        [] => Err(not_found),
        [id] => Ok((*id, true)),
        _ => anyhow::bail!("more than one seen here has the id {who}: give more of it"),
    }
}

/// Whether `typed` is the start of `id` in hex, at least 8 characters of it
/// (D180): a shorter start finds no one.
fn starts_id(typed: &str, id: &[u8; 32]) -> bool {
    let t = typed.trim().to_lowercase();
    t.len() >= 8 && t.bytes().all(|b| b.is_ascii_hexdigit()) && hex::encode(id).starts_with(&t)
}

/// `names`: every name this device knows `who` by, each with its source
/// and none merged into another (`contact.md#who-a-person-knows`, D141):
/// `who` a contact, or anyone else this device remembers having seen
/// (D148), or, with `group`, a member of that group. All of it: the
/// request's page is cut from it.
pub fn names(
    d: &Daemon,
    who: Ref<'_>,
    group: Option<Ref<'_>>,
) -> anyhow::Result<crate::api::NamesReply> {
    let (who, members, seen) = match group {
        Some(g) => {
            let (who, members) = crate::groups::member_id(d, g, who)?;
            (who, members, false)
        }
        None => {
            let (who, seen) = person_ref(d, who)?;
            (who, Vec::new(), seen)
        }
    };
    let core = d.core();
    let me = core
        .me()
        .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone"))?;
    let contacts = core.contacts();
    // Of a refused contact, `contact` false and "Someone", and nothing
    // else (D180).
    if account::refused(&contacts, &who) {
        return Ok(crate::api::NamesReply {
            asked_as: Vec::new(),
            contact: false,
            groups: Vec::new(),
            identity: crate::api::short_id(&who),
            introduced_as: Vec::new(),
            met: None,
            name: "Someone".into(),
            passed_on: Vec::new(),
            past_names: Vec::new(),
            petname: None,
            public_name: None,
            self_given: None,
            more: false,
            next: None,
        });
    }
    let n = core.names_of(&who);
    let called = |id: &[u8; 32]| crate::groups::name_of(&me, &contacts, &members, id);
    let claims = |all: &[([u8; 32], String)]| {
        let mut out: Vec<crate::api::Claim> = all
            .iter()
            .map(|(by, name)| crate::api::Claim {
                by: called(by),
                by_id: crate::api::short_id(by),
                name: name.clone(),
            })
            .collect();
        // in one order on every device, whatever order its spaces are in
        out.sort_by(|a, b| (a.by_id, &a.name).cmp(&(b.by_id, &b.name)));
        out.dedup();
        out
    };
    let group_names = crate::contacts::group_names(&core);
    let groups = crate::contacts::seen_in(&n, &group_names);
    // someone seen is shown as `contacts` shows them, and the name they
    // give themselves is the last one this device saw (D148)
    let (name, self_given) = if seen {
        let last = n.past_self_given.last().map(|s| s.name.clone());
        (crate::contacts::seen_name(&n, &groups), last)
    } else {
        // of a member who is no contact, the last name they gave
        // themselves, as `group-members` gives it (D283)
        let last = || n.past_self_given.last().map(|s| s.name.clone());
        (called(&who), n.self_given.clone().or_else(last))
    };
    Ok(crate::api::NamesReply {
        asked_as: claims(&n.asked_as),
        contact: n.contact,
        groups,
        identity: crate::api::short_id(&who),
        introduced_as: claims(&n.introduced_as),
        met: n
            .met
            .as_ref()
            .map(|m| crate::contacts::met_of(m, &contacts, &group_names)),
        name,
        passed_on: claims(&n.passed_on),
        past_names: n.past_self_given.iter().map(past_name).collect(),
        petname: n.petname.clone(),
        public_name: n.public_name.clone(),
        self_given,
        // the page says
        more: false,
        next: None,
    })
}

/// The same-name warning for `who` in a list, from `index`, worked out once
/// for the list ([`crate::core::Core::name_index`]): whoever else is
/// remembered by any of `names`, each match once. `None` where there are
/// none.
pub fn warning_for(
    index: &crate::core::NameIndex,
    who: &[u8; 32],
    names: &[&str],
) -> Option<Vec<crate::api::SameName>> {
    let mut keys: Vec<String> = Vec::new();
    let mut found: Vec<crate::core::NameMatch> = Vec::new();
    for name in names {
        let key = crate::core::match_key(name);
        if key.is_empty() || keys.contains(&key) {
            continue;
        }
        keys.push(key);
        found.extend(index.matches(who, name));
    }
    // ordered by identity, as one name's are
    found.sort_by_key(|m| m.identity);
    warning(found)
}

/// The same-name warning of the matches `found`, as the interface gives
/// it: a past self-given name that is also their name now is given once,
/// as theirs now. `None` where there are none.
pub fn warning(found: Vec<crate::core::NameMatch>) -> Option<Vec<crate::api::SameName>> {
    use crate::core::Source;
    // the name they give themselves now is among those seen, too: once
    let now: Vec<([u8; 32], String)> = found
        .iter()
        .filter(|m| m.source == Source::SelfGiven)
        .map(|m| (m.identity, m.name.clone()))
        .collect();
    let out: Vec<crate::api::SameName> = found
        .into_iter()
        .filter(|m| {
            !matches!(m.source, Source::PastSelfGiven(_))
                || !now.contains(&(m.identity, m.name.clone()))
        })
        .map(|m| {
            let short = crate::api::short_id;
            let (source, group, introducer, asker) = match &m.source {
                Source::Petname => ("petname", None, None, None),
                Source::SelfGiven => ("self-given", None, None, None),
                Source::PastSelfGiven(_) => ("past-self-given", None, None, None),
                Source::Group(g) => ("group", Some(*g), None, None),
                Source::Introducer(x) => ("introducer", None, Some(short(x)), None),
                Source::PassedOn(x) => ("passed-on", None, Some(short(x)), None),
                Source::PublicName => ("public-name", None, None, None),
                Source::Asker(x) => ("asker", None, None, Some(short(x))),
            };
            crate::api::SameName {
                asker,
                group,
                identity: short(&m.identity),
                introducer,
                name: m.name,
                source: source.into(),
            }
        })
        .collect();
    // in one order on every device, whatever order its spaces are held in:
    // by identity, then source, then which group, introducer or asker
    let rank = |source: &str| {
        let order = [
            "petname",
            "self-given",
            "public-name",
            "past-self-given",
            "group",
            "introducer",
            "passed-on",
            "asker",
        ];
        order
            .iter()
            .position(|x| *x == source)
            .unwrap_or(order.len())
    };
    let mut out = out;
    out.sort_by(|a, b| {
        let key = |m: &crate::api::SameName| {
            (m.identity, rank(&m.source), m.group, m.introducer, m.asker)
        };
        key(a).cmp(&key(b))
    });
    (!out.is_empty()).then_some(out)
}

/// [`same_name`], by name: `null` where there are none.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn same_name_by_name(d: &Daemon, who: &[u8; 32], name: &str) -> Json {
    warning_by_name(same_name(d, who, name))
}

/// A same-name warning, by name: `null` where there is none.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn warning_by_name(warning: Option<Vec<crate::api::SameName>>) -> Json {
    match warning {
        None => Json::Null,
        Some(all) => Json::Array(
            all.into_iter()
                .map(|m| {
                    json!({
                        "asker": m.asker.map(hex::encode),
                        "group": m.group.map(hex::encode),
                        "identity": hex::encode(m.identity),
                        "introducer": m.introducer.map(hex::encode),
                        "name": m.name,
                        "source": m.source,
                    })
                })
                .collect(),
        ),
    }
}

/// The file of the picture this person sees for a contact, where it is
/// here: their own for them, where they set one, and otherwise the one the
/// contact gives (D371).
pub fn picture(d: &Daemon, c: &ContactRecord) -> Option<String> {
    let p = match &c.picture {
        Some(own) => cached(d, own),
        None => crate::cards::given(d, c),
    };
    Some(p?.display().to_string())
}

/// Whether the picture [`picture`] gives for a contact is this person's own
/// for them; nothing where it gives none.
pub fn picture_own(c: &ContactRecord, shown: &Option<String>) -> Option<bool> {
    shown.as_ref().map(|_| c.picture.is_some())
}

/// Adds [`shown`] to an object describing a contact.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub fn with_shown(d: &Daemon, c: &ContactRecord, mut v: Json) -> Json {
    if let Some(o) = v.as_object_mut() {
        o.extend(shown(d, c));
    }
    v
}

/// Endings of the files pictures are kept in, by what their bytes say.
const ENDINGS: [&str; 5] = ["jpg", "png", "gif", "webp", "img"];

fn ending(head: &[u8]) -> &'static str {
    if head.starts_with(&[0xff, 0xd8, 0xff]) {
        "jpg"
    } else if head.starts_with(b"\x89PNG") {
        "png"
    } else if head.starts_with(b"GIF8") {
        "gif"
    } else if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WEBP" {
        "webp"
    } else {
        "img"
    }
}

/// The file on this device that holds a picture, if it is here.
fn cached(d: &Daemon, picture: &cardinal_encoding::Record) -> Option<PathBuf> {
    let b = BlobRef::from_record(picture).ok()?;
    let base = d.paths.pictures().join(hex::encode(b.id));
    ENDINGS
        .iter()
        .map(|e| base.with_extension(e))
        .find(|p| p.is_file())
}

/// Writes a picture out to its file, fetching from this person's devices
/// what is not here, with `fetch`.
fn write_cache<F: cardinal_blob::Fetch>(d: &Daemon, b: BlobRef, fetch: &F) -> anyhow::Result<()> {
    let dir = d.paths.pictures();
    std::fs::create_dir_all(&dir)?;
    let base = dir.join(hex::encode(b.id));
    let part = base.with_extension("part");
    let _ = std::fs::remove_file(&part);
    let mut out = std::fs::File::create(&part)?;
    let mut reader = BlobReader::new(&*d.store, fetch, b);
    let wrote = crate::contacts::write_out(&mut reader, &mut out);
    // On disk before it takes its name: after a crash a file under the
    // final name is whole, since it is never fetched again (review L1).
    let wrote = wrote.and_then(|w| out.sync_all().map(|()| w).map_err(Into::into));
    drop(out);
    if let Err(e) = wrote {
        let _ = std::fs::remove_file(&part);
        return Err(e);
    }
    let mut head = [0u8; 12];
    let n = {
        use std::io::Read;
        let mut f = std::fs::File::open(&part)?;
        f.read(&mut head)?
    };
    std::fs::rename(&part, base.with_extension(ending(&head[..n])))?;
    Ok(())
}

/// Where to read the file the person named for a picture: one on this
/// device's disk is read where it is; one of the one folder, such as
/// `People/Ana/beach.jpg`, is saved out first, and whoever asked removes it.
/// The second is whether it was.
pub(crate) async fn file_to_read(d: &Arc<Daemon>, from: &str) -> anyhow::Result<(PathBuf, bool)> {
    let on_disk = Path::new(from);
    if on_disk.is_absolute() && on_disk.is_file() {
        return Ok((on_disk.to_path_buf(), false));
    }
    let dir = d.paths.pictures();
    std::fs::create_dir_all(&dir)?;
    let r: [u8; 8] = cardinal_crypto::random_bytes();
    let tmp = dir.join(format!("incoming-{}", hex::encode(r)));
    let to = tmp.display().to_string();
    crate::onefolder::save(d, from, &to, None)
        .await
        .map_err(|e| anyhow::anyhow!("{from} is not a file here: {e:#}"))?;
    Ok((tmp, true))
}

/// Encodes a picture for the account space, with nothing in it that a camera
/// wrote beside it. One of a kind that cannot be taken apart here, such as a
/// HEIC, is kept as it is, for it goes to this person's devices alone; their
/// window makes another of it first where it can.
async fn encode_picture(
    d: &Arc<Daemon>,
    acc: &cardinal_space::SpaceId,
    from: &Path,
) -> anyhow::Result<cardinal_space::relationship::Attachment> {
    let size = std::fs::metadata(from).map(|m| m.len()).unwrap_or(0);
    anyhow::ensure!(
        size <= PICTURE_AT_MOST,
        "that file is too big for a picture ({} MB at most)",
        PICTURE_AT_MOST >> 20
    );
    let file =
        std::fs::read(from).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", from.display()))?;
    let bare = match photo::bare(&file) {
        Err(photo::Not::Taken) => file,
        bare => bare?,
    };
    let dir = d.paths.pictures();
    std::fs::create_dir_all(&dir)?;
    let r: [u8; 8] = cardinal_crypto::random_bytes();
    let at = dir.join(format!("chosen-{}", hex::encode(r)));
    std::fs::write(&at, bare)?;
    let paths = [at.display().to_string()];
    let encoded = crate::contacts::encode_attachments(d, acc, &paths).await;
    let _ = std::fs::remove_file(&at);
    encoded?
        .pop()
        .ok_or_else(|| anyhow::anyhow!("nothing was read"))
}

/// Sets this person's picture for a contact from a file: one of the one
/// folder, such as `People/Ana/beach.jpg`, or one on this device's disk.
/// It is copied into the account space, so it stays as it was whatever
/// happens to the file. An empty `from` clears it.
pub async fn set_picture(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    from: &str,
) -> anyhow::Result<ContactReply> {
    let contact = crate::contacts::find_ref(d, who)?;
    let acc = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let from = from.trim();
    if from.is_empty() {
        let ops = d
            .core()
            .contact_ops(&contact.identity, &[(account::PICTURE, None)]);
        d.write_and_push(&acc, ops)?;
        // theirs is shown from now on, where they give one
        return Ok(with_picture(d, who, contact));
    }
    let (path, saved) = file_to_read(d, from).await?;
    let encoded = encode_picture(d, &acc, &path).await;
    if saved {
        let _ = std::fs::remove_file(&path);
    }
    let attached = encoded?;
    let blob = BlobRef::from_record(&attached.blob)?;
    let d2 = d.clone();
    tokio::task::spawn_blocking(move || write_cache(&d2, blob, &NoFetch)).await??;
    let picture = Some(Value::Record(attached.blob));
    let ops = d
        .core()
        .contact_ops(&contact.identity, &[(account::PICTURE, picture)]);
    d.write_and_push(&acc, ops)?;
    Ok(with_picture(d, who, contact))
}

/// The contact `who`, `before` a change to their picture, as shown after.
fn with_picture(d: &Daemon, who: Ref<'_>, before: ContactRecord) -> ContactReply {
    let c = crate::contacts::find_ref(d, who).unwrap_or(before);
    let mut reply = ContactReply::new();
    reply.name = Some(c.petname.clone());
    reply.own = Some(c.own);
    reply.suggested = c.suggested.clone();
    reply.picture = self::picture(d, &c);
    reply.own_picture = picture_own(&c, &reply.picture);
    reply.their_picture = Some(crate::cards::gives(d, &c));
    reply
}

/// Sets this person's picture for a contact from a file: one of the one
/// folder, such as `People/Ana/beach.jpg`, or one on this device's disk.
/// It is copied into the account space, so it stays as it was whatever
/// happens to the file. An empty `from` clears it.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn set_picture_by_name(d: &Arc<Daemon>, who: &str, from: &str) -> anyhow::Result<Json> {
    let contact = crate::contacts::find_by_name(d, who)?;
    let acc = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let from = from.trim();
    if from.is_empty() {
        let ops = d
            .core()
            .contact_ops(&contact.identity, &[(account::PICTURE, None)]);
        d.write_and_push(&acc, ops)?;
        return Ok(with_picture_by_name(d, who, contact));
    }
    let (path, saved) = file_to_read(d, from).await?;
    let encoded = encode_picture(d, &acc, &path).await;
    if saved {
        let _ = std::fs::remove_file(&path);
    }
    let attached = encoded?;
    let blob = BlobRef::from_record(&attached.blob)?;
    let d2 = d.clone();
    tokio::task::spawn_blocking(move || write_cache(&d2, blob, &NoFetch)).await??;
    let picture = Some(Value::Record(attached.blob));
    let ops = d
        .core()
        .contact_ops(&contact.identity, &[(account::PICTURE, picture)]);
    d.write_and_push(&acc, ops)?;
    Ok(with_picture_by_name(d, who, contact))
}

/// [`with_picture`], by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
fn with_picture_by_name(d: &Daemon, who: &str, before: ContactRecord) -> Json {
    let c = crate::contacts::find_by_name(d, who).unwrap_or(before);
    let mut shown = shown_by_name(d, &c);
    let picture = self::picture(d, &c);
    shown.insert("own_picture".into(), json!(picture_own(&c, &picture)));
    shown.insert("their_picture".into(), json!(crate::cards::gives(d, &c)));
    Json::Object(shown)
}

/// When to ask again for a picture that could not be had: 10 s after the
/// first failure, twice as long after each one after, never more than 10
/// minutes (review L2: it was asked for at every change, several times a
/// second during a busy sync).
#[derive(Default)]
pub(crate) struct Backoff(std::collections::HashMap<[u8; 32], (std::time::Instant, Duration)>);

impl Backoff {
    pub(crate) fn due(&self, id: &[u8; 32], now: std::time::Instant) -> bool {
        self.0.get(id).is_none_or(|(next, _)| now >= *next)
    }

    pub(crate) fn failed(&mut self, id: [u8; 32], now: std::time::Instant) {
        let wait = self.0.get(&id).map_or(Duration::from_secs(10), |(_, w)| {
            (*w * 2).min(Duration::from_secs(600))
        });
        self.0.insert(id, (now + wait, wait));
    }

    pub(crate) fn got(&mut self, id: &[u8; 32]) {
        self.0.remove(id);
    }
}

/// Keeps a file on this device for each contact's picture, fetching it
/// from this person's other devices, and tells windows when one arrives.
pub fn start(d: Arc<Daemon>) {
    tokio::spawn(async move {
        let mut changed = d.changed.subscribe();
        let mut backoff = Backoff::default();
        loop {
            let missing: Vec<BlobRef> = {
                let contacts = d.core().contacts();
                contacts
                    .iter()
                    .filter_map(|c| c.picture.as_ref())
                    .filter(|r| cached(&d, r).is_none())
                    .filter_map(|r| BlobRef::from_record(r).ok())
                    .filter(|b| backoff.due(&b.id, std::time::Instant::now()))
                    .collect()
            };
            let mut got = false;
            for b in missing {
                let id = b.id;
                let d2 = d.clone();
                let done = tokio::task::spawn_blocking(move || {
                    let fetcher = Fetcher::new(&d2, Priority::Interactive);
                    write_cache(&d2, b, &fetcher)
                })
                .await;
                match done {
                    Ok(Ok(())) => {
                        got = true;
                        backoff.got(&id);
                    }
                    Ok(Err(e)) => {
                        tracing::debug!("fetching a picture: {e:#}");
                        backoff.failed(id, std::time::Instant::now());
                    }
                    Err(e) => {
                        tracing::debug!("fetching a picture: {e}");
                        backoff.failed(id, std::time::Instant::now());
                    }
                }
            }
            if got {
                d.bump();
                // the change this makes is this task's own
                changed.borrow_and_update();
            }
            if *d.stopping.borrow() {
                return;
            }
            let wait = tokio::time::sleep(Duration::from_secs(30));
            tokio::select! {
                r = changed.changed() => if r.is_err() { return },
                _ = wait => {}
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// D181: a name that travels is refused to be written when longer than
    /// 256 bytes of UTF-8, never cut.
    #[test]
    fn a_name_that_travels_is_at_most_256_bytes() {
        assert!(travels(&"é".repeat(128)).is_ok());
        let e = travels(&("é".repeat(128) + "a")).unwrap_err().to_string();
        assert!(e.contains("257 bytes") && e.contains("shorter"), "{e}");
    }

    /// A picture no device can give is asked for again later and later, not
    /// at every change: 10 s, then twice as long each time, up to 10 min;
    /// one that arrives is forgotten.
    #[test]
    fn a_picture_nobody_has_is_asked_for_less_and_less() {
        let mut b = Backoff::default();
        let id = [7u8; 32];
        let t0 = Instant::now();
        assert!(b.due(&id, t0));
        b.failed(id, t0);
        assert!(!b.due(&id, t0 + Duration::from_secs(9)));
        assert!(b.due(&id, t0 + Duration::from_secs(10)));
        let t1 = t0 + Duration::from_secs(10);
        b.failed(id, t1);
        assert!(!b.due(&id, t1 + Duration::from_secs(19)));
        assert!(b.due(&id, t1 + Duration::from_secs(20)));
        let mut t = t1;
        for _ in 0..20 {
            b.failed(id, t);
            t += Duration::from_secs(600);
        }
        assert!(b.due(&id, t));
        b.failed(id, t);
        assert!(!b.due(&id, t + Duration::from_secs(599)));
        b.got(&id);
        assert!(b.due(&id, t));
    }
}

// ---- The handlers as they were by name ----
//
// What main had, whole, kept only to show that the typed handlers send the
// same bytes (`control::typed::answering`, `api/same_bytes.rs`), and to
// measure the two. They go with the way by name.

/// `me` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn me_by_name(d: &Arc<Daemon>, name: Option<&str>) -> anyhow::Result<Json> {
    let Some(name) = name else {
        let set = d.core().self_name();
        let name = my_name(d);
        return Ok(json!({"name": name, "set": set.is_some()}));
    };
    let name = name.trim();
    anyhow::ensure!(!name.is_empty(), "a name cannot be empty");
    anyhow::ensure!(!name.contains('\n'), "a name is one line");
    set_name(d, name)?;
    Ok(json!({"name": name, "set": true}))
}

/// `shown` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn shown_by_name(d: &Daemon, c: &ContactRecord) -> serde_json::Map<String, Json> {
    let mut m = serde_json::Map::new();
    m.insert("name".into(), json!(c.petname));
    m.insert("own".into(), json!(c.own));
    m.insert("suggested".into(), json!(c.suggested));
    if let Some(p) = picture(d, c) {
        m.insert("picture".into(), json!(p));
    }
    m
}
