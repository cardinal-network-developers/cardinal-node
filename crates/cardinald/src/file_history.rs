//! The history of the one folder's files: every earlier version of a file,
//! and what was deleted from a folder, with bringing either back
//! (`profiles.md#mapping-to-a-disk-guidance`). A version comes back as a
//! `set` of the old value, a deleted file or folder as a `restore` of its
//! node (`state.md#deletion-yields-to-concurrent-work`). Paths are those of
//! the one folder, as `files` takes them, so the shared folders in `People`
//! and `Groups` have their history as the person's own files do.

use std::collections::HashSet;
use std::sync::Arc;

use cardinal_identity::EntryId;
use cardinal_link::Priority;
use cardinal_space::files::{Content, FileKind, Files};
use cardinal_space::{account, group, NodeId, Space, SpaceId, SpaceOp};
#[cfg(any(test, debug_assertions, feature = "by-name"))]
use serde_json::{json, Value as Json};

use crate::core::Core;
use crate::daemon::Daemon;
use crate::fetch::{Fetcher, Others};
use crate::onefolder::{self, At, Place};

/// One content version of a file: the entry that wrote it, and its content.
pub struct Written {
    /// The entry.
    pub entry: EntryId,
    /// Its author's clock.
    pub time: Option<u64>,
    /// The identity that wrote it.
    pub author: [u8; 32],
    /// The device key that signed it.
    pub device: [u8; 32],
    /// What it wrote, if anything.
    pub content: Option<Content>,
}

/// The content versions of a node, oldest first: version `n` of `history`
/// is the `n`th, from 1. Each is there once, however often a save of
/// another version wrote it again (D383).
pub fn versions(sp: &Space, node: &NodeId) -> Vec<Written> {
    let ever = Files::new(sp).ever(node).into_iter();
    ever.map(|v| Written {
        entry: v.entry,
        time: v.time,
        author: v.author,
        device: v.device,
        content: v.content,
    })
    .collect()
}

/// The content versions of a node in `space`, oldest first, as one: those
/// of the history of each space it succeeds, the earliest first, then its
/// own (`spaces.md#what-comes-across`, "History"). Node ids carry over, so
/// the node is the same one there. A space's history is the causal past of
/// the `succeed` that ended it: what arrived there outside it is not shown
/// as history.
pub fn versions_behind(core: &Core, space: &SpaceId, node: &NodeId) -> Vec<Written> {
    let chain = core.chain(space);
    let mut out = Vec::new();
    for i in (1..chain.len()).rev() {
        let (old, next) = (&chain[i], &chain[i - 1]);
        let Some(o) = core.spaces.get(old).and_then(|h| h.space.as_ref()) else {
            continue;
        };
        let ends = o.succeeds_naming(next);
        let history = o.dag().ancestors_of(&ends);
        out.extend(
            versions(o, node)
                .into_iter()
                .filter(|w| history.contains(&w.entry)),
        );
    }
    if let Some(sp) = core.spaces.get(space).and_then(|h| h.space.as_ref()) {
        out.extend(versions(sp, node));
    }
    out
}

/// Version `version` (from 1) of the node, as [`versions_behind`] numbers
/// them, or why there is none.
pub fn version_of(
    core: &Core,
    space: &SpaceId,
    node: &NodeId,
    path: &str,
    version: u64,
) -> anyhow::Result<Content> {
    let mut vs = versions_behind(core, space, node);
    let n = vs.len();
    if version == 0 || version as usize > n {
        anyhow::bail!("{path} has versions 1 to {n}: its history lists them");
    }
    vs.swap_remove(version as usize - 1)
        .content
        .ok_or_else(|| anyhow::anyhow!("version {version} of {path} has no content"))
}

/// Something in a space, by its path in the one folder.
fn in_space(d: &Daemon, path: &str) -> anyhow::Result<At> {
    match onefolder::resolve(d, path)? {
        Place::In(at) => Ok(at),
        Place::Category(c) => anyhow::bail!("{c} lists shared folders; it has no history"),
    }
}

/// What this person calls whoever wrote something in `at`'s space: a
/// contact's petname, or in a group what the group calls them.
fn person(core: &crate::core::Core, sp: &Space, at: &At, who: &[u8; 32]) -> String {
    let contacts = core.contacts();
    let me = core.identity.as_ref().map(|i| i.id()).unwrap_or_default();
    if at.shared.as_ref().and_then(|s| s.group()).is_some() {
        return crate::groups::name_of(&me, &contacts, &group::members(sp), who);
    }
    contacts
        .iter()
        .find(|c| &c.identity == who)
        .map(|c| c.petname.clone())
        .unwrap_or_else(|| account::short_key(who))
}

/// The versions of a file of the one folder, oldest first.
pub fn history(d: &Daemon, path: &str) -> anyhow::Result<crate::api::HistoryReply> {
    let at = in_space(d, path)?;
    let core = d.core();
    let names = core.device_names();
    let me = core.identity.as_ref().map(|i| i.id());
    let sp = onefolder::open(&core, &at.space)?;
    let current: HashSet<EntryId> = Files::new(sp)
        .content(&at.node)
        .iter()
        .map(|v| v.entry)
        .collect();
    let versions = versions_behind(&core, &at.space, &at.node)
        .iter()
        .enumerate()
        .map(|(i, w)| crate::api::Version {
            by: (Some(w.author) != me).then(|| person(&core, sp, &at, &w.author)),
            current: Some(current.contains(&w.entry)),
            device: names
                .get(&w.device)
                .cloned()
                .unwrap_or_else(|| account::short_key(&w.device)),
            // whether its content is on this device (`cleanup.rs`)
            here: Some(match &w.content {
                Some(Content::Blob(b)) => {
                    cardinal_blob::ObjectStore::has(&*d.store, &b.id).unwrap_or(false)
                }
                _ => true,
            }),
            size: w.content.as_ref().map(|c| c.size()),
            time: w.time,
            version: Some(i as u64 + 1),
        })
        .collect();
    Ok(crate::api::HistoryReply {
        path: path.to_owned(),
        versions,
        // the page says
        more: false,
        next: None,
    })
}

/// Saves what is pending in the mounted folder, so that what is written
/// next descends from it.
async fn flush_mount(d: &Arc<Daemon>) -> anyhow::Result<()> {
    let d2 = d.clone();
    tokio::task::spawn_blocking(move || {
        let m = d2.mount.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = m.as_ref() {
            let _ = m.flush();
        }
    })
    .await?;
    Ok(())
}

/// Brings back an earlier version of a file: a save of the old value, over
/// the version that `path` names.
pub async fn restore(
    d: &Arc<Daemon>,
    path: &str,
    version: u64,
) -> anyhow::Result<crate::api::RestoreReply> {
    flush_mount(d).await?;
    let at = in_space(d, path)?;
    anyhow::ensure!(at.kind == FileKind::File, "{path} is not a file");
    let content = {
        let core = d.core();
        version_of(&core, &at.space, &at.node, path, version)?
    };
    // Its content may have been freed here (`cleanup.rs`): get all of it
    // first, or the restored file could not be read.
    if let Content::Blob(b) = &content {
        let (d2, b, others) = (d.clone(), crate::fetch::blob_ref(b), at.others());
        let missing =
            tokio::task::spawn_blocking(move || held_or_fetched(&d2, b, others)).await??;
        if missing > 0 {
            anyhow::bail!(
                "version {version} of {path} is no longer kept: this device freed it, and no \
                 device online now has all of it"
            );
        }
    }
    d.write_and_push_with(&at.space, |core| {
        let files = onefolder::files_of(core, &at.space)?;
        Ok(Some(onefolder::save_ops(&files, &at, &content)))
    })?;
    Ok(crate::api::RestoreReply {
        path: path.to_owned(),
        version,
    })
}

/// The deleted children of a folder of the one folder, by name: files,
/// folders and links whose own node is deleted. What a deleted folder
/// holds comes back with it, and is not listed.
fn deleted_in(sp: &Space, at: &At) -> Vec<NodeId> {
    let f = Files::new(sp);
    let kinds = f.kinds();
    sp.state()
        .children(&at.node)
        .into_iter()
        .filter(|n| n.deleted && kinds.file_kind(n.kind) != FileKind::Other)
        .map(|n| n.id)
        .collect()
}

/// The files and folders deleted from the folder at `path` that can be
/// had back, the most recently deleted first. A name beginning with a dot is
/// left out unless `hidden` asks for it: such names are mostly what
/// programs make and remove again, as a lock file is (D91).
pub fn deleted(d: &Daemon, path: &str, hidden: bool) -> anyhow::Result<crate::api::DeletedReply> {
    let at = onefolder::folder(d, path)?;
    let core = d.core();
    let names = core.device_names();
    let me = core.identity.as_ref().map(|i| i.id());
    let sp = onefolder::open(&core, &at.space)?;
    let f = Files::new(sp);
    let st = sp.state();
    let mut out: Vec<(Option<u64>, crate::api::DeletedFile)> = Vec::new();
    for id in deleted_in(sp, &at) {
        let Some(n) = st.node(&id) else { continue };
        if !hidden && n.name.starts_with('.') {
            continue;
        }
        let kind = f.kinds().file_kind(n.kind);
        let mut v = cardinal_interface::new!(crate::api::DeletedFile {
            folder: kind == FileKind::Folder,
            id,
            name: n.name.clone()
        });
        if kind == FileKind::File {
            v.size = f.stat(&id).and_then(|s| s.size);
        }
        // when, and by whom: the entry whose delete took it
        let by = sp.state().deleted_in(n).and_then(|e| sp.entry(&e));
        let time = by.and_then(|e| e.time());
        if let Some(e) = by {
            v.time = time;
            let mine = Some(e.author()) == me;
            v.mine = Some(mine);
            v.by = Some(if mine {
                names
                    .get(&sp.device_of(e))
                    .cloned()
                    .unwrap_or_else(|| account::short_key(&sp.device_of(e)))
            } else {
                person(&core, sp, &at, &e.author())
            });
        }
        out.push((time, v));
    }
    // the most recently deleted first; those with no time last
    out.sort_by(|(a, x), (b, y)| {
        b.cmp(a)
            .then_with(|| x.name.cmp(&y.name))
            .then_with(|| x.id.cmp(&y.id))
    });
    Ok(crate::api::DeletedReply {
        files: out.into_iter().map(|(_, v)| v).collect(),
        path: path.to_owned(),
        // the page says
        more: false,
        next: None,
    })
}

/// Brings back a deleted file, folder or link: a `restore` of its node,
/// which brings back what the same delete took beneath it. `path` is the
/// folder and the name it had; `id`, as `deleted` gives it or the start of
/// it, picks one where more than one of that name was deleted there. Back
/// beside another of its name, it is shown as the folder shows any two
/// nodes of one name, and the reply says the path it is shown at.
pub async fn undelete(
    d: &Arc<Daemon>,
    path: &str,
    id: Option<crate::api::Ref<'_>>,
) -> anyhow::Result<crate::api::UndeleteReply> {
    flush_mount(d).await?;
    let (parent, name) = onefolder::split_last(path)?;
    let at = onefolder::folder(d, &parent)?;
    let node = {
        let core = d.core();
        let sp = onefolder::open(&core, &at.space)?;
        let st = sp.state();
        let named: Vec<NodeId> = deleted_in(sp, &at)
            .into_iter()
            .filter(|n| st.node(n).is_some_and(|n| n.name == name))
            .collect();
        let picked: Vec<NodeId> = match id {
            None => named,
            Some(asked) => {
                let (exact, hex_given) = match asked {
                    crate::api::Ref::Id(h) => (true, h.hex().to_ascii_lowercase()),
                    crate::api::Ref::Typed(h) => (false, h.to_ascii_lowercase()),
                };
                anyhow::ensure!(!hex_given.is_empty(), "name the id to bring back");
                named
                    .into_iter()
                    .filter(|n| {
                        let h = hex::encode(n);
                        if exact {
                            h == hex_given
                        } else {
                            h.starts_with(&hex_given)
                        }
                    })
                    .collect()
            }
        };
        match picked.as_slice() {
            [one] => *one,
            [] if id.is_some() => anyhow::bail!(
                "no deleted {name} in {} has that id: see what was deleted there",
                shown_folder(&parent)
            ),
            [] => anyhow::bail!(
                "nothing named {name} was deleted in {}: see what was deleted there",
                shown_folder(&parent)
            ),
            more => anyhow::bail!(
                "{} deleted items in {} were named {name}: say which by its id, as the list \
                 of what was deleted there gives it",
                more.len(),
                shown_folder(&parent)
            ),
        }
    };
    d.write_and_push(&at.space, vec![SpaceOp::restore(node)])?;
    // where it is shown now
    let shown = {
        let core = d.core();
        let sp = onefolder::open(&core, &at.space)?;
        let entries = Files::new(sp).list(&at.node);
        entries
            .into_iter()
            .find(|e| e.node == node && e.conflict_version.is_none())
            .map(|e| e.name)
            .unwrap_or(name)
    };
    let path = if parent.is_empty() {
        shown
    } else {
        format!("{parent}/{shown}")
    };
    Ok(crate::api::UndeleteReply { id: node, path })
}
/// Brings back a deleted file, folder or link: a `restore` of its node,
/// which brings back what the same delete took beneath it. `path` is the
/// folder and the name it had; `id`, as `deleted` gives it or the start of
/// it, picks one where more than one of that name was deleted there. Back
/// beside another of its name, it is shown as the folder shows any two
/// nodes of one name, and the reply says the path it is shown at.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn undelete_by_name(
    d: &Arc<Daemon>,
    path: &str,
    id: Option<&str>,
) -> anyhow::Result<Json> {
    flush_mount(d).await?;
    let (parent, name) = onefolder::split_last(path)?;
    let at = onefolder::folder(d, &parent)?;
    let node = {
        let core = d.core();
        let sp = onefolder::open(&core, &at.space)?;
        let st = sp.state();
        let named: Vec<NodeId> = deleted_in(sp, &at)
            .into_iter()
            .filter(|n| st.node(n).is_some_and(|n| n.name == name))
            .collect();
        let picked: Vec<NodeId> = match id {
            None => named,
            Some(asked) => {
                let (exact, hex_given) = match crate::api::reference(asked) {
                    crate::api::Ref::Id(h) => (true, h.hex().to_ascii_lowercase()),
                    crate::api::Ref::Typed(h) => (false, h.to_ascii_lowercase()),
                };
                anyhow::ensure!(!hex_given.is_empty(), "name the id to bring back");
                named
                    .into_iter()
                    .filter(|n| {
                        let h = hex::encode(n);
                        if exact {
                            h == hex_given
                        } else {
                            h.starts_with(&hex_given)
                        }
                    })
                    .collect()
            }
        };
        match picked.as_slice() {
            [one] => *one,
            [] if id.is_some() => anyhow::bail!(
                "no deleted {name} in {} has that id: see what was deleted there",
                shown_folder(&parent)
            ),
            [] => anyhow::bail!(
                "nothing named {name} was deleted in {}: see what was deleted there",
                shown_folder(&parent)
            ),
            more => anyhow::bail!(
                "{} deleted items in {} were named {name}: say which by its id, as the list \
                 of what was deleted there gives it",
                more.len(),
                shown_folder(&parent)
            ),
        }
    };
    d.write_and_push(&at.space, vec![SpaceOp::restore(node)])?;
    // where it is shown now
    let shown = {
        let core = d.core();
        let sp = onefolder::open(&core, &at.space)?;
        let entries = Files::new(sp).list(&at.node);
        entries
            .into_iter()
            .find(|e| e.node == node && e.conflict_version.is_none())
            .map(|e| e.name)
            .unwrap_or(name)
    };
    let path = if parent.is_empty() {
        shown
    } else {
        format!("{parent}/{shown}")
    };
    Ok(json!({"path": path, "id": hex::encode(node)}))
}

fn shown_folder(parent: &str) -> &str {
    if parent.is_empty() {
        "your files"
    } else {
        parent
    }
}

/// Makes sure every object of `b` is on this device, fetching what is
/// missing from the person's online devices, and those of `others` where
/// it is theirs too (blocking). Returns how many objects are still missing.
pub fn held_or_fetched(
    d: &Arc<Daemon>,
    b: cardinal_blob::BlobRef,
    others: Option<Others>,
) -> anyhow::Result<usize> {
    use cardinal_blob::{BlobReader, Fetch, ObjectStore};
    let fetcher = Fetcher::from_others(d, Priority::Interactive, others);
    // Listing fetches and keeps the indexes.
    let mut chunks = Vec::new();
    let listed = BlobReader::new(d.store.clone(), &fetcher, b).for_each_entry(|e, chunk| {
        if chunk {
            chunks.push(e.id)
        }
    });
    if listed.is_err() {
        return Ok(1);
    }
    let mut missing: Vec<[u8; 32]> = Vec::new();
    for id in chunks {
        if !d.store.has(&id)? {
            missing.push(id);
        }
    }
    for batch in missing.chunks(256) {
        for (id, ct) in fetcher.fetch(batch)? {
            if blake3::hash(&ct).as_bytes() == &id {
                d.store.put(&id, &ct)?;
            }
        }
    }
    let mut left = 0;
    for id in &missing {
        if !d.store.has(id)? {
            left += 1;
        }
    }
    Ok(left)
}

// ---- The handlers as they were by name ----
//
// What main had, whole, kept only to show that the typed handlers send the
// same bytes (`control::typed::answering`, `api/same_bytes.rs`), and to
// measure the two. They go with the way by name.

/// `restore` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn restore_by_name(d: &Arc<Daemon>, path: &str, version: u64) -> anyhow::Result<Json> {
    flush_mount(d).await?;
    let at = in_space(d, path)?;
    anyhow::ensure!(at.kind == FileKind::File, "{path} is not a file");
    let content = {
        let core = d.core();
        version_of(&core, &at.space, &at.node, path, version)?
    };
    // Its content may have been freed here (`cleanup.rs`): get all of it
    // first, or the restored file could not be read.
    if let Content::Blob(b) = &content {
        let (d2, b, others) = (d.clone(), crate::fetch::blob_ref(b), at.others());
        let missing =
            tokio::task::spawn_blocking(move || held_or_fetched(&d2, b, others)).await??;
        if missing > 0 {
            anyhow::bail!(
                "version {version} of {path} is no longer kept: this device freed it, and no \
                 device online now has all of it"
            );
        }
    }
    d.write_and_push_with(&at.space, |core| {
        let files = onefolder::files_of(core, &at.space)?;
        Ok(Some(onefolder::save_ops(&files, &at, &content)))
    })?;
    Ok(json!({"path": path, "version": version}))
}

/// `history` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn history_by_name(d: &Daemon, path: &str) -> anyhow::Result<Json> {
    let at = in_space(d, path)?;
    let core = d.core();
    let names = core.device_names();
    let me = core.identity.as_ref().map(|i| i.id());
    let sp = onefolder::open(&core, &at.space)?;
    let current: HashSet<EntryId> = Files::new(sp)
        .content(&at.node)
        .iter()
        .map(|v| v.entry)
        .collect();
    let list: Vec<Json> = versions_behind(&core, &at.space, &at.node)
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let mut v = json!({
                "version": i + 1,
                "time": w.time,
                "device": names.get(&w.device).cloned()
                    .unwrap_or_else(|| account::short_key(&w.device)),
                "size": w.content.as_ref().map(|c| c.size()),
                "current": current.contains(&w.entry),
                // whether its content is on this device (`cleanup.rs`)
                "here": match &w.content {
                    Some(Content::Blob(b)) => {
                        cardinal_blob::ObjectStore::has(&*d.store, &b.id).unwrap_or(false)
                    }
                    _ => true,
                },
            });
            if Some(w.author) != me {
                v["by"] = json!(person(&core, sp, &at, &w.author));
            }
            v
        })
        .collect();
    Ok(json!({"path": path, "versions": list}))
}

/// `deleted` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn deleted_by_name(d: &Daemon, path: &str, hidden: bool) -> anyhow::Result<Json> {
    let at = onefolder::folder(d, path)?;
    let core = d.core();
    let names = core.device_names();
    let me = core.identity.as_ref().map(|i| i.id());
    let sp = onefolder::open(&core, &at.space)?;
    let f = Files::new(sp);
    let st = sp.state();
    let mut out: Vec<(Option<u64>, Json)> = Vec::new();
    for id in deleted_in(sp, &at) {
        let Some(n) = st.node(&id) else { continue };
        if !hidden && n.name.starts_with('.') {
            continue;
        }
        let kind = f.kinds().file_kind(n.kind);
        let mut v = json!({
            "id": hex::encode(id),
            "name": n.name,
            "folder": kind == FileKind::Folder,
        });
        if kind == FileKind::File {
            v["size"] = json!(f.stat(&id).and_then(|s| s.size));
        }
        // when, and by whom: the entry whose delete took it
        let by = sp.state().deleted_in(n).and_then(|e| sp.entry(&e));
        let time = by.and_then(|e| e.time());
        if let Some(e) = by {
            v["time"] = json!(time);
            let mine = Some(e.author()) == me;
            v["mine"] = json!(mine);
            v["by"] = json!(if mine {
                names
                    .get(&sp.device_of(e))
                    .cloned()
                    .unwrap_or_else(|| account::short_key(&sp.device_of(e)))
            } else {
                person(&core, sp, &at, &e.author())
            });
        }
        out.push((time, v));
    }
    // the most recently deleted first; those with no time last
    out.sort_by(|(a, x), (b, y)| {
        b.cmp(a)
            .then_with(|| x["name"].as_str().cmp(&y["name"].as_str()))
            .then_with(|| x["id"].as_str().cmp(&y["id"].as_str()))
    });
    let files: Vec<Json> = out.into_iter().map(|(_, v)| v).collect();
    Ok(json!({"path": path, "files": files}))
}
