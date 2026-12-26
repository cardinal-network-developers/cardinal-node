//! On-or-off settings kept in the person's account (`profiles.md#account`,
//! kind 6: `1: name, 2: value`), so that each holds on every device of
//! theirs: asking routers (D76) and read markers.
//!
//! A setting is on unless a node of that name says false, in any of its
//! values: where two devices set it at once, off and on, it is off.

use std::sync::Arc;

use cardinal_encoding::{Record, Value};
use cardinal_space::account;
use cardinal_space::entry::{NodeKind, SpaceOp};
use cardinal_space::ROOT;
#[cfg(any(test, debug_assertions, feature = "by-name"))]
use serde_json::{json, Value as Json};

use crate::core::Core;
use crate::daemon::Daemon;

/// The setting that lets others see what this person has read
/// (`profiles.md#relationship`, "Read markers are the person's to give").
pub const READ_MARKERS: &str = "read markers";

fn nodes<'a>(
    state: &'a cardinal_space::State,
    name: &'a str,
) -> impl Iterator<Item = &'a cardinal_space::Node> + 'a {
    state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(account::SETTING) && !n.deleted)
        .filter(move |n| n.field(1).and_then(Value::as_text) == Some(name))
}

/// Whether the setting `name` is on.
pub fn on(state: &cardinal_space::State, name: &str) -> bool {
    let off = nodes(state, name)
        .flat_map(|n| n.values(2).iter())
        .any(|v| v.value.as_ref().and_then(Value::as_bool) == Some(false));
    !off
}

/// What sets `name`: a `set` on each node of that name, or a new node.
pub fn set_ops(state: &cardinal_space::State, name: &str, on: bool) -> Vec<SpaceOp> {
    let ids: Vec<_> = nodes(state, name).map(|n| n.id).collect();
    if ids.is_empty() {
        let fields = Record::new().with(1, name).with(2, on);
        return vec![SpaceOp::create(
            NodeKind::Uint(account::SETTING),
            ROOT,
            name,
            fields,
        )];
    }
    ids.into_iter()
        .map(|n| account::set_field(n, 2, on))
        .collect()
}

/// Whether this person's devices create and move read markers: on unless
/// they turned it off.
pub fn read_markers_on(core: &Core) -> bool {
    let acc = core.account().and_then(|a| a.space.as_ref());
    acc.is_none_or(|a| on(a.state(), READ_MARKERS))
}

/// `read-markers`: whether others see what this person has read, and with
/// `on`, the person's answer, for every device of theirs.
pub fn read_markers(
    d: &Arc<Daemon>,
    set: Option<bool>,
) -> anyhow::Result<crate::api::ReadMarkersReply> {
    if let Some(want) = set {
        let (account, ops) = {
            let core = d.core();
            let acc = core
                .account()
                .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
            let st = acc
                .space
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("the account space is not open yet"))?
                .state();
            (acc.id, set_ops(st, READ_MARKERS, want))
        };
        d.write_and_push(&account, ops)?;
    }
    Ok(crate::api::ReadMarkersReply {
        on: read_markers_on(&d.core()),
    })
}

/// `copies`: how many copies the person wants (`blobs.md#how-many-copies`,
/// D329), and with a number, or `unset`, their answer, for every device of
/// theirs.
pub fn copies(
    d: &Arc<Daemon>,
    a: &crate::api::CopiesArgs,
) -> anyhow::Result<crate::api::CopiesReply> {
    let space = match a.space.as_ref() {
        None => None,
        Some(s) => Some(crate::control::space_held_ref(d, s.as_ref())?),
    };
    let unset = a.unset == Some(true);
    anyhow::ensure!(
        !unset || (a.copies.is_none() && a.away.is_none()),
        "give a number, or say that there is none, not both"
    );
    anyhow::ensure!(
        a.copies != Some(0),
        "there is at least one copy: the one you have"
    );
    anyhow::ensure!(
        space.is_none() || a.away.is_none(),
        "how many copies are on other people's devices is one number for all your files"
    );
    let (account, ops) = {
        let core = d.core();
        let acc = core
            .account()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        let st = acc
            .space
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("the account space is not open yet"))?
            .state();
        let mut ops = Vec::new();
        match space {
            Some(s) if unset || a.copies.is_some() => {
                ops = account::set_space_copies_ops(st, &s, a.copies);
                anyhow::ensure!(!ops.is_empty(), "a number cannot be given for that space");
            }
            Some(_) => {}
            None => {
                for (name, value) in [(account::COPIES, a.copies), (account::COPIES_AWAY, a.away)] {
                    if unset || value.is_some() {
                        ops.extend(account::set_copies_ops(st, name, value));
                    }
                }
            }
        }
        (acc.id, ops)
    };
    if !ops.is_empty() {
        d.write_and_push(&account, ops)?;
        // what is short now is made up for, or said
        d.bump();
    }
    let core = d.core();
    let said = crate::keeping::asked(&core);
    let acc = core.account().and_then(|a| a.space.as_ref());
    Ok(crate::api::CopiesReply {
        away: said.away.unwrap_or(crate::keeping::COPIES_AWAY),
        away_chosen: said.away.is_none(),
        copies: said.copies.unwrap_or(crate::keeping::COPIES),
        copies_chosen: said.copies.is_none(),
        space_copies: space.and_then(|s| acc.and_then(|a| account::space_copies(a.state(), &s))),
    })
}

/// [`read_markers`] as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub fn read_markers_by_name(d: &Arc<Daemon>, set: Option<bool>) -> anyhow::Result<Json> {
    if let Some(want) = set {
        let (account, ops) = {
            let core = d.core();
            let acc = core
                .account()
                .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
            let st = acc
                .space
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("the account space is not open yet"))?
                .state();
            (acc.id, set_ops(st, READ_MARKERS, want))
        };
        d.write_and_push(&account, ops)?;
    }
    Ok(json!({"on": read_markers_on(&d.core())}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{typed::Reference, CopiesArgs};

    /// `blobs.md#how-many-copies`: where nothing is written the software
    /// chooses, and says so; and a number can be given, for everything or
    /// for one space, and taken back.
    #[tokio::test]
    async fn how_many_copies_is_the_persons_to_say() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let ask = |a: CopiesArgs| {
            let r = copies(&d, &a)?;
            anyhow::Ok((
                r.copies,
                r.copies_chosen,
                r.away,
                r.away_chosen,
                r.space_copies,
            ))
        };
        let nothing = CopiesArgs::new;
        assert_eq!(ask(nothing()).unwrap(), (2, true, 1, true, None));
        let three = CopiesArgs {
            copies: Some(3),
            away: Some(0),
            ..nothing()
        };
        assert_eq!(ask(three).unwrap(), (3, false, 0, false, None));
        let files = d.core().files_id().unwrap();
        let of = |copies, unset| CopiesArgs {
            space: Some(Reference::Typed(hex::encode(files))),
            copies,
            unset,
            ..nothing()
        };
        assert_eq!(ask(of(None, None)).unwrap().4, None);
        assert_eq!(
            ask(of(Some(1), None)).unwrap(),
            (3, false, 0, false, Some(1))
        );
        assert_eq!(ask(of(None, Some(true))).unwrap().4, None);
        let unset = CopiesArgs {
            unset: Some(true),
            ..nothing()
        };
        assert_eq!(ask(unset).unwrap(), (2, true, 1, true, None));
        // none at all is no number of copies, and nothing else is guessed at
        assert!(ask(of(Some(0), None)).is_err());
        assert!(ask(of(Some(2), Some(true))).is_err());
        let both = CopiesArgs {
            away: Some(1),
            ..of(None, None)
        };
        assert!(ask(both).is_err());
        assert_eq!(ask(nothing()).unwrap(), (2, true, 1, true, None));
    }
}
