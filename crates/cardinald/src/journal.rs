//! The person's journal as the service tends it (`profiles.md#journal`,
//! D235–D238; [`crate::core::Core::journal_id`] and the rest are the
//! core's).

use std::sync::Arc;

use cardinal_space::SpaceId;

use crate::daemon::Daemon;

/// Pushes what the core wrote, space by space.
fn push(d: &Arc<Daemon>, written: crate::core::Written) {
    for (space, bytes) in written {
        d.push(&space, vec![bytes]);
    }
    d.bump();
}

/// Writes `ops`, made from the journal's state as it stands, to the
/// person's journal ([`crate::core::Core::write_journal`]), and pushes
/// what was written. An error where the journal is not here yet.
pub fn write(
    d: &Arc<Daemon>,
    ops: impl FnOnce(&cardinal_space::State) -> Vec<cardinal_space::SpaceOp>,
) -> anyhow::Result<()> {
    let written = d.core().write_journal(ops)?;
    push(d, written);
    Ok(())
}

/// Whether a journal read here names `space` ([`cardinal_space::journal::forget_space_ops`]).
pub(crate) fn names(core: &crate::core::Core, space: &SpaceId) -> bool {
    let states = core.journal_states().into_iter();
    let mut ops = states.map(|st| cardinal_space::journal::forget_space_ops(st, space));
    ops.any(|ops| !ops.is_empty())
}

/// Starts the journal again (`profiles.md#journal`, "Starting it again"):
/// a new journal holding only the current state, named in the account in
/// place of the old one, which is dropped. `journal-replace` (229 †,
/// D249) asks for it, and [`tend`] does it on its own.
pub fn replace(d: &Arc<Daemon>) -> anyhow::Result<SpaceId> {
    let (new, written) = d.core().replace_journal()?;
    push(d, written);
    Ok(new)
}

/// At the first look after the service starts, where the account is here
/// then and names no journal at all, as one made before there were
/// journals: makes one, as the device that creates an account does. Two
/// devices that both do are both read, and made one by the next to write
/// (`profiles.md#journal`). An account whose journal is named but not here
/// yet waits for it; a device that gets its account later, by pairing,
/// gets the journal the same way, and makes none.
pub fn ensure(d: &Arc<Daemon>) {
    if !d.journal_unchecked() {
        return;
    }
    let made = {
        let mut core = d.core();
        if core.account_id().is_none() || !core.journals_named().is_empty() {
            return;
        }
        core.create_journal()
    };
    match made {
        Ok((id, written)) => {
            tracing::info!(
                "the account named no journal: one is made ({})",
                crate::core::short(&id)
            );
            push(d, written);
        }
        Err(e) => tracing::warn!("making the journal: {e:#}"),
    }
}

/// What the service does of itself for the journal, each time it tends
/// the person's spaces: takes in an old journal a host gave back after a
/// recovery by guardians (D246), and starts the journal again once it has
/// grown well past its state ([`due`]).
pub fn tend(d: &Arc<Daemon>) {
    take_in_old(d);
    crate::old::tend(d);
    if due(d) {
        match replace(d) {
            Ok(new) => tracing::info!(
                "the journal had grown well past what it holds: started again ({})",
                crate::core::short(&new)
            ),
            Err(e) => tracing::warn!("starting the journal again: {e:#}"),
        }
    }
}

/// Takes in each old journal a host gave back after a recovery by
/// guardians, once the person has reviewed it (D246, D258): what the
/// journal lacks of what was kept is copied in, and the old one dropped.
pub fn take_in_old(d: &Arc<Daemon>) {
    for old in crate::recovering::old_journals(d) {
        let taken = d.core().absorb_old_journal(&old);
        match taken {
            Ok(Some(written)) => {
                push(d, written);
                crate::recovering::old_journal_taken(d, &old);
            }
            Ok(None) => {}
            Err(e) => tracing::warn!("taking in the old journal: {e:#}"),
        }
    }
}

/// Whether the journal is to be started again on its own: its log holds
/// more than `journal_replace_factor` times the entries a fresh copy would
/// write, and at least `journal_replace_min_entries`; it was started at
/// least `journal_replace_every_days` ago; and this device is plugged in,
/// as `conditions` says (a window's word, else the power supplies Linux
/// lists). The thresholds are settings, not the spec's: when is the
/// software's choice (`profiles.md#journal`).
fn due(d: &Arc<Daemon>) -> bool {
    let cfg = d.config().clone();
    if d.conditions.now().0 != Some(true) {
        return false;
    }
    // counted first, cheaply: the copy is worked out only past the least
    let held = {
        let core = d.core();
        core.journal_id()
            .and_then(|j| core.spaces.get(&j).map(|h| h.set_len() as u64))
    };
    if held.is_none_or(|n| n < cfg.journal_replace_min_entries) {
        return false;
    }
    let Some((log, fresh, started)) = d.core().journal_size() else {
        return false;
    };
    let every = cfg
        .journal_replace_every_days
        .saturating_mul(24 * 3600 * 1000);
    let old_enough = started.is_none_or(|t| crate::core::now_ms().saturating_sub(t) >= every);
    log >= cfg.journal_replace_min_entries
        && log > fresh.saturating_mul(cfg.journal_replace_factor)
        && old_enough
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardinal_space::{account, journal};

    async fn a_daemon(dir: &std::path::Path) -> Arc<Daemon> {
        let (paths, config) = crate::testing::set_up(dir);
        Daemon::start(paths, config).await.unwrap()
    }

    /// `profiles.md#journal`: the device that creates the account makes
    /// the journal with it, listed with a space node and named by a
    /// journal node; its genesis has the journal profile, written by the
    /// identity, naming it alone. `status` says its kind, `journal`.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_journal_is_made_with_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let d = a_daemon(dir.path()).await;
        let (j, me) = {
            let core = d.core();
            let j = core.journal_id().expect("a journal");
            let st = core.account().unwrap().space.as_ref().unwrap().state();
            assert_eq!(account::journals(st).len(), 1);
            assert_eq!(account::journals(st)[0].1, [j]);
            assert_eq!(account::space_nodes(st, &j).len(), 1);
            let sp = core.spaces[&j].space.as_ref().unwrap();
            assert_eq!(sp.profile(), cardinal_space::Profile::JOURNAL);
            assert_eq!(sp.creator(), core.me().unwrap());
            (j, core.me().unwrap())
        };
        let shown = crate::control::status_reply(&d);
        let kinds: Vec<(&[u8], &str)> = shown
            .spaces
            .iter()
            .map(|s| (&s.id[..], s.kind.as_ref()))
            .collect();
        assert!(kinds.contains(&(&j[..8], "journal")), "{kinds:?}");
        assert!(kinds.iter().any(|(_, k)| *k == "account"));
        let _ = me;
        let _ = d.stopping.send(true);
    }

    /// D248, reading 4 (`profiles.md#journal`): a device holding an
    /// account that names no journal makes one, as the first device does,
    /// at its first look after starting; once one is named, it makes none.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_account_that_names_no_journal_gets_one() {
        let dir = tempfile::tempdir().unwrap();
        let d = a_daemon(dir.path()).await;
        let old = d.core().journal_id().unwrap();
        // an account from before there were journals
        {
            let mut core = d.core();
            let acc = core.account_id().unwrap();
            let ops: Vec<_> = {
                let st = core.spaces[&acc].space.as_ref().unwrap().state();
                let mut ops: Vec<_> = account::journals(st)
                    .into_iter()
                    .map(|(n, _)| cardinal_space::SpaceOp::delete(n))
                    .collect();
                ops.extend(account::old_journal_dropped_ops(st, &old));
                ops
            };
            core.write(&acc, ops).unwrap();
            core.forget_space(&old);
            assert!(core.journals_named().is_empty());
        }
        d.journal_unchecked_again();
        ensure(&d);
        let made = d.core().journals_named();
        assert_eq!(made.len(), 1, "one made");
        assert_ne!(made[0], old);
        assert_eq!(d.core().journal_id(), Some(made[0]));
        // named now: the next start makes none
        d.journal_unchecked_again();
        ensure(&d);
        assert_eq!(d.core().journals_named(), made);
        let _ = d.stopping.send(true);
    }

    /// `profiles.md#journal`, "Starting it again" (†`journal-replace`): a
    /// new journal holds the current state, people seen and read
    /// positions; the account names it in place of the old, whose space
    /// node goes, and the old one is dropped here.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_journal_started_again_holds_what_the_old_one_did() {
        let dir = tempfile::tempdir().unwrap();
        let d = a_daemon(dir.path()).await;
        let old = d.core().journal_id().unwrap();
        let (dee, group) = ([0xdd; 32], [0x6a; 32]);
        d.core()
            .saw_self_name(&dee, "Dee", crate::core::Heard::Hello);
        let wrote = d
            .core()
            .write_journal(|st| journal::position_ops(st, &group, Some([7; 16])))
            .unwrap();
        assert_eq!(wrote.len(), 1);
        // asked as a window or the command line asks: request 229 (D249)
        let (_, msg) =
            crate::api::encode_request(&serde_json::json!({"cmd": "journal-replace"})).unwrap();
        let reply = crate::control::typed::reply(&d, &msg).await.unwrap();
        let answer = crate::api::typed::read_reply::<crate::api::JournalReplaceArgs>(&reply)
            .unwrap()
            .unwrap();
        let new = d.core().journal_id().unwrap();
        assert_ne!(new, old);
        assert_eq!(answer.journal, new);
        let core = d.core();
        assert!(!core.spaces.contains_key(&old), "the old one dropped");
        assert_eq!(core.journals_named(), [new]);
        let st = core.account().unwrap().space.as_ref().unwrap().state();
        assert!(account::space_nodes(st, &old).is_empty());
        assert_eq!(account::space_nodes(st, &new).len(), 1);
        assert_eq!(core.past_names(&dee).len(), 1, "Dee seen still");
        assert_eq!(core.read_positions(&group), [Some([7; 16])]);
        drop(core);
        let _ = d.stopping.send(true);
    }

    /// A journal setting (`profiles.md#journal-settings`, kind 5), as
    /// written at its root.
    fn setting(name: &str, value: cardinal_encoding::Value) -> cardinal_space::SpaceOp {
        cardinal_space::SpaceOp::create(
            cardinal_space::NodeKind::Uint(5),
            cardinal_space::ROOT,
            "",
            cardinal_encoding::Record::new()
                .with(1, name)
                .with(2, value),
        )
    }

    /// D301 (`profiles.md#journal`, "Starting it again"): the journal's
    /// settings are of its current state, and a journal started again
    /// keeps them: a request dismissed, where a recovery has got to, and
    /// a note of this software's, `guardians: applied`; one deleted is
    /// not carried.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_journal_started_again_keeps_its_settings() {
        use cardinal_encoding::{Record, Value};
        let dir = tempfile::tempdir().unwrap();
        let d = a_daemon(dir.path()).await;
        let old = d.core().journal_id().unwrap();
        let dismissed = format!("introductions: dismissed {}", hex::encode([3u8; 16]));
        let applied = format!("guardians: applied {}", hex::encode([4u8; 32]));
        let steps = Value::Record(
            Record::new()
                .with(1, 1234u64)
                .with(2, true)
                .with(4, Value::list([6u64])),
        );
        let written = steps.clone();
        d.core()
            .write_journal(|_| {
                vec![
                    setting(&dismissed, true.into()),
                    setting("recovery steps", written),
                    setting(&applied, true.into()),
                    setting("introductions: dismissed gone", true.into()),
                ]
            })
            .unwrap();
        // one deleted
        d.core()
            .write_journal(|st| {
                let gone = st
                    .children(&cardinal_space::ROOT)
                    .into_iter()
                    .find(|n| {
                        n.field(1).and_then(|v| v.as_text())
                            == Some("introductions: dismissed gone")
                    })
                    .unwrap()
                    .id;
                vec![cardinal_space::SpaceOp::delete(gone)]
            })
            .unwrap();
        replace(&d).unwrap();
        assert_ne!(d.core().journal_id().unwrap(), old);
        let mut held = crate::testing::journal_settings(&d, "");
        held.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            held,
            [
                (applied, Value::from(true)),
                (dismissed, Value::from(true)),
                ("recovery steps".to_owned(), steps),
            ]
        );
        let _ = d.stopping.send(true);
    }

    /// The journal started again on its own (`profiles.md#journal`,
    /// "Starting it again"; when is the software's choice), with its
    /// thresholds lowered: not while its log is under the least, nor while
    /// it is within the factor of a fresh copy, nor on battery, nor sooner
    /// than the days set since it was started; then once, holding what it
    /// held.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_journal_is_started_again_once_it_has_grown_well_past_its_state() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, mut config) = crate::testing::set_up(dir.path());
        config.journal_replace_factor = 4;
        config.journal_replace_min_entries = 6;
        config.journal_replace_every_days = 0;
        let d = Daemon::start(paths, config).await.unwrap();
        let plugged = |on: bool| {
            d.conditions.tell(crate::conditions::Told {
                plugged_in: on,
                metered: false,
            })
        };
        plugged(true);
        let first = d.core().journal_id().unwrap();
        let group = [0x6a; 32];
        // one position, moved again and again: the log grows, the state not
        let mut moves = 0u8;
        let mut move_on = |d: &Arc<Daemon>| {
            moves += 1;
            d.core()
                .write_journal(|st| journal::position_ops(st, &group, Some([moves; 16])))
                .unwrap();
        };
        // genesis and 3 entries: under the least
        for _ in 0..3 {
            move_on(&d);
        }
        tend(&d);
        assert_eq!(d.core().journal_id(), Some(first), "under the least");
        plugged(false);
        for _ in 0..6 {
            move_on(&d);
        }
        let (log, fresh, _) = d.core().journal_size().unwrap();
        assert!(log >= 6 && log > 4 * fresh, "{log} {fresh}");
        // on battery: not now
        plugged(false);
        tend(&d);
        assert_eq!(d.core().journal_id(), Some(first), "on battery");
        // not sooner than the days set
        d.config().journal_replace_every_days = 30;
        plugged(true);
        tend(&d);
        assert_eq!(d.core().journal_id(), Some(first), "started lately");
        d.config().journal_replace_every_days = 0;
        tend(&d);
        let second = d.core().journal_id().unwrap();
        assert_ne!(second, first, "started again");
        let positions = d.core().read_positions(&group);
        assert_eq!(positions.len(), 1, "{positions:?}");
        assert!(positions[0].is_some());
        let (log, fresh, _) = d.core().journal_size().unwrap();
        assert_eq!(log, fresh, "a fresh copy");
        tend(&d);
        assert_eq!(d.core().journal_id(), Some(second), "once");
        let _ = d.stopping.send(true);
    }

    /// `profiles.md#journal`: two journals named at once, as two devices
    /// that each made one before they synced, are both read; the next
    /// write copies into the one the lowest journal node names what it
    /// lacks of the other, and drops the other from the account.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_journals_named_at_once_become_one() {
        let dir = tempfile::tempdir().unwrap();
        let d = a_daemon(dir.path()).await;
        let first = d.core().journal_id().unwrap();
        let (dee, group, other) = ([0xdd; 32], [0x6a; 32], [0x6b; 32]);
        d.core()
            .write_journal(|st| journal::position_ops(st, &group, Some([1; 16])))
            .unwrap();
        // a second journal, named as another device would have
        let second = {
            let mut core = d.core();
            let second = core.create_journal_space().unwrap();
            let acc = core.account_id().unwrap();
            core.write(
                &acc,
                vec![
                    account::create_space(&second, "Journal"),
                    account::create_journal(&second),
                ],
            )
            .unwrap();
            let ops = journal::position_ops(
                core.spaces[&second].space.as_ref().unwrap().state(),
                &group,
                Some([2; 16]),
            );
            core.write_entry(&second, vec![ops[0].clone()]).unwrap();
            let seen = journal::seen_entries(
                core.spaces[&second].space.as_ref().unwrap().state(),
                &[journal::Sighting {
                    identity: dee,
                    first_seen: 5,
                    last_seen: 5,
                    seen_now: true,
                    names: vec![journal::SeenName {
                        name: "Dee".into(),
                        first_seen: 5,
                        how: journal::SEEN_HELLO,
                    }],
                    groups: Vec::new(),
                }],
                5,
                96 * 1024,
            );
            for ops in seen {
                core.write_entry(&second, ops).unwrap();
            }
            second
        };
        {
            let core = d.core();
            assert_eq!(core.journal_holders().len(), 2, "both read");
            let mut at = core.read_positions(&group);
            at.sort();
            assert_eq!(at, [Some([1; 16]), Some([2; 16])]);
            assert_eq!(core.past_names(&dee).len(), 1);
        }
        let kept = d.core().journals_named()[0];
        let dropped = if kept == first { second } else { first };
        // a setting in the one dropped (D301)
        d.core()
            .write_entry(
                &dropped,
                vec![setting("introductions: dismissed 03", true.into())],
            )
            .unwrap();
        // the next write
        d.core()
            .write_journal(|st| journal::position_ops(st, &other, None))
            .unwrap();
        let core = d.core();
        assert_eq!(core.journals_named(), [kept]);
        assert_eq!(core.journal_id(), Some(kept));
        assert!(!core.spaces.contains_key(&dropped));
        let mut at = core.read_positions(&group);
        at.sort();
        assert_eq!(at, [Some([1; 16]), Some([2; 16])], "copied");
        assert_eq!(core.read_positions(&other), [None]);
        assert_eq!(core.past_names(&dee).len(), 1, "Dee copied");
        drop(core);
        assert_eq!(
            crate::testing::journal_settings(&d, ""),
            [(
                "introductions: dismissed 03".to_owned(),
                cardinal_encoding::Value::from(true)
            )],
            "its setting copied"
        );
        let _ = d.stopping.send(true);
    }
}
