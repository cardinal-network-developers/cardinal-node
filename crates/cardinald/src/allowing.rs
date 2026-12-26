//! What the members of a space find at a contact's device that stores for
//! this person (`hosts.md#serving-a-spaces-members`, D332). Such a device
//! cannot tell who is a member, so this person's devices tell it which
//! token opens which set of entries (`allow`), wherever they name it in
//! their reach node in the space.
//!
//! What it is told only grows, until a token is revoked. So a token is
//! allowed a set only while nobody who was given it is out of the space
//! ([`Fit`]): it is judged from where it was given, through every
//! succession since. One that is not fit is replaced by a fresh one, in the
//! reach node too, by which the members learn it.

use std::collections::HashSet;
use std::sync::Arc;

use cardinal_crypto::random_bytes;
use cardinal_encoding::{Record, Value};
use cardinal_identity::EntryId;
use cardinal_link::{Service, Session};
use cardinal_space::{relationship, succession, Space, SpaceEntry, SpaceId};

use crate::core::{short, Core};
use crate::daemon::Daemon;
use crate::mailbox::{self, Token};
use crate::rendezvous::call;

pub(crate) const OP_ALLOW: u64 = 6;

/// Whether a token named in a space may open what is written there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fit {
    /// Everyone given it is still a member.
    Good,
    /// A succession left out someone who has it. They keep what it opened,
    /// and get nothing after.
    LeftOut,
    /// Someone who has it left of their own accord.
    Left,
    /// This device does not hold what it takes to tell.
    Unknown,
}

/// Judges `token`, which this person names in `space`: by everything that
/// happened since they first named it anywhere in the spaces this one came
/// from. A list of hosts is written whole, so a token a successor carried
/// may be written there again: that gives it to nobody new, and takes it
/// back from nobody.
pub(crate) fn fit(core: &Core, space: &SpaceId, token: &Token) -> Fit {
    let Some(me) = core.me() else {
        return Fit::Unknown;
    };
    let open = |id: &SpaceId| core.spaces.get(id).and_then(|h| h.space.as_ref());
    // the space, then the one it succeeds, and so on as far as held
    let mut line: Vec<&Space> = Vec::new();
    let mut at = Some(*space);
    while let Some(sp) = at.and_then(|id| open(&id)).filter(|_| line.len() < 64) {
        line.push(sp);
        at = sp.succeeds();
    }
    // a light holder has not all that was written before it started
    if line.iter().any(|sp| sp.light().is_some()) {
        return Fit::Unknown;
    }
    let given = |sp: &Space| -> Vec<EntryId> {
        let named = |e: &SpaceEntry| {
            let hosts = relationship::reach_written(e);
            e.author() == me && hosts.iter().any(|r| r.token == *token)
        };
        let all = sp.dag().iter();
        all.filter(|(_, e)| named(e)).map(|(id, _)| *id).collect()
    };
    let Some(first) = line.iter().rposition(|sp| !given(sp).is_empty()) else {
        return Fit::Unknown;
    };
    // one that came from a space not held here may be known to anyone
    let from = || carried(line[line.len() - 1], &me);
    if at.is_some() && from().is_none_or(|all| all.contains(token)) {
        return Fit::Unknown;
    }
    if (0..first).any(|n| left_out(line[n + 1], line[n])) {
        return Fit::LeftOut;
    }
    for (n, sp) in line[..=first].iter().enumerate() {
        let written = given(sp);
        let before = |l| n == first && written.iter().all(|g| sp.dag().is_ancestor(l, g));
        if sp.left().iter().any(|(who, l)| *who != me && !before(l)) {
            return Fit::Left;
        }
    }
    Fit::Good
}

/// The tokens a successor's initial state names in the reach node of `me`;
/// `None` where that state is not known here.
pub(crate) fn carried(sp: &Space, me: &[u8; 32]) -> Option<Vec<Token>> {
    let lists = sp.initial_state()?.reach_values(me, 1).iter();
    let hosts = lists
        .filter_map(|v| v.value.as_ref()?.as_list())
        .flatten()
        .filter_map(Value::as_record);
    Some(
        hosts
            .filter_map(|r| r.get(3)?.as_bytes()?.try_into().ok())
            .collect(),
    )
}

/// Whether a succession from `was` left anyone out of `now`.
pub(crate) fn left_out(was: &Space, now: &Space) -> bool {
    let named: HashSet<[u8; 32]> = succession::genesis_members(now)
        .into_iter()
        .map(|(who, _)| who)
        .collect();
    let before = was.validity().identities();
    before.iter().any(|who| !named.contains(who))
}

/// Tells the host at `s` which of this person's sets their tokens open, in
/// every space their reach node names it in, but those in `done`; and gives
/// it a fresh token where the one named is fit no longer.
pub(crate) async fn keep(
    d: &Arc<Daemon>,
    s: &Session,
    done: &mut HashSet<(Token, SpaceId)>,
) -> anyhow::Result<()> {
    let host = s.peer_static();
    let named: Vec<(SpaceId, Token, Fit)> = {
        let core = d.core();
        let Some(me) = core.me() else { return Ok(()) };
        let mut named = Vec::new();
        for id in core.spaces.keys() {
            let reach = core.reach_of(id, &me);
            let one = reach.iter().find(|r| r.host == host);
            if let Some(r) = one.filter(|r| !done.contains(&(r.token, *id))) {
                named.push((*id, r.token, fit(&core, id, &r.token)));
            }
        }
        named
    };
    for (space, token, fit) in named {
        match fit {
            Fit::Good => {
                if allow(s, &token, &space).await? {
                    done.insert((token, space));
                }
            }
            Fit::LeftOut | Fit::Left => replace(d, s, &space, token, fit).await?,
            Fit::Unknown => {}
        }
    }
    Ok(())
}

/// Has the host let the holders of `token` read the set of `space`. False
/// where it says no: it does not store that set, or the token is not active
/// there.
async fn allow(s: &Session, token: &Token, space: &SpaceId) -> anyhow::Result<bool> {
    let ask = Record::new()
        .with(0, OP_ALLOW)
        .with(1, *token)
        .with(2, Value::list([Value::from(*space)]));
    let r = call(s, Service::STORAGE, ask).await?;
    Ok(r.get(0).and_then(Value::as_uint) == Some(OP_ALLOW))
}

/// Gives the space a fresh token at the host, in the reach node too, in
/// place of `old`; and where someone left, revokes the old one.
async fn replace(
    d: &Arc<Daemon>,
    s: &Session,
    space: &SpaceId,
    old: Token,
    why: Fit,
) -> anyhow::Result<()> {
    let _one = d.mailbox.reaching.lock().await;
    if mailbox::is_put_off(d, space) {
        return Ok(());
    }
    let (me, mut reach, decided) = {
        let core = d.core();
        let Some(me) = core.me() else { return Ok(()) };
        let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
        // nothing is written in one that ended, or that nobody else is in
        let writes = sp.is_some_and(|sp| !sp.ended() && sp.present().len() > 1);
        let shared = core.shared_spaces().iter().any(|(id, _)| id == space);
        let reach = core.reach_of(space, &me);
        let still = reach
            .iter()
            .any(|r| r.host == s.peer_static() && r.token == old);
        if !writes
            || !shared
            || !still
            || !core.telling(space).keeps_current()
            || core.untrusted(&me).is_some()
        {
            return Ok(());
        }
        (me, reach, mailbox::Decided::now(&core, space))
    };
    let token: Token = random_bytes();
    let one = Value::Record(Record::new().with(1, token));
    let ask = Record::new()
        .with(0, mailbox::OP_REGISTER)
        .with(1, Value::list([one]));
    let r = call(s, Service::MAILBOX, ask).await?;
    anyhow::ensure!(
        r.get(0).and_then(Value::as_uint) == Some(mailbox::OP_REGISTER),
        "it takes no new token"
    );
    let taken = allow(s, &token, space).await?;
    for r in reach.iter_mut().filter(|r| r.host == s.peer_static()) {
        r.token = token;
    }
    let set = relationship::set_reach(&me, &reach);
    let written = match taken {
        true => d.write_and_push_if(space, vec![set], |core| decided.still(core, space)),
        false => Ok(None),
    };
    let ended = match &written {
        Ok(Some(_)) => {
            tracing::info!(
                "{} has a fresh token at a contact's host: someone given the last is out",
                short(space)
            );
            (why == Fit::Left).then_some(old)
        }
        Ok(None) => Some(token),
        Err(_) => {
            mailbox::put_off(d, space);
            Some(token)
        }
    };
    if let Some(t) = ended {
        let back = Record::new()
            .with(0, mailbox::OP_REVOKE)
            .with(1, Value::list([Value::from(t)]));
        call(s, Service::MAILBOX, back).await?;
    }
    written.map(|_| ())
}
