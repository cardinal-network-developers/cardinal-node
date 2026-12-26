//! Fetching pieces at the hosts other members name
//! (`hosts.md#serving-a-spaces-members`, D332). A device that stores for a
//! member gives any piece it keeps for them to whoever asks by its id, in a
//! session opened with a token of theirs. So when something is wanted that
//! no device in session holds, this device opens a session with the hosts
//! that members it is not in touch with name in the spaces they share, and
//! asks there too. It says nothing of who it is: an id is all it takes.
//!
//! Such a session is kept while it is of use and a little longer. A host
//! that did not answer, or had nothing, rests a while, twice as long each
//! time. One that is in use for something else does not: two devices keep
//! one session, so this waits its turn, and another errand there, such as
//! leaving an envelope, ends this one, which is opened again when wanted.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use cardinal_link::Session;
use cardinal_space::relationship::Reach;

use crate::daemon::Daemon;

/// How long a session stays open with nothing coming in on it.
const IDLE: Duration = Duration::from_secs(90);
/// How long a host rests that gave nothing, at first and at most.
const REST: (Duration, Duration) = (Duration::from_secs(30), Duration::from_secs(60 * 60));
/// How often to look at the sessions open.
const LOOK_EVERY: Duration = Duration::from_secs(15);
/// The most hosts in session at once, and how long one may take to answer.
const MOST: usize = 8;
const WITHIN: Duration = Duration::from_secs(8);
/// How long to wait for a turn at a host in use for something else.
const TURN: Duration = Duration::from_secs(4);
/// What comes in on a session that gave something is more than this: its
/// own upkeep and answers that nothing is held come to less.
const SOMETHING: u64 = 16 * 1024;

struct Open {
    session: Session,
    /// Bytes received when last looked at, and when they last grew.
    received: u64,
    since: Instant,
    gave: bool,
}

struct Rest {
    until: Instant,
    next: Duration,
}

/// The sessions with members' hosts, by the host's key.
#[derive(Default)]
pub struct Through {
    open: Mutex<HashMap<[u8; 32], Open>>,
    rests: Mutex<HashMap<[u8; 32], Rest>>,
    poke: tokio::sync::Notify,
    /// Counts the looks done.
    looked: tokio::sync::watch::Sender<u64>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The sessions open now. Locks no core.
pub(crate) fn sessions(d: &Daemon) -> Vec<Session> {
    let open = lock(&d.through.open);
    let open = open.values().filter(|o| !o.session.is_closed());
    open.map(|o| o.session.clone()).collect()
}

/// Something is wanted that no device in session holds.
pub(crate) fn wanted(d: &Daemon) {
    d.through.poke.notify_one();
}

/// The same, waiting until members' hosts were tried. Gives whether there
/// is one to ask that there was not before. Locks no core.
pub(crate) async fn look_for(d: &Daemon) -> bool {
    let before: Vec<Session> = sessions(d);
    let mut looked = d.through.looked.subscribe();
    looked.mark_unchanged();
    wanted(d);
    let _ = tokio::time::timeout(TURN + WITHIN, looked.changed()).await;
    let now = sessions(d);
    now.iter().any(|s| !before.iter().any(|b| b.is(s)))
}

pub fn start(d: Arc<Daemon>) {
    tokio::spawn(async move {
        let mut stopping = d.stopping.subscribe();
        let mut every = tokio::time::interval(LOOK_EVERY);
        loop {
            tokio::select! {
                _ = every.tick() => tidy(&d),
                _ = d.through.poke.notified() => {
                    if look(&d).await {
                        d.bump();
                    }
                    d.through.looked.send_modify(|n| *n += 1);
                }
                _ = stopping.changed() => return,
            }
        }
    });
}

fn rest(d: &Daemon, host: [u8; 32]) {
    let mut rests = lock(&d.through.rests);
    let r = rests.entry(host).or_insert(Rest {
        until: Instant::now(),
        next: REST.0,
    });
    r.until = Instant::now() + r.next;
    r.next = (r.next * 2).min(REST.1);
}

/// Closes the sessions nothing has come in on for a while.
fn tidy(d: &Daemon) {
    let mut done = Vec::new();
    lock(&d.through.open).retain(|host, o| {
        let received = o.session.stats().bytes_received;
        if received > o.received + SOMETHING {
            (o.received, o.since, o.gave) = (received, Instant::now(), true);
        }
        let ended = o.session.is_closed();
        let keep = !ended && o.since.elapsed() < IDLE;
        if !keep {
            done.push((*host, o.gave, ended));
            o.session.close("fetched");
        }
        keep
    });
    for (host, gave, ended) in done {
        if gave {
            lock(&d.through.rests).remove(&host);
        } else if !ended {
            rest(d, host);
        }
    }
}

/// Opens sessions with the hosts of members no device of whom is in touch.
/// Gives whether one opened.
async fn look(d: &Arc<Daemon>) -> bool {
    tidy(d);
    let in_touch = d.people_in_touch();
    let mut hosts: Vec<Reach> = Vec::new();
    {
        let core = d.core();
        let shared = core.shared_spaces().into_iter();
        for (space, members) in shared {
            for who in members.iter().filter(|w| !in_touch.contains(*w)) {
                for r in core.reach_of(&space, who) {
                    if !hosts.iter().any(|h| h.host == r.host) {
                        hosts.push(r);
                    }
                }
            }
        }
    }
    let room = {
        let open = lock(&d.through.open);
        let rests = lock(&d.through.rests);
        let now = Instant::now();
        hosts.retain(|r| {
            !open.contains_key(&r.host) && rests.get(&r.host).is_none_or(|x| x.until <= now)
        });
        MOST.saturating_sub(open.len())
    };
    hosts.truncate(room);
    let mut dials = tokio::task::JoinSet::new();
    for r in hosts {
        let d = d.clone();
        dials.spawn(async move { (r.host, dial(&d, &r).await) });
    }
    let mut any = false;
    while let Some(done) = dials.join_next().await {
        let Ok((host, opened)) = done else { continue };
        let session = match opened {
            Dialled::Open(s) => s,
            Dialled::InUse => continue,
            Dialled::NoAnswer => {
                rest(d, host);
                continue;
            }
        };
        let one = Open {
            received: session.stats().bytes_received,
            session,
            since: Instant::now(),
            gave: false,
        };
        lock(&d.through.open).insert(host, one);
        any = true;
    }
    any
}

/// How opening a session with a host went.
enum Dialled {
    Open(Session),
    /// It is in use for something else, and stayed so.
    InUse,
    NoAnswer,
}

async fn dial(d: &Arc<Daemon>, r: &Reach) -> Dialled {
    let asked = Instant::now();
    let _going = loop {
        let turn = crate::mailbox::going_to(d, r.host);
        if let Some(going) = turn.filter(|_| crate::mailbox::dialable(d, r)) {
            break going;
        }
        if asked.elapsed() >= TURN {
            return Dialled::InUse;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let tries = async {
        let one = std::slice::from_ref(r);
        // The addresses first, and the names only when none answered (D142).
        for names in [false, true] {
            for (r, addr) in crate::mailbox::addresses(d, one, names).await {
                if let Some(s) = crate::mailbox::at_host(d, r, addr, false).await {
                    return Some(s);
                }
            }
        }
        None
    };
    match tokio::time::timeout(WITHIN, tries).await {
        Ok(Some(s)) => Dialled::Open(s),
        _ => Dialled::NoAnswer,
    }
}
