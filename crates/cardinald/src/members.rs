//! Members who are not contacts, reaching each other for the spaces they
//! share (round 1220d; `spaces.md#holding-a-space`, D50, D150, D325).
//!
//! Sharing a space opens no connection: members who are not each other's
//! trusted contacts reach each other "through hosts, using each member's
//! reach node ... or through a member connected to both". The second way
//! is what carries them while there is one (D325); once the friend in the
//! middle steps out there is none, and only the first is left.
//!
//! **Through a host that is the member's own device.** A reach node names a
//! member's hosts with a token for the space. A host that is a device of
//! the member's own, as a device that can be reached names itself (D72),
//! serves a token holder the space when its device claim names a current
//! member (D150). So a device that is in touch with no device of a member's
//! looks, in the reach nodes of the spaces both are in, for a host that is
//! one of that member's devices, and opens a session there with the token,
//! claiming its device, and keeps it. The session is the token's
//! ([`crate::mailbox::Mailbox::token_of`]): it names that space, and what
//! stands in its place, and nothing else (`hosts.md#delivery-tokens`). On
//! it the two devices carry that space both ways, as a member connected to
//! both does ([`crate::net`]'s access): its entries, notices of them, and
//! the programs' live messages for it (D325). Neither becomes the other's
//! contact, and nothing else of either person's is served.
//!
//! **Relayed through someone else's host (D327).** Where the hosts a
//! member names are not devices of theirs, as a friend's device that hosts
//! them is, a device opens a session there with the token, asks it with
//! `connect` for the member's devices, and is relayed to each one that
//! agrees: an end-to-end session through the host, admitted by the token,
//! for that space alone, as the session above is. The member's device
//! agrees only to the device of a member it holds as current there who is
//! not its person's contact ([`crate::core::Core::relayed_member`]), and
//! says it agrees to be relayed to and no more: the host then gives
//! neither device the other's address, and nothing here tries one
//! (`hosts.md#rendezvous`). What is written while the other is away still
//! waits in their mailbox, as hosts deliver.
//!
//! **One session, every shared space (round 1220f).** Two devices keep one
//! session between them (`link.md#identity-binding`), and a session reached
//! with a token names that token's space alone. So two members who share a
//! second space, a league beside a correspondence, are not linked for it
//! by a second session, which would end the first: the one they have is
//! reached with the second space's token as well, and carries both. Each
//! space is looked at on its own: a member is wanted for a space unless a
//! session with a device of theirs carries it. Where a device of theirs is
//! in session with this one already, this one asks with the space's token
//! where it would to be relayed, at the host the member names there, on
//! the session it keeps with that host if it has one; where that host is
//! the member's device itself, on the very session. The member's device
//! agrees, as it would to a relay, to a device of a current member of that
//! space who is not its person's contact, and then takes the session as
//! reached with that token too; once it is named in the reply, so does
//! this one. Nothing else is set up: no second session, no relay, no
//! address.
//!
//! Only members who are not this person's contacts are looked for here: a
//! contact is reached as a contact, and one who is not trusted, or chose
//! hosts only, keeps to hosts as they asked. Relationships are left out
//! for the same reason.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use cardinal_crypto::{derive, Purpose};
use cardinal_link::{CarrierKind, SecretEntry, Session, Target};
use cardinal_space::relationship::Reach;
use cardinal_space::{Profile, SpaceId};
use cardinal_sync::identity_log_label;

use crate::core::short;
use crate::daemon::{Daemon, PeerKind};
use crate::net::{self, Access};

/// Sessions one token may carry for the devices of its space's members:
/// one for each, as many as a space has (about 175, D345), where anyone
/// else is let have [`crate::mailbox::TOKEN_SESSIONS`].
pub const MOST_LINKS: usize = 256;

/// How often to look for members to link with.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// How long a host that did not answer rests, at first; doubled each time
/// it does not answer again, up to [`REST_MOST`].
const REST_FIRST: Duration = Duration::from_secs(30);
const REST_MOST: Duration = Duration::from_secs(600);
/// How long the first exchange on a new link may take.
const FIRST_SYNC_WITHIN: Duration = Duration::from_secs(30);
/// How long a host that answered, with none of the member's devices there
/// to agree, rests at first: they may come back any moment. Doubled each
/// time, up to [`NOBODY_REST_MOST`].
const NOBODY_REST_FIRST: Duration = Duration::from_secs(5);
const NOBODY_REST_MOST: Duration = Duration::from_secs(60);
/// How long a host may take to say who agrees, and a handshake through it.
const RELAY_WITHIN: Duration = Duration::from_secs(10);
/// How often the session with a host that relays is pinged: it holds the
/// channel, and the way through this device's router to it.
const KEEP_HOST: Duration = Duration::from_secs(20);
/// How long an agreement to be relayed to lets a handshake in, unused.
const ADMIT_FOR: Duration = Duration::from_secs(60);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A host that did not answer, and until when it rests.
struct Rest {
    until: Instant,
    next: Duration,
}

/// Starts looking for members to link with, every few seconds.
pub fn start(d: Arc<Daemon>) {
    tokio::spawn(async move {
        let mut stopping = d.stopping.subscribe();
        let mut rests: HashMap<[u8; 32], Rest> = HashMap::new();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(LOOK_EVERY) => {}
                _ = stopping.changed() => return,
            }
            keep(&d, &mut rests).await;
        }
    });
}

/// One member to link with, for a space: where their reach nodes name a
/// host that is one of their devices, and the other hosts they name, which
/// relay (D327).
struct Wanted {
    space: SpaceId,
    member: [u8; 32],
    hosts: Vec<Reach>,
    relays: Vec<Reach>,
}

/// The members this device is in touch with no device of, in the groups
/// and applications' spaces its person has joined, who are not their
/// contacts, with the hosts that are their own devices, as the reach
/// nodes of the space and of those it succeeded name them (a token serves
/// the successor of its space, `hosts.md#delivery-tokens`).
fn wanted(d: &Daemon) -> Vec<Wanted> {
    let core = d.core();
    let Some(me) = core.me() else {
        return Vec::new();
    };
    if core.untrusted(&me).is_some() {
        return Vec::new();
    }
    let contacts = core.contacts();
    let here = *d.keys.link.public_key().x25519();
    let mut out = Vec::new();
    for (space, members) in core.shared_spaces() {
        let Some(sp) = core.spaces.get(&space).and_then(|h| h.space.as_ref()) else {
            continue;
        };
        let kind_ok = sp.profile() == cardinal_space::group::GROUP
            || matches!(sp.profile(), Profile::Named(_));
        if !kind_ok || sp.ended() || sp.has_left(&me) || !core.links_for(&space) {
            continue;
        }
        for member in members {
            if sp.has_left(&member)
                || contacts.iter().any(|c| c.identity == member)
                || core.untrusted(&member).is_some()
            {
                continue;
            }
            let Some(log) = core.others.get(&member).map(|o| o.log.state()) else {
                continue;
            };
            let theirs = |host: &[u8; 32]| {
                log.keys
                    .values()
                    .filter_map(|k| k.link_key.as_ref())
                    .any(|l| l.x25519() == host)
            };
            let mut hosts: Vec<Reach> = Vec::new();
            let mut relays: Vec<Reach> = Vec::new();
            let mut at = Some(space);
            for _ in 0..64 {
                let Some(id) = at else { break };
                for r in core.reach_of(&id, &member) {
                    let named = |l: &Vec<Reach>| l.iter().any(|h| h.host == r.host);
                    if named(&hosts) || named(&relays) {
                        continue;
                    }
                    if theirs(&r.host) {
                        hosts.push(r);
                    } else if r.host != here && core.is_own_device(&r.host).is_none() {
                        relays.push(r);
                    }
                }
                at = core
                    .spaces
                    .get(&id)
                    .and_then(|h| h.space.as_ref())
                    .and_then(|s| s.succeeds());
            }
            if !hosts.is_empty() || !relays.is_empty() {
                out.push(Wanted {
                    space,
                    member,
                    hosts,
                    relays,
                });
            }
        }
    }
    out
}

/// Opens and keeps a session with a device of each member wanted, for each
/// space wanted, that carries that space: a new one with a device of
/// theirs this device is in no session with, or the one it has, reached
/// with that space's token as well (round 1220f).
async fn keep(d: &Arc<Daemon>, rests: &mut HashMap<[u8; 32], Rest>) {
    lock(&d.mailbox.links).retain(|_, (_, s)| !s.is_closed());
    let unused = tidy_relays(d);
    for host in unused {
        let_go(d, host, "relaying nothing now");
    }
    for w in wanted(d) {
        // a contact's session, or one still an invitation's, is theirs to
        // carry; and one that carries this space already is enough
        if !d.sessions_of(&w.member).is_empty() || carries(d, &w) {
            continue;
        }
        let mut linked = false;
        for r in &w.hosts {
            if rests.get(&r.host).is_some_and(|x| x.until > Instant::now()) {
                continue;
            }
            match link(d, &w, r).await {
                // in use for something else this moment: tried next time
                None => {}
                Some(true) => {
                    rests.remove(&r.host);
                    linked = true;
                    break;
                }
                Some(false) => rest(rests, r.host, REST_FIRST, REST_MOST),
            }
        }
        if linked {
            continue;
        }
        for r in &w.relays {
            if rests.get(&r.host).is_some_and(|x| x.until > Instant::now()) {
                continue;
            }
            match relay_link(d, &w, r).await {
                None => {}
                Some(Relayed::Linked) => {
                    rests.remove(&r.host);
                    break;
                }
                Some(Relayed::Nobody) => rest(rests, r.host, NOBODY_REST_FIRST, NOBODY_REST_MOST),
                Some(Relayed::NoAnswer) => rest(rests, r.host, REST_FIRST, REST_MOST),
            }
        }
    }
}

/// Whether a session with a device of the member's carries the space.
fn carries(d: &Daemon, w: &Wanted) -> bool {
    d.member_sessions(&w.space)
        .iter()
        .any(|(identity, _)| *identity == w.member)
}

/// The open session with `device` that links this device with `member`'s
/// for a space through a token, if there is one.
fn member_session_with(
    d: &Daemon,
    device: &[u8; 32],
    member: &[u8; 32],
) -> Option<cardinal_link::Session> {
    let s = d.session(device)?;
    match d.classify(&s) {
        PeerKind::Token(_, Some(a)) if a.identity == *member => Some(s),
        _ => None,
    }
}

/// A member's device agreed to this one with `token`, which `who`'s device
/// asked a host of its person's with (D327): where the two are in session
/// already, linked for another space, that session is now reached with
/// this token too, and carries its space (round 1220f). The asking device
/// does the same once the host names this one.
pub(crate) fn carry_on_session(d: &Daemon, who: &[u8; 32], member: &[u8; 32], token: &[u8; 16]) {
    let Some(s) = member_session_with(d, who, member) else {
        return;
    };
    d.mailbox.carry(&s, *token);
    tracing::info!(
        "the session with {} carries one more space, asked for through a host",
        short(member)
    );
}

/// The session `s` with a device of the member's, reached with `r.token`
/// as well, now that the host named that device as agreeing: it carries
/// the space, which is reconciled at once.
async fn carry_further(d: &Arc<Daemon>, w: &Wanted, r: &Reach, s: &cardinal_link::Session) {
    d.mailbox.carry(s, r.token);
    tracing::info!(
        "in touch with {} for space {} too, on the session already open with them",
        short(&w.member),
        short(&w.space)
    );
    first_sync(d, w, s).await;
}

/// Lets a host rest: `first` the first time, and twice as long as the last
/// time after that, up to `most`.
fn rest(rests: &mut HashMap<[u8; 32], Rest>, host: [u8; 32], first: Duration, most: Duration) {
    let next = rests.get(&host).map_or(first, |x| x.next.min(most));
    rests.insert(
        host,
        Rest {
            until: Instant::now() + next,
            next: (next * 2).min(most),
        },
    );
}

/// Opens a session with the member's device `r` names as their host, with
/// its token and this device's claim, and keeps it if it links the two for
/// the space: the other's log and the space are reconciled at once.
/// `None` where the host is in use this moment, as for a deposit.
async fn link(d: &Arc<Daemon>, w: &Wanted, r: &Reach) -> Option<bool> {
    // In session with that very device already, for another space: asked
    // on it, with this space's token (round 1220f).
    if let Some(s) = member_session_with(d, &r.host, &w.member) {
        let found = tokio::time::timeout(
            RELAY_WITHIN,
            crate::rendezvous::found_with_token(&s, r.token),
        )
        .await;
        return Some(match found {
            Ok(Ok(found)) if found.contains(&r.host) => {
                carry_further(d, w, r, &s).await;
                true
            }
            Ok(Err(e)) => {
                tracing::debug!("asking {} for one more space: {e:#}", short(&w.member));
                false
            }
            _ => false,
        });
    }
    let addrs: Vec<SocketAddr> = crate::mailbox::addresses(d, std::slice::from_ref(r), false)
        .await
        .into_iter()
        .map(|(_, a)| a)
        .collect();
    for addr in addrs {
        let _going = crate::mailbox::going_to(d, r.host)?;
        let Some(s) = crate::mailbox::at_host(d, r, addr, true).await else {
            continue;
        };
        lock(&d.mailbox.links).insert(s.peer_static(), (r.token, s.clone()));
        let linked = match d.classify(&s) {
            PeerKind::Token(token, Some(asker)) => {
                asker.identity == w.member && d.core().member_link(&token, &asker).is_some()
            }
            _ => false,
        };
        if !linked {
            lock(&d.mailbox.links).remove(&s.peer_static());
            s.close("not a member's device for this space");
            continue;
        }
        tracing::info!(
            "in touch with {} for space {}, through a host of theirs at {addr}",
            short(&w.member),
            short(&w.space)
        );
        d.on_session(s.clone());
        let first = async {
            let log = identity_log_label(&w.member);
            net::reconcile_as(d, &s, log, Access::Other(w.member)).await?;
            net::reconcile(d, &s, w.space).await
        };
        match tokio::time::timeout(FIRST_SYNC_WITHIN, first).await {
            Ok(Err(e)) => tracing::debug!("linked with {}: {e:#}", short(&w.member)),
            Err(_) => tracing::debug!(
                "linked with {}: the first sync took too long",
                short(&w.member)
            ),
            Ok(Ok(())) => {}
        }
        return Some(true);
    }
    Some(false)
}

/// How a try to be relayed to a member through a host went.
enum Relayed {
    /// In touch with a device of theirs through it.
    Linked,
    /// The host answered, and none of their devices there agreed.
    Nobody,
    /// The host did not answer.
    NoAnswer,
}

/// Opens a session with a host the member names that is not their device,
/// with their token, asks it for their devices that agree to this one, and
/// is relayed to each (D327, `hosts.md#rendezvous`, `hosts.md#relay`). The
/// session goes through the host end to end, admitted by the token, and is
/// the token's: it links the two for the space as a session with a host of
/// theirs that is their device does. No address of the member's device is
/// asked for or tried, and the host's session is kept while a relay runs
/// through it. `None` where the host is in use this moment.
async fn relay_link(d: &Arc<Daemon>, w: &Wanted, r: &Reach) -> Option<Relayed> {
    let addrs: Vec<SocketAddr> = crate::mailbox::addresses(d, std::slice::from_ref(r), false)
        .await
        .into_iter()
        .map(|(_, a)| a)
        .collect();
    // The session kept with that host, for relays through it already:
    // asked on, with this space's token, since a second would end it
    // (round 1220f).
    let kept = kept(d, &r.host);
    let mut addrs: Vec<Option<SocketAddr>> = addrs.into_iter().map(Some).collect();
    if kept.is_some() {
        addrs = vec![None];
    }
    for addr in addrs {
        let host = match (&kept, addr) {
            (Some(kept), _) => kept.clone(),
            (None, Some(addr)) => {
                let _going = crate::mailbox::going_to(d, r.host)?;
                // A token holder needs no name to be relayed: the member's
                // device judges this one by its key (`hosts.md#what-a-mailbox-learns`).
                match crate::mailbox::at_host(d, r, addr, false).await {
                    Some(s) => s,
                    None => continue,
                }
            }
            (None, None) => continue,
        };
        // closes the session with the host where this opened it, and
        // nothing else relays through it
        let done_with = |host: &cardinal_link::Session, why: &str| {
            if kept.is_none() {
                host.close(why);
            }
        };
        let found = tokio::time::timeout(
            RELAY_WITHIN,
            crate::rendezvous::found_with_token(&host, r.token),
        )
        .await;
        let found = match found {
            Ok(Ok(found)) => found,
            Ok(Err(e)) => {
                tracing::debug!("asking a host of {}'s: {e:#}", short(&w.member));
                done_with(&host, "refused");
                return Some(Relayed::NoAnswer);
            }
            Err(_) => {
                done_with(&host, "no answer");
                return Some(Relayed::NoAnswer);
            }
        };
        let mut reached = Vec::new();
        let mut further = Vec::new();
        for x in found {
            let Some((key, link)) = member_device(d, &w.member, &x) else {
                continue;
            };
            // in session already, for another space: that session carries
            // this one too, and nothing is relayed (round 1220f)
            if let Some(s) = member_session_with(d, &x, &w.member) {
                further.push(s);
                continue;
            }
            if d.session_kind(&x).is_some() {
                continue;
            }
            let channel = crate::rendezvous::channel_with_token(&host, r.token, &key);
            let channel = match tokio::time::timeout(RELAY_WITHIN, channel).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    tracing::debug!("a relay to {}: {e:#}", short(&w.member));
                    continue;
                }
                Err(_) => continue,
            };
            let Some(at) = host.remote_addr() else {
                continue;
            };
            let secret = derive(Purpose::Token, &r.token);
            let target = Target::new(at, CarrierKind::Udp, &link)
                .with_secret(&secret[..])
                .through(&host, channel)
                .within(RELAY_WITHIN);
            let s = match d.endpoint.connect(target).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!("relayed to {}: {e}", short(&w.member));
                    continue;
                }
            };
            lock(&d.mailbox.links).insert(s.peer_static(), (r.token, s.clone()));
            let linked = match d.classify(&s) {
                PeerKind::Token(token, Some(asker)) => {
                    asker.identity == w.member && d.core().member_link(&token, &asker).is_some()
                }
                _ => false,
            };
            if !linked {
                lock(&d.mailbox.links).remove(&s.peer_static());
                s.close("not a member's device for this space");
                continue;
            }
            tracing::info!(
                "in touch with {} for space {}, relayed through a host of theirs at {at}",
                short(&w.member),
                short(&w.space)
            );
            keep_relay(d, host.clone(), s.peer_static());
            d.on_session(s.clone());
            reached.push(s);
        }
        for s in &further {
            carry_further(d, w, r, s).await;
        }
        if reached.is_empty() {
            let_go(d, host, "nobody to relay to");
            return Some(if further.is_empty() {
                Relayed::Nobody
            } else {
                Relayed::Linked
            });
        }
        for s in reached {
            first_sync(d, w, &s).await;
        }
        return Some(Relayed::Linked);
    }
    Some(Relayed::NoAnswer)
}

/// The member's device with static key `x`, from their log: its signing key
/// and link key.
fn member_device(
    d: &Daemon,
    member: &[u8; 32],
    x: &[u8; 32],
) -> Option<(cardinal_identity::KeyId, cardinal_crypto::HybridPublicKey)> {
    let core = d.core();
    let st = core.others.get(member)?.log.state();
    if st.frozen {
        return None;
    }
    st.keys.values().find_map(|k| {
        let link = k.link_key.clone()?;
        (link.x25519() == x).then_some((k.key, link))
    })
}

/// The member's log and the space, reconciled at once on a new link.
async fn first_sync(d: &Arc<Daemon>, w: &Wanted, s: &cardinal_link::Session) {
    let first = async {
        let log = identity_log_label(&w.member);
        net::reconcile_as(d, s, log, Access::Other(w.member)).await?;
        net::reconcile(d, s, w.space).await
    };
    match tokio::time::timeout(FIRST_SYNC_WITHIN, first).await {
        Ok(Err(e)) => tracing::debug!("linked with {}: {e:#}", short(&w.member)),
        Err(_) => tracing::debug!(
            "linked with {}: the first sync took too long",
            short(&w.member)
        ),
        Ok(Ok(())) => {}
    }
}

/// Keeps `host`, a session with someone else's host, while the session with
/// the device `x` that goes through it lasts.
pub(crate) fn keep_relay(d: &Daemon, host: Session, x: [u8; 32]) {
    host.set_keepalive(Some(KEEP_HOST));
    let mut hosts = lock(&d.mailbox.relay_hosts);
    let (kept, through) = hosts
        .entry(host.peer_static())
        .or_insert_with(|| (host.clone(), Default::default()));
    if kept.is_closed() {
        *kept = host;
    }
    through.insert(x);
}

/// The session kept with someone else's host for the relays through it.
pub(crate) fn kept(d: &Daemon, host: &[u8; 32]) -> Option<Session> {
    let hosts = lock(&d.mailbox.relay_hosts);
    let (s, _) = hosts.get(host)?;
    (!s.is_closed()).then(|| s.clone())
}

/// Closes `host`, a session with someone else's host that was opened to be
/// relayed by, for `why`, unless a relay runs through it: this one took the
/// place of any before it, and what ran through that goes on over it.
pub(crate) fn let_go(d: &Daemon, host: Session, why: &str) {
    let x = host.peer_static();
    {
        let mut hosts = lock(&d.mailbox.relay_hosts);
        if let Some((kept, through)) = hosts.get_mut(&x) {
            if through.iter().any(|x| d.session(x).is_some()) {
                if kept.is_closed() {
                    host.set_keepalive(Some(KEEP_HOST));
                    *kept = host;
                }
                return;
            }
        }
    }
    if d.rendezvous.relays_over(&host) {
        return;
    }
    host.close(why);
}

/// Forgets the relays that ended, and the admissions no longer needed:
/// gives the sessions with hosts that relay nothing now, to be closed.
fn tidy_relays(d: &Daemon) -> Vec<cardinal_link::Session> {
    let open = |x: &[u8; 32]| d.session(x).is_some_and(|s| !s.is_closed());
    let mut unused = Vec::new();
    lock(&d.mailbox.relay_hosts).retain(|_, (host, through)| {
        through.retain(|x| open(x));
        let keep = !through.is_empty() && !host.is_closed();
        if !keep && !host.is_closed() {
            unused.push(host.clone());
        }
        keep
    });
    let done: Vec<u64> = lock(&d.mailbox.relay_admits)
        .iter()
        .filter(|(_, (x, at))| at.elapsed() >= ADMIT_FOR && !open(x))
        .map(|(id, _)| *id)
        .collect();
    for id in done {
        lock(&d.mailbox.relay_admits).remove(&id);
        lock(&d.mailbox.secrets).remove(&id);
        d.endpoint.remove_secret(id);
    }
    unused
}

/// Lets the device with link key `link`, a member's this device agreed to
/// be relayed to, open a session with it with `token` (D327): the
/// handshake comes through this person's host, and only that key may use
/// the secret. Kept while that session is open, and a minute unused.
pub(crate) fn admit_relayed(d: &Daemon, token: &[u8; 16], link: &cardinal_crypto::HybridPublicKey) {
    let x = *link.x25519();
    let mut admits = lock(&d.mailbox.relay_admits);
    let mut secrets = lock(&d.mailbox.secrets);
    let known = admits
        .iter_mut()
        .find(|(id, (k, _))| *k == x && secrets.get(*id) == Some(token));
    if let Some((_, (_, at))) = known {
        *at = Instant::now();
        return;
    }
    let mut entry = SecretEntry::new(&derive(Purpose::Token, token)[..]);
    entry.uses = None;
    entry.peer_link_key = Some(link.clone());
    let id = d.endpoint.add_secret(entry);
    secrets.insert(id, *token);
    admits.insert(id, (x, Instant::now()));
}
