//! Coming back with any contact's help (`hosts.md#with-a-contacts-help`,
//! D341). A person who lost every device has their recovery words and sits
//! with, or talks to, someone who has them as a contact. That contact's
//! devices hold the person's identity log, which tells whose the words are
//! and opens with them.
//!
//! The contact's side ([`start`]) shows an invitation marked as this help.
//! It is kept on this device alone and in memory, until it is used, its
//! screen is closed, or [`LASTS`] has passed.
//!
//! The person's side ([`come_back`]) proves the words over it, is given the
//! log and where the person's hosts are, and looks for the account there.
//! Where nobody has it, and only on the person's word that every other
//! device is gone, it removes those, starts a new account, and reaches the
//! contact again by the same invitation.

use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard};
use std::time::Duration;

use cardinal_contact::{EndpointAddr, Invitation, Through, MOST_THROUGH};
use cardinal_crypto::{Algorithm, RecoveryPhrase, RootKey};
use cardinal_encoding::{Record, Value};
use cardinal_identity::{KeyId, Power};
use cardinal_link::{Admission, CarrierKind, Role, Session};
use cardinal_space::account::{self, ContactRecord, Regard};
use cardinal_space::grant::{Endpoint, Grant, RELAY};
use cardinal_sync::identity_log_label;

use crate::api::{self, Ref};
use crate::contacts::Made;
use crate::core::{now_ms, short, Core};
use crate::daemon::{Daemon, PairState};
use crate::host::{NOT_PERMITTED, OP_PROVE, RESTORE_CONTEXT};
use crate::net::{self, Access};

/// How long the code lasts, where nobody closed its screen.
const LASTS: Duration = Duration::from_secs(60 * 60);

/// How many proofs may fail before the code is no longer good.
const FAILURES: u32 = 3;

/// The hosts told of at most: a log and its reach nodes are the person's,
/// but a list has an end.
const MOST_HOSTS: usize = 16;

/// How long one host is given to answer, and to give the account.
const HOST_WITHIN: Duration = Duration::from_secs(25);
const ACCOUNT_WITHIN: Duration = Duration::from_secs(120);

// ---- The contact's side ----

/// A code on show to help one contact come back.
pub(crate) struct Help {
    who: [u8; 32],
    /// What cancels it (`cancel-invitation`).
    id: [u8; 16],
    invitation: Invitation,
    regard: Regard,
    made: u64,
    failed: u32,
}

/// A delivery token made for a code (D343) or an invitation (D348): the host
/// it was registered at, and, once revoked there, when. Kept in
/// [`crate::paths::Paths::help_tokens`] from before it is registered, so that
/// a stop leaves none active. An invitation's is noted by every device of its
/// person's, from the account, so that any of them can revoke it.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct HelpToken {
    host: String,
    token: String,
    revoked_ms: Option<u64>,
    /// Of an invitation that was used: not revoked before this, since the
    /// session it was used in may be another device's and go through it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until_ms: Option<u64>,
}

/// How long a revoked token is remembered, so that what somebody left under
/// it is let go of: longer than a host keeps an envelope.
const REMEMBERED_MS: u64 = 40 * 24 * 60 * 60 * 1000;

/// How long a host is given to take a token.
const REGISTER_WITHIN: Duration = Duration::from_secs(5);

/// The sessions codes were used in, each with its token, which lasts as long
/// as the session does, and [`LASTS`] at most.
pub(crate) type Using = Vec<([u8; 16], Session, std::time::Instant)>;

/// One writer of the tokens' file at a time.
static TOKENS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn tokens(d: &Daemon) -> Vec<HelpToken> {
    let read = std::fs::read(d.paths.help_tokens()).ok();
    read.and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// A code being made, from before its token is noted until it is shown.
struct Making<'a>(&'a Daemon);

impl<'a> Making<'a> {
    fn new(d: &'a Daemon) -> Making<'a> {
        d.help_being_made.fetch_add(1, Ordering::SeqCst);
        Making(d)
    }
}

impl Drop for Making<'_> {
    fn drop(&mut self) {
        self.0.help_being_made.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Changes the tokens noted. An error is one of the disk's.
fn note_tokens(d: &Daemon, change: impl FnOnce(&mut Vec<HelpToken>)) -> std::io::Result<()> {
    let _one = TOKENS.lock().unwrap_or_else(|e| e.into_inner());
    let was = tokens(d);
    let mut now = was.clone();
    change(&mut now);
    if now == was {
        return Ok(());
    }
    let bytes = serde_json::to_vec(&now).unwrap_or_default();
    crate::paths::write_private(&d.paths.help_tokens(), &bytes, 0o600)
}

/// Whether `token` is one made for a code or an invitation, good now or
/// ended: an envelope left under it is let go of unopened (D343, D348).
pub(crate) fn is_help_token(d: &Daemon, token: &[u8; 16]) -> bool {
    let token = hex::encode(token);
    tokens(d).iter().any(|t| t.token == token)
}

/// Whether a code shown here now, or an invitation of this person's that is
/// neither used nor cancelled, names `host` with `token`: whoever comes with
/// it may be relayed to this device (`hosts.md#rendezvous`, D343, D348).
pub(crate) fn shows_through(d: &Daemon, token: &[u8; 16], host: &[u8; 32]) -> bool {
    crate::contacts::passed_on(d)
        .iter()
        .any(|(t, good)| *good && t.token == *token && t.host == *host)
}

/// Notes the tokens of this person's invitations, whichever of their devices
/// made them, and from when one that was used may be revoked: once `closed`,
/// the session it was used in having ended here, or an hour from now.
fn note_invitations(d: &Daemon, closed: &[[u8; 16]]) {
    let theirs = crate::contacts::passing_invitations(d);
    if theirs.is_empty() {
        return;
    }
    let noted = note_tokens(d, |all| {
        for i in &theirs {
            let token = hex::encode(i.through.token);
            let at = match all.iter().position(|t| t.token == token) {
                Some(at) => at,
                // one ended so long ago is forgotten for good
                None if i
                    .made
                    .is_some_and(|at| now_ms().saturating_sub(at) > REMEMBERED_MS) =>
                {
                    continue
                }
                None => {
                    all.push(HelpToken {
                        host: hex::encode(i.through.host),
                        token,
                        revoked_ms: None,
                        until_ms: None,
                    });
                    all.len() - 1
                }
            };
            if closed.contains(&i.through.token) {
                all[at].until_ms = Some(now_ms());
            } else if i.used && all[at].until_ms.is_none() {
                all[at].until_ms = Some(now_ms() + LASTS.as_millis() as u64);
            }
        }
    });
    if let Err(e) = noted {
        tracing::warn!("cannot note the tokens of invitations: {e}");
    }
}

/// Revokes each token whose code has ended, at its host, once this device is
/// in session with that. One a stop left is ended so too.
pub(crate) async fn end_tokens(d: &Arc<Daemon>) {
    // before the tokens are: an invitation used from here on is taken for good
    // this time, and the next time for used
    let good = crate::contacts::passed_on(d);
    let (using, closed): (Vec<[u8; 16]>, Vec<[u8; 16]>) = {
        let mut using = d.helping_now.lock().unwrap_or_else(|e| e.into_inner());
        let lasts = |(_, s, since): &(_, Session, std::time::Instant)| {
            !s.is_closed() && since.elapsed() < LASTS
        };
        let closed = using.iter().filter(|u| !lasts(u)).map(|u| u.0).collect();
        using.retain(lasts);
        (using.iter().map(|(t, ..)| *t).collect(), closed)
    };
    note_invitations(d, &closed);
    // in this order: a token read here while its code is being made is found
    // either still in the making or shown
    let noted = tokens(d);
    if noted.is_empty() || d.help_being_made.load(Ordering::SeqCst) > 0 {
        return;
    }
    let known: Vec<[u8; 32]> = {
        let own = d.core().mailboxes();
        let own = own.iter().map(|(g, _)| *g.link_key.x25519());
        let theirs = crate::hosting::my_hosts(d);
        own.chain(theirs.iter().map(|h| *h.grant.link_key.x25519()))
            .collect()
    };
    for t in noted {
        let bytes = |s: &str| hex::decode(s).ok();
        let token: Option<[u8; 16]> = bytes(&t.token).and_then(|b| b.try_into().ok());
        let host: Option<[u8; 32]> = bytes(&t.host).and_then(|b| b.try_into().ok());
        let old = |ms: u64| now_ms().saturating_sub(ms) > REMEMBERED_MS;
        let gone = |all: &mut Vec<HelpToken>| all.retain(|x| x.token != t.token);
        let done = match (token, host) {
            (Some(_), Some(_)) if t.revoked_ms.is_some_and(old) => note_tokens(d, gone),
            (Some(token), Some(host)) if t.revoked_ms.is_none() => {
                let waits = t.until_ms.is_some_and(|at| now_ms() < at)
                    || good.iter().any(|(t, good)| *good && t.token == token);
                if waits || using.contains(&token) || shows_through(d, &token, &host) {
                    continue;
                }
                // one that is this person's host no longer serves no token
                // of theirs
                if known.contains(&host) && !revoke_at(d, &host, &token).await {
                    continue;
                }
                note_tokens(d, |all| {
                    let it = all.iter_mut().find(|x| x.token == t.token);
                    if let Some(it) = it {
                        it.revoked_ms = Some(now_ms());
                    }
                })
            }
            (Some(_), Some(_)) => Ok(()),
            _ => note_tokens(d, gone),
        };
        if let Err(e) = done {
            tracing::warn!("cannot note the end of a code's token: {e}");
        }
    }
}

/// Revokes `token` at `host`; false where that is to be tried again.
async fn revoke_at(d: &Arc<Daemon>, host: &[u8; 32], token: &[u8; 16]) -> bool {
    let Some(s) = d.session(host) else {
        return false;
    };
    let ask = Record::new()
        .with(0, crate::mailbox::OP_REVOKE)
        .with(1, Value::list([Value::from(*token)]));
    match crate::rendezvous::call(&s, cardinal_link::Service::MAILBOX, ask).await {
        Ok(r) if r.get(0).and_then(Value::as_uint) == Some(crate::mailbox::OP_REVOKE) => {
            tracing::info!("the token of a code that ended is revoked at its host");
            true
        }
        other => {
            tracing::debug!("revoking the token of a code: {other:?}");
            false
        }
    }
}

/// A host that can pass someone far away on to this device, for a code that
/// helps `contact` come back, and what its person calls it
/// (`hosts.md#a-helper-who-is-far-away`, D343): one of this person's own,
/// or, where they trust `contact`, one of a contact who hosts them. It can
/// be reached from outside, relays, is in session with this device, and has
/// taken a token made for this code. `None` where this device is a host
/// itself, which is reached at its own address.
async fn passing_host(d: &Arc<Daemon>, contact: &ContactRecord) -> Option<(String, Through)> {
    let me = d.keys.key();
    let mut hosts: Vec<(String, Grant)> = Vec::new();
    {
        let core = d.core();
        let own = core.mailboxes();
        if own.iter().any(|(_, device)| *device == me) {
            return None;
        }
        let names = core.device_names();
        let helps = core.devices_that_help();
        for (grant, device) in own {
            if helps.contains(&device) {
                let name = names.get(&device).cloned().unwrap_or_default();
                hosts.push((name, grant));
            }
        }
        if contact.connects() {
            // the one to be helped has no device left to host on
            hosts.extend(friends_hosting(&core, Some(contact.identity)));
        }
    }
    register_at_one(d, hosts).await
}

/// The devices of contacts that host this person, but `but`'s, each with
/// what this person calls its owner.
fn friends_hosting(core: &Core, but: Option<[u8; 32]>) -> Vec<(String, Grant)> {
    let contacts = core.contacts();
    let theirs = crate::hosting::keeping_mail_in(core).into_iter();
    theirs
        .filter(|h| Some(h.who) != but)
        .filter_map(|h| {
            let who = contacts.iter().find(|c| c.identity == h.who)?;
            Some((crate::contacts::called(who), h.grant))
        })
        .collect()
}

/// Whether one of this person's own devices, as their host, can be reached
/// from outside: an invitation then names that one, and needs nobody else's.
pub(crate) fn own_from_outside(d: &Daemon) -> bool {
    let own = d.core().mailboxes();
    let mut own = own.iter();
    own.any(|(g, _)| !outside_addresses(d, &g.endpoints).is_empty())
}

/// The friends whose hosting device could pass on whoever uses an invitation
/// of this person's from far away
/// (`contact.md#an-invitation-used-from-far-away`, step 1): none where one
/// of this person's own can be reached from outside.
fn friends_passing_on(d: &Daemon) -> Vec<(String, Grant)> {
    if own_from_outside(d) {
        return Vec::new();
    }
    let mut hosts = friends_hosting(&d.core(), None);
    hosts.retain(|(_, g)| can_pass_on(d, g).is_some());
    hosts
}

/// What this person calls the friend who could pass on whoever uses their
/// invitation, where there is one: their yes to it is asked by hand (D348).
pub(crate) fn friend_passing_on(d: &Daemon) -> Option<String> {
    friends_passing_on(d).into_iter().next().map(|(n, _)| n)
}

/// A friend's host for an invitation that is made while `make` runs, with a
/// token made for it alone, and what this person calls that friend.
pub(crate) async fn through_a_friend<T>(
    d: &Arc<Daemon>,
    make: impl FnOnce(Option<(String, Through)>) -> T,
) -> T {
    // held until the invitation is in the account: until then its token is
    // no invitation's, and would be revoked
    let making = Making::new(d);
    let hosts = friends_passing_on(d);
    let made = make(register_at_one(d, hosts).await);
    drop(making);
    made
}

/// Whether the host of `grant` can pass someone from far away on to this
/// device: the session with it, and its addresses.
fn can_pass_on(d: &Daemon, grant: &Grant) -> Option<(Session, Vec<std::net::SocketAddr>)> {
    if !grant.services.contains(&RELAY) {
        return None;
    }
    let s = d.session(grant.link_key.x25519());
    let s = s.filter(|s| !s.is_relayed())?;
    let at = outside_addresses(d, &grant.endpoints);
    (!at.is_empty()).then_some((s, at))
}

/// The first of `hosts` that can pass someone on and takes a fresh token for
/// it, noted here first.
async fn register_at_one(
    d: &Arc<Daemon>,
    hosts: Vec<(String, Grant)>,
) -> Option<(String, Through)> {
    for (name, grant) in hosts {
        let host = *grant.link_key.x25519();
        let Some((s, at)) = can_pass_on(d, &grant) else {
            continue;
        };
        let token: [u8; 16] = cardinal_crypto::random_bytes();
        let noted = note_tokens(d, |all| {
            all.push(HelpToken {
                host: hex::encode(host),
                token: hex::encode(token),
                revoked_ms: None,
                until_ms: None,
            })
        });
        if let Err(e) = noted {
            tracing::warn!("a code works only nearby: its token cannot be noted: {e}");
            return None;
        }
        let one = Value::Record(Record::new().with(1, token));
        let ask = Record::new()
            .with(0, crate::mailbox::OP_REGISTER)
            .with(1, Value::list([one]));
        let taken = crate::rendezvous::call(&s, cardinal_link::Service::MAILBOX, ask);
        match tokio::time::timeout(REGISTER_WITHIN, taken).await {
            Ok(Ok(r)) if r.get(0).and_then(Value::as_uint) == Some(crate::mailbox::OP_REGISTER) => {
                let endpoints = at
                    .into_iter()
                    .map(|a| EndpointAddr::new(CarrierKind::Udp, a))
                    .collect();
                let through = Through {
                    endpoints,
                    host,
                    token,
                };
                return Some((name, through));
            }
            // it may have taken it all the same: what is noted is revoked
            other => tracing::debug!("a token for a code at {name}: {other:?}"),
        }
    }
    None
}

/// Of a host's endpoints, the addresses someone elsewhere may reach it at,
/// IPv4 first, [`MOST_THROUGH`] at most: none of a home's own network, which
/// say nothing to someone far away. No host name.
fn outside_addresses(d: &Daemon, endpoints: &[Endpoint]) -> Vec<std::net::SocketAddr> {
    let known = d.names.beside_known(endpoints).unwrap_or_default();
    let mut at: Vec<std::net::SocketAddr> = Vec::new();
    for a in known.iter().filter_map(|e| e.socket_addr()) {
        if !only_nearby(&a.ip()) && !at.contains(&a) {
            at.push(a);
        }
    }
    at.sort_by_key(|a| !a.is_ipv4());
    at.truncate(MOST_THROUGH);
    at
}

/// Whether an address is one of a local network's. Loopback is not taken
/// for one: nobody's host names it, but in tests.
pub(crate) fn only_nearby(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => {
            let [a, b, ..] = v.octets();
            v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || (a == 100 && b & 0xc0 == 64)
        }
        std::net::IpAddr::V6(v) => {
            let first = v.segments()[0];
            first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80 || v.is_unspecified()
        }
    }
}

fn lock(d: &Daemon) -> MutexGuard<'_, Vec<Help>> {
    d.helping.lock().unwrap_or_else(|e| e.into_inner())
}

/// The codes on show, among the invitations this person made.
pub(crate) fn made(d: &Daemon) -> Vec<Made> {
    let one = |h: &Help| Made {
        record: account::InvitationRecord {
            met: None,
            node: h.id,
            entry: [0; 32],
            invitation: h.invitation.to_record(),
            regard: h.regard,
            cancelled: false,
            used: 0,
            meant_for: None,
            moves: None,
            suite: None,
            in_space: None,
        },
        invitation: h.invitation.clone(),
        at: Some(h.made),
        here_only: true,
    };
    lock(d).iter().map(one).collect()
}

/// Shows a code that lets `who`, a contact, come back with their words. A
/// new one takes the place of the last for them.
pub async fn start(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    address: Option<&str>,
) -> anyhow::Result<api::HelpBackReply> {
    let contact: ContactRecord = crate::contacts::find_ref(d, who)?;
    let name = crate::contacts::called(&contact);
    anyhow::ensure!(!contact.refused, "you refused {name}");
    {
        let core = d.core();
        if let Some(why) = core.untrusted(&contact.identity) {
            anyhow::bail!("{}", why.said_of(&name));
        }
        anyhow::ensure!(
            core.others.contains_key(&contact.identity),
            "this device does not hold what tells {name}'s words from another's yet"
        );
    }
    // where this fails, the token is revoked with those of codes that ended
    let making = Making::new(d);
    let (passed_by, through) = passing_host(d, &contact).await.unzip();
    let invitation = crate::contacts::help_invitation(d, address, contact.identity, through)?;
    let id: [u8; 16] = cardinal_crypto::random_bytes();
    let code = invitation.to_text();
    {
        let mut all = lock(d);
        all.retain(|h| h.who != contact.identity);
        all.push(Help {
            who: contact.identity,
            id,
            invitation,
            regard: contact.regard,
            made: now_ms(),
            failed: 0,
        });
    }
    drop(making);
    crate::contacts::admit_invitations(d);
    // the one it took the place of
    end_soon(d);
    let later = Arc::downgrade(d);
    tokio::spawn(async move {
        tokio::time::sleep(LASTS).await;
        if let Some(d) = later.upgrade() {
            stop(&d, &id);
        }
    });
    Ok(api::HelpBackReply {
        code,
        id,
        name,
        through: passed_by,
    })
}

/// [`end_tokens`], now: a code has ended.
fn end_soon(d: &Daemon) {
    d.mailbox.hosted.look();
}

/// Ends the code `id`, as closing its screen does; whether there was one.
pub(crate) fn stop(d: &Daemon, id: &[u8; 16]) -> bool {
    let was = {
        let mut all = lock(d);
        let before = all.len();
        all.retain(|h| h.id != *id);
        all.len() < before
    };
    if was {
        crate::contacts::admit_invitations(d);
        end_soon(d);
    }
    was
}

/// Notes the use, in session `s`, of the code whose secret is `secret`,
/// which ends it; whether it is one. The token it may have named lasts while
/// that session does.
pub(crate) fn used(d: &Daemon, secret: &[u8; 16], s: &Session) -> bool {
    let mut all = lock(d);
    let Some(at) = all.iter().position(|h| h.invitation.secret == *secret) else {
        return false;
    };
    // noted as in use before it is shown no longer: `end_tokens` looks at
    // both
    if let Some(t) = &all[at].invitation.through {
        in_use(d, t, s);
    }
    all.remove(at);
    true
}

/// Notes that the invitation that names `t` is used in session `s`: its
/// token lasts while that does, and [`LASTS`] at most.
pub(crate) fn in_use(d: &Daemon, t: &Through, s: &Session) {
    let mut using = d.helping_now.lock().unwrap_or_else(|e| e.into_inner());
    using.push((t.token, s.clone(), std::time::Instant::now()));
}

/// Whom a session is to help, where it was opened with a code on show here
/// and says nothing of who opened it: the first session of a new device.
/// The second makes its device claim, and is any invitation's.
pub(crate) fn session_of(d: &Daemon, s: &Session) -> Option<[u8; 32]> {
    if s.role() != Role::Responder || s.peer_identity().is_some() {
        return None;
    }
    let Admission::Secret { id, .. } = s.admission() else {
        return None;
    };
    let admitted = d.admitted_invitations();
    let secret = admitted.iter().find(|(_, i)| **i == id).map(|(s, _)| *s)?;
    drop(admitted);
    let all = lock(d);
    let help = all.iter().find(|h| h.invitation.secret == secret)?;
    Some(help.who)
}

/// Answers a `prove` in a session to help `who`: where the root key is
/// theirs, whose it is and where their hosts are. The same error for
/// whatever is wrong; `true` with it once that was one too many.
pub(crate) fn prove(d: &Daemon, s: &Session, who: [u8; 32], v: &Value) -> (Record, bool) {
    let binding = s.restore_binding();
    if binding.is_some_and(|b| proved(&d.core(), &b, &who, v).is_some()) {
        let hosts = hosts_of(d, &who);
        d.set_proven(s.peer_static(), who);
        tracing::info!("{} proved their recovery words here", short(&who));
        let hosts = Value::list(hosts.iter().map(|(at, key)| {
            let at = Value::list(at.iter().map(|e| Value::Record(e.to_record())));
            Value::Record(Record::new().with(1, at).with(2, *key))
        }));
        let reply = Record::new().with(0, OP_PROVE).with(1, who).with(2, hosts);
        return (reply, false);
    }
    let over = {
        let mut all = lock(d);
        let help = all.iter_mut().find(|h| h.who == who);
        help.is_some_and(|h| {
            h.failed += 1;
            h.failed >= FAILURES
        })
    };
    if over {
        tracing::warn!("three wrong proofs: the code to help {} ends", short(&who));
        lock(d).retain(|h| h.who != who);
        crate::contacts::admit_invitations(d);
        end_soon(d);
    }
    (crate::host::error(NOT_PERMITTED), over)
}

/// Whether `v` proves, in the session whose mandatory rekey made `binding`, that its
/// sender holds the root key of `who`, as their log says now. Nothing does
/// while they are contested or frozen.
pub(crate) fn proved(core: &Core, binding: &[u8; 32], who: &[u8; 32], v: &Value) -> Option<()> {
    let r = v.as_record()?;
    let public = r.get(1)?.as_bytes()?;
    let signature = r.get(2)?.as_bytes()?;
    Algorithm::Root1
        .verify(public, RESTORE_CONTEXT, binding, signature)
        .ok()?;
    let root = Algorithm::Root1.fingerprint(public);
    if core.untrusted(who).is_some() {
        return None;
    }
    let state = core.others.get(who)?.log.state();
    (state.power(&root) == Some(Power::Root)).then_some(())
}

/// The person's hosts, as far as this device knows them: this person's own
/// devices that store for them, then each host their reach nodes name in
/// the spaces the two share, once. Never a token.
fn hosts_of(d: &Daemon, who: &[u8; 32]) -> Vec<(Vec<Endpoint>, [u8; 32])> {
    let here = *d.keys.link.public_key().x25519();
    let mut out: Vec<(Vec<Endpoint>, [u8; 32])> = Vec::new();
    let core = d.core();
    for g in crate::storing::given_to(&core, who) {
        let key = *g.link_key.x25519();
        let mut at = usable(&g.endpoints);
        if at.is_empty() && key == here {
            let port = d.endpoint.tcp_addr().map_or(0, |a| a.port());
            let near = crate::addresses::offered_now(d, port);
            at = near
                .into_iter()
                .filter_map(|a| Endpoint::parse(&a.to_string()))
                .collect();
        }
        take(&mut out, at, key);
    }
    for (id, h) in &core.spaces {
        if h.space.is_some() && core.shares(who, id) {
            for r in core.reach_of(id, who) {
                take(&mut out, usable(&r.endpoints), r.host);
            }
        }
    }
    out.truncate(MOST_HOSTS);
    out
}

fn usable(at: &[Endpoint]) -> Vec<Endpoint> {
    at.iter().filter(|e| e.usable()).cloned().collect()
}

fn take(out: &mut Vec<(Vec<Endpoint>, [u8; 32])>, at: Vec<Endpoint>, key: [u8; 32]) {
    if !at.is_empty() && !out.iter().any(|(_, k)| *k == key) {
        out.push((at, key));
    }
}

// ---- The person's side ----

/// One at a time: each reads whether this device is anyone's, and makes it
/// so.
static COMING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Brings a person back on this new device by their `words` and the `code` a
/// contact shows. With `all_gone`, the person said that none of their other
/// devices is left; without it, where nobody has the account, nothing is
/// changed and the reply says so. `name` is what they call themselves.
pub async fn come_back(
    d: &Arc<Daemon>,
    words: &str,
    code: &str,
    all_gone: bool,
    name: Option<&str>,
) -> anyhow::Result<api::RestoreWithHelpReply> {
    let _one = COMING.lock().await;
    let phrase = RecoveryPhrase::parse(words).map_err(|e| anyhow::anyhow!("{e}"))?;
    let root = phrase.root_signing_key();
    let invitation = Invitation::from_text(code.trim())
        .map_err(|_| anyhow::anyhow!("that is not a code a contact shows"))?;
    let who = invitation.for_identity.filter(|_| invitation.restore);
    let who = who.ok_or_else(|| {
        anyhow::anyhow!(
            "that is an ordinary invitation. Ask them to open your name among their people, \
             and choose to help you come back. Nothing was changed."
        )
    })?;
    let (me, account) = {
        let core = d.core();
        (core.me(), core.account_id().is_some())
    };
    anyhow::ensure!(
        me.is_none_or(|me| me == who),
        "this device already belongs to someone. Nothing was changed."
    );
    if account {
        // it got as far as this before: what is left is to reach them
        anyhow::ensure!(
            crate::recovery::root_from_words(d, words).is_ok(),
            "this device already belongs to someone. Nothing was changed."
        );
        return Ok(reach(d, code, reply(&invitation)).await);
    }
    let hosts = prove_to(d, &invitation, who, &root).await?;
    if let Some(from) = account_from(d, &phrase, &hosts).await {
        return Ok(api::RestoreWithHelpReply {
            account: true,
            from: Some(from),
            ..reply(&invitation)
        });
    }
    let others = others_of(d, &who, &root)?;
    if !all_gone {
        return Ok(api::RestoreWithHelpReply {
            others: others.len() as u64,
            ..reply(&invitation)
        });
    }
    let person = name.map(str::trim).filter(|n| !n.is_empty());
    let person = person.map_or_else(crate::config::default_person, str::to_owned);
    crate::names::travels(&person)?;
    start_again(d, &phrase, &root, who, &person)?;
    let r = api::RestoreWithHelpReply {
        others: others.len() as u64,
        started: true,
        ..reply(&invitation)
    };
    Ok(reach(d, code, r).await)
}

fn reply(invitation: &Invitation) -> api::RestoreWithHelpReply {
    api::RestoreWithHelpReply {
        account: false,
        from: None,
        others: 0,
        started: false,
        name: invitation.name.clone(),
        reached: false,
        why: None,
    }
}

/// The first session: proves the words, and takes the person's log. Gives
/// where the contact says the person's hosts are.
async fn prove_to(
    d: &Arc<Daemon>,
    invitation: &Invitation,
    who: [u8; 32],
    root: &RootKey,
) -> anyhow::Result<Vec<(Vec<Endpoint>, [u8; 32])>> {
    let (s, via) = crate::contacts::dial_help(d, invitation, true).await?;
    let theirs = s.peer_identity().map(|p| p.identity);
    anyhow::ensure!(
        theirs == Some(invitation.inviter),
        "the device at that address is not the one that shows the code"
    );
    let done = async {
        let proof = crate::host::send_proof_for(&s, root).await?;
        let (id, mut hosts) = proof.ok_or_else(|| {
            anyhow::anyhow!(
                "these are not the words of the person they are helping, or they can no longer \
                 tell; nothing was changed"
            )
        })?;
        anyhow::ensure!(id == who, "that device answered for someone else");
        let label = identity_log_label(&who);
        let access = match d.core().me() {
            Some(_) => Access::Full,
            None => Access::Join(who),
        };
        net::reconcile_as(d, &s, label, access).await?;
        if via.is_none() {
            reached_first(&mut hosts, &s);
        }
        anyhow::Ok(hosts)
    }
    .await;
    s.close("that is all of it");
    if let Some(via) = via {
        // the close goes through it
        tokio::time::sleep(Duration::from_millis(200)).await;
        crate::members::let_go(d, via.host, "done");
    }
    done
}

/// Where the helping device is one of `hosts` itself, puts the address it was
/// just reached at first: what it lists of its own may not work from here.
fn reached_first(hosts: &mut [(Vec<Endpoint>, [u8; 32])], s: &Session) {
    let key = s.peer_static();
    let at = s.remote_addr().map(|a| a.to_string());
    let Some(at) = at.and_then(|a| Endpoint::parse(&a)) else {
        return;
    };
    if let Some((all, _)) = hosts.iter_mut().find(|(_, k)| *k == key) {
        all.retain(|e| *e != at);
        all.insert(0, at);
    }
}

/// Tries each of `hosts` for the account; the address of the one that gave
/// it.
async fn account_from(
    d: &Arc<Daemon>,
    phrase: &RecoveryPhrase,
    hosts: &[(Vec<Endpoint>, [u8; 32])],
) -> Option<String> {
    for (at, key) in hosts {
        for e in at {
            let at = e.to_string();
            tracing::info!("looking for the account at {at}");
            let tried = crate::host::restore_at(d, phrase, &at, key, HOST_WITHIN);
            match tokio::time::timeout(ACCOUNT_WITHIN, tried).await {
                Ok(Ok(())) if account_comes(d).await => return Some(at),
                Ok(Ok(())) => tracing::info!("{at} gave no account"),
                Ok(Err(e)) => tracing::info!("{at}: {e:#}"),
                Err(_) => tracing::info!("{at} took too long"),
            }
            if d.core().account_id().is_some() {
                return Some(at);
            }
        }
    }
    None
}

/// Waits for the account from a device of the person's own that took this
/// one in, which sends it as it does everything.
async fn account_comes(d: &Daemon) -> bool {
    let until = tokio::time::Instant::now() + ACCOUNT_WITHIN;
    while tokio::time::Instant::now() < until {
        if d.core().account_id().is_some() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}

/// The person's other devices, as their log says, for the root to remove;
/// refused where the words cannot act for them now.
fn others_of(d: &Daemon, who: &[u8; 32], root: &RootKey) -> anyhow::Result<Vec<KeyId>> {
    let core = d.core();
    let joining = match core.identity.as_ref() {
        Some(_) => None,
        None => core.joining_log(who),
    };
    let log = joining.as_ref().or(core.identity.as_ref().map(|i| &i.log));
    let log = log.ok_or_else(|| anyhow::anyhow!("that device did not send the identity log"))?;
    if let Some(why) = crate::recovery::why_not_root(log, &root.fingerprint()) {
        anyhow::bail!(why);
    }
    let me = d.keys.key();
    let st = log.state();
    let keys = st.keys.keys().filter(|k| **k != me);
    Ok(keys
        .filter(|k| st.power(k) < Some(Power::Root))
        .copied()
        .collect())
}

/// Makes this device the person's only one, with a new account. Each step
/// may be done again, where the service stopped before the last.
fn start_again(
    d: &Arc<Daemon>,
    phrase: &RecoveryPhrase,
    root: &RootKey,
    who: [u8; 32],
    person: &str,
) -> anyhow::Result<()> {
    let joined = d.core().identity.is_some();
    if !joined {
        {
            let mut ps = d.pairing.lock().unwrap_or_else(|e| e.into_inner());
            crate::pair::end_shown(d);
            *ps = PairState::Idle;
        }
        let (entry, _) = d.core().add_restoring_device(&who, phrase)?;
        let label = identity_log_label(&who);
        d.ingest(label, vec![entry], Access::Join(who))?;
    }
    let lost = others_of(d, &who, root)?;
    if !joined || !crate::recovering::is_restored(d) {
        crate::recovering::restored(d);
    }
    // noted first: once removed, the log does not say which were lost
    for key in &lost {
        crate::recovering::note_lost(d, key);
    }
    {
        let mut core = d.core();
        let ident = core.identity.as_mut();
        let ident = ident.ok_or_else(|| anyhow::anyhow!("this device did not join its person"))?;
        for key in &lost {
            let e = ident.log.remove_lost_key(root, key)?;
            ident.record_own(&e)?;
        }
        // also where none is left to remove: the service may have stopped
        // between the last removal and this
        let new = cardinal_crypto::HybridKeyPair::generate();
        let e = ident.log.set_encryption_key(root, &new, &ident.enc)?;
        ident.record_own(&e)?;
        let k = ident.log.open_encryption_key(&d.keys.device)?;
        ident.enc = ident.log.key_chain(k);
        core.identity_updated();
        if core.account_id().is_none() {
            let config = d.config().clone();
            crate::setup::create_spaces(&mut core, &d.keys, &config, person)?;
        }
    }
    d.identity_changed();
    crate::recovering::tend_recovered(d);
    d.housekeeping();
    tracing::info!(
        "{} came back with their words: {} other devices removed, a new account",
        short(&who),
        lost.len()
    );
    Ok(())
}

/// Reaches the contact again with the same code, now as the person. Where
/// that fails they are back all the same, and reach them by any invitation.
async fn reach(
    d: &Arc<Daemon>,
    code: &str,
    r: api::RestoreWithHelpReply,
) -> api::RestoreWithHelpReply {
    match crate::contacts::accept_help(d, code).await {
        Ok(_) => api::RestoreWithHelpReply { reached: true, ..r },
        Err(e) => {
            tracing::warn!("reaching who helped: {e:#}");
            api::RestoreWithHelpReply {
                why: Some(format!("{e:#}")),
                ..r
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;

    /// A new device stopped after it removed the lost ones, before a fresh
    /// encryption key and the account: asked again it does the rest, and
    /// what the lost ones could open with ends there.
    #[tokio::test]
    async fn a_stop_midway_is_gone_on_from() {
        let old = tempfile::tempdir().unwrap();
        let (paths, config, words) = crate::testing::set_up_words(old.path());
        let phrase = RecoveryPhrase::parse(&words).unwrap();
        let keys = Arc::new(crate::keys::Keys::load_or_create(&paths.device_key()).unwrap());
        let (who, lost, log) = {
            let core = Core::load(&paths, keys.clone()).unwrap();
            let ident = core.identity.as_ref().unwrap();
            (ident.id(), keys.key(), ident.all_entries())
        };
        let root = phrase.root_signing_key();

        let new = tempfile::tempdir().unwrap();
        let d = Daemon::start(Paths::at(new.path()), config).await.unwrap();
        let label = identity_log_label(&who);
        d.ingest(label, log, Access::Join(who)).unwrap();
        let (entry, _) = d.core().add_restoring_device(&who, &phrase).unwrap();
        d.ingest(label, vec![entry], Access::Join(who)).unwrap();
        assert_eq!(others_of(&d, &who, &root).unwrap(), [lost]);
        crate::recovering::restored(&d);
        crate::recovering::note_lost(&d, &lost);
        let theirs = {
            let mut core = d.core();
            let ident = core.identity.as_mut().unwrap();
            let e = ident.log.remove_lost_key(&root, &lost).unwrap();
            ident.record_own(&e).unwrap();
            core.identity_updated();
            assert!(core.account_id().is_none());
            enc(&core)
        };

        start_again(&d, &phrase, &root, who, "Ana").unwrap();
        let core = d.core();
        assert!(core.account_id().is_some(), "a new account");
        assert_ne!(enc(&core), theirs, "a fresh encryption key");
        assert!(core.account_started_again());
        drop(core);
        let noted = std::fs::read_to_string(d.paths.recovered()).unwrap();
        assert!(noted.contains(&hex::encode(lost)), "still noted as lost");
    }

    /// A code's token is noted before it is shown, let alone while its code
    /// is, and ended with it, also where a stop of the service ended it.
    #[tokio::test]
    async fn a_codes_token_ends_with_the_code() {
        let root = tempfile::tempdir().unwrap();
        let (paths, config, _) = crate::testing::set_up_words(root.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let (host, token) = ([7u8; 32], [8u8; 16]);
        let noted = HelpToken {
            host: hex::encode(host),
            token: hex::encode(token),
            revoked_ms: None,
            until_ms: None,
        };
        let making = Making::new(&d);
        note_tokens(&d, |all| all.push(noted.clone())).unwrap();
        end_tokens(&d).await;
        assert_eq!(tokens(&d), std::slice::from_ref(&noted), "being made");

        let who = d.core().identity.as_ref().unwrap().id();
        let at = EndpointAddr::new(CarrierKind::Udp, "203.0.113.9:7171".parse().unwrap());
        let through = Through {
            endpoints: vec![at],
            host,
            token,
        };
        let address = Some("203.0.113.8:7171");
        let invitation = crate::contacts::help_invitation(&d, address, who, Some(through));
        let id = [9u8; 16];
        lock(&d).push(Help {
            who,
            id,
            invitation: invitation.unwrap(),
            regard: Default::default(),
            made: now_ms(),
            failed: 0,
        });
        drop(making);
        end_tokens(&d).await;
        assert_eq!(tokens(&d), [noted], "shown");
        assert!(shows_through(&d, &token, &host));
        assert!(!shows_through(&d, &token, &[1; 32]), "another host");
        assert!(!shows_through(&d, &[1; 16], &host), "another token");

        assert!(stop(&d, &id));
        assert!(!shows_through(&d, &token, &host));
        end_tokens(&d).await;
        assert!(tokens(&d)[0].revoked_ms.is_some(), "ended");
        assert!(is_help_token(&d, &token), "what is left under it is known");
        note_tokens(&d, |all| all[0].revoked_ms = Some(1)).unwrap();
        end_tokens(&d).await;
        assert!(tokens(&d).is_empty(), "forgotten in time");
    }

    #[test]
    fn a_homes_own_addresses_are_only_nearby() {
        for near in ["192.168.1.4", "10.0.0.1", "100.64.3.2", "169.254.1.1"] {
            assert!(only_nearby(&near.parse().unwrap()), "{near}");
        }
        for near in ["fd00::1", "fe80::1", "::"] {
            assert!(only_nearby(&near.parse().unwrap()), "{near}");
        }
        for far in ["203.0.113.9", "100.128.0.1", "2001:db8::1"] {
            assert!(!only_nearby(&far.parse().unwrap()), "{far}");
        }
    }

    fn enc(core: &Core) -> [u8; 32] {
        let ident = core.identity.as_ref().unwrap();
        let st = ident.log.state();
        *st.encryption_key.as_ref().unwrap().public.x25519()
    }
}
