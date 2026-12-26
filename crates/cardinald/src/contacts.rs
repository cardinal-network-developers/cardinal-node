//! Other people (`contact.md`): invitations, the relationship space two
//! people get from one, and the conversation in it.
//!
//! An invitation is a secret that lets one session through. The two devices
//! say who they are, take each other's identity logs, and the inviter creates
//! a space with both as writers and no owner. After that they are contacts.
//! If each trusts the other, their devices may open sessions with each
//! other, for what they share and nothing else. If not, the session ends
//! there, and a device answers the other's as it answers a stranger's.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use std::collections::{HashMap, HashSet};

use cardinal_blob::{BlobReader, BlobRef, BlobWriter, ConvergenceSecret};
use cardinal_contact::{ContactMessage, EndpointAddr, Invitation, Through};
use cardinal_encoding::Value;
use cardinal_link::{CarrierKind, Priority, SecretEntry, Service, Session, Stream, Target};
use cardinal_space::account::{self, ContactRecord, Regard};
use cardinal_space::{relationship, NodeId, Space, SpaceId, SpaceOp};
use cardinal_sync::identity_log_label;
#[cfg(any(test, debug_assertions, feature = "by-name"))]
use serde_json::{json, Value as Json};
use tokio::io::AsyncWriteExt;

use crate::api::table::{Attachment, ContactReply, Message, MessagesReply, Reaction};
use crate::api::Ref;
use crate::core::{now_ms, short, Core, Untrusted};
use crate::daemon::{Daemon, PeerKind};
use crate::net::Access;
use crate::{mailbox, net};

/// The longest message here: a sealed genesis wrapped for two.
const MAX_MESSAGE: usize = 64 * 1024;
/// How long an exchange may take.
const EXCHANGE_WITHIN: Duration = Duration::from_secs(20);
/// The most text that is sure to fit in an envelope, with all an entry holds
/// besides.
const LEFT_AT_A_HOST: usize = 400;
/// How long `done` may take to arrive, before a session that ends with it
/// goes.
const DONE_WITHIN: Duration = Duration::from_secs(3);
/// How many times to look for a session to confirm a message on. After that
/// the next session, or a host, does it.
const CONFIRM_TRIES: usize = 6;
const CONFIRM_AGAIN: Duration = Duration::from_millis(500);

pub(crate) fn identity(d: &Daemon) -> anyhow::Result<[u8; 32]> {
    d.core()
        .identity
        .as_ref()
        .map(|i| i.id())
        .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone"))
}

/// Makes an invitation. With `address`, it is to this device there. Without,
/// it is to this person's host if they have one, which is always on and which
/// anyone can reach, and to this device on its local network if not. It is
/// kept in the account space, so every device of this person answers it,
/// with whom it is `meant_for`, by the name this person gives them (D110).
pub fn invite(
    d: &Arc<Daemon>,
    address: Option<&str>,
    name: Option<&str>,
    regard: Regard,
    meant_for: Option<&str>,
) -> anyhow::Result<crate::api::InviteReply> {
    invite_in(d, address, name, regard, meant_for, None)
}

/// [`invite`], making the relationship space, where it makes one, in the
/// space suite numbered `suite`, or the one this service chooses (D206).
/// A suite asked for is written in the invitation node (field 12, by its
/// document's hash, D217), so whichever of the person's devices answers
/// makes the relationship in it, after a restart too.
pub fn invite_in(
    d: &Arc<Daemon>,
    address: Option<&str>,
    name: Option<&str>,
    regard: Regard,
    meant_for: Option<&str>,
    suite: Option<u64>,
) -> anyhow::Result<crate::api::InviteReply> {
    invite_through(d, address, name, regard, meant_for, suite, None)
}

/// [`invite_in`], for someone far away: where the person said yes to it, and
/// none of their own devices can be reached from outside, a friend's device
/// that hosts them passes whoever uses it on
/// (`contact.md#an-invitation-used-from-far-away`, D348). The reply says
/// which friend's, or which could.
pub async fn invite_from_afar(
    d: &Arc<Daemon>,
    address: Option<&str>,
    name: Option<&str>,
    regard: Regard,
    meant_for: Option<&str>,
    suite: Option<u64>,
) -> anyhow::Result<crate::api::InviteReply> {
    crate::helped::through_a_friend(d, |friend| {
        invite_through(d, address, name, regard, meant_for, suite, friend)
    })
    .await
}

fn invite_through(
    d: &Arc<Daemon>,
    address: Option<&str>,
    name: Option<&str>,
    regard: Regard,
    meant_for: Option<&str>,
    suite: Option<u64>,
    friend: Option<(String, Through)>,
) -> anyhow::Result<crate::api::InviteReply> {
    let in_suite = crate::groups::suite_asked(suite)?;
    let promised = suite.is_some().then_some(in_suite);
    let (friend, through) = friend.unzip();
    let invitation = invite_with(
        d, address, name, regard, None, None, None, meant_for, None, promised, through,
    )?;
    let near = |e: &EndpointAddr| {
        e.socket_addr()
            .is_some_and(|a| crate::helped::only_nearby(&a.ip()))
    };
    let nearby = friend.is_none()
        && !crate::helped::own_from_outside(d)
        && invitation.endpoint.as_ref().is_none_or(near);
    let could = match friend {
        Some(_) => None,
        None => crate::helped::friend_passing_on(d),
    };
    Ok(crate::api::InviteReply {
        code: invitation.to_text(),
        suite: cardinal_identity::suites::space_suite_number(&in_suite),
        through: friend,
        could_pass_on: could,
        nearby: nearby.then_some(true),
    })
}

/// Makes an invitation, for one identity alone if `for_identity` is given,
/// and noting how whoever uses it will have met this person.
pub(crate) fn invite_for(
    d: &Arc<Daemon>,
    address: Option<&str>,
    name: Option<&str>,
    regard: Regard,
    for_identity: Option<[u8; 32]>,
    met: Option<&account::Met>,
) -> anyhow::Result<Invitation> {
    invite_with(
        d,
        address,
        name,
        regard,
        for_identity,
        met,
        None,
        None,
        None,
        None,
        None,
    )
}

/// An invitation between a recovery helper and a guardian of
/// `recovery_of` (`contact.md#invitations`, field 9), made by either. The
/// two trust each other for as long as the recovery takes, and introduce
/// nobody.
pub(crate) fn invite_recovery(
    d: &Arc<Daemon>,
    address: Option<&str>,
    recovery_of: [u8; 32],
) -> anyhow::Result<Invitation> {
    let regard = Regard {
        trusted: true,
        introductions: false,
    };
    invite_with(
        d,
        address,
        None,
        regard,
        None,
        None,
        Some(recovery_of),
        None,
        None,
        None,
        // its friend's host would say whose persona a guardian's is (D348)
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn invite_with(
    d: &Arc<Daemon>,
    address: Option<&str>,
    name: Option<&str>,
    regard: Regard,
    for_identity: Option<[u8; 32]>,
    met: Option<&account::Met>,
    recovery_of: Option<[u8; 32]>,
    meant_for: Option<&str>,
    moves: Option<([u8; 32], SpaceId)>,
    suite: Option<[u8; 32]>,
    through: Option<Through>,
) -> anyhow::Result<Invitation> {
    if let Some(n) = name {
        crate::names::travels(n.trim())?;
    }
    let me = identity(d)?;
    let near = answered_at(d, address, own_host(d), recovery_of.is_some());
    let mut invitation = invitation_at(d, me, near, address.is_some(), through)?;
    // an address the person gave is the only one, and a recovery's says no
    // more of where anyone is than it must
    if address.is_none() && recovery_of.is_none() {
        invitation.also = also_at(d, &invitation);
    }
    // the name this person suggests for themselves, unless told another
    invitation.name = Some(name.map_or_else(|| crate::names::my_name(d), str::to_owned));
    invitation.for_identity = for_identity;
    invitation.recovery_of = recovery_of;
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let op = match moves {
        // it says whom it moves, and to which space, so that whichever of
        // the person's devices answers it moves it (D208)
        Some((who, space)) => {
            account::create_invitation_moving(invitation.to_record(), regard, &who, &space)
        }
        None => {
            let suite = suite.as_ref();
            account::create_invitation_met(invitation.to_record(), regard, met, meant_for, suite)
        }
    };
    d.write_and_push(&account, vec![op])?;
    admit_invitations(d);
    Ok(invitation)
}

/// An invitation that helps `who`, a contact, come back with their words
/// (`hosts.md#with-a-contacts-help`, D341). It is kept by whoever asks, on
/// this device alone, so it names this device: at the address given, at
/// this device's own as a host, or as one without a host is named. With a
/// host to pass it on, `through`, it needs no address of its own (D344).
pub(crate) fn help_invitation(
    d: &Arc<Daemon>,
    address: Option<&str>,
    who: [u8; 32],
    through: Option<Through>,
) -> anyhow::Result<Invitation> {
    let me = identity(d)?;
    let here = *d.keys.link.public_key().x25519();
    let host = own_host(d).filter(|(key, _)| *key == here);
    let near = answered_at(d, address, host, false);
    let mut invitation = invitation_at(d, me, near, address.is_some(), through)?;
    invitation.name = Some(crate::names::my_name(d));
    invitation.for_identity = Some(who);
    invitation.restore = true;
    Ok(invitation)
}

/// An invitation of `me` answered `near`, and passed on `through` a host
/// where there is one. With that it needs no address of its own (D344),
/// unless the person `gave` one that is none.
fn invitation_at(
    d: &Daemon,
    me: [u8; 32],
    near: anyhow::Result<([u8; 32], EndpointAddr)>,
    gave: bool,
    through: Option<Through>,
) -> anyhow::Result<Invitation> {
    let mut invitation = match near {
        Ok((responder, endpoint)) => Invitation::new(me, responder, endpoint),
        Err(e) if through.is_none() || gave => return Err(e),
        Err(_) => {
            let nowhere = EndpointAddr::new(CarrierKind::Udp, ([0, 0, 0, 0], 0).into());
            let here = *d.keys.link.public_key().x25519();
            let mut i = Invitation::new(me, here, nowhere);
            i.endpoint = None;
            i
        }
    };
    invitation.through = through;
    Ok(invitation)
}

/// Which device answers an invitation, and where: this one at `address`
/// where the person gave one, else `host`, else this one at an address
/// someone nearby can use.
fn answered_at(
    d: &Arc<Daemon>,
    address: Option<&str>,
    host: Option<([u8; 32], EndpointAddr)>,
    recovery: bool,
) -> anyhow::Result<([u8; 32], EndpointAddr)> {
    let here = *d.keys.link.public_key().x25519();
    let port = d
        .endpoint
        .udp_addr()
        .or(d.endpoint.tcp_addr())
        .map_or(0, |a| a.port());
    Ok(match address {
        Some(a) => (
            here,
            EndpointAddr::new(
                CarrierKind::Udp,
                a.parse().map_err(|_| {
                    anyhow::anyhow!("{a} is not an address; it looks like 203.0.113.9:7172")
                })?,
            ),
        ),
        None => match host {
            Some(host) => host,
            None => {
                // Without a host, an invitation is for someone on the same
                // local network or VPN (D316). A device that listens on one
                // address gives that one, as its person chose.
                let bound = d.endpoint.udp_addr().or(d.endpoint.tcp_addr());
                let bound = bound.map(|a| SocketAddr::new(a.ip(), port));
                // a recovery invitation takes no address from the person,
                // and its refusal offers none to give (gtk2-18)
                let none = crate::addresses::none_to_offer(recovery);
                let at = crate::addresses::for_invitation(d, bound)
                    .ok_or_else(|| anyhow::anyhow!("{none}"))?;
                (here, EndpointAddr::new(CarrierKind::Udp, at))
            }
        },
    })
}

/// This person's host, by static key, at an address: of its grant's, one
/// that is not loopback, link-local or a carrier's (judged by its range
/// alone, since the addresses are another device's), IPv4 first, in the
/// grant's order (D316). An invitation has one endpoint, and never names a
/// host by a name alone
/// (D142): a host whose
/// grant gives only names, as one written before D142 may, is named at
/// what a name gave when last looked up here, or else not at all, and the
/// invitation names this device instead.
fn own_host(d: &Daemon) -> Option<([u8; 32], EndpointAddr)> {
    let hosts = d.core().mailboxes();
    let at = |grant: &cardinal_space::grant::Grant, names: bool| {
        let usable = grant.endpoints.iter().filter(|e| e.usable());
        let addrs: Vec<SocketAddr> = match names {
            false => usable.filter_map(|e| e.socket_addr()).collect(),
            true => usable.flat_map(|e| d.names.known(e)).collect(),
        };
        let a = best_of_grant(&addrs)?;
        Some((
            *grant.link_key.x25519(),
            EndpointAddr::new(CarrierKind::Udp, a),
        ))
    };
    let hosts = hosts.iter().map(|(g, _)| g);
    hosts
        .clone()
        .find_map(|g| at(g, false))
        .or_else(|| hosts.clone().find_map(|g| at(g, true)))
}

/// The most further addresses this device writes in an invitation, which is
/// to stay short enough to be read off a screen.
const ALSO: usize = 2;

/// Where else the device an invitation names can be reached (field 12,
/// D387). A host is named at its address outside, and many routers do not
/// lead back in from inside: whoever scans the code in the same house finds
/// it at the address it has there. That is where this device is in touch
/// with it, or was last, or its own; and whatever else its person gave it.
fn also_at(d: &Daemon, invitation: &Invitation) -> Vec<EndpointAddr> {
    let named = invitation.endpoint.as_ref().and_then(|e| e.socket_addr());
    let Some(named) = named else {
        return Vec::new();
    };
    let who = invitation.responder_static;
    let hosts = d.core().mailboxes();
    let host = hosts.iter().find(|(g, _)| *g.link_key.x25519() == who);
    let mut at: Vec<SocketAddr> = Vec::new();
    let mut own: Vec<SocketAddr> = Vec::new();
    if who == *d.keys.link.public_key().x25519() {
        own.extend(crate::addresses::offered_now(d, named.port()));
    } else {
        let s = d.session(&who).filter(|s| !s.is_relayed());
        let s = s.filter(|s| s.carrier() == Some(CarrierKind::Udp));
        at.extend(s.and_then(|s| s.remote_addr()));
        at.extend(host.and_then(|(_, key)| d.known.path(key)).map(|p| p.addr));
    }
    // seen from here, and of use only to someone on the same network
    let nearby = |a: &SocketAddr| {
        crate::addresses::judge_range(a.ip()).offered() && crate::helped::only_nearby(&a.ip())
    };
    at.retain(nearby);
    own.retain(nearby);
    let given = host.into_iter().flat_map(|(g, _)| g.endpoints.iter());
    at.extend(given.filter(|e| e.usable()).filter_map(|e| e.socket_addr()));
    // Last what this device finds on itself: a computer with containers has
    // addresses nobody else can use, and its person's word comes before them.
    at.append(&mut own);
    also_of(named, at)
}

/// Of `at`, in its order, those that are not `named`, each once, at most
/// [`ALSO`].
fn also_of(named: SocketAddr, at: Vec<SocketAddr>) -> Vec<EndpointAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for a in at {
        if a != named && !out.contains(&a) {
            out.push(a);
        }
    }
    let out = out.into_iter().take(ALSO);
    out.map(|a| EndpointAddr::new(CarrierKind::Udp, a))
        .collect()
}

/// The address of a host's grant an invitation names it at: one another
/// device can use before one it cannot (loopback, link-local or a
/// carrier's, by range), and IPv4, which the most devices can use, before
/// IPv6; otherwise the grant's order.
fn best_of_grant(addrs: &[SocketAddr]) -> Option<SocketAddr> {
    let rank = |a: &SocketAddr| {
        let unusable = !crate::addresses::judge_range(a.ip()).offered();
        (unusable, !a.is_ipv4())
    };
    addrs.iter().min_by_key(|a| rank(a)).copied()
}

/// Opens a session with the inviter's device at the invitation's endpoint:
/// an address, or, in one written before D142, a name as it resolves
/// (`implementing.md#a-host-named-by-dns`).
async fn dial_invitation(d: &Daemon, invitation: &Invitation) -> anyhow::Result<Session> {
    dial_invitation_as(d, invitation, false).await
}

/// A session with a device that answers an invitation naming a host: the one
/// that shows the code of a contact's help (`hosts.md#with-a-contacts-help`),
/// or any of the inviter's (`contact.md#an-invitation-used-from-far-away`).
/// At the invitation's address, or else over Bluetooth or through the host
/// it names, whichever comes first, Bluetooth a moment ahead (D343, D348). `anonymous`, for the first
/// session, says nothing of who opens it. With it the session with the
/// host it goes through, to be kept as long ([`Via`]).
pub(crate) async fn dial_help<'a>(
    d: &'a Arc<Daemon>,
    i: &Invitation,
    anonymous: bool,
) -> anyhow::Result<(Session, Option<Via<'a>>)> {
    let near = match dial_invitation_as(d, i, anonymous).await {
        Ok(s) => return Ok((s, None)),
        Err(e) => e,
    };
    let radio = crate::bluetooth::find_invitation(d, i);
    let far = async {
        let through = i.through.as_ref()?;
        if d.bluetooth.is_on() {
            tokio::time::sleep(RADIO_FIRST).await;
        }
        Some(dial_through(d, i, through, anonymous).await)
    };
    tokio::pin!(radio, far);
    let (mut radio_failed, mut far_failed) = (false, None);
    loop {
        tokio::select! {
            r = &mut radio, if !radio_failed => match r {
                Some(Ok(s)) => return Ok((s, None)),
                _ => radio_failed = true,
            },
            r = &mut far, if far_failed.is_none() => match r {
                Some(Ok(found)) => return Ok(found),
                Some(Err(e)) => far_failed = Some(Some(e)),
                None => far_failed = Some(None),
            },
            else => break,
        }
    }
    let far_failed = far_failed.flatten();
    if i.restore {
        // whoever types the code has lost their devices, and there is one
        // thing to do whatever failed: the ways it failed are for the log
        tracing::info!(
            "a contact's code was not answered: {near:#}; through a host: {far_failed:?}"
        );
        return Err(NotOnShow.into());
    }
    match far_failed {
        Some(e) if i.endpoint.is_none() || e.is::<NobodyOn>() => Err(e),
        Some(e) => anyhow::bail!("{near:#}, nor through the host the invitation names ({e:#})"),
        None => Err(near),
    }
}

/// What an invitation is called to the person who uses it.
fn it(i: &Invitation) -> &'static str {
    match i.restore {
        true => "the code",
        false => "the invitation",
    }
}

/// None of the devices of whoever made an invitation is in touch with the
/// host it names now: a phone asleep, most likely. It is worth trying again
/// (`contact.md#an-invitation-used-from-far-away`, step 5).
#[derive(Debug)]
pub struct NobodyOn;

impl std::fmt::Display for NobodyOn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("None of their devices is on just now. Try again in a while.")
    }
}

impl std::error::Error for NobodyOn {}

/// The device that shows a contact's code was not reached: it is off, far
/// away, or the code was closed (`hosts.md#with-a-contacts-help`).
#[derive(Debug)]
pub struct NotOnShow;

impl std::fmt::Display for NotOnShow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "Could not reach them. Ask them to keep the code open on their screen, \
             then try again.",
        )
    }
}

impl std::error::Error for NotOnShow {}

/// How long someone near is looked for over Bluetooth before the host the
/// code names is asked too.
const RADIO_FIRST: Duration = Duration::from_secs(4);
/// How long the way through a host may take.
const THROUGH_WITHIN: Duration = Duration::from_secs(10);
/// How often the host is asked, a little over a second apart: it answers a
/// holder of a token once a second.
const ASK_HOST: u32 = 3;

/// The session with a host that an invitation is used through. Until it is
/// kept for the relay ([`crate::members::keep_relay`]) or let go, nothing
/// else opens one there: it would take this one's place, and end it when
/// done, and the exchange with it.
pub(crate) struct Via<'a> {
    pub(crate) host: Session,
    _alone: Option<crate::rendezvous::AtHost<'a>>,
}

/// Goes through the host a code names to the device that shows it
/// (`hosts.md#a-helper-who-is-far-away`, D343): opens a session with the
/// host by the code's token, saying nothing of who asks, and one with the
/// device through its relay, by the invitation's own secret, which the host
/// is not told. Gives both.
async fn dial_through<'a>(
    d: &'a Arc<Daemon>,
    i: &Invitation,
    t: &Through,
    anonymous: bool,
) -> anyhow::Result<(Session, Option<Via<'a>>)> {
    // The host may be a friend of both, in session with this device already:
    // one more session would only end that one. It is not this errand's to
    // close.
    if let Some(host) = d.session(&t.host).filter(|s| !i.restore && !s.is_relayed()) {
        match on_through(d, i, t, &host, anonymous).await {
            Ok(s) => return Ok((s, None)),
            Err(e) if e.is::<NobodyOn>() => return Err(e),
            Err(e) => tracing::debug!("the session with the host does not do: {e:#}"),
        }
    }
    // One opened with another token already, that a relay runs through.
    let held = crate::rendezvous::held(d, &t.host).filter(|_| !i.restore);
    if let Some(host) = held {
        match on_through(d, i, t, &host, anonymous).await {
            Ok(s) => return Ok((s, Some(Via { host, _alone: None }))),
            Err(e) if e.is::<NobodyOn>() => return Err(e),
            Err(e) => tracing::debug!("the session kept with the host does not do: {e:#}"),
        }
    }
    let mut host = None;
    let mut failed = anyhow::anyhow!("it gives no address this version can use");
    for addr in t.endpoints.iter().filter_map(EndpointAddr::socket_addr) {
        match crate::rendezvous::session_at(d, t.host, &t.token, addr, || None).await {
            Ok((there, _alone)) => {
                host = Some(Via {
                    host: there,
                    _alone,
                });
                break;
            }
            Err(e) => {
                failed = anyhow::anyhow!("no answer at {addr}: {} may have ended ({e})", it(i))
            }
        }
    }
    let via = host.ok_or(failed)?;
    match on_through(d, i, t, &via.host, anonymous).await {
        Ok(s) => Ok((s, Some(via))),
        Err(e) => {
            crate::members::let_go(d, via.host, "nobody to relay to");
            Err(e)
        }
    }
}

async fn on_through(
    d: &Arc<Daemon>,
    i: &Invitation,
    t: &Through,
    host: &Session,
    anonymous: bool,
) -> anyhow::Result<Session> {
    // a code is on show at one device; an invitation is in the account, and
    // any device of the inviter's answers it (D348)
    let named = i.responder_static;
    let mut asked = 0;
    let mut there = loop {
        asked += 1;
        let found = crate::rendezvous::found_with_token(host, t.token).await;
        match found {
            Ok(found) if i.restore && found.contains(&named) => break vec![named],
            Ok(found) if !i.restore && !found.is_empty() => break found,
            Err(e) if asked >= ASK_HOST => return Err(e),
            Ok(_) if asked >= ASK_HOST && i.restore => {
                anyhow::bail!("the device that shows the code is not there")
            }
            Ok(_) if asked >= ASK_HOST => return Err(NobodyOn.into()),
            _ => tokio::time::sleep(Duration::from_millis(1200)).await,
        }
    };
    there.sort_by_key(|x| *x != named);
    let mut failed = anyhow::Error::from(NobodyOn);
    for device in there {
        match relayed_to(d, i, t, host, device, anonymous).await {
            Ok(s) => return Ok(s),
            Err(e) => failed = e,
        }
    }
    Err(failed)
}

/// The invitation's handshake with `device`, one the host named, through the
/// host's relay.
async fn relayed_to(
    d: &Arc<Daemon>,
    i: &Invitation,
    t: &Through,
    host: &Session,
    device: [u8; 32],
    anonymous: bool,
) -> anyhow::Result<Session> {
    let channel = crate::rendezvous::channel_to_static(host, t.token, &device).await?;
    let at = host.remote_addr();
    let at = at.ok_or_else(|| anyhow::anyhow!("the host has gone"))?;
    let mut target = Target::invitation(at, CarrierKind::Udp, device, &i.secret)
        .through(host, channel)
        .within(THROUGH_WITHIN);
    if anonymous {
        target = target.anonymous();
    }
    let s = d.endpoint.connect(target).await;
    let s = s.map_err(|e| match i.restore {
        true => anyhow::anyhow!("the device that shows the code did not answer ({e})"),
        false => anyhow::anyhow!("their device did not answer ({e})"),
    })?;
    tracing::info!("reached who gave {} through the host it names", it(i));
    Ok(s)
}

/// [`dial_invitation`]; `anonymous`, without this device's claim.
async fn dial_invitation_as(
    d: &Daemon,
    invitation: &Invitation,
    anonymous: bool,
) -> anyhow::Result<Session> {
    let e = invitation.endpoint.as_ref();
    let addrs = match (e.and_then(|e| e.address()), e.and_then(|e| e.port())) {
        (Some(cardinal_contact::Address::Ip(ip)), Some(port)) => vec![SocketAddr::new(ip, port)],
        (Some(cardinal_contact::Address::Name(n)), Some(port)) => d.names.resolve(&n, port).await,
        _ => anyhow::bail!("that invitation has no address this version can use"),
    };
    // where else the same device is (field 12, D387)
    let also = invitation.also.iter();
    let also: Vec<SocketAddr> = also
        .filter_map(EndpointAddr::socket_addr)
        .filter(|a| !addrs.contains(a))
        .collect();
    let named = dial_each(d, invitation, addrs, anonymous);
    if also.is_empty() {
        return named.await;
    }
    let nor = also.iter().map(|a| format!(", nor at {a}"));
    let nor: String = nor.collect();
    let also = dial_each(d, invitation, also, anonymous);
    either(also, named, ALSO_FIRST)
        .await
        .map_err(|e| anyhow::anyhow!("{e:#}{nor}"))
}

/// How long the further addresses of an invitation are tried alone. In the
/// same house one of them answers well within it; and where both ways would
/// answer, the device is not asked for two sessions at once, of which it
/// keeps the later.
const ALSO_FIRST: Duration = Duration::from_secs(1);

/// The first of two ways to give something: `first`, and beside it `then`,
/// which begins once `first` failed or `alone` has passed. Where neither
/// does, why `then` did not.
async fn either<T>(
    first: impl std::future::Future<Output = anyhow::Result<T>>,
    then: impl std::future::Future<Output = anyhow::Result<T>>,
    alone: Duration,
) -> anyhow::Result<T> {
    tokio::pin!(first, then);
    match tokio::time::timeout(alone, &mut first).await {
        Ok(Ok(found)) => return Ok(found),
        Ok(Err(_)) => return then.await,
        Err(_) => {}
    }
    tokio::select! {
        r = &mut first => match r {
            Ok(found) => Ok(found),
            Err(_) => then.await,
        },
        r = &mut then => match r {
            Ok(found) => Ok(found),
            Err(e) => first.await.map_err(|_| e),
        },
    }
}

/// Opens a session with the device an invitation names at the first of
/// `addrs` where it answers, one after another.
async fn dial_each(
    d: &Daemon,
    invitation: &Invitation,
    addrs: Vec<SocketAddr>,
    anonymous: bool,
) -> anyhow::Result<Session> {
    let mut failed = anyhow::anyhow!("could not find them: their address does not resolve");
    for addr in addrs {
        let (who, secret) = (invitation.responder_static, &invitation.secret);
        let target = |c| match anonymous {
            true => Target::invitation(addr, c, who, secret).anonymous(),
            false => Target::invitation(addr, c, who, secret),
        };
        match d.dial(target).await {
            Ok(s) => return Ok(s),
            Err(e) => failed = anyhow::anyhow!("could not reach them at {addr} ({e})"),
        }
    }
    Err(failed)
}

/// Whether the invitation, which went unanswered, was made by a device of
/// Cardinal 0.1, the line before the fresh start, which answers at its
/// address under 0.1's handshake (`cardinal_link::line1`).
async fn from_line_1(d: &Daemon, invitation: &Invitation) -> bool {
    let e = invitation.endpoint.as_ref();
    let addrs = match (e.and_then(|e| e.address()), e.and_then(|e| e.port())) {
        (Some(cardinal_contact::Address::Ip(ip)), Some(port)) => vec![SocketAddr::new(ip, port)],
        (Some(cardinal_contact::Address::Name(n)), Some(port)) => d.names.resolve(&n, port).await,
        _ => return false,
    };
    for addr in addrs {
        let (who, secret) = (invitation.responder_static, &invitation.secret[..]);
        if cardinal_link::line1::answers_as_line_1(addr, who, secret, LINE_1_WITHIN).await {
            tracing::warn!("the invitation at {addr} is from Cardinal 0.1: nothing was made");
            return true;
        }
    }
    false
}

/// How long a device of Cardinal 0.1 is given to answer.
const LINE_1_WITHIN: std::time::Duration = std::time::Duration::from_secs(3);

/// What the person is told when an invitation's maker refuses it at once,
/// as one that is no longer outstanding: withdrawn, or replaced by a newer
/// one, which a window can then answer instead.
pub const NO_LONGER_TAKEN: &str = "they no longer take that invitation: they withdrew it, or a \
     newer one from them takes its place";

/// How long an invitation lasts, by the clock of the device that made it:
/// expiry is each person's own policy (`contact.md#invitations`).
const INVITATION_LASTS: u64 = 30 * 24 * 60 * 60 * 1000;

/// An invitation this person made, and where it stands.
pub(crate) struct Made {
    pub record: account::InvitationRecord,
    pub invitation: Invitation,
    /// When, by the clock of the device that made it.
    pub at: Option<u64>,
    /// A code on show to help a contact come back (`helped.rs`), kept on
    /// this device alone: it is not in the account, nor listed.
    pub here_only: bool,
}

impl Made {
    /// An invitation is used once (D125): one with a use recorded under it
    /// is no longer outstanding.
    fn outstanding(&self) -> bool {
        !self.record.cancelled && self.record.used == 0 && !self.expired()
    }

    fn expired(&self) -> bool {
        self.at
            .is_some_and(|at| now_ms().saturating_sub(at) > INVITATION_LASTS)
    }

    /// Whether this device answers it: outstanding, and where it names a
    /// suite, one this software makes (D233). Another of the person's
    /// devices whose software makes that suite may answer it; this one
    /// cannot keep the promise. One whose field 12 is not 32 bytes is no
    /// invitation this software reads at all (`account::invitations`).
    fn answered(&self) -> bool {
        let makes = |q: &[u8; 32]| cardinal_identity::suites::space_suites().contains(q);
        self.outstanding() && self.record.suite.as_ref().is_none_or(makes)
    }

    /// Whether this device still lets in whoever holds it, to refuse it at
    /// once: an invitation written in a shared space (D324) that a newer
    /// one for the same member took the place of, unused and not too old.
    /// The member may accept it before the newer one reaches them, and is
    /// told so at once rather than kept waiting (round 1220d).
    fn refused_at_once(&self) -> bool {
        self.record.cancelled
            && self.record.in_space.is_some()
            && self.record.used == 0
            && !self.expired()
    }
}

/// The invitations this person made, and the codes on show here to help a
/// contact come back.
fn made(d: &Daemon) -> Vec<Made> {
    let mut all = made_in_account(d);
    all.extend(crate::helped::made(d));
    all
}

fn made_in_account(d: &Daemon) -> Vec<Made> {
    let core = d.core();
    let Some(space) = core.account().and_then(|a| a.space.as_ref()) else {
        return Vec::new();
    };
    let all = account::invitations(space.state()).into_iter();
    all.filter_map(|record| {
        let invitation = Invitation::from_record(&record.invitation).ok()?;
        let at = space.dag().get(&record.entry).and_then(|e| e.time());
        Some(Made {
            record,
            invitation,
            at,
            here_only: false,
        })
    })
    .collect()
}

/// The hosts named by the codes on show here and by this person's
/// invitations, each with whether it is still good (D343, D348).
pub(crate) fn passed_on(d: &Daemon) -> Vec<(Through, bool)> {
    let all = made(d).into_iter();
    all.filter_map(|m| {
        let good = m.answered();
        Some((m.invitation.through?, good))
    })
    .collect()
}

/// An invitation of this person's that names a friend's host (D348).
pub(crate) struct Passing {
    pub through: Through,
    pub used: bool,
    pub made: Option<u64>,
}

/// Every invitation of this person's that names a friend's host, good now
/// or ended, whichever of their devices made it.
pub(crate) fn passing_invitations(d: &Daemon) -> Vec<Passing> {
    let all = made_in_account(d).into_iter();
    all.filter_map(|m| {
        Some(Passing {
            used: m.record.used > 0,
            made: m.at,
            through: m.invitation.through?,
        })
    })
    .collect()
}

/// The secrets of this person's outstanding invitations that this device
/// answers for, since it is the device they name: what it advertises as
/// one-time tags over Bluetooth (`carriers/ble.md`). An invitation naming
/// a host leads to the host, and a tag for it nearby would lead nowhere.
pub fn answered_here(d: &Daemon) -> Vec<[u8; 16]> {
    let here = *d.keys.link.public_key().x25519();
    made(d)
        .into_iter()
        .filter(|m| m.answered() && m.invitation.responder_static == here)
        .map(|m| m.invitation.secret)
        .collect()
}

/// The invitations this person made, on any device, as a window shows them.
pub fn invitations(d: &Daemon) -> crate::api::InvitationsReply {
    let invitations = made_in_account(d)
        .iter()
        .map(|m| crate::api::Invitation {
            cancelled: m.record.cancelled,
            expired: m.expired(),
            hosts_only: !m.record.regard.trusted,
            id: m.record.node,
            made: m.at,
            meant_for: m.record.meant_for.clone(),
            name: m.invitation.name.clone(),
            outstanding: m.outstanding(),
            used: m.record.used as u64,
            // the interface still says it: always 1 (D125)
            uses: 1,
        })
        .collect();
    crate::api::InvitationsReply {
        invitations,
        // the page says
        more: false,
        next: None,
    }
}

/// Cancels an invitation on every device of this person.
pub fn cancel_invitation(d: &Arc<Daemon>, id: Ref<'_>) -> anyhow::Result<crate::api::Done> {
    // an id whole, in hex as text, as `invitations` gives it
    let node = match id {
        Ref::Typed(t) => hex::decode(t).ok(),
        Ref::Id(given) => given.bytes().map(|b| b.into_owned()),
    };
    let node = node.and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok());
    let node = node.ok_or_else(|| anyhow::anyhow!("that is not an invitation"))?;
    if crate::helped::stop(d, &node) {
        return Ok(crate::api::Done {});
    }
    anyhow::ensure!(
        made_in_account(d).iter().any(|m| m.record.node == node),
        "there is no such invitation"
    );
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    d.write_and_push(&account, vec![account::cancel_invitation(node)])?;
    admit_invitations(d);
    Ok(crate::api::Done {})
}

/// [`cancel_invitation`] as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub fn cancel_invitation_by_name(d: &Arc<Daemon>, id: &str) -> anyhow::Result<Json> {
    let node = hex::decode(crate::api::id_hex(id)).ok();
    let node = node.and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok());
    let node = node.ok_or_else(|| anyhow::anyhow!("that is not an invitation"))?;
    anyhow::ensure!(
        made(d).iter().any(|m| m.record.node == node),
        "there is no such invitation"
    );
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    d.write_and_push(&account, vec![account::cancel_invitation(node)])?;
    admit_invitations(d);
    Ok(json!({}))
}

/// Cancels every invitation this person has outstanding: a recovery
/// helper kept after the finish meets nobody new.
pub(crate) fn cancel_outstanding(d: &Arc<Daemon>) -> anyhow::Result<()> {
    let ops: Vec<_> = made(d)
        .iter()
        .filter(|m| m.outstanding() && !m.here_only)
        .map(|m| account::cancel_invitation(m.record.node))
        .collect();
    if !ops.is_empty() {
        let account = d
            .core()
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        d.write_and_push(&account, ops)?;
    }
    admit_invitations(d);
    Ok(())
}

/// Lets in whoever holds an invitation this person has outstanding, on this
/// device as on all their others, and stops for one that is used up,
/// cancelled or too old, wherever that happened. One that names a suite
/// this software does not make is not answered here (D233).
pub fn admit_invitations(d: &Daemon) {
    let outstanding: Vec<(Invitation, Regard)> = made(d)
        .into_iter()
        .filter(|m| m.answered() || m.refused_at_once())
        .map(|m| (m.invitation, m.record.regard))
        .collect();
    let wanted: std::collections::HashSet<[u8; 16]> =
        outstanding.iter().map(|(i, _)| i.secret).collect();
    let mut admitted = d.admitted_invitations();
    admitted.retain(|secret, id| {
        let keep = wanted.contains(secret);
        if !keep {
            d.endpoint.remove_secret(*id);
            d.invitation_done(*id);
        }
        keep
    });
    for (invitation, regard) in outstanding {
        if admitted.contains_key(&invitation.secret) {
            continue;
        }
        // The link would count a use for any session that confirms, though
        // nothing came of it. The account counts what is done, and an
        // exchange holds a use while it runs (`take_a_use`).
        let mut entry = SecretEntry::new(&invitation.secret);
        entry.uses = None;
        let id = d.endpoint.add_secret(entry);
        d.invitation_made(id, regard);
        admitted.insert(invitation.secret, id);
    }
}

/// One of an invitation's uses, held by an exchange under way on this device.
/// It goes back when the exchange ends; if that went through, the account
/// counts the use by then.
struct Using<'a> {
    d: &'a Daemon,
    secret: u64,
}

impl Drop for Using<'_> {
    fn drop(&mut self) {
        let mut using = self.d.invitations_using();
        if let Some(n) = using.get_mut(&self.secret) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                using.remove(&self.secret);
            }
        }
    }
}

/// Takes the one use of the invitation that let `s` in, if it is not used
/// yet and no exchange holds it (D125).
/// The link counts a use only once a session is confirmed, so two handshakes
/// at once would both get through to here.
fn take_a_use<'a>(d: &'a Daemon, s: &Session) -> Option<Using<'a>> {
    let cardinal_link::Admission::Secret { id, .. } = s.admission() else {
        return None;
    };
    let admitted = d.admitted_invitations();
    let secret = admitted.iter().find(|(_, i)| **i == id).map(|(s, _)| *s);
    drop(admitted);
    let secret = secret?;
    let invitation = made(d)
        .into_iter()
        .find(|m| m.invitation.secret == secret && m.outstanding())?;
    // outstanding, so not used yet: one use, which one exchange holds
    debug_assert_eq!(invitation.record.used, 0);
    let mut using = d.invitations_using();
    let under_way = using.entry(id).or_insert(0);
    if *under_way >= 1 {
        return None;
    }
    *under_way += 1;
    Some(Using { d, secret: id })
}

/// The invitation of this person's that let `s` in.
fn invitation_of_session(d: &Daemon, s: &Session) -> Option<Invitation> {
    let cardinal_link::Admission::Secret { id, .. } = s.admission() else {
        return None;
    };
    let admitted = d.admitted_invitations();
    let secret = admitted.iter().find(|(_, i)| **i == id).map(|(s, _)| *s)?;
    drop(admitted);
    made(d)
        .into_iter()
        .map(|m| m.invitation)
        .find(|i| i.secret == secret)
}

/// The space suite the invitation that let `s` in promises for the
/// relationship it makes (field 12, D217), where it names one.
fn suite_of_session(d: &Daemon, s: &Session) -> Option<[u8; 32]> {
    let i = invitation_of_session(d, s)?;
    made(d)
        .into_iter()
        .find(|m| m.invitation.secret == i.secret)
        .and_then(|m| m.record.suite)
}

/// Records that `who` used the invitation that let `s` in, so that every
/// device of this person counts it.
fn invitation_used(d: &Arc<Daemon>, s: &Session, who: &[u8; 32]) -> anyhow::Result<()> {
    let cardinal_link::Admission::Secret { id, .. } = s.admission() else {
        return Ok(());
    };
    let secret = d
        .admitted_invitations()
        .iter()
        .find(|(_, i)| **i == id)
        .map(|(secret, _)| *secret);
    let Some(secret) = secret else {
        return Ok(());
    };
    if crate::helped::used(d, &secret, s) {
        admit_invitations(d);
        return Ok(());
    }
    let (account, node) = {
        let core = d.core();
        let Some(space) = core.account().and_then(|a| a.space.as_ref()) else {
            return Ok(());
        };
        let made = account::invitations(space.state());
        let mine = made
            .iter()
            .find(|i| Invitation::from_record(&i.invitation).is_ok_and(|inv| inv.secret == secret));
        let Some(i) = mine else {
            return Ok(());
        };
        let through = Invitation::from_record(&i.invitation).ok();
        if let Some(t) = through.and_then(|i| i.through) {
            crate::helped::in_use(d, &t, s);
        }
        (core.account_id(), i.node)
    };
    if let Some(account) = account {
        d.write_and_push(&account, vec![account::create_invitation_use(node, who)])?;
    }
    admit_invitations(d);
    Ok(())
}

/// A recovery invitation made for whomever the guardian names was taken up
/// without saying whom: the request is asked again with `for`.
#[derive(Debug)]
pub struct NeedsFor(pub String);

impl std::fmt::Display for NeedsFor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NeedsFor {}

/// Takes up an invitation, and becomes a contact of whoever gave it. A
/// recovery invitation (field 9) is taken only with `recovery`, which only
/// the person's own `accept` and a recovery helper set: nothing that runs
/// unasked, such as an introduction, ever uses one.
pub async fn accept(
    d: &Arc<Daemon>,
    code: &str,
    name: Option<&str>,
    regard: Regard,
    met: account::Met,
    recovery: bool,
) -> anyhow::Result<crate::api::AcceptReply> {
    accept_for(d, code, name, regard, met, recovery, None).await
}

/// [`accept`], for a recovery invitation made for whomever the guardian
/// names: `whom` is the person, as this person's contacts know them
/// (`recovering::ANYONE`).
pub async fn accept_for(
    d: &Arc<Daemon>,
    code: &str,
    name: Option<&str>,
    regard: Regard,
    met: account::Met,
    recovery: bool,
    whom: Option<[u8; 32]>,
) -> anyhow::Result<crate::api::AcceptReply> {
    let invitation = Invitation::from_text(code.trim())
        .map_err(|_| anyhow::anyhow!("that is not an invitation"))?;
    anyhow::ensure!(
        !invitation.restore,
        "that code helps someone who lost every device come back with their recovery words. On \
         their new device, choose \"I lost my devices\". Nothing was sent."
    );
    take_up(d, code, invitation, name, regard, met, recovery, whom).await
}

/// Takes up, as the person who came back, the code of the contact who
/// helped (`hosts.md#with-a-contacts-help`, step 7).
pub(crate) async fn accept_help(
    d: &Arc<Daemon>,
    code: &str,
) -> anyhow::Result<crate::api::AcceptReply> {
    let invitation = Invitation::from_text(code.trim())
        .map_err(|_| anyhow::anyhow!("that is not an invitation"))?;
    let met = account::Met {
        how: account::MET_THEIR_INVITATION,
        ..Default::default()
    };
    let regard = Regard::default();
    take_up(d, code, invitation, None, regard, met, false, None).await
}

#[allow(clippy::too_many_arguments)]
async fn take_up(
    d: &Arc<Daemon>,
    code: &str,
    mut invitation: Invitation,
    name: Option<&str>,
    regard: Regard,
    met: account::Met,
    recovery: bool,
    whom: Option<[u8; 32]>,
) -> anyhow::Result<crate::api::AcceptReply> {
    if invitation.recovery_of == Some(crate::recovering::ANYONE) {
        let whom = whom.ok_or_else(|| {
            anyhow::Error::new(NeedsFor(
                "That invitation is to help someone you guard recover: say whom".to_owned(),
            ))
        })?;
        invitation.recovery_of = Some(whom);
    }
    let me = identity(d)?;
    anyhow::ensure!(
        invitation.recovery_of.is_none() || recovery,
        "that is an invitation to help someone recover; only you, using it yourself, can \
         take it up. Nothing was sent."
    );
    // Neither side of a recovery's relationship is the person recovered.
    anyhow::ensure!(
        invitation.recovery_of != Some(invitation.inviter) && invitation.recovery_of != Some(me),
        "that recovery invitation names its own maker or you; nothing was sent"
    );
    // A recovery invitation is answered only by a guardian of whoever it
    // names, or by a recovery helper; anyone else's device tells its
    // person so and sends nothing back (`identity.md#how-guardians-act`).
    // A guardian answers through their persona for that person (D79),
    // whose service takes it up from here.
    let inside = d.config().this_run.inside();
    match invitation.recovery_of {
        Some(p) if !inside => {
            crate::guardians::may_answer(d, &p)?;
            return crate::guardians::accept_recovery(d, code, &p).await;
        }
        None if inside => anyhow::bail!("that is not a recovery invitation"),
        _ => {}
    }
    // A helper and a guardian trust each other for the recovery's sake.
    let regard = match invitation.recovery_of {
        Some(_) => Regard {
            trusted: true,
            introductions: false,
        },
        None => regard,
    };
    anyhow::ensure!(invitation.inviter != me, "that invitation is your own");
    anyhow::ensure!(
        !is_refused(d, &invitation.inviter),
        "you have refused whoever made that invitation"
    );
    // A name given that is already another of this person's petnames is
    // refused before anything is sent; any other match is a warning.
    if let Some(petname) = given_name(name) {
        crate::names::own_petname_clash(d, &invitation.inviter, petname)?;
    }
    // A contact already: the session puts the two back in touch, and makes
    // nothing (D109, `contact.md#reaching-a-contact-again`).
    let mut via = None;
    let dialled = match &invitation.through {
        // nearby, over Bluetooth, or through the host it names (D343)
        Some(_) => dial_help(d, &invitation, false).await.map(|(s, v)| {
            via = v;
            s
        }),
        None => dial_invitation(d, &invitation).await,
    };
    // Nobody at the address: they may be in Bluetooth range, advertising
    // the tag the invitation's secret makes (`carriers/ble.md`).
    let s = match dialled {
        Ok(s) => s,
        // a device of Cardinal 0.1 made it, which is silent to this line
        Err(e) if invitation.through.is_some() => return Err(e),
        Err(_) if from_line_1(d, &invitation).await => {
            anyhow::bail!("{}", crate::pair::BEFORE_FRESH_START)
        }
        Err(e) => match crate::bluetooth::find_invitation(d, &invitation).await {
            Some(Ok(s)) => s,
            Some(Err(b)) => anyhow::bail!("{e:#}, nor over Bluetooth ({b:#})"),
            None if crate::bluetooth::mode(d) != crate::bluetooth::Mode::Off
                && d.bluetooth.is_on() =>
            {
                anyhow::bail!("{e:#}, nor anyone nearby over Bluetooth")
            }
            None => return Err(e),
        },
    };
    d.on_session(s.clone());
    // Kept from now on, not once the exchange is done: they may be a contact
    // already, whom this device looks for meanwhile, at this very host.
    let host = via.map(|v| {
        crate::members::keep_relay(d, v.host.clone(), s.peer_static());
        v.host
    });
    // Only a name this person gives is their petname: the one the
    // invitation suggests is offered, never chosen for them
    // (`contact.md#accepting`, step 6, D141).
    let petname = given_name(name);
    let exchange = accept_exchange(d, &s, me, &invitation, petname, regard, &met);
    let done = tokio::time::timeout(EXCHANGE_WITHIN, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("they stopped answering"))
        .and_then(|done| done);
    if done.is_err() {
        s.abandon();
    }
    if let Some(host) = host.filter(|_| done.is_err()) {
        crate::members::let_go(d, host, "done");
    }
    // Nobody answers someone contested: they are told why (D139).
    let done = done.map_err(|e| match own_contest_note(&d.core()) {
        Some(note) => anyhow::anyhow!("{e:#}. {note}"),
        None => e,
    });
    let again = done?;
    let (name, own, suggested) = shown_as(d, &invitation.inviter, petname, &invitation);
    let same_name = crate::names::same_name(d, &invitation.inviter, &name);
    Ok(crate::api::AcceptReply {
        again: again.then_some(true),
        name,
        recovery_of: invitation.recovery_of,
        own: Some(own),
        suggested,
        same_name,
    })
}

/// The petname a person gave, trimmed: `None` for none, or only spaces.
fn given_name(name: Option<&str>) -> Option<&str> {
    name.map(str::trim).filter(|n| !n.is_empty())
}

/// How this person sees `who` now that an invitation was taken up: by
/// their contact record, as `contacts` shows it, with whether the name is
/// this person's own and the name they give themselves. Where the record
/// is not read yet, by the name given, or else the one the invitation
/// suggests, or the start of their id.
fn shown_as(
    d: &Daemon,
    who: &[u8; 32],
    petname: Option<&str>,
    invitation: &Invitation,
) -> (String, bool, Option<String>) {
    if let Some(c) = d.core().contacts().into_iter().find(|c| c.identity == *who) {
        return (c.petname, c.own, c.suggested);
    }
    let suggested = invitation.name.clone().filter(|n| !n.trim().is_empty());
    let name = petname
        .map(str::to_owned)
        .or_else(|| suggested.clone())
        .unwrap_or_else(|| account::short_key(who));
    (name, petname.is_some(), suggested)
}

/// What the invitee's device does with the inviter's answer to its hello,
/// by the contact its person already has in the inviter, if any
/// (`contact.md#accepting`, `#reaching-a-contact-again`).
#[derive(Debug, PartialEq)]
enum Course {
    /// No contact record here: this genesis, checked, is taken. It is a
    /// new space, or the one the inviter's record names, which this device
    /// may hold already.
    Take(Vec<u8>),
    /// Two contacts reaching each other again, in the space they share:
    /// the inviter sent its genesis, and there is nothing to take.
    Again(SpaceId),
    /// This person has the inviter as a contact and was sent the genesis
    /// of another space: nothing new is taken, and the inviter is answered
    /// with the genesis of the space this person's record names.
    SendBack(SpaceId),
    /// Nothing is made, for this reason.
    Nothing(&'static str),
}

/// The genesis carries the answer (`contact.md#reaching-a-contact-again`):
/// a side with no contact record takes the genesis it is given; one with a
/// record takes nothing new, and answers a genesis of another space with
/// the genesis of its own record's space. `space_of` reads the space a
/// genesis begins. `done` in place of a genesis is what software from
/// before the genesis carried the answer sends a contact.
fn course(
    answer: Option<ContactMessage>,
    shared: Option<SpaceId>,
    space_of: impl Fn(&[u8]) -> Option<SpaceId>,
) -> Course {
    match (answer, shared) {
        (Some(ContactMessage::Genesis(genesis)), None) => Course::Take(genesis),
        (Some(ContactMessage::Genesis(genesis)), Some(space)) => {
            match space_of(&genesis) == Some(space) {
                true => Course::Again(space),
                false => Course::SendBack(space),
            }
        }
        (Some(ContactMessage::Done), Some(space)) => Course::Again(space),
        (Some(ContactMessage::Done), None) => Course::Nothing(
            "they already have you as a contact, though you do not have them; nothing was made",
        ),
        _ => Course::Nothing("they did not go on"),
    }
}

/// The exchange of an invitation, on the invitee's side: true when it
/// reached a contact again. `petname` is the name this person gave, if
/// any: the contact is recorded with it, or with none.
async fn accept_exchange(
    d: &Arc<Daemon>,
    s: &Session,
    me: [u8; 32],
    invitation: &Invitation,
    petname: Option<&str>,
    regard: Regard,
    met: &account::Met,
) -> anyhow::Result<bool> {
    let proven = s.peer_identity().map(|p| p.identity);
    anyhow::ensure!(
        proven == Some(invitation.inviter),
        "the device at that address is not the one who invited you"
    );
    // The inviter's log first: whatever comes of the exchange, even a
    // silent refusal of someone contested, each side has the other's
    // (D139).
    let label = identity_log_label(&invitation.inviter);
    net::reconcile_as(d, s, label, Access::Other(invitation.inviter)).await?;
    waiting_relationship(d, s, &invitation.inviter).await;
    let mut st = s.open_stream(Service::CONTACT, Priority::Interactive)?;
    // After a recovery by guardians, a contact whose relationship is not
    // open here: it cannot be sent back, so the session goes on as with no
    // record, and the record is repointed at what the inviter sends (D242,
    // as D203 #5 does).
    let known = known(d, &invitation.inviter).filter(|k| !gone_with_the_loss(d, k));
    let hello = ContactMessage::Hello {
        identity: me,
        name: crate::names::my_name(d),
    };
    send(&mut st, &hello).await?;
    let answer = match receive(&mut st).await {
        // refused at once: no longer outstanding (round 1220d)
        Err(_) if st.reset_by_peer() == Some(cardinal_link::reset::NONE) => {
            anyhow::bail!("{NO_LONGER_TAKEN}")
        }
        other => other?,
    };
    let shared = known.as_ref().map(|k| k.space);
    // A genesis of another space, from a contact, may be the relationship
    // moving to a stronger suite (D188).
    let answer = match (answer, shared) {
        (Some(ContactMessage::Genesis(g)), Some(space))
            if d.core().takes_as_move(&g, &space, &invitation.inviter) =>
        {
            let known = known.expect("a contact");
            return move_as_invitee(d, s, st, &invitation.inviter, known, g)
                .await
                .map(|_| true);
        }
        // Their move crossed one of this person's that nothing settles:
        // neither is taken, and this person is told (D209). The session
        // goes on as reaching again, answered with the record's genesis.
        (Some(ContactMessage::Genesis(g)), Some(space)) => {
            let crossed = {
                let core = d.core();
                core.space_of_genesis(&g).is_some_and(|t| t != space)
                    && core.is_relationship_with(&g, &invitation.inviter)
                    && core.moved_relationship(&space, &invitation.inviter)
            };
            if crossed {
                let name = known
                    .as_ref()
                    .map_or_else(String::new, |k| k.petname.clone());
                moved_at_once(d, &invitation.inviter, &name);
            }
            Some(ContactMessage::Genesis(g))
        }
        (a, _) => a,
    };
    let genesis = match course(answer, shared, |g| d.core().space_of_genesis(g)) {
        Course::Take(genesis) => genesis,
        Course::Again(_) => {
            let known = known.expect("a contact");
            return again_as_invitee(d, s, st, &invitation.inviter, known)
                .await
                .map(|_| true);
        }
        Course::SendBack(_) => {
            let known = known.expect("a contact");
            return send_back_as_invitee(d, s, st, &invitation.inviter, known)
                .await
                .map(|_| true);
        }
        // Without `done`: after a genesis it would tell them the contact
        // was recorded here.
        Course::Nothing(why) => anyhow::bail!(why),
    };
    // Someone contested or frozen is no new contact: nothing goes back,
    // not even `done`, and this person is told why (D139). Their log is
    // kept.
    let suggested = invitation.name.as_deref();
    let shown = petname
        .or(suggested)
        .map_or_else(|| account::short_key(&invitation.inviter), str::to_owned);
    if let Some(why) = untrusted_sender(d, &invitation.inviter, &shown) {
        s.abandon();
        anyhow::bail!(why);
    }
    anyhow::ensure!(
        proven_by_log(d, s, &invitation.inviter),
        "the device at that address is not the one who invited you"
    );
    // A new space, or the one the inviter's record names, which this
    // device may hold already.
    let taken = d
        .core()
        .take_relationship_back(&genesis, &invitation.inviter)?;
    let (space, back) = (taken.space, taken.had_them());
    d.invited_to(s, space);
    keep_carried(d, &taken);
    set_reach(d, &space, taken.held).await?;
    net::reconcile(d, s, space).await?;
    if let Some(name) = suggested {
        let heard = crate::core::Heard::Invitation;
        d.core().saw_self_name(&invitation.inviter, name, heard);
    }
    record_contact(
        d,
        &invitation.inviter,
        petname,
        suggested,
        &space,
        regard,
        Some(met),
        invitation.recovery_of.as_ref(),
    )?;
    match back {
        false => made_contact(d, &invitation.inviter, None),
        true => reached(d, &invitation.inviter),
    }
    // an invitation's session with one of their devices, proven: reached
    // again after a recovery by guardians (D242)
    crate::recovering::reached(d, &invitation.inviter);
    mailbox::met(d, &space, &invitation.inviter);
    send(&mut st, &ContactMessage::Done).await?;
    st.shutdown().await?;
    remember(d, s);
    d.identity_changed();
    catch_up(d, &space);
    if !regard.trusted {
        let _ = tokio::time::timeout(DONE_WITHIN, receive(&mut st)).await;
        s.abandon();
    }
    Ok(back)
}

/// After a recovery by guardians here, a relationship a contact carried
/// back, its genesis made by a key the recovery removed: its genesis is
/// kept at once, as every space's the account lists is, so that it counts
/// again for both and the two write in it as before
/// (`contact.md#reaching-a-contact-again`, D269). The person's old
/// messages there wait for the review, shown marked.
fn keep_carried(d: &Arc<Daemon>, taken: &crate::core::TakenBack) {
    if !taken.carried {
        return;
    }
    let written = d.core().keep_geneses(&[taken.space]);
    for (space, bytes) in written {
        d.push(&space, vec![bytes]);
    }
}

/// Sets this person's reach node in a relationship space this exchange
/// made or took back: as two people who just met do, or, in one held
/// already, as at any time (`contact.md`, step 5). Joining always writes
/// an entry (D162): where the reach node said nothing, as for someone
/// with no host to name, one with no ops.
async fn set_reach(d: &Arc<Daemon>, space: &SpaceId, held: bool) -> anyhow::Result<()> {
    if !held {
        mailbox::on_meeting(d, space).await?;
    } else if let Err(e) = mailbox::write_reach(d, space).await {
        tracing::debug!("setting the reach node in a space taken back: {e:#}");
    }
    let me = identity(d)?;
    crate::groups::accept_with_an_entry(d, space, &me)
}

/// The genesis of a space this device holds, as sent.
fn genesis_of(d: &Daemon, space: &SpaceId) -> Option<Vec<u8>> {
    let core = d.core();
    let sp = core.spaces.get(space)?.space.as_ref()?;
    sp.sealed(space).map(|g| g.encode())
}

/// Whether the relationship `known` names went with what this person lost:
/// they came back, and it is not open here. Not whether they are still to
/// reach (`recovering::unreached`): a session with a device this one knows
/// ends that as it opens, before anything is exchanged.
fn gone_with_the_loss(d: &Daemon, known: &Known) -> bool {
    let core = d.core();
    let held = core.spaces.get(&known.space);
    held.is_none_or(|h| h.space.is_none()) && core.came_back_here()
}

/// What this person's contact record says of someone they already have as
/// a contact.
struct Known {
    /// The relationship space the two share (field 3).
    space: SpaceId,
    /// The name this person sees them as.
    petname: String,
    /// Whether this person's devices open sessions with theirs.
    connects: bool,
    /// The space no longer counts only because their recovery by guardians
    /// removed the key that made it: it is carried, and counts again once
    /// their side keeps its genesis, which it does at once (D253, D269).
    /// This side writes in it once it counts.
    carried: bool,
}

/// Whether this person already has `who` as a contact, and if so what the
/// record says. A record naming a relationship that no longer counts, its
/// genesis made by a device since removed and kept by nobody, is as none:
/// the session makes a fresh relationship, and the record is repointed at
/// it (`contact.md#reaching-a-contact-again`, D203 #5). One that no longer
/// counts only because their recovery by guardians removed the key that
/// made it is carried (D253, D269).
fn known(d: &Daemon, who: &[u8; 32]) -> Option<Known> {
    let core = d.core();
    let contacts = core.contacts();
    let c = contacts.iter().find(|c| c.identity == *who)?;
    let counts = core.relationship_counts(&c.space);
    let carried = !counts && core.carried_after_their_recovery(who, &c.space);
    if !counts && !carried {
        return None;
    }
    Some(Known {
        space: c.space,
        petname: c.petname.clone(),
        connects: account::connects(&contacts, who),
        carried,
    })
}

/// Where this person's record names a relationship with `them` held here
/// that does not count, as one a recovered person has not kept yet (D253),
/// it is reconciled first: their keep of its genesis may be there, and
/// then it counts, and neither may have it from the other yet.
async fn waiting_relationship(d: &Arc<Daemon>, s: &Session, them: &[u8; 32]) {
    let space = {
        let core = d.core();
        let c = core.contacts().into_iter().find(|c| c.identity == *them);
        c.map(|c| c.space)
            .filter(|sp| core.spaces.contains_key(sp) && !core.relationship_counts(sp))
    };
    if let Some(space) = space {
        if let Err(e) = net::reconcile(d, s, space).await {
            tracing::debug!("reconciling a relationship that does not count yet: {e:#}");
        }
    }
}

/// Sets this person's reach node in a relationship reached again, as at
/// any time. In one carried back to a recovered contact, once their keep
/// of its genesis has come and it counts (D269): called again after the
/// reconcile.
async fn reach_again(d: &Arc<Daemon>, known: &Known) {
    if known.carried && !d.core().relationship_counts(&known.space) {
        return;
    }
    if let Err(e) = mailbox::write_reach(d, &known.space).await {
        tracing::debug!("setting the reach node to reach a contact again: {e:#}");
    }
}

/// [`reach_again`] for a relationship carried back, after the reconcile
/// that brought the recovered side's keep.
async fn reach_once_kept(d: &Arc<Daemon>, known: &Known) {
    if known.carried {
        reach_again(d, known).await;
    }
}

/// The invitee reaches a contact again (`contact.md#reaching-a-contact-again`):
/// their log, this person's reach node in the space they share, as it is
/// set at any time, and that space reconciled; then `done`. Nothing is made
/// and nobody is asked for a name. Gives the name this person has for them.
async fn again_as_invitee(
    d: &Arc<Daemon>,
    s: &Session,
    mut st: Stream,
    them: &[u8; 32],
    known: Known,
) -> anyhow::Result<String> {
    let label = identity_log_label(them);
    net::reconcile_as(d, s, label, Access::Other(*them)).await?;
    anyhow::ensure!(
        proven_by_log(d, s, them),
        "the device at that address is not the one who invited you"
    );
    d.invited_to(s, known.space);
    reach_again(d, &known).await;
    net::reconcile(d, s, known.space).await?;
    reach_once_kept(d, &known).await;
    send(&mut st, &ContactMessage::Done).await?;
    st.shutdown().await?;
    remember(d, s);
    d.identity_changed();
    crate::groups::offer_again(d, them);
    catch_up(d, &known.space);
    reached(d, them);
    if !known.connects {
        let _ = tokio::time::timeout(DONE_WITHIN, receive(&mut st)).await;
        s.abandon();
    }
    Ok(known.petname)
}

/// The invitee has the inviter as a contact, and the inviter sent the
/// genesis of another space, a new one where it has lost them
/// (`contact.md#reaching-a-contact-again`): nothing new is taken, and the
/// inviter is answered, as `genesis`, with the genesis of the space this
/// person's record names, with this person's reach node there set first.
/// Once they say `done`, the space is reconciled, as in
/// [`again_as_invitee`]. Gives the name this person has for them.
async fn send_back_as_invitee(
    d: &Arc<Daemon>,
    s: &Session,
    mut st: Stream,
    them: &[u8; 32],
    known: Known,
) -> anyhow::Result<String> {
    let label = identity_log_label(them);
    net::reconcile_as(d, s, label, Access::Other(*them)).await?;
    anyhow::ensure!(
        proven_by_log(d, s, them),
        "the device at that address is not the one who invited you"
    );
    let genesis = genesis_of(d, &known.space).ok_or_else(|| {
        anyhow::anyhow!("the space you share with them is not open here yet; nothing was made")
    })?;
    d.invited_to(s, known.space);
    reach_again(d, &known).await;
    send(&mut st, &ContactMessage::Genesis(genesis)).await?;
    let done = tokio::time::timeout(EXCHANGE_WITHIN, receive(&mut st)).await;
    anyhow::ensure!(
        matches!(done, Ok(Ok(Some(ContactMessage::Done)))),
        "they did not take back the space you share; nothing was made"
    );
    net::reconcile(d, s, known.space).await?;
    reach_once_kept(d, &known).await;
    let _ = st.shutdown().await;
    remember(d, s);
    d.identity_changed();
    crate::groups::offer_again(d, them);
    catch_up(d, &known.space);
    reached(d, them);
    if !known.connects {
        s.abandon();
    }
    Ok(known.petname)
}

/// The inviter reaches a contact again: as [`again_as_invitee`], with the
/// genesis of the space its record names sent in place of a new one, and
/// the use counted once they say `done` too
/// (`contact.md#reaching-a-contact-again`). They hold it, or take it back
/// where they have lost this person. Any other answer, their own space's
/// genesis above all, is not taken: nothing is made.
async fn again_as_inviter(
    d: &Arc<Daemon>,
    s: &Session,
    mut st: Stream,
    them: &[u8; 32],
    known: Known,
    using: Using<'_>,
    genesis: Vec<u8>,
) -> anyhow::Result<()> {
    d.invited_to(s, known.space);
    reach_again(d, &known).await;
    send(&mut st, &ContactMessage::Genesis(genesis)).await?;
    let done = tokio::time::timeout(EXCHANGE_WITHIN, receive(&mut st)).await;
    if !matches!(done, Ok(Ok(Some(ContactMessage::Done)))) {
        tracing::info!(
            "{} ({}) used an invitation and did not take the space the two share; nothing was \
             made",
            known.petname,
            short(them)
        );
        return Ok(());
    }
    if let Err(e) = net::reconcile(d, s, known.space).await {
        tracing::debug!("reconciling a relationship reached again: {e:#}");
    }
    reach_once_kept(d, &known).await;
    if let Err(e) = invitation_used(d, s, them) {
        tracing::debug!("counting an invitation's use: {e:#}");
    }
    drop(using);
    d.invitation_finished(s);
    remember(d, s);
    d.identity_changed();
    crate::groups::offer_again(d, them);
    catch_up(d, &known.space);
    reached(d, them);
    say_done(st, s, !known.connects).await;
    Ok(())
}

/// Makes an invitation for `who` alone, a contact, that moves the
/// relationship the two share to the space suite `suite` when they use it
/// (D188, `contact.md#moving-a-relationship`): this device makes the new
/// relationship space in `suite` now, and its invitation node says so
/// (field 11, D208), so that whichever of the person's devices answers the
/// session sends that space's genesis, after a restart too. It may travel
/// as a message in the old relationship. Refused where this software lacks
/// `suite`, or it does not replace the suite of the space the contact
/// record names. Returns the invitation and the new space.
pub fn move_relationship(
    d: &Arc<Daemon>,
    who: &[u8; 32],
    suite: &[u8; 32],
) -> anyhow::Result<(Invitation, SpaceId)> {
    let known = known(d, who).ok_or_else(|| anyhow::anyhow!("they are not a contact"))?;
    {
        let core = d.core();
        let sp = core.spaces.get(&known.space).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("the space you share is not open here"))?;
        anyhow::ensure!(
            cardinal_identity::suites::reads_space_suite(suite)
                && cardinal_identity::suites::space_suite_replaces(suite, &sp.space_suite()),
            "that format does not replace the one your conversation with {} uses",
            known.petname
        );
    }
    let (space, genesis) = d.core().create_relationship_in(who, suite)?;
    // the person's other devices hold it, to answer the session with it
    d.push(&space, vec![genesis]);
    let invitation = invite_with(
        d,
        None,
        None,
        Regard::default(),
        Some(*who),
        None,
        None,
        None,
        Some((*who, space)),
        None,
        None,
    )?;
    Ok((invitation, space))
}

/// `contact-move` (D206): moves the relationship with a contact to the
/// space suite numbered `suite` ([`move_relationship`]), and sends the
/// invitation as a message in the old relationship, so that neither
/// person types anything (`contact.md#moving-a-relationship`). Answers the
/// new space, and whether the message was written.
pub fn contact_move(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    suite: u64,
) -> anyhow::Result<crate::api::ContactMoveReply> {
    let contact = listed_ref(d, who)?;
    let to = cardinal_identity::suites::space_suite_numbered(suite)
        .ok_or_else(|| anyhow::anyhow!("suite {suite} is a format this app doesn't speak"))?;
    let (invitation, space) = move_relationship(d, &contact.identity, &to)?;
    let conversation = {
        let core = d.core();
        core.spaces
            .get(&contact.space)
            .and_then(|h| h.space.as_ref())
            .and_then(relationship::conversation)
    };
    let sent = match conversation {
        Some(c) => {
            // in the message's `invitation` field, never as text (D218)
            let op = relationship::create_invitation_message(c, invitation.to_record());
            match d.write_and_push(&contact.space, vec![op]) {
                Ok(_) => true,
                Err(e) => {
                    tracing::warn!("sending the move's invitation: {e:#}");
                    false
                }
            }
        }
        None => false,
    };
    Ok(crate::api::ContactMoveReply { space, sent })
}

/// Tells whoever watches, once each while the service runs, of every space
/// key listed in `who`'s identity log, by a valid entry, that the suite it
/// was listed for refuses (`identity.md#space-keys`): event 6, `space key
/// refused` (D206). Such a key stands for nothing, so what was signed with
/// it counts for nothing here.
pub fn tell_refused_space_keys(d: &Daemon, who: &[u8; 32]) {
    use cardinal_identity::entry::OpBody;
    #[cfg(debug_assertions)]
    if let Ok(which) = std::env::var("CARDINAL2_TEST_EVENTS") {
        told_for_test(d, who, &which);
    }
    let refused: Vec<([u8; 32], [u8; 32])> = {
        let core = d.core();
        let Some(o) = core.others.get(who) else {
            return;
        };
        let st = o.log.state();
        o.log
            .entries()
            .filter(|e| st.is_valid(&e.id()))
            .flat_map(|e| e.ops().to_vec())
            .filter_map(|op| match op.body() {
                OpBody::AddSpaceKey { key, suite, public }
                    if cardinal_identity::suites::refuses_space_key(suite, public) =>
                {
                    Some((*key, *suite))
                }
                _ => None,
            })
            .collect()
    };
    for (device, suite) in refused {
        let Some(number) = cardinal_identity::suites::space_suite_number(&suite) else {
            continue;
        };
        let fresh = d
            .keys_refused_told
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((*who, device, suite));
        if !fresh {
            continue;
        }
        let name = contact_of(d, who).map_or_else(|| short(who), |c| c.petname);
        tracing::info!("a space key of {name}'s was refused by suite {number}");
        d.tell(crate::api::Event::SpaceKeyRefused(
            crate::api::SpaceKeyRefused {
                identity: crate::api::short_id(who),
                name,
                device,
                suite: number,
            },
        ));
    }
}

/// Debug builds only: `CARDINAL2_TEST_EVENTS`, a list of `watch` event
/// numbers, `6`, `7` or `6,7`, has the service tell, once each while it
/// runs, of each contact whose log it holds when that log changes: event 6
/// as though their first device had listed a space key suite 1 refuses,
/// and event 7 as though the two of them had moved their conversation at
/// once (gtk2-7, node 4). Neither can be brought about on purpose between
/// two real services, and a window's captures and drives need them.
/// Nothing is written or refused: only the events are told.
#[cfg(debug_assertions)]
fn told_for_test(d: &Daemon, who: &[u8; 32], which: &str) {
    static MOVED: std::sync::Mutex<Option<std::collections::HashSet<[u8; 32]>>> =
        std::sync::Mutex::new(None);
    let Some(c) = contact_of(d, who) else {
        return;
    };
    let wants = |n: &str| which.split(',').any(|w| w.trim() == n);
    if wants("6") {
        let device = {
            let core = d.core();
            core.others
                .get(who)
                .and_then(|o| o.log.state().keys.keys().next().copied())
        };
        if let Some(device) = device {
            let suite = cardinal_identity::suites::space_suite_1();
            let fresh = d
                .keys_refused_told
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((*who, device, suite));
            if fresh {
                tracing::warn!("CARDINAL2_TEST_EVENTS: event 6 told of {}", c.petname);
                d.tell(crate::api::Event::SpaceKeyRefused(
                    crate::api::SpaceKeyRefused {
                        identity: crate::api::short_id(who),
                        name: c.petname.clone(),
                        device,
                        suite: 1,
                    },
                ));
            }
        }
    }
    if wants("7") {
        let fresh = MOVED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert_with(Default::default)
            .insert(*who);
        if fresh {
            tracing::warn!("CARDINAL2_TEST_EVENTS: event 7 told of {}", c.petname);
            moved_at_once(d, who, &c.petname);
        }
    }
}

/// Takes, on its own, a move of a relationship that the contact sent in
/// it (D206, D218, `contact.md#moving-a-relationship`): an invitation in
/// the `invitation` field of a message of theirs, in the space the record
/// names, that they made for this person alone. It is used as any
/// invitation is, and the session moves the relationship where this
/// software has the suite; a contact's invitation that is no move only
/// reaches them again. Text is never read as an invitation. A try that
/// fails is made again a few times, five seconds apart, and again as the
/// space changes a minute after it began at the soonest; once used, or
/// once the record names another space, never.
pub fn take_moves_offered(d: &Arc<Daemon>, space: &SpaceId) {
    let Some(me) = d.core().me() else {
        return;
    };
    let Some(contact) = d
        .core()
        .contacts()
        .into_iter()
        .find(|c| c.space == *space && !c.refused && c.recovery_of.is_none())
    else {
        return;
    };
    let sent: Vec<Invitation> = {
        let core = d.core();
        let Some(sp) = core.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return;
        };
        relationship::invitations_sent(sp)
            .into_iter()
            .filter(|(author, _)| *author == contact.identity)
            .filter_map(|(_, r)| Invitation::from_record(&r).ok())
            .collect()
    };
    for invitation in sent {
        // its inviter is the message's author, and it is for this person
        // alone
        if invitation.inviter != contact.identity || invitation.for_identity != Some(me) {
            continue;
        }
        {
            let mut tried = d.moves_tried.lock().unwrap_or_else(|e| e.into_inner());
            let now = std::time::Instant::now();
            let recent = tried
                .get(&invitation.secret)
                .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(60));
            if recent {
                continue;
            }
            tried.insert(invitation.secret, now);
        }
        let (d2, code) = (d.clone(), invitation.to_text());
        tokio::spawn(async move {
            let met = account::Met {
                how: account::MET_THEIR_INVITATION,
                via: Some("message".into()),
                ..Default::default()
            };
            // a session that ends under it, as one replaced by a newer
            // one, is tried again a few times
            for attempt in 0..6 {
                match accept(&d2, &code, None, Regard::default(), met.clone(), false).await {
                    Ok(_) => break,
                    Err(e) => {
                        tracing::info!("a move sent in a message was not taken: {e:#}");
                        if attempt < 5 {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                }
            }
        });
    }
}

/// The relationship space the invitation that let `s` in moves the
/// relationship with `them` to, by its node's field 11 (D208), if it is
/// one [`move_relationship`] made, on this device or another of the
/// person's.
fn move_of_session(d: &Daemon, s: &Session, them: &[u8; 32]) -> Option<SpaceId> {
    let i = invitation_of_session(d, s)?;
    made(d)
        .into_iter()
        .find(|m| m.invitation.secret == i.secret)
        .and_then(|m| m.record.moves)
        .filter(|(who, _)| who == them)
        .map(|(_, space)| space)
}

/// The inviter moves the relationship it shares with `them` to `space`
/// (D188), the new relationship space its invitation node names (D208):
/// its genesis sent though the two are contacts, this person's reach node
/// set in it. Once they take it (`done`), the record names it and the old
/// space is kept as history. Where they answer with another genesis: of a
/// move of theirs made at the same time, in the same suite, the smaller id
/// is taken; one whose suite replaces the record's is taken as any move is
/// (D209); the space they share means their software does not take the
/// move, and the new space is forgotten; anything else is two moves at
/// once that nothing settles, and this person is told.
async fn move_as_inviter(
    d: &Arc<Daemon>,
    s: &Session,
    mut st: Stream,
    them: &[u8; 32],
    known: Known,
    using: Using<'_>,
    space: SpaceId,
) -> anyhow::Result<()> {
    let Some(genesis) = genesis_of(d, &space) else {
        tracing::info!(
            "{} ({}) used the invitation that moves your conversation, and its new space is              not open here yet; nothing moved",
            known.petname,
            short(them)
        );
        s.abandon();
        return Ok(());
    };
    d.invited_to(s, space);
    let tokens = mailbox::on_meeting(d, &space).await?;
    send(&mut st, &ContactMessage::Genesis(genesis)).await?;
    let answer = tokio::time::timeout(EXCHANGE_WITHIN, receive(&mut st)).await;
    let moved_to = match answer {
        Ok(Ok(Some(ContactMessage::Done))) => space,
        Ok(Ok(Some(ContactMessage::Genesis(theirs)))) => {
            let theirs_id = d.core().space_of_genesis(&theirs);
            let takes = theirs_id.is_some_and(|t| {
                t != space
                    && t != known.space
                    && d.core().takes_answered_move(&theirs, &space, &known.space)
            });
            mailbox::unmeet(d, &tokens).await;
            d.core().forget_space(&space);
            if !takes {
                let crossed = theirs_id.is_some_and(|t| {
                    t != known.space && d.core().is_relationship_with(&theirs, them)
                });
                if crossed {
                    moved_at_once(d, them, &known.petname);
                } else {
                    tracing::info!(
                        "{} ({}) did not take the relationship's move; nothing moved",
                        known.petname,
                        short(them)
                    );
                }
                return Ok(());
            }
            let taken = d.core().take_relationship_back(&theirs, them)?;
            d.invited_to(s, taken.space);
            set_reach(d, &taken.space, taken.held).await?;
            send(&mut st, &ContactMessage::Done).await?;
            taken.space
        }
        _ => {
            mailbox::unmeet(d, &tokens).await;
            d.core().forget_space(&space);
            return Ok(());
        }
    };
    if let Err(e) = net::reconcile(d, s, moved_to).await {
        tracing::debug!("reconciling a relationship moved: {e:#}");
    }
    record_contact(
        d,
        them,
        None,
        None,
        &moved_to,
        Regard::default(),
        None,
        None,
    )?;
    if let Err(e) = invitation_used(d, s, them) {
        tracing::debug!("counting an invitation's use: {e:#}");
    }
    drop(using);
    d.invitation_finished(s);
    mailbox::met(d, &moved_to, them);
    remember(d, s);
    d.identity_changed();
    catch_up(d, &moved_to);
    moved(d, them, &known.space, &moved_to);
    match moved_to == space {
        true => say_done(st, s, !known.connects).await,
        // said already, in answer to their genesis
        false if !known.connects => {
            let _ = st.shutdown().await;
            s.abandon();
        }
        false => {}
    }
    Ok(())
}

/// The invitee takes the move of the relationship it shares with `them`
/// (D188): the new space is checked as step 4 checks a genesis, this
/// person's reach node set in it, the record pointed at it, and the old
/// space kept as history; then `done`.
async fn move_as_invitee(
    d: &Arc<Daemon>,
    s: &Session,
    mut st: Stream,
    them: &[u8; 32],
    known: Known,
    genesis: Vec<u8>,
) -> anyhow::Result<()> {
    let label = identity_log_label(them);
    net::reconcile_as(d, s, label, Access::Other(*them)).await?;
    anyhow::ensure!(
        proven_by_log(d, s, them),
        "the device at that address is not the one who invited you"
    );
    let taken = d.core().take_relationship_back(&genesis, them)?;
    let space = taken.space;
    d.invited_to(s, space);
    set_reach(d, &space, taken.held).await?;
    net::reconcile(d, s, space).await?;
    record_contact(d, them, None, None, &space, Regard::default(), None, None)?;
    mailbox::met(d, &space, them);
    send(&mut st, &ContactMessage::Done).await?;
    st.shutdown().await?;
    remember(d, s);
    d.identity_changed();
    catch_up(d, &space);
    moved(d, them, &known.space, &space);
    if !known.connects {
        let _ = tokio::time::timeout(DONE_WITHIN, receive(&mut st)).await;
        s.abandon();
    }
    Ok(())
}

/// Tells this person that they and `who` moved their relationship at the
/// same time in ways nothing settles (D209): nothing more is done, and
/// either may move it again. Told by `watch` event 7, `moved at once`
/// (D219): the window words it.
fn moved_at_once(d: &Daemon, who: &[u8; 32], name: &str) {
    tracing::info!(
        "{name} ({}) and this person both moved their conversation at once; nothing changed",
        short(who)
    );
    d.tell(crate::api::Event::MovedAtOnce(crate::api::MovedAtOnce {
        identity: crate::api::short_id(who),
        name: name.to_owned(),
    }));
}

/// The relationship with `who` moved from `old`, kept as its history, to
/// `new`: what `old` holds now is noted, as what is shown of it from now
/// on, and this person's standing nodes are written again in `new`
/// (`contact.md#moving-a-relationship`).
fn moved(d: &Arc<Daemon>, who: &[u8; 32], old: &SpaceId, new: &SpaceId) {
    let name = contact_of(d, who).map_or_else(|| short(who), |c| c.petname);
    tracing::info!(
        "the conversation with {name} moved from {} to {}",
        short(old),
        short(new)
    );
    d.core().note_moved(old, new);
    if let Err(e) = carry_standing(d, who, old, new, true) {
        tracing::warn!("writing again what stands in the moved conversation with {name}: {e:#}");
    }
}

/// Writes again in the relationship `new`, which a move made of `old`, the
/// nodes of this person's own that stand there
/// (`contact.md#moving-a-relationship`): with `all`, a host offer with its
/// grants and a guardian persona node, each where `new` has none of this
/// person's yet; and always a host accepted, under an offer of theirs in
/// `new` where this person had accepted their offer in `old` and neither
/// ended it. The reach node is set as the move is taken. A read marker is
/// not written again: it names a message, and `new` holds none of those
/// it could name at the move (DEVIATIONS.md); what was read before is
/// told from the old space's markers.
fn carry_standing(
    d: &Arc<Daemon>,
    them: &[u8; 32],
    old: &SpaceId,
    new: &SpaceId,
    all: bool,
) -> anyhow::Result<()> {
    let ops = {
        let core = d.core();
        let Some(me) = core.me() else { return Ok(()) };
        let (Some(was), Some(now)) = (
            core.spaces.get(old).and_then(|h| h.space.as_ref()),
            core.spaces.get(new).and_then(|h| h.space.as_ref()),
        ) else {
            return Ok(());
        };
        let mut ops: Vec<SpaceOp> = Vec::new();
        let (before, after) = (relationship::hostings(was), relationship::hostings(now));
        // a yes to their offer, which they write again there
        let said_yes = before
            .iter()
            .any(|h| h.host == *them && h.accepted && !h.ended);
        if said_yes {
            for h in after
                .iter()
                .filter(|h| h.host == *them && !h.accepted && !h.ended)
            {
                ops.push(relationship::create_host_accept(h.offer));
            }
        }
        // and the same of storing for each other (D331)
        ops.extend(crate::storing::standing_ops(was, now, &me, them, all));
        let mut personas = Vec::new();
        if all {
            // an offer of this person's that stands, with its grants
            let offered = before.iter().rfind(|h| h.host == me && !h.ended);
            if let Some(h) = offered.filter(|_| !after.iter().any(|a| a.host == me)) {
                let grants: Vec<Vec<u8>> = h.serving.iter().map(|(_, g)| g.clone()).collect();
                if !grants.is_empty() {
                    ops.extend(relationship::create_host_offer(&grants));
                }
            }
            // the persona this person guards them through, with its log as
            // this device holds it now (below)
            let written = relationship::guardian_personas(now);
            for p in relationship::guardian_personas(was)
                .into_iter()
                .filter(|p| p.author == me)
            {
                let again = !written
                    .iter()
                    .any(|w| w.author == me && w.persona == p.persona);
                if again && !personas.iter().any(|(q, _)| *q == p.persona) {
                    personas.push((p.persona, p.log));
                }
            }
            // the copies this person gives them to hold, while the policy
            // in effect names them (D223)
            if crate::guardians::policy_names(&core, them) {
                let given = relationship::held(now);
                let account = relationship::held_account(was, &me);
                for (_, label) in relationship::held(was)
                    .into_iter()
                    .filter(|(a, _)| *a == me)
                {
                    if given.contains(&(me, label)) {
                        continue;
                    }
                    ops.push(if account == Some(label) {
                        relationship::create_held_account(&label)
                    } else {
                        relationship::create_held(&label)
                    });
                }
            }
            // a request that they guard this person, not yet answered
            // (D223): answered, the persona node they write again says so
            let asked = |sp: &cardinal_space::Space| {
                relationship::guardian_requests(sp)
                    .into_iter()
                    .filter(|(a, _)| *a == me)
                    .map(|(_, at)| at)
                    .max()
                    .filter(|at| *at > relationship::guardian_persona_at(sp, them))
                    .is_some()
            };
            if asked(was) && !asked(now) {
                ops.push(relationship::create_guardian_request());
            }
        }
        (ops, personas)
    };
    let (mut ops, personas) = ops;
    for (persona, log) in personas {
        let log = crate::guardians::persona_log_held(d, &persona).unwrap_or(log);
        ops.push(relationship::create_guardian_persona(&persona, &log));
    }
    if !ops.is_empty() {
        tracing::info!(
            "writing again {} standing nodes in the moved relationship {}",
            ops.len(),
            short(new)
        );
        d.write_and_push(new, ops)?;
    }
    Ok(())
}

/// After `space` changed: where it is the relationship a contact's record
/// names, moved from another, a yes this person gave to their offer to
/// host in the old one is given again to theirs in it.
pub fn carry_standing_after(d: &Arc<Daemon>, space: &SpaceId) {
    let found = {
        let core = d.core();
        let from = core.moved_from(space);
        if from.is_empty() {
            return;
        }
        let contacts = core.contacts();
        contacts
            .into_iter()
            .find(|c| c.space == *space && c.recovery_of.is_none())
            .map(|c| (c.identity, from))
    };
    let Some((them, from)) = found else { return };
    for (old, _) in from {
        if let Err(e) = carry_standing(d, &them, &old, space, false) {
            tracing::debug!("a yes to an offer to host, given again: {e:#}");
        }
    }
}

/// Tells whoever watches on this device that this person reached `who`
/// again (`reached`), as `contacts` shows them, and the log.
fn reached(d: &Daemon, who: &[u8; 32]) {
    // a session with one of their devices, proven: after a recovery by
    // guardians, no longer to reach (D242)
    crate::recovering::reached(d, who);
    let Some(c) = contact_of(d, who) else {
        return;
    };
    tracing::info!("reached {} ({}) again", c.petname, short(who));
    let same_name = crate::names::same_name(d, who, &c.petname);
    d.tell(crate::api::Event::Reached(crate::api::Reached {
        identity: crate::api::short_id(who),
        name: c.petname,
        own: Some(c.own),
        suggested: c.suggested,
        same_name,
    }));
}

/// Whether the device at the other end of `s` is one of `who`'s, by that
/// person's own log. Until it is, `who` is only what the device said.
fn proven_by_log(d: &Daemon, s: &Session, who: &[u8; 32]) -> bool {
    let key = s.peer_identity().map(|p| p.signing_key);
    key.is_some_and(|key| d.core().has_device(who, &key, &s.peer_static()))
}

/// Announces a new contact's space. A session counts as a contact's only
/// from here on, so anything written since the contact was recorded was
/// told to no one.
fn catch_up(d: &Arc<Daemon>, space: &SpaceId) {
    d.notify(*space, Vec::new(), &Default::default());
}

/// Keeps where a new contact's device is. Over UDP a session's address is the
/// one it listens on; over TCP it is a port of the moment, and says nothing.
fn remember(d: &Daemon, s: &Session) {
    let device = s.peer_identity().map(|p| p.signing_key);
    if let (Some(device), Some(CarrierKind::Udp), Some(addr)) =
        (device, s.carrier(), s.remote_addr())
    {
        d.learn_addr(&device, addr);
    }
}

/// Serves the `contact` service, for a session opened with an invitation.
pub async fn serve(d: &Arc<Daemon>, s: &Session, mut st: Stream) -> anyhow::Result<()> {
    let them = match d.classify(s) {
        PeerKind::Inviting(them, _) => them,
        // A contact's device their log already names, with an invitation
        // of this person's: reaching each other again (D109).
        PeerKind::Contact(them, _) if d.invitation_of(s).is_some() => them,
        _ => {
            st.reset(0);
            return Ok(());
        }
    };
    if !d.exchange_begins(s) {
        s.abandon();
        return Ok(());
    }
    let Some(regard) = d.invitation_of(s) else {
        st.reset(0);
        return Ok(());
    };
    // Held until the exchange ends: two at once cannot both use one use.
    let Some(using) = take_a_use(d, s) else {
        // One that is no longer outstanding, as one a newer invitation for
        // the same member took the place of (D324), is refused at once,
        // the stream reset with no reason given: its holder is not kept
        // waiting, and may answer the newer one (round 1220d). One that
        // another exchange holds now is left to it, in silence.
        let outstanding = invitation_of_session(d, s).is_some_and(|i| {
            made(d)
                .iter()
                .any(|m| m.invitation.secret == i.secret && m.outstanding())
        });
        if outstanding {
            s.abandon();
        } else {
            st.reset(cardinal_link::reset::NONE);
            let s = s.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                s.close("that invitation is no longer taken");
            });
        }
        return Ok(());
    };
    // A use is held only while something comes of it.
    let hello = tokio::time::timeout(EXCHANGE_WITHIN, receive(&mut st)).await;
    let Ok(Ok(Some(ContactMessage::Hello { identity, name }))) = hello else {
        s.abandon();
        return Ok(());
    };
    anyhow::ensure!(identity == them, "not who the session says");
    // One made for someone, as an introduction's is, is theirs alone.
    let made_for = invitation_of_session(d, s);
    let bound = made_for.as_ref().and_then(|i| i.for_identity);
    let recovery_of = made_for.as_ref().and_then(|i| i.recovery_of);
    // Neither side of a recovery's relationship is the person recovered.
    if recovery_of == Some(them) {
        s.abandon();
        return Ok(());
    }
    if bound.is_some_and(|f| f != them) {
        s.abandon();
        return Ok(());
    }
    let label = identity_log_label(&them);
    net::reconcile_as(d, s, label, Access::Other(them)).await?;
    waiting_relationship(d, s, &them).await;
    // Someone contested or frozen who is not a contact yet is made none:
    // no genesis goes back, the use is not counted, and this person is
    // told why (D139). Their log is kept.
    if known(d, &them).is_none() {
        if let Some(why) = untrusted_user(d, &them, &name) {
            tracing::info!("{why}");
            let mut refused = d
                .refused_invitations
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if refused.len() == REFUSALS_KEPT {
                refused.pop_front();
            }
            refused.push_back((them, why.clone()));
            drop(refused);
            // and a window is told, or the next one to watch
            d.tell(crate::api::Event::InvitationRefused(
                crate::api::InvitationRefused {
                    identity: crate::api::short_id(&them),
                    text: why,
                },
            ));
            s.abandon();
            return Ok(());
        }
    }
    if !proven_by_log(d, s, &them) {
        s.abandon();
        return Ok(());
    }
    // the name they give themselves, now that their log proves who they are
    d.core()
        .saw_self_name(&them, &name, crate::core::Heard::Hello);
    // Never a second relationship with someone this person already has:
    // the genesis of the space the two share, in place of a new one
    // (`contact.md#reaching-a-contact-again`). After a recovery by
    // guardians, a contact whose relationship is not open here is as none,
    // as on the invitee's side: a fresh space is sent, and they answer with
    // the one they hold, which is taken (D242, D253). It may be on its way
    // in this very session, and counts as not here until it is open.
    let known_here = known(d, &them).filter(|k| !gone_with_the_loss(d, k));
    if let Some(known) = known_here {
        if let Some(space) = move_of_session(d, s, &them) {
            return move_as_inviter(d, s, st, &them, known, using, space).await;
        }
        let mut genesis = genesis_of(d, &known.space);
        if genesis.is_none() {
            // a device added a moment ago lists them before it has the
            // space the two share: they have it
            if let Err(e) = net::reconcile_as(d, s, known.space, Access::Offered).await {
                tracing::debug!("fetching the space the two share: {e:#}");
            }
            genesis = genesis_of(d, &known.space);
        }
        let Some(genesis) = genesis else {
            tracing::info!(
                "{} ({}) used an invitation, and the space the two share is not open here \
                 yet; nothing was made",
                known.petname,
                short(&them)
            );
            s.abandon();
            return Ok(());
        };
        return again_as_inviter(d, s, st, &them, known, using, genesis).await;
    }
    // in the suite `invite` was asked for, as its node says, whichever of
    // the person's devices made it (D206, D217)
    let suite = suite_of_session(d, s).unwrap_or_else(cardinal_identity::suites::space_suite_1);
    let (space, genesis) = d.core().create_relationship_in(&them, &suite)?;
    d.invited_to(s, space);
    let tokens = mailbox::on_meeting(d, &space).await?;
    send(&mut st, &ContactMessage::Genesis(genesis)).await?;
    let done = tokio::time::timeout(EXCHANGE_WITHIN, receive(&mut st)).await;
    if let Ok(Ok(Some(ContactMessage::Genesis(shared)))) = done {
        // They have this person as a contact, and this person has lost
        // them: they answer with the genesis of the space their record
        // names, which is taken, and the space made here is forgotten.
        let taken = match d.core().take_relationship_back(&shared, &them) {
            Ok(taken) if taken.space != space => taken,
            Ok(_) => {
                s.abandon();
                return Ok(());
            }
            Err(e) => {
                tracing::info!(
                    "{name} ({}) answered with a space that is not one between the two: {e:#}",
                    short(&them)
                );
                s.abandon();
                return Ok(());
            }
        };
        mailbox::unmeet(d, &tokens).await;
        d.core().forget_space(&space);
        let shared = taken.space;
        d.invited_to(s, shared);
        keep_carried(d, &taken);
        set_reach(d, &shared, taken.held).await?;
        let made_by = record_of_session(d, s);
        let met = made_by.as_ref().and_then(|r| r.met.clone());
        let met = met.unwrap_or(account::Met {
            how: account::MET_MY_INVITATION,
            ..Default::default()
        });
        if let Err(e) = invitation_used(d, s, &them) {
            tracing::debug!("counting an invitation's use: {e:#}");
        }
        // An exchange of a moment ago may have recorded them meanwhile:
        // never a second record.
        // The name it was meant for is a petname this person gave: it
        // becomes theirs (`contact.md#accepting`, step 6).
        let meant_for = made_by
            .and_then(|r| r.meant_for)
            .map(|m| m.trim().to_owned());
        let meant_for = meant_for.filter(|m| !m.is_empty());
        if known(d, &them).is_none() {
            record_contact(
                d,
                &them,
                meant_for.as_deref(),
                Some(&name),
                &shared,
                regard,
                Some(&met),
                recovery_of.as_ref(),
            )?;
        }
        drop(using);
        send(&mut st, &ContactMessage::Done).await?;
        if let Err(e) = net::reconcile(d, s, shared).await {
            tracing::debug!("reconciling a relationship taken back: {e:#}");
        }
        mailbox::met(d, &shared, &them);
        d.invitation_finished(s);
        remember(d, s);
        d.identity_changed();
        catch_up(d, &shared);
        match taken.had_them() {
            true => reached(d, &them),
            false => made_contact(d, &them, meant_for),
        }
        if !regard.trusted {
            let _ = st.shutdown().await;
            s.abandon();
        }
        return Ok(());
    }
    if matches!(done, Ok(Ok(Some(ContactMessage::Done)))) {
        // They have recorded this person by now: whatever becomes of this
        // reconcile, they are recorded here too, or one side would know the
        // other and not the other way round. What it misses comes with the
        // next sync.
        if let Err(e) = net::reconcile(d, s, space).await {
            tracing::debug!("reconciling a new relationship: {e:#}");
        }
        // Read before the use is counted, which may end the invitation.
        let made_by = record_of_session(d, s);
        let met = made_by.as_ref().and_then(|r| r.met.clone());
        let met = met.unwrap_or(account::Met {
            how: account::MET_MY_INVITATION,
            ..Default::default()
        });
        // The use first: whoever sees them listed sees it used.
        if let Err(e) = invitation_used(d, s, &them) {
            tracing::debug!("counting an invitation's use: {e:#}");
        }
        // The name it was meant for (D110) is a petname this person gave,
        // and becomes theirs; without one, they have none until they give
        // one. Either way the one they suggest is told beside it, for the
        // person to keep the petname or clear it on seeing whom they
        // reached (`contact.md#accepting`, step 6).
        let meant_for = made_by
            .and_then(|r| r.meant_for)
            .map(|m| m.trim().to_owned());
        let meant_for = meant_for.filter(|m| !m.is_empty());
        record_contact(
            d,
            &them,
            meant_for.as_deref(),
            Some(&name),
            &space,
            regard,
            Some(&met),
            recovery_of.as_ref(),
        )?;
        made_contact(d, &them, meant_for);
        // The account counts it now.
        drop(using);
        mailbox::met(d, &space, &them);
        d.invitation_finished(s);
        remember(d, s);
        d.identity_changed();
        catch_up(d, &space);
        tracing::info!("{name} ({}) is a contact now", short(&them));
        say_done(st, s, !regard.trusted).await;
    }
    Ok(())
}

/// How many silent refusals of invitations are kept to be shown.
const REFUSALS_KEPT: usize = 16;

/// What this person is told when someone contested or frozen used an
/// invitation, or made the one they took up (D139,
/// `identity.md#contested-identities`): `None` if neither.
fn untrusted_sender(d: &Daemon, who: &[u8; 32], name: &str) -> Option<String> {
    let why = d.core().untrusted(who)?;
    Some(format!(
        "{}. They were not made a contact, and nothing was sent back to them",
        why.said_of(name)
    ))
}

/// What this person is told when someone contested or frozen used their
/// invitation (D139). The name is the one they give themselves, and is
/// shown as theirs.
fn untrusted_user(d: &Daemon, who: &[u8; 32], name: &str) -> Option<String> {
    let why = match d.core().untrusted(who)? {
        Untrusted::Contested => {
            "they are contested: two people hold their recovery words and each replaced \
             them; their guardians are to decide which is the person"
        }
        Untrusted::Frozen => {
            "they can no longer be trusted: what comes from their devices may not be from them"
        }
    };
    Some(format!(
        "Someone calling themselves \"{name}\" used your invitation, but {why}. They were not \
         made a contact, and nothing was sent back to them"
    ))
}

/// What a person whose own identity is contested is told when an
/// invitation or an offer of theirs goes unanswered (D139): `None` while
/// it is not.
pub(crate) fn own_contest_note(core: &Core) -> Option<String> {
    let me = core.identity.as_ref()?.id();
    match core.untrusted(&me)? {
        Untrusted::Contested => Some(
            "You are contested: invitations and offers you make go unanswered until \
             your guardians decide which is you"
                .to_owned(),
        ),
        Untrusted::Frozen => Some(Untrusted::Frozen.said_of_own()),
    }
}

fn is_refused(d: &Daemon, who: &[u8; 32]) -> bool {
    let contacts = d.core().contacts();
    contacts.iter().any(|c| c.identity == *who && c.refused)
}

/// The node of this person's invitation that let `s` in.
fn record_of_session(d: &Daemon, s: &Session) -> Option<account::InvitationRecord> {
    let inv = invitation_of_session(d, s)?;
    let core = d.core();
    let space = core.account().and_then(|a| a.space.as_ref())?;
    let made = account::invitations(space.state());
    made.into_iter()
        .find(|i| Invitation::from_record(&i.invitation).is_ok_and(|x| x.secret == inv.secret))
}

/// Tells whoever watches on this device that an invitation made `who` a
/// contact (`new contact`), as `contacts` shows them: by this person's
/// petname, or by the name they give themselves, marked as theirs; with
/// the name they suggest and, on the inviter's device, whom it was meant
/// for (D110), which is the petname now: the person sees both, and may
/// clear it on seeing whom they reached. Whoever else this device
/// remembers by a name that matches comes with it (D141): a name it was
/// meant for that is another of this person's own petnames could not be
/// refused, since nobody was asked, so it is kept and named there for the
/// person to mend.
fn made_contact(d: &Daemon, who: &[u8; 32], meant_for: Option<String>) {
    let Some(c) = contact_of(d, who) else {
        return;
    };
    let same_name = crate::names::same_name(d, who, &c.petname);
    d.tell(crate::api::Event::NewContact(crate::api::NewContact {
        identity: crate::api::short_id(who),
        name: c.petname,
        suggested: c.suggested,
        meant_for,
        own: Some(c.own),
        same_name,
    }));
}

/// This person's contact record for `who`, as `contacts` reads it.
fn contact_of(d: &Daemon, who: &[u8; 32]) -> Option<ContactRecord> {
    d.core().contacts().into_iter().find(|c| c.identity == *who)
}

/// Records `who` as a contact, with the petname this person gave them, or
/// none: field 2 is then written empty (`profiles.md#account`), and they
/// are shown by the name they give themselves, as theirs.
#[allow(clippy::too_many_arguments)]
fn record_contact(
    d: &Arc<Daemon>,
    who: &[u8; 32],
    petname: Option<&str>,
    suggested: Option<&str>,
    space: &SpaceId,
    regard: Regard,
    met: Option<&account::Met>,
    recovery_of: Option<&[u8; 32]>,
) -> anyhow::Result<()> {
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    // A record that names a relationship that no longer counts is
    // repointed at the fresh one, which clears the mark that the device
    // met was removed (D203 #5); it keeps what else it says.
    let stale = d.core().contacts().iter().any(|c| c.identity == *who);
    let ops = match stale {
        true => d
            .core()
            .contact_ops(who, &[(account::CONTACT_SPACE, Some(Value::from(*space)))]),
        false => {
            let petname = petname.unwrap_or("");
            vec![account::create_contact_for(
                who,
                petname,
                suggested,
                space,
                regard,
                met,
                recovery_of,
            )]
        }
    };
    d.write_and_push(&account, ops)?;
    // Just met: they will want to talk.
    d.rendezvous.use_contact(who);
    Ok(())
}

/// Changes how this person regards a contact. Only their own devices hear of
/// it, and the contact is told nothing.
///
/// Refusing someone answers with `reach`: the groups they are in where
/// this person's reach node names their hosts, each with its `name` and
/// `what` they can see there. They still read it, and software asks about
/// that as part of refusing, on this device, and nowhere else afterwards
/// (`hosts.md#telling-others-where-to-reach-you`): `group-reach` with
/// `share` false stops it in a group.
pub fn set(d: &Arc<Daemon>, who: Ref<'_>, setting: &str) -> anyhow::Result<ContactReply> {
    let contact = find_ref(d, who)?;
    let (key, value) = match setting {
        "trust" => (account::TRUSTED, true),
        "hosts-only" => (account::TRUSTED, false),
        "introductions" => (account::INTRODUCTIONS, true),
        "no-introductions" => (account::INTRODUCTIONS, false),
        "refuse" => (account::REFUSED, true),
        "unrefuse" => (account::REFUSED, false),
        _ => anyhow::bail!("{setting:?} is not a setting"),
    };
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d
        .core()
        .contact_ops(&contact.identity, &[(key, Some(value.into()))]);
    d.write_and_push(&account, ops)?;
    d.peers_changed();
    let mut reply = ContactReply::new();
    if setting == "refuse" {
        reply.reach = Some(crate::groups::naming_hosts_shown(
            &d.core(),
            &contact.identity,
        ));
    }
    Ok(reply)
}

/// The person says, in their relationship with a contact, whether the
/// contact may have where their hosts are: `name-hosts` names each host
/// of theirs (a host that cannot be reached now is named once it can),
/// and `no-hosts` empties the list. Nothing else writes a yes where the
/// list is empty, so this is how a list emptied before is filled.
pub async fn name_hosts(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    share: bool,
) -> anyhow::Result<ContactReply> {
    let contact = find_ref(d, who)?;
    // An old oddity, kept to the byte (DEVIATIONS.md, Old oddities kept):
    // an id given as bytes is named as the way by name held it, NUL first.
    anyhow::ensure!(!contact.refused, "you have refused {}", held(who));
    let named = if !share {
        mailbox::say_reach(d, &contact.space, false).await?;
        "none"
    } else {
        match mailbox::share_reach(d, &contact.space).await? {
            mailbox::Shared::Named => "named",
            mailbox::Shared::NoHost => "no host",
            mailbox::Shared::Waiting => "waiting",
        }
    };
    let mut reply = ContactReply::new();
    reply.named = Some(named.into());
    Ok(reply)
}

/// The person takes one host of theirs out of the relationship with a
/// contact (`no-host`, D75): the account records "not this host here",
/// so it does not name itself there again until they say `name-hosts`.
pub async fn no_host(d: &Arc<Daemon>, who: Ref<'_>, host: &str) -> anyhow::Result<ContactReply> {
    let contact = find_ref(d, who)?;
    let key = mailbox::host_by_name(d, host)?;
    let named = mailbox::take_out_host(d, &contact.space, &key).await?;
    let mut reply = ContactReply::new();
    reply.named = Some(if named { "taken out" } else { "not named" }.into());
    Ok(reply)
}

/// Renames a contact through their folder in the one folder
/// (`People/<name>`), where no reply reaches a window: a name that matches
/// someone else's (D141) is logged and told to whoever watches, in
/// `renamed`.
pub fn rename_by_folder(d: &Arc<Daemon>, who: Ref<'_>, name: &str) -> anyhow::Result<()> {
    let identity = find_ref(d, who)?.identity;
    let r = rename(d, who, name)?;
    let name = r.name.unwrap_or_default();
    for m in r.same_name.iter().flatten() {
        tracing::warn!(
            "renamed {} to {name:?}, which {} goes by too ({})",
            short(&identity),
            hex::encode(m.identity),
            m.source
        );
    }
    d.tell(crate::api::Event::Renamed(crate::api::Renamed {
        identity: crate::api::short_id(&identity),
        name,
        same_name: r.same_name,
    }));
    Ok(())
}

/// Changes what this person calls a contact. Only their own devices hear of
/// it, and the contact is told nothing. An empty name clears the petname:
/// the contact is then shown by the name they suggest, as theirs.
pub fn rename(d: &Arc<Daemon>, who: Ref<'_>, name: &str) -> anyhow::Result<ContactReply> {
    let contact = find_ref(d, who)?;
    let name = name.trim();
    if name.is_empty() {
        let account = d
            .core()
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        // Empty, not absent: a release before this one reads a contact
        // without a petname as no contact at all.
        let ops = d
            .core()
            .contact_ops(&contact.identity, &[(account::PETNAME, Some("".into()))]);
        d.write_and_push(&account, ops)?;
        let c = find_ref(d, Ref::Typed(&hex::encode(&contact.identity[..8])))?;
        let mut reply = ContactReply::new();
        reply.name = Some(c.petname.clone());
        reply.own = Some(c.own);
        reply.suggested = c.suggested.clone();
        reply.picture = crate::names::picture(d, &c);
        reply.own_picture = crate::names::picture_own(&c, &reply.picture);
        reply.their_picture = Some(crate::cards::gives(d, &c));
        reply.same_name = crate::names::same_name(d, &c.identity, &c.petname);
        return Ok(reply);
    }
    anyhow::ensure!(!name.contains('\n'), "a name is one line");
    // Only another of this person's own petnames is refused; any other
    // name it matches is a warning (`contact.md#who-a-person-knows`).
    crate::names::own_petname_clash(d, &contact.identity, name)?;
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d
        .core()
        .contact_ops(&contact.identity, &[(account::PETNAME, Some(name.into()))]);
    d.write_and_push(&account, ops)?;
    let mut reply = ContactReply::new();
    reply.name = Some(name.to_owned());
    reply.same_name = crate::names::same_name(d, &contact.identity, name);
    Ok(reply)
}

/// What this person calls a contact to others (D143, the contact's field
/// 14): the name their introductions give and the one offered when adding
/// them to a group. It is this person's claim about them, apart from the
/// petname, which is never sent. Kept on their own devices until it is
/// used; an empty name clears it.
pub fn set_public_name(d: &Arc<Daemon>, who: Ref<'_>, name: &str) -> anyhow::Result<ContactReply> {
    let contact = find_ref(d, who)?;
    let name = write_public_name(d, &contact, name)?;
    let mut reply = ContactReply::new();
    reply.public_name = name;
    Ok(reply)
}

/// Writes field 14 on every record of `contact`'s: `name` trimmed, or
/// nothing where it is empty. The name written, if any.
fn write_public_name(
    d: &Arc<Daemon>,
    contact: &ContactRecord,
    name: &str,
) -> anyhow::Result<Option<String>> {
    let name = name.trim();
    anyhow::ensure!(!name.contains('\n'), "a name is one line");
    crate::names::travels(name)?;
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let value = (!name.is_empty()).then(|| cardinal_encoding::Value::from(name));
    let ops = d
        .core()
        .contact_ops(&contact.identity, &[(account::PUBLIC_NAME, value)]);
    d.write_and_push(&account, ops)?;
    Ok((!name.is_empty()).then(|| name.to_owned()))
}

/// Lists a contact under another category, such as `Family`, which is the
/// folder their shared folder appears in.
pub fn set_category(d: &Arc<Daemon>, who: Ref<'_>, category: &str) -> anyhow::Result<ContactReply> {
    let contact = find_ref(d, who)?;
    let category = category.trim();
    anyhow::ensure!(!category.is_empty(), "a category cannot be empty");
    anyhow::ensure!(
        !category.contains('/') && category != "." && category != "..",
        "a category is a folder's name, so it cannot be {category:?}"
    );
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d.core().contact_ops(
        &contact.identity,
        &[(account::CATEGORY, Some(category.into()))],
    );
    d.write_and_push(&account, ops)?;
    let mut reply = ContactReply::new();
    reply.category = Some(category.to_owned());
    Ok(reply)
}

/// A `ref` as the way by name held it: text as typed, an id given as
/// bytes NUL first and in hex. Only for words kept to the byte
/// (DEVIATIONS.md, Old oddities kept).
pub(crate) fn held(who: Ref<'_>) -> String {
    match who {
        Ref::Id(id) => format!("{}{}", crate::api::EXACT, id.hex()),
        Ref::Typed(t) => t.to_owned(),
    }
}

/// Changes how this person regards a contact. Only their own devices hear of
/// it, and the contact is told nothing.
///
/// Refusing someone answers with `reach`: the groups they are in where
/// this person's reach node names their hosts, each with its `name` and
/// `what` they can see there. They still read it, and software asks about
/// that as part of refusing, on this device, and nowhere else afterwards
/// (`hosts.md#telling-others-where-to-reach-you`): `group-reach` with
/// `share` false stops it in a group.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn set_by_name(d: &Arc<Daemon>, who: &str, setting: &str) -> anyhow::Result<Json> {
    let contact = find_by_name(d, who)?;
    let (key, value) = match setting {
        "trust" => (account::TRUSTED, true),
        "hosts-only" => (account::TRUSTED, false),
        "introductions" => (account::INTRODUCTIONS, true),
        "no-introductions" => (account::INTRODUCTIONS, false),
        "refuse" => (account::REFUSED, true),
        "unrefuse" => (account::REFUSED, false),
        _ => anyhow::bail!("{setting:?} is not a setting"),
    };
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d
        .core()
        .contact_ops(&contact.identity, &[(key, Some(value.into()))]);
    d.write_and_push(&account, ops)?;
    d.peers_changed();
    if setting == "refuse" {
        let reach = crate::groups::naming_hosts_to_by_name(&d.core(), &contact.identity);
        return Ok(json!({"reach": reach}));
    }
    Ok(json!({}))
}

/// The person says, in their relationship with a contact, whether the
/// contact may have where their hosts are: `name-hosts` names each host
/// of theirs (a host that cannot be reached now is named once it can),
/// and `no-hosts` empties the list. Nothing else writes a yes where the
/// list is empty, so this is how a list emptied before is filled.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn name_hosts_by_name(d: &Arc<Daemon>, who: &str, share: bool) -> anyhow::Result<Json> {
    let contact = find_by_name(d, who)?;
    anyhow::ensure!(!contact.refused, "you have refused {who}");
    if !share {
        mailbox::say_reach(d, &contact.space, false).await?;
        return Ok(json!({"named": "none"}));
    }
    let shared = mailbox::share_reach(d, &contact.space).await?;
    Ok(json!({"named": match shared {
        mailbox::Shared::Named => "named",
        mailbox::Shared::NoHost => "no host",
        mailbox::Shared::Waiting => "waiting",
    }}))
}

/// The person takes one host of theirs out of the relationship with a
/// contact (`no-host`, D75): the account records "not this host here",
/// so it does not name itself there again until they say `name-hosts`.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn no_host_by_name(d: &Arc<Daemon>, who: &str, host: &str) -> anyhow::Result<Json> {
    let contact = find_by_name(d, who)?;
    let key = mailbox::host_by_name(d, host)?;
    let named = mailbox::take_out_host(d, &contact.space, &key).await?;
    Ok(json!({"named": if named { "taken out" } else { "not named" }}))
}

/// Changes what this person calls a contact. Only their own devices hear of
/// it, and the contact is told nothing. An empty name clears the petname:
/// the contact is then shown by the name they suggest, as theirs.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn rename_by_name(d: &Arc<Daemon>, who: &str, name: &str) -> anyhow::Result<Json> {
    let contact = find_by_name(d, who)?;
    let name = name.trim();
    if name.is_empty() {
        let account = d
            .core()
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        // Empty, not absent: a release before this one reads a contact
        // without a petname as no contact at all.
        let ops = d
            .core()
            .contact_ops(&contact.identity, &[(account::PETNAME, Some("".into()))]);
        d.write_and_push(&account, ops)?;
        let c = find_by_name(d, &hex::encode(&contact.identity[..8]))?;
        let mut shown = crate::names::shown_by_name(d, &c);
        let picture = crate::names::picture(d, &c);
        shown.insert(
            "own_picture".into(),
            json!(crate::names::picture_own(&c, &picture)),
        );
        shown.insert("their_picture".into(), json!(crate::cards::gives(d, &c)));
        let same = crate::names::same_name_by_name(d, &c.identity, &c.petname);
        if !same.is_null() {
            shown.insert("same_name".into(), same);
        }
        return Ok(Json::Object(shown));
    }
    anyhow::ensure!(!name.contains('\n'), "a name is one line");
    crate::names::own_petname_clash(d, &contact.identity, name)?;
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d
        .core()
        .contact_ops(&contact.identity, &[(account::PETNAME, Some(name.into()))]);
    d.write_and_push(&account, ops)?;
    let same = crate::names::same_name_by_name(d, &contact.identity, name);
    Ok(json!({"name": name, "same_name": same}))
}

/// [`set_public_name`], by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn set_public_name_by_name(d: &Arc<Daemon>, who: &str, name: &str) -> anyhow::Result<Json> {
    let contact = find_by_name(d, who)?;
    let name = write_public_name(d, &contact, name)?;
    Ok(json!({"public_name": name}))
}

/// Lists a contact under another category, such as `Family`, which is the
/// folder their shared folder appears in.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn set_category_by_name(d: &Arc<Daemon>, who: &str, category: &str) -> anyhow::Result<Json> {
    let contact = find_by_name(d, who)?;
    let category = category.trim();
    anyhow::ensure!(!category.is_empty(), "a category cannot be empty");
    anyhow::ensure!(
        !category.contains('/') && category != "." && category != "..",
        "a category is a folder's name, so it cannot be {category:?}"
    );
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let ops = d.core().contact_ops(
        &contact.identity,
        &[(account::CATEGORY, Some(category.into()))],
    );
    d.write_and_push(&account, ops)?;
    Ok(json!({"category": category}))
}

async fn send(st: &mut Stream, m: &ContactMessage) -> anyhow::Result<()> {
    st.send_message(&Value::Record(m.to_record())).await?;
    Ok(())
}

/// The inviter's own `done`, once it has taken the invitee's
/// (`contact.md#accepting`, step 6): it has recorded them. Then the stream
/// ends, and the session with it where it `ends`.
async fn say_done(mut st: Stream, s: &Session, ends: bool) {
    let said = async {
        send(&mut st, &ContactMessage::Done).await?;
        st.shutdown().await?;
        // on its way before the session goes
        st.flush().await?;
        anyhow::Ok(())
    };
    if !matches!(tokio::time::timeout(DONE_WITHIN, said).await, Ok(Ok(()))) {
        tracing::debug!("could not say that an invitation's exchange is done");
    }
    if ends {
        s.abandon();
    }
}

async fn receive(st: &mut Stream) -> anyhow::Result<Option<ContactMessage>> {
    let Some(v) = st.recv_message_max(MAX_MESSAGE).await? else {
        return Ok(None);
    };
    let r = v
        .as_record()
        .ok_or_else(|| anyhow::anyhow!("not a record"))?;
    ContactMessage::from_record(r)
        .map(Some)
        .map_err(|_| anyhow::anyhow!("not a contact message"))
}

/// This person's contacts, as a window shows them; with `all`, those they
/// refused too.
///
/// With `seen`, everyone else this device remembers having seen follows
/// the contacts, each marked as no contact, with the groups it saw them in
/// (D148, [`people_seen`]).
pub fn list(d: &Daemon, all: bool, seen: bool) -> crate::api::ContactsReply {
    // every name remembered, worked out once for the list (D141)
    let index = d.core().name_index();
    let connected = d.connected_people();
    let relayed = d.relayed_people();
    let near: HashSet<[u8; 32]> = connected.iter().copied().filter(|w| nearby(d, w)).collect();
    let everyone = d.core().contacts();
    let group_names = group_names(&d.core());
    let contacts = everyone
        .iter()
        // a recovery's relationship is no contact (`guardians.rs`)
        .filter(|c| c.recovery_of.is_none())
        .filter(|c| all || !c.refused)
        .map(|c| {
            let recovered = recovered_note(d, &c.identity, &c.petname);
            let untrust = crate::names::untrust(&d.core(), &c.identity, &c.petname);
            // apart: the record below holds the core's lock to its end
            let suite = d.core().space_suite_number_of(&c.space);
            let move_to = d.core().move_to(&c.space);
            let unreached = crate::recovering::unreached(d, c);
            let added_by = unreached.then(|| d.core().recorded_by(c)).flatten();
            let picture = crate::names::picture(d, c);
            crate::api::Contact {
                own_picture: crate::names::picture_own(c, &picture),
                their_picture: Some(crate::cards::gives(d, c)),
                untrusted: untrust.text,
                contested: untrust.contested,
                frozen: untrust.frozen,
                recovered_seen: recovered.as_ref().and_then(|r| r.seen),
                recovered_new_guardians: recovered.as_ref().map(|r| r.new_guardians),
                recovered_delay: recovered.as_ref().map(|r| r.delay),
                recovered: recovered.map(|r| r.text),
                met: c.met.as_ref().map(|m| met_of(m, &everyone, &group_names)),
                identity: crate::api::short_id(&c.identity),
                trusted: c.regard.trusted,
                introductions: c.regard.introductions,
                refused: c.refused,
                category: c.category.clone(),
                connected: connected.contains(&c.identity),
                relayed: relayed.contains(&c.identity),
                nearby: near.contains(&c.identity),
                unreadable: unreadable(d, c),
                name: c.petname.clone(),
                own: c.own,
                suggested: c.suggested.clone(),
                picture,
                public_name: c.public_name.clone(),
                same_name: crate::names::warning_for(&index, &c.identity, &[&c.petname]),
                not_contact: None,
                seen_in: None,
                introduced: None,
                heard: None,
                met_device_removed: d.core().met_device_removed(c).then_some(true),
                // the suite of the space the two share (D206)
                suite,
                // the suite a move would go to (D290)
                move_to,
                // after a recovery by guardians: to reach again (D242)
                unreached: unreached.then_some(true),
                old_devices: None,
                added_by,
            }
        })
        .collect();
    let mut contacts: Vec<crate::api::Contact> = contacts;
    if seen {
        contacts.extend(
            people_seen(d)
                .into_iter()
                .map(|p| seen_row(&p, &index, &connected, &relayed, &near)),
        );
    }
    crate::api::ContactsReply {
        contacts,
        // the page says
        more: false,
        next: None,
    }
}

/// Someone this device remembers having seen who is not a contact, as
/// `contacts` lists them with `seen` (D148).
pub(crate) struct SeenPerson {
    pub identity: [u8; 32],
    /// The name they are shown by ([`seen_name`]).
    pub name: String,
    /// The last name they gave themselves that this device saw.
    pub suggested: Option<String>,
    pub seen_in: Vec<crate::api::SeenIn>,
    /// The introductions of them held here, as a contact's `met` says one.
    pub introduced: Vec<crate::api::Met>,
    /// The names they gave themselves that this device saw, oldest first.
    pub heard: Vec<crate::api::PastName>,
    pub untrust: crate::names::Untrust,
    /// Known only from an old journal not reviewed yet (D258).
    pub old_devices: bool,
}

/// The groups held here, each with what this person calls it.
pub(crate) fn group_names(core: &Core) -> Vec<(SpaceId, String)> {
    core.spaces
        .iter()
        .filter_map(|(id, h)| {
            let sp = h.space.as_ref()?;
            (sp.profile() == cardinal_space::group::GROUP)
                .then(|| (*id, cardinal_space::group::name(sp)))
        })
        .collect()
}

/// The groups held here `n` says someone is in, as *seen in* records, in
/// one order.
pub(crate) fn seen_in(
    n: &crate::core::PersonNames,
    group_names: &[(SpaceId, String)],
) -> Vec<crate::api::SeenIn> {
    let mut out: Vec<crate::api::SeenIn> = n
        .groups
        .iter()
        .map(|(g, name)| crate::api::SeenIn {
            group: *g,
            group_name: group_names
                .iter()
                .find(|(id, _)| id == g)
                .map(|(_, n)| n.clone())
                .unwrap_or_default(),
            name: name.clone(),
        })
        .collect();
    out.sort_by_key(|g| g.group);
    out
}

/// The name someone who is not a contact is shown by, as `contacts` and
/// `names` give it: the first group's name for them (`seen_in`, in its
/// order), or else the last name they gave themselves that this device
/// saw, or else a name an introducer passed on, or else the first claim
/// made for them; "Someone" where there is none.
pub(crate) fn seen_name(n: &crate::core::PersonNames, seen_in: &[crate::api::SeenIn]) -> String {
    let mut claims: Vec<&([u8; 32], String)> = n.introduced_as.iter().chain(&n.asked_as).collect();
    claims.sort();
    seen_in
        .iter()
        .find_map(|g| g.name.clone())
        .or_else(|| n.past_self_given.last().map(|s| s.name.clone()))
        .or_else(|| n.passed_on.iter().map(|(_, c)| c.clone()).min())
        .or_else(|| claims.first().map(|(_, c)| c.clone()))
        .unwrap_or_else(|| "Someone".into())
}

/// The introductions `n` says are held of someone, each as a contact's
/// `met` says one, in one order, each once.
pub(crate) fn introduced(n: &crate::core::PersonNames) -> Vec<account::Met> {
    let mut out: Vec<account::Met> = n
        .introduced_by
        .iter()
        .map(|(by, group)| account::Met {
            how: account::MET_INTRODUCED,
            introducer: Some(*by),
            group: *group,
            via: None,
        })
        .collect();
    out.sort_by_key(|m| (m.introducer, m.group));
    out.dedup();
    out
}

/// Everyone this device remembers having seen who is not a contact
/// ([`crate::core::Core::people_seen`]), by name, then by identity: one
/// order on every page.
pub(crate) fn people_seen(d: &Daemon) -> Vec<SeenPerson> {
    let core = d.core();
    let group_names = group_names(&core);
    let contacts = core.contacts();
    let everyone_seen = core.seen();
    let mut out: Vec<SeenPerson> = core
        .people_seen()
        .into_iter()
        .map(|who| {
            let n = core.names_of_in(&who, &everyone_seen);
            let seen_in = seen_in(&n, &group_names);
            let name = seen_name(&n, &seen_in);
            let untrust = crate::names::untrust(&core, &who, &name);
            SeenPerson {
                identity: who,
                name,
                suggested: n.past_self_given.last().map(|s| s.name.clone()),
                seen_in,
                introduced: introduced(&n)
                    .iter()
                    .map(|m| met_of(m, &contacts, &group_names))
                    .collect(),
                heard: n
                    .past_self_given
                    .iter()
                    .map(crate::names::past_name)
                    .collect(),
                untrust,
                old_devices: n.old_devices,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        let key = |s: &SeenPerson| crate::core::match_key(&s.name);
        key(a).cmp(&key(b)).then(a.identity.cmp(&b.identity))
    });
    out
}

/// [`SeenPerson`] as a row of `contacts`: no contact, not trusted, introduced
/// by nobody, and with no category, petname or picture of this person's.
fn seen_row(
    p: &SeenPerson,
    index: &crate::core::NameIndex,
    connected: &HashSet<[u8; 32]>,
    relayed: &HashSet<[u8; 32]>,
    near: &HashSet<[u8; 32]>,
) -> crate::api::Contact {
    crate::api::Contact {
        category: String::new(),
        connected: connected.contains(&p.identity),
        identity: crate::api::short_id(&p.identity),
        // nobody said otherwise: no contact record of theirs
        introductions: true,
        met: None,
        name: p.name.clone(),
        nearby: near.contains(&p.identity),
        own: false,
        picture: None,
        own_picture: None,
        their_picture: None,
        recovered: None,
        refused: false,
        relayed: relayed.contains(&p.identity),
        suggested: p.suggested.clone(),
        trusted: false,
        recovered_seen: None,
        recovered_new_guardians: None,
        recovered_delay: None,
        unreadable: None,
        public_name: None,
        same_name: crate::names::warning_for(index, &p.identity, &[&p.name]),
        untrusted: p.untrust.text.clone(),
        contested: p.untrust.contested,
        frozen: p.untrust.frozen,
        not_contact: Some(true),
        seen_in: (!p.seen_in.is_empty()).then(|| p.seen_in.clone()),
        introduced: (!p.introduced.is_empty()).then(|| p.introduced.clone()),
        heard: (!p.heard.is_empty()).then(|| p.heard.clone()),
        met_device_removed: None,
        suite: None,
        move_to: None,
        unreached: None,
        added_by: None,
        old_devices: p.old_devices.then_some(true),
    }
}

/// That this software cannot check a contact's identity, where it cannot
/// (D112); else what is said of the first of a contact's devices that sent
/// what this device cannot read, or could not read it (`unreadable.rs`),
/// if one did.
fn unreadable(d: &Daemon, c: &ContactRecord) -> Option<String> {
    let keys: Vec<[u8; 32]> = {
        let core = d.core();
        let o = core.others.get(&c.identity)?;
        let st = o.log.state();
        // A log this software cannot check (D112): said so, by name.
        if st.unknown_base.is_some() {
            return Some(cannot_check(&c.petname));
        }
        // Nor one whose devices named two bases at once (D152).
        if st.base_undecided {
            return Some(base_undecided(&c.petname));
        }
        st.keys.values().map(|k| k.key).collect()
    };
    let name = format!("One of {}'s devices", c.petname);
    keys.iter()
        .find_map(|k| d.unreadable.of(k, &name))
        .map(|u| u.says)
}

/// What is said of a contact whose identity log names a base this software
/// does not know (`evolution.md#a-base-a-device-does-not-know`).
pub(crate) fn cannot_check(name: &str) -> String {
    format!("This app can't check {name}'s identity: it uses a format this app doesn't read")
}

/// What this person is told of a contact whose devices named two bases at
/// once, which none has settled (D152): nothing of their identity is relied
/// on until one does.
pub(crate) fn base_undecided(name: &str) -> String {
    format!(
        "This app can't check {name}'s identity: their devices named two formats for it at \
         once, and none of them has settled which"
    )
}

/// What a contact's software says of someone recovered by guardians
/// (`identity.md#what-a-recovery-does`, D79), if their log shows a recovery
/// in effect: the text, the day this device first saw the policy it was
/// decided under, and whether it first saw that policy together with the
/// recovery, when there is no day to give and the person is to be checked
/// with another way (designer, ASK 8 = b).
pub(crate) struct Recovered {
    pub text: String,
    pub seen: Option<u64>,
    pub new_guardians: bool,
    /// The guardians' delay, in seconds, as the policy gives it.
    pub delay: u64,
}

fn recovered_note(d: &Daemon, who: &[u8; 32], name: &str) -> Option<Recovered> {
    let core = d.core();
    let log = &core.others.get(who)?.log;
    let st = log.state();
    let r = log
        .recoveries()
        .into_iter()
        .find(|r| st.in_effect.contains(&r.entry))?;
    let p = log.policy(&r.policy)?;
    let secs = p.delay;
    let delay = crate::guardians::delay_text(secs);
    let seen = first_seen(d, &r.policy);
    Some(match seen {
        Some(Seen {
            at,
            with_recovery: false,
        }) => Recovered {
            text: format!(
                "was recovered by guardians they had chosen by {} (UTC), after {delay}. If \
                 in doubt, check with them in person.",
                day_text(at)
            ),
            seen: Some(at),
            new_guardians: false,
            delay: secs,
        },
        _ => Recovered {
            text: format!(
                "was recovered by guardians, after {delay}. These guardians were new to this \
                 device when the recovery came. Check with {name} another way."
            ),
            seen: None,
            new_guardians: true,
            delay: secs,
        },
    })
}

/// When this device first saw a recovery policy of a contact's, and
/// whether a recovery under it came with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Seen {
    at: u64,
    #[serde(default)]
    with_recovery: bool,
}

/// What `seen-policies.json` holds, by policy in hex: a record, or, as
/// written before, the time alone.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Kept {
    Seen(Seen),
    At(u64),
}

fn seen_policies(d: &Daemon) -> std::collections::BTreeMap<String, Seen> {
    let path = d.paths.seen_policies();
    read_seen(&std::fs::read(path).unwrap_or_default())
}

fn read_seen(bytes: &[u8]) -> std::collections::BTreeMap<String, Seen> {
    let read: std::collections::BTreeMap<String, Kept> =
        serde_json::from_slice(bytes).unwrap_or_default();
    read.into_iter()
        .map(|(k, v)| {
            let seen = match v {
                Kept::Seen(s) => s,
                Kept::At(at) => Seen {
                    at,
                    with_recovery: false,
                },
            };
            (k, seen)
        })
        .collect()
}

/// When this device first saw each recovery policy of its contacts
/// (`seen-policies.json`): identity entries carry no time, so this is the
/// date a contact's software can give for one (`identity.md`).
fn first_seen(d: &Daemon, policy: &[u8; 32]) -> Option<Seen> {
    seen_policies(d).get(&hex::encode(policy)).copied()
}

/// Notes when this device first saw `who`'s current recovery policy, and
/// those their recoveries act under; and, for each, whether a recovery
/// under it was in their log already then.
pub(crate) fn note_policies(d: &Daemon, who: &[u8; 32]) {
    let path = d.paths.seen_policies();
    let mut m = seen_policies(d);
    let (policies, recovered): (Vec<[u8; 32]>, Vec<[u8; 32]>) = {
        let core = d.core();
        let Some(o) = core.others.get(who) else {
            return;
        };
        let under: Vec<[u8; 32]> = o.log.recoveries().into_iter().map(|r| r.policy).collect();
        let all = o
            .log
            .current_policy()
            .map(|p| p.entry)
            .into_iter()
            .chain(under.iter().copied())
            .collect();
        (all, under)
    };
    let mut changed = false;
    for p in policies {
        if let std::collections::btree_map::Entry::Vacant(v) = m.entry(hex::encode(p)) {
            v.insert(Seen {
                at: now_ms(),
                with_recovery: recovered.contains(&p),
            });
            changed = true;
        }
    }
    if changed {
        let bytes = serde_json::to_vec(&m).unwrap_or_default();
        let _ = crate::paths::write_private(&path, &bytes, 0o600);
    }
}

/// A day, as `2026-11-21`, in UTC.
fn day_text(ms: u64) -> String {
    let days = (ms / 86_400_000) as i64;
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}")
}

/// How two people met, as a window shows it.
pub(crate) fn met_of(
    m: &account::Met,
    contacts: &[ContactRecord],
    groups: &[(SpaceId, String)],
) -> crate::api::Met {
    let how = match m.how {
        account::MET_THEIR_INVITATION => "their invitation",
        account::MET_MY_INVITATION => "your invitation",
        account::MET_INTRODUCED => "introduced",
        // 4, their front door, is retired (D103)
        _ => "unknown",
    };
    let by = m.introducer.map(|i| {
        let c = contacts.iter().find(|c| c.identity == i);
        c.map_or_else(|| account::short_key(&i), |c| c.petname.clone())
    });
    let group = m.group.and_then(|g| {
        groups
            .iter()
            .find(|(id, _)| *id == g)
            .map(|(_, n)| n.clone())
    });
    crate::api::Met {
        by,
        group,
        how: how.into(),
        via: m.via.clone(),
    }
}

/// The contact `who` names: typed, by what this person calls them or the
/// id `contacts` gives them; as bytes, by that id or their identity whole,
/// and never by a name.
pub(crate) fn find(d: &Daemon, who: &str) -> anyhow::Result<ContactRecord> {
    find_ref(d, crate::api::reference(who))
}

/// [`find`], by a `ref` as it came.
pub(crate) fn find_ref(d: &Daemon, asked: Ref<'_>) -> anyhow::Result<ContactRecord> {
    let w = match asked {
        Ref::Typed(t) => t.to_lowercase(),
        Ref::Id(_) => String::new(),
    };
    let mut contacts = d.core().contacts();
    // a recovery's relationship is no contact (`guardians.rs`)
    contacts.retain(|c| c.recovery_of.is_none());
    let named = |c: &ContactRecord| match asked {
        Ref::Id(_) => asked.is_id(&c.identity),
        Ref::Typed(_) => c.petname.to_lowercase() == w || hex::encode(&c.identity[..8]) == w,
    };
    let mut found = contacts.into_iter().filter(named);
    let who = asked.to_string();
    let contact = found
        .next()
        .ok_or_else(|| anyhow::anyhow!("no contact called {who:?}"))?;
    // A name is what someone suggested, and it may be a name already here.
    // Two nodes for one identity, made at once on two devices, are one
    // contact.
    anyhow::ensure!(
        found.all(|c| c.identity == contact.identity),
        "more than one contact is called {who:?}: give their id instead"
    );
    Ok(contact)
}

/// The contact called `who`, unless this person has refused them.
/// A contact this person turns to, by what they call them: they are in use
/// from now on (`sync.md#neighbours`), and so looked for.
pub(crate) fn listed(d: &Daemon, who: &str) -> anyhow::Result<ContactRecord> {
    let contact = find(d, who)?;
    anyhow::ensure!(!contact.refused, "you have refused {who}");
    d.rendezvous.use_contact(&contact.identity);
    Ok(contact)
}

/// What this person calls a contact, or else what they call themselves.
pub(crate) fn called(c: &ContactRecord) -> String {
    match c.petname.is_empty() {
        true => c
            .suggested
            .clone()
            .unwrap_or_else(|| account::short_key(&c.identity)),
        false => c.petname.clone(),
    }
}

/// [`listed`], by a `ref` as it came.
pub(crate) fn listed_ref(d: &Daemon, who: Ref<'_>) -> anyhow::Result<ContactRecord> {
    let contact = find_ref(d, who)?;
    // An old oddity, kept to the byte (DEVIATIONS.md, Old oddities kept):
    // an id given as bytes is named as the way by name held it, NUL first.
    let held = match who {
        Ref::Id(id) => format!("{}{}", crate::api::EXACT, id.hex()),
        Ref::Typed(t) => t.to_owned(),
    };
    anyhow::ensure!(!contact.refused, "you have refused {held}");
    d.rendezvous.use_contact(&contact.identity);
    Ok(contact)
}

/// How long a write to a contact waits for the space of their relationship
/// to open here ([`conversation_soon`]).
const SPACE_COMING_WITHIN: Duration = Duration::from_secs(10);

/// How long of that nobody may be in session who could bring it. A device
/// that has just joined closes the session it was paired over and opens
/// another as a member, and any session may be replaced: for a moment there
/// is none, and whoever was bringing the space is about to be back. Long
/// enough for a first packet to be lost and sent again.
const BETWEEN_SESSIONS: Duration = Duration::from_secs(3);

/// Waits a while for the space of a relationship to open here, while one of
/// this person's own devices or the contact, either of whom may bring it, is
/// in session. A device just added to its person's account lists a contact
/// as soon as the account space has come, and the space of their
/// relationship comes a moment later in the same catch-up: what is written
/// to them in between waits for it, and is not refused (node round 1219g).
/// A space that does not come in [`SPACE_COMING_WITHIN`], or with nobody in
/// session to bring it for [`BETWEEN_SESSIONS`], is refused by the caller as
/// before.
pub(crate) async fn conversation_soon(d: &Daemon, space: &SpaceId, who: &[u8; 32]) {
    let open = || {
        let core = d.core();
        let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
        sp.and_then(relationship::conversation).is_some()
    };
    let bringing = || !d.own_sessions().is_empty() || !d.sessions_of(who).is_empty();
    let mut changed = d.changed.subscribe();
    let until = tokio::time::Instant::now() + SPACE_COMING_WITHIN;
    let mut apart_since = None;
    while !open() {
        let by = match bringing() {
            true => {
                apart_since = None;
                until
            }
            false => {
                let since = *apart_since.get_or_insert_with(tokio::time::Instant::now);
                until.min(since + BETWEEN_SESSIONS)
            }
        };
        match tokio::time::timeout_at(by, changed.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return,
            // one may have come back with nothing said of it
            Err(_) if by < until && bringing() => {}
            Err(_) => return,
        }
    }
}

/// Writes a message to a contact.
pub async fn say(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    text: &str,
    reply_to: Option<Ref<'_>>,
    attach: &[String],
) -> anyhow::Result<crate::api::SayReply> {
    let contact = listed_ref(d, who)?;
    conversation_soon(d, &contact.space, &contact.identity).await;
    let to = match reply_to {
        Some(id) => Some(message_in(d, &contact, id)?.id),
        None => None,
    };
    let attachments = encode_attachments(d, &contact.space, attach).await?;
    let space = contact.space;
    let conversation = {
        let core = d.core();
        core.spaces
            .get(&space)
            .and_then(|h| h.space.as_ref())
            .and_then(relationship::conversation)
    };
    let conversation = conversation.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let mut ops = vec![relationship::create_with(
        conversation,
        text,
        to,
        &attachments,
    )];
    ops.extend(relationship::shared_files(&attachments, Some(now_ms())));
    d.write_and_push(&space, ops)?;
    confirm(d, space, contact.identity);
    Ok(crate::api::SayReply {
        reachable: Some(reachable(d, &contact, text) && attachments.is_empty()),
    })
}

/// What kind of file a name says it is, by its ending.
pub(crate) fn media_type(name: &str) -> &'static str {
    let ending = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match ending.as_deref() {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("png") => "image/png",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("heic") => "image/heic",
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain",
        Some("mp4") => "video/mp4",
        Some("mov") => "video/quicktime",
        Some("mp3") => "audio/mpeg",
        Some("m4a") => "audio/mp4",
        Some("ogg" | "opus") => "audio/ogg",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

/// Encodes files to attach to a message, with the key of the space's current
/// epoch, so only those in the space can read them.
pub(crate) async fn encode_attachments(
    d: &Arc<Daemon>,
    space: &SpaceId,
    paths: &[String],
) -> anyhow::Result<Vec<relationship::Attachment>> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let open = |p: String| {
        let path = std::path::Path::new(&p);
        let file =
            std::fs::File::open(path).map_err(|e| anyhow::anyhow!("cannot read {p}: {e}"))?;
        anyhow::ensure!(file.metadata()?.is_file(), "{p} is not a file");
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        let name = name.ok_or_else(|| anyhow::anyhow!("{p} has no name"))?;
        Ok((name, file))
    };
    let paths = paths.to_vec();
    encode_opened(d, space, paths.into_iter().map(open)).await
}

/// Encodes files to attach, as [`encode_attachments`], each opened when its
/// turn comes and given with the name it is sent by.
pub(crate) async fn encode_opened(
    d: &Arc<Daemon>,
    space: &SpaceId,
    files: impl Iterator<Item = anyhow::Result<(String, std::fs::File)>> + Send + 'static,
) -> anyhow::Result<Vec<relationship::Attachment>> {
    let secret = {
        let core = d.core();
        let open = core.spaces.get(space).and_then(|h| h.space.as_ref());
        let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
        let epoch = open.current_epoch();
        let key = epoch.and_then(|e| open.keyring().get(&e));
        let key = key.ok_or_else(|| anyhow::anyhow!("that space has no key yet"))?;
        ConvergenceSecret::from_epoch_key(key.bytes())
    };
    let d = d.clone();
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for f in files {
            let (name, mut file) = f?;
            let mut w = BlobWriter::new(&secret, &*d.store);
            std::io::copy(&mut file, &mut w)?;
            let (blob, _) = w.finish()?;
            out.push(relationship::Attachment {
                media_type: media_type(&name).to_owned(),
                name,
                blob: blob.to_record(),
            });
        }
        Ok(out)
    })
    .await?
}

/// Writes a whole blob to `out`, and says how much.
pub(crate) fn write_out<S: cardinal_blob::ObjectStore, F: cardinal_blob::Fetch>(
    reader: &mut BlobReader<'_, S, F>,
    out: &mut std::fs::File,
) -> anyhow::Result<u64> {
    use std::io::Write;
    let size = reader.size();
    let mut at = 0u64;
    while at < size {
        let piece = match reader.read_range(at, 1 << 20) {
            Ok(p) if !p.is_empty() => p,
            Ok(_) => {
                anyhow::bail!("part of it could not be fetched; try again when they are online")
            }
            Err(e) => {
                tracing::debug!("reading an attachment: {e}");
                anyhow::bail!("part of it could not be fetched; try again when they are online")
            }
        };
        out.write_all(&piece)?;
        at += piece.len() as u64;
    }
    Ok(size)
}

/// Saves a file attached to a message at `to`, fetching from this person's
/// devices and the contact's whatever is not here. Nothing is left at `to`
/// unless all of it arrived.
pub async fn save_attachment(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    id: Ref<'_>,
    index: usize,
    to: &str,
) -> anyhow::Result<crate::api::SaveReply> {
    let contact = listed_ref(d, who)?;
    let m = message_in(d, &contact, id)?;
    let a = m.attachments.get(index);
    let a = a.ok_or_else(|| anyhow::anyhow!("that message has no such attachment"))?;
    let blob = BlobRef::from_record(&a.blob)
        .map_err(|_| anyhow::anyhow!("that attachment cannot be read"))?;
    let shown = to.to_owned();
    let to = std::path::PathBuf::from(to);
    let (d, them) = (d.clone(), contact.identity);
    let written = to.clone();
    let size = tokio::task::spawn_blocking(move || -> anyhow::Result<u64> {
        let fetch = crate::fetch::Fetcher::from_contact(&d, Priority::Interactive, them);
        let mut reader = BlobReader::new(&*d.store, &fetch, blob);
        write_new(&written, |out| write_out(&mut reader, out))
    })
    .await??;
    Ok(crate::api::SaveReply { path: shown, size })
}

/// Writes a new file at `to` with what `fill` writes. It is written beside,
/// as `to.part`, or with a number of its own where that is there already,
/// which a crash may have left; and gone again when this returns: nothing
/// that was there is touched, and nothing is followed.
pub(crate) fn write_new(
    to: &std::path::Path,
    fill: impl FnOnce(&mut std::fs::File) -> anyhow::Result<u64>,
) -> anyhow::Result<u64> {
    anyhow::ensure!(!to.exists(), "{} is there already", to.display());
    let beside = |end: &str| {
        let mut part = to.to_path_buf().into_os_string();
        part.push(end);
        let part = std::path::PathBuf::from(part);
        std::fs::File::create_new(&part).map(|out| (part, out))
    };
    let (part, mut out) = match beside(".part") {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let own: [u8; 4] = cardinal_crypto::random_bytes();
            beside(&format!(".{}.part", hex::encode(own)))?
        }
        r => r?,
    };
    let wrote = fill(&mut out).and_then(|size| {
        out.sync_all()?;
        // A link, unlike a rename, will not replace a file that came to
        // be there meanwhile.
        match std::fs::hard_link(&part, to) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                anyhow::bail!("{} is there already", to.display())
            }
            // No hard links here (Android's app storage): a rename, if
            // nothing is in the way.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
                ) =>
            {
                anyhow::ensure!(!to.exists(), "{} is there already", to.display());
                std::fs::rename(&part, to)?;
            }
            Err(e) => anyhow::bail!("cannot save it at {}: {e}", to.display()),
        }
        Ok(size)
    });
    let _ = std::fs::remove_file(&part);
    wrote
}

/// The id of a message a `ref` names: 16 bytes, given as bytes or typed
/// in hex.
pub(crate) fn message_id(id: Ref<'_>) -> Option<[u8; 16]> {
    let b = match id {
        Ref::Typed(t) => hex::decode(t).ok()?,
        Ref::Id(given) => given.bytes()?.into_owned(),
    };
    b.try_into().ok()
}

/// A message in the conversation with a contact, by the id `messages` gives.
fn message_in(
    d: &Daemon,
    contact: &ContactRecord,
    id: Ref<'_>,
) -> anyhow::Result<relationship::Message> {
    let id = message_id(id).ok_or_else(|| anyhow::anyhow!("that is not a message"))?;
    let core = d.core();
    let open = core
        .spaces
        .get(&contact.space)
        .and_then(|h| h.space.as_ref());
    let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let all = relationship::messages(open);
    let found = all.into_iter().find(|m| m.id == id);
    found.ok_or_else(|| anyhow::anyhow!("there is no such message"))
}

/// A message of this person's own in the conversation with `who`: only that
/// can be changed or taken back, which the space itself holds to as well.
fn own_message(
    d: &Daemon,
    who: Ref<'_>,
    id: Ref<'_>,
) -> anyhow::Result<(ContactRecord, relationship::Message)> {
    let contact = listed_ref(d, who)?;
    let m = message_in(d, &contact, id)?;
    anyhow::ensure!(
        Some(m.author) == d.core().identity.as_ref().map(|i| i.id()),
        "only what you wrote can be changed"
    );
    Ok((contact, m))
}

/// Changes what a message of this person's says.
pub fn edit_message(d: &Arc<Daemon>, who: Ref<'_>, id: Ref<'_>, text: &str) -> anyhow::Result<()> {
    let (contact, m) = own_message(d, who, id)?;
    anyhow::ensure!(!text.trim().is_empty(), "a message cannot be empty");
    let op = relationship::edit_message(m.id, text);
    d.write_and_push(&contact.space, vec![op])?;
    confirm(d, contact.space, contact.identity);
    Ok(())
}

/// Takes back a message of this person's. The other person may have read it
/// already, and the space's history keeps it.
pub fn delete_message(d: &Arc<Daemon>, who: Ref<'_>, id: Ref<'_>) -> anyhow::Result<()> {
    let (contact, m) = own_message(d, who, id)?;
    d.write_and_push(&contact.space, vec![SpaceOp::delete(m.id)])?;
    confirm(d, contact.space, contact.identity);
    Ok(())
}

/// The longest reaction: an emoji, or a few of them.
const MAX_REACTION: usize = 16;

/// Reacts to a message, replacing this person's reaction, or taking it away
/// with nothing.
pub fn react(d: &Arc<Daemon>, who: Ref<'_>, id: Ref<'_>, text: &str) -> anyhow::Result<()> {
    let contact = listed_ref(d, who)?;
    let m = message_in(d, &contact, id)?;
    let text = text.trim();
    anyhow::ensure!(
        text.chars().count() <= MAX_REACTION,
        "that is too long for a reaction"
    );
    let me = d.core().identity.as_ref().map(|i| i.id());
    // The one shown is the last of this person's (`reactions_of`); any
    // others, from devices apart, go when this one changes.
    let mine: Vec<&relationship::Reaction> = m
        .reactions
        .iter()
        .filter(|r| Some(r.author) == me)
        .collect();
    let mut ops: Vec<SpaceOp> = Vec::new();
    match (mine.last(), text.is_empty()) {
        (Some(_), true) => ops.extend(mine.iter().map(|r| SpaceOp::delete(r.id))),
        (Some(r), false) => {
            ops.extend(mine[..mine.len() - 1].iter().map(|r| SpaceOp::delete(r.id)));
            if r.text != text {
                ops.push(relationship::set_reaction(r.id, text));
            }
        }
        (None, true) => {}
        (None, false) => ops.push(relationship::create_reaction(m.id, text)),
    }
    if ops.is_empty() {
        return Ok(());
    }
    d.write_and_push(&contact.space, ops)?;
    confirm(d, contact.space, contact.identity);
    Ok(())
}

/// Reactions as a window shows them: each one once, with how many gave it
/// and whether this person did.
pub(crate) fn reactions_of(m: &relationship::Message, me: Option<[u8; 32]>) -> Vec<Reaction> {
    // One for each person, the last they gave, however many they wrote, and
    // no longer than this software lets anyone make one.
    let mut theirs: Vec<&relationship::Reaction> = Vec::new();
    for r in &m.reactions {
        match theirs.iter_mut().find(|x| x.author == r.author) {
            Some(x) => *x = r,
            None => theirs.push(r),
        }
    }
    let mut shown: Vec<(String, usize, bool)> = Vec::new();
    for r in theirs {
        let mine = Some(r.author) == me;
        let text: String = r.text.chars().take(MAX_REACTION).collect();
        match shown.iter_mut().find(|(t, ..)| *t == text) {
            Some((_, n, m)) => {
                *n += 1;
                *m |= mine;
            }
            None => shown.push((text, 1, mine)),
        }
    }
    shown
        .into_iter()
        .map(|(text, count, mine)| Reaction {
            text,
            count: count as u64,
            mine,
        })
        .collect()
}

/// A notice is not acknowledged, and a session that looks open may be gone, so
/// a message counts as with someone only once a reconcile with one of their
/// devices has gone through.
fn confirm(d: &Arc<Daemon>, space: SpaceId, member: [u8; 32]) {
    let d = d.clone();
    tokio::spawn(async move {
        // Just after two people meet, a session may still be settling.
        for _ in 0..CONFIRM_TRIES {
            for s in d.sessions_of(&member) {
                let mine = mailbox::written_here(&d, &space);
                if net::reconcile(&d, &s, space).await.is_ok() {
                    d.mailbox.mark_sent(&space, &member, &mine);
                    d.bump();
                    return;
                }
            }
            tokio::time::sleep(CONFIRM_AGAIN).await;
        }
    });
}

/// Whether something written now can get to a contact without the two
/// connecting: left at their host, or, if too long for that, fetched from
/// this person's.
fn reachable(d: &Daemon, contact: &ContactRecord, text: &str) -> bool {
    let core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let hosted = me.is_some_and(|me| !core.reach_of(&contact.space, &me).is_empty());
    let theirs = !core.reach_of(&contact.space, &contact.identity).is_empty();
    contact.connects() || (theirs && (hosted || text.len() <= LEFT_AT_A_HOST))
}

/// The state of a message of this person's: `read` once their marker has
/// passed it, `waiting` until a reconcile or a deposit says it got somewhere,
/// else `sent`. Only what this device wrote can be waiting here: another
/// device of this person's is keeping count of its own.
fn state_of(read: bool, waiting: bool) -> &'static str {
    if read {
        "read"
    } else if waiting {
        "waiting"
    } else {
        "sent"
    }
}

/// How many of a conversation's messages, oldest first, come before the
/// message `before` names: its id, as bytes or typed in hex, or typed, the
/// start of one shown here (`interface.md`, Pages). One taken back since keeps
/// its place, so a page asked for after it is still the one before it.
pub(crate) fn upto(
    sp: &Space,
    all: &[relationship::Message],
    before: Option<Ref<'_>>,
) -> anyhow::Result<usize> {
    let Some(b) = before else {
        return Ok(all.len());
    };
    // An old oddity, kept to the byte (DEVIATIONS.md, Old oddities kept):
    // text that is NUL and an id's hex once trimmed is taken as that id
    // given as bytes, as the way by name trimmed before it told them apart.
    let b = match b {
        Ref::Typed(t) => match t.trim().strip_prefix(crate::api::EXACT) {
            Some(h) => Ref::Id(crate::api::IdGiven::Hex(h)),
            None => b,
        },
        b => b,
    };
    let id: Option<NodeId> = match b {
        Ref::Id(given) => given.bytes().and_then(|v| <[u8; 16]>::try_from(&*v).ok()),
        Ref::Typed(t) => {
            let t = t.trim();
            let whole: Option<NodeId> = hex::decode(t).ok().and_then(|v| v.try_into().ok());
            whole.or_else(|| {
                let mut shown = all.iter().filter(|m| hex::encode(m.id).starts_with(t));
                match (shown.next(), shown.next()) {
                    (Some(m), None) if !t.is_empty() => Some(m.id),
                    _ => None,
                }
            })
        }
    };
    let place = id.and_then(|id| relationship::message_place(sp, &id));
    let place = place.ok_or_else(|| match b {
        Ref::Typed(t) => anyhow::anyhow!("there is no message {} here", t.trim()),
        Ref::Id(_) => anyhow::anyhow!("there is no message {b} here"),
    })?;
    Ok(relationship::before_place(sp, all, &place))
}

/// The parts of the conversation with `them` whose record names `space`,
/// as `messages` shows it: each relationship space it was moved from,
/// oldest first, with only the messages it held when this device took the
/// move or first saw it, then `space` with all of them
/// (`contact.md#moving-a-relationship`, D222). Each with its messages,
/// oldest first, and which of them `them` has read, and this person: a
/// read marker in a later part covers every message of an earlier one
/// shown (D224).
struct Part {
    space: SpaceId,
    messages: Vec<relationship::Message>,
    /// Which of them `them` has read.
    read: Vec<bool>,
    /// Which of them this person has read, on any of their devices.
    read_here: Vec<bool>,
    /// The space's suite, by its document's number.
    suite: Option<u64>,
    /// Of an old part, when this device took the move or first saw it.
    cut: Option<u64>,
}

impl Part {
    /// The part as a reply says it (D225).
    fn shown(&self) -> crate::api::ConversationPart {
        crate::api::ConversationPart {
            space: self.space,
            suite: self.suite,
            first: self.messages.first().map(|m| m.id),
            cut: self.cut,
        }
    }
}

fn conversation_parts(
    core: &mut Core,
    space: &SpaceId,
    them: &[u8; 32],
) -> anyhow::Result<Vec<Part>> {
    // a move another of this person's devices took is noted here as it is
    // first seen: what was held then is what is shown
    core.note_moves_seen(space, them);
    let me = core.me();
    let mut parts = Vec::new();
    for (old, held, at) in core.moved_from_at(space) {
        let Some(sp) = core.spaces.get(&old).and_then(|h| h.space.as_ref()) else {
            continue;
        };
        let all: Vec<relationship::Message> = relationship::messages(sp)
            .into_iter()
            .filter(|m| sp.shown_at(&m.entry).is_some_and(|at| at < held))
            .collect();
        let read = relationship::read_by(sp, them, &all);
        parts.push(Part {
            read_here: core.read_here(&old, &all),
            suite: core.space_suite_number_of(&old),
            space: old,
            messages: all,
            read,
            cut: at,
        });
    }
    let open = core.spaces.get(space).and_then(|h| h.space.as_ref());
    let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let all = relationship::messages(open);
    let read = relationship::read_by(open, them, &all);
    parts.push(Part {
        read_here: core.read_here(space, &all),
        suite: core.space_suite_number_of(space),
        space: *space,
        messages: all,
        read,
        cut: None,
    });
    // a marker in a later part covers every message shown of the earlier
    // ones, field 1 or none (D224). This person's own read the journal
    // says, a position for each part (D237); a marker of theirs stands in
    // only for a part the journal holds no position for (D238), and covers
    // the earlier parts as it does for the other member.
    let marked = |sp: &SpaceId, who: Option<[u8; 32]>| {
        let sp = core.spaces.get(sp).and_then(|h| h.space.as_ref());
        who.zip(sp)
            .is_some_and(|(w, sp)| relationship::has_read_marker(sp, &w))
    };
    let mut theirs_later = false;
    let mut mine_later = false;
    for p in parts.iter_mut().rev() {
        if theirs_later {
            p.read.iter_mut().for_each(|r| *r = true);
        }
        let seeded = !core.has_read_position(&p.space);
        if mine_later && seeded {
            p.read_here.iter_mut().for_each(|r| *r = true);
        }
        theirs_later |= marked(&p.space, Some(*them));
        mine_later |= marked(&p.space, me) && seeded;
    }
    Ok(parts)
}

/// How many of the conversation's messages, across its parts, come before
/// the one `place_in` finds in some part: the last part, the space the
/// record names, is asked first, and its refusal is the answer where no
/// part has it. All of them with nothing asked.
fn upto_in_parts(
    parts: &[Part],
    asked: bool,
    mut place_in: impl FnMut(&SpaceId, &[relationship::Message]) -> anyhow::Result<usize>,
) -> anyhow::Result<usize> {
    let total: usize = parts.iter().map(|p| p.messages.len()).sum();
    if !asked {
        return Ok(total);
    }
    let mut offsets = Vec::with_capacity(parts.len());
    let mut at = 0;
    for p in parts {
        offsets.push(at);
        at += p.messages.len();
    }
    let last = parts.len() - 1;
    let refused = match place_in(&parts[last].space, &parts[last].messages) {
        Ok(n) => return Ok(offsets[last] + n),
        Err(e) => e,
    };
    for (i, p) in parts[..last].iter().enumerate() {
        if let Ok(n) = place_in(&p.space, &p.messages) {
            return Ok(offsets[i] + n);
        }
    }
    Err(refused)
}

/// The conversation with a contact, oldest first: those before `before`,
/// if it names one. All of them: the request's page is cut from it. A
/// relationship that was moved shows the old conversation first, as it was
/// held when the move was taken (`contact.md#moving-a-relationship`), and
/// says its parts (D225). What keys since removed wrote is shown marked,
/// in place (D212, D230).
pub fn messages(
    d: &Daemon,
    who: Ref<'_>,
    before: Option<Ref<'_>>,
) -> anyhow::Result<MessagesReply> {
    let contact = listed_ref(d, who)?;
    let (space, them) = (contact.space, contact.identity);
    let here = mailbox::written_here(d, &space);
    let unsent = d.mailbox.not_sent(&space, &them, here);
    let mut core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let parts = conversation_parts(&mut core, &space, &them)?;
    let shown_parts: Vec<crate::api::ConversationPart> = parts.iter().map(Part::shown).collect();
    let open = core.spaces.get(&space).and_then(|h| h.space.as_ref());
    let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let aside = crate::review::set_aside(open);
    let named_aside = crate::review::aside_named(&aside, before);
    let upto = upto_in_parts(
        &parts,
        before.is_some() && named_aside.is_none(),
        |id, all| {
            let sp = core.spaces.get(id).and_then(|h| h.space.as_ref());
            let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
            upto(sp, all, before)
        },
    )?;
    let from = parts[..parts.len() - 1]
        .iter()
        .map(|p| p.messages.len())
        .sum();
    let within: Vec<SpaceId> = parts
        .iter()
        .flat_map(|p| std::iter::repeat_n(p.space, p.messages.len()))
        .collect();
    let (all, read): (Vec<relationship::Message>, Vec<bool>) = parts
        .into_iter()
        .flat_map(|p| p.messages.into_iter().zip(p.read))
        .unzip();
    let order = crate::review::in_place(open, &all, from, &aside);
    let cut = crate::review::shown_before(&order, named_aside, upto);
    let mut counted: Vec<Option<Message>> = all
        .into_iter()
        .zip(read)
        .zip(&within)
        .map(|((m, read), space)| {
            let mine = Some(m.author) == me;
            let state = mine.then(|| state_of(read, unsent.contains(&m.entry)).into());
            Some(Message {
                id: m.id,
                mine,
                state,
                copy: crate::sent_copies::shown(&core, space, &m),
                reply_to: m.reply_to,
                attachments: attachments_of(&m),
                edited: m.edited,
                reactions: reactions_of(&m, me),
                text: m.text,
                time: m.time,
                from: None,
                picture: None,
                read_by: None,
                carried: None,
                unconfirmed: None,
                not_theirs: None,
                author: None,
                taken_down: None,
            })
        })
        .collect();
    let mut set_aside: Vec<Option<Message>> = aside
        .into_iter()
        .map(|(m, not_theirs)| {
            let mut shown = Message {
                id: m.id,
                mine: Some(m.author) == me,
                state: None,
                reply_to: m.reply_to,
                attachments: attachments_of(&m),
                edited: false,
                reactions: Vec::new(),
                text: m.text,
                time: m.time,
                from: None,
                picture: None,
                read_by: None,
                carried: None,
                unconfirmed: None,
                not_theirs: None,
                author: None,
                taken_down: None,
                copy: None,
            };
            crate::review::marked(&mut shown, not_theirs);
            Some(shown)
        })
        .collect();
    let messages = order[..cut]
        .iter()
        .filter_map(|s| match *s {
            crate::review::Shown::Counts(i) => counted[i].take(),
            crate::review::Shown::Aside(j) => set_aside[j].take(),
        })
        .collect();
    Ok(MessagesReply {
        messages,
        group: None,
        name: None,
        // the page says
        more: false,
        next: None,
        parts: Some(shown_parts),
    })
}

/// The files that came with a message, as a conversation shows them.
pub(crate) fn attachments_of(m: &relationship::Message) -> Vec<Attachment> {
    m.attachments
        .iter()
        .map(|a| Attachment {
            name: a.name.clone(),
            r#type: a.media_type.clone(),
            size: BlobRef::from_record(&a.blob).map(|b| b.size).ok(),
        })
        .collect()
}

/// Whether one of a contact's devices is nearby: a direct session with it
/// runs on the local network now (D74). Never from a tag alone.
pub(crate) fn nearby(d: &Daemon, who: &[u8; 32]) -> bool {
    d.sessions_of(who).iter().any(|s| {
        !s.is_relayed()
            && s.remote_addr()
                .is_some_and(|a| crate::networks::on_local_link(a.ip()))
    })
}

/// What this person's reach node says in a relationship.
fn reach_summary(core: &Core, space: &SpaceId) -> crate::api::ContactReach {
    let t = core.telling(space);
    let names = core.device_names();
    let hosts = core.mailboxes();
    let named: Vec<String> = core
        .me()
        .map(|me| core.reach_of(space, &me))
        .unwrap_or_default()
        .iter()
        .map(|r| {
            let device = hosts.iter().find(|(g, _)| *g.link_key.x25519() == r.host);
            match device {
                Some((_, key)) => names
                    .get(key)
                    .cloned()
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| account::short_key(key)),
                None => hex::encode(&r.host[..4]),
            }
        })
        .collect();
    crate::api::ContactReach {
        shared: t.shared,
        waiting: t.waiting,
        said_no: t.said_no,
        named,
    }
}

/// Everyone this person talks to, the most recent first: what they last said
/// and how many messages from them are not yet read here.
pub fn conversations(d: &Daemon) -> crate::api::ConversationsReply {
    let connected = d.connected_people();
    let relayed = d.relayed_people();
    let near: HashSet<[u8; 32]> = connected.iter().copied().filter(|w| nearby(d, w)).collect();
    let mut core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let contacts = core.contacts();
    let mut said_all: HashMap<[u8; 32], (Vec<relationship::Message>, Vec<bool>)> = HashMap::new();
    for c in contacts
        .iter()
        .filter(|c| !c.refused && c.recovery_of.is_none())
    {
        said_all.insert(c.identity, said_in_parts(&mut core, c));
    }
    let mut found: Vec<(Option<u64>, crate::api::Conversation)> = contacts
        .iter()
        .filter(|c| !c.refused && c.recovery_of.is_none())
        .map(|c| {
            let (said, read) = said_all.remove(&c.identity).unwrap_or_default();
            let both = said.iter().zip(read);
            let unread = both.filter(|(m, read)| Some(m.author) != me && !read);
            let last = said.last();
            // The author's own clock: it may not pin them to the top.
            let when = last.and_then(|m| m.time).map(|t| t.min(now_ms()));
            let since = core.contact_since(c);
            let when = when.max(since);
            let untrust = crate::names::untrust(&core, &c.identity, &c.petname);
            let conversation = crate::api::Conversation {
                id: crate::api::short_id(&c.identity),
                trusted: c.regard.trusted,
                introductions: c.regard.introductions,
                connected: connected.contains(&c.identity),
                relayed: relayed.contains(&c.identity),
                nearby: near.contains(&c.identity),
                reach: reach_summary(&core, &c.space),
                unread: unread.count() as u64,
                last: last.map(|m| crate::api::Last {
                    from: None,
                    author: None,
                    mine: Some(m.author) == me,
                    text: m.text.clone(),
                    time: m.time,
                }),
                name: c.petname.clone(),
                own: c.own,
                suggested: c.suggested.clone(),
                picture: crate::names::picture(d, c),
                untrusted: untrust.text,
                contested: untrust.contested,
                frozen: untrust.frozen,
                since,
            };
            (when, conversation)
        })
        .collect();
    found.sort_by_key(|(when, _)| std::cmp::Reverse(*when));
    crate::api::ConversationsReply {
        conversations: found.into_iter().map(|(_, c)| c).collect(),
        // the page says
        more: false,
        next: None,
    }
}

/// Every message shown of the conversation with `c`, across the spaces it
/// was moved from (D222), oldest first, and which of them this person has
/// read: a read marker in a later part covers every message of an earlier
/// one (D224). None where its space is not open.
fn said_in_parts(core: &mut Core, c: &ContactRecord) -> (Vec<relationship::Message>, Vec<bool>) {
    let parts = conversation_parts(core, &c.space, &c.identity).unwrap_or_default();
    parts
        .into_iter()
        .flat_map(|p| p.messages.into_iter().zip(p.read_here))
        .unzip()
}

/// Marks a conversation read up to its last message from the contact: the
/// person's read position in their journal moves, and, while read markers
/// are on, a read marker their devices see too, as a courtesy
/// (`profiles.md#read-positions`, D237).
pub fn mark_read(d: &Arc<Daemon>, who: Ref<'_>) -> anyhow::Result<crate::api::MarkReadReply> {
    let contact = listed_ref(d, who)?;
    mark_contact_read(d, &contact)
}

/// [`mark_read`] of a contact found: in a relationship that moved, every
/// part (D224, D237).
fn mark_contact_read(
    d: &Arc<Daemon>,
    contact: &ContactRecord,
) -> anyhow::Result<crate::api::MarkReadReply> {
    let old = unread_before_the_move(d, contact);
    let mut reply = mark_read_in(d, &contact.space, &contact.petname)?;
    if old.is_empty() {
        return Ok(reply);
    }
    // messages of a space the relationship moved from, unread: the
    // journal's position for each, everything shown of it read (D237);
    // nothing is written in an old space (D224)
    for (space, _) in &old {
        reply.kept |= keep_position(d, space, None);
    }
    if crate::settings::read_markers_on(&d.core()) {
        // a marker in the new space covers every message of the old shown;
        // where none was written above, one naming no message, since the
        // new space holds none from them yet
        if !reply.marked {
            let op = {
                let core = d.core();
                let me = core.me();
                let open = core
                    .spaces
                    .get(&contact.space)
                    .and_then(|h| h.space.as_ref());
                open.filter(|sp| me.is_some_and(|me| !relationship::has_read_marker(sp, &me)))
                    .and_then(relationship::conversation)
                    .map(relationship::create_read_marker_none)
            };
            if let Some(op) = op {
                d.write_and_push(&contact.space, vec![op])?;
                reply.marked = true;
            }
        }
    }
    Ok(reply)
}

/// Keeps `position` as the person's read position in `space`, in their
/// journal, and pushes what was written: whether it was. Not where the
/// journal is not here yet, as on a device just paired before it came.
pub(crate) fn keep_position(
    d: &Arc<Daemon>,
    space: &SpaceId,
    position: cardinal_space::journal::Position,
) -> bool {
    let written = d
        .core()
        .write_journal(|st| cardinal_space::journal::position_ops(st, space, position));
    match written {
        Ok(written) => {
            let wrote = !written.is_empty();
            for (space, bytes) in written {
                d.push(&space, vec![bytes]);
            }
            d.bump();
            wrote
        }
        Err(e) => {
            tracing::info!("the read position is not kept: {e:#}");
            false
        }
    }
}

/// The read positions that mark everything others said in a space's
/// conversation read: each message from anyone else that no later one of
/// theirs comes after, the last first. In a relationship that is the last
/// message from the other side; in a group, two members' messages said at
/// once come after neither, and each needs a position, since a message is
/// read only if a position comes after it (`profiles.md#read-positions`).
pub(crate) fn read_upto(
    open: &cardinal_space::Space,
    all: &[relationship::Message],
    me: &[u8; 32],
) -> Vec<NodeId> {
    let theirs = || all.iter().rev().filter(|m| m.author != *me);
    let entries: Vec<_> = theirs().map(|m| m.entry).collect();
    let latest: HashSet<_> = open.dag().latest_of(&entries).into_iter().collect();
    theirs()
        .filter(|m| latest.contains(&m.entry))
        .map(|m| m.id)
        .collect()
}

/// [`keep_position`] for several positions at once
/// ([`cardinal_space::journal::positions_ops`]).
pub(crate) fn keep_positions(d: &Arc<Daemon>, space: &SpaceId, positions: &[NodeId]) -> bool {
    let written = d
        .core()
        .write_journal(|st| cardinal_space::journal::positions_ops(st, space, positions));
    match written {
        Ok(written) => {
            let wrote = !written.is_empty();
            for (space, bytes) in written {
                d.push(&space, vec![bytes]);
            }
            d.bump();
            wrote
        }
        Err(e) => {
            tracing::info!("the read position is not kept: {e:#}");
            false
        }
    }
}

/// Each space the relationship with `c` was moved from that holds a
/// message from them shown and unread here, with the last of theirs
/// shown there (D224).
fn unread_before_the_move(d: &Daemon, c: &ContactRecord) -> Vec<(SpaceId, NodeId)> {
    let mut core = d.core();
    let parts = conversation_parts(&mut core, &c.space, &c.identity).unwrap_or_default();
    let old = parts.len().saturating_sub(1);
    parts
        .into_iter()
        .take(old)
        .filter_map(|p| {
            let theirs = |m: &relationship::Message| m.author == c.identity;
            let unread = p
                .messages
                .iter()
                .zip(&p.read_here)
                .any(|(m, read)| theirs(m) && !read);
            let last = p.messages.iter().rfind(|m| theirs(m))?;
            unread.then_some((p.space, last.id))
        })
        .collect()
}

/// Marks a space's conversation read up to its last message from anyone
/// else: the person's read position in their journal moves, which only
/// their own devices see, markers on or off (D237); while read markers are
/// on, their read marker there moves to it as well, a courtesy every
/// member sees, and where it lags the position, as after markers were
/// turned on again, it is brought up to it. Answers `kept` (the position
/// moved) and `marked` (a marker moved).
pub(crate) fn mark_read_in(
    d: &Arc<Daemon>,
    space: &SpaceId,
    _name: &str,
) -> anyhow::Result<crate::api::MarkReadReply> {
    let me = identity(d)?;
    let markers = crate::settings::read_markers_on(&d.core());
    let (position, marker) = {
        let core = d.core();
        let open = core.spaces.get(space).and_then(|h| h.space.as_ref());
        let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
        let all = relationship::messages(open);
        let read = core.read_here(space, &all);
        let new = all
            .iter()
            .zip(&read)
            .any(|(m, read)| m.author != me && !read);
        let theirs = all.iter().rposition(|m| m.author != me);
        let position = new.then(|| read_upto(open, &all, &me));
        // the courtesy, at the position: where it moves, or where the
        // marker does not reach it
        let behind = theirs
            .is_some_and(|at| !relationship::read_by(open, &me, std::slice::from_ref(&all[at]))[0]);
        let marker = match theirs {
            Some(at) if markers && (new || behind) => {
                let last = all[at].id;
                match relationship::read_marker(open, &me) {
                    Some(marker) => Some(relationship::set_read_marker(marker, last)),
                    None => relationship::conversation(open)
                        .map(|c| relationship::create_read_marker(c, last)),
                }
            }
            _ => None,
        };
        (position, marker)
    };
    let kept = match position {
        Some(upto) => keep_positions(d, space, &upto),
        None => false,
    };
    let marked = marker.is_some();
    if let Some(op) = marker {
        d.write_and_push(space, vec![op])?;
    }
    if !markers {
        return Ok(crate::api::MarkReadReply {
            kept,
            marked: false,
            why: Some("read markers are off: others do not see what you have read".into()),
        });
    }
    Ok(cardinal_interface::new!(crate::api::MarkReadReply {
        kept,
        marked
    }))
}

/// A length of time in words, to the largest unit that matters.
pub(crate) fn span(t: Duration) -> String {
    let s = t.as_secs();
    match s {
        0..=59 => format!("{s} s"),
        60..=3599 => format!("{} min", s / 60),
        3600..=86_399 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        _ => format!("{} days", s / 86_400),
    }
}

/// What a reach node entry's endpoint is good for here: `None` if it is
/// tried, or else why not.
fn not_tried(e: &cardinal_space::grant::Endpoint) -> Option<&'static str> {
    match e.usable() {
        true => None,
        false => Some("an address this version cannot use"),
    }
}

/// Whether an address works only on the network it belongs to.
fn local_only(a: &SocketAddr) -> bool {
    match a.ip() {
        std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        std::net::IpAddr::V6(ip) => {
            ip.is_loopback()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// What a reach node names, as this device sees it: each host, whose
/// device it is where it is theirs, and each address and whether it was
/// tried.
fn reach_seen(
    d: &Daemon,
    reach: &[relationship::Reach],
    theirs: &[([u8; 32], [u8; 32])],
) -> Vec<crate::api::ReachSeen> {
    let me = *d.keys.link.public_key().x25519();
    reach
        .iter()
        .map(|r| {
            let device = theirs
                .iter()
                .find(|(x, _)| *x == r.host)
                .map(|(_, k)| crate::api::short_id(k));
            let endpoints = r
                .endpoints
                .iter()
                .map(|e| {
                    let why = not_tried(e);
                    let local = d.names.known(e).iter().any(local_only);
                    crate::api::EndpointSeen {
                        endpoint: e.to_string(),
                        tried: why.is_none(),
                        why_not: why.map(Into::into),
                        local,
                    }
                })
                .collect();
            crate::api::ReachSeen {
                host: crate::api::short_id(&r.host),
                device,
                this_device: r.host == me,
                session: d.session_kind(&r.host).is_some(),
                endpoints,
            }
        })
        .collect()
}

fn step(s: &crate::rendezvous::Step) -> crate::api::Step {
    crate::api::Step {
        at: s.at,
        ok: s.ok,
        text: s.text.clone(),
    }
}

/// Everything this device knows of reaching one contact, as
/// `contact-status` gives it: their devices and the sessions with them,
/// what their reach node says and what became of each address, how they
/// were last looked for, and what this person's own reach node tells them.
/// With `look`, looks for them first; with `at`, tries them there first.
/// `held` is `who` as an error names it.
pub async fn reaching(
    d: &Arc<Daemon>,
    who: Ref<'_>,
    held: &str,
    look: bool,
    at: Option<SocketAddr>,
) -> anyhow::Result<crate::api::ContactStatusReply> {
    let c = find_ref(d, who)?;
    if let Some(addr) = at {
        // the ref as it was held by name: an id given as bytes, NUL first
        anyhow::ensure!(
            c.connects(),
            "you do not trust {held}, so your devices do not connect to theirs"
        );
        crate::rendezvous::try_at(d, c.identity, addr).await;
    } else if look && c.connects() {
        crate::rendezvous::reach_now(d, c.identity, c.space).await;
    }
    let (theirs, reach, mine, name_of, nearby) = {
        let core = d.core();
        let theirs: Vec<([u8; 32], [u8; 32])> = core
            .others
            .get(&c.identity)
            .map(|o| {
                let st = o.log.state();
                st.keys
                    .values()
                    .filter_map(|k| Some((*k.link_key.as_ref()?.x25519(), k.key)))
                    .collect()
            })
            .unwrap_or_default();
        let reach = core.reach_of(&c.space, &c.identity);
        let mine = core
            .me()
            .map(|me| core.reach_of(&c.space, &me))
            .unwrap_or_default();
        // Whether each gave the other a presence secret here (D74).
        let sp = core.spaces.get(&c.space).and_then(|h| h.space.as_ref());
        let gives = |who: &[u8; 32]| {
            sp.is_some_and(|sp| !relationship::presence_of(sp.state(), who).is_empty())
        };
        let nearby = crate::api::Nearby {
            they_give_secret: gives(&c.identity),
            you_give_secret: core.me().is_some_and(|me| gives(&me)),
        };
        (theirs, reach, mine, core.device_names(), nearby)
    };
    let label = |x: &[u8; 32]| -> String {
        if let Some(k) = d.core().is_own_device(x) {
            return format!(
                "your {}",
                name_of
                    .get(&k)
                    .cloned()
                    .unwrap_or_else(|| account::short_key(&k))
            );
        }
        if reach.iter().any(|r| r.host == *x) {
            return "their host".into();
        }
        short(x)
    };
    let standing: HashSet<[u8; 32]> = crate::rendezvous::standing(d)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    let their_device = d.unreadable_name(&PeerKind::Contact(c.identity, [0; 32]));
    let devices = theirs
        .iter()
        .map(|(x, k)| {
            let unreadable = d.unreadable.of(k, &their_device);
            let off = crate::api::SessionDevice {
                addr: None,
                bytes_received: None,
                bytes_sent: None,
                carrier: None,
                heard_ms_ago: None,
                kept_in_touch: standing.contains(k),
                key: crate::api::short_id(k),
                online: false,
                open_for_s: None,
                opened_by: None,
                packets_dropped: None,
                packets_lost: None,
                route: None,
                rtt_ms: None,
                they_see_you_at: None,
                through: None,
                unreadable,
                kept_alive_s: None,
                path: d.known.shown(k),
                neighbour: d.neighbours.is(k),
            };
            let Some((s, open_for)) = d.session_since(x) else {
                return off;
            };
            let st = s.stats();
            let relayed = s.is_relayed();
            crate::api::SessionDevice {
                online: true,
                route: Some(if relayed { "relay" } else { "direct" }.into()),
                carrier: d.session_carrier(x).map(Into::into),
                addr: (!relayed)
                    .then(|| s.remote_addr())
                    .flatten()
                    .map(|a| a.to_string()),
                through: d.relayed_through(x).map(|h| label(&h)),
                opened_by: Some(
                    if s.role() == cardinal_link::Role::Initiator {
                        "you"
                    } else {
                        "them"
                    }
                    .into(),
                ),
                open_for_s: Some(open_for.as_secs()),
                heard_ms_ago: Some(crate::control::clock::since(s.last_heard()).as_millis() as u64),
                rtt_ms: st.srtt.map(|t| t.as_millis() as u64),
                bytes_sent: Some(st.bytes_sent),
                bytes_received: Some(st.bytes_received),
                packets_lost: Some(st.packets_lost),
                packets_dropped: Some(st.packets_dropped),
                they_see_you_at: s.observed_addr().map(|a| a.to_string()),
                kept_alive_s: s.keepalive().map(|t| t.as_secs()),
                ..off
            }
        })
        .collect();
    let (looked, looking) = d.rendezvous.looked(&c.identity);
    let trail = d.rendezvous.trail(&c.identity);
    let in_use = d.rendezvous.in_use_left(&c.identity);
    let looked_for = if !c.connects() {
        "never: you do not trust them, so your devices reach them only through hosts"
    } else if in_use.is_some() {
        "while in use, every 30 s, until each of their devices is connected"
    } else {
        "now and then at the last address that worked, and every 30 s once you message or call them"
    };
    Ok(crate::api::ContactStatusReply {
        identity: crate::api::short_id(&c.identity),
        trusted: c.regard.trusted,
        introductions: c.regard.introductions,
        refused: c.refused,
        direct_sessions: c.connects(),
        devices,
        their_reach: reach_seen(d, &reach, &theirs),
        nearby,
        your_reach: reach_seen(d, &mine, &[]),
        in_use_for_s: in_use.map(|t| t.as_secs()),
        looked_for: looked_for.into(),
        look_every_s: crate::rendezvous::Rendezvous::look_every().as_secs(),
        looked_s_ago: looked.map(|t| t.as_secs()),
        looking,
        looks_without_session: trail.looks,
        looking_since: trail.looking_since,
        last_look: trail.look.iter().map(step).collect(),
        sessions: trail.events.iter().map(step).collect(),
        nearby_tries: trail.nearby.iter().map(step).collect(),
        router: crate::portmap::router(d),
        // who they are, as everywhere, but not their picture: this reply
        // is about reaching them and has no field for it
        name: c.petname.clone(),
        own: c.own,
        suggested: c.suggested.clone(),
        // the page says
        more: false,
        next: None,
    })
}

#[cfg(any(test, debug_assertions, feature = "by-name"))]
fn reach_json(
    d: &Daemon,
    reach: &[relationship::Reach],
    theirs: &[([u8; 32], [u8; 32])],
) -> Vec<Json> {
    let me = *d.keys.link.public_key().x25519();
    reach
        .iter()
        .map(|r| {
            let device = theirs
                .iter()
                .find(|(x, _)| *x == r.host)
                .map(|(_, k)| hex::encode(&k[..8]));
            let endpoints: Vec<Json> = r
                .endpoints
                .iter()
                .map(|e| {
                    let why = not_tried(e);
                    let local = d.names.known(e).iter().any(local_only);
                    json!({
                        "endpoint": e.to_string(),
                        "tried": why.is_none(),
                        "why_not": why,
                        "local": local,
                    })
                })
                .collect();
            json!({
                "host": hex::encode(&r.host[..8]),
                "device": device,
                "this_device": r.host == me,
                "session": d.session_kind(&r.host).is_some(),
                "endpoints": endpoints,
            })
        })
        .collect()
}

#[cfg(any(test, debug_assertions, feature = "by-name"))]
fn step_json(s: &crate::rendezvous::Step) -> Json {
    json!({"at": s.at, "ok": s.ok, "text": s.text})
}

/// Everything this device knows of reaching one contact: their devices and
/// the sessions with them, what their reach node says and what became of
/// each address, how they were last looked for, and what this person's own
/// reach node tells them. With `look`, looks for them first. As main had
/// it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub async fn status(
    d: &Arc<Daemon>,
    who: &str,
    look: bool,
    at: Option<SocketAddr>,
) -> anyhow::Result<Json> {
    let c = find(d, who)?;
    if let Some(addr) = at {
        anyhow::ensure!(
            c.connects(),
            "you do not trust {who}, so your devices do not connect to theirs"
        );
        crate::rendezvous::try_at(d, c.identity, addr).await;
    } else if look && c.connects() {
        crate::rendezvous::reach_now(d, c.identity, c.space).await;
    }
    let (theirs, reach, mine, name_of, nearby) = {
        let core = d.core();
        let theirs: Vec<([u8; 32], [u8; 32])> = core
            .others
            .get(&c.identity)
            .map(|o| {
                let st = o.log.state();
                st.keys
                    .values()
                    .filter_map(|k| Some((*k.link_key.as_ref()?.x25519(), k.key)))
                    .collect()
            })
            .unwrap_or_default();
        let reach = core.reach_of(&c.space, &c.identity);
        let mine = core
            .me()
            .map(|me| core.reach_of(&c.space, &me))
            .unwrap_or_default();
        // Whether each gave the other a presence secret here (D74).
        let sp = core.spaces.get(&c.space).and_then(|h| h.space.as_ref());
        let gives = |who: &[u8; 32]| {
            sp.is_some_and(|sp| !relationship::presence_of(sp.state(), who).is_empty())
        };
        let nearby = json!({
            "they_give_secret": gives(&c.identity),
            "you_give_secret": core.me().is_some_and(|me| gives(&me)),
        });
        (theirs, reach, mine, core.device_names(), nearby)
    };
    let label = |x: &[u8; 32]| -> String {
        if let Some(k) = d.core().is_own_device(x) {
            return format!(
                "your {}",
                name_of
                    .get(&k)
                    .cloned()
                    .unwrap_or_else(|| account::short_key(&k))
            );
        }
        if reach.iter().any(|r| r.host == *x) {
            return "their host".into();
        }
        short(x)
    };
    let standing: HashSet<[u8; 32]> = crate::rendezvous::standing(d)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    let their_device = d.unreadable_name(&PeerKind::Contact(c.identity, [0; 32]));
    let devices: Vec<Json> = theirs
        .iter()
        .map(|(x, k)| {
            let unreadable = d.unreadable.json(k, &their_device);
            let Some((s, open_for)) = d.session_since(x) else {
                return json!({
                    "key": hex::encode(&k[..8]),
                    "online": false,
                    "kept_in_touch": standing.contains(k),
                    "neighbour": d.neighbours.is(k),
                    "path": d.known.json(k),
                    "unreadable": unreadable,
                });
            };
            let st = s.stats();
            let relayed = s.is_relayed();
            json!({
                "key": hex::encode(&k[..8]),
                "online": true,
                "kept_in_touch": standing.contains(k),
                "route": if relayed { "relay" } else { "direct" },
                "carrier": d.session_carrier(x),
                "addr": (!relayed).then(|| s.remote_addr()).flatten().map(|a| a.to_string()),
                "through": d.relayed_through(x).map(|h| label(&h)),
                "opened_by": if s.role() == cardinal_link::Role::Initiator { "you" } else { "them" },
                "open_for_s": open_for.as_secs(),
                "heard_ms_ago": crate::control::clock::since(s.last_heard()).as_millis() as u64,
                "rtt_ms": st.srtt.map(|t| t.as_millis() as u64),
                "bytes_sent": st.bytes_sent,
                "bytes_received": st.bytes_received,
                "packets_lost": st.packets_lost,
                "packets_dropped": st.packets_dropped,
                "they_see_you_at": s.observed_addr().map(|a| a.to_string()),
                "kept_alive_s": s.keepalive().map(|t| t.as_secs()),
                "neighbour": d.neighbours.is(k),
                "path": d.known.json(k),
                "unreadable": unreadable,
            })
        })
        .collect();
    let (looked, looking) = d.rendezvous.looked(&c.identity);
    let trail = d.rendezvous.trail(&c.identity);
    let in_use = d.rendezvous.in_use_left(&c.identity);
    let looked_for = if !c.connects() {
        "never: you do not trust them, so your devices reach them only through hosts"
    } else if in_use.is_some() {
        "while in use, every 30 s, until each of their devices is connected"
    } else {
        "now and then at the last address that worked, and every 30 s once you message or call them"
    };
    let mut v = json!({
        "identity": hex::encode(&c.identity[..8]),
        "trusted": c.regard.trusted,
        "introductions": c.regard.introductions,
        "refused": c.refused,
        "direct_sessions": c.connects(),
        "devices": devices,
        "their_reach": reach_json(d, &reach, &theirs),
        "nearby": nearby,
        "your_reach": reach_json(d, &mine, &[]),
        "in_use_for_s": in_use.map(|t| t.as_secs()),
        "looked_for": looked_for,
        "look_every_s": crate::rendezvous::Rendezvous::look_every().as_secs(),
        "looked_s_ago": looked.map(|t| t.as_secs()),
        "looking": looking,
        "looks_without_session": trail.looks,
        "looking_since": trail.looking_since,
        "last_look": trail.look.iter().map(step_json).collect::<Vec<_>>(),
        "sessions": trail.events.iter().map(step_json).collect::<Vec<_>>(),
        "nearby_tries": trail.nearby.iter().map(step_json).collect::<Vec<_>>(),
        "router": crate::portmap::status(d),
    });
    // Who they are, as everywhere, but not their picture: this reply is
    // about reaching them and has no field for it.
    let mut shown = crate::names::shown(d, &c);
    shown.remove("picture");
    if let Some(o) = v.as_object_mut() {
        o.extend(shown);
    }
    Ok(v)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Within a host's grant, an address another device can use comes
    /// before loopback or a carrier's, judged by range (D316); else IPv4
    /// first, in the grant's order.
    #[test]
    fn what_a_crash_left_half_written_blocks_no_later_save() {
        let dir = tempfile::tempdir().unwrap();
        let to = dir.path().join("photo.jpg");
        let left = dir.path().join("photo.jpg.part");
        std::fs::write(&left, b"half").unwrap();
        let save = |with: &'static [u8]| {
            super::write_new(&to, |out| {
                std::io::Write::write_all(out, with)?;
                Ok(with.len() as u64)
            })
        };
        assert_eq!(save(b"whole").unwrap(), 5);
        assert_eq!(std::fs::read(&to).unwrap(), b"whole");
        // it may be anyone's, and stays as it was
        assert_eq!(std::fs::read(&left).unwrap(), b"half");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        // what is there is never written over
        assert!(save(b"other").is_err());
        assert_eq!(std::fs::read(&to).unwrap(), b"whole");
    }

    #[test]
    fn a_host_is_named_at_a_usable_address_of_its_grant() {
        let a = |s: &[&str]| -> Vec<SocketAddr> { s.iter().map(|a| a.parse().unwrap()).collect() };
        let best = |s: &[&str]| best_of_grant(&a(s)).map(|a| a.to_string());
        assert_eq!(
            best(&["127.0.0.1:7171", "100.70.1.2:7171", "172.20.0.20:7171"]).as_deref(),
            Some("172.20.0.20:7171")
        );
        assert_eq!(
            best(&["[2001:db8::7]:7171", "203.0.113.9:7171"]).as_deref(),
            Some("203.0.113.9:7171")
        );
        assert_eq!(
            best(&["127.0.0.1:7171", "[2001:db8::7]:7171"]).as_deref(),
            Some("[2001:db8::7]:7171")
        );
        // the grant's order otherwise: by range, a 10/8 address may be a LAN
        assert_eq!(
            best(&["10.232.202.250:7171", "172.20.0.20:7171"]).as_deref(),
            Some("10.232.202.250:7171")
        );
        // none usable: the first IPv4 still, as before
        assert_eq!(
            best(&["[::1]:7171", "127.0.0.1:7171"]).as_deref(),
            Some("127.0.0.1:7171")
        );
        assert_eq!(best(&[]), None);
    }

    /// D162 in a relationship (`spaces.md#holding-a-space`): accepting an
    /// invitation is joining the relationship the inviter made, and
    /// always writes an entry. An invitee with no host to name, who does
    /// not trust the inviter, has nothing else to write there: the entry
    /// has no ops.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_invitee_with_nothing_to_say_writes_its_joining() {
        let dir = tempfile::tempdir().unwrap();
        let running = |name: &'static str| {
            let (paths, config) = crate::testing::set_up(&dir.path().join(name));
            async move {
                let d = Daemon::start(paths, config).await.unwrap();
                tokio::spawn(d.clone().run());
                crate::names::me(&d, Some(name)).unwrap();
                d
            }
        };
        let ana = running("Ana").await;
        let bo = running("Bo").await;
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        let met = account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let untrusted = Regard {
            trusted: false,
            introductions: true,
        };
        accept(&bo, &code, Some("Ana"), untrusted, met, false)
            .await
            .unwrap();
        let bo_id = identity(&bo).unwrap();
        let space = bo.core().contacts()[0].space;
        let joined = || {
            let core = bo.core();
            let sp = core.spaces.get(&space).and_then(|h| h.space.as_ref());
            sp.is_some_and(|sp| sp.accepted_by(&bo_id))
        };
        for _ in 0..50 {
            if joined() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the invitee wrote nothing in the relationship");
    }

    fn made(at: Option<u64>, used: usize, cancelled: bool) -> Made {
        let addr: SocketAddr = "127.0.0.1:7171".parse().unwrap();
        let invitation =
            Invitation::new([1; 32], [2; 32], EndpointAddr::new(CarrierKind::Udp, addr));
        Made {
            record: account::InvitationRecord {
                met: None,
                node: [3; 16],
                entry: [4; 32],
                invitation: invitation.to_record(),
                regard: Regard::default(),
                cancelled,
                used,
                meant_for: None,
                moves: None,
                suite: None,
                in_space: None,
            },
            invitation,
            at,
            here_only: false,
        }
    }

    /// What `seen-policies.json` held before (the time alone) reads as a
    /// policy seen before any recovery; what it holds now says.
    #[test]
    fn seen_policies_read_as_written_before_and_now() {
        let m = read_seen(br#"{"aa": 5, "bb": {"at": 6, "with_recovery": true}}"#);
        assert_eq!(
            m["aa"],
            Seen {
                at: 5,
                with_recovery: false
            }
        );
        assert_eq!(
            m["bb"],
            Seen {
                at: 6,
                with_recovery: true
            }
        );
    }

    /// D387: the further addresses come in order, each once, without the one
    /// named already, and few enough for a code read off a screen.
    #[test]
    fn an_invitation_gives_each_further_address_once() {
        let at = |s: &str| s.parse::<SocketAddr>().unwrap();
        let named = at("203.0.113.5:7171");
        let seen = ["10.0.0.4:7171", "10.0.0.4:7171", "203.0.113.5:7171"].map(at);
        let one = [EndpointAddr::new(CarrierKind::Udp, at("10.0.0.4:7171"))];
        assert_eq!(also_of(named, seen.to_vec()), one);
        assert!(also_of(named, vec![named]).is_empty());
        let many = (1..9).map(|n| at(&format!("10.0.0.{n}:7171"))).collect();
        assert_eq!(also_of(named, many).len(), ALSO);
    }

    /// D387: the second way begins once the first failed or had its moment,
    /// and why neither gave anything is what the second says.
    #[tokio::test]
    async fn the_first_of_two_ways_to_answer_is_used() {
        let alone = Duration::from_millis(200);
        let after = |ms: u64, r: Result<u32, &'static str>| async move {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            r.map_err(|e| anyhow::anyhow!(e))
        };
        // at home: the other is never tried
        let never = async { panic!("tried beside one that answers") };
        assert_eq!(either(after(5, Ok(1)), never, alone).await.unwrap(), 1);
        // far away: silence inside costs a moment
        let r = either(after(60_000, Err("a")), after(5, Ok(2)), alone).await;
        assert_eq!(r.unwrap(), 2);
        // refused at once: the other begins at once
        let long = Duration::from_secs(3600);
        let r = either(after(5, Err("a")), after(5, Ok(2)), long).await;
        assert_eq!(r.unwrap(), 2);
        // slow, but the only one that answers
        let r = either(after(400, Ok(1)), after(5, Err("b")), alone).await;
        assert_eq!(r.unwrap(), 1);
        for (a, b) in [(5, 5), (400, 5), (300, 400)] {
            let r = either(after(a, Err("a")), after(b, Err("b")), alone).await;
            assert_eq!(r.unwrap_err().to_string(), "b");
        }
    }

    #[test]
    fn an_invitation_ends_when_used_cancelled_or_old() {
        let now = now_ms();
        assert!(made(Some(now), 0, false).outstanding());
        assert!(
            made(None, 0, false).outstanding(),
            "no clock is no reason to end it"
        );
        assert!(!made(Some(now), 1, false).outstanding());
        assert!(!made(Some(now), 0, true).outstanding());
        let old = now - INVITATION_LASTS - 1000;
        assert!(made(Some(old), 0, false).expired());
        assert!(!made(Some(old), 0, false).outstanding());
    }

    /// D125 (`contact.md#invitations`): an invitation is used once. One
    /// whose record still says it may be used three times (field 6, now
    /// retired) is no longer outstanding after one use, and a window is
    /// told `uses: 1`.
    #[test]
    fn an_invitation_is_used_once_whatever_field_6_says() {
        let mut m = made(Some(now_ms()), 0, false);
        m.record.invitation = m.record.invitation.clone().with(6, 3u64);
        m.invitation = Invitation::from_record(&m.record.invitation).unwrap();
        assert!(m.outstanding());
        m.record.used = 1;
        assert!(!m.outstanding());
        // two devices apart that each took it once: both uses count
        m.record.used = 2;
        assert!(!m.outstanding());
    }

    /// The genesis carries the answer (`contact.md#reaching-a-contact-again`):
    /// a side with no contact record takes it; one with a record takes
    /// nothing new, and answers another space's genesis with its own.
    #[test]
    fn a_contact_is_reached_again_and_never_made_twice() {
        let shared = [7; 32];
        let space_of = |g: &[u8]| Some([g[0]; 32]);
        let genesis = |n: u8| Some(ContactMessage::Genesis(vec![n, 2, 3]));
        assert_eq!(
            course(genesis(1), None, space_of),
            Course::Take(vec![1, 2, 3])
        );
        assert_eq!(
            course(genesis(7), None, space_of),
            Course::Take(vec![7, 2, 3])
        );
        assert_eq!(
            course(genesis(1), Some(shared), space_of),
            Course::SendBack(shared)
        );
        assert_eq!(
            course(genesis(7), Some(shared), space_of),
            Course::Again(shared)
        );
        assert_eq!(
            course(genesis(7), Some(shared), |_| None),
            Course::SendBack(shared),
            "a genesis this device cannot open is not of its space"
        );
        let done = || Some(ContactMessage::Done);
        assert_eq!(
            course(done(), Some(shared), space_of),
            Course::Again(shared)
        );
        assert!(matches!(
            course(done(), None, space_of),
            Course::Nothing(w) if w.contains("already have you")
        ));
        assert!(matches!(course(None, None, space_of), Course::Nothing(_)));
        assert!(matches!(
            course(None, Some(shared), space_of),
            Course::Nothing(_)
        ));
    }

    /// A daemon, its person's identity log, and entries that make that
    /// identity contested: two guardians named (who need not exist here),
    /// and the words used twice, each without knowing of the other
    /// (`identity.md#contested-identities`). The entries are written on a
    /// copy: the daemon does not hold them. Last, the key of the words.
    pub(crate) async fn a_daemon_and_its_contest(
        dir: &std::path::Path,
    ) -> (Arc<Daemon>, Vec<Vec<u8>>, cardinal_crypto::RootKey) {
        let (paths, config, words) = crate::testing::set_up_words(dir);
        let x = Daemon::start(paths, config).await.unwrap();
        tokio::spawn(x.clone().run());
        let root = cardinal_crypto::RecoveryPhrase::parse(&words)
            .unwrap()
            .root_signing_key();
        let all = x.core().identity.as_ref().unwrap().all_entries();
        let genesis = cardinal_identity::IdentityEntry::decode(&all[0]).unwrap();
        let mut log = cardinal_identity::IdentityLog::from_genesis(genesis).unwrap();
        for e in &all[1..] {
            log.insert_bytes(e).unwrap();
        }
        let named: Vec<([u8; 32], cardinal_crypto::HybridPublicKey)> = (0..2)
            .map(|_| {
                let k = cardinal_crypto::HybridKeyPair::generate();
                (cardinal_crypto::random_bytes(), k.public_key().clone())
            })
            .collect();
        let mut out = Vec::new();
        let enc = x
            .core()
            .identity
            .as_ref()
            .unwrap()
            .enc
            .first()
            .map(|k| cardinal_crypto::HybridKeyPair::from_secret_bytes(&k.secret_bytes()));
        out.push(
            log.set_guardians(&root, &named, 2, 0, true, enc.as_ref())
                .unwrap()
                .encode(),
        );
        let theirs = cardinal_crypto::RecoveryPhrase::from_entropy(&[60; 32]);
        let hostile = log.replace_root(&root, &theirs, None).unwrap();
        out.push(hostile.encode());
        let mine = cardinal_crypto::RecoveryPhrase::from_entropy(&[61; 32]);
        let answer = log.replace_root(&root, &mine, Some(&hostile.id())).unwrap();
        out.push(answer.encode());
        assert!(log.state().contested);
        (x, out, root)
    }

    async fn a_daemon(dir: &std::path::Path) -> Arc<Daemon> {
        let (paths, config) = crate::testing::set_up(dir);
        let x = Daemon::start(paths, config).await.unwrap();
        tokio::spawn(x.clone().run());
        x
    }

    fn id_of(d: &Daemon) -> [u8; 32] {
        d.core().identity.as_ref().unwrap().id()
    }

    /// D233: `invite` asked for suite 1 writes suite 1's hash in field 12,
    /// and one that names no suite writes none. An invitation whose field
    /// 12 names a suite this software does not make is one this device does
    /// not answer: not admitted, and no tag for it nearby; one whose field
    /// 12 is not 32 bytes is no invitation it reads at all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_invitation_of_a_suite_this_software_does_not_make_is_not_answered() {
        let dir = tempfile::tempdir().unwrap();
        let ana = a_daemon(dir.path()).await;
        let one = cardinal_identity::suites::space_suite_1();
        let suites = |d: &Daemon| -> Vec<Option<[u8; 32]>> {
            let core = d.core();
            let st = core.account().unwrap().space.as_ref().unwrap().state();
            account::invitations(st).iter().map(|i| i.suite).collect()
        };
        invite_in(&ana, None, Some("Ana"), Regard::default(), None, Some(1)).unwrap();
        assert_eq!(suites(&ana), [Some(one)], "suite 1 asked: its hash");
        let named = |d: &Daemon| -> Vec<account::InvitationRecord> {
            let core = d.core();
            let st = core.account().unwrap().space.as_ref().unwrap().state();
            account::invitations(st)
        };
        let first = named(&ana)[0].node;
        invite_in(&ana, None, Some("Ana"), Regard::default(), None, None).unwrap();
        let second = named(&ana).into_iter().find(|i| i.node != first).unwrap();
        assert_eq!(second.suite, None, "no suite asked: no field 12");
        let secret = |d: &Daemon, node: NodeId| {
            super::made(d)
                .into_iter()
                .find(|m| m.record.node == node)
                .map(|m| m.invitation.secret)
        };
        let (s1, s2) = (
            secret(&ana, first).unwrap(),
            secret(&ana, second.node).unwrap(),
        );
        admit_invitations(&ana);
        let answered = |d: &Daemon| answered_here(d);
        assert!(answered(&ana).contains(&s1) && answered(&ana).contains(&s2));
        // a suite nobody here makes, in place of suite 1's
        let unknown = *blake3::hash(b"cardinal draft space suite: 9").as_bytes();
        let account = ana.core().account_id().unwrap();
        ana.write_and_push(
            &account,
            vec![account::set_field(
                first,
                account::INVITATION_SUITE,
                unknown,
            )],
        )
        .unwrap();
        admit_invitations(&ana);
        assert!(!answered(&ana).contains(&s1), "a suite not made here");
        assert!(!ana.admitted_invitations().contains_key(&s1));
        assert!(ana.admitted_invitations().contains_key(&s2));
        // field 12 that is not 32 bytes: no invitation read
        ana.write_and_push(
            &account,
            vec![account::set_field(
                second.node,
                account::INVITATION_SUITE,
                [1u8; 31],
            )],
        )
        .unwrap();
        admit_invitations(&ana);
        assert!(secret(&ana, second.node).is_none());
        assert!(!ana.admitted_invitations().contains_key(&s2));
        let _ = ana.stopping.send(true);
    }

    fn the_invitation(d: &Daemon) -> crate::api::Invitation {
        invitations(d).invitations.into_iter().next().unwrap()
    }

    /// D139 (`contact.md#accepting`): an invitation made by someone
    /// contested is refused silently. The invitee sends nothing after the
    /// genesis, not `done`, and is told why; the inviter makes no contact
    /// and counts no use. Each has the other's log, which says the
    /// contest. The inviter, contested, is told why nobody answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_invitation_from_someone_contested_is_refused_silently() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (ana, contest, _) = a_daemon_and_its_contest(dirs[0].path()).await;
        let bo = a_daemon(dirs[1].path()).await;
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
        // Bo holds Ana's log, and the contest, from elsewhere; her device
        // has not heard of it.
        let mut hers = ana.core().identity.as_ref().unwrap().all_entries();
        hers.extend(contest);
        bo.core().ingest_other(ana_id, &hers).unwrap();
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        let met = account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let refused = accept(&bo, &code, None, Regard::default(), met, true)
            .await
            .unwrap_err()
            .to_string();
        assert!(refused.contains("Ana is contested"), "{refused}");

        assert!(refused.contains("nothing was sent back"), "{refused}");
        assert!(known(&bo, &ana_id).is_none());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(known(&ana, &bo_id).is_none(), "made a contact");
        let made = the_invitation(&ana);
        assert!(made.outstanding && made.used == 0, "{made:?}");
        // the logs went both ways
        assert_eq!(bo.core().untrusted(&ana_id), Some(Untrusted::Contested));
        assert!(ana.core().others.contains_key(&bo_id));
    }

    /// D139 and D146: Ana's own device answers the theft of her words, so
    /// her identity is contested on it, and she makes an invitation. It is
    /// written, and held there too: what she offers waits until her
    /// guardians settle it, so it is not listed and her device does not
    /// answer it, and she is told so. Bo's dial goes unanswered, and
    /// nothing is made on either side.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_invitation_made_after_answering_a_theft_waits() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (ana, contest, root) = a_daemon_and_its_contest(dirs[0].path()).await;
        let bo = a_daemon(dirs[1].path()).await;
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
        // The guardians, and the thief's replacement, reach her device;
        // she answers it there ("Answering a theft").
        let theft = ana.core().ingest_identity(&contest[..2], None).unwrap();
        assert!(theft.changed);
        let hostile = cardinal_identity::IdentityEntry::decode(&contest[1]).unwrap();
        let mine = cardinal_crypto::RecoveryPhrase::from_entropy(&[62; 32]);
        let answer = ana.core().replace_root(&root, &mine, Some(&hostile.id()));
        assert_eq!(answer.unwrap().len(), 1);
        assert_eq!(ana.core().untrusted(&ana_id), Some(Untrusted::Contested));
        assert!(ana.core().writes_wait().unwrap().contains("waits"));
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        {
            let core = ana.core();
            let account = core.account().unwrap().space.as_ref().unwrap();
            let v = account.validity();
            let last = account.dag().log_order().last().copied().unwrap();
            assert_eq!(account.entry(&last).unwrap().author(), ana_id);
            assert!(
                !v.is_valid(&last) && v.held.contains(&last),
                "her entry counts"
            );
        }
        assert!(
            invitations(&ana).invitations.is_empty(),
            "a held invitation is listed"
        );
        let met = account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let refused = accept(&bo, &code, None, Regard::default(), met, true).await;
        assert!(refused.is_err());
        assert!(known(&bo, &ana_id).is_none());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(known(&ana, &bo_id).is_none(), "made a contact");
        assert!(invitations(&ana).invitations.is_empty());
    }

    /// D139, the other way: someone contested uses an invitation. The
    /// inviter sends no genesis, makes no contact, counts no use, and
    /// keeps what its person is shown; the one contested is told why
    /// nobody answers. Each has the other's log.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn someone_contested_using_an_invitation_is_refused_silently() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let ana = a_daemon(dirs[0].path()).await;
        let (bo, contest, _) = a_daemon_and_its_contest(dirs[1].path()).await;
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
        assert_eq!(own_contest_note(&bo.core()), None);
        assert!(bo.core().ingest_identity(&contest, None).unwrap().changed);
        assert_eq!(bo.core().untrusted(&bo_id), Some(Untrusted::Contested));
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        let met = account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let refused = accept(&bo, &code, None, Regard::default(), met, true)
            .await
            .unwrap_err()
            .to_string();
        // From his side, silence: however the session ends, nothing says
        // why, but his own software.
        assert!(!refused.contains("Ana"), "{refused}");
        assert!(
            refused.contains(
                "You are contested: invitations and offers you make go unanswered \
                 until your guardians decide which is you"
            ),
            "{refused}"
        );
        assert!(known(&ana, &bo_id).is_none() && known(&bo, &ana_id).is_none());
        let made = the_invitation(&ana);
        assert!(made.outstanding && made.used == 0, "{made:?}");
        let told = ana.refused_invitations.lock().unwrap().clone();
        assert_eq!(told.len(), 1);
        assert_eq!(told[0].0, bo_id);
        // and a window is told, the next to watch where none did
        // (`invitation refused`, interface round of 2026-12-09)
        let (_watching, _, kept) = ana.window();
        let refused: Vec<&crate::api::InvitationRefused> = kept
            .iter()
            .filter_map(|e| match e {
                crate::api::Event::InvitationRefused(r) => Some(r),
                _ => None,
            })
            .collect();
        assert_eq!(refused.len(), 1, "{kept:?}");
        assert_eq!(refused[0].identity, crate::api::short_id(&bo_id));
        assert_eq!(refused[0].text, told[0].1);
        assert!(
            told[0].1.contains("calling themselves \"Me\""),
            "{}",
            told[0].1
        );
        assert!(told[0].1.contains("contested"), "{}", told[0].1);
        assert_eq!(ana.core().untrusted(&bo_id), Some(Untrusted::Contested));
        assert!(bo.core().others.contains_key(&ana_id));
    }

    /// The next `reached` told on this device.
    async fn reached_by(
        told: &mut tokio::sync::broadcast::Receiver<crate::api::Event>,
    ) -> crate::api::Reached {
        loop {
            if let Ok(crate::api::Event::Reached(r)) = told.recv().await {
                return r;
            }
        }
    }

    /// Round 1220d (gtk2-20, For Daniel 1): an invitation written in a
    /// shared space that a newer one for the same member took the place of
    /// is refused at once, saying so, when its member takes it up before
    /// the newer one reached them; they are not kept waiting 20 s for
    /// "they stopped answering".
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_invitation_a_newer_one_replaced_is_refused_at_once() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let mut d = Vec::new();
        for dir in &dirs {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            d.push(x);
        }
        let (ana, bo) = (&d[0], &d[1]);
        let code = invite(ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        // as `space-invite` keeps it, written in a space, and then replaced
        let node = super::made(ana)[0].record.node;
        let account = ana.core().account_id().unwrap();
        ana.write_and_push(
            &account,
            vec![
                account::set_in_space(node, &[7; 32], &[8; 16]),
                account::cancel_invitation(node),
            ],
        )
        .unwrap();
        admit_invitations(ana);
        let met = account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let began = std::time::Instant::now();
        let refused = accept(bo, &code, None, Regard::default(), met, true)
            .await
            .unwrap_err();
        assert!(
            format!("{refused:#}").contains("no longer take that invitation"),
            "{refused:#}"
        );
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "{:?}",
            began.elapsed()
        );
        assert!(known(bo, &id_of(ana)).is_none() && known(ana, &id_of(bo)).is_none());
    }

    /// Two people who are already each other's contacts take up a fresh
    /// invitation: they reach each other again, in the space they share,
    /// with no second one; both are told, and the use is counted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_contacts_reach_each_other_again_by_an_invitation() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let mut d = Vec::new();
        for dir in &dirs {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            d.push(x);
        }
        let (ana, bo) = (&d[0], &d[1]);
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = invite(ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        let first = accept(bo, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        assert_eq!((first.name.as_str(), first.again), ("Ana", None));
        let bo_id = bo.core().identity.as_ref().unwrap().id();
        let ana_id = ana.core().identity.as_ref().unwrap().id();
        for _ in 0..100 {
            if known(ana, &bo_id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let shared = known(ana, &bo_id).expect("ana lists bo").space;
        assert_eq!(known(bo, &ana_id).unwrap().space, shared);
        let spaces = |x: &Arc<Daemon>| x.core().spaces.len();
        let before = (spaces(ana), spaces(bo));

        let (mut told_ana, mut told_bo) = (ana.notices.subscribe(), bo.notices.subscribe());
        let code = invite(ana, None, Some("Someone"), Regard::default(), None)
            .unwrap()
            .code;
        let again = accept(bo, &code, Some("Other"), Regard::default(), met(), true)
            .await
            .unwrap();
        assert_eq!(
            (again.name.as_str(), again.again),
            ("Ana", Some(true)),
            "the name bo had for ana, and nothing asked"
        );
        let by_bo = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_bo))
            .await
            .expect("bo is told");
        assert_eq!(
            (by_bo.identity, by_bo.name.as_str()),
            (crate::api::short_id(&ana_id), "Ana")
        );
        let by_ana = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_ana))
            .await
            .expect("ana is told");
        assert_eq!(
            (by_ana.identity, by_ana.name.as_str()),
            (crate::api::short_id(&bo_id), "Me")
        );
        // one contact each, in the space they had, and no other made
        for (x, other) in [(ana, bo_id), (bo, ana_id)] {
            let contacts = x.core().contacts();
            let nodes: Vec<_> = contacts.iter().filter(|c| c.identity == other).collect();
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].space, shared);
        }
        assert_eq!((spaces(ana), spaces(bo)), before, "no space was made");
        let used = invitations(ana).invitations;
        let fresh = used.iter().find(|i| i.name.as_deref() == Some("Someone"));
        assert_eq!(fresh.unwrap().used, 1, "the use is counted as any use is");
        for x in d {
            let _ = x.stopping.send(true);
        }
    }

    /// D188 (`contact.md#moving-a-relationship`): Ana moves the
    /// relationship she shares with Bo to space suite 2, by an invitation
    /// for him alone that sends the genesis of a new relationship space in
    /// suite 2 though the two are contacts. Bo takes it, since suite 2
    /// replaces suite 1 and his software has it: both records name the new
    /// space, the old one is kept as history, each sets its reach node
    /// there, and the two write and read in it. A second move into the same
    /// suite is no move: nothing changes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_relationship_moves_to_a_stronger_suite() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (ana, bo) = (
            a_daemon(dirs[0].path()).await,
            a_daemon(dirs[1].path()).await,
        );
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        accept(&bo, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
        for _ in 0..100 {
            if known(&ana, &bo_id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let old = known(&ana, &bo_id).expect("ana lists bo").space;
        let two = cardinal_identity::suites::space_suite_2();
        let one = cardinal_identity::suites::space_suite_1();
        let suite_of =
            |x: &Arc<Daemon>, s: &SpaceId| x.core().spaces[s].space.as_ref().unwrap().space_suite();
        assert_eq!(suite_of(&ana, &old), one);
        // not into the suite it has, nor one this software lacks
        assert!(move_relationship(&ana, &bo_id, &one).is_err());
        assert!(move_relationship(&ana, &bo_id, &[9; 32]).is_err());

        let (moving, made) = move_relationship(&ana, &bo_id, &two).unwrap();
        accept(&bo, &moving.to_text(), None, Regard::default(), met(), true)
            .await
            .unwrap();
        let mut new = old;
        for _ in 0..100 {
            new = known(&ana, &bo_id).unwrap().space;
            if new != old && known(&bo, &ana_id).unwrap().space == new {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_ne!(new, old, "ana's record names a new space");
        assert_eq!(new, made, "the one the invitation node named (D208)");
        assert_eq!(known(&bo, &ana_id).unwrap().space, new, "and so does bo's");
        for x in [&ana, &bo] {
            assert_eq!(suite_of(x, &new), two);
            assert!(x.core().spaces[&old].space.is_some(), "the old one is kept");
            assert_eq!(x.core().contacts().len(), 1, "one contact still");
            assert!(x
                .core()
                .moved_relationship(&new, &if Arc::ptr_eq(x, &ana) { bo_id } else { ana_id }));
        }
        // both set their reach node there, as two who meet do
        for _ in 0..100 {
            let both = {
                let core = ana.core();
                let sp = core.spaces[&new].space.as_ref().unwrap();
                sp.accepted_by(&ana_id) && sp.accepted_by(&bo_id)
            };
            if both {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let core = ana.core();
        let sp = core.spaces[&new].space.as_ref().unwrap();
        assert!(sp.accepted_by(&ana_id) && sp.accepted_by(&bo_id));
        drop(core);
        // the record's suite is suite 2 now: nothing replaces it
        assert!(move_relationship(&ana, &bo_id, &two).is_err());
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// `CARDINAL2_TEST_EVENTS` (gtk2-7, node 4): asked for 6 and 7, Ana's
    /// service tells event 6 and event 7 of Bo once each, however often his
    /// log changes, and changes nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_test_switch_tells_events_six_and_seven_once() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (ana, bo) = (
            a_daemon(dirs[0].path()).await,
            a_daemon(dirs[1].path()).await,
        );
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        accept(&bo, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        let bo_id = id_of(&bo);
        for _ in 0..100 {
            if known(&ana, &bo_id).is_some() && ana.core().others.contains_key(&bo_id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let space = known(&ana, &bo_id).unwrap().space;
        for _ in 0..3 {
            told_for_test(&ana, &bo_id, "6, 7");
        }
        let (_watching, _, kept) = ana.window();
        let six: Vec<_> = kept
            .iter()
            .filter_map(|e| match e {
                crate::api::Event::SpaceKeyRefused(k) => Some(k),
                _ => None,
            })
            .collect();
        let seven: Vec<_> = kept
            .iter()
            .filter_map(|e| match e {
                crate::api::Event::MovedAtOnce(m) => Some(m),
                _ => None,
            })
            .collect();
        assert_eq!((six.len(), seven.len()), (1, 1), "{kept:?}");
        assert_eq!(six[0].identity, crate::api::short_id(&bo_id));
        assert_eq!(six[0].suite, 1);
        assert_eq!(seven[0].identity, crate::api::short_id(&bo_id));
        assert_eq!(known(&ana, &bo_id).unwrap().space, space, "nothing changed");
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// D219 (`interface.md`, `watch` event 7): Ana moved her relationship
    /// with Bo to suite 2 and he took it; a move of his own into suite 2,
    /// made before, with a greater id, crosses it. Neither takes the
    /// other's, nothing changes, and Ana's window is told `moved at once`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_moves_that_do_not_fit_are_told_as_moved_at_once() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (ana, bo) = (
            a_daemon(dirs[0].path()).await,
            a_daemon(dirs[1].path()).await,
        );
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        accept(&bo, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
        for _ in 0..100 {
            if known(&ana, &bo_id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let two = cardinal_identity::suites::space_suite_2();
        let (ana_moving, ana_new) = move_relationship(&ana, &bo_id, &two).unwrap();
        // Bo's own move, made before he sees hers, with a greater id
        let bo_moving = (0..64)
            .map(|_| move_relationship(&bo, &ana_id, &two).unwrap())
            .find(|(_, space)| *space > ana_new)
            .expect("a greater id")
            .0;
        accept(
            &bo,
            &ana_moving.to_text(),
            None,
            Regard::default(),
            met(),
            true,
        )
        .await
        .unwrap();
        for _ in 0..100 {
            if known(&ana, &bo_id).unwrap().space == ana_new {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(known(&ana, &bo_id).unwrap().space, ana_new);
        assert_eq!(known(&bo, &ana_id).unwrap().space, ana_new);
        let _ = accept(
            &ana,
            &bo_moving.to_text(),
            None,
            Regard::default(),
            met(),
            true,
        )
        .await;
        let (_watching, _, kept) = ana.window();
        let told: Vec<&crate::api::MovedAtOnce> = kept
            .iter()
            .filter_map(|e| match e {
                crate::api::Event::MovedAtOnce(m) => Some(m),
                _ => None,
            })
            .collect();
        assert_eq!(told.len(), 1, "{kept:?}");
        assert_eq!(told[0].identity, crate::api::short_id(&bo_id));
        for (x, other) in [(&ana, &bo_id), (&bo, &ana_id)] {
            assert_eq!(known(x, other).unwrap().space, ana_new, "nothing changed");
        }
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// D218 (`profiles.md#relationship`, message field 4): a move's
    /// invitation travels in the message's `invitation` field. Text that
    /// reads as Ana's invitation for Bo alone is never acted on: his
    /// record stays; the same invitation in the field moves it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_move_is_taken_from_the_invitation_field_never_from_text() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (ana, bo) = (
            a_daemon(dirs[0].path()).await,
            a_daemon(dirs[1].path()).await,
        );
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        accept(&bo, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
        for _ in 0..100 {
            if known(&ana, &bo_id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let old = known(&ana, &bo_id).expect("ana lists bo").space;
        let two = cardinal_identity::suites::space_suite_2();
        let (moving, made) = move_relationship(&ana, &bo_id, &two).unwrap();
        let conversation = {
            let core = ana.core();
            relationship::conversation(core.spaces[&old].space.as_ref().unwrap()).unwrap()
        };
        let said = |d: &Daemon| {
            let core = d.core();
            let sp = core.spaces[&old].space.as_ref().unwrap();
            relationship::messages(sp)
                .into_iter()
                .map(|m| m.text)
                .collect::<Vec<_>>()
        };
        // as text: it reaches Bo, who does nothing with it
        let text = relationship::create_message(conversation, &moving.to_text());
        ana.write_and_push(&old, vec![text]).unwrap();
        for _ in 0..100 {
            if said(&bo).contains(&moving.to_text()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(said(&bo).contains(&moving.to_text()), "the text reached bo");
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(
            known(&bo, &ana_id).unwrap().space,
            old,
            "text moved nothing"
        );
        // in the field: taken, and shown as no message
        let field = relationship::create_invitation_message(conversation, moving.to_record());
        ana.write_and_push(&old, vec![field]).unwrap();
        for _ in 0..200 {
            if known(&bo, &ana_id).unwrap().space == made {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            known(&bo, &ana_id).unwrap().space,
            made,
            "the field moved it"
        );
        assert_eq!(said(&bo), [moving.to_text()], "the field is no text");
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// `contact.md#moving-a-relationship`, "Nothing is carried": Ana had
    /// read Bo's message and guards him through a persona; once the
    /// relationship moves, her read marker and her guardian persona node
    /// are written again in the new space. `messages` shows the old
    /// conversation before the new one, and only what it held when the
    /// move was taken: a message Bo writes in the old space afterwards, as
    /// anyone holding an old key could, is not shown.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_moved_relationship_writes_again_what_stood_and_shows_what_was_held() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (ana, bo) = (
            a_daemon(dirs[0].path()).await,
            a_daemon(dirs[1].path()).await,
        );
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        accept(&bo, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
        for _ in 0..100 {
            if known(&ana, &bo_id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let old = known(&ana, &bo_id).expect("ana lists bo").space;
        let bo_name = known(&ana, &bo_id).unwrap().petname;
        let ana_name = known(&bo, &ana_id).unwrap().petname;
        let texts = |d: &Arc<Daemon>, who: &str| -> Vec<String> {
            messages(d, Ref::Typed(who), None)
                .unwrap()
                .messages
                .into_iter()
                .map(|m| m.text)
                .collect()
        };
        say(&bo, Ref::Typed(&ana_name), "before", None, &[])
            .await
            .unwrap();
        for _ in 0..100 {
            if texts(&ana, &bo_name) == ["before"] {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(texts(&ana, &bo_name), ["before"]);
        mark_read(&ana, Ref::Typed(&bo_name)).unwrap();
        let persona = [7u8; 32];
        ana.write_and_push(
            &old,
            vec![relationship::create_guardian_persona(&persona, &[])],
        )
        .unwrap();

        let two = cardinal_identity::suites::space_suite_2();
        let (moving, new) = move_relationship(&ana, &bo_id, &two).unwrap();
        accept(&bo, &moving.to_text(), None, Regard::default(), met(), true)
            .await
            .unwrap();
        for _ in 0..100 {
            if known(&ana, &bo_id).unwrap().space == new
                && known(&bo, &ana_id).unwrap().space == new
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(known(&bo, &ana_id).unwrap().space, new);
        // what stood is written again, and reaches bo
        for x in [&ana, &bo] {
            let mut ok = false;
            for _ in 0..100 {
                ok = {
                    let core = x.core();
                    let sp = core.spaces[&new].space.as_ref().unwrap();
                    relationship::guardian_personas(sp)
                        .iter()
                        .any(|p| p.author == ana_id && p.persona == persona)
                };
                if ok {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(ok, "the persona node stands in the new space");
        }
        // bo writes in the old space after the move: it reaches ana, and is
        // not shown
        let conversation = {
            let core = bo.core();
            relationship::conversation(core.spaces[&old].space.as_ref().unwrap()).unwrap()
        };
        bo.write_and_push(
            &old,
            vec![relationship::create_message(conversation, "late")],
        )
        .unwrap();
        say(&bo, Ref::Typed(&ana_name), "after", None, &[])
            .await
            .unwrap();
        let mut late_held = false;
        for _ in 0..100 {
            late_held = {
                let core = ana.core();
                let sp = core.spaces[&old].space.as_ref().unwrap();
                relationship::messages(sp).iter().any(|m| m.text == "late")
            };
            if late_held && texts(&ana, &bo_name).contains(&"after".to_owned()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(late_held, "the late message reached ana's old space");
        let shown = texts(&ana, &bo_name);
        assert_eq!(
            shown.first().map(String::as_str),
            Some("before"),
            "{shown:?}"
        );
        assert_eq!(shown.last().map(String::as_str), Some("after"), "{shown:?}");
        assert!(!shown.contains(&"late".to_owned()), "{shown:?}");
        // what ana read before the move is read, as her old marker says
        let bo_sees = messages(&bo, Ref::Typed(&ana_name), None).unwrap().messages;
        assert_eq!(bo_sees[0].text, "before");
        assert_eq!(
            bo_sees[0].state.as_deref(),
            Some("read"),
            "{:?}",
            bo_sees[0].state
        );
        // a page before the first new message holds the old conversation
        let first_new = messages(&ana, Ref::Typed(&bo_name), None)
            .unwrap()
            .messages
            .into_iter()
            .find(|m| m.text == "after")
            .unwrap()
            .id;
        let hex = hex::encode(first_new);
        let page = messages(&ana, Ref::Typed(&bo_name), Some(Ref::Typed(&hex))).unwrap();
        assert_eq!(page.messages.len(), shown.len() - 1);
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// D224, D225 (`contact.md#moving-a-relationship`): Bo's message,
    /// unread by Ana at the move, is counted unread after it; `messages`
    /// says the conversation's two parts, the old with its suite, first
    /// message and cut. Ana marks it read: a marker naming no message is
    /// written in the new space, which holds none yet, and nothing in the
    /// old; it covers the old part on both sides. Her own position is in
    /// her journal, one for the old space, everything shown of it read
    /// (D237).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_marker_in_the_new_space_covers_the_old_and_the_parts_are_said() {
        a_moved_conversation_is_read(false).await;
    }

    /// As [`a_marker_in_the_new_space_covers_the_old_and_the_parts_are_said`],
    /// by the by-name interface's `mark-read`, which follows the same rules
    /// (D224, D237).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn by_name_a_marker_in_the_new_space_covers_the_old() {
        a_moved_conversation_is_read(true).await;
    }

    async fn a_moved_conversation_is_read(by_name: bool) {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (ana, bo) = (
            a_daemon(dirs[0].path()).await,
            a_daemon(dirs[1].path()).await,
        );
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        accept(&bo, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
        for _ in 0..100 {
            if known(&ana, &bo_id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let old = known(&ana, &bo_id).expect("ana lists bo").space;
        let bo_name = known(&ana, &bo_id).unwrap().petname;
        let ana_name = known(&bo, &ana_id).unwrap().petname;
        say(&bo, Ref::Typed(&ana_name), "unread at the move", None, &[])
            .await
            .unwrap();
        let unread = |d: &Daemon| -> u64 { conversations(d).conversations[0].unread };
        for _ in 0..100 {
            if unread(&ana) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(unread(&ana), 1);
        let two = cardinal_identity::suites::space_suite_2();
        let (moving, new) = move_relationship(&ana, &bo_id, &two).unwrap();
        accept(&bo, &moving.to_text(), None, Regard::default(), met(), true)
            .await
            .unwrap();
        for _ in 0..100 {
            if known(&ana, &bo_id).unwrap().space == new
                && known(&bo, &ana_id).unwrap().space == new
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(known(&ana, &bo_id).unwrap().space, new);
        // still unread, from the old part
        assert_eq!(unread(&ana), 1, "the old part's message counts");
        let shown = messages(&ana, Ref::Typed(&bo_name), None).unwrap();
        let parts = shown.parts.expect("parts");
        assert_eq!(parts.len(), 2, "{parts:?}");
        assert_eq!((parts[0].space, parts[0].suite), (old, Some(1)));
        assert_eq!(parts[0].first, Some(shown.messages[0].id));
        assert!(parts[0].cut.is_some());
        assert_eq!((parts[1].space, parts[1].suite), (new, Some(2)));
        assert_eq!((parts[1].first, parts[1].cut), (None, None));
        // marked read: in the new space, naming nothing; nothing in the old
        let heads = |d: &Daemon, s: &SpaceId| {
            let core = d.core();
            core.spaces[s].space.as_ref().unwrap().heads()
        };
        let old_heads = heads(&ana, &old);
        let (kept, marked) = match by_name {
            false => {
                let reply = mark_read(&ana, Ref::Typed(&bo_name)).unwrap();
                (reply.kept, reply.marked)
            }
            true => {
                let reply = mark_read_by_name(&ana, &bo_name).unwrap();
                (reply["kept"] == true, reply["marked"] == true)
            }
        };
        assert!(marked && kept, "marked {marked}, kept {kept}");
        assert_eq!(
            ana.core().read_positions(&old),
            [None],
            "the old part read whole, in the journal"
        );
        assert_eq!(
            heads(&ana, &old),
            old_heads,
            "nothing written in the old space"
        );
        {
            let core = ana.core();
            let sp = core.spaces[&new].space.as_ref().unwrap();
            assert!(relationship::has_read_marker(sp, &ana_id));
        }
        assert_eq!(unread(&ana), 0);
        // bo sees his message read, by her marker in the new space
        let mut state = None;
        for _ in 0..100 {
            state = messages(&bo, Ref::Typed(&ana_name), None).unwrap().messages[0]
                .state
                .clone();
            if state.as_deref() == Some("read") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(state.as_deref(), Some("read"));
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// D237, D238 (`profiles.md#read-positions`): what Ana has read is her
    /// journal's position, markers on or off. With markers on, reading
    /// moves the position and, as a courtesy, her marker; a marker of hers
    /// that says more is never read back as hers; with markers off, the
    /// position moves alone. Where the journal holds no position for the
    /// conversation, her own marker there starts it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_journal_is_the_read_position_and_a_marker_a_courtesy() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (ana, bo) = (
            a_daemon(dirs[0].path()).await,
            a_daemon(dirs[1].path()).await,
        );
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = invite(&ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        accept(&bo, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
        for _ in 0..100 {
            if known(&ana, &bo_id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let space = known(&ana, &bo_id).expect("ana lists bo").space;
        let bo_name = known(&ana, &bo_id).unwrap().petname;
        let ana_name = known(&bo, &ana_id).unwrap().petname;
        let unread = |d: &Daemon| -> u64 { conversations(d).conversations[0].unread };
        let says = |text: &'static str, n: u64| {
            let (bo, ana, ana_name) = (bo.clone(), ana.clone(), ana_name.clone());
            async move {
                say(&bo, Ref::Typed(&ana_name), text, None, &[])
                    .await
                    .unwrap();
                for _ in 0..100 {
                    if unread(&ana) == n {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                assert_eq!(unread(&ana), n, "{text}");
            }
        };
        let id_of_text = |text: &str| {
            let core = ana.core();
            let sp = core.spaces[&space].space.as_ref().unwrap();
            relationship::messages(sp)
                .into_iter()
                .find(|m| m.text == text)
                .unwrap()
                .id
        };
        let marker_reads = |text: &str| {
            let core = ana.core();
            let sp = core.spaces[&space].space.as_ref().unwrap();
            let m: Vec<_> = relationship::messages(sp)
                .into_iter()
                .filter(|m| m.text == text)
                .collect();
            relationship::read_by(sp, &ana_id, &m)[0]
        };
        says("one", 1).await;
        says("two", 2).await;
        // markers on: the position, and the courtesy
        let r = mark_read(&ana, Ref::Typed(&bo_name)).unwrap();
        assert!(r.kept && r.marked && r.why.is_none(), "{r:?}");
        let two = id_of_text("two");
        assert_eq!(ana.core().read_positions(&space), [Some(two)]);
        assert!(marker_reads("two"));
        assert_eq!(unread(&ana), 0);
        // a marker of hers ahead of the journal is not read back
        says("three", 1).await;
        let three = id_of_text("three");
        let op = {
            let core = ana.core();
            let sp = core.spaces[&space].space.as_ref().unwrap();
            let marker = relationship::read_marker(sp, &ana_id).unwrap();
            relationship::set_read_marker(marker, three)
        };
        ana.write_and_push(&space, vec![op]).unwrap();
        assert!(marker_reads("three"));
        assert_eq!(unread(&ana), 1, "the journal says three is unread");
        // markers off: the position alone
        crate::settings::read_markers(&ana, Some(false)).unwrap();
        says("four", 2).await;
        let r = mark_read(&ana, Ref::Typed(&bo_name)).unwrap();
        assert!(r.kept && !r.marked && r.why.is_some(), "{r:?}");
        assert_eq!(unread(&ana), 0);
        assert!(!marker_reads("four"), "no marker moved");
        let four = id_of_text("four");
        assert_eq!(ana.core().read_positions(&space), [Some(four)]);
        // no position in the journal: her marker there starts it (D238)
        let gone = {
            let core = ana.core();
            let j = core.journal_id().unwrap();
            let st = core.spaces[&j].space.as_ref().unwrap().state();
            let nodes = st.children(&cardinal_space::ROOT).into_iter();
            nodes
                .filter(|n| {
                    n.kind == cardinal_space::NodeKind::Uint(cardinal_space::journal::READ_POSITION)
                })
                .map(|n| SpaceOp::delete(n.id))
                .collect::<Vec<_>>()
        };
        let j = ana.core().journal_id().unwrap();
        ana.write_and_push(&j, gone).unwrap();
        assert!(ana.core().read_positions(&space).is_empty());
        assert_eq!(unread(&ana), 1, "read up to three, by her marker");
        let r = mark_read(&ana, Ref::Typed(&bo_name)).unwrap();
        assert!(r.kept && !r.marked, "{r:?}");
        assert_eq!(unread(&ana), 0);
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// An invitation made for one identity, as an introduction's is, is
    /// theirs alone (`contact.md#introductions`): Cy, who presents it, gets
    /// nothing, and the use is not spent; Bo, whom it names, then uses it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_bound_invitation_presented_by_someone_else_is_refused() {
        let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
        let mut d = Vec::new();
        for dir in &dirs {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            d.push(x);
        }
        let (ana, bo, cy) = (&d[0], &d[1], &d[2]);
        let id = |x: &Arc<Daemon>| x.core().identity.as_ref().unwrap().id();
        let (ana_id, bo_id, cy_id) = (id(ana), id(bo), id(cy));
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = invite_for(ana, None, Some("Ana"), Regard::default(), Some(bo_id), None)
            .unwrap()
            .to_text();
        let tried = accept(cy, &code, None, Regard::default(), met(), true).await;
        assert!(tried.is_err(), "cy was let in: {tried:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(known(ana, &cy_id).is_none(), "ana lists cy");
        assert!(known(cy, &ana_id).is_none(), "cy lists ana");
        let first = accept(bo, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        assert_eq!(first.name, "Ana");
        for _ in 0..100 {
            if known(ana, &bo_id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(known(ana, &bo_id).is_some(), "ana lists bo");
        for x in d {
            let _ = x.stopping.send(true);
        }
    }

    /// Two daemons that have met by an invitation, Ana's, and the space
    /// they share.
    async fn met_once() -> (Vec<tempfile::TempDir>, Arc<Daemon>, Arc<Daemon>, SpaceId) {
        let dirs = vec![tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let mut d = Vec::new();
        for dir in &dirs {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            d.push(x);
        }
        let (ana, bo) = (d[0].clone(), d[1].clone());
        let shared = meet(&ana, &bo).await;
        (dirs, ana, bo, shared)
    }

    /// Bo takes an invitation of Ana's up. Gives the space they share.
    async fn meet(ana: &Arc<Daemon>, bo: &Arc<Daemon>) -> SpaceId {
        let code = invite(ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        accept(bo, &code, None, Regard::default(), their_invitation(), true)
            .await
            .unwrap();
        let bo_id = bo.core().identity.as_ref().unwrap().id();
        for _ in 0..100 {
            if known(ana, &bo_id).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        known(ana, &bo_id).expect("ana lists bo").space
    }

    fn their_invitation() -> account::Met {
        account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        }
    }

    /// Opens an ordinary session from `from` to `to`, as a device dials a
    /// contact's, and waits until each has it as its session with the
    /// other. A session the other opened moments before, or an
    /// invitation's, may outlive it by the link's rule for two at once;
    /// it is dialled again until it is the one they keep.
    async fn open_ordinary(from: &Arc<Daemon>, to: &Arc<Daemon>) {
        use cardinal_link::{Admission, Role};
        let addr = to.endpoint.tcp_addr().unwrap();
        let link = to.endpoint.link_key().clone();
        let (from_key, to_key) = (*from.endpoint.link_key().x25519(), *link.x25519());
        for _ in 0..30 {
            if let Ok(s) = from.dial(|c| Target::new(addr, c, &link)).await {
                from.on_session(s.clone());
                for _ in 0..100 {
                    let theirs = to.session(&from_key).is_some_and(|t| {
                        t.handshake_hash() == s.handshake_hash()
                            && t.role() == Role::Responder
                            && t.admission() == Admission::Known
                    });
                    let ours = from
                        .session(&to_key)
                        .is_some_and(|m| m.handshake_hash() == s.handshake_hash());
                    if theirs && ours {
                        return;
                    }
                    if s.is_closed() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        panic!("no ordinary session from one to the other");
    }

    /// What a contact writes in the relationship may come before the entry
    /// of their log it cites, as after a change of guardians: it counts
    /// only once the log comes, and is acted on then. Bo, who guards Ana,
    /// fetches the copy of her account she names, with nothing more
    /// written.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_a_contact_wrote_is_acted_on_when_their_log_comes_after_it() {
        let (_dirs, ana, bo, shared) = met_once().await;
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
        crate::guardians::accept_role(&bo, crate::api::Ref::Typed("Ana"))
            .await
            .unwrap();
        open_ordinary(&ana, &bo).await;
        let account = ana.core().account_id().unwrap();
        let marked = ana
            .core()
            .contact_ops(&bo_id, &[(account::GUARDIAN, Some(true.into()))]);
        ana.write_and_push(&account, marked).unwrap();
        let label = identity_log_label(&ana_id);
        // While her core is held Ana's device sends nothing, and the two are
        // in session: so Bo has what she writes from here alone, in this
        // order.
        let runtime = tokio::runtime::Handle::current();
        tokio::task::block_in_place(|| {
            let mut core = ana.core();
            let ident = core.identity.as_mut().unwrap();
            let new = cardinal_crypto::HybridKeyPair::generate();
            let moved = ident
                .log
                .set_encryption_key(&ana.keys.device.signing, &new, &ident.enc)
                .unwrap();
            ident.record_own(&moved).unwrap();
            core.identity_updated();
            let wrote: Vec<Vec<u8>> = core
                .write(&shared, vec![relationship::create_held(&account)])
                .unwrap()
                .into_iter()
                .map(|(_, bytes)| bytes)
                .collect();
            std::thread::scope(|s| {
                s.spawn(|| {
                    let _in = runtime.enter();
                    bo.ingest(shared, wrote, crate::net::Access::Full).unwrap();
                    assert!(bo.core().held_taken(&ana_id).is_empty(), "not counted yet");
                    bo.ingest(label, vec![moved.encode()], crate::net::Access::Full)
                        .unwrap();
                });
            });
        });
        assert_eq!(bo.core().held_taken(&ana_id), [account], "it counts");
        let mut held = false;
        for _ in 0..100 {
            held = bo.core().spaces.contains_key(&account);
            if held {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(held, "the copy of her account was not fetched");
        for x in [&ana, &bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// A session that takes another's place in the middle of a download ends
    /// every request on the one before, and the download goes on over the
    /// new one: the device it asks is there all along.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_download_goes_on_over_the_session_that_replaces_its_own() {
        use cardinal_blob::ObjectStore;
        let (_dirs, ana, bo, _) = met_once().await;
        let ana_id = ana.core().identity.as_ref().unwrap().id();
        open_ordinary(&ana, &bo).await;
        for round in 0..6u8 {
            let ids: Vec<[u8; 32]> = (0..600u32)
                .map(|n| {
                    let mut bytes = vec![round; 64 << 10];
                    bytes[..4].copy_from_slice(&n.to_le_bytes());
                    let id = cardinal_blob::object_id(&bytes);
                    ana.store.put(&id, &bytes).unwrap();
                    id
                })
                .collect();
            let mut f =
                crate::net::BlobFetch::new(bo.clone(), cardinal_link::Priority::Interactive)
                    .from_contact(ana_id);
            for id in &ids {
                f.push(*id);
            }
            let (mut got, mut gone) = (0, 0);
            let mut again = None;
            while let Some(ev) = f.next().await {
                match ev {
                    crate::net::BlobEvent::Got(items) => got += items.len(),
                    crate::net::BlobEvent::Unavailable(ids) => gone += ids.len(),
                }
                // it is under way: a second session is opened
                if again.is_none() {
                    let (ana, bo) = (ana.clone(), bo.clone());
                    again = Some(tokio::spawn(async move { open_ordinary(&ana, &bo).await }));
                }
            }
            assert_eq!((got, gone), (ids.len(), 0), "round {round}");
            again.unwrap().await.unwrap();
        }
        for x in [&ana, &bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// D109 with a session open between the two, opened moments before:
    /// the invitation's session is a second one between the same two
    /// devices, and it reaches the other again whoever invites, whatever
    /// the order of their keys, whether the open one is an ordinary
    /// session that either opened or the session of an invitation just
    /// taken up the other way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn contacts_with_a_session_open_reach_each_other_again() {
        let (_dirs, ana, bo, shared) = met_once().await;
        let key = |x: &Arc<Daemon>| *x.endpoint.link_key().x25519();
        let (low, high) = match key(&ana) < key(&bo) {
            true => (&ana, &bo),
            false => (&bo, &ana),
        };
        let id = |x: &Arc<Daemon>| x.core().identity.as_ref().unwrap().id();
        let spaces = |x: &Arc<Daemon>| x.core().spaces.len();
        let before = (spaces(&ana), spaces(&bo));
        // (inviter, invitee, who opens an ordinary session first, if
        // anyone: without, the one open is the last case's invitation's,
        // the other way)
        let cases = [
            (low, high, Some(low)),
            (low, high, Some(high)),
            (high, low, Some(high)),
            (high, low, Some(low)),
            (low, high, None),
            (high, low, None),
            (low, high, None),
            (high, low, None),
        ];
        for (n, (inviter, invitee, opener)) in cases.into_iter().enumerate() {
            if let Some(opener) = opener {
                let other = if Arc::ptr_eq(opener, inviter) {
                    invitee
                } else {
                    inviter
                };
                open_ordinary(opener, other).await;
            }
            let code = invite(inviter, None, Some("Again"), Regard::default(), None)
                .unwrap()
                .code;
            let again = accept(
                invitee,
                &code,
                None,
                Regard::default(),
                their_invitation(),
                true,
            )
            .await
            .unwrap_or_else(|e| panic!("case {n}: {e:#}"));
            assert_eq!(again.again, Some(true), "case {n}");
            for (x, y) in [(inviter, invitee), (invitee, inviter)] {
                let contacts = x.core().contacts();
                let nodes: Vec<_> = contacts.iter().filter(|c| c.identity == id(y)).collect();
                assert_eq!(nodes.len(), 1, "case {n}");
                assert_eq!(nodes[0].space, shared, "case {n}");
            }
        }
        assert_eq!((spaces(&ana), spaces(&bo)), before, "no space was made");
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// Takes out `x`'s contact record for `who`, as a lost account would
    /// have it.
    fn take_out(x: &Arc<Daemon>, who: &[u8; 32]) {
        let node = {
            let contacts = x.core().contacts();
            contacts.iter().find(|c| c.identity == *who).unwrap().node
        };
        let account = x.core().account_id().unwrap();
        x.write_and_push(&account, vec![cardinal_space::SpaceOp::delete(node)])
            .unwrap();
        assert!(known(x, who).is_none());
    }

    /// D109, where only the inviter still has the other as a contact
    /// (`contact.md#reaching-a-contact-again`): Ana's device sends the
    /// genesis of the space they share, and Bo's, which still holds it,
    /// takes it back with the name Bo gives, makes nothing new, and both
    /// are told they reached each other again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_inviter_alone_has_the_contact_and_it_is_taken_back() {
        let (_dirs, ana, bo, shared) = met_once().await;
        let (ana_id, bo_id) = (
            ana.core().identity.as_ref().unwrap().id(),
            bo.core().identity.as_ref().unwrap().id(),
        );
        take_out(&bo, &ana_id);
        let spaces = |x: &Arc<Daemon>| x.core().spaces.len();
        let before = (spaces(&ana), spaces(&bo));
        let (mut told_ana, mut told_bo) = (ana.notices.subscribe(), bo.notices.subscribe());
        let code = invite(&ana, None, Some("Someone"), Regard::default(), None)
            .unwrap()
            .code;
        let again = accept(
            &bo,
            &code,
            Some("Ana again"),
            Regard::default(),
            their_invitation(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            (again.name.as_str(), again.again),
            ("Ana again", Some(true))
        );
        let by_bo = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_bo))
            .await
            .expect("bo is told");
        assert_eq!(
            (by_bo.identity, by_bo.name.as_str()),
            (crate::api::short_id(&ana_id), "Ana again")
        );
        let by_ana = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_ana))
            .await
            .expect("ana is told");
        assert_eq!(by_ana.identity, crate::api::short_id(&bo_id));
        let c = known(&bo, &ana_id).expect("bo has ana again");
        assert_eq!((c.space, c.petname.as_str()), (shared, "Ana again"));
        assert_eq!(known(&ana, &bo_id).unwrap().space, shared);
        assert_eq!((spaces(&ana), spaces(&bo)), before, "no space was made");
        let used = invitations(&ana).invitations;
        let fresh = used.iter().find(|i| i.name.as_deref() == Some("Someone"));
        assert_eq!(fresh.unwrap().used, 1);
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// D109, where only the invitee still has the other as a contact: Ana's
    /// device sends a new genesis, as to anyone it does not know; Bo's
    /// takes nothing new and answers with the genesis of the space they
    /// share, which Ana's device takes back, forgetting the one it made,
    /// and naming Bo as he suggests.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_invitee_alone_has_the_contact_and_it_is_taken_back() {
        let (_dirs, ana, bo, shared) = met_once().await;
        let (ana_id, bo_id) = (
            ana.core().identity.as_ref().unwrap().id(),
            bo.core().identity.as_ref().unwrap().id(),
        );
        take_out(&ana, &bo_id);
        let bo_spaces = bo.core().spaces.len();
        let ana_spaces = ana.core().spaces.len();
        let (mut told_ana, mut told_bo) = (ana.notices.subscribe(), bo.notices.subscribe());
        let code = invite(&ana, None, Some("Someone"), Regard::default(), None)
            .unwrap()
            .code;
        let again = accept(
            &bo,
            &code,
            Some("Other"),
            Regard::default(),
            their_invitation(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(
            (again.name.as_str(), again.again),
            ("Ana", Some(true)),
            "the name bo had for ana, and nothing asked"
        );
        let by_bo = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_bo))
            .await
            .expect("bo is told");
        assert_eq!(
            (by_bo.identity, by_bo.name.as_str()),
            (crate::api::short_id(&ana_id), "Ana")
        );
        let by_ana = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told_ana))
            .await
            .expect("ana is told");
        assert_eq!(
            (by_ana.identity, by_ana.name.as_str()),
            (crate::api::short_id(&bo_id), "Me")
        );
        let c = known(&ana, &bo_id).expect("ana has bo again");
        assert_eq!(c.space, shared, "the space they share, and not the new one");
        assert_eq!(known(&bo, &ana_id).unwrap().space, shared);
        assert_eq!(bo.core().spaces.len(), bo_spaces, "bo takes nothing new");
        assert_eq!(
            ana.core().spaces.len(),
            ana_spaces,
            "ana forgets the space it made for bo"
        );
        let used = invitations(&ana).invitations;
        let fresh = used.iter().find(|i| i.name.as_deref() == Some("Someone"));
        assert_eq!(fresh.unwrap().used, 1);
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// Ana's device lists Bo and does not have the space they share: she came
    /// back by her words or through her guardians a moment ago, or added this
    /// device. Bo takes her invitation up and is not left waiting for "they
    /// stopped answering": the two are back in that space, and the use counts.
    /// The session itself may have told her device that Bo is reached.
    async fn reached_without_their_space(came_back: bool) {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let mut d = Vec::new();
        let mut words = Vec::new();
        for dir in &dirs {
            let (paths, config, w) = crate::testing::set_up_words(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            d.push(x);
            words.push(w);
        }
        let (ana, bo) = (d[0].clone(), d[1].clone());
        let shared = meet(&ana, &bo).await;
        let (ana_id, bo_id) = (id_of(&ana), id_of(&bo));
        if came_back {
            // a device of hers that her words added
            let entry = {
                let core = ana.core();
                let entries = core.identity.as_ref().unwrap().all_entries();
                let mut log = crate::guardians::log_from(&entries, &ana_id).unwrap();
                let phrase = cardinal_crypto::RecoveryPhrase::parse(&words[0]).unwrap();
                let enc = log.open_with_phrase(&phrase).unwrap();
                let request = cardinal_identity::DeviceKeys::generate()
                    .request(&ana_id, cardinal_identity::Power::Admin)
                    .unwrap();
                log.add_key(&phrase.root_signing_key(), &request, Some(&enc))
                    .unwrap()
            };
            ana.core().ingest_identity(&[entry.encode()], None).unwrap();
        }
        assert_eq!(ana.core().came_back_here(), came_back);
        ana.core().forget_space(&shared);
        assert_eq!(known(&ana, &bo_id).expect("ana lists bo").space, shared);

        let code = invite(&ana, None, Some("Someone"), Regard::default(), None)
            .unwrap()
            .code;
        let met = their_invitation();
        let again = accept(&bo, &code, None, Regard::default(), met, true).await;
        let again = again.unwrap_or_else(|e| panic!("came back: {came_back}: {e:#}"));
        assert_eq!(again.again, Some(true));
        // counted once Bo's `done` is in, a moment after his side is through
        let used = || {
            let made = invitations(&ana).invitations;
            let someone = made.iter().find(|i| i.name.as_deref() == Some("Someone"));
            someone.unwrap().used
        };
        for _ in 0..100 {
            if used() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(used(), 1);
        assert_eq!(known(&ana, &bo_id).unwrap().space, shared);
        assert_eq!(known(&bo, &ana_id).unwrap().space, shared);
        assert!(genesis_of(&ana, &shared).is_some(), "the space is back");
        for x in d {
            let _ = x.stopping.send(true);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn who_came_back_reaches_a_contact_whose_space_is_not_here_yet() {
        reached_without_their_space(true).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_new_device_reaches_a_contact_whose_space_is_not_here_yet() {
        reached_without_their_space(false).await;
    }

    /// `reached` and `new contact` told while no window watched are kept
    /// for the next window that watches, then forgotten; one told while a
    /// window watches is not kept (`interface.md`, Watching).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_no_window_heard_is_kept_for_the_next() {
        use crate::api::{Event, NewContact, Reached};
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let reached = |name: &str| {
            Event::Reached(Reached {
                identity: [1; 8],
                name: name.into(),
                own: Some(true),
                suggested: None,
                same_name: None,
            })
        };
        let names = |events: &[Event]| -> Vec<String> {
            events
                .iter()
                .map(|e| match e {
                    Event::Reached(r) => r.name.clone(),
                    Event::NewContact(c) => c.name.clone(),
                    _ => String::new(),
                })
                .collect()
        };
        // a watch that is no window hears it, and it is still kept
        let mut plain = d.notices.subscribe();
        d.tell(reached("Ana"));
        d.tell(Event::NewContact(NewContact {
            identity: [2; 8],
            name: "Bob".into(),
            suggested: None,
            meant_for: None,
            own: Some(true),
            same_name: None,
        }));
        assert!(matches!(plain.try_recv(), Ok(Event::Reached(_))));

        let (first, mut hears, kept) = d.window();
        assert_eq!(names(&kept), ["Ana", "Bob"], "in the order told");
        // told while a window watches: heard, and not kept
        d.tell(reached("Cy"));
        assert!(matches!(hears.try_recv(), Ok(Event::Reached(r)) if r.name == "Cy"));
        let (second, _, kept) = d.window();
        assert!(kept.is_empty(), "forgotten once a window had them");
        drop((first, second));

        // with no window again, kept again, and no more than the most
        for n in 0..100 {
            d.tell(reached(&n.to_string()));
        }
        let (_third, _, kept) = d.window();
        assert_eq!(kept.len(), 64);
        assert_eq!(names(&kept)[0], "36", "the oldest forgotten first");
        let _ = d.stopping.send(true);
    }

    /// An invitation meant for someone (D110): the inviter's device keeps
    /// whom, and when it is used that name is the petname, a name this
    /// person gave, told beside the name they suggest so the person can
    /// see whom they reached. Clearing it leaves nothing of it. An
    /// invitation meant for nobody gives no petname
    /// (`contact.md#accepting`, step 6). The invitee is not told.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_invitation_meant_for_someone_names_them_so() {
        let dirs = [
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
        ];
        let mut d = Vec::new();
        for dir in &dirs {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            d.push(x);
        }
        let (ana, bo, cy) = (&d[0], &d[1], &d[2]);
        let code = invite(ana, None, Some("Ana"), Regard::default(), Some(" Bob "))
            .unwrap()
            .code;
        // never sent: the code is what it would be without
        let sent = Invitation::from_text(&code).unwrap().to_record().encode();
        assert!(!sent.windows(3).any(|w| w == b"Bob"));
        let listed = invitations(ana).invitations;
        assert_eq!(listed[0].meant_for.as_deref().map(str::trim), Some("Bob"));

        let mut told = ana.notices.subscribe();
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        accept(bo, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        let heard = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(crate::api::Event::NewContact(c)) = told.recv().await {
                    return c;
                }
            }
        })
        .await
        .expect("ana is told");
        let bo_id = bo.core().identity.as_ref().unwrap().id();
        // named as `contacts` names them, so a window can match the two:
        // by the name it was meant for, her own petname, with the name
        // they give themselves beside it
        assert_eq!(heard.identity, crate::api::short_id(&bo_id));
        assert_eq!(heard.name, "Bob");
        assert_eq!(heard.own, Some(true));
        assert_eq!(heard.meant_for.as_deref(), Some("Bob"));
        assert_eq!(
            heard.suggested.as_deref(),
            Some("Me"),
            "what bo calls itself"
        );
        let c = known(ana, &bo_id).expect("ana lists bo");
        assert_eq!(c.petname, "Bob");
        let record = ana.core().contacts();
        let record = record.iter().find(|c| c.identity == bo_id).unwrap();
        assert!(record.own, "whom it was meant for is the petname");
        assert_eq!(record.suggested.as_deref(), Some("Me"));
        assert_eq!(petname_field(ana, &bo_id), [Some("Bob".into())]);

        // Not whom she meant: she drops it, and nothing keeps it.
        rename(ana, Ref::Typed(&hex::encode(&bo_id[..8])), "").unwrap();
        assert_eq!(
            petname_field(ana, &bo_id),
            [Some("".into())],
            "written empty"
        );
        let names = ana.core().names_of(&bo_id);
        assert_eq!(
            (names.petname, names.self_given.as_deref()),
            (None, Some("Me"))
        );
        let record = ana.core().contacts();
        let record = record.iter().find(|c| c.identity == bo_id).unwrap();
        assert_eq!((record.petname.as_str(), record.own), ("Me", false));
        assert!(!format!("{record:?}").contains("Bob"), "{record:?}");

        // Meant for nobody: no petname.
        let mut told = ana.notices.subscribe();
        let code = invite(ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        accept(cy, &code, None, Regard::default(), met(), true)
            .await
            .unwrap();
        let cy_id = cy.core().identity.as_ref().unwrap().id();
        let heard = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(crate::api::Event::NewContact(c)) = told.recv().await {
                    return c;
                }
            }
        })
        .await
        .expect("ana is told");
        assert_eq!(heard.identity, crate::api::short_id(&cy_id));
        assert_eq!(
            (heard.name.as_str(), heard.own, heard.meant_for),
            ("Me", Some(false), None)
        );
        assert_eq!(
            petname_field(ana, &cy_id),
            [Some("".into())],
            "written empty"
        );
        for x in d {
            let _ = x.stopping.send(true);
        }
    }

    /// What field 2 of this person's contact node for `who` holds, each
    /// value as written: `None` for one cleared.
    fn petname_field(d: &Daemon, who: &[u8; 32]) -> Vec<Option<Value>> {
        let core = d.core();
        let sp = core.account().and_then(|a| a.space.as_ref()).unwrap();
        let c = account::contacts(sp.state())
            .into_iter()
            .find(|c| c.identity == *who)
            .expect("a contact");
        let node = sp.state().node(&c.node).unwrap();
        node.values(account::PETNAME)
            .iter()
            .map(|v| v.value.clone())
            .collect()
    }

    /// Offering a name is not choosing it (`contact.md#accepting`, step 6,
    /// D141). Taking up an invitation without a name gives no petname:
    /// field 2 is written empty, on both sides, and each shows the other by
    /// the name they give themselves, marked as theirs; the same-name
    /// warning still finds them by it. A name given is the petname.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_offered_name_is_never_the_petname() {
        let dirs = [
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
        ];
        let mut d = Vec::new();
        for (dir, name) in dirs.iter().zip(["Ana", "Bo", "Cy"]) {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            crate::names::me(&x, Some(name)).unwrap();
            d.push(x);
        }
        let (ana, bo, cy) = (&d[0], &d[1], &d[2]);
        let id = |x: &Daemon| x.core().identity.as_ref().unwrap().id();
        let (ana_id, bo_id, cy_id) = (id(ana), id(bo), id(cy));
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };

        // Bo gives no name: none is recorded, and Ana is shown as she
        // calls herself, as hers
        let code = invite(ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        let r = accept(bo, &code, None, Regard::default(), met(), false)
            .await
            .unwrap();
        assert_eq!(
            (r.name.as_str(), r.own, r.suggested.as_deref()),
            ("Ana", Some(false), Some("Ana"))
        );
        assert_eq!(
            petname_field(bo, &ana_id),
            [Some("".into())],
            "written empty"
        );
        let c = known(bo, &ana_id).unwrap();
        assert_eq!(c.petname, "Ana");
        let record = bo.core().contacts();
        let record = record.iter().find(|c| c.identity == ana_id).unwrap();
        assert!(!record.own);
        assert_eq!(record.suggested.as_deref(), Some("Ana"));
        let names = bo.core().names_of(&ana_id);
        assert_eq!(
            (names.petname, names.self_given.as_deref(), names.contact),
            (None, Some("Ana"), true)
        );
        // the same-name warning reaches her by her own name
        let m = bo.core().name_matches(&[0; 32], "ANA");
        assert!(
            m.iter()
                .any(|m| m.identity == ana_id && m.source == crate::core::Source::SelfGiven),
            "{m:?}"
        );
        assert!(
            m.iter().all(|m| m.source != crate::core::Source::Petname),
            "{m:?}"
        );
        // Ana's side: Bo, by his own name, no petname
        until_listed(ana, &bo_id).await;
        assert_eq!(
            petname_field(ana, &bo_id),
            [Some("".into())],
            "written empty"
        );
        let record = ana.core().contacts();
        let record = record.iter().find(|c| c.identity == bo_id).unwrap();
        assert_eq!((record.petname.as_str(), record.own), ("Bo", false));

        // Cy gives one: it is the petname, and his own
        let code = invite(ana, None, Some("Ana"), Regard::default(), None)
            .unwrap()
            .code;
        let r = accept(cy, &code, Some(" Annie "), Regard::default(), met(), false)
            .await
            .unwrap();
        assert_eq!(
            (r.name.as_str(), r.own, r.suggested.as_deref()),
            ("Annie", Some(true), Some("Ana"))
        );
        assert_eq!(petname_field(cy, &ana_id), [Some("Annie".into())]);
        let record = cy.core().contacts();
        let record = record.iter().find(|c| c.identity == ana_id).unwrap();
        assert_eq!((record.petname.as_str(), record.own), ("Annie", true));
        until_listed(ana, &cy_id).await;
        assert_eq!(petname_field(ana, &cy_id), [Some("".into())]);
        for x in d {
            let _ = x.stopping.send(true);
        }
    }

    /// The same-name warning's entries, as identity start, name and
    /// source.
    fn warned(same: &Option<Vec<crate::api::SameName>>) -> Vec<([u8; 8], String, String)> {
        same.iter()
            .flatten()
            .map(|m| (m.identity, m.name.clone(), m.source.to_string()))
            .collect()
    }

    /// Only a clash with another of the person's own petnames is refused
    /// (`contact.md#who-a-person-knows`, D141); a match with any other
    /// name, such as the name a contact with no petname gives themselves,
    /// or one a stranger gave themselves, is allowed and warned of. Names
    /// match once each is in NFC and default case folded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn only_another_own_petname_is_refused() {
        let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
        let mut d = Vec::new();
        for (dir, name) in dirs.iter().zip(["Ana", "Bo", "Cy", "Dee"]) {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            crate::names::me(&x, Some(name)).unwrap();
            d.push(x);
        }
        let (ana, bo, cy, dee) = (&d[0], &d[1], &d[2], &d[3]);
        let id = |x: &Daemon| x.core().identity.as_ref().unwrap().id();
        let (bo_id, cy_id, dee_id) = (id(bo), id(cy), id(dee));
        let short = crate::api::short_id;
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = |x: &Arc<Daemon>, theirs: &str| {
            invite(x, None, Some(theirs), Regard::default(), None)
                .unwrap()
                .code
        };

        // Bo, with no petname: shown by his own name
        let r = accept(ana, &code(bo, "Bo"), None, Regard::default(), met(), false)
            .await
            .unwrap();
        assert_eq!((r.name.as_str(), r.own), ("Bo", Some(false)));
        assert_eq!(r.same_name, None);
        // Cy, called "Zoë" with the diaeresis apart
        let r = accept(
            ana,
            &code(cy, "Cy"),
            Some("Zoe\u{308}"),
            Regard::default(),
            met(),
            false,
        )
        .await
        .unwrap();
        assert_eq!((r.name.as_str(), r.own), ("Zoe\u{308}", Some(true)));

        // Taking up Dee's invitation under Cy's petname, composed and in
        // capitals, is refused before anything is sent
        let dees = code(dee, "Dee");
        let e = accept(ana, &dees, Some("ZOË"), Regard::default(), met(), false)
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("you already call someone else"),
            "{e:#}"
        );
        assert!(known(ana, &dee_id).is_none(), "nothing was made");
        // Under Cy's own name, which only Cy gives himself: allowed, and
        // warned of
        let r = accept(ana, &dees, Some(" cy "), Regard::default(), met(), false)
            .await
            .unwrap();
        assert_eq!((r.name.as_str(), r.own), ("cy", Some(true)));
        assert_eq!(
            warned(&r.same_name),
            [(short(&cy_id), "Cy".to_owned(), "self-given".to_owned())]
        );

        // Renaming Dee to the name Bo is shown by, his own: allowed, and
        // warned of
        let dee_ref = hex::encode(&dee_id[..8]);
        let r = rename(ana, Ref::Typed(&dee_ref), "BO").unwrap();
        assert_eq!(r.name.as_deref(), Some("BO"));
        assert_eq!(
            warned(&r.same_name),
            [(short(&bo_id), "Bo".to_owned(), "self-given".to_owned())]
        );
        assert_eq!(petname_field(ana, &dee_id), [Some("BO".into())]);
        // to a name a stranger gave themselves: allowed, and warned of
        let stranger = [9; 32];
        ana.core()
            .saw_self_name(&stranger, "Eve", crate::core::Heard::Hello);
        let r = rename(ana, Ref::Typed(&dee_ref), "eve").unwrap();
        assert_eq!(
            warned(&r.same_name),
            [(
                short(&stranger),
                "Eve".to_owned(),
                "past-self-given".to_owned()
            )]
        );
        assert_eq!(petname_field(ana, &dee_id), [Some("eve".into())]);
        // to Cy's petname, composed and in small letters: refused
        let e = rename(ana, Ref::Typed(&dee_ref), "zoë").unwrap_err();
        assert!(
            format!("{e:#}").contains("you already call someone else"),
            "{e:#}"
        );
        assert_eq!(petname_field(ana, &dee_id), [Some("eve".into())]);
        // nothing matches: no warning
        let r = rename(ana, Ref::Typed(&dee_ref), "Dee").unwrap();
        assert_eq!(r.same_name, None);
        // the same by name
        let j = rename_by_name(ana, &dee_ref, "bo").unwrap();
        assert_eq!(j["same_name"][0]["source"], "self-given", "{j}");
        let e = rename_by_name(ana, &dee_ref, "ZOË").unwrap_err();
        assert!(
            format!("{e:#}").contains("you already call someone else"),
            "{e:#}"
        );
        for x in d {
            let _ = x.stopping.send(true);
        }
    }

    /// A name an invitation was meant for becomes the petname with nobody
    /// asked, so it cannot be refused then: where it is another of the
    /// person's own petnames it is kept, and `new contact` names the
    /// other, for the person to mend (`contact.md#who-a-person-knows`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_meant_for_name_already_given_is_kept_and_warned_of() {
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let mut d = Vec::new();
        for (dir, name) in dirs.iter().zip(["Ana", "Bo", "Cy"]) {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            crate::names::me(&x, Some(name)).unwrap();
            d.push(x);
        }
        let (ana, bo, cy) = (&d[0], &d[1], &d[2]);
        let id = |x: &Daemon| x.core().identity.as_ref().unwrap().id();
        let (bo_id, cy_id) = (id(bo), id(cy));
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        // Ana calls Bo "Bob"
        let code = invite(bo, None, Some("Bo"), Regard::default(), None)
            .unwrap()
            .code;
        accept(ana, &code, Some("Bob"), Regard::default(), met(), false)
            .await
            .unwrap();
        // and meant her next invitation for "BOB"; Cy takes it up
        let code = invite(ana, None, Some("Ana"), Regard::default(), Some("BOB"))
            .unwrap()
            .code;
        let mut told = ana.notices.subscribe();
        accept(cy, &code, None, Regard::default(), met(), false)
            .await
            .unwrap();
        let heard = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(crate::api::Event::NewContact(c)) = told.recv().await {
                    return c;
                }
            }
        })
        .await
        .expect("ana is told");
        assert_eq!(heard.identity, crate::api::short_id(&cy_id));
        assert_eq!((heard.name.as_str(), heard.own), ("BOB", Some(true)));
        assert_eq!(
            warned(&heard.same_name),
            [(
                crate::api::short_id(&bo_id),
                "Bob".to_owned(),
                "petname".to_owned()
            )]
        );
        // kept as given
        assert_eq!(petname_field(ana, &cy_id), [Some("BOB".into())]);
        // mended: another clash is refused, a new name is taken
        let cy_ref = hex::encode(&cy_id[..8]);
        let e = rename(ana, Ref::Typed(&cy_ref), "bob").unwrap_err();
        assert!(
            format!("{e:#}").contains("you already call someone else"),
            "{e:#}"
        );
        let r = rename(ana, Ref::Typed(&cy_ref), "Cyrus").unwrap();
        assert_eq!(r.same_name, None);
        assert_eq!(petname_field(ana, &cy_id), [Some("Cyrus".into())]);
        for x in d {
            let _ = x.stopping.send(true);
        }
    }

    /// The reply a window gets to `a`: typed, and, for one that changes
    /// nothing, checked against the answer by name where the tests run.
    async fn asked<A: crate::api::typed::Ask>(d: &Arc<Daemon>, a: A) -> A::Reply {
        let msg = a.encode().unwrap();
        let bytes = crate::control::typed::reply(d, &msg).await.unwrap();
        crate::api::typed::read_reply::<A>(&bytes)
            .unwrap()
            .unwrap_or_else(|e| panic!("{}: {e:?}", A::REQUEST.name))
    }

    /// D141 (`contact.md#who-a-person-knows`, "Same names") where a name
    /// is shown and no reply warned yet: Ana calls Bo "Sam", and Cy, with no
    /// petname of hers, calls himself "sam". `contacts` warns of each on the
    /// other's row; `reached` warns as Bo is reached again; making a group
    /// of them, and adding Dee to it as "SAM", warn of whom the group's
    /// names match; `group-members` warns on each row; and renaming Dee's
    /// folder to "sAM" is refused as another own petname, while "BO", Bo's
    /// own name, is taken and told in `renamed` with its warning.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn same_names_are_warned_of_where_people_are_listed() {
        let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
        let mut d = Vec::new();
        for (dir, name) in dirs.iter().zip(["Ana", "Bo", "Cy", "Dee"]) {
            let (paths, config) = crate::testing::set_up(dir.path());
            let x = Daemon::start(paths, config).await.unwrap();
            tokio::spawn(x.clone().run());
            crate::names::me(&x, Some(name)).unwrap();
            d.push(x);
        }
        let (ana, bo, cy, dee) = (&d[0], &d[1], &d[2], &d[3]);
        let id = |x: &Daemon| x.core().identity.as_ref().unwrap().id();
        let (bo_id, cy_id, dee_id) = (id(bo), id(cy), id(dee));
        let short = crate::api::short_id;
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        let code = |x: &Arc<Daemon>, theirs: &str| {
            invite(x, None, Some(theirs), Regard::default(), None)
                .unwrap()
                .code
        };
        accept(
            ana,
            &code(bo, "Bo"),
            Some("Sam"),
            Regard::default(),
            met(),
            false,
        )
        .await
        .unwrap();
        accept(ana, &code(cy, "sam"), None, Regard::default(), met(), false)
            .await
            .unwrap();
        accept(
            ana,
            &code(dee, "Dee"),
            None,
            Regard::default(),
            met(),
            false,
        )
        .await
        .unwrap();

        // `contacts`: each row warns of the other, once the list is made
        let listed = asked(ana, crate::api::ContactsArgs::new()).await.contacts;
        let row = |who: &[u8; 32]| {
            let c = listed.iter().find(|c| c.identity == short(who)).unwrap();
            warned(&c.same_name)
        };
        assert_eq!(
            row(&bo_id),
            [(short(&cy_id), "sam".to_owned(), "self-given".to_owned())]
        );
        assert_eq!(
            row(&cy_id),
            [(short(&bo_id), "Sam".to_owned(), "petname".to_owned())]
        );
        assert_eq!(row(&dee_id), []);

        // `reached`: Bo reached again by a fresh invitation of his
        let mut told = ana.notices.subscribe();
        accept(ana, &code(bo, "Bo"), None, Regard::default(), met(), false)
            .await
            .unwrap();
        let again = tokio::time::timeout(Duration::from_secs(10), reached_by(&mut told))
            .await
            .expect("ana is told");
        assert_eq!(again.identity, short(&bo_id));
        assert_eq!(
            warned(&again.same_name),
            [(short(&cy_id), "sam".to_owned(), "self-given".to_owned())]
        );

        // a group made of Bo and Cy: Cy's name there, "sam", is Bo's petname
        let refs = |names: &[&str]| -> Vec<crate::api::typed::Reference> {
            let hexed = names.iter().map(|n| (*n).to_owned());
            hexed.map(crate::api::typed::Reference::Typed).collect()
        };
        let bo_ref = hex::encode(&bo_id[..8]);
        let cy_ref = hex::encode(&cy_id[..8]);
        let made = asked(
            ana,
            crate::api::GroupCreateArgs {
                name: Some("Choir".into()),
                people: Some(refs(&[&bo_ref, &cy_ref])),
                for_call: None,
                reach: None,
                suite: None,
            },
        )
        .await;
        let w = warned(&made.same_name);
        assert!(
            w.contains(&(short(&bo_id), "Sam".to_owned(), "petname".to_owned())),
            "{w:?}"
        );
        assert!(w.iter().all(|(who, _, _)| *who != short(&dee_id)), "{w:?}");
        // adding Dee as "SAM" warns of both
        let added = asked(
            ana,
            crate::api::GroupAddArgs {
                group: Some(crate::api::typed::Reference::Typed(hex::encode(made.group))),
                people: Some(refs(&[&hex::encode(&dee_id[..8])])),
                shown: Some("SAM".into()),
            },
        )
        .await;
        let w = warned(&added.same_name);
        let whom: Vec<[u8; 8]> = w.iter().map(|(x, _, _)| *x).collect();
        assert!(
            whom.contains(&short(&bo_id)) && whom.contains(&short(&cy_id)),
            "{w:?}"
        );
        assert!(!whom.contains(&short(&dee_id)), "{w:?}");
        assert!(
            w.contains(&(short(&cy_id), "sam".to_owned(), "group".to_owned())),
            "{w:?}"
        );
        // `group-members`: Dee's row warns of Bo and Cy; Ana's of nobody
        let members = asked(
            ana,
            crate::api::GroupMembersArgs {
                group: Some(crate::api::typed::Reference::Typed(hex::encode(made.group))),
                ..crate::api::GroupMembersArgs::new()
            },
        )
        .await
        .members;
        let row = |who: [u8; 8]| {
            let m = members.iter().find(|m| m.id == who).unwrap();
            warned(&m.same_name)
        };
        let dees: Vec<[u8; 8]> = row(short(&dee_id)).iter().map(|(x, _, _)| *x).collect();
        assert!(
            dees.contains(&short(&bo_id)) && dees.contains(&short(&cy_id)),
            "{dees:?}"
        );
        assert_eq!(row(short(&id(ana))), []);

        // renaming Dee's folder: another own petname is refused; another
        // name is taken, and told in `renamed` with its warning
        let dee_ref = hex::encode(&dee_id[..8]);
        let e = rename_by_folder(ana, Ref::Typed(&dee_ref), "sAM").unwrap_err();
        assert!(
            format!("{e:#}").contains("you already call someone else"),
            "{e:#}"
        );
        let mut told = ana.notices.subscribe();
        rename_by_folder(ana, Ref::Typed(&dee_ref), "BO").unwrap();
        let renamed = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(crate::api::Event::Renamed(r)) = told.recv().await {
                    return r;
                }
            }
        })
        .await
        .expect("ana is told");
        assert_eq!(
            (renamed.identity, renamed.name.as_str()),
            (short(&dee_id), "BO")
        );
        let w = warned(&renamed.same_name);
        assert!(
            w.contains(&(short(&bo_id), "Bo".to_owned(), "self-given".to_owned())),
            "{w:?}"
        );
        assert!(w.iter().all(|(x, _, _)| *x == short(&bo_id)), "{w:?}");
        assert_eq!(petname_field(ana, &dee_id), [Some("BO".into())]);
        for x in d {
            let _ = x.stopping.send(true);
        }
    }

    /// `identity.md#contested-identities`: a contact this device knows to
    /// be contested is said so wherever they are listed, in words a window
    /// shows as they are, in `contacts` (with which it is), `conversations`
    /// and `group-members`; and a member who is a contact is given with the
    /// name this person introduces them as (interface round of 2026-12-09).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_contested_contact_is_said_so_wherever_they_are_listed() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let ana = a_daemon(dirs[0].path()).await;
        let (bo, contest, _) = a_daemon_and_its_contest(dirs[1].path()).await;
        let bo_id = id_of(&bo);
        let code = invite(&bo, None, Some("Bo"), Regard::default(), None)
            .unwrap()
            .code;
        let met = account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        accept(&ana, &code, Some("Bobby"), Regard::default(), met, false)
            .await
            .unwrap();
        until_listed(&ana, &bo_id).await;
        let bo_ref = hex::encode(&bo_id[..8]);
        set_public_name(&ana, Ref::Typed(&bo_ref), "Robert").unwrap();
        let g = crate::groups::create(
            &ana,
            "Choir",
            &[crate::api::typed::Reference::Typed(bo_ref.clone())],
            false,
        )
        .unwrap()
        .group;
        let members = |d: &Arc<Daemon>| {
            let a = crate::api::GroupMembersArgs {
                group: Some(crate::api::typed::Reference::Typed(hex::encode(g))),
                ..crate::api::GroupMembersArgs::new()
            };
            let d = d.clone();
            async move { asked(&d, a).await.members }
        };
        // nothing said while nothing is known
        let listed = asked(&ana, crate::api::ContactsArgs::new()).await.contacts;
        let c = listed
            .iter()
            .find(|c| c.identity == crate::api::short_id(&bo_id))
            .unwrap();
        assert_eq!((&c.untrusted, c.contested, c.frozen), (&None, None, None));
        let m = members(&ana).await;
        let m = m
            .iter()
            .find(|m| m.id == crate::api::short_id(&bo_id))
            .unwrap();
        assert_eq!(m.untrusted, None);
        assert_eq!(m.public_name.as_deref(), Some("Robert"));

        // Ana's device learns of Bo's contest
        let mut his = bo.core().identity.as_ref().unwrap().all_entries();
        his.extend(contest);
        ana.core().ingest_other(bo_id, &his).unwrap();
        assert_eq!(ana.core().untrusted(&bo_id), Some(Untrusted::Contested));
        let said = Untrusted::Contested.said_of("Bobby");
        let listed = asked(&ana, crate::api::ContactsArgs::new()).await.contacts;
        let c = listed
            .iter()
            .find(|c| c.identity == crate::api::short_id(&bo_id))
            .unwrap();
        assert_eq!(
            (c.untrusted.as_deref(), c.contested, c.frozen),
            (Some(said.as_str()), Some(true), None)
        );
        let talks = asked(&ana, crate::api::ConversationsArgs::new())
            .await
            .conversations;
        let t = talks
            .iter()
            .find(|t| t.id == crate::api::short_id(&bo_id))
            .unwrap();
        // which, as `contacts` says it (D276)
        assert_eq!(
            (t.untrusted.as_deref(), t.contested, t.frozen),
            (Some(said.as_str()), Some(true), None)
        );
        let m = members(&ana).await;
        let him = m
            .iter()
            .find(|m| m.id == crate::api::short_id(&bo_id))
            .unwrap();
        assert_eq!(
            (him.untrusted.as_deref(), him.contested, him.frozen),
            (Some(said.as_str()), Some(true), None)
        );
        // and nothing of Ana's own row
        let me = m.iter().find(|m| m.you).unwrap();
        assert_eq!(
            (&me.untrusted, me.contested, me.frozen),
            (&None, None, None)
        );
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// D148: `contacts`, asked for `seen`, lists after the contacts
    /// everyone this device remembers having seen, each marked as no
    /// contact, with the groups it saw them in; never this person, nor a
    /// contact twice. Asked without it, only contacts. It pages as ever,
    /// in one order, and by name it says the same (`control::typed`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn contacts_can_list_everyone_seen_marked_as_no_contact() {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let ana = a_daemon(dirs[0].path()).await;
        let bo = a_daemon(dirs[1].path()).await;
        let bo_id = id_of(&bo);
        let code = invite(&bo, None, Some("Bo"), Regard::default(), None)
            .unwrap()
            .code;
        let met = account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        accept(&ana, &code, Some("Bobby"), Regard::default(), met, false)
            .await
            .unwrap();
        until_listed(&ana, &bo_id).await;
        // Cy, no contact of Ana's, is in a group she holds; Dee only
        // gave herself a name this device saw
        let cy = cardinal_identity::DeviceKeys::generate();
        let cardinal_identity::Created { log: cy_log, .. } =
            cardinal_identity::IdentityLog::create_with(
                cardinal_crypto::RecoveryPhrase::from_entropy(&[80; 32]),
                &cy,
                cardinal_crypto::HybridKeyPair::generate(),
            )
            .unwrap();
        let cy_id = cy_log.id();
        let cy_entries: Vec<Vec<u8>> = cy_log.entries().map(|e| e.encode()).collect();
        let dee_id = [0xdd; 32];
        let bo_ref = hex::encode(&bo_id[..8]);
        let g = crate::groups::create(
            &ana,
            "Choir",
            &[crate::api::typed::Reference::Typed(bo_ref)],
            false,
        )
        .unwrap()
        .group;
        {
            let mut core = ana.core();
            core.ingest_other(cy_id, &cy_entries).unwrap();
            core.add_to_space(&g, &[cy_id], cardinal_space::group::WRITER)
                .unwrap();
            use crate::core::Heard;
            core.saw_self_name(&cy_id, "Cy", Heard::Hello);
            core.saw_self_name(&dee_id, "Dee", Heard::Invitation);
        }
        let short = crate::api::short_id;
        // without `seen`, contacts alone
        let only = asked(&ana, crate::api::ContactsArgs::new()).await.contacts;
        assert_eq!(
            only.iter().map(|c| c.identity).collect::<Vec<_>>(),
            [short(&bo_id)]
        );
        assert_eq!((only[0].not_contact, &only[0].seen_in), (None, &None));
        // with it, everyone seen after them, by name
        let all = |after: Option<u64>, limit: Option<u64>| {
            let a = crate::api::ContactsArgs {
                seen: Some(true),
                after,
                limit,
                ..crate::api::ContactsArgs::new()
            };
            let ana = ana.clone();
            async move { asked(&ana, a).await }
        };
        let listed = all(None, None).await.contacts;
        let ids: Vec<[u8; 8]> = listed.iter().map(|c| c.identity).collect();
        assert_eq!(ids, [short(&bo_id), short(&cy_id), short(&dee_id)]);
        assert_eq!(listed[0].name, "Bobby");
        assert_eq!(listed[0].not_contact, None);
        let c = &listed[1];
        assert_eq!(
            (c.name.as_str(), c.own, c.suggested.as_deref()),
            ("Cy", false, Some("Cy"))
        );
        assert_eq!(
            (c.not_contact, c.trusted, c.refused),
            (Some(true), false, false)
        );
        let seen_in = c.seen_in.as_ref().unwrap();
        assert_eq!(seen_in.len(), 1);
        assert_eq!(
            (seen_in[0].group, seen_in[0].group_name.as_str()),
            (g, "Choir")
        );
        let d = &listed[2];
        assert_eq!((d.name.as_str(), d.not_contact), ("Dee", Some(true)));
        assert_eq!(d.seen_in, None);
        // a page at a time, in the same order
        let mut paged = Vec::new();
        let mut after = None;
        loop {
            let page = all(after, Some(1)).await;
            assert_eq!(page.contacts.len(), 1);
            paged.push(page.contacts[0].identity);
            if !page.more {
                break;
            }
            after = page.next;
        }
        assert_eq!(paged, ids);
        for x in [ana, bo] {
            let _ = x.stopping.send(true);
        }
    }

    /// `names`, as a window asks it, by `who` and nothing else: the reply,
    /// or why not.
    async fn names_of_ref(
        d: &Arc<Daemon>,
        who: crate::api::typed::Reference,
    ) -> Result<crate::api::NamesReply, String> {
        use crate::api::typed::Ask;
        let msg = crate::api::NamesArgs {
            who: Some(who),
            ..crate::api::NamesArgs::new()
        }
        .encode()
        .unwrap();
        let bytes = crate::control::typed::reply(d, &msg).await.unwrap();
        crate::api::typed::read_reply::<crate::api::NamesArgs>(&bytes)
            .unwrap()
            .map_err(|e| e.why)
    }

    /// An identity with a log of its own, which this device holds, as one
    /// it has met would be: `seed` makes it.
    fn someone_held(d: &Daemon, seed: u8) -> [u8; 32] {
        let keys = cardinal_identity::DeviceKeys::generate();
        let cardinal_identity::Created { log, .. } = cardinal_identity::IdentityLog::create_with(
            cardinal_crypto::RecoveryPhrase::from_entropy(&[seed; 32]),
            &keys,
            cardinal_crypto::HybridKeyPair::generate(),
        )
        .unwrap();
        let entries: Vec<Vec<u8>> = log.entries().map(|e| e.encode()).collect();
        d.core().ingest_other(log.id(), &entries).unwrap();
        log.id()
    }

    /// D148, as amended: listing everyone seen is for telling who is who,
    /// so `names` answers of anyone `contacts` lists with `seen`, by the
    /// start of their identity, and a row says where they were seen
    /// beyond groups. Cy was only heard in a hello; Bo, Ana's contact,
    /// introduced Dee through the Choir and nothing else of Dee's is here.
    /// Eve is only a member of an application's space Ana holds, and is
    /// not counted as seen. Fay is a contact Ana refused: she stays hidden
    /// from the list, and `names` says of her what it said before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn names_answers_of_anyone_seen_and_rows_say_where() {
        use crate::api::typed::Reference;
        let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
        let ana = a_daemon(dirs[0].path()).await;
        let bo = a_daemon(dirs[1].path()).await;
        let fay = a_daemon(dirs[2].path()).await;
        let (bo_id, fay_id) = (id_of(&bo), id_of(&fay));
        let met = || account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        for (x, theirs, petname) in [(&bo, "Bo", "Bobby"), (&fay, "Fay", "Auntie")] {
            let code = invite(x, None, Some(theirs), Regard::default(), None)
                .unwrap()
                .code;
            accept(&ana, &code, Some(petname), Regard::default(), met(), false)
                .await
                .unwrap();
        }
        until_listed(&ana, &bo_id).await;
        until_listed(&ana, &fay_id).await;
        set(&ana, Ref::Typed("Auntie"), "refuse").unwrap();
        let bo_ref = hex::encode(&bo_id[..8]);
        let g = crate::groups::create(&ana, "Choir", &[Reference::Typed(bo_ref)], false)
            .unwrap()
            .group;
        let (cy_id, dee_id) = ([0xc1; 32], [0xd1; 32]);
        let eve_id = someone_held(&ana, 81);
        {
            let mut core = ana.core();
            use crate::core::Heard;
            core.saw_self_name(&cy_id, "Cy", Heard::Hello);
            core.saw_self_name(&fay_id, "Fay at the door", Heard::Hello);
            let app = core.create_app_space([0xa7; 32], Vec::new()).unwrap();
            core.add_to_space(&app, &[eve_id], cardinal_space::group::WRITER)
                .unwrap();
        }
        // Bo introduces Dee to Ana, through the Choir, in their space
        until_listed(&bo, &id_of(&ana)).await;
        let with_ana = bo
            .core()
            .contacts()
            .into_iter()
            .find(|c| c.identity == id_of(&ana))
            .unwrap()
            .space;
        let op = relationship::create_introduction(
            &bo_id,
            &dee_id,
            Some("Dee from work"),
            Some("Dee"),
            None,
            Some(&g),
            None,
        );
        bo.write_and_push(&with_ana, vec![op]).unwrap();
        for _ in 0..200 {
            if ana.core().people_seen().contains(&dee_id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let short = crate::api::short_id;
        let listed = asked(
            &ana,
            crate::api::ContactsArgs {
                seen: Some(true),
                ..crate::api::ContactsArgs::new()
            },
        )
        .await
        .contacts;
        // not Eve, of an application's space; not Fay, refused
        let ids: Vec<[u8; 8]> = listed.iter().map(|c| c.identity).collect();
        assert_eq!(ids, [short(&bo_id), short(&cy_id), short(&dee_id)]);
        // Cy: heard in a hello, and nowhere else
        let cy = &listed[1];
        assert_eq!((cy.name.as_str(), cy.not_contact), ("Cy", Some(true)));
        let heard = cy.heard.as_ref().expect("where Cy was heard");
        assert_eq!(
            heard
                .iter()
                .map(|p| (p.heard.as_ref(), p.name.as_str()))
                .collect::<Vec<_>>(),
            [("hello", "Cy")]
        );
        assert_eq!((&cy.seen_in, &cy.introduced), (&None, &None));
        // Dee: introduced by Bo through the Choir, and nowhere else
        let dee = &listed[2];
        assert_eq!((dee.name.as_str(), dee.not_contact), ("Dee", Some(true)));
        let introduced = dee.introduced.as_ref().expect("who introduced Dee");
        assert_eq!(
            introduced.as_slice(),
            [crate::api::Met {
                by: Some("Bobby".into()),
                group: Some("Choir".into()),
                how: "introduced".into(),
                via: None,
            }]
        );
        assert_eq!((&dee.seen_in, &dee.heard), (&None, &None));
        // with `all`, Fay is a refused contact's row, and only that
        let all = asked(
            &ana,
            crate::api::ContactsArgs {
                seen: Some(true),
                all: Some(true),
                ..crate::api::ContactsArgs::new()
            },
        )
        .await
        .contacts;
        let fays: Vec<_> = all
            .iter()
            .filter(|c| c.identity == short(&fay_id))
            .collect();
        assert_eq!(fays.len(), 1);
        assert_eq!((fays[0].refused, fays[0].not_contact), (true, None));

        // `names` of Cy, typed as the row gives her id
        let n = names_of_ref(&ana, Reference::Typed(hex::encode(&cy_id[..8])))
            .await
            .unwrap();
        assert_eq!((n.identity, n.contact), (short(&cy_id), false));
        assert_eq!(
            (n.name.as_str(), n.self_given.as_deref()),
            ("Cy", Some("Cy"))
        );
        assert_eq!(n.petname, None);
        assert_eq!(
            n.past_names
                .iter()
                .map(|p| (p.heard.as_ref(), p.name.as_str()))
                .collect::<Vec<_>>(),
            [("hello", "Cy")]
        );
        // by any start of at least 8 hex characters, and not fewer (D180)
        let n = names_of_ref(&ana, Reference::Typed(hex::encode(&cy_id[..4])))
            .await
            .unwrap();
        assert_eq!(n.identity, short(&cy_id));
        let start = &hex::encode(cy_id)[..11];
        assert!(names_of_ref(&ana, Reference::Typed(start.into()))
            .await
            .is_ok());
        let seven = &hex::encode(cy_id)[..7];
        let e = names_of_ref(&ana, Reference::Typed(seven.into())).await;
        assert!(e.is_err(), "{e:?}");
        // of Dee, by the bytes the row gives, and by her identity whole
        let claim = |name: &str| crate::api::Claim {
            by: "Bobby".into(),
            by_id: short(&bo_id),
            name: name.into(),
        };
        for id in [short(&dee_id).to_vec(), dee_id.to_vec()] {
            let n = names_of_ref(&ana, Reference::Id(id)).await.unwrap();
            assert_eq!((n.identity, n.contact), (short(&dee_id), false));
            assert_eq!(n.name, "Dee");
            assert_eq!(n.introduced_as, [claim("Dee from work")]);
            assert_eq!(n.passed_on, [claim("Dee")]);
            assert!(n.groups.is_empty() && n.past_names.is_empty() && n.met.is_none());
        }
        // never by a name, which anyone may claim
        let e = names_of_ref(&ana, Reference::Typed("Dee".into())).await;
        assert!(e.is_err(), "{e:?}");
        // Eve is no one seen here
        let e = names_of_ref(&ana, Reference::Typed(hex::encode(&eve_id[..8]))).await;
        assert!(e.is_err(), "{e:?}");
        // Fay, refused: found as the contact she is, and told as before,
        // with nothing of Ana's for her
        let n = names_of_ref(&ana, Reference::Typed(hex::encode(&fay_id[..8])))
            .await
            .unwrap();
        assert_eq!((n.contact, n.petname.as_deref()), (false, None));
        assert_eq!(
            (n.name.as_str(), n.self_given.as_deref()),
            ("Someone", None)
        );
        // and nothing else (D180): not the name she gave at the door
        assert!(n.past_names.is_empty() && n.met.is_none(), "{n:?}");
        assert!(n.groups.is_empty() && n.public_name.is_none(), "{n:?}");
        for x in [ana, bo, fay] {
            let _ = x.stopping.send(true);
        }
    }

    /// Waits until this person lists `who` as a contact.
    async fn until_listed(d: &Daemon, who: &[u8; 32]) {
        for _ in 0..100 {
            if known(d, who).is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("not listed");
    }
}

// ---- The handlers as they were by name ----
//
// What main had, whole, kept only to show that the typed handlers send the
// same bytes (`control::typed::answering`, `api/same_bytes.rs`), and to
// measure the two. They go with the way by name.

/// `list` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn list_by_name(d: &Daemon, all: bool, seen: bool) -> Json {
    let index = d.core().name_index();
    let connected = d.connected_people();
    let relayed = d.relayed_people();
    let near: HashSet<[u8; 32]> = connected.iter().copied().filter(|w| nearby(d, w)).collect();
    let everyone = d.core().contacts();
    let group_names: Vec<(SpaceId, String)> = {
        let core = d.core();
        let spaces = core.spaces.iter();
        spaces
            .filter_map(|(id, h)| {
                let sp = h.space.as_ref()?;
                (sp.profile() == cardinal_space::group::GROUP)
                    .then(|| (*id, cardinal_space::group::name(sp)))
            })
            .collect()
    };
    let contacts: Vec<Json> = everyone
        .iter()
        // a recovery's relationship is no contact (`guardians.rs`)
        .filter(|c| c.recovery_of.is_none())
        .filter(|c| all || !c.refused)
        .map(|c| {
            let recovered = recovered_note(d, &c.identity, &c.petname);
            let untrust = crate::names::untrust(&d.core(), &c.identity, &c.petname);
            let suite = d.core().space_suite_number_of(&c.space);
            let move_to = d.core().move_to(&c.space);
            let unreached = crate::recovering::unreached(d, c);
            let added_by = unreached.then(|| d.core().recorded_by(c)).flatten();
            let picture = crate::names::picture(d, c);
            let v = json!({
                "own_picture": crate::names::picture_own(c, &picture),
                "their_picture": crate::cards::gives(d, c),
                "move_to": move_to,
                "unreached": unreached.then_some(true),
                "added_by": added_by,
                "untrusted": untrust.text,
                "contested": untrust.contested,
                "frozen": untrust.frozen,
                "recovered": recovered.as_ref().map(|r| r.text.clone()),
                "recovered_seen": recovered.as_ref().and_then(|r| r.seen),
                "recovered_new_guardians": recovered.as_ref().map(|r| r.new_guardians),
                "recovered_delay": recovered.as_ref().map(|r| r.delay),
                "met": c.met.as_ref().map(|m| met_json_by_name(m, &everyone, &group_names)),
                "identity": hex::encode(&c.identity[..8]),
                "trusted": c.regard.trusted,
                "introductions": c.regard.introductions,
                "refused": c.refused,
                "category": c.category,
                "connected": connected.contains(&c.identity),
                "relayed": relayed.contains(&c.identity),
                "nearby": near.contains(&c.identity),
                "unreadable": unreadable_by_name(d, c),
                "public_name": c.public_name,
                "same_name": crate::names::warning_by_name(
                    crate::names::warning_for(&index, &c.identity, &[&c.petname]),
                ),
                "met_device_removed": d.core().met_device_removed(c).then_some(true),
                "suite": suite,
            });
            {
                let mut v = v;
                if let Some(o) = v.as_object_mut() {
                    o.extend(crate::names::shown_by_name(d, c));
                }
                v
            }
        })
        .collect();
    let mut contacts = contacts;
    if seen {
        for p in people_seen(d) {
            let seen_in: Vec<Json> = p
                .seen_in
                .iter()
                .map(|g| json!({"group": hex::encode(g.group), "group_name": g.group_name, "name": g.name}))
                .collect();
            let n = d.core().names_of(&p.identity);
            let introduced: Vec<Json> = introduced(&n)
                .iter()
                .map(|m| met_json_by_name(m, &everyone, &group_names))
                .collect();
            let heard: Vec<Json> = n
                .past_self_given
                .iter()
                .map(|s| {
                    let heard = match s.heard {
                        crate::core::Heard::Hello => "hello",
                        crate::core::Heard::Invitation => "invitation",
                        crate::core::Heard::Card => "card",
                    };
                    json!({"first_seen": s.first_seen_ms, "heard": heard, "name": s.name,
                        "space": Option::<String>::None,
                        "old_devices": s.old_devices.then_some(true)})
                })
                .collect();
            contacts.push(json!({
                "untrusted": p.untrust.text,
                "contested": p.untrust.contested,
                "frozen": p.untrust.frozen,
                "identity": hex::encode(&p.identity[..8]),
                "trusted": false,
                "introductions": true,
                "refused": false,
                "category": "",
                "connected": connected.contains(&p.identity),
                "relayed": relayed.contains(&p.identity),
                "nearby": near.contains(&p.identity),
                "same_name": crate::names::warning_by_name(
                    crate::names::warning_for(&index, &p.identity, &[&p.name]),
                ),
                "name": p.name,
                "own": false,
                "suggested": p.suggested,
                "not_contact": true,
                "seen_in": (!seen_in.is_empty()).then_some(seen_in),
                "introduced": (!introduced.is_empty()).then_some(introduced),
                "heard": (!heard.is_empty()).then_some(heard),
                "old_devices": n.old_devices.then_some(true),
            }));
        }
    }
    json!({"contacts": contacts})
}

/// `unreadable` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn unreadable_by_name(d: &Daemon, c: &ContactRecord) -> Option<String> {
    let keys: Vec<[u8; 32]> = {
        let core = d.core();
        let o = core.others.get(&c.identity)?;
        let st = o.log.state();
        // A log this software cannot check (D112): said so, by name.
        if st.unknown_base.is_some() {
            return Some(cannot_check(&c.petname));
        }
        // Nor one whose devices named two bases at once (D152).
        if st.base_undecided {
            return Some(base_undecided(&c.petname));
        }
        st.keys.values().map(|k| k.key).collect()
    };
    let name = format!("One of {}'s devices", c.petname);
    keys.iter()
        .find_map(|k| d.unreadable.json(k, &name))
        .and_then(|v| v["says"].as_str().map(str::to_owned))
}

/// `met_json` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn met_json_by_name(
    m: &account::Met,
    contacts: &[ContactRecord],
    groups: &[(SpaceId, String)],
) -> Json {
    let how = match m.how {
        account::MET_THEIR_INVITATION => "their invitation",
        account::MET_MY_INVITATION => "your invitation",
        account::MET_INTRODUCED => "introduced",
        // 4, their front door, is retired (D103)
        _ => "unknown",
    };
    let by = m.introducer.map(|i| {
        let c = contacts.iter().find(|c| c.identity == i);
        c.map_or_else(|| account::short_key(&i), |c| c.petname.clone())
    });
    let group = m.group.and_then(|g| {
        groups
            .iter()
            .find(|(id, _)| *id == g)
            .map(|(_, n)| n.clone())
    });
    json!({"how": how, "by": by, "group": group, "via": m.via})
}

/// `reach_summary` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn reach_summary_by_name(core: &Core, space: &SpaceId) -> Json {
    let t = core.telling(space);
    let names = core.device_names();
    let hosts = core.mailboxes();
    let named: Vec<String> = core
        .me()
        .map(|me| core.reach_of(space, &me))
        .unwrap_or_default()
        .iter()
        .map(|r| {
            let device = hosts.iter().find(|(g, _)| *g.link_key.x25519() == r.host);
            match device {
                Some((_, key)) => names
                    .get(key)
                    .cloned()
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| account::short_key(key)),
                None => hex::encode(&r.host[..4]),
            }
        })
        .collect();
    json!({
        "shared": t.shared,
        "waiting": t.waiting,
        "said_no": t.said_no,
        "named": named,
    })
}

/// `conversations` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn conversations_by_name(d: &Daemon) -> Json {
    let connected = d.connected_people();
    let relayed = d.relayed_people();
    let near: HashSet<[u8; 32]> = connected.iter().copied().filter(|w| nearby(d, w)).collect();
    let mut core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let contacts = core.contacts();
    let mut said_all: HashMap<[u8; 32], (Vec<relationship::Message>, Vec<bool>)> = HashMap::new();
    for c in contacts
        .iter()
        .filter(|c| !c.refused && c.recovery_of.is_none())
    {
        said_all.insert(c.identity, said_in_parts(&mut core, c));
    }
    let mut found: Vec<(Option<u64>, Json)> = contacts
        .iter()
        .filter(|c| !c.refused && c.recovery_of.is_none())
        .map(|c| {
            let (said, read) = said_all.remove(&c.identity).unwrap_or_default();
            let both = said.iter().zip(read);
            let unread = both.filter(|(m, read)| Some(m.author) != me && !read);
            let last = said.last();
            // The author's own clock: it may not pin them to the top.
            let when = last.and_then(|m| m.time).map(|t| t.min(now_ms()));
            let since = core.contact_since(c);
            let when = when.max(since);
            let untrust = crate::names::untrust(&core, &c.identity, &c.petname);
            let conversation = json!({
                "id": hex::encode(&c.identity[..8]),
                "trusted": c.regard.trusted,
                "introductions": c.regard.introductions,
                "connected": connected.contains(&c.identity),
                "relayed": relayed.contains(&c.identity),
                "nearby": near.contains(&c.identity),
                "reach": reach_summary_by_name(&core, &c.space),
                "untrusted": untrust.text,
                "contested": untrust.contested,
                "frozen": untrust.frozen,
                "since": since,
                "unread": unread.count(),
                "last": last.map(|m| json!({
                    "mine": Some(m.author) == me,
                    "text": m.text,
                    "time": m.time,
                })),
            });
            (when, {
                let mut v = conversation;
                if let Some(o) = v.as_object_mut() {
                    o.extend(crate::names::shown_by_name(d, c));
                }
                v
            })
        })
        .collect();
    found.sort_by_key(|(when, _)| std::cmp::Reverse(*when));
    let conversations: Vec<Json> = found.into_iter().map(|(_, c)| c).collect();
    json!({"conversations": conversations})
}

/// `invite` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn invite_by_name(
    d: &Arc<Daemon>,
    address: Option<&str>,
    name: Option<&str>,
    regard: Regard,
    meant_for: Option<&str>,
) -> anyhow::Result<Json> {
    let invitation = invite_with(
        d, address, name, regard, None, None, None, meant_for, None, None, None,
    )?;
    // the suite this service chooses (D206)
    Ok(json!({"code": invitation.to_text(), "suite": 1}))
}

/// `accept` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn accept_by_name(
    d: &Arc<Daemon>,
    code: &str,
    name: Option<&str>,
    regard: Regard,
    met: account::Met,
    recovery: bool,
) -> anyhow::Result<Json> {
    accept_for_by_name(d, code, name, regard, met, recovery, None).await
}

/// `accept_for` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn accept_for_by_name(
    d: &Arc<Daemon>,
    code: &str,
    name: Option<&str>,
    regard: Regard,
    met: account::Met,
    recovery: bool,
    whom: Option<[u8; 32]>,
) -> anyhow::Result<Json> {
    let mut invitation = Invitation::from_text(code.trim())
        .map_err(|_| anyhow::anyhow!("that is not an invitation"))?;
    if invitation.recovery_of == Some(crate::recovering::ANYONE) {
        let whom = whom.ok_or_else(|| {
            anyhow::Error::new(NeedsFor(
                "That invitation is to help someone you guard recover: say whom".to_owned(),
            ))
        })?;
        invitation.recovery_of = Some(whom);
    }
    let me = identity(d)?;
    anyhow::ensure!(
        invitation.recovery_of.is_none() || recovery,
        "that is an invitation to help someone recover; only you, using it yourself, can \
         take it up. Nothing was sent."
    );
    // Neither side of a recovery's relationship is the person recovered.
    anyhow::ensure!(
        invitation.recovery_of != Some(invitation.inviter) && invitation.recovery_of != Some(me),
        "that recovery invitation names its own maker or you; nothing was sent"
    );
    // A recovery invitation is answered only by a guardian of whoever it
    // names, or by a recovery helper; anyone else's device tells its
    // person so and sends nothing back (`identity.md#how-guardians-act`).
    // A guardian answers through their persona for that person (D79),
    // whose service takes it up from here.
    let inside = d.config().this_run.inside();
    match invitation.recovery_of {
        Some(p) if !inside => {
            crate::guardians::may_answer(d, &p)?;
            return crate::guardians::accept_recovery_by_name(d, code, &p).await;
        }
        None if inside => anyhow::bail!("that is not a recovery invitation"),
        _ => {}
    }
    // A helper and a guardian trust each other for the recovery's sake.
    let regard = match invitation.recovery_of {
        Some(_) => Regard {
            trusted: true,
            introductions: false,
        },
        None => regard,
    };
    anyhow::ensure!(invitation.inviter != me, "that invitation is your own");
    anyhow::ensure!(
        !is_refused(d, &invitation.inviter),
        "you have refused whoever made that invitation"
    );
    // A name given that is already another of this person's petnames is
    // refused before anything is sent; any other match is a warning.
    if let Some(petname) = given_name(name) {
        crate::names::own_petname_clash(d, &invitation.inviter, petname)?;
    }
    // A contact already: the session puts the two back in touch, and makes
    // nothing (D109, `contact.md#reaching-a-contact-again`).
    let dialled = dial_invitation(d, &invitation).await;
    // Nobody at the address: they may be in Bluetooth range, advertising
    // the tag the invitation's secret makes (`carriers/ble.md`).
    let s = match dialled {
        Ok(s) => s,
        // a device of Cardinal 0.1 made it, which is silent to this line
        Err(_) if from_line_1(d, &invitation).await => {
            anyhow::bail!("{}", crate::pair::BEFORE_FRESH_START)
        }
        Err(e) => match crate::bluetooth::find_invitation(d, &invitation).await {
            Some(Ok(s)) => s,
            Some(Err(b)) => anyhow::bail!("{e:#}, nor over Bluetooth ({b:#})"),
            None if crate::bluetooth::mode(d) != crate::bluetooth::Mode::Off
                && d.bluetooth.is_on() =>
            {
                anyhow::bail!("{e:#}, nor anyone nearby over Bluetooth")
            }
            None => return Err(e),
        },
    };
    d.on_session(s.clone());
    // Only a name this person gives is their petname: the one the
    // invitation suggests is offered, never chosen for them
    // (`contact.md#accepting`, step 6, D141).
    let petname = given_name(name);
    let exchange = accept_exchange(d, &s, me, &invitation, petname, regard, &met);
    let done = tokio::time::timeout(EXCHANGE_WITHIN, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("they stopped answering"))
        .and_then(|done| done);
    if done.is_err() {
        s.abandon();
    }
    // Nobody answers someone contested: they are told why (D139).
    let done = done.map_err(|e| match own_contest_note(&d.core()) {
        Some(note) => anyhow::anyhow!("{e:#}. {note}"),
        None => e,
    });
    let again = done?;
    let (name, own, suggested) = shown_as(d, &invitation.inviter, petname, &invitation);
    let same_name = crate::names::same_name_by_name(d, &invitation.inviter, &name);
    Ok(json!({
        "again": again.then_some(true),
        "name": name,
        "own": own,
        "recovery_of": invitation.recovery_of.map(hex::encode),
        "suggested": suggested,
        "same_name": same_name,
    }))
}

/// `find` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn find_by_name(d: &Daemon, who: &str) -> anyhow::Result<ContactRecord> {
    let asked = crate::api::reference(who);
    let w = who.to_lowercase();
    let mut contacts = d.core().contacts();
    // a recovery's relationship is no contact (`guardians.rs`)
    contacts.retain(|c| c.recovery_of.is_none());
    let named = |c: &ContactRecord| match asked {
        crate::api::Ref::Id(_) => asked.is_id(&c.identity),
        crate::api::Ref::Typed(_) => {
            c.petname.to_lowercase() == w || hex::encode(&c.identity[..8]) == w
        }
    };
    let mut found = contacts.into_iter().filter(named);
    let who = crate::api::shown(who);
    let contact = found
        .next()
        .ok_or_else(|| anyhow::anyhow!("no contact called {who:?}"))?;
    // A name is what someone suggested, and it may be a name already here.
    // Two nodes for one identity, made at once on two devices, are one
    // contact.
    anyhow::ensure!(
        found.all(|c| c.identity == contact.identity),
        "more than one contact is called {who:?}: give their id instead"
    );
    Ok(contact)
}

/// `listed` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn listed_by_name(d: &Daemon, who: &str) -> anyhow::Result<ContactRecord> {
    let contact = find_by_name(d, who)?;
    anyhow::ensure!(!contact.refused, "you have refused {who}");
    d.rendezvous.use_contact(&contact.identity);
    Ok(contact)
}

/// `reactions_of` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn reactions_of_by_name(m: &relationship::Message, me: Option<[u8; 32]>) -> Vec<Json> {
    // One for each person, the last they gave, however many they wrote, and
    // no longer than this software lets anyone make one.
    let mut theirs: Vec<&relationship::Reaction> = Vec::new();
    for r in &m.reactions {
        match theirs.iter_mut().find(|x| x.author == r.author) {
            Some(x) => *x = r,
            None => theirs.push(r),
        }
    }
    let mut shown: Vec<(String, usize, bool)> = Vec::new();
    for r in theirs {
        let mine = Some(r.author) == me;
        let text: String = r.text.chars().take(MAX_REACTION).collect();
        match shown.iter_mut().find(|(t, ..)| *t == text) {
            Some((_, n, m)) => {
                *n += 1;
                *m |= mine;
            }
            None => shown.push((text, 1, mine)),
        }
    }
    shown
        .into_iter()
        .map(|(text, count, mine)| json!({"text": text, "count": count, "mine": mine}))
        .collect()
}

/// `upto` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn upto_by_name(
    sp: &Space,
    all: &[relationship::Message],
    before: Option<&str>,
) -> anyhow::Result<usize> {
    let Some(b) = before.map(str::trim) else {
        return Ok(all.len());
    };
    let given = matches!(crate::api::reference(b), crate::api::Ref::Id(_));
    let b = crate::api::id_hex(b);
    let id: Option<NodeId> = hex::decode(b).ok().and_then(|v| v.try_into().ok());
    let id = id.or_else(|| {
        if given {
            return None;
        }
        let mut shown = all.iter().filter(|m| hex::encode(m.id).starts_with(b));
        match (shown.next(), shown.next()) {
            (Some(m), None) if !b.is_empty() => Some(m.id),
            _ => None,
        }
    });
    let place = id.and_then(|id| relationship::message_place(sp, &id));
    let place = place.ok_or_else(|| anyhow::anyhow!("there is no message {b} here"))?;
    Ok(relationship::before_place(sp, all, &place))
}

/// `messages` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn messages_by_name(d: &Daemon, who: &str, before: Option<&str>) -> anyhow::Result<Json> {
    let contact = listed_by_name(d, who)?;
    let (space, them) = (contact.space, contact.identity);
    let here = mailbox::written_here(d, &space);
    let unsent = d.mailbox.not_sent(&space, &them, here);
    let mut core = d.core();
    let me = core.identity.as_ref().map(|i| i.id());
    let parts = conversation_parts(&mut core, &space, &them)?;
    let shown_parts: Vec<Json> = parts
        .iter()
        .map(|p| {
            let mut v = json!({"space": hex::encode(p.space)});
            if let Some(q) = p.suite {
                v["suite"] = q.into();
            }
            if let Some(m) = p.messages.first() {
                v["first"] = hex::encode(m.id).into();
            }
            if let Some(c) = p.cut {
                v["cut"] = c.into();
            }
            v
        })
        .collect();
    let open = core.spaces.get(&space).and_then(|h| h.space.as_ref());
    let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let aside = crate::review::set_aside(open);
    let named_aside = crate::review::aside_named(&aside, before.map(crate::api::reference));
    let upto = upto_in_parts(
        &parts,
        before.is_some() && named_aside.is_none(),
        |id, all| {
            let sp = core.spaces.get(id).and_then(|h| h.space.as_ref());
            let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
            upto_by_name(sp, all, before)
        },
    )?;
    let from = parts[..parts.len() - 1]
        .iter()
        .map(|p| p.messages.len())
        .sum();
    let within: Vec<SpaceId> = parts
        .iter()
        .flat_map(|p| std::iter::repeat_n(p.space, p.messages.len()))
        .collect();
    let (all, read): (Vec<relationship::Message>, Vec<bool>) = parts
        .into_iter()
        .flat_map(|p| p.messages.into_iter().zip(p.read))
        .unzip();
    let order = crate::review::in_place(open, &all, from, &aside);
    let cut = crate::review::shown_before(&order, named_aside, upto);
    let counted: Vec<Json> = all
        .iter()
        .zip(read)
        .zip(&within)
        .map(|((m, read), space)| {
            let mine = Some(m.author) == me;
            json!({
                "copy": crate::sent_copies::shown_by_name(&core, space, m),
                "id": hex::encode(m.id),
                "mine": mine,
                "text": m.text,
                "time": m.time,
                "state": mine.then(|| state_of(read, unsent.contains(&m.entry))),
                "reply_to": m.reply_to.map(hex::encode),
                "attachments": m.attachments.iter().map(|a| json!({
                    "name": a.name,
                    "type": a.media_type,
                    "size": BlobRef::from_record(&a.blob).map(|b| b.size).ok(),
                })).collect::<Vec<_>>(),
                "edited": m.edited,
                "reactions": reactions_of_by_name(m, me),
            })
        })
        .collect();
    let marked: Vec<Json> = aside
        .iter()
        .map(|(m, not_theirs)| {
            crate::review::aside_by_name(m, Some(m.author) == me, None, *not_theirs)
        })
        .collect();
    let said: Vec<Json> = order[..cut]
        .iter()
        .map(|s| match *s {
            crate::review::Shown::Counts(i) => counted[i].clone(),
            crate::review::Shown::Aside(j) => marked[j].clone(),
        })
        .collect();
    Ok(json!({"messages": said, "parts": shown_parts}))
}

/// `say` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn say_by_name(
    d: &Arc<Daemon>,
    who: &str,
    text: &str,
    reply_to: Option<&str>,
    attach: &[String],
) -> anyhow::Result<Json> {
    let contact = listed_by_name(d, who)?;
    conversation_soon(d, &contact.space, &contact.identity).await;
    let to = match reply_to {
        Some(id) => Some(message_in_by_name(d, &contact, id)?.id),
        None => None,
    };
    let attachments = encode_attachments(d, &contact.space, attach).await?;
    let space = contact.space;
    let conversation = {
        let core = d.core();
        core.spaces
            .get(&space)
            .and_then(|h| h.space.as_ref())
            .and_then(relationship::conversation)
    };
    let conversation = conversation.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let mut ops = vec![relationship::create_with(
        conversation,
        text,
        to,
        &attachments,
    )];
    ops.extend(relationship::shared_files(&attachments, Some(now_ms())));
    d.write_and_push(&space, ops)?;
    confirm(d, space, contact.identity);
    Ok(json!({"reachable": reachable(d, &contact, text) && attachments.is_empty()}))
}

/// `save_attachment` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn save_attachment_by_name(
    d: &Arc<Daemon>,
    who: &str,
    id: &str,
    index: usize,
    to: &str,
) -> anyhow::Result<Json> {
    let contact = listed_by_name(d, who)?;
    let m = message_in_by_name(d, &contact, id)?;
    let a = m.attachments.get(index);
    let a = a.ok_or_else(|| anyhow::anyhow!("that message has no such attachment"))?;
    let blob = BlobRef::from_record(&a.blob)
        .map_err(|_| anyhow::anyhow!("that attachment cannot be read"))?;
    let to = std::path::PathBuf::from(to);
    let (d, them) = (d.clone(), contact.identity);
    let written = to.clone();
    let size = tokio::task::spawn_blocking(move || -> anyhow::Result<u64> {
        let fetch = crate::fetch::Fetcher::from_contact(&d, Priority::Interactive, them);
        let mut reader = BlobReader::new(&*d.store, &fetch, blob);
        write_new(&written, |out| write_out(&mut reader, out))
    })
    .await??;
    Ok(json!({"path": to, "size": size}))
}

/// `message_in` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn message_in_by_name(
    d: &Daemon,
    contact: &ContactRecord,
    id: &str,
) -> anyhow::Result<relationship::Message> {
    let id = hex::decode(crate::api::id_hex(id)).ok();
    let id = id.and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok());
    let id = id.ok_or_else(|| anyhow::anyhow!("that is not a message"))?;
    let core = d.core();
    let open = core
        .spaces
        .get(&contact.space)
        .and_then(|h| h.space.as_ref());
    let open = open.ok_or_else(|| anyhow::anyhow!("that space is not open yet"))?;
    let all = relationship::messages(open);
    let found = all.into_iter().find(|m| m.id == id);
    found.ok_or_else(|| anyhow::anyhow!("there is no such message"))
}

/// `own_message` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn own_message_by_name(
    d: &Daemon,
    who: &str,
    id: &str,
) -> anyhow::Result<(ContactRecord, relationship::Message)> {
    let contact = listed_by_name(d, who)?;
    let m = message_in_by_name(d, &contact, id)?;
    anyhow::ensure!(
        Some(m.author) == d.core().identity.as_ref().map(|i| i.id()),
        "only what you wrote can be changed"
    );
    Ok((contact, m))
}

/// `edit_message` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn edit_message_by_name(
    d: &Arc<Daemon>,
    who: &str,
    id: &str,
    text: &str,
) -> anyhow::Result<Json> {
    let (contact, m) = own_message_by_name(d, who, id)?;
    anyhow::ensure!(!text.trim().is_empty(), "a message cannot be empty");
    let op = relationship::edit_message(m.id, text);
    d.write_and_push(&contact.space, vec![op])?;
    confirm(d, contact.space, contact.identity);
    Ok(json!({}))
}

/// `delete_message` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn delete_message_by_name(d: &Arc<Daemon>, who: &str, id: &str) -> anyhow::Result<Json> {
    let (contact, m) = own_message_by_name(d, who, id)?;
    d.write_and_push(&contact.space, vec![SpaceOp::delete(m.id)])?;
    confirm(d, contact.space, contact.identity);
    Ok(json!({}))
}

/// `react` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn react_by_name(d: &Arc<Daemon>, who: &str, id: &str, text: &str) -> anyhow::Result<Json> {
    let contact = listed_by_name(d, who)?;
    let m = message_in_by_name(d, &contact, id)?;
    let text = text.trim();
    anyhow::ensure!(
        text.chars().count() <= MAX_REACTION,
        "that is too long for a reaction"
    );
    let me = d.core().identity.as_ref().map(|i| i.id());
    // The one shown is the last of this person's (`reactions_of`); any
    // others, from devices apart, go when this one changes.
    let mine: Vec<&relationship::Reaction> = m
        .reactions
        .iter()
        .filter(|r| Some(r.author) == me)
        .collect();
    let mut ops: Vec<SpaceOp> = Vec::new();
    match (mine.last(), text.is_empty()) {
        (Some(_), true) => ops.extend(mine.iter().map(|r| SpaceOp::delete(r.id))),
        (Some(r), false) => {
            ops.extend(mine[..mine.len() - 1].iter().map(|r| SpaceOp::delete(r.id)));
            if r.text != text {
                ops.push(relationship::set_reaction(r.id, text));
            }
        }
        (None, true) => {}
        (None, false) => ops.push(relationship::create_reaction(m.id, text)),
    }
    if ops.is_empty() {
        return Ok(json!({}));
    }
    d.write_and_push(&contact.space, ops)?;
    confirm(d, contact.space, contact.identity);
    Ok(json!({}))
}

/// `mark_read` as main had it, by name: as [`mark_read`], the journal's
/// position and the courtesy marker, every part of a moved relationship
/// (D224, D237).
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn mark_read_by_name(d: &Arc<Daemon>, who: &str) -> anyhow::Result<Json> {
    let contact = listed_by_name(d, who)?;
    Ok(mark_read_json(mark_contact_read(d, &contact)?))
}

/// `mark_read_in` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub(crate) fn mark_read_in_by_name(
    d: &Arc<Daemon>,
    space: &SpaceId,
    name: &str,
) -> anyhow::Result<Json> {
    Ok(mark_read_json(mark_read_in(d, space, name)?))
}

/// A `mark-read` reply as the by-name interface gives it.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
fn mark_read_json(r: crate::api::MarkReadReply) -> Json {
    match r.why {
        Some(why) => json!({"marked": r.marked, "kept": r.kept, "why": why}),
        None => json!({"marked": r.marked, "kept": r.kept}),
    }
}

/// `invitations` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn invitations_by_name(d: &Daemon) -> Json {
    let all: Vec<Json> = made_in_account(d)
        .iter()
        .map(|m| {
            json!({
                "id": hex::encode(m.record.node),
                "meant_for": m.record.meant_for,
                "name": m.invitation.name,
                "made": m.at,
                "used": m.record.used,
                "uses": 1,
                "hosts_only": !m.record.regard.trusted,
                "outstanding": m.outstanding(),
                "cancelled": m.record.cancelled,
                "expired": m.expired(),
            })
        })
        .collect();
    json!({"invitations": all})
}
