//! Coming back from a contact who stores (`hosts.md#restore`, D333). A
//! person who lost every device types their recovery words on a new one,
//! with the address and key of a device of a contact's that stores for them.
//! That device knows their identity log, so it can tell the words' root key
//! is theirs; the new device adds itself to the log there, and is a device
//! of the contact's from then on, to whom everything stored is given.
//!
//! Which of the sets is the account, nobody but the person can tell: the
//! new device fetches the entries of them all, and it is the one whose
//! genesis passes the three checks (`profiles.md#account`,
//! [`crate::core::Core::account`]).

use std::collections::BTreeSet;
use std::sync::Arc;

use cardinal_crypto::RootKey;
use cardinal_identity::Power;
use cardinal_link::Session;
use cardinal_space::account;
use cardinal_space::grant::{Endpoint, Grant};
use cardinal_sync::{identity_log_label, stored_pieces_label};

use crate::api::{self, Ref};
use crate::core::{short, Core};
use crate::daemon::{Daemon, PeerKind};
use crate::net::{self, Access};

// ---- The contact's side ----

/// The people whose things this device may hold: those it stores for, and
/// those it did and still keeps something of.
fn kept_for(d: &Daemon) -> BTreeSet<[u8; 32]> {
    let here = *d.keys.link.public_key().x25519();
    let mut out: BTreeSet<[u8; 32]> = d.stored.people().into_iter().collect();
    let agreed = crate::storing::stored_for_in(&d.core(), &here);
    out.extend(agreed.iter().filter(|f| f.active).map(|f| f.who));
    out
}

/// Whether this device answers a device it does not know, which may be a
/// new one of someone whose things it keeps.
pub(crate) fn answers(d: &Daemon) -> bool {
    !kept_for(d).is_empty()
}

fn connects(core: &Core, who: &[u8; 32]) -> bool {
    account::connects(&core.contacts(), who)
}

/// The person whose things this device keeps and whose root key this is, as
/// their log says now.
pub(crate) fn whose_root(d: &Daemon, root: &[u8; 32]) -> Option<[u8; 32]> {
    let people = kept_for(d);
    let core = d.core();
    people.into_iter().find(|who| {
        let state = core.others.get(who).map(|o| o.log.state());
        state.is_some_and(|st| !st.frozen && st.power(root) == Some(Power::Root))
            && connects(&core, who)
    })
}

/// Who a device is that proved, in a restore session, that it holds the root
/// key of `who`: once their log lists it, a device of theirs as any.
pub(crate) fn kind(d: &Daemon, who: [u8; 32], link: &[u8; 32]) -> PeerKind {
    let core = d.core();
    if core.me() == Some(who) {
        return PeerKind::Proven;
    }
    if !connects(&core, &who) {
        return PeerKind::Stranger;
    }
    let state = core.others.get(&who).map(|o| o.log.state());
    let device = state.filter(|st| !st.frozen).and_then(|st| {
        let is_it = |l: &cardinal_crypto::HybridPublicKey| l.x25519() == link;
        let mut keys = st.keys.values();
        let k = keys.find(|k| k.link_key.as_ref().is_some_and(is_it))?;
        Some(k.key)
    });
    device.map_or(PeerKind::Returning(who), |k| PeerKind::Contact(who, k))
}

/// The devices of this person that store for a contact, as they are now, for
/// the contact to read off this screen. One that nothing outside reaches is
/// given with its addresses on the networks it is on, for a new device
/// beside it.
pub(crate) fn shown(d: &Daemon, who: Ref<'_>) -> anyhow::Result<Vec<api::Host>> {
    let contact = crate::contacts::find_ref(d, who)?;
    let here = *d.keys.link.public_key().x25519();
    let grants = crate::storing::given_to(&d.core(), &contact.identity);
    anyhow::ensure!(
        !grants.is_empty(),
        "you do not keep {}'s things",
        contact.petname
    );
    let one = |g: Grant| {
        let key = *g.link_key.x25519();
        let mut addresses = printed(&g);
        if addresses.is_empty() && key == here {
            let port = d.endpoint.tcp_addr().map_or(0, |a| a.port());
            let near = crate::addresses::offered_now(d, port);
            addresses = near.iter().map(ToString::to_string).collect();
        }
        let core = d.core();
        let name = core.is_own_device(&key).unwrap_or(d.keys.key());
        let name = core.device_names().get(&name).cloned();
        api::Host {
            name: name.unwrap_or_else(|| hex::encode(&key[..4])),
            addresses,
            key,
            who: None,
        }
    };
    Ok(grants.into_iter().map(one).collect())
}

fn printed(g: &Grant) -> Vec<String> {
    let usable = g.endpoints.iter().filter(|e| e.usable());
    usable.map(Endpoint::to_string).collect()
}

// ---- The person's side ----

/// The devices of contacts that store for this person and are reachable from
/// outside, for the recovery sheet.
pub(crate) fn sheet(d: &Daemon) -> Vec<api::Host> {
    let core = d.core();
    let contacts = core.contacts();
    let mut out = Vec::new();
    for b in crate::storing::stored_by_in(&core) {
        let addresses = printed(&b.grant);
        if addresses.is_empty() {
            continue;
        }
        let who = contacts.iter().find(|c| c.identity == b.who);
        let who = who.map_or_else(|| short(&b.who), |c| c.petname.clone());
        out.push(api::Host {
            name: format!("{who}'s, which keeps your things"),
            addresses,
            key: b.key(),
            who: Some(b.who),
        });
    }
    out
}

/// Brings everything back from a contact's device, on a device that is in
/// the person's log there: every set of entries, the account among them. The
/// contents of files come as they are asked for, as from any that stores.
pub(crate) async fn bring_back(
    d: &Arc<Daemon>,
    at: &str,
    key: &[u8; 32],
    root: &RootKey,
) -> anyhow::Result<()> {
    let me = d.core().me();
    let me = me.ok_or_else(|| anyhow::anyhow!("this device did not join its person"))?;
    let gone = |e: anyhow::Error| {
        anyhow::anyhow!(
            "the connection ended before everything came ({e}). Type the same words, address and \
             key again to go on from there."
        )
    };
    // Nothing here opens a session with a token to that device meanwhile: a
    // newer session would take the place of the one everything comes over.
    let _going = crate::mailbox::turn_at(d, *key).await;
    // A session of its own: the one it joined in closes with the joining.
    let (mut s, addr, _, device) = crate::host::open_restore(d, at, key).await.map_err(gone)?;
    let proved = crate::host::send_proof(&s, root).await.map_err(gone)?;
    anyhow::ensure!(
        proved == Some(me),
        "that device does not know these recovery words; nothing more came back"
    );
    let theirs = s.peer_identity().map(|p| p.identity);
    let theirs = theirs.ok_or_else(|| anyhow::anyhow!("that device did not say who it is"))?;
    while let Err(e) = everything(d, &s, me, theirs).await {
        // The account names them a contact, and this device turns to them by
        // itself, or they to it: the rest comes over the newer session,
        // where it is given as to any device of the person's.
        let replaced = s.close_reason().is_some_and(|r| r.is_replaced());
        let newer = match replaced {
            true => crate::contest::in_place(d, key).await,
            false => None,
        };
        s = newer.ok_or_else(|| gone(e))?;
        tracing::debug!("coming back: going on over the session that took its place");
    }
    anyhow::ensure!(
        d.core().account_id().is_some(),
        "that device keeps nothing that opens with these words. This device is one of yours \
         now; try again with another device that keeps your things."
    );
    d.learn_addr(&device, addr);
    crate::recovering::restored(d);
    d.peers_changed();
    d.housekeeping();
    // the newer session, if it went on over one, stays
    if d.session(key).is_none() {
        s.close("everything came back");
    }
    let d = d.clone();
    tokio::spawn(async move { d.connect_all().await });
    Ok(())
}

/// Brings over `s` what the device of `theirs` holds for `me`, and what the
/// two of them share. What is here already is not brought again. An error
/// is the session ending before all of it came.
async fn everything(
    d: &Arc<Daemon>,
    s: &Session,
    me: [u8; 32],
    theirs: [u8; 32],
) -> anyhow::Result<()> {
    // whose it is, to judge what they wrote and to reach them again
    let log = identity_log_label(&theirs);
    let access = Access::Other(theirs);
    net::reconcile_as(d, s, log, access).await?;
    let not_a_space = [identity_log_label(&me), log, stored_pieces_label(&me)];
    let sets = crate::filling::list(s).await?;
    for set in sets.iter().filter(|x| !not_a_space.contains(&x.label)) {
        if d.core().refuses(&set.label) {
            continue;
        }
        // one that cannot be read whole is no reason to leave out the rest
        if let Err(e) = crate::filling::bring(d, s, set.label).await {
            anyhow::ensure!(!s.is_closed(), e);
            tracing::warn!("bringing back {}: {e:#}", short(&set.label));
        }
    }
    // What the two of them share its person holds as a member, not for this
    // one: their conversation, and the groups both are in.
    for space in crate::recovering::shared_with_unheld(d, &theirs) {
        if let Err(e) = crate::filling::bring(d, s, space).await {
            anyhow::ensure!(!s.is_closed(), e);
            tracing::debug!("{} does not come from there: {e:#}", short(&space));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailbox::going_to;
    use std::time::Duration;

    /// While everything comes back from a device, nothing else here opens a
    /// session with it by a token, as to ask it for a file: that would end
    /// the one it comes over.
    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_else_goes_to_the_device_everything_comes_from() {
        let h = crate::hosting::tests::Two::new().await;
        // it answers nothing
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = silent.local_addr().unwrap().to_string();
        let key = *h.bo_keys.link.public_key().x25519();
        let words = "abandon ".repeat(23) + "art";
        let words = cardinal_crypto::RecoveryPhrase::parse(&words).unwrap();

        let asks = going_to(&h.d, key).unwrap();
        let d = h.d.clone();
        let coming = tokio::spawn(async move {
            let root = words.root_signing_key();
            bring_back(&d, &at, &key, &root).await
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(asks);
        let taken = async {
            while going_to(&h.d, key).is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let taken = tokio::time::timeout(Duration::from_secs(5), taken).await;
        assert!(taken.is_ok(), "it has its turn after what asks now");
        coming.abort();
        assert!(coming.await.is_err());
        assert!(going_to(&h.d, key).is_some(), "and only while it lasts");
    }
}
