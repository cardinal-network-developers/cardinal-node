//! What the person had before they came back with nobody who had their
//! account, turned up later (`profiles.md#an-account-that-turns-up-later`,
//! D341): the old account, and the files and the journal it had. A new
//! account was started, so these are never used as the person's own. Each is
//! listed in the new account while the person has not looked at it, so that
//! every device of theirs holds it; once they have, what they kept is copied
//! into the new one where that lacks it, and it is dropped, its space node
//! deleted. A device drops one whose every space node is deleted, and never
//! fetches it again.

use super::*;
use cardinal_encoding::Value;
use cardinal_space::account::CopiedNode;
use cardinal_space::files::{self, Content, FileKind, Files};
use cardinal_space::{NodeId, SpaceEntry};

/// The folder of the person's files that their old files are put in.
pub const OLD_FILES: &str = "Old files";

/// How long another device waits for the one its person reviewed on to copy
/// what was kept: two that did it at once would each make a copy.
const LEFT_TO_THE_OTHER_MS: u64 = 24 * 3600 * 1000;

/// One file, folder or link of the old files, as it is made again.
struct Wanted {
    name: String,
    what: What,
    node: NodeId,
}

enum What {
    Folder,
    File(Content, u32, Option<u64>),
    Link(String),
}

impl Core {
    /// Of two or more accounts of the person's own, the one in use. One that
    /// turned up is never it, however it came: it was made by a device since
    /// lost, or another lists it, now or once, as turned up. An old device
    /// paired again may have kept its genesis before it had the new one.
    pub(super) fn newest_account<'a>(
        &'a self,
        first: &'a Holder,
        rest: impl Iterator<Item = &'a Holder>,
    ) -> &'a Holder {
        let all: Vec<&Holder> = std::iter::once(first).chain(rest).collect();
        let listed = |id: &SpaceId| {
            let mut others = all.iter().filter(|h| h.id != *id);
            others.any(|h| {
                let sp = h.space.as_ref();
                sp.is_some_and(|sp| !account::space_nodes_ever(sp.state(), id).is_empty())
            })
        };
        let lost = |h: &Holder| {
            let made = h.space.as_ref().and_then(Self::made_by);
            let st = self.identity.as_ref().map(|i| i.state());
            made.zip(st).is_none_or(|(k, st)| st.is_removed(&k))
        };
        let began = |h: &Holder| {
            let sp = h.space.as_ref();
            sp.and_then(|sp| sp.dag().get(&sp.id())?.time())
        };
        all.iter()
            .copied()
            .min_by_key(|h| (listed(&h.id), lost(h), std::cmp::Reverse(began(h)), h.id))
            .unwrap_or(first)
    }

    /// The device that made a space, as its genesis says.
    fn made_by(sp: &Space) -> Option<KeyId> {
        let g: &SpaceEntry = sp.dag().get(&sp.id())?;
        Some(sp.device_of(g))
    }

    /// Whether the person's account was started again after they lost
    /// everything: a device they came back on made it. Only then may an old
    /// one turn up.
    pub fn account_started_again(&self) -> bool {
        let made = self.account().and_then(|h| h.space.as_ref());
        let made = made.and_then(Self::made_by);
        let ident = self.identity.as_ref();
        ident.zip(made).is_some_and(|(i, k)| came_back(&i.log, &k))
    }

    /// Whether `h` is an account, files space or journal of the person's from
    /// before their account was started again. One device makes an account
    /// and the files space with it; a journal may be started by any, and is
    /// old where a removed device made it and the account does not name it.
    pub(super) fn is_old(&self, h: &Holder) -> bool {
        let (Some(me), Some(sp)) = (self.me(), h.space.as_ref()) else {
            return false;
        };
        if ![Profile::ACCOUNT, Profile::FILES, Profile::JOURNAL].contains(&sp.profile())
            || sp.creator() != me
        {
            return false;
        }
        let Some(account) = self.account().filter(|a| a.id != h.id) else {
            return false;
        };
        let theirs = account.space.as_ref().and_then(Self::made_by);
        let made = Self::made_by(sp);
        if made.is_none() || made == theirs {
            return false;
        }
        let removed = |k: &KeyId| {
            let ident = self.identity.as_ref();
            ident.is_some_and(|i| i.state().is_removed(k))
        };
        sp.profile() != Profile::JOURNAL
            || (made.as_ref().is_some_and(removed) && !self.journals_named().contains(&h.id))
    }

    /// The old account, files and journal held here ([`Core::is_old`]).
    pub fn old_spaces(&self) -> Vec<SpaceId> {
        let old = self.spaces.values().filter(|h| self.is_old(h));
        old.map(|h| h.id).collect()
    }

    /// What an old space is called where the person reviews it.
    pub fn old_name(&self, space: &SpaceId) -> Option<&'static str> {
        let h = self.spaces.get(space).filter(|h| self.is_old(h))?;
        Some(match h.profile()? {
            Profile::ACCOUNT => "Your old list of people and groups",
            Profile::FILES => "Your old files",
            _ => "Your old journal",
        })
    }

    /// Whether the account had `space` and let it go: every space node it
    /// ever had for it is deleted, and there was one.
    pub fn was_let_go(&self, space: &SpaceId) -> bool {
        let Some(acc) = self.account().and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let nodes = account::space_nodes_ever(acc.state(), space);
        !nodes.is_empty() && nodes.iter().all(|(_, deleted)| *deleted)
    }

    /// Lists in the account each old space held here that it never listed.
    pub fn list_old(&mut self) -> anyhow::Result<Written> {
        let Some(acc) = self.account().filter(|h| h.space.is_some()) else {
            return Ok(Vec::new());
        };
        let (id, st) = (acc.id, acc.space.as_ref().expect("open").state());
        let ops: Vec<SpaceOp> = self
            .old_spaces()
            .iter()
            .filter(|o| account::space_nodes_ever(st, o).is_empty())
            .map(|o| account::create_space(o, self.old_name(o).unwrap_or_default()))
            .collect();
        self.written_in(&id, ops)
    }

    /// Drops each old space the account let go of.
    pub(super) fn drop_old_unlisted(&mut self) {
        for id in self.old_spaces() {
            if self.was_let_go(&id) {
                tracing::info!("{} was gone through, and is dropped", short(&id));
                self.forget_space(&id);
            }
        }
    }

    /// Whether the person has looked at the old space `id`, and this device
    /// is to copy what they kept.
    fn old_is_due(&self, id: &SpaceId) -> bool {
        let Some(h) = self.spaces.get(id).filter(|h| !h.arriving()) else {
            return false;
        };
        let Some(sp) = h
            .space
            .as_ref()
            .filter(|_| self.awaiting_review(id).is_empty())
        else {
            return false;
        };
        let (me, here) = (self.me(), self.my_signer_in(id));
        let words = sp.dag().log_order().iter().filter_map(|x| sp.dag().get(x));
        let mut words = words.filter(|e| Some(e.author()) == me).filter(|e| {
            let said = |o: &SpaceOp| matches!(o.body(), SpaceOpBody::Keep { reviewed: true, .. });
            e.ops().iter().any(said)
        });
        let long = |t: u64| now_ms().saturating_sub(t) > LEFT_TO_THE_OTHER_MS;
        words
            .next_back()
            .is_some_and(|e| Some(e.signer()) == here || e.time().is_some_and(long))
    }

    /// Takes in each old space the person has gone through: what they kept
    /// is copied where the new one lacks it, and the old one dropped. The
    /// account is the last, so that what it lists of the others is not
    /// listed again. Doing it again after a stop midway copies only what is
    /// missing still.
    pub fn take_in_old(&mut self) -> anyhow::Result<Written> {
        let mut due = self.old_spaces();
        due.retain(|id| self.old_is_due(id));
        due.sort_by_key(|id| self.spaces[id].profile() == Some(Profile::ACCOUNT));
        let mut written = Vec::new();
        for id in due {
            // one whose every entry the person said was not theirs is only
            // dropped
            let stands = self.own_alone(&self.spaces[&id]);
            match self.spaces[&id].profile() {
                Some(Profile::ACCOUNT) if stands => self.copy_old_account(&id, &mut written)?,
                Some(Profile::FILES) if stands => self.copy_old_files(&id, &mut written)?,
                Some(Profile::JOURNAL) if stands => {
                    written.extend(self.absorb_old_journal(&id)?.unwrap_or_default());
                    continue;
                }
                _ => {}
            }
            let acc = self.account().filter(|a| a.space.is_some());
            let acc = acc.ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
            let (acc, st) = (acc.id, acc.space.as_ref().expect("open").state());
            let mut ops: Vec<SpaceOp> = account::space_nodes(st, &id)
                .into_iter()
                .map(SpaceOp::delete)
                .collect();
            if ops.is_empty() && account::space_nodes_ever(st, &id).is_empty() {
                // listed first, so that its going is known everywhere
                ops.push(account::create_space(&id, ""));
                written.extend(self.written_in(&acc, ops)?);
                continue;
            }
            written.extend(self.written_in(&acc, ops)?);
            tracing::info!("what was kept of {} is copied; it is dropped", short(&id));
            self.forget_space(&id);
        }
        Ok(written)
    }

    fn written_in(&mut self, space: &SpaceId, ops: Vec<SpaceOp>) -> anyhow::Result<Written> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        let done = self.write(space, ops)?;
        Ok(done.into_iter().map(|(_, b)| (*space, b)).collect())
    }

    fn copy_old_account(&mut self, old: &SpaceId, written: &mut Written) -> anyhow::Result<()> {
        let acc = self
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        let state = |id: &SpaceId| self.spaces[id].space.as_ref().expect("open").state();
        let groups = account::copy_lacking(state(old), state(&acc));
        let name = match (
            account::self_node(state(&acc)),
            account::self_node(state(old)),
        ) {
            (Some((node, now)), Some((_, was))) if now.is_empty() && !was.is_empty() => {
                Some(account::set_field(node, 1, was))
            }
            _ => None,
        };
        written.extend(self.written_in(&acc, name.into_iter().collect())?);
        // each node made first, then what goes under it, as its id is known
        let mut made: Vec<Vec<NodeId>> = vec![Vec::new(); groups.len()];
        let mut at = 0;
        loop {
            let next = |(g, group): (usize, &Vec<CopiedNode>)| {
                let n = group.get(at)?;
                let parent = n.under.map_or(ROOT, |u| made[g][u]);
                Some((g, n.create(parent)))
            };
            let (of, ops): (Vec<usize>, Vec<SpaceOp>) =
                groups.iter().enumerate().filter_map(next).unzip();
            if ops.is_empty() {
                return Ok(());
            }
            let nodes = self.create_all(&acc, ops, written)?;
            for (g, node) in of.into_iter().zip(nodes) {
                made[g].push(node);
            }
            at += 1;
        }
    }

    /// Writes `creates`, `create`s all, and gives the id of each node made.
    fn create_all(
        &mut self,
        space: &SpaceId,
        creates: Vec<SpaceOp>,
        written: &mut Written,
    ) -> anyhow::Result<Vec<NodeId>> {
        let mut nodes = Vec::with_capacity(creates.len());
        for ops in split_ops(creates) {
            let n = ops.len();
            let (entry, bytes) = self.write_entry(space, ops)?;
            nodes.extend((0..n).map(|i| files::created_node(&entry, i)));
            written.push((*space, bytes));
        }
        Ok(nodes)
    }

    /// Puts the old files in a folder of the new, [`OLD_FILES`]: every
    /// folder, link and file as it was last, each version of one in conflict
    /// as the file it was shown as. Their content is not copied: the new
    /// files name the same pieces. What the folder has already is left.
    fn copy_old_files(&mut self, old: &SpaceId, written: &mut Written) -> anyhow::Result<()> {
        let new = self
            .files_id()
            .ok_or_else(|| anyhow::anyhow!("your files are not here yet"))?;
        if self.wanted_in(old, &ROOT).is_empty() {
            return Ok(());
        }
        let top = Wanted {
            name: OLD_FILES.to_owned(),
            what: What::Folder,
            node: ROOT,
        };
        // folder by folder, all those as deep at once
        let mut level: Vec<(NodeId, Vec<Wanted>)> = vec![(ROOT, vec![top])];
        while !level.is_empty() {
            let mut below: Vec<(NodeId, NodeId)> = Vec::new();
            let mut creates: Vec<SpaceOp> = Vec::new();
            let mut folders: Vec<Option<NodeId>> = Vec::new();
            for (into, wanted) in &level {
                let there = self.wanted_in(&new, into);
                for w in wanted {
                    let folder = matches!(w.what, What::Folder);
                    if let Some(t) = there.iter().find(|t| same(t, w)) {
                        if folder {
                            below.push((t.node, w.node));
                        }
                        continue;
                    }
                    creates.push(match &w.what {
                        What::Folder => files::create_folder(*into, &w.name),
                        What::File(c, mode, at) => {
                            files::create_file(*into, &w.name, c, *mode, *at)
                        }
                        What::Link(to) => files::create_link(*into, &w.name, to),
                    });
                    folders.push(folder.then_some(w.node));
                }
            }
            let made = self.create_all(&new, creates, written)?;
            let made = made.into_iter().zip(folders);
            below.extend(made.filter_map(|(n, was)| Some((n, was?))));
            level = below
                .into_iter()
                .map(|(n, was)| (n, self.wanted_in(old, &was)))
                .filter(|(_, w)| !w.is_empty())
                .collect();
        }
        Ok(())
    }

    /// What a folder of a files space shows, but a file whose content cannot
    /// be read.
    fn wanted_in(&self, space: &SpaceId, folder: &NodeId) -> Vec<Wanted> {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let view = Files::new(sp);
        let one = |e: files::DirEntry| {
            let stat = view.stat(&e.node)?;
            let what = match e.kind {
                FileKind::Folder => What::Folder,
                FileKind::Link => What::Link(stat.target?),
                FileKind::File => {
                    let all = view.content(&e.node);
                    let shown = match e.conflict_version {
                        Some(v) => all.into_iter().find(|x| x.id() == v),
                        None => all.into_iter().last(),
                    };
                    let mode = stat.mode.and_then(|m| u32::try_from(m).ok());
                    What::File(shown?.content?, mode.unwrap_or(0o644), stat.mtime)
                }
                FileKind::Other => return None,
            };
            Some(Wanted {
                name: e.name,
                what,
                node: e.node,
            })
        };
        view.list(folder).into_iter().filter_map(one).collect()
    }
}

/// Whether `there` is `w`, made already.
fn same(there: &Wanted, w: &Wanted) -> bool {
    let value = |c: &Content| -> Value { c.to_value() };
    there.name == w.name
        && match (&there.what, &w.what) {
            (What::Folder, What::Folder) => true,
            (What::File(a, ..), What::File(b, ..)) => value(a) == value(b),
            (What::Link(a), What::Link(b)) => a == b,
            _ => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardinal_crypto::{RecoveryPhrase, RootKey};
    use cardinal_space::account::Regard;

    struct Someone {
        _dir: tempfile::TempDir,
        core: Core,
        root: RootKey,
        words: RecoveryPhrase,
    }

    /// A person, on their first device.
    fn someone() -> Someone {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        let p = crate::setup::prepare(&paths).unwrap();
        let words = RecoveryPhrase::from_entropy(p.phrase().entropy());
        let root = p.phrase().root_signing_key();
        crate::setup::install(&paths, p, &crate::config::Config::default(), "Me").unwrap();
        let keys = Keys::load_or_create(&paths.device_key()).unwrap();
        let core = Core::load(&paths, Arc::new(keys)).unwrap();
        Someone {
            _dir: dir,
            core,
            root,
            words,
        }
    }

    fn all_of(core: &Core, id: &SpaceId) -> Vec<Vec<u8>> {
        let sp = core.spaces[id].space.as_ref().unwrap();
        sp.sealed_entries().map(|(_, s)| s.encode()).collect()
    }

    /// The same person on a new device, who lost everything and came back by
    /// their words with nobody who had their account (`helped.rs`).
    fn back(lost: &Someone) -> Someone {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        let keys = Arc::new(Keys::load_or_create(&paths.device_key()).unwrap());
        let mut core = Core::load(&paths, keys.clone()).unwrap();
        let me = lost.core.me().unwrap();
        let entries = lost.core.identity.as_ref().unwrap().all_entries();
        core.ingest_identity(&entries, Some(me)).unwrap();
        let (entry, _) = core.add_restoring_device(&me, &lost.words).unwrap();
        core.ingest_identity(&[entry], Some(me)).unwrap();
        let ident = core.identity.as_mut().expect("joined");
        let listed = ident.log.list_space_key(&keys.device).unwrap();
        ident.record_own(&listed).unwrap();
        let gone = lost.core.keys.key();
        let e = ident.log.remove_lost_key(&lost.root, &gone).unwrap();
        ident.record_own(&e).unwrap();
        let new = HybridKeyPair::generate();
        let e = ident.log.set_encryption_key(&lost.root, &new, &ident.enc);
        ident.record_own(&e.unwrap()).unwrap();
        let k = ident.log.open_encryption_key(&keys.device).unwrap();
        ident.enc = ident.log.key_chain(k);
        core.identity_updated();
        let config = crate::config::Config::default();
        crate::setup::create_spaces(&mut core, &keys, &config, "Me").unwrap();
        Someone {
            _dir: dir,
            core,
            root: lost.words.root_signing_key(),
            words: RecoveryPhrase::from_entropy(lost.words.entropy()),
        }
    }

    /// `profiles.md#an-account-that-turns-up-later` (D341): never the
    /// account, reviewed as a space, then what the new one lacks is copied:
    /// contacts, spaces and settings, as they were regarded, but no device,
    /// no placement and no invitation. What the person has or deleted in
    /// the new one stands. Then it is dropped, and is known to have been.
    #[test]
    fn an_old_account_is_reviewed_and_what_the_new_one_lacks_is_copied() {
        let mut was = someone();
        let old = was.core.account_id().unwrap();
        let (ben, cy, dee) = ([1; 32], [2; 32], [3; 32]);
        let (club, choir, band) = ([11; 32], [12; 32], [13; 32]);
        let refused = Regard {
            trusted: false,
            ..Regard::default()
        };
        let ops = vec![
            account::create_contact(&ben, "Benny", &[21; 32], Regard::default()),
            account::create_contact(&cy, "Cy", &[22; 32], refused),
            account::create_contact(&dee, "Dee", &[23; 32], Regard::default()),
            account::create_space(&club, "Garden club"),
            account::create_declined(&choir, "Choir"),
            account::create_space(&band, "Band"),
            account::create_setting("copies", 3u64),
            account::create_setting("theme", "dark"),
            account::create_setting(&account::restore_point_setting(&[9; 32]), true),
        ];
        was.core.write(&old, ops).unwrap();
        let journal = was.core.journal_id().unwrap();
        let files = was.core.files_id().unwrap();
        let folder = vec![files::create_folder(ROOT, "photos")];
        was.core.write(&files, folder).unwrap();

        let mut now = back(&was);
        let account = now.core.account_id().unwrap();
        assert!(now.core.account_started_again());
        assert!(!was.core.account_started_again());
        let ops = vec![
            account::create_contact(&ben, "Ben", &[31; 32], Regard::default()),
            account::create_setting("theme", "light"),
            account::create_space(&band, "Band"),
        ];
        let made = now.core.write(&account, ops).unwrap();
        let band_node = files::created_node(&made[0].0, 2);
        let gone = vec![SpaceOp::delete(band_node)];
        now.core.write(&account, gone).unwrap();

        // it turns up
        for id in [old, files, journal] {
            let all = all_of(&was.core, &id);
            now.core.ingest_space(id, &all).unwrap();
        }
        assert_eq!(now.core.account_id(), Some(account));
        assert_ne!(now.core.files_id(), Some(files));
        let mut held = now.core.old_spaces();
        held.sort();
        let mut want = vec![old, files, journal];
        want.sort();
        assert_eq!(held, want);
        assert_eq!(now.core.contacts().len(), 1);
        now.core.list_old().unwrap();
        assert!(now.core.list_old().unwrap().is_empty(), "listed once");
        assert_eq!(now.core.account_id(), Some(account));
        assert!(now.core.take_in_old().unwrap().is_empty(), "not looked at");

        // the person keeps the three
        for id in [old, files, journal] {
            now.core.review_keep(&id, &[]).unwrap();
            assert_eq!(now.core.account_id(), Some(account), "never the account");
            assert_ne!(now.core.files_id(), Some(files));
        }
        now.core.take_in_old().unwrap();
        assert!(now.core.old_spaces().is_empty());
        for id in [old, files, journal] {
            assert!(!now.core.spaces.contains_key(&id) && now.core.was_let_go(&id));
        }
        let st = now.core.account().unwrap().space.as_ref().unwrap().state();
        let mut people: Vec<(String, bool)> = account::contacts(st)
            .into_iter()
            .map(|c| (c.petname, c.regard.trusted))
            .collect();
        people.sort();
        let trusted = Regard::default().trusted;
        let one = |n: &str, t: bool| (n.to_owned(), t);
        assert_eq!(
            people,
            [one("Ben", trusted), one("Cy", false), one("Dee", trusted)]
        );
        let spaces = account::spaces(st);
        let of = |id: &SpaceId| spaces.iter().find(|r| r.space == *id);
        assert!(of(&club).is_some_and(|r| !r.declined));
        assert!(of(&choir).is_some_and(|r| r.declined));
        assert!(of(&band).is_none(), "deleted in the new one");
        let settings = account::settings(st);
        let set = |n: &str| {
            settings
                .iter()
                .find(|(x, _)| x == n)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(set("copies"), Some(3u64.into()));
        assert_eq!(set("theme"), Some("light".into()));
        assert!(!settings.iter().any(|(n, _)| n.starts_with("restore point")));
        let lost = was.core.keys.key();
        assert!(account::devices(st).iter().all(|d| d.key != lost));
        let placed = spaces.iter().flat_map(|r| &r.placements);
        assert!(placed.into_iter().all(|p| p.device != lost));
        assert_eq!(now.core.journals_named().len(), 1);

        // the old files are in a folder of the new
        let mine = now.core.files_id().unwrap();
        {
            let sp = now.core.spaces[&mine].space.as_ref().unwrap();
            assert!(Files::new(sp).resolve("Old files/photos").is_some());
        }

        // come again, it goes again, and nothing is copied twice
        let all = all_of(&was.core, &old);
        now.core.ingest_space(old, &all).unwrap();
        now.core
            .write(&account, vec![account::create_setting("x", 1u64)])
            .unwrap();
        assert!(!now.core.spaces.contains_key(&old));
        assert_eq!(now.core.contacts().len(), 3);
    }

    /// A stop between the files and the rest leaves nothing twice.
    #[test]
    fn old_files_put_in_twice_are_there_once() {
        let mut was = someone();
        let files = was.core.files_id().unwrap();
        let made = was
            .core
            .write(&files, vec![files::create_folder(ROOT, "letters")])
            .unwrap();
        let folder = files::created_node(&made[0].0, 0);
        let note = Content::Inline(b"dear all".to_vec());
        let ops = vec![
            files::create_file(folder, "a.txt", &note, 0o600, Some(5)),
            files::create_link(folder, "b", "a.txt"),
        ];
        was.core.write(&files, ops).unwrap();
        let mut now = back(&was);
        now.core
            .ingest_space(files, &all_of(&was.core, &files))
            .unwrap();
        now.core.review_keep(&files, &[]).unwrap();
        let mut first = Vec::new();
        now.core.copy_old_files(&files, &mut first).unwrap();
        assert!(!first.is_empty());
        let mut again = Vec::new();
        now.core.copy_old_files(&files, &mut again).unwrap();
        assert!(again.is_empty());
        let mine = now.core.files_id().unwrap();
        let view = Files::new(now.core.spaces[&mine].space.as_ref().unwrap());
        let at = view.resolve("Old files/letters/a.txt").unwrap();
        let stat = view.stat(&at.node).unwrap();
        assert_eq!((stat.mode, stat.mtime), (Some(0o600), Some(5)));
        assert_eq!(view.list_path("Old files/letters").unwrap().len(), 2);
        assert_eq!(view.list_path("").unwrap().len(), 1);
    }
}
