# Deviations and readings of the specification

The specification in `../core` is the authority. This file records every
place where this implementation departs from it, and every place where the
specification was ambiguous and a reading had to be chosen. Each entry
should eventually be resolved by changing either the code or the spec.

## Behind the specification: a space only grows

`../core` changed on its branch `grow-only-spaces` (decisions D56 to D58).
This implementation follows it as far as one space goes: the rules, the
formats, who is a member, and which entries are valid, judged natively one
entry at a time ([Spaces](#spaces-specspacesmd), below), and across two
spaces as far as a group's succession goes. What still differs:

- **No migration.** The formats changed and nothing converts what was
  written before: an id now covers who signed, a genesis names its own
  author with `add_member`, an entry no longer names a membership, and op
  4 is `leave`. Nothing 0.1.12 or earlier wrote is valid here (nor, since
  the fresh start, anything 0.1.31 or earlier wrote). Such a data
  directory is refused whole and left as it is, and has to be set up
  again ([The store's format](#daemon-mount-and-cli-cardinald-cardinal),
  `docs/install.md`, "Upgrading").
- **Succession** is built for groups: the owner writes one to take
  someone out or lower a role, members' devices follow it, count what of
  their person's work it did not carry, and move to the successor that
  stands when two
  conflict ([Succession](#succession-specspacesmdsuccession), below,
  which says what is still missing). A fresh start (`group-start-fresh`,
  D294), a group handed on to a member who agrees (`group-hand-on`,
  `group-take-on`, D293), and what of a removed device's work a
  successor carried (`remove-device` 6, D295) are written since node
  round 1217f ([After a loss](#after-a-loss-d241d247-d252), near its
  end). A relationship is never
  succeeded, as D106 has it; it moves to a stronger suite by a new
  genesis instead (D188, `contact-move`).
- **A member who can no longer be trusted.** A frozen identity's entries
  citing a head past its cut are held (D146; [Spaces](#spaces-specspacesmd),
  "An ambiguous author"), devices open no session with it, it is left out
  of the next epoch this device starts, and this device starts one rather
  than write under an epoch the frozen member began, or one that reached
  it before it learned of the freeze. The owner is told, in `status`, to
  succeed each space they own without it (`succeed_without`), but nothing
  writes the succession by itself (`group-remove` writes one when asked).
  A new epoch is wrapped for no one a frozen member added whom this
  device did not hold as a member when it learned of the freeze (D146,
  amended; `Core::withheld`): it notes, when it first finds an identity
  frozen, the members of each space it holds them in (`freezes.json`),
  and `refresh` names those it leaves out so. **Readings:** an addition
  counts for someone where any valid `add_member` of theirs does, so one
  also added by a member not frozen is wrapped for; whom a genesis names
  is never withheld; a space first held after the freeze was learned held
  no one then, so everyone the frozen member added there is withheld; a
  device that already knew of a freeze when it first ran this version
  notes what it holds then. A member's notice that they are locked out
  offers no yes where they are withheld, as for one frozen or contested.
  `groups` gives each group's frozen members
  who have not left (`frozen`), with whom each added and whether they own
  it, to every member, the owner included.
  A frozen identity has no current encryption key (D154; the vendored
  `current_key` needs `not frozen`), so nothing is sealed to it: making a
  group or a relationship with them, `group-add` and an application's
  share are refused, by this person's name for them ("Ben can no longer
  be trusted: ... Nothing can be sealed to them"; `Core::encryption_key_of`).
  **Reading:** a succession carries no one this device knows to be frozen,
  whoever the owner names (`group-remove` of someone else, a lowered role,
  a recovery's undoing): they are among its `left_out`, as the owner
  succeeding without them (`nothing_is_sealed_to_a_frozen_identity`).
  Before, the successor was sealed to the frozen member's latest key.
  D154 amended: while this person's own identity is frozen (by its own
  log), their devices make no new space (a group, a relationship, an
  application's space, a successor: `Core::no_new_space_while_frozen`)
  and start no new epoch (`rotation_due` is false; a locked-out member's
  rotate is refused). What they have stays readable, and the frozen
  sentence of `writes_wait` says so
  (`a_frozen_person_makes_no_new_space_and_starts_no_new_epoch`).
- **The order a conversation was shown in** (`profiles.md#relationship`,
  D53). A device shows messages in the order they became valid on it, and
  what became valid together in log order. The order is kept for spaces of
  the relationship and group profiles only, as the entry ids in turn in
  `shown.bin` beside the space's entries, appended as they come and not
  synced on each append: what a crash loses of its end becomes valid again
  together, in log order, as on a first sync. An entry a light holder holds
  back takes its place when it is applied. A message with no place (none
  should be left) comes last, in log order.

The specification then answered what building this found (decisions D59 to
D61, and the commits beside them): what an id covers, a reach node that is
never created, and when to rotate. This implementation follows those
answers now, and the readings it had to choose in doing so are recorded
below, each under its section.

## The fresh start (D116 to D128, branch `fresh-start`)

`../core` branch `freeze` holds the author's base-1 freeze decisions, D114
to D129. This branch builds the parts the outside review of the
post-quantum suite cannot change, and does not ship. Each decision is in
its section below:

- **D116, every genesis names the zero base**, a space's as well as an
  identity's ([Spaces](#spaces-specspacesmd)).
- **D118, a genesis of a base this software does not know is held
  unjudged**, whatever its signature records hold ([Encoding](#encoding-specencodingmd)).
- **D119, guardian kinds 12 to 17** ([Guardians](#guardians-specidentitymdrecovery-personas-spechostsmdrestore)).
- **D121, account kinds 8 and 9** are not written (12 is, since D164)
  ([Other people](#other-people-speccontactmd-specprofilesmdrelationship)).
- **D124, bundles cut** ([Sync](#sync-specsyncmd)).
- **D125, an invitation is used once**
  ([Accepting an invitation](#accepting-an-invitation-contactmdaccepting)).
- **D126, the proof of possession names the suite, and a hybrid key holds
  two keys** ([Cryptography](#cryptography-speccryptomd)). The texts that
  go into `derive()` already began `"cardinal 1 "`, and a seal's context
  names the suite through `derive("seal", ...)`, as `crypto.md#derivations`
  says: neither changed (`proposals/fresh-start-notes.md`, question 3).
- **D128, four readings**, all held already; the registry of core kinds
  now names 14 and says 15 to 63 are never used.
- **D136, a space names its suite, and a device lists its space keys**
  (branch `base-suite`). Every space genesis written here names space
  suite 1 by its draft name, `BLAKE3("cardinal draft space suite: 1")`,
  in protocol record field 3; one of this base without field 3, or with
  one that is not 32 bytes, is malformed
  (`a_genesis_with_no_space_suite_is_malformed`); one naming any other
  suite is held unjudged as one of an unknown base is, opened as far as
  the envelope, with the same words
  (`a_genesis_of_an_unknown_suite_is_held_whatever_its_signatures_hold`,
  `a_successor_of_a_suite_this_software_does_not_read_is_not_followed`).
  `add_space_key`, identity op 11, is read and judged as
  `identity.md#space-keys` says (`add_space_key_is_read_and_judged`), and
  every listing is kept in the evaluated state with the space key each key
  has at each head (`space_keys_are_kept_one_for_each_suite`). This
  software reads space suites 1 and 2 (round 1214a): each device lists a
  space key of both, each alone in its entry, at creation, after pairing,
  at restore, on a recovery and at each start where its log lacks one
  (D187, `Daemon::list_own_space_key`). Its suite 2 key is ML-DSA-44 whose
  seed is derived from its suite 1 key's Ed25519 seed
  (`suites::space_2_key_of`), an implementation's choice: nothing new is
  stored, and whoever breaks Ed25519 learns the scalar, not the seed. A
  space entry, of either suite, is checked before it is stored (D207,
  round 1214b): against the key its record names as its author's log held
  here lists it; one that fails is rejected, and one whose key that log
  does not list is not stored (`Error::KeyNotListed`): it leaves the
  holder's set, the author's log is reconciled with the peer, and where
  that log has more the space is reconciled again, which brings the entry
  again (`net::ingest_from`). It is also kept in memory, at most 1 MiB a
  space, and tried again whenever the identity logs change
  (`Holder::retry_unchecked`, `Core::take_late`): entries that came by a
  path that does not reconcile again, as a recovery's given-back sets, or
  whose peer offers them no more, would otherwise wait for good. Entries
  are checked against any listing in the log held, valid or not
  (`IdentityState::space_key_held`): one whose listing is not valid is its
  author's, stored, and stands for no key. Its bytes stay in the append-only file and
  are checked again at each start. A whole history read at a start is
  checked against the logs held (`Space::receive_against`) and judged at
  once. A contact's members' logs are synced before their spaces
  (`Core::labels_with`). An author whose log is held unjudged lists no key
  here, so their entries are not stored until the log is judged (a
  reading: see round-1214b.md). A space's genesis is checked against its
  author's listed key as any entry is (D216, `Holder::rebuild`): until
  the author's log lists it the space is not opened (what came is held
  as it came, and the log is asked for); the space opens, and is told as
  taken late, when the logs change; a genesis whose signature fails is
  dropped. `CARDINAL2_TEST_NO_SPACE_SUITE_2` makes the service stand for
  software without the suite. An identity
  has no space suite (D136, amended 2026-12-09): under this base, an
  identity genesis whose protocol record has field 3 is malformed and
  rejected, and a `set_protocol` whose record has one is read as an op not
  written as its table says, allowed to no key, so its entry is invalid
  and stays in the log, as `identity.md#operations` says of the others.
  That is this base's rule (D153): a record naming a base this software
  does not know is read for its base alone, field 3 unread, so such a
  genesis is held unjudged, and such a `set_protocol`, where it counts,
  holds the whole log as any naming that base does
  (`an_identity_protocol_record_naming_a_suite_is_malformed`). Before, the
  genesis was rejected whatever base it named, and the `set_protocol` was
  invalid.

**Nothing from before is read, and nothing here is read there.** The
store is format 3 (`format.rs`): 0.1.31 and earlier wrote format 2, which
this build refuses before reading anything, in words, and leaves as it
was; they refuse format 3 likewise. Across the fresh start, pairing fails
saying why on this build's side (a proof that verifies only under the
text `"cardinal add key"` is named as from before the fresh start), and
an invitation makes nothing on either side. Where this build is the
inviter it logs why at WARN; where it is the invitee, the release before
ends the session over a log it cannot check, and this side says only that
they did not go on. The release before refuses this build's proofs as it
refuses any bad proof.
The versions tests say so (`crates/cardinal/tests/versions.rs`).

## The simplified specification (D102 to D113)

`../core` simplified the specification on its branch `simplify` (decisions
D102 to D113). This implementation follows it as each section below says;
what it reads, and what it keeps for data written by 0.1.29 and before:

- **D102, no public spaces.** Nothing is public, and nothing written before
  was: what 0.1.29 wrote reads as it did ([Spaces](#spaces-specspacesmd)).
- **D103, nothing for strangers.** No cookie replies, core kind 10
  retired, no front door; restore is the only
  handshake a host takes from an unknown key without a secret
  ([Link](#link-speclinkmd)).
- **D104, no extensions.** The identity and space rules, and the model
  port with its copy of `rules.md`, follow `../core` on `simplify`
  ([Identity](#identity-specidentitymd-modelrulesmd-modelworldpy)).
- **D105, one document, one space.** Children and translations are
  malformed, an approval covers one space, and the interface is at `api` 4
  ([Applications](#applications-specprofilesmdapplications-normative-specappsmdthe-application-interface)).
- **D106, succession is the owner's.** A space with no owner never ends;
  `start` field 7 and `create` field 5 are not written, and are read as
  unknown where 0.1.29 wrote them; nothing is posted again on its own, and
  what a successor did not carry is counted for its author to send again
  ([Succession](#succession-specspacesmdsuccession)).
- **D107, grants between identities.** A person's own host is its device
  node (fields 4 to 6), a grant has one quota (field 9), `register` sends
  no class, kind 8 is retired, tokens do not rotate, and what a host name
  resolved to is remembered ([Hosts](#hosts-spechostsmd)).
- **D108, the local interface is a standard of its own.** References to
  it point at `interface.md` now; nothing else changed.
- **D109, reaching a contact again.** An invitation used between two
  people who are already each other's contacts reconciles their logs and
  the space their contact records name, sets each one's reach node as at
  any time, and ends with `done`: nothing is made, nobody is asked for a
  name, and the use is counted. The genesis carries the answer: an inviter
  with the contact sends the shared space's genesis in place of a new one,
  and an invitee with the contact sent a new one answers with the shared
  one, which the inviter takes, forgetting the space it made. A side with
  no contact record takes the genesis it is given, held already or not,
  with a name from its person. `accept` says `again`, and `watch`
  tells `reached` ([Accepting an
  invitation](#accepting-an-invitation-contactmdaccepting)).
- **D110, whom an invitation was meant for.** `invite` takes `meant_for`
  (`cardinal invite --for NAME`), kept in field 3 of the invitation node
  and never sent. When the invitation makes a contact, the inviter's
  device records that name as the petname, with the name they suggest in
  field 12, and `watch` tells `new contact` with both, so the person can
  keep it or clear it on seeing whom they reached (`contact.md#accepting`,
  step 6). Without one, no petname is recorded. `invitations` shows it
  ([Accepting an invitation](#accepting-an-invitation-contactmdaccepting)).
- **D113, rateless reconciliation with push.** Sync ops 6 and 7 are the
  one way to reconcile; ops 1 and 5 are retired, ignored without ending the
  stream, and their sender noted as running older software (`devices`
  says `old_software`). 0.1.29 and this branch reconcile nothing with each
  other, as D113's Cost says ([Sync](#sync-specsyncmd)). What a notice
  carries still travels between them, and a store 0.1.29 wrote runs here;
  pairing across them does not finish (the joining device never gets the
  account), nor does an offer of a group, so four `versions` tests that do
  so are ignored.

## Encoding (`spec/encoding.md`)

- **How nesting depth is counted**, as `encoding.md#limits` now says it
  (D128): a scalar has depth 0, and a list or record one more than its
  deepest item, and 1 when it holds none. So 32 nested lists are accepted
  and 33 are rejected, whatever the innermost holds
  (`vectors/encoding.json`, "depth 32 (maximum)" and "depth 33"; the
  encoding crate's tests for empty innermost lists).
- **A signed object's body is one canonical record**, as
  `encoding.md#signed-objects` now says it (D128): reading a signed object
  rejects it unless the body decodes as exactly one canonical record. An
  empty signature list is structurally valid; whether the signers suffice
  is the caller's question.
- **A genesis of a base this software does not know** (D118). A signature
  record's lengths, 32 and 64, are suite 1's. Reading an identity entry or
  the inner entry of a sealed space entry, this implementation reads the
  body first: a genesis whose protocol record names a base it does not
  know is held unjudged, whatever its signature records hold, and its
  signatures are not verified. Such an object's id is computed by this
  base's rule over the signature keys' bytes, whatever their lengths
  (`proposals/fresh-start-notes.md`, question 2;
  `the_id_rule_holds_over_keys_of_any_length`). Anything else whose
  signature records are not suite 1's is malformed, as before.
- **What is read of what is held unjudged** (D131, the locks). Of an
  identity log held unjudged, its genesis's kind, that field 1 is absent,
  and its protocol record; of each later entry, its kind, field 1 and
  field 2 (one or more parents), whatever its signature records hold,
  even where it would be a well-formed entry of suite 1: its ops are not
  read (`a_held_log_is_read_by_its_frame_alone`). Of a space genesis held
  unjudged, the sealed entry's fields 0 to 4, the nonce, and of the inner
  entry its kind, field 7 against the sealed field 1, field 8 against the
  hash of the sealed field 4, and its `start`'s protocol record; one whose
  field 7 or 8 does not answer is malformed
  (`a_held_genesis_is_read_by_the_envelope_alone`). Each later sealed
  entry of such a space is read the same way (round 1216e,
  `SealedEntry::read_held`, `Holder::check_held`): opened with the epoch
  key a wrap among the space's entries carries to this device (wraps
  only: a `rotate`'s earlier keys are an op, not the envelope), its nonce
  checked, its inner kind 4 and fields 7 and 8 against the sealed fields
  1 and 4. One that does not answer is malformed: it leaves the set, and
  is neither served nor counted as held (its bytes stay in the
  append-only file and are read and dropped again at each start). One
  whose epoch key no wrap here gives yet waits as it came, and is checked
  when a wrap brings the key (D216). Nothing else of any of them is read
  (`a_later_entry_of_a_held_space_is_read_by_the_envelope_alone`,
  `a_held_spaces_later_entries_are_opened_and_checked`).
- **An object with several signers.** Who signs is settled before anyone
  does (`encoding.md#signed-objects`): `SignedObject::sign_with` takes all
  the keys at once and replaces whatever signatures were there, and there
  is no way to add one signer to an object and keep its id.
- **What fails a check is dropped** (D346). Its sealed id is remembered in
  memory, 4096 for each space, the oldest forgotten first, so a restart
  fetches such an entry once more, which is also when software whose checks
  changed looks again. The bytes stay in the space's log file until the file
  is next rewritten: it is only ever added to.
- **Reading: where a signature that does not verify is refused.** "A
  device that can check it rejects it." Entries and grants are checked
  when they are decoded, so an object with a bad signature is never held
  as an entry. Reading a signed object alone (`SignedObject::decode`)
  checks its shape and not its signatures.

## Cryptography (`spec/crypto.md`)

- **Readings the specification now makes its own**, as chosen here, and so
  no longer listed: a longer `derive` output is BLAKE3's extended output
  (`crypto.md#derivations`); the root key seed is the RFC 8032 private key,
  and a phrase is taken in any case and with any spacing, its checksum
  always required (`identity.md#recovery-phrase`); an ML-KEM encapsulation
  key gets the FIPS 203 check when it arrives (`crypto.md#hybrid-public-keys`);
  `seal` and `open` need not reject an all-zero X25519 result, and a link
  handshake may (`crypto.md#sealing`).
- **A hybrid public key holds only keys 1 and 2** (D126): a record with
  any other key is malformed. Up to 0.1.31 unknown fields were kept, and
  entered the fingerprint.
- **The Ed25519 vectors** (`vectors/ed25519.json`,
  `crypto.md#signature-verification`). ZIP-215's 196 published cases are
  kept as signatures to reject, marked `zip215_alone`: each has a key of
  small order. What only ZIP-215's rules accept under a key that is not of
  small order was made here, 28 cases: 14 with an `R` of small order in
  each of its encodings, six of them not canonical; 7 with an `R` that has
  a part of small order, which only the cofactored equation accepts; and 7
  under a key with a part of small order, which is not a key of small
  order. The check for a key of small order is in `verify`, so it holds
  for every signature: entries, grants, device proofs, proofs of
  possession, and release manifests.
- **Secrets at rest** (D147, `crypto.md#secrets-at-rest`,
  `implementing.md#secrets-under-one-platform-key`; `cardinald/src/secrets.rs`).
  Readings chosen:
  - *Which files are secrets.* `device.key` (signing seed, link key),
    `recovering.json` (the new recovery words of a recovery under way),
    `recovery-words.json` (those words from its finish until the person
    says they wrote them down), and
    each space's `light.bin` and `initial-state.bin`, which hold a state in
    the clear and so the secrets in it (the discovery and presence secrets,
    the keys of blob references, a persona's entropy); the same files in
    the recovery helper's and each guardian persona's store inside the data
    directory, under the same key. The identity's encryption key and the
    epoch keys are never written in the clear (opened from their wraps on
    every start), nor is any chunk or entry. Not counted as secrets, and
    left as they were: a host's mailbox tokens (`mailbox/*/state.json`,
    which let someone leave mail and open nothing), envelopes (sealed),
    and the person's own files (`staging/`, `local/`, `pictures/`), which
    the folder shows in the clear anyway; disk encryption is their answer.
    One list names the secret files (`SECRET_FILES`, `SPACE_FILES`); a file
    not on it cannot be written or read as a secret.
  - *Recovery words that cannot be read.* A move made by an earlier build
    left them behind. They are put right at a start where a key that opens
    them can be found in the platform's store. Otherwise the device starts,
    and `recover` (field 28, `words_unreadable`) and `recover-finish` say
    that they are here and cannot be read; no answer says there are none.
  - *The key and its store.* One random 32-byte key per device. The file
    `secrets` (one line: the store, and what finds the key there; no
    secret) says where it is: `secret-service <id>` (an item in the
    desktop keyring's default collection, attributes `application` =
    `cardinal` and `cardinal-secrets` = id, over D-Bus with a `plain`
    session), `dpapi <hex>` (the key wrapped by DPAPI for this user, with
    a fixed entropy), or `stdin` (the app that starts the service gives
    the key on standard input, 64 hex digits and a newline: the seam for
    the Android Keystore). No derivation: the key is used as it is.
  - *A file under the key* is `cardinal secret\x01`, a random 24-byte
    nonce, and the XChaCha20-Poly1305 ciphertext, with the magic and the
    file's name as associated data. A local file format, not on the wire.
  - *Where the platform cannot keep a key*, the device keeps owner-only
    files, as before: no session bus or no Secret Service (a service
    started at boot), a locked keyring, an OS with neither (macOS and
    others: none is built), or the person's choice (`CARDINAL2_SECRETS=files`
    or `secrets = "files"` in `[daemon]`). `status` gains `secrets` (40):
    `key_in`, or `why` and `disk` (`encrypted`, `not encrypted` or
    `unknown`: dm-crypt under the data directory's mount, followed through
    LVM and other stacked devices, or eCryptfs, on Linux; elsewhere
    `unknown`), and the command line says it whenever secrets are files.
  - *Moving.* At start, secrets kept as files are moved under a key
    wherever a store answers, so a store set up at boot moves the first
    time its service starts in a session; a store under a key moves back
    to files when files are chosen. Each file is written whole before the
    next, and a move cut short is finished at the next start. The old
    blocks of the plain files are not scrubbed (nor could they be on an SSD
    or a copy-on-write file system), and a backup made before still holds
    them.
  - *Strict.* A store under a key does not start when its store answers
    without the key, gives a key that does not open `device.key`, cannot be
    asked here (a store moved to another OS, or `stdin` without the key),
    or when a file is under a key and `secrets` is missing; each says why.
    Only a store that does not answer yet (a keyring not unlocked) is waited
    for, every 5 s, as `implementing.md` says ("a start that waits on the
    platform"): a store moved under the keyring and then started at boot
    waits for its person to sign in.
  - *A device that starts at boot keeps files* (D147, amended again
    2026-12-09). "Set to start before anyone signs in" is a setting of
    this device alone, `starts_at_boot` in `[daemon]` of `config.toml`,
    read before anything is opened; a value that is not `true` or `false`
    refuses to start, as any setting there does. Whether the device helps
    others now (its device node's field 3) has nothing to do with it.
    `cardinal install` sets it when the systemd user service it installs
    starts at boot, which it does only when the user lingers (`loginctl
    show-user` says `Linger=yes`), before it starts the service, and
    restarts a running one so that it moves its secrets out; it never
    clears it. A user service without lingering starts in its person's
    session, where the keyring opens. On Windows the window starts the
    service in its person's session, and on Android the app gives the key
    on standard input: neither starts before anyone signs in, and neither
    sets it. A service the person makes start at boot otherwise (a system
    unit, lingering turned on later) is theirs to say so: `cardinal
    starts-at-boot on|off`, the request `starts-at-boot` (17,
    `on`), which answers whether it is set and the *secrets* record.
    Of the installed service it also turns lingering on, and off again if
    it had turned it on (D376); where that is refused nothing is changed.
    Set, a store under a key moves back to owner-only files at once, with
    the key the service holds, while nothing reads or writes a secret
    file; status says why, `starts at boot`. Cleared, the secrets move
    under a key at once where the person did not choose files and a store
    answers, as the start-time move does: a new key in the store, the
    `secrets` file, then each file whole before the next, while nothing
    reads or writes a secret file (`Secrets::to_key`, round 1216e). A
    store that does not answer leaves them files until a start finds one;
    a move that fails is undone, and one cut short is finished by the next
    start. A key the
    app gives on standard input stays: the app gives it with nobody signed
    in. Set by hand in `config.toml` while secrets are under a key, the
    next start must still open the key to move them out, and waits for the
    keyring once to do it. `cardinal clear` leaves it, as it leaves the
    rest of `config.toml` (`secrets = "files"` among it): clearing the data
    does not change how the service starts. The item stays in the keyring,
    as after `cardinal clear`.
  - *Nothing prompts.* A locked keyring is not asked to unlock with a
    prompt; it is waited for. Removing a store (`cardinal clear`) removes
    `secrets` but leaves the item in the keyring.
  - *Not built:* a TPM (on Linux, systemd's `LoadCredentialEncrypted=`
    would give a service started at boot a key the TPM opens), after which
    a device that starts at boot would keep its secrets under that key, and on
    Android the app's side of the seam (the node is ready).

## CPace (`spec/crypto.md`, `spec/contact.md#pairing`)

- **Draft version.** CPace follows draft-irtf-cfrg-cpace-21 (April 2026),
  the latest at the time of writing, suite `CPACE-RISTR255-SHA512`. The
  draft's appendix A utility vectors and appendix B.3 Ristretto255 vectors
  (generator, shares, K, ISK in both initiator-responder and symmetric
  modes, invalid-point handling) pass in `crates/crypto/src/cpace.rs`.
- **Spec ambiguity: CPace's output is 64 bytes, but contact.md uses `K` as
  a BLAKE3 key** (`BLAKE3.keyed_hash(K, ...)` needs exactly 32 bytes).
  Chose: `K` is the first 32 bytes of ISK, used for the confirmation tag,
  `derive("pair", K)`, and `derive("invite", K)` alike (`Isk::key32`).
- **Spec ambiguity: the CPace channel identifier CI.** contact.md names the
  password, associated data, and session identifier, but not CI. Chose an
  empty CI (the session identifier, from both sides' random values, is
  unique to the attempt). Now in the text.
- **Spec ambiguity: password encoding.** Chose PRS = the UTF-8 bytes of the
  three lowercase words joined by single spaces. The words are ASCII, so
  RFC 8265 preparation changes nothing.

## Implementation notes (not deviations)

- Ed25519 verification uses `ed25519-zebra`, which implements ZIP-215
  exactly: canonical `S` required, non-canonical `A` and `R` accepted, and
  the cofactored equation decides. `vectors/ed25519.json` includes the 196
  small-order ZIP-215 cases (all valid) and non-canonical-`S` rejections.
- ML-KEM-768 uses RustCrypto `ml-kem` 0.3 (final FIPS 203). It passes the
  accumulated known-answer test from Go's `crypto/mlkem` (100 iterations in
  the default test run, 10 000 under `--ignored`). The C2SP/CCTV accumulated
  hashes target the FIPS 203 draft and do not apply.
- The `test-rng` feature of `cardinal-crypto` exposes variants of `seal`,
  ML-KEM encapsulation, and CPace that take their randomness as arguments.
  They exist only for reproducible vectors and must never be enabled in a
  build that ships.

## Blobs (`spec/blobs.md`)

- **Who is served chunks** (`sync.md#blob-transfer`; D81 brought this in
  line, the node had served a contact only this person's attachments and
  shared-folder content in what the two share). Knowing an id is the right
  to fetch it: a person's own devices and every contact with a session get
  whatever this device holds of the ids they ask for, from whatever space
  the reference came in, or none ("send this file to Ben"). A token's
  session, which reaches this device as a host, gets no chunk: a host
  serves token holders only the stored sets the owner allowed, and this
  node keeps none for anyone. Nor does someone not a contact yet.
- **What current state references** (`blobs.md#retention`,
  `fetch::state_blobs`). Every blob reference, found by its shape at any
  depth, in every value a field holds now (each of them where a field is
  in conflict), of every node that is neither deleted nor beneath a
  deleted one, whatever its kind and wherever it is. A device that keeps
  everything fetches all of it: besides the files and attachments it
  shows, the content of kinds it does not know, in its files space from
  its own devices, in a relationship from the other person's, and in a
  group through a member it knows (`fetch::wanted`). A device that keeps
  on demand fetches none of that: nothing there can open it. The hourly
  pass counts all of it as current, so none is freed as an old version,
  and the copy checks sample it with the rest.
  - **Reading: a deleted node.** A deleted node is still a node of the
    state, and "a field of one of its nodes" could take it in. Chose: what
    a deleted node holds, or one beneath it, is not current, as the
    content of a deleted file is not. It is kept as an old version only
    where it is a file's content; see the next.
  - **Old values of kinds nobody knows.** What such a field held before
    is not current, and the hourly pass finds it by its shape in the
    applied entries of any space (D85), so it is freed as an old version
    is.
  - **Reading: a full holder.** Retention here is one setting for the
    device (`retention` in `config.toml`), not one per space.
  - A record that only looks like a reference is fetched like one, and
    stays wanted for as long as nobody has it. In the account space
    nothing is looked for.
- **What waits is live** (`blobs.md#retention`, D340, `core/waiting.rs`). In
  each space, for every author and not only this person: what an entry that
  awaits its author's review names, what a contested author wrote past the
  cut, and what builds on either and is not applied. It is kept, dropped,
  counted for copies, fetched by a device that keeps everything, and stored
  by a host as what is current is; every op is searched at any depth. What a
  review leaves out is an old version from then on, and goes after
  `keep_old`. Before, a device's own store kept what waited, unasked and for
  good, whatever the review said, while a host that stored for the person was
  told to let go of it once `keep_old` was up.
  **Reading:** a succession is one thing here too: where the review of
  either space left it out, neither half waits.
- **Shared files come from the two people's own devices, while online.**
  A device with full retention keeps every file of a shared folder and every
  attachment as they arrive, and one on demand keeps images up to 16 MiB, so
  a person's always-on device soon holds what they were sent. A host keeps no
  copy for someone else, and `storage` `allow` is not used. Their chunks go
  only for want of room, on a device that keeps files on demand. A media type comes from the
  file's ending.
- **Readings the specification now makes its own**, as chosen here, and so
  no longer listed: the gear table has all 256 byte values
  (`blobs.md#chunking`); an empty blob is one empty chunk, `size = 0`,
  `levels = 0` (`blobs.md#chunking`); an index above level 0 is one more
  than the level of the indexes it names, an entry naming an index gives
  the blob bytes beneath it, and an index is keyed and identified as a
  chunk is, under the writer's current epoch (`blobs.md#index`).
- **Reading: which chunks an edit reuses** (`blobs.md#encryption`). A
  commit reuses the chunks of the content the edit replaces, and no other
  file's or version's. It finds them from that content's indexes alone, by
  each new chunk's key under every epoch's convergence secret the device
  holds, the current one first, rather than by a table of plaintext hashes
  (`implementing.md`, "Finding a chunk you already have"). An unchanged
  chunk is then not encrypted again in the same epoch either. What of the
  indexes is not held here is not reused.
- **Reading: index validation.** An index must hold 1 to 3,000 entries;
  unknown fields of indexes and references are ignored. References with
  more than 8 levels are rejected (8 levels of 3,000 exceed 2^92 chunks).

## Sync (`spec/sync.md`)

- **Exchanges (D113).** `cardinal_sync::exchange` holds both sides of an
  exchange as state machines and checks every rule of "Malformed
  exchanges" it can see; the daemon (`cardinald/src/exchange.rs`) drives
  them and makes the choices. The node reproduces sync.md's vectors
  exactly (`crates/sync/tests/vectors.rs`; `vectors/sync.json` holds them
  as data). **Reading: what one message breaks.** A `first` index is
  required with symbols; fields 5 of op 7 and 6 of op 6 must be 1 where
  present (0 is malformed, as "true, or left out" allows nothing else); a
  `push me` message names at least one id; a message with neither symbols
  nor ids, or with both, is malformed. Unknown fields are ignored, as
  everywhere. **Reading: what else is malformed.** An id `decoded` lists
  that the same exchange pushed; a pushed object the opener held when the
  exchange began; a pushed object whose id cannot be had (not an entry of
  the set). An exchange's stream whose first message is op 7 is reset.
- **Reading: how much is sent and asked for.** The opener's first turn is
  an eighth of a round trip of the link (its congestion window, 16 to
  256 KiB) in symbols, 128 at least, or its ids where they cost less (34
  bytes an id against 43 a symbol). The responder weighs `more` (the
  symbols it needs by its estimate of the difference, at least half as
  many again as it has, at least 64, plus a round trip) against `my ids`
  and `your ids`, and asks for a list once it has taken four times the two
  sets' counts in symbols, whether or not the turn has ended. The opener
  sends at most 4 × its count + 4,096 symbols in all; asked for more, it
  resets.
- **Reading: what is checked where an id is peeled.** "Peeled on the wrong
  side" is checked at every peel, and so is that the id goes into the
  symbol it was found in, which the text does not name: a symbol that is
  pure with an id that belongs elsewhere is malformed. Both are checked
  each time a symbol becomes pure, not only when it is peeled. Without the
  first check two ids, each placed where only the other goes, put each
  other back for ever; with both, there are at most as many peels as
  symbols received (`riblt.rs`, `Decoder::decode`).
- **Reading: symbols are not kept.** The daemon codes a set's symbols for
  each exchange (`implementing.md` allows keeping them; the bench keeps
  them, `--kept`). On a LAN with large sets that costs the time D113's
  measurements saved by keeping them.
- **Reading: stripes and caps** (`sync.md#push`). An opener names stripe
  `i` of `k`, where `k` is the open sessions it shares the set with and `i`
  this peer's place among them by key. With several, the cap (field 9) is
  the session's congestion window, 16 KiB to 8 MiB: about a round trip.
  With one, stripe 0 of 1 and the cap is what this side takes unasked from
  that peer, 256 MiB from someone else's device and 4 GiB from its own; so
  field 9 is always given, a push past it is malformed, and "reset and
  open another exchange naming no stripe" never arises.
- **Reading: a slow or costly link** (`sync.md#push`). A device pushes
  nothing, of a stripe or for `push me`, while it does not help others
  (`conditions.rs`, hosts.md's "Devices that help": not plugged in, or on a
  metered network). The link's rate is not measured for sending, so it is
  not used; a phone, which says nothing until its app does, pushes
  nothing.
- **Reading: what is asked to be pushed.** `push me` names what this side
  lacks, at most 16,384 ids, only where the other is the only peer it
  shares the set with; with several, what it lacks goes by `want`, spread.
  What was asked for and did not come is fetched with `want` once the
  other's half has ended.
- **Reading: which ids wait for a push.** "An id one peer listed, whose
  stripe another peer is pushing": read as any exchange's push to this
  device, including the other exchange with the same peer (both sides
  open one), so what one exchange lists is not fetched while the other is
  pushing it. Without this a device with one peer was sent everything
  twice. Listed ids wait at most the patience below.
- **Reading: light holders.** What a push or a `want` asks for is what
  this node can read back: a light holder's set holds the sealed ids of
  what came before its checkpoint, which it neither pushes nor gives, and
  which it lists ([State](#state-specstatemd-specprofilesmd), Light
  holders). While it fetches its whole history back, those ids are out of
  its set, so that reconciling with any holder fetches them like anything
  it lacks.
- **Reading: how long a side waits.** For each message, the larger of 120
  seconds and four round trips: in proportion to the round trip on a long
  link, with a floor for a busy device.
- **Retired ops** (`sync.md#messages`). A stream whose first message is op
  1, 5 or another unknown op is read on, its messages ignored, until the
  peer ends it or is quiet for that patience; an unknown op within an
  exchange is skipped. A peer that sends op 1 or 5 is noted as running
  software from before D113, and so is one that resets an exchange this
  device opened (reason 0, its software giving up) before saying anything:
  what 0.1.29 does with op 6, and the only sign a device being added on
  0.1.29 gives, since it opens nothing until it has the log. The note is
  kept on disk (`old-software`), so `devices` says `old_software` across a
  restart, and is dropped when the peer sends op 6 or 7. `interface.md`
  says "seen ... since this one started": kept, it is said from the
  pairing on, and until the device is seen updated.
- **Reading: spreading `want`s** (`sync.md#fetching-objects`). The daemon
  keeps, per set, each id it lacks, which peers' exchanges showed it
  held there, and which peer is being asked (`cardinal_sync::Spread`).
  Each exchange has a worker that takes ids nobody is being asked for and
  that its peer holds, asks, and takes the answer in. What a peer did not
  give goes back for another holder. When its exchange ends, a worker
  stays while another peer is asked for something its own peer also
  holds, and leaves after. What only a departed peer held is forgotten
  for the next exchange. **Reading: the order, and how much.** Each device
  takes ids in an order of its own (BLAKE3 keyed with a hash of its
  signing key), not ascending, as its blob fetches already do; ids it has
  come to hold meanwhile are left out of a batch. A peer is asked one
  batch of 8 ids at first; while each answer comes within 250 ms beyond
  two round trips, or at least half as fast as the best peer's lately,
  the batch doubles to 256 and then the window doubles to 8 (4 for a
  token's or a stranger's session); an answer that does neither halves
  the batch and leaves one in flight. So "the load follows who answers"
  across devices too: peers fetching the same new entries from one slow
  device ask it for different ones first, and get the rest from each
  other as notices and exchanges show them held. **Reading: when objects
  are taken in.** What comes together is taken in together: what becomes
  valid of it is shown in log order (D53), and the state is worked out
  again once at most. So a worker takes in what came once nothing more is
  to be asked just then, or 16 MiB has come, not after every `want`; it
  reconciles again for missing parents only once its exchange has ended.
- **Spec ambiguity: "list of object bytes".** Chose a list of byte strings,
  each the stored encoding of one object (objects travel as their
  original bytes, `encoding.md#unknown-fields`). An `objects` message is
  packed up to 64 KiB; an object larger than that travels alone.
- **Bundles are cut** (D124). Core kind 12 is retired, the `"bundle"`
  seal context with it; this implementation's partial bundles and their
  vector `bundle_plain` are gone.
- **Notices reach only the devices in touch.** `sync.md#notices` is
  implemented for a person's own devices, which are all a device has
  sessions with here, and to the contacts' devices it has sessions with
  that are entitled to the set: its neighbours among them (see Hosts).
  For a member with no device in touch, what this device wrote is
  deposited in that member's mailbox at the hosts their reach node names
  (`mailbox.rs`, `deliver`): the newest entries that fit, one envelope
  each, and one heads message for the rest. A device that was offline
  catches up by reconciling when it returns.
- **Reading: deposits for every member offline.** `sync.md#members-who-are-offline`
  asks for a deposit for each member believed offline while they are few,
  about eight, and beyond that for about eight chosen at random. Here every
  member believed offline gets one, however many there are.
- **Reading: how long news waits.** `sync.md#notices` lets a device wait a
  moment. Chose 30 ms, long enough to gather what arrives together. A notice
  covering news from two peers goes to both, since each lacks the other's.

## Implementation notes: blobs and sync

- `FsStore` keeps objects at `objects/ab/cd/<64 hex>`, written to `tmp/`
  and hard-linked into place (a link fails if the object exists, so
  concurrent writers never double-count). One process should own a store
  directory: opening it clears `tmp/` and recounts usage by scanning.
  `Fsync::Deferred` (the writer syncs once per blob, in parallel) is the
  intended default for the daemon. Under it a put waits in `tmp/`,
  readable through a pending map, until the sync flushes its data and only
  then links it (`blobs.md#storing`). A put flushes everything waiting once
  256 objects wait, and the daemon flushes what waits every second, so
  chunks read on demand do not stay in `tmp/`. Storing an id again checks
  the length held and replaces a chunk cut short; a reader checks every
  chunk it reads from the store against its id, drops one that fails and
  fetches it again. The `blob` service flushes before it answers for an
  object still waiting.
- `MemSet` keeps sorted blocks of at most 512 ids with lazily rebuilt
  prefix counts, so a position costs a binary search at any set size.
- **Background fetch order** (`cardinald/src/fetch.rs`, `sched.rs`). Each
  device fetches in its own order, with no coordination and nothing on
  the wire: the wanted files, in their natural order, are split into runs
  of about 4 MiB (a few consecutive small files, or about 64 consecutive
  chunks of a larger file), each ranked by BLAKE3 keyed with the device's
  signing key over the run's first object id. Files are listed in their
  groups' rank order and the scheduler asks for the lowest-ranked run it
  holds first; reads through the mount stay in file order. Devices that
  fetch the same new content at once then take different parts from the
  source and much of the rest from each other. That needs fresh "not
  held" answers: an object a device lacked more than 250 ms ago is asked
  of it again before it goes to a device at least twice as slow to
  answer (the 30 s memory alone kept a fast neighbour, asked early while
  it had nothing, out of a short fetch). With a slow source and two fast
  devices fetching 84 MiB at once (`cardinal/tests/fetch_order.rs`), the
  source sent 2.0x the data before and 1.1-1.25x after; the rest is the
  two devices asking for the same run at about the same time, which
  matters less the longer the fetch.
## Identity (`spec/identity.md`, `model/rules.md`, `model/world.py`)

- **An identity log's validity is the model, executed.** `cardinal-identity`
  embeds a port of `model/datalog.py` (parser, stratification check, naive
  bottom-up evaluator) and runs the `identity` program of a vendored,
  byte-identical copy of `model/rules.md` (`crates/identity/rules/rules.md`,
  checked by a unit test against `../core`). Input facts are derived by a
  line-by-line port of `world.py` (`model.rs`). A differential test runs
  `model/scenarios.py` and fuzzer histories through both Python and Rust
  and compares every reported relation, for the `space` program as well,
  which nothing but tests runs ([Spaces](#spaces-specspacesmd)).
- **Ops not written as their table says** (D171). `world.py` now names
  `wrap` (admin and root) and `endorse`; neither has an effect on the
  rules. `endorse` and `confirm` are allowed only at root power (D186): a
  guardian's persona signs them with its root, which every device of the
  guardian holds through the persona node (`guardians.rs` `act`). A malformed op, or an op number this
  implementation does not define, may be signed by no key, so its entry is
  invalid but stays in the graph. Read as malformed: a field the op's row
  gives and does not say when it is absent, every list included (an empty
  list where there is nothing to list, which this software always wrote),
  so `set_recovery` without its threshold or delay is not read as 0; a
  `set_recovery` field 5 present but not a key; a field 5 with no field 6
  (only a policy with no data recovery leaves field 6 out).
- **Checking the keys a device opens** (`identity.md#the-identity-encryption-key`,
  "Checking"). A device opens every wrap made to it in a valid entry, and
  takes one only where it is the key its fingerprint names; then the key
  chains of every key it holds. A chain record carries no name, so it is
  taken only where it opens to the key a `set_encryption_key` in its
  entry's causal past sets. A seal made to a key the device holds that
  does not open counts as wrong too. **Reading: the repair.** Where a seal
  was wrong and the current key is not held, or does not reach every key
  held through chains that are right, an admin device writes a fresh key
  whose chain carries every key it holds, the current one where it holds
  it, as D172 allows ("MAY list older keys"). Every other new key chains
  every tip (D172): each key set in its causal past that no other set
  there follows, the loser of a concurrent change included, where the
  writer holds it (`IdentityLog::key_tips`). A tip the writer does not
  hold, a loser whose wrap never reached it, it does not wait for (D196):
  an admin device that holds the current key and a key the current key's
  chain does not reach writes the next key the same way, chaining every
  key it holds (`HeldKeys::holds_unreached_tip`). Once it is written the
  check finds nothing to repair, so it is written once. **Telling the person** is a warning in the log
  only: the local interface has no event or status field for it. Recovery
  wraps are not checked here (recovery is not in this round).
- **A malformed ML-KEM public key makes its entry invalid** (designer,
  2026-11-22). A hybrid public key whose ML-KEM part fails the FIPS 203
  input check, or has the wrong length, makes the op that carries it
  malformed: an `add_key`'s link or recovery key, the new key of a
  `set_encryption_key`, a policy's guardian key, a `recover`'s link or
  recovery key. Its entry is invalid, and stays in the graph
  (`log.rs`, `a_malformed_ml_kem_key_makes_its_entry_invalid`).
- **The proof message for a key without a link key** (settled by the
  spec: a root's proof ends at `varint(power)`). A root `add_key` that
  carries a link key, a device or admin `add_key` that carries a recovery
  public key, a `recover` without its link key or recovery public key, and
  a `set_recovery` whose records and commitments differ in number read as
  malformed, allowed to no key (D137).
- **Readings the specification now makes its own**, as chosen here, and so
  no longer listed: an `add_key` without a valid proof is an op no key may
  sign, so its entry is invalid and stays in the log
  (`identity.md#operations`); what the genesis seals ends its context in
  the genesis root key, as the proof's binding does
  (`identity.md#operations`); the sealed encryption private key material is
  the 96 bytes of the X25519 private key then the ML-KEM seed `d || z`
  (`crypto.md#hybrid-public-keys`).
- **No extensions** (D104, `evolution.md#anything-new-is-named-by-hash`).
  An op whose key 0 is not an integer, 32 bytes or anything else, is an op
  nobody defined, and makes its entry invalid whatever key signs it. The
  protocol record is its base (field 1); field 2, which 0.1.29 and before
  wrote as an empty list, is read as an unknown field and never written.
  Only admin and root keys write `set_protocol`; it changes nothing the
  rules read. Nothing is evaluated twice, nothing stalls, and no history
  freezes for want of settling records (`there_are_no_extension_ops`).
  `inspect-identity` sends `stalled` always empty.
- **A base this software does not know** (D112,
  `evolution.md#a-base-a-device-does-not-know`). This software knows one
  base, the draft's, 32 zero bytes. No genesis is implicit: one with no
  protocol record is malformed, in a draft and after the freeze
  (`proposals/fresh-start-notes.md`, question 1;
  `a_genesis_with_no_protocol_record_is_malformed`), and a genesis
  written here always names the zero base (D116). A log whose genesis, or a
  `set_protocol` in an entry that is valid or in effect by the rules,
  names any other base is evaluated to nothing: no entry valid, no key,
  root or encryption key in effect (`IdentityState::unknown_base`). Its
  entries are kept and served as before, and an entry its keys signed in
  a space waits, as for an author whose log is not here. No session opens
  with its devices. `contacts` gives such a contact's `unreadable` as
  "This app can't check Ben's identity: it uses a format this app doesn't
  read", by this person's name for them, in place of what their devices
  sent (D132: it says what this app cannot do, and asks no update). Where
  it is this person's own log, the device writes nothing ("This app can't
  check your identity: another of your devices moved it to a format this
  app doesn't read"), and `status`
  does not call it removed (`a_base_this_software_does_not_know`,
  `an_identity_of_a_base_this_software_does_not_know`).
- **Reading: which `set_protocol` counts, and the concurrent ones.** Only
  one in an entry the rules hold valid, or in effect (a root replacement
  is judged with the others), counts: one a device key signs is invalid,
  and changes nothing. One that names another base takes the whole log,
  the entries before it included, since a log is never read in part.
  Two concurrent `set_protocol`s naming different bases hold the whole
  log as well (D152, `IdentityState::base_undecided`), until one whose
  causal past holds both settles them; then, every base named being
  known, the whole log is judged again from its genesis. With one base
  known, two naming different bases always name one this software does
  not know, so the log is held by that, and a later one that settles them
  on this base does not bring it back: what was written under the other
  base cannot be checked here. The undecided case is reached only with a
  second base known, which this crate's tests stand in for on their own
  thread (`two_bases_at_once_hold_the_whole_log_until_settled`); a
  contact's `unreadable`, and what this person's own device refuses to
  sign, say it in words of its own. Nothing tells the person which of
  their own devices did it.
- **A guardian's log on an unknown base** is built (round 1216e, D271):
  a confirmation from a guardian whose log, over the confirmation's own
  causal past, names a base this software does not know is
  `confirm_held`, and the guarded log is held unjudged as a whole; see
  "A guardian whose own log names a base this software does not know",
  in [Guardians](#guardians-specidentitymdrecovery-personas-spechostsmdrestore).
- **Not checked: wrap completeness.** "`set_encryption_key` MUST include a
  wrap for every device and admin key effective in the entry's causal past"
  is not a validity rule in `model/rules.md`; it is not enforced on
  received entries. Entries this implementation writes satisfy it.
- **Guardians from commitments.** `guardian(P, G)` holds when some
  `endorse` or `confirm` in G's log of a decision under P opens the
  commitment at its position. The number of guardians for `majority`,
  `bad_policy` and `unguarded` is the number of commitments, not of
  revealed guardians. A confirmation of a decision the verifier does not
  hold counts for nothing.
- **Parents of a new entry are sorted** by id; received entries may list
  them in any order but not twice.

## Guardians (`spec/identity.md#recovery`, `#personas`, `spec/hosts.md#restore`)

`cardinal guardians set`, `cardinal guarding`, and `cardinal recover`
(`cardinald/src/guardians.rs`, `recovering.rs`, `helper.rs`,
`identity/src/guardians.rs`). What is built: naming the first guardians,
a guardian finding its own record, the recovery helper (D77) meeting each
guardian through an invitation with field 9 in a relationship of its
own, a recovery proposed by a guardian's device and signed by the new
device, the `recover` and every guardian's acts carried between the
guardians by the new device, endorsements, the wait, confirmations with
shares (each act signed by the persona's root, D186), one recovery of a
person shown at a time, starting over, and the
new device taking the identity up from what the guardians hold, keeping
none of the old devices; guardians acting through personas (D78, D79),
burned once spent; and the guardians keeping a sealed copy of the
account, given back in a recovery with their relationships (D80). What
differs or was read:

- **Reading: changing guardians.** `cardinal guardians set` under a
  policy naming guardians writes a `set_recovery` signed by this device's
  key, naming fresh personas (each guardian, asked again, accepts with a
  persona not named by a policy of this person's that is in effect or still
  under way; one named only by a change given up serves again). Which
  contact each policy named is kept in a **guardians node** (account kind
  17, `profiles.md#account`, designer 2026-11-22): `1: the policy's entry
  id; 2: list of {1: guardian identity, 2: persona}`, one for each
  commitment in its order, written before the `set_recovery` itself. One
  not written as its table says names nobody. (Before, an account setting
  `"guardians: named "` with `contact:persona,...` in hex; a policy named
  that way is no longer read, and has to be set again.) One change at a time: `set` refuses while a change
  is under way that the person has not objected to; an `object` on a
  change is how the person tells their guardians it is given up. The
  person's `cardinal guardians` shows each change under way with a
  **five-word fingerprint** (`identity.md#how-guardians-act`: BIP-39 words
  from `BLAKE3("cardinal change fingerprint" || entry id || each
  commitment)`), and `cardinal guardians object FP`
  objects to it. Only well-formed changes signed by a key in effect are
  shown or counted, eight at most. The guardians in office confirm with
  `cardinal guarding confirm-change NAME [FINGERPRINT]` (needed when more
  than one is under way), after the policy's delay from when their device
  first saw it (doubled after an objection), with no share; `cardinal
  guarding never NAME FP` works on changes too. Once it is in effect an
  admin device of the person's sets a fresh encryption key wrapped to the
  new guardian key, unless one valid already descends from the new policy,
  marks the new guardians (those named whose relationship holds the
  persona they gave), gives them the account, takes it back from the
  others (deleting their held copy node), and only then notes it done
  (`"guardians: applied "`, a journal setting since node round 1217h,
  D301: a note of this software's, never in the account; where the
  journal is not here yet the steps are done again, harmlessly, until it
  is); each step is done again harmlessly after a stop. The first guardians go through the same steps at once. The
  personas the new policy no longer names are burned. The same serves for
  the new root's first `set_recovery` after a recovery: the personas that
  acted are never burned while the policy naming them is the current one,
  since "the guardians who just acted confirm it", and `finish` asks the
  person to name guardians again. **The chain rule** (whole since round
  1216e): a guardian confirms no decision under a policy unless every
  decision it confirmed under it is in the new one's past, and each of
  those that is a change of the policy is **dead**: more than n − t of
  the policy's guardians have confirmed decisions under it concurrent with
  that change (`IdentityLog::is_dead`, `chain_allows`). Who confirmed what
  is read from the guardians' acts held under the person's label and the
  guardian's own persona log, after syncing the guardian's own devices; a
  guardian whose view lacks the others' acts waits, saying why. The
  stricter rule this replaces (once a change not in effect was confirmed,
  no other change under that policy) is gone, so a split between two
  concurrent changes resolves as the spec says: once each is dead, a
  guardian may confirm a decision that descends from both. Guardians'
  proposals still leave changes not in effect out of a recovery's
  parents, so a guardian who confirmed a change that is not dead sits
  that recovery out
  (`a_change_is_dead_once_more_than_n_minus_t_confirmed_others`,
  `a_change_confirmed_must_be_dead_before_the_chain_goes_on`).
- **A change back to naming no guardians** (round 1216e).
  `guardians-set` (151) with no `who`, or an empty one (`cardinal2
  guardians set --none`), writes a `set_recovery` changing the policy in
  effect, naming no guardians, whose field 8 is the current root, signed
  by this device's key: a decision the guardians in office confirm, as
  any change. The account's guardians node for it names nobody, so that
  once it is in effect the person's devices take the account back from
  every guardian (`tend_person`). Refused with no guardians named, while
  another change is under way, and while the identity is contested or
  frozen, when guardian software would refuse to confirm it anyway
  (`a_change_back_to_no_guardians_names_the_current_root`).
- **A guardian whose own log names a base this software does not know**
  (round 1216e). A confirmation counts only where the guardian's log can
  be judged as of it (`identity.md#guardian-decisions`). Where the
  guardian's log, over the confirmation's own causal past, has a genesis
  or a valid or in-effect entry whose protocol record names a base this
  software does not know, the confirmation is `confirm_held`, as for a key
  of an algorithm the device lacks (`model/rules.md`, D211): the guarded
  log is held unjudged as a whole, not judged without that vote
  (`evolution.md#a-base-a-device-does-not-know`: "never judges it in
  part"). The model knows one base, so real entries naming another are
  marked in the model's world (`World::mark_unknown_base`), and the held
  check (`held_for_base`) mirrors `held_base` for a log of its own. A
  guardian whose log moved only after it confirmed is judged as of the
  confirmation, and counts
  (`a_guardian_whose_log_names_an_unknown_base_holds_the_guarded_log`).
  A guardian log whose genesis names such a base is never attached at all
  (as before). The words shown are the algorithm case's.
- **Reading: asking someone to be a guardian.** `cardinal guardians ask
  NAME` writes a guardian request in the relationship (kind 13, D119); `cardinal guarding` shows it until a guardian persona
  node of this person's is newer, and `cardinal guarding accept NAME`
  answers it. Accepting without a request works too.
- **Changing guardians is built** (see "Reading: changing guardians",
  above): `cardinal guardians set` under a policy naming guardians,
  asking a new guardian to accept the role (`cardinal guardians ask`),
  and the new root's first `set_recovery` after a recovery, and a change
  back to naming no guardians (round 1216e).
- **Alerts** are built (D292, node round 1217f; carried in the
  relationship where none of the person's devices is in touch, D298,
  D300, node round 1217g): see "Guardians alert the person's devices",
  in [After a loss](#after-a-loss-d241d247-d252). The person's devices hold
  the `recover` and the guardians' acts
  in their own log's set, `cardinal guardians` shows a recovery under way
  as a warning, with how many endorsed and confirmed, and `guardians`
  gives its `pending`. Contacts are not shown it.
- **Reading: personas and their services (D78, D79).** A persona's
  service is a second service inside the device's, with its own data
  directory, its own device keys and an identity, on a runtime of its own,
  with no control socket, mount, discovery, port mapping or release check,
  listening on the device's address at a port of its own; the device's own
  service drives it. As the spec has it, it shares no presence secret and
  its devices advertise nothing for it: it keeps none (`presence::keep`),
  has no `c=` and no Bluetooth, and never names itself as a host
  (`outside::tick`, D72/D76), though the helper and a guardian's persona
  trust each other. A recovery's relationship, where one is in a person's
  own account, is no trusted contact for the presence secret either. It has account and files spaces of its own, which it
  shares with nobody: the invitation and relationship machinery needs an
  account (the spec says a persona "is in no space but those its purpose
  makes"). A new device's **recovery helper** is one, held alone in
  `recovery-helper` with no words, started by `cardinal recover start` and
  dropped when the recovery is finished or given up. A **guardian
  persona** is made by `cardinal guarding accept NAME`: 32 random bytes,
  its root made from them as a recovery phrase's, a log whose first device
  key is the service's, under `personas/<id>`; the account keeps a persona
  node (kind 16: purpose `guardian`, the entropy, the id, `for` NAME), and
  the relationship with NAME a guardian persona node (kind 12: the id and
  the log). Its encryption key is opened with the root's entropy.
- **Every device of the guardian acts as the persona** (D265, D266,
  round 1216f, `personas.rs`). Each device whose account holds the
  persona node and that does not run the persona yet makes its root from
  the entropy, and adds a device key of its own service to the persona's
  log at admin power, signed by that root, with a wrap of the persona's
  encryption key, on the log as it holds it (carried by the person's
  devices, below, or else the guardian persona node in the relationship);
  then it runs the persona's service, and `guarding`, `guarding-invite`,
  `guarding-endorse`, `guarding-confirm`, `guarding-confirm-change` and
  accepting a recovery invitation work on it as on the device that
  accepted. No spaces are made for it: the persona's account comes from
  the person's other devices, as a paired device's does. How the
  persona's devices meet is D274's (round 1217a): over the person's own
  sessions, never between the persona's services.
  - **The persona's log travels between the person's own devices**, under
    the persona's label, held as a log of someone else's is
    (`Core::own_personas`, `other_of_label`, `sync_all` for own devices):
    each device keeps the log its service holds, sends what is new to
    its own devices in touch, and gives its service what they carried.
    That is how a device's own `add_key` reaches the persona's other
    devices, which then take it for one of theirs. An identity log under
    its own label from one of the person's devices is never taken for a
    space, even before the account names the persona.
  - **The persona's account and the spaces its purpose makes** (its
    relationships with the person it guards and with recovery helpers:
    every space its service has opened) travel the same way, each under
    its own label (`personas::carry_spaces`, every tending round, 1 s):
    each device holds them sealed among its person's spaces, which its
    own keys do not open, so its own devices' sessions reconcile them as
    any of the person's spaces, and contacts never get them (nothing
    names them to anyone). What the service holds that the device lacks
    is taken in and sent to the person's devices in touch; what the
    device holds that the service lacks is given to the service. A space
    held sealed that the service does not hold yet is given to it where
    the service's keys open it (`Core::could_open`: its genesis wrapped
    to the persona's key, or an entry adding it), tried again whenever
    the device holds more of it. So a device that never was on with the
    one that accepted gets the persona's account from any device of the
    person that carried it, whether or not that one acts as the persona.
    There is no setting saying where a device's persona listens, and no
    dialing: a `persona device <persona id> <device key>` setting written
    by round 1216f is ignored.
  - **Which key is whose** is said nowhere (D279, round 1217b): a
    `person device <key>` setting that round 1217a wrote in a persona's
    account is ignored.
  - **The chain rule's sync** (`identity.md#guardian-decisions`, "MUST
    sync the guardian's own log"): before confirming, the device
    reconciles its own log and account with its devices in touch (as
    before), then carries the persona's log and spaces, reconciles the
    persona's log and the persona's account with its own devices in
    touch, 10 s each at most, waiting for none it cannot reach, and
    carries again.
  - **A removed device** (its key no longer in effect in the person's
    log) stops and removes every persona service it runs, and nothing
    more (D279): its key stays in each persona's log, since it holds the
    entropy, and so the root (the person is told to renew their
    guardians after a loss, D247). The other devices go on counting it
    in `persona_devices`. A device
    whose key a persona's log no longer names stops that persona too, and
    one whose persona another device burned stops and removes it, and
    drops what it held sealed of the persona's spaces that its service
    held.
  - **The recovery proposal** (profiles.md kind 16, "the persona, once,
    on meeting the helper"): only the device whose persona wrote the
    helper's contact in the persona's account proposes, though the
    persona's other devices hold the relationship too. One that met the
    helper and went off before proposing proposes when it is back; the
    helper can meet the persona again through another invitation.
  - `guarding` (154) gives each person guarded `persona_devices` (16):
    how many devices act as the persona, as its log held here names them
    (every key in effect but the root); `cardinal guarding` says "Your
    persona for them acts from N of your devices, this one among them",
    or that it does not run on this device yet.
  - **Not built:** nothing makes a device a new account for the persona
    if no device of the person holds one. A device that never runs the
    persona keeps what it carried of the persona's spaces after the
    persona is burned (only a device whose service held them drops
    them). A device removed before what it said of its key reached another
    device (a tending round or two after it first acts as the persona)
    keeps its key in the persona's log. A device that stops a persona
    another device burned keeps the
    sealed copies it held for the person until it burns one itself. The
    policy's commitments and sealed
  records name the persona; `cardinal guardians set` refuses a contact
  with no guardian persona node for this person ("has not accepted"). The
  person is asked out of band. `cardinal guarding` lists those accepted
  but not named yet.
- **Burning a persona (D81, and see changing guardians, above).** A
  persona ends only when the person's current policy no longer names it,
  and that policy descends from one that did (this device remembers
  which, `persona:policy`, in `guarding.json`), never from a record that
  failed to open for another reason. Nothing else ends it: a persona
  that acted in a recovery stays while the policy naming it is current,
  however long, as D81 has it (D81 withdrew D79's "burned once a recovery
  it acted in is in effect"; the 30 days after a recovery that ended one
  before are gone). Burning reads what is held for the person first, writes `leave`
  in the persona's recovery relationships, sets account persona field 5,
  stops the service and removes its directory, and drops the copies held
  for the person, unless another persona of this person's still guards
  them: those named now, and those this device took before
  (`guarding.json` `held`), since the person's devices may have taken the
  node naming one back already (**fixed on the way:** a copy so un-named
  was kept for good). **Told, with nothing written for it:** the person's devices write
  nothing to say a guardian was left out (a `leave` in the relationship
  the two share would end their friendship, which holds the persona node,
  the request and the held copy); the new policy in the person's log,
  which the guardian's devices sync as a contact's, is the signal, and
  the person's devices stop giving that guardian the sealed copy (the
  held copy node goes, above). Where no other persona of this person's
  guards them, `guarding` then lists `no_longer_needed` (`name`, `id`,
  `at_ms`, `text`: "Ana no longer needs you as a guardian"), kept in
  `guarding.json` until this person guards them again; `cardinal
  guarding` prints it. `cardinal guarding accept` repairs a relationship
  that lacks the persona's node.
- **How a relationship is marked "recovery for" the person**
  (`profiles.md#account`, "Recovery contacts", which now says it as chosen
  here): contact field 13, the identity recovered (32 bytes), written by
  both sides when the contact is recorded from an invitation with field 9;
  on a guardian's side the contact is in the persona's service, never the
  guardian's own account. Such a contact is trusted (sessions open) and
  takes no introductions, and is left out of `contacts`, `conversations`,
  lookups by name, the one folder and calls. Neither side may be the person
  recovered, nor already a contact. The persona **retires** a relationship
  (refuses its helper: no sessions, no calls, its delivery tokens revoked,
  nothing carried into it) once the guardian said never to its `recover`,
  or once another recovery of that person is in effect; one whose
  `recover` has not arrived yet is not retired, since it may be the one in
  effect.
- **What travels through a recovery relationship.** The relationship
  kinds are the spec's (D119, since the fresh start; 0.1.31 and earlier
  wrote 64 to 68): 16, a **recovery proposal** by the guardian's persona
  (`1: identity recovered; 2: parents; 3: policy`), and 17, a **carried
  entry** (`1: identity recovered; 2: an identity entry`), one identity
  entry each, written by either side, in entries of at most 32 KiB, and
  only where its writer has not carried the same entry there already (what
  the other side carried counts as theirs). On meeting a helper, the
  guardian's device writes its proposal (once per space) and carries the
  person's own log, with the guardians' personas' logs held under its
  label (without their confirmations a change of guardians in effect
  looks not in effect, and the new device would sign under no policy), which the new device signs against and takes the
  identity up from. On a guardian's side all of this is the persona's,
  in its service's relationships, tended every second by the guardian's
  own service, which holds the person's log and decides. A relationship is for one `recover`: the first its
  helper carried there; a guardian's device takes no other from it. The
  new device carries its `recover`, and of anyone else's log only what the
  carried log keeps attached (the causal pasts of acts on the person's
  log), to every guardian, every second while the helper's state changes
  (it remembers what it carried where, and syncs a relationship with the
  guardian's devices in touch after carrying into it), and once more
  at the finish, with the new root's entries after the `recover` (the new
  device's `add_key` and `set_encryption_key`), handed to each guardian's
  devices in touch. The helper is dropped only once every guardian who
  confirmed, and whom it met, holds those entries (identity.md says "once
  the recovery is in effect"): a guardian without them never answers the
  new device. Until then it is kept, across restarts and at the port it
  had (`recovered.json`, `handing`): its invitations cancelled, the copies
  given back dropped and no more taken, it hands the entries to each such
  guardian as their devices come into touch, and `cardinal recover` names
  those who have not heard of the new device yet. A guardian who did not
  confirm does not keep it. Two ways out for a guardian who never comes
  back (Daniel, 2026-11-25), and no others: once a change of guardians is
  in effect whose guardians, as the account says the person named them,
  include neither that guardian nor their persona, the helper stops
  waiting for them; and on the person's word, `cardinal recover
  stop-waiting NAME|--all` (`recover-stop-waiting`, this implementation's
  own request until `interface.md` has it), which says first that their devices
  will not answer this one until they learn of it some other way, and
  gives up nothing else. When nobody is left, the helper goes as before. A guardian's device carries its acts on a
  recovery only into that recovery's relationships, and catches up with
  those done before the helper's `recover` reached it there (as when the
  person's host passed it on first). It takes from the helper, of the
  person's own log, only that `recover`, alone in its entry, signed by its
  new root, under the policy it guards, and the entries that new root
  signs (profiles.md names only the `recover`); of anyone else's, what
  `ingest_other` keeps; and delivers what is new to the person's devices
  and hosts, as its own acts.
- **Reading: who makes the invitation.** `cardinal guarding invite NAME`
  makes one through the persona's service (its identity, its address,
  kept in its account; trusted, no introductions), and its use proposes:
  the guardian acted by making it. `cardinal recover invite` makes one on
  the new device, which a guardian takes up with `cardinal accept`; their
  own service checks they guard that person and hands it to the persona's
  service, whose relationship it becomes. That invitation needs field 9,
  the identity id, which the new device learns from a guardian's
  invitation used first, or from `--identity ID` (a guardian's `guarding`
  shows it).
- **An invitation before the identity is known** (`contact.md#invitations`,
  which now says it as chosen here). A new device
  that has used no guardian's invitation yet can still make one (`cardinal
  recover invite`): field 9 then holds 32 zero bytes, "for whomever the
  guardian names", and the guardian, taking it up, names the person from
  their own contacts (`cardinal accept CODE --for NAME`); their device
  checks it guards them, as for any recovery invitation, and the persona
  meets the helper as usual. The new device learns whom it recovers from
  that persona's proposal (field 1), and then sets the helper's contact
  record's field 13 to that identity in place of the zeros, as the
  persona's side recorded it from the start (D263).
- **Reading: what a window is shown.** Errors of the guardians' and
  recovery requests start with a capital letter and name no command; the
  CLI adds its own. `guardians` lists who was asked and who is ready to be
  named; a change under way shows whom it names and roughly until when the
  guardians wait (when it was made plus the delay; each waits from when
  their own device saw it). A guardian kept in a change accepts again with
  a fresh persona: `guardians set` asks them at once and says so; their
  `guarding` shows them named in the change, not "not named yet". The
  `recovered` text carries the date this device first saw the policy
  (`seen-policies.json`), since identity entries carry no time.
  `CARDINAL2_TEST_GIVE_NO_ACCOUNT`, in debug builds only, makes a guardian
  give back no account, to test going on without it.
- **Reading: no probing.** Only the person's own `accept` (and a helper,
  for a guardian's invitation) takes an invitation with field 9; an
  introduction never does, whether tended unasked or said yes to. A device
  asked to `accept` one that does not guard that identity (by the records
  it holds now) refuses, tells its person why, and dials nothing. A
  helper's service refuses an invitation without field 9.
- **A recovery keeps no old key (D80).** The `recover` names no key to
  keep, hosts included, and guardian software refuses to endorse or
  confirm one that keeps any (`keeps_keys` in `guarding`). The new device
  signs on the first proposal (in the order it met the guardians) that
  acts under the carried log's current policy and whose parents the
  carried log holds, all valid or in effect and descending from that
  policy; any other is passed over. The device and admin keys in effect as
  of those parents are the devices to pair again when no account comes
  back.
- **Reading: the sealed account copy (D80).** "Give each guardian's
  persona a sealed copy of the account space ... keep it current through
  the relationship": the person's devices write, in the relationship with
  each guardian named, a **held copy** node (relationship kind 14: `1: label`,
  author-owned), naming the account space;
  the guardian's own devices then hold that space's sealed entries, never
  opened, as a space they cannot open, synced with the person over
  sessions as contacts (an invitation's session reaches only the
  relationship, and is replaced once a session as contacts is up). The
  person's devices let a guardian fetch the account only where they named
  it so; a guardian's devices take it only from someone they guard through
  a persona, and only the first set that person named (a stolen device
  naming more gets nothing more), at most 64 MiB of it; a helper takes at
  most two from each persona, the account and that guardian's
  relationship. A person's devices give the account only to contacts the
  account marks as guardians now. Chunks are left out. A guardian whose
  copy reaches the cap says so once in the relationship (a held copy full
  node, kind 15), and the person's `cardinal
  guardians` names them. The persona's service is given fresh copies only
  while it has helpers, and only when a set changed since it was last
  given to each helper relationship; every helper is told of every set
  (the account's held copy node marked so, field 2), and `finish` checks
  that set came back, not merely some set. In a recovery the persona's service is
  given copies of the sealed account and of the relationship space the
  guardian shares with the person, names both in held copy nodes in each
  helper's relationship, and lets the helper fetch them; the helper takes
  what a persona names. **Readings:** the account copy is held by the
  guardian's own devices for the persona, as the spec says, but synced
  over the guardian's own relationship with the person; the copy is as
  fresh as the last sync.
- **Reading: the fingerprint.** "Five words from the BIP-39 English list,
  the first 55 bits of `BLAKE3("cardinal recovery fingerprint" || field 1
  || field 3)`": field 1 is the new root key, whole, its 64 bytes (until
  round 1215v the node hashed the root's 32-byte fingerprint here, from
  when a root was a 32-byte key); field 3, a hybrid public
  key record, is its canonical encoding (the bytes `encode` gives, as the
  sealed share's link key is), and nothing when absent. The 55 bits are
  read most significant first and cut into five 11-bit word indexes in
  order, as BIP-39 maps bits to words; shown joined by single spaces.
  The guardian types what the person reads: case and separators do not
  matter, and four letters or more of a word stand for it (they tell every
  BIP-39 word apart). How "||" writes a record (`crypto.md#derivations`)
  and the bit order (`identity.md#how-guardians-act`) are the spec's now,
  as chosen here.
- **Reading: one recovery at a time, and starting over.** A guardian's
  device shows, of a person's recoveries under the policy it guards, one
  in effect if there is one, else the first it saw (`guarding.json` keeps
  when it first saw each), leaving out those the guardian said never to;
  the others wait, counted, with a plain warning, and endorsing or
  confirming one of them is refused. `cardinal guarding never NAME
  FINGERPRINT` writes an account setting, `"guardians: never confirm "`
  and the decision's id in hex, true, so every device of the guardian
  keeps to it; one never said is never endorsed or confirmed, and the next
  is shown. Confirming syncs the account with the guardian's own devices
  in touch first, with the log. `cardinal recover cancel` gives a recovery
  up on the new device (words, `recover` and helper go).
- **Reading: the warning.** The service refuses `guarding-endorse` and
  `guarding-confirm` unless the request says the guardian understood;
  `guarding-caution` gives the text, whichever way the person is named.
  `cardinal guarding endorse|confirm` prints it and asks for "yes" unless
  `--yes`: "Before you go on: this gives whoever holds that new device
  NAME's whole identity. It is safest done in person. Over the phone or a
  video call, go ahead only when you are sure of the voice and the face,
  and after asking something only NAME would know. Someone hurrying you is
  a reason to wait."
- **Reading: what is sealed in a record and in a confirmation.** The
  guardian record `{1: i, 2: salt, 3: {1: i, 2: 32 bytes}}` is sealed as
  its encoding; `confirm` field 4 seals the share record `{1: i, 2: 32
  bytes}` alone, to the `recover`'s link key, with the context
  `"recovery share" || identity id`. Shamir shares split `g` itself; the
  guardian key is the hybrid key pair from the seed `g`.
- **Reading: "with the guardian's log up to it".** The guardian sends the
  causal past of its act, genesis first, in one `objects` message under the
  guarded identity's label to that person's devices in touch (and its own
  devices), and keeps it under that label itself. Receivers hold other
  identities' entries under a label as attached logs
  (`IdentityLog::attach`), evaluate the log with them, serve them with the
  set, and name their heads in notices, so that another guardian, who need
  not know this one, gets them from the person's host. Only the causal
  past of an `endorse` or `confirm` naming a decision in the log, whose
  position and salt open that decision's policy's commitment for its
  writer, is kept; other identities' entries wait for such an act, at
  most 512, the oldest dropped, and are neither evaluated, stored nor
  served. A confirmation makes evaluation wait only for a decision of
  another log, and only when its signer is a key its own log names.
- **Reading: the delay's clock.** A guardian's wait starts when its own
  device first saw a threshold of endorsements (kept in `guarding.json`),
  and doubles if a valid `object` naming the recovery is in the log by the
  time it confirms. Guardians who are strangers see each other's
  endorsements through the new device, which carries them, or through the
  person's host.
- **Reading: syncing the guardian's own log before confirming.** Each own
  device in touch is reconciled, ten seconds at most each; a device that is
  not in touch is not waited for.
- **Reading: the new device's root key meanwhile.** The new phrase is
  generated by `cardinal recover start` and kept, with the identity, the
  signed `recover` and the devices to pair again, in `recovering.json`
  (mode 0600) until `cardinal recover finish` succeeds, which shows the
  words; the spec says nothing about keeping it. `finish` marks it
  `finishing` before it makes the device the person's: if it stops after
  that and before the end, the next `cardinal recover` shows the words,
  then removes the file and the helper. Once the device is the person's,
  the words are kept as a secret (`recovery-words.json`) and
  `recover-finish` gives them back until `recover-words-written` (176,
  `cardinal recover words-written`) says they were written down; then they
  are forgotten. Said before the finish, they are not kept after it (D199).
- **A contact met through a device since removed** (D178, D199). The
  device met is read as the signer of the contact's first entry in the
  relationship their record names. `contacts` gives `met_device_removed`
  where that key is no longer in effect in their log, however the log came,
  and that entry no longer counts (witnessed or kept by nobody), so a
  device retired in the ordinary way does not mark them. Nothing repoints
  a contact's record at a new invitation's relationship yet, so the mark
  clears only where the record names one.
- **Reading: what the new device does on finishing.** Once the log the
  guardians carried shows the recovery in effect, the device makes, on
  that log and signed by the new root, one entry adding itself as admin
  with a wrap (the current key opened from the newest recovery wrap to the
  guardian key rebuilt from the shares, the current key's, else the
  policy's field 6) and one `set_encryption_key` with a fresh key whose
  chain carries the current one, and takes up the sets the guardians gave
  back: the account and their relationships with the person, opened with
  that chain, the account first, then the guardians' own logs, then the
  relationships, so that each guardian's entries come after the log that
  lists their keys (D207; before, a guardian's entries came first, were
  not stored, and what the person wrote on them was never kept: the
  regression `a_kept_move_is_followed_with_nothing_more_arriving`). Every
  entry of them was written by keys the recovery removed, so all of it is
  set aside until kept. The account is kept whole (a `keep` per removed
  key, of all it wrote there), since the spec says "and so does the
  account the guardians give back, whole, with their contacts and
  settings"; what a thief wrote in it with a stolen device before the copy
  was last synced comes back with it. The relationships are the person's
  to review (D212, below), their geneses kept at once. With
  no account among them, new account and files spaces are made, as
  `cardinal init` makes them, and only on the person's word
  (`--without-account`): otherwise `finish` refuses until a guardian has
  given the account back. `finish` marks itself first; a `cardinal
  recover` after one cut short takes up the copies from the helper's
  store, keeps them and makes the spaces if need be, and only then shows
  the words and drops the helper. What the removed devices wrote
  elsewhere is set aside, as after any recovery that kept none of them,
  and `finish` lists each with how much, and points to `cardinal2
  review`. The words for the new root are shown, and
  "Pair your other devices again" with the devices the account remembers
  (else the keys removed), which `cardinal recover` keeps showing from
  `recovered.json`. Other spaces, the files space among them, come back
  only as their other holders are reached.
- **What contacts are told** (designer, ASK 8 = b, 2026-11-22;
  `identity.md#what-a-recovery-does`). `contacts` says, for a contact whose
  log shows a recovery in effect, whenever it lists them: "was recovered by
  guardians they had chosen by DAY, after DELAY. If in doubt, check with
  them in person.", DAY being when this device first saw the policy the
  recovery was decided under (`seen-policies.json`, now `{at,
  with_recovery}` by policy; the time alone, as written before, reads as
  seen before any recovery). Where this device first saw the policy with a
  recovery under it already in the log, no day: "was recovered by
  guardians, after DELAY. These guardians were new to this device when the
  recovery came. Check with NAME another way." For clients, the contact
  record carries `recovered_seen` (that time, in ms) and
  `recovered_new_guardians` beside the text (`interface.md`, contact fields 15
  and 16).
- **After a loss the person reviews each space** (D212,
  `spaces.md#after-a-loss-the-person-reviews-each-space`; `review.rs`,
  `Core::to_review`, `Core::review_keep`). After a lost device's removal,
  and after a recovery by guardians, `review` (177) lists each space held
  where the person's entries by keys their log has removed are set aside
  (`validity().unwitnessed`, their own) and no `keep` of theirs marked
  reviewed names that key there, with the latest of those entries, each
  as a *message* (one that wrote no message says what it did: "Left",
  "Added someone", "Changed something"). Their successions are left out
  of it (a `succeed` nothing keeps, what descends from it, and a successor
  begun by a removed key): they are kept only as the rules of successions
  say. After a recovery by guardians, for a week (`ASKING_FOR`), the
  spaces the account lists that are not here yet are listed too, `held`
  false. Of a relationship each gives `6 who` (D300, node round 1217g,
  gtk2-9 node 3), the start of the contact's identity as
  `contacts` gives `identity`, so that a window opens the conversation by
  id; none for any other space. Nothing is written until the person says so: `review-keep` (178)
  writes, in one entry, for each removed key with work there awaiting
  review, a `keep` marked reviewed (field 3) listing the latest of what it
  keeps, even where that is nothing: everything but each entry of
  `not_me` and what of the removed keys descends from it. `not_me` takes
  entry ids, or a message's id as `messages` and `review` give it (the
  entry that created that node). A space reviewed is listed no more. A
  conversation (`messages`, of a contact or a group) shows the messages
  set aside in place (D230): each after the last message that counts
  whose entry is in its past, those at one place in log order, each
  `unconfirmed`, or
  `not_theirs` once a reviewed `keep` of their author names the key that
  signed it; their edits and reactions are not shown. The CLI:
  `cardinal2 review`, `--keep SPACE`, `--not-me ID`. Replaced:
  `keep-work` (169) and `recover-lost-at` (166) are no longer answered,
  `recover-finish`'s `lost_at` is no longer read, and nothing is kept by
  a time: the timed keep after a recovery, the keep of every `leave`
  (`keep_leaves`), and the keep of the relationships given back whole.
- **Late work of a removed key** (D347). A `keep` marked reviewed names in
  field 5 what the person left out (`Space::left_out_by`); whatever of a
  removed key is in neither list awaits review, also after a review. Such an
  entry of a `keep` from before field 5 awaits it once more. **Keep all**
  names in field 5 a succession that waited where its owner has moved the
  group on since (`Core::moved_on`), and what rests on it.
- **What others rest on, kept at once** (D338, "The genesis and the
  members first"; `core/for_others.rs`, `recovering::keep_for_others`).
  After a loss of any kind, for each key of the person's their log has
  removed: the genesis of each space it started, but not a successor's
  (D334), and each entry that only adds members, in one `keep` with field 4
  (`alone`) for each key. A removing device does it before it writes
  anything else, any other device when it learns of the removal, and
  either as a space first held since arrives. Readings:
  - *Once* is kept in `kept-for-others.json`, the keys gone through by
    space. A space first held since comes in pieces, so there the once
    lasts until nothing new has come in it for 60 s, or a restart. A
    genesis has no such limit, where the account lists the space.
  - A device that has the removal from before this software goes through
    the spaces it holds on its first start.
  - A device that learns of a removal cannot tell a lost device from one
    retired: it does the same for both, and what a retired one wrote is
    kept already.
  - Not where the person's review has named the key there, so nothing it
    left out comes back, nor where another device's `keep` like it counts.
  - *Shown*: `recover` gives `kept_members` (29), `remove-device` the lost
    device's own (9), and `recover-kept-seen` dismisses them (`members`).
    Whom the genesis named is among them, and a relationship's two are
    not. A space that has moved on is followed: one who was taken out is
    listed no more. The device that wrote the removal lists them.
  - *Until the keep arrives* nobody is in such a space, and the members'
    devices would take nothing of it from each other, the `keep` least of
    all. So whoever was in it, by its genesis and its admins' additions, is
    still answered on it (`Core::waits_for_keep`), until it stands again or
    the owner's review leaves its genesis out.
- **An entry under an epoch not held** is asked about at once, of whoever
  sent it, once for each such entry: the entry that begins an epoch is too
  long to push, so what is written under it can arrive first
  (`sync.md#notices`). Before, it waited for the next sync, up to three
  minutes.
- **After a recovery, as each space arrives** (`recovering.rs`,
  `recovered.json`). The keys the recovery removed are kept past
  `finish`; each time new entries arrive, however late, what others rest
  on of what a removed key wrote is kept in each space the account lists
  (the next item).
  **A succession waits for the review; a hand-on kept before the loss
  stands** (D334, [Succession](#succession-specspacesmdsuccession)): no
  key is left whose entries vouch, so a `succeed` that a removed key wrote
  counts for nobody until the person's review keeps it. A `keep` another
  of their devices wrote before the loss (when they confirmed a hand-on
  there, or with a retired device's work) is the person's work: the new
  device writes every such `keep` again (`Core::keep_earlier_keeps`, as
  each space arrives, after the geneses), and what it kept stands again
  (`core.rs`, `a_hand_on_kept_before_the_loss_stands_after_a_recovery`).
  **Each group change of theirs that stands is listed to undo** (D84,
  D334): `recover` gives `kept_changes`, every succession of a group that a
  removed key of the person's signed and that stands, with what it
  changed and what undo does, until `recover-kept-seen` dismisses it.
  `recover-undo` moves the group on again as its owner, adding back whoever
  it left out with the role they had and giving back each role it changed,
  to whoever still has the one it gave. A group handed on is refused: its
  new owner holds it. Nothing is asked or held back (`core.rs`,
  `a_change_another_device_followed_survives_the_phone_that_made_it`). Whoever
  undo adds back is offered the group, as an addition is: nothing they
  hold leads to it. The undo is kept as soon as the group has moved on,
  and asked again it answers the group it made; one added back whose
  relationship this device does not hold yet (a contact not reached since
  the recovery, whose relationship comes back from them,
  `hosts.md#restore`) is owed the offer, which is written, of the group or
  what it has moved on to, once a session with them has asked what it
  asks (`recovered.json`'s `owed`;
  `a_kept_removal_is_undone_before_the_one_added_back_is_reached`). Before,
  the offer's failure ("space not held") failed the undo after the group
  had moved on, so that it was never noted, asking again found nothing
  left to undo, and the one added back was never offered it. A successor the person started with a removed key
  counts for nobody on the new device until their review keeps it, so
  it is synced with those its genesis names (`own_fallen_with`).
  A contact gives a recovered device a successor by the narrow path only
  where a `succeed` of the person's that counts, their review having kept
  it, names it: the `keep` of its genesis can then reach the contact
  (`the_narrow_path_after_a_recovery_takes_only_what_the_person_started`). **What a contact gives a recovered
  person** (`hosts.md#restore` says only that spaces "come back as their
  other holders are reached"; sync.md lets only members name a space, and
  after a recovery that kept no old key nothing the person wrote counts,
  every genesis of theirs included, so no member would give back a space
  the person started, nor their relationship): only to a device the new
  root of a recovery in effect in that person's log (as held here) added,
  and only their relationship with this person, and a space held here
  that they started, its genesis theirs by its signature, signed by a key
  the recovery removed, set aside, and not a successor; so that their
  keeps can reach it, and it stands again. No offer gives anything, and
  no time limits it. **What a recovered device asks for:** of each
  contact, with reconciles it starts, which take what comes and serve
  nothing, their relationship if the account lists it and it is not
  here, the spaces its own offers in that relationship name (once the
  person's review kept them), and every space the account lists that is
  not here, but other contacts' relationships (the account, kept whole,
  lists the groups; the offers, by removed keys, count only once
  reviewed), not here, but none it asked for that came
  (`got`), so that one the person lets go of since stays gone, nor one
  they said no to; for a week after the finish (`ASKING_FOR`), and of
  each contact until a round of asks all went through with nothing left
  to ask (`answered`): a contact whose device answers this one as the
  person's knows of the recovery, so what it gives nothing of it has
  refused. A review that keeps something asks every contact again (it may
  have made offers count). A `leave` a removed key wrote is kept only by
  the person's review now (D212); until then they are in that group again
  for those who hold their new log. **Not
  yet:** a contact who is not a guardian refuses the recovered device's
  sessions ("unknown device") until it holds the person's new log, which
  it gets only from someone else who shares a space with the person, at
  their next sync (every three minutes on a session that stays up, at
  once on a new one); `sync.md` has each side reconcile the other's log
  first. The test brings cy back to show the rest.
  **Also after `finish`:** the removed
  devices' link keys are taken out of every mailbox, the discovery and
  presence secrets are made new (the presence secret given to each trusted
  contact again, nearby advertisements restarted with the new one), and
  each guardian's persona, once it has confirmed the recovery, carries its
  guardian's own log (one a persona), taken up only for those the account
  given back lists as contacts, so the new device knows its contacts'
  devices at once.
- **Fixed on the way: a contact's log arriving as heads only.** A notice
  too big to carry its entries names heads; a contact's log whose new
  head's parents were missing was left waiting. Such a log now reports
  missing parents, and the rest is reconciled.
- **Decisions are not `valid`.** The rules judge `set_recovery` and
  `recover` only as decisions, so `IdentityState` now also reports
  `in_effect`, and proposals and wrap lookups use it.

## Spaces (`spec/spaces.md`)

- **Validity is judged natively, one entry at a time** (`validity.rs`).
  Each entry is judged when it and its ancestors are all here, from what is
  kept about its causal past, and again only when a signature it rests on
  starts or stops counting: an identity log that changes which keys count,
  a witness, a `keep`. The normative `space` program is run only by tests:
  property tests compare everything it reports with the native result, on
  random histories of several people with thieves, strangers and removed
  devices, in the order written, in random orders with comparisons on the
  way, and with identity logs arriving late and changing under entries
  already judged. The histories include entries their author signed
  twice, bodies signed again by another key, and `set`s on reach nodes,
  one's own and other people's. Fifteen flaws put into the native
  evaluation one at a time were each caught by that comparison, again
  after ids came to cover the signer and reach nodes stopped being
  created. (A sixteenth was in choosing among the signed forms of one
  entry, which no longer exists.) What the comparison cannot catch is a
  wrong reading of an op, since the rules program is given the same
  reading: which op is a reader's is tested case by case instead.
- **An ambiguous author, from its cut** (D146, `spaces.md#authors`). The
  identity program finds the cut of a contested or frozen identity, and
  `IdentityState::past_cut` holds the heads past it; the native judge counts
  no signature citing one (`signs_at`), and lists the entry in
  `Validity::held`, kept and synced but not applied. A change of the
  author's log judges their entries again, so a recovery releases what the
  keys it kept wrote, on the person's own devices as on anyone's. The
  random histories the native judge is compared on fork a root now and
  then, freezing that identity. Readings:
  - *The cut is the last agreed state.* For guardians who decided under a
    policy a change in the decision's own past had replaced, the cut is
    that decision alone, as identity.md and `model/rules.md` now say: the
    change is agreed, and what the person wrote on it stands. Two decisions
    under one policy, neither an ancestor of the other, are both in the
    cut; a contest's cut is the replacements that forked. The vendored
    rules do this; `a_late_decision_cuts_alone_and_what_was_written_on_the_change_stands`
    builds the case from real entries.
  - *The person's own devices.* What they write is held as anyone's is.
    The reach entry a device keeps in each space is not written while its
    own identity is contested or frozen (`own_entry_due`): it would be due
    again on every round. Other writes are made, and held: an invitation
    made meanwhile is neither listed nor answered, on any device, until a
    recovery releases it. `status` tells the person (`writes_wait`), and
    the command line prints it; nothing else does.
  - *Ephemeral messages.* A signal from a device of someone else who is
    contested or frozen is dropped unread, with nothing sent back; a call's
    frames from such a member's devices are not taken. Signals between the
    person's own devices still pass while their identity is contested.
  - *A stolen admin device* (D146, amended 2026-12-09). Only a root
    removes an admin, and a contested root's entries wait, so
    `remove-device` of an admin device while the person's identity is
    contested is refused before the words are asked for, lost or not,
    with a message that only the guardians' recovery removes it and that a
    stolen one is a reason to ask them now (`cardinal recover start`, on a
    new device). Frozen as well as contested, as where no guardians can
    settle a contest, it says nothing can remove it. The contested status
    text (`writes_wait`) says the same in one sentence. No number
    changed. A device that is not an admin is still removed by an admin
    device; while the identity is ambiguous that writes the removal alone,
    and no new encryption key, which would not count and would be wrapped
    to every root in effect, a thief's among them. Before, the removal was
    written and the new key then failed ("a sealed key is not the key it
    claims to be"), since the key this device holds newest is not the one
    from before the cut. The other places that write a fresh key do the
    same while the identity is contested or frozen: guardians who come
    into office are not tended until it is settled (`tend_person`; before,
    it wrote a key wrapped to the thief's root, or failed),
    `replace_root` without `apart_from` writes the replacement alone
    (before, it failed after writing it), and neither naming the first
    guardians nor putting a wrong seal right writes one
    (`guardians_in_office_during_a_contest_take_no_fresh_key`,
    `someone_contested_is_left_out_of_new_keys_and_their_offers_wait`).
  - *Root entries wait only while contested* (D146, amended 2026-12-09:
    ambiguity is how others treat an identity, not a rule on its own log).
    The model already says so (`suspended` needs `contested`). Frozen and
    not contested, as when guardians decided both ways, the recovery words
    are taken again: they add and remove devices and admin devices in the
    person's own log, where it counts, and none of it counts for anyone
    else, being past the cut. Before, the words were refused while frozen.
    The person is told before giving them: where the service asks for the
    words (`needs_words`), it adds that the identity is frozen and that
    what is changed now counts on their own devices and not for their
    contacts (`recovery::frozen_note`). Words given without being asked
    for are taken without a note; `status` says it is frozen
    (`writes_wait`). Frozen as well as contested, root entries wait, and
    the words are refused with the frozen text
    (`a_frozen_identitys_words_still_act_on_its_own_log`,
    `a_contested_identitys_words_wait`).
  - *Shown.* `contacts`, `conversations` and `group-members` say of
    someone known here to be contested or frozen what is said of it
    (`untrusted`), and which (`contested`, `frozen`): `contacts` since
    round 1216, *conversation* 15/16 and *member* 19/20 since round 1217b
    (D276), from the same function, so the three always agree. Someone
    contested or frozen who used one of this person's invitations is told
    to a window by the `invitation refused` event (5), kept for the next
    window as `reached` is, as well as in the log.
  - *The words* (D275, round 1217b). The sentences the service hands a
    window to show as they are say "is contested: two people hold their
    recovery words and each replaced them; their guardians are to decide
    which is *name*", "can no longer be trusted: what comes from their
    devices may not be from them", and of the person's own, "You are
    contested: ..." and "Your contacts can no longer trust what comes from
    you: ...", without "identity", "keys", "epoch" or "admin device"
    (said "a device that manages the others"). "Contested" stays: it is
    plain English and the word the lists show (clients.md). A new epoch is
    "a new key for a space", as the command line has said all along.
  - *A real contest or freeze in tests* (round 1217b). In debug builds
    only, `CARDINAL2_TEST_CONTEST=contested` or `=frozen` on the service
    makes a typed `recovery-check` (the command line's `recovery check`)
    with the person's words, while one root is in effect, write what a
    thief and the person's answer would: two replacements of that root,
    apart (`recovery::test_contest`), sent to the person's devices and
    contacts like any change to their log. With guardians named that is a
    contest, without them a freeze: `contested` first names two stand-in
    guardians nobody holds where none are named, and `frozen` refuses
    where some are. Any other value is refused. Set at the start, it also
    acts on the check the command line makes before every request that
    takes the words, so a test names guardians first and restarts the
    service with it. While it is set, `recovery-check` by name says
    "unknown command", so that a debug build's check beside the typed
    answer does not answer it twice (the second would find the words
    replaced). `tests/contests.rs` drives both, and what a contact's
    lists then say.
  - *Events 6 and 7 in tests* (node round 1217e, gtk2-7 node 4). In debug
    builds only, `CARDINAL2_TEST_EVENTS=6`, `=7` or `=6,7` on the service
    has it tell `watch` event 6 (`space key refused`, suite 1, of the
    contact's first device in effect) and event 7 (`moved at once`) of
    each contact whose log it holds, once each while it runs, the first
    time that contact's log changes or is read in (the hook of
    `tell_refused_space_keys`). Nothing is written or refused: only the
    events are told, for a window's captures and drives, since neither
    can be brought about on purpose between two real services.
  - *Telling the owner.* `status` lists, for each space this person owns
    that has not ended, the members known here to be frozen who have not
    left (`succeed_without`), with the space's name; held entries are
    counted per space (`held`). No event says so when it changes.
- **What an entry costs** (`tests/cost.rs`, optimized, on one laptop, three
  runs after ids came to cover the signer and nonces the whole signed
  object). In a two-person space, taking an entry that builds on
  everything held (opening it, checking its signature, judging it,
  applying it) took 61 to 67 µs at the 200th entry, 52 to 60 µs at the
  2,000th and 60 to 66 µs at the 20,000th: about 60 µs, and the same at
  any size. It was about 50 µs when an id was the hash of the body alone.
  Running the whole program once, which is what every entry in a shared
  space cost before, took 14 ms at 100 entries, 105 ms at 200, 0.4 s at
  400 and 1.9 s at 800. The graph keeps its log order by putting each
  entry in its place, where it used to work the order out again whenever
  an entry did not descend from every head. An entry held to be invalid
  is a head for good, since nobody builds on it, so with one in the space
  every later entry used to pay for that; now it takes 67 µs at the 200th,
  72 µs at the 2,000th and 70 µs at the 20,000th. What still grows with
  the space is an entry written at the same time as another: it
  recomputes the state ([State](#state-specstatemd-specprofilesmd)),
  0.7 ms at 200 entries, 10 ms at 2,000 and 145 ms at 20,000.
- **An entry signed again** has the same id and another sealed form. The
  first form to arrive is opened, judged and applied; a later one is
  opened and checked like any sealed entry, kept, and offered in
  reconciliation, and nothing is judged again
  (`Space::receive`, `tests/validity.rs`).
- **What only a member can reject, a member keeps**
  (`spaces.md#entries-and-sealed-entries`). Any holder refuses what any
  holder can check, which is never stored. What only a member can check
  (the nonce, the signature, the wraps hash) is stored and
  reconciled like any object, and is no entry: it is not in the graph, is
  never judged, and nothing can name it. The wraps hash is taken over
  field 4 as it came, so a wrap someone added a key to fails it, and a
  field 4 that lists no wraps is still a field 4.
- **No space is public** (D102). A sealed entry with a field 5, the epoch
  key in the clear, is rejected by any holder as one with any other field
  its table does not give (`SealedEntry::decode`), and nothing rotates by
  count (`tests/space.rs`, `no_space_is_public`). `succeed` field 3 is
  read as unknown.
- **History is always shared** (D111, `spaces.md#distribution`). `start`
  field 2, the policy, is read as an unknown field whatever it holds, and
  never written; `set_policy` (op 6) is an op nobody defined, allowed to
  no role, the owner's included. An addition wraps the current key for
  whoever it adds and starts no epoch; a `rotate` carries the key of each
  epoch current in its causal past that this device holds
  (`tests/space.rs`, `history_is_always_shared`).
- **Reading: a group 0.1.29 made not to share its history.** Its rotations
  carried no older keys, and its additions rotated, so its members hold
  every key from when they came. It opens and takes new entries here as
  any group does. `group-add` and `group-rejoin` no longer refuse it
  (`interface.md`): someone added to it now is given the current key, and
  can open nothing from before the last epoch 0.1.29 started there, its
  genesis included, so their device never opens the group. The
  specification leaves it to the owner to succeed such a group before
  adding anyone (D111, Cost); nothing here tells the owner so, or
  succeeds it for them.
- **A reader's one op.** A `set` whose node is `reach_node_id(author)`
  (`validity.rs`, `class`), of any field, in any profile, an account space
  included.
- **Spec ambiguity: "reserved".** Entry field 9 is reserved, and nothing
  says what a device does on meeting one. Chose: a field this
  implementation does not know, accepted, ignored and kept. (Control op 3,
  "not used", is allowed to no role, as the specification now says.)
- **Reading: which fields an op must have** (`spaces.md#control-operations`,
  "An op is what its table says only if it is written as the table says").
  The tables do not mark them. Here an op must have: `start` its profile;
  `add_member` the identity and the role; `keep` the key; `succeed` the
  successor; `create` the kind and the parent; `set` the node and the key;
  `move`, `delete` and `restore` the node. A name that is absent is the
  empty name, a bool that is absent is false, and a list that is absent
  is empty. Every field that is there has its table's type, or the op is
  one nobody defined; `checkpoint` (37) has none it must have, and its
  frontier, state root and state blob are typed like the rest
  ([State](#state-specstatemd-specprofilesmd), Light holders). Where a node id belongs and something else stands,
  the op is read as one nobody defined too: it is a writer's op either
  way, and its entry is not accepted for state either way.
- **A `leave` with fields** is still a `leave`, its fields kept like any
  unknown field, as `spaces.md#control-operations` now says. (What 0.1.12
  and earlier wrote as `remove_member` reads this way.) The owner of an
  account or files space is its author, whom its genesis names owner, as
  the profile table now says ("its owner: yourself", `profiles.md`).
- **Model mapping of space ops.** `rotate` and every profile op (32 and up,
  known or not) but the author's own reach node count as `app` (writers and
  up); control ops this implementation does not define, `set_policy`
  and `set_protocol` among them (retired, D111 and D112), ops whose key 0
  is not an integer (D104), and malformed ops are allowed to no role. An
  `add_member` outside a genesis
  with a role above admin is allowed to no role, whether it names an owner
  or a role there is not (`rules.md` says so only of an owner; `world.py`
  of both).
- **Space ops are strict** (D197). A space op, control or state, is that
  op only with every field its row gives, of the row's type: a `succeed`
  without field 2 (the empty list where it leaves out nobody) or field 4,
  a `create` without its name or fields, a `move` without its name, a
  `rotate` or `keep` without its list, a successor's `start` whose logs
  judged with lack their heads, is an op nobody defined (below 32 its
  entry is invalid; 32 and up it violates the profile). What may be left
  out: a boolean, a retired field, a `start`'s fields 3, 4, 6 and 8 where
  it succeeds none, `add_member` 3, `set` 3, and a checkpoint's fields
  (`state.md#checkpoints` says each may be left out; D197 names only the
  frontier). Every writer writes every field, empty where empty.
- **Writing into a space that has ended** (`spaces.md#ending-a-space`).
  Once an entry on the valid heads would be closed, `Space::write` refuses
  anything but an entry with no ops, or with `keep` ops only. A space with
  no owner never ends: a `succeed` there is allowed to no role (D106), and
  the model's `quorum` is gone (`a_space_with_no_owner_never_ends`).
- **Not yet witnessed** (`spaces.md#authors`, `Space::has_unwitnessed`).
  A hand-on is left out of the answer, though it too is
  not yet witnessed until a `keep` lists it: the answer decides whether a
  device being retired writes an empty entry, which does not keep it;
  the `keep` for each hand-on it made is written apart
  (`keep_hand_ons_of`, [Succession](#succession-specspacesmdsuccession)).
- **Parents are the valid heads.** A new entry's parents are each valid
  entry that no other valid entry descends from, kept as entries arrive; an
  entry held to be invalid is never one. With nothing valid to build on,
  which is a space whose genesis does not count yet, nothing is written.
- **Wraps hash.** `BLAKE3` of the encoding of the list value of sealed
  records, exactly as carried in sealed-entry field 4.
- **The cited author log head** written by this implementation is the last
  entry in log order at which the signing key is in effect.
- **No extensions in a space either** (D104). An op whose key 0 is not an
  integer is allowed to no role, before or after any protocol record
  (`there_are_no_extension_ops_in_a_space_either`). The reach node's `no
  record` is a field of the base, under the key it had
  (`relationship::NO_RECORD`, 31084432587055983); the key 0.1.17 and
  before wrote, from `no-record`, is still read.
- **A space's base** (D112, `spaces.md#control-operations`). `set_protocol`
  (op 9) is an op nobody defined, allowed to no role, however it is
  written; nothing wrote one. A space whose genesis names a base this
  software does not know, in `start` field 5, is not accepted:
  `Space::open_genesis` refuses it (`Error::UnknownBase`), so it is held
  as sealed entries that do not open, as an invitation's genesis is
  refused, until the software is updated
  (`a_space_of_a_base_this_software_does_not_know`). Every genesis written
  here, a successor's too, names the zero base in field 5 (D116; up to
  0.1.31 a space genesis left it out,
  `every_genesis_written_here_names_the_zero_base`). A genesis whose
  `start` has no field 5, or that has no `start`, is malformed
  (`proposals/fresh-start-notes.md`, question 1): `SpaceEntry` refuses
  it, opened or not, and a `start` with no record is no `start`.
- **A member who cannot open an epoch** (D144,
  `spaces.md#a-member-who-cannot-open-an-epoch`, `core/locked_out.rs`,
  `locked_out.rs`). Readings:
  - *Which entry starts it.* From outside, a sealed entry that starts an
    epoch and one that adds a member under it look alike: wraps under an
    epoch with no key here. Either counts. A key of a superseding epoch
    held here would carry this one's, so once everything is held there is
    nothing more to check.
  - *When.* A device in the middle of a sync can hold an addition under a
    new epoch before the entry that started it. It takes itself to be
    locked out only once a reconciliation of the space has ended with
    everything it learned of fetched; what arrives otherwise (a push, a
    mailbox) may only end it. A rotation pushed to it is therefore seen at
    the next reconciliation, every three minutes on an open session.
  - *The person's own log first.* An epoch that does not open may be
    wrapped for a key of the person's own that this device has not heard
    of: another of their devices removed one, and what that wrote in the
    space came before the log. So before it takes itself to be locked out,
    the device reconciles that log with the peer it had the space from and
    with the person's own devices in session, all at once, and judges
    again; after 10 s without an answer it judges all the same. The entry
    itself cannot say so: which keys its writer knew (D354) is inside the
    encryption. Without this the notice it wrote, still trusting the lost
    device, witnessed what a thief had done with it, which then stood
    without the person being asked (found 2026-12-24). In debug builds,
    while the file `CARDINAL2_TEST_OWN_LOG` names says `asked`, the log is
    taken only at that asking, and while it says `never`, not at all
    (`tests/removal.rs`).
    *Known limit, not mended:* where the only peer in reach holds the new
    epoch but not yet the newer log of the person, asking brings nothing,
    and after the 10 s the device still writes that notice, which then
    vouches for what a removed device wrote before it. The person is not
    asked about that. The same holds for any routine entry one of their
    devices makes between the two, by D20.
  - *The newest such epoch.* Nothing outside an epoch's entries orders it,
    and none of them opens, so the newest is the one whose entry came to
    this device last. "Since when" is when this device first found itself
    locked out, kept with the space (`locked-out.json`), across a newer
    epoch too.
  - *Writing it.* Under the current epoch of what opens, on the valid
    heads, and starting no epoch even where one is due by this device's
    record: what it holds may be what the writer's rotation was for. It
    is cleared in an ordinary write, once the device holds the key of
    every epoch the field names. Not written where it would be the
    person's acceptance, nor in a space that has ended.
  - *Left out.* A device of a person who left, and one of a space that
    names a successor, is not judged locked out: the successor says who it
    leaves out.
  - *Another space's first entry.* The trail keeps a successor's sealed
    genesis in the old space's set, and by the letter it is a sealed entry
    with wraps under an epoch this device has no key of. It is no epoch of
    this space, so one that a `succeed` of the owner's names by its sealed
    id is not looked at, whether that `succeed` counts or not. Before, a
    member a lost device had taken out of a group was said to be locked out
    while the change waited for the review, and for good after "Not me"
    (found 2026-12-24; 0.2.5-trial.3 does so). A notice that names such an
    epoch is not listed either, and the device that wrote it clears it once
    it looks again.
  - *An owner who steps out.* The successor the member they asked made
    names them nowhere, and no `succeed` names it while the device they
    asked from is off. The owner's own devices, and no other member's,
    leave out the one that member's answer names, where the ask says the
    owner steps out. Before, their other devices said they were locked out
    until that device was back.
  - *An ended space's notices* are not listed: nothing is written there
    any more, so nothing could answer or clear them.
  - *Who answers.* Every member sees the notices (`locked-out`); one who
    may not write `rotate` is told why, and the owner's spaces come first.
    `refresh` is the yes: an ordinary `rotate`, refused only to a reader
    (and where the space has ended or is not joined). A writer may ask for
    one at any other time too, notice or not (`spaces.md`, "A writer MAY
    also rotate at any other time"); where every notice is of a member
    known to be frozen or contested, it still goes ahead and `left_out`
    names them. Nothing starts one by itself.
  - *Counted in `status`* (D276, round 1217b): `locked_out_notices`, how
    many notices `locked-out` would list (one per member and epoch named,
    as it lists them), computed when asked. A notice comes and goes only
    with a space's entries, whose arrival is already a change to `watch`,
    so nothing else was needed for that.
  - *A member locked out in tests* (round 1217b). In debug builds only,
    `CARDINAL2_TEST_LEAVE_OUT=<the start of a member's identity, hex>` on
    a service makes each `refresh` it answers leave that member's wrap out
    of the epoch it starts (`Core::test_leave_out`), as a writer's mistake
    would: the member's device finds itself locked out and says so, and
    the others list the notice (`tests/contests.rs`).
  - *Their own yes* (D145). A writer whose own device is locked out may
    `refresh` too, by their person's choice: a `rotate` on the entries it
    can open, wrapped for every member a new epoch goes to, itself
    included, carrying the keys of the epochs current in its past. Nothing
    starts one by itself; `locked-out` on the command line says it may be
    done. Another member's next write descends from both epochs and is
    under the later in log order: where that is theirs, the cut-out
    writer opens it, but it waits there for its parents under the epoch
    it lacks, as does everything else written there, until a `rotate`
    that descends from both carries that epoch's key.
- **Asking the device that started the epoch** (D138,
  `spaces.md#a-contest`, `contest.rs`). Over a session already open, or,
  with none, by reaching it as the node reaches any device: at the
  addresses known for it and those its hosts' grants give, then, for a
  trusted contact, through the hosts their reach node names in the space
  this person shares with them (the reach used for calls). The two
  together have 20 seconds; then the writer rotates. Readings:
  - *Whose devices are dialled.* Only this person's own and those of
    trusted contacts. A member who is not a trusted contact has no
    session with this device (connections follow trust, D50), so their
    device is taken to be unreachable and the writer rotates, at the
    cost of one rotation out and one back in.
  - *A write meanwhile.* A writer's other writes are not held back while
    the device is asked (D145): a write made meanwhile starts the epoch
    that leaves the member out at once, since the contest makes one due,
    without waiting for the answer.

**The size of a space** (D345). `successor_size` counts what a successor's
genesis would take, naming everyone and whoever is being added, and
`room_to_remove` keeps 16 KiB of the 256 KiB free. Readings:

- Everyone named is counted as having written, with one head of their log
  each where this device has none, since they soon will have.
- A group is not started larger than that either.
- Measured in a test: with names of 17 letters a group takes 173 members, whose
  successor's genesis is 241,901 bytes, about 1.4 KB each.
- An error for a removal that does not fit says that it would with more
  people taken out at once.

## Succession (`spec/spaces.md#succession`)

Built for groups (`space::succession`, `space::Space::state_at` and
`create_successor`, `state::State::from_canonical`; `cardinald`
`core/succession.rs` and `following.rs`; `group-remove`, `group-role`,
`group-post-again`). Tested in `space/tests/succession.rs`, in the
`core.rs` tests (a removal followed, a role lowered, a member away who
follows later and posts again, two successions of which one stands,
tokens), and end to end in `cardinal/tests/groups.rs`
(`taking_someone_out_replaces_the_group_for_everyone_else`: a removal, a
member away during it, a file and the conversation carried, a lowering,
and a member added to the successor afterwards).

- **Suite moves** (D190, `spaces.md#moving-to-a-stronger-suite`). Space
  suite 2 replaces space suite 1 (`suites::space_suite_replaces`). M1-M3
  are in `Space::successor`, from what the spaces that succeed a space say
  of themselves (`Space::set_successors`, `Successor`: the rules'
  `succ_genesis`, `succ_owner`, `s_leads`), which `Core::refresh_successors`
  works out before each round of following, from the successors held and
  every successor genesis in a space's trail, judged with the logs held.
  `Core::move_to_suite` writes a move: every member as they are, the cut
  the valid heads less any `succeed`, a `succeed` in the old space where it
  is still open, the genesis in its trail either way. Following's
  condition 2 reads "some valid `succeed`", and a move needs none
  (`succession::verdict_as`); D175's wait does not hold a move back
  (`following::may_succeed`). M4 is the rule as it was: a `keep` counts in
  its own space. `validity::by_rules` knows both suites and that 2
  replaces 1; it supplies no `succ_genesis`, `succ_owner` or `s_leads`.
  `group-move` (91) asks for one (D206); `group-create` and `invite` take
  a `suite`, and left out this service chooses suite 1 (the author,
  2026-12-14). The suite an `invite` asked for is written in its
  invitation node, field 12, by the hash of its document (D217), so
  whichever of the person's devices answers makes the relationship in it,
  after a restart too; left out, nothing is written and the answering
  device chooses. A field 12 that is not 32 bytes makes the invitation one
  this software does not answer.

- **Relationship moves** (D188, `contact.md#moving-a-relationship`).
  `contact-move` (51, `contacts::contact_move`) makes the new space at
  once and the invitation (for the contact alone), whose node says so
  (field 11, D208), so any of the person's devices answers it with that
  space's genesis, after a restart too. The invitation goes in a message
  (kind 2) in its `invitation` field (4), with no text (D218); the
  contact's device uses, on its own, an invitation in that field of a
  message of theirs in the space its record names, made for this person
  alone (`take_moves_offered`, at most once a minute each). Text is never
  read as an invitation. Such a message, having no text, is not listed by
  `messages`: the conversation's `parts` say where it moved. Crossing moves
  (D209): same suite, the smaller id, though the record names the own
  move; a suite that replaces the record's is taken; any other crossing
  is told by `watch` event 7, `moved at once` (D219), which the CLI's
  `cardinal2 watch` prints in words.
  Standing nodes (`contacts::carry_standing`): the device that takes a
  move sets its reach node in the new space and writes again, where the
  new space has none of its person's yet, its host offer that stands (the
  same grant bytes) and its guardian persona nodes (the persona's log as
  its service here holds it now, else as the old node holds it); a held
  copy (14) of the person's while the guardian policy in effect names the
  contact, and the person's guardian request (13) not yet answered (D223).
  A read marker is not written again: what was read before the move is
  told from the old space's markers, and a marker of a member in a later
  space covers every message shown of the earlier ones (D224); marking
  read where the new space holds nothing unread from them writes a marker
  there naming no message, and nothing is written in the old space (with
  read markers off, the account's position for each old space moves).
  Unread counts (`conversations`) count every part.
  A yes to the contact's offer to host is written again under their offer
  once it is in the new space, by whichever of the person's devices sees
  it first (`carry_standing_after`, after a space changed). What was held:
  each device notes, in the old space's notes, how many of its entries had
  become valid there when it took the move, or, on the person's other
  devices, when it first saw the record name the new space
  (`Core::note_moved`, `note_moves_seen`); `messages` shows each space the
  relationship moved from, oldest first, with only the messages among
  those, then the new one, and pages across them; its `parts` (D225) say
  each space, its suite, its first message shown, and, for an old one,
  when this device took the move or first saw it (noted then).
- **Group calls in a space of space suite 2** (D192, D202,
  `calls.md#call-keys`). Built in `calls` over `callkeys`: a device whose
  person calls, answers or joins makes its first call key (sequence: the
  time in seconds) and sends its statement on every link; a new link gets
  every statement held whose window is open, own first, then voices heard
  in the last half second, before the presence frame that answers the
  `join`; statements taken are passed once to every other link; the next
  key's statement 18 s after the current began signing, the switch 2 s
  later. Frames, pictures, viewports and camera words carry the key byte
  and are signed by the call key; a frame under no key held goes nowhere
  and is no forgery; a failing one, or a failing statement, lets its link
  go. A statement whose listing is not held is kept (16, 30 s) and tried
  again each two seconds. Members' voices in such a space are `first8` of
  their suite 2 keys' fingerprints; when the members change, the keys of
  voices no longer a member device's go. A device that comes back to a
  call within 10 s of its last statement keeps its key and sends that
  statement again (kept in memory 10 s after the call is let go here).
  Contacts' `ephemeral` messages are read up to 2,700 bytes, a `key`'s
  most; every other signal is still held to 192 once read.

Readings, and what is not built:

- **A succession by a device that is later removed** (D334,
  `spaces.md#a-succession-by-a-device-that-is-later-removed`).
  - *Vouching.* `Core::follow` ends with `vouch_for_own`: for each space
    and successor held open here where the successor stands, was checked,
    and would be followed, where the `succeed` or the genesis, by another
    device of the person's, is not yet witnessed: an empty entry in the
    successor and one on the `succeed`, but none on a half it wrote itself
    or on already.
    So a second device of the person's writes nothing once one has vouched
    for both, and vouches when the one that did is removed
    (`a_third_device_vouches_once_the_one_that_did_is_lost`).
    **Reading:** a new owner's other devices vouch for the genesis the
    device that took the space on wrote; the `succeed` there is the old
    owner's. Nothing is written while the person's identity is contested,
    in a space they left, or for a succession they declined.
  - *The review.* A `succeed` that nothing vouched for is among what
    `review` lists, in `changes`, and spaces with one come first.
    `review-keep` keeps the other half too, in the same call
    (`Core::keep_other_halves`), or as the successor arrives where it is
    not here yet. Where the review of either space leaves a succession
    out, neither half awaits a review any more, nor does anything else of
    the person's in that successor. **Reading:** a successor whose only
    work awaiting review is its genesis is not listed beside the old space;
    one with more is listed after it, since its messages are a space's own
    to review. `latest` leaves out a `succeed` and empty entries where
    there is anything else.
  - *Until the genesis is kept.* The review keeps the `succeed` in the old
    space and the genesis in the successor, and a member's device may have
    the first before the second: the old space then leads to a successor
    nobody is in, which only a member of it can bring the `keep` for.
    **Reading:** a successor that the `succeed` that stands names, whose
    genesis is set aside, is synced meanwhile with those its genesis names
    (`Core::waits_for_keep`), a member reached with a token among them. The
    text does not say who may name that set. The device asks for it as the
    old space comes to lead there, since what was offered of the successor
    before was not taken.
  - *The old group meanwhile.* The account of a device that followed names
    the successor alone, and "the genesis first" speaks of the spaces the
    account lists, so after a recovery the old group's genesis would wait
    for the review too, and its members would be in no group until then.
    **Reading:** a space that a listed one came after, by `succeed`s of the
    person's, is listed through it, and its genesis is kept at once
    (`Core::keep_geneses`).
  - *A review while the space arrives.* What a removed key signed that
    arrives after the space was reviewed is left out for good (field 3
    names the key), and a `succeed` is often the last of a group to
    arrive, waiting for the log of the member it takes out: "Keep all"
    pressed a moment early would leave the change out. **Reading:** a space
    of which something held here still waits (for what it builds on, a log
    or a key) is one "this device does not hold yet": `review` gives it
    with `held` false, and `review-keep` refuses it, for at most a minute
    from when this device began holding it
    (`CARDINAL2_TEST_ARRIVING_MS`), as what waits may never be complete.
    What comes later still is left out, and nothing tells the person; the
    text does not speak of it.
  - *What a `keep` is written on.* A `keep` that covers a `succeed` is
    written on it. Any other goes on the valid heads; **reading:** where
    nothing is valid, on the latest entries set aside that neither end the
    space nor follow such an entry, where `spaces.md#authors` says all the
    heads held. Written on a `succeed` left out, everything built on the
    `keep` after would be closed if the succession were kept later.
  - *Which device hands on.* **Reading:** where a member said yes to the
    owner's ask, "the owner's device then writes the `succeed`": here only
    the device the owner asked from (`Core::asked_from_here`), once it is
    on. Any device of theirs did before, so a thief's ask from a stolen
    phone would have been carried out by the laptop at home, and stood
    with nobody having confirmed it.
  - *A hand-on.* It carries field 5, and a successor whose owner is not
    the one its `succeed` says is neither followed nor offered. `to_confirm`
    asks on the person's other devices, on the group it was handed on as.
    **Reading:** that is an offer to the old owner too, and an offer has no
    `to_confirm`: until one of their devices takes it up, `groups` tells of
    the hand-on by the offer's `handed_on` alone, and
    `group-confirm-move` with `group` the old group confirms it already. It keeps the `succeed`
    alone. One that fell with a lost device is in
    `did_not_stand_changes`, with `handed_to`, `to` and `waits` false, and
    is confirmed with `group` and `moves` the group it left. **Reading:**
    a yes is refused where the group has moved on to another since: kept,
    it would take the group from where its members are.
  - *Undo.* `kept_changes` gives every group change by a device removed as
    lost, or by a recovery, that stands, latest first. **Reading:** the
    device that removed the lost one lists them (`recovered.json`, `lost`),
    since the log does not say a removal was of a lost device; `review` and
    `did_not_stand_changes`, read from what counts, are the same on each.
    One that left nobody out and changed no role has nothing to undo, and
    says so.
  - *The narrower fallback.* Where the owner did the same again before
    reviewing (Cy taken out of the old group a second time), keeping the
    first change gives the old group two successors, and the rules say
    which stands (`spaces.md#ending-a-space`): a "Keep all" may move the
    group back to the first. Nothing here warns of it yet.
- **Relationships, and spaces with no owner** (D106). Nothing here writes
  a `succeed` in one, and no request asks to. One written anyway, by
  0.1.29 or anyone, is allowed to no role: the space never ends, and
  nothing follows from it. That is the spec's rule, not a gap: a
  relationship moves to a stronger suite by a new genesis instead (D188,
  `contact-move`).
- **Offers** (`spaces.md#following`, "Handed on", "A frozen owner").
  A successor handed on, or written by an owner this device knows to be
  frozen, is checked as any successor is (conditions 2 and 3) and, where
  it names this person, held and offered: `groups` lists it among
  `offers` (its `from` is whoever added them there, the new owner for a
  space handed on), it takes the old group's place in the list, and
  `group-join` or `group-decline` answers it. Joining writes the
  account's node for it as following does (field 4, local name,
  placements), where the person had joined the old one
  (`Core::joining_ops`). A frozen owner's successor is joined although
  offers from someone frozen are otherwise refused: it is no new
  membership. The offer says so in `handed_on`, in words ("Ana handed
  Garden club to Ben", "… on, with no owner", or "Ana moved Garden club
  here, and can no longer be trusted", clients.md's row for the group
  joined, since round 1217b), and names the group it takes the
  place of in `was`. A hand-off that is the person's own doing (they own the
  old space, or made the successor) is followed without asking. One
  handed on that does not name this person is told as left out. A
  device that followed before it learned the owner was frozen stays,
  and `Core::moved_by_frozen` says so, which `groups` gives as the
  group's `moved_by_frozen`. One
  that does not match the space it ends is not followed, and is shown
  only as the group's `ended` reason.
- **Handing a group on** (`profiles.md#group`, D293). A member makes a
  successor of the group as its owner (`Core::make_handed`), naming the
  old owner below owner so that they can open it and check it, and its
  sealed genesis goes in the old group's set. The owner's devices list
  such groups (`Core::hand_on_offers`), and `Core::hand_on` checks one as
  a member's device would (conditions 2 and 3) and ends the group with a
  `succeed` naming it. The requests are `group-hand-on` (92) and
  `group-take-on` (93), since node round 1217f ("A group handed on to a
  member who agrees", in [After a loss](#after-a-loss-d241d247-d252)); the
  owner's device hands the group on as it follows
  (`Core::hand_on_asked`), not reconciled first as `group-remove` is:
  the successor is the member's, written already.
- **A `leave` said again** (`spaces.md#what-the-successor-does-not-carry`).
  A member who had left the old space, and whom the successor names,
  writes `leave` again there when its device follows, with the emptied
  reach list leaving writes. Tokens the host gave for the old space are
  not revoked again for it (that is done by the daemon when the person
  leaves, and was done then).
- **Fresh starts.** `group-start-fresh` (94, D294, node round 1217f)
  writes one, reconciled first as any succession; see "A fresh start", in
  [After a loss](#after-a-loss-d241d247-d252). One that arrives is followed,
  its state at the cut
  computed without what was deleted there, and nothing is counted as not
  carried there.
- **History** (`spaces.md#what-comes-across`, "History"). No device
  drops a group's history, and a light holder never trims a space that
  has ended, so the old space is kept for good, which covers "until
  every member the successor names has written". A file's versions are
  shown with those of the history of each space it succeeds behind them,
  as one numbering (`file_history::versions_behind`, used by `history`,
  `restore` and `save`); a space's history is the causal past of the
  `succeed` that names the next, so what arrived there outside it is not
  shown. Messages are not: what the cut carried is in the successor's
  state, which is what clients show, and an edited message's earlier
  texts are not shown anywhere. Deleted files (`deleted`) are the
  successor's alone. `start` field 7 is retired (D106): not written, and
  read as an unknown field where 0.1.29 wrote it. A member added to a
  successor later reads its initial state and nothing of the history
  before.
- **Light holders** ask nobody for the state at a cut: a succession is
  one of the things a light holder fetches its whole history for, and it
  follows once that is here ([State](#state-specstatemd-specprofilesmd),
  Light holders).
- **Who was taken out** stays named: a group's member nodes are carried,
  so those taken out are listed (`group::taken_out`) by the name the
  others saw, and what they wrote before shows them by it. Display only.
- **Carried over** (`spaces.md#what-comes-across`, "State"). Where a
  successor was opened unchecked, on an initial state fetched from
  someone, `Core::carried_unchecked` gives each node it carried, with
  the creator the state names, and who wrote the successor. `groups`
  names that writer as the group's `carried_by`, and `messages` and
  `files` mark what it carried `carried`; a message's `from` is the
  creator the state names, on the writer's word. Once checked, nothing is
  marked.
- **Storage labels** (`profiles.md#account`, "A successor takes its
  place"). Not built: account kind 8 is not in base 1, and storage at
  hosts waits for R15. On a device, chunks are served and kept by id,
  whatever space names them, so the old space's chunks serve the
  successor there already.
- **What is not counted is not shown.** An addition the cut did not
  carry is not shown to whoever made it, nor a `rotate` or `keep` left in
  the old space; and when a key is removed, nothing
  shows the person what that device wrote that a successor carried, or
  offers to delete it there.

Readings:

- **The cut** is the valid heads the writing device holds. The owner's
  device refuses to succeed a space while the identity log of anyone who
  wrote in the cut's past is not here. **Field 8**
  pins, for each author of an entry in the cut's causal past whose log
  that device holds, that log's heads and those of every log held under
  its label, as `IdentityLog::all_heads` gives them, sorted. An author
  whose log it does not hold is not pinned, and is judged with none.
- **A pinned log** is the log's genesis and its own entries that are a
  pinned head or in a pinned head's causal past, and of each log held
  under its label for another identity (a guardian's), the entries in
  the causal past of its pinned heads (`space::succession::pinned_log`).
  This last is not tested: nothing here sets up a guardian's log under a
  succession. The pinned logs are
  evaluated together, with each other and nothing else. A device that
  lacks a pinned head of its own copy of a log cannot work out the state
  at the cut yet, and says so ("it cannot be checked yet").
- **The initial state** (`start` field 4) is one blob of the canonical
  state's encoding, encrypted with the convergence secret of the
  successor's first epoch. Encryption being convergent and chunking
  content-defined, a member that works out the state at the cut makes
  the same blob: condition 3 of following is that the reference it makes
  is the one the genesis gives, as encoded. It fetches nothing, and keeps
  the chunks. The writer and every follower keep the canonical state in
  `initial-state.bin` beside the successor, and open the successor on it
  when they start; until it is there, nothing of a successor is opened.
  A successor whose `start` has no field 4 starts from an empty state,
  and is followed only where the state at the cut is empty. What a
  device made of a successor is not worked out again while nothing it
  rests on changed: what the old space holds, the geneses here, the
  identity logs. Geneses in the trail are kept once each, and each is
  opened once.
- **A member who holds no space before** (one added to a successor, or a
  device of theirs) fetches the blob the genesis names, from this
  person's devices or any contact in touch, who serves it as part of the
  groups the two share, and opens the successor on it unchecked: there is
  nothing to check it against (`spaces.md#what-comes-across`, "State").
  Where the old space is held by the time the blob comes, it is refused,
  and the successor is followed by checking instead. Where the old space
  comes later, the successor is checked then, and left, with the person
  told, if it does not match.
- **Reading a canonical state back** (`State::from_canonical`). It does
  not record the place of the op that wrote each value: values of one
  entry keep the order they are listed in. Nor does it record the entry
  that created a node: a carried node is taken to have been made by the
  entry that set its position (field 7), which is the one that created
  it unless it was moved since. Carried nodes need no `create`, rank
  first, and every entry of the successor descends from the entries that
  wrote their values and positions. A carried read marker reads every
  carried message up to the one it stands at, by rank. A canonical state
  in which a parent is not a node it records, or a node is its own
  ancestor, is refused.
- **Admin-only values do not carry** (designer, ASK 9 = b, 2026-11-22;
  `profiles.md#group`). A group counts only an admin's say on its name,
  its introductions and its member nodes, and a canonical state does not
  say who wrote a value, so in a successor the values those fields carried
  count for nothing. The owner sets each of them again, to what the old
  space resolved (`group::reassert_ops`), in the successor's **genesis**,
  beside its `add_member`s, so a follower shows the group's name from the
  genesis on. (Before, in the owner's first entry after it, and a follower
  showed no name until that came.) A successor written before this, whose
  first entry did it, still reads, and that entry is still nobody's work.
- **Whom a successor names.** Every member of the group who has not
  left, with the highest role they hold, but whoever is taken out, and
  with the lower role for whoever is lowered. A member who had left is
  not named, and is among those field 2 of the `succeed` lists as left
  out: the next key would not have been theirs either.
- **What else the genesis says.** No policy (D111), the zero base's
  protocol record (D116), and no `start` field 7 (D106).
- **Not sent until the space is known to be open**
  (`spaces.md#ending-a-space`). The space is reconciled with every peer
  in touch that holds it before the `succeed` is written, not before it is
  sent: where it had ended meanwhile, this device follows, and does what
  was asked in the space that stands. Where the owner has no other device,
  no rival can have been named, and nobody in touch is no reason to
  refuse; where they have one, nobody in touch is, and the request fails
  saying so.
- **The trail.** A successor's sealed genesis is kept in the old space's
  set, so that reconciling the old space gives it. A `succeed` that came
  in a notice, without the genesis, which is too long for one, makes the
  device reconcile the old space with its peers. The trail's `keep`s are
  written on the `succeed` (`Holder::write_keeps`), and what vouches for it
  too (`Holder::write_vouching`).
- **Following** checks conditions 1 to 4 in this order: the genesis names
  the old space and its cut is behind every valid `succeed` naming it;
  its writer is the old owner and it names them as owner; that owner is
  not known here to be frozen; it names this member; its initial state is the state at the cut. A
  member that can open no wrap of the genesis is left out whatever the
  `succeed` says, but is told so only when field 2 names it: otherwise it
  cannot tell a genesis it cannot open from one that has not come.
- **The account.** A device that follows writes a space node for the
  successor, with field 4 naming the old space, and copies into it what
  the account had recorded for the old space: its local name, "no hosts
  here", every placement and every "not this host here"
  (`account::successor_ops`); and in the journal, where it holds no read
  position for the successor, each of the old space's
  (`journal::successor_position_ops`). Only where the person had
  joined the old space: following joins nothing that was not joined. Two
  devices that follow at once write two nodes, which say the same. Where
  the successor's node is there already, a device that follows sets on
  it what it lacks of the no ([Hosts](#hosts-spechostsmd), "Under a
  succession").
- **A declined offer** (`Core::is_declined`, `Core::declined`). A space
  the person said no to is not followed: following it would offer it
  again, since nothing in the account says no to the successor. A space
  held here, or known to the account by field 4, that succeeds one they
  said no to, and that they have not joined, is declined with it.
- **Ids.** Whatever named the old group, a request with its id, an
  offer, a token, names the successor that stands here
  (`Core::current`). A successor this device followed that no longer
  stands names the one that does, or the old space if none does.
- **Added again after being taken out.** A successor left the person out,
  and someone adds them to it later: they are asked, as anyone added is
  (`spaces.md#holding-a-space`: following accepts a space as its owner made
  it, and not being added to it again later). The genesis opens with the
  key the addition brought, and is checked against the old space as one
  followed is. Whether the addition itself counts is judged once the space
  is open; one that does not count offers nothing. Before (0.2.4 to
  0.2.5-trial.4), a device that held the space they were taken out of tried
  the genesis's own wraps alone, found itself left out and stopped, so that
  they were listed as a member and never got it (found 2026-12-24).
- **Work not carried** (D106, `spaces.md#what-the-successor-does-not-carry`).
  Nothing is posted again on its own. What is counted, as `held_back` in
  `groups`, is each valid entry, accepted for state and holding work,
  that this identity wrote with this device's key in the space a
  successor stands in place of (or in a successor of it that no longer
  stands) and that the one standing neither holds nor carried, nor that
  was sent again already. Into a fresh start, nothing. Entries of
  control ops alone, and the owner's first entry in a successor, are
  nobody's work. A successor whose cut cannot be worked out here (a
  pinned log missing) counts nothing. Where the person's role there no
  longer lets them write, the count is `not_posted` instead.
  - *A successor that does not count, or not yet* (a device since lost made
    it, and nobody of its person's kept that). Nothing in it is valid by
    itself, so what this device wrote there is judged by the state as it
    stood: with its maker's log as the genesis pins it, and everyone else's
    as it is. It is counted while the change waits for the review and after
    "Not me", in the space the devices went back to. What its entries name
    is live on this device until it is sent again. Kept after it was sent
    again, the successor has the first writing, and the second stays in the
    old space, not counted. Before (0.2.4 to 0.2.5-trial.4) it was counted
    nowhere, and nobody was shown it (found 2026-12-24).
  - *Reading: as its author left it.* What was deleted since in the space
    it was written in is not sent again, and a field its author set again
    since goes as they last set it. The entries that did so are not counted.
  - *What cannot be sent again*, since it changed what somebody else made
    and the space that stands does not have, such as a new version of a file
    of theirs, is counted in `not_posted` too, and stays counted. Before, it
    was counted in `held_back`, and dropped without a word on sending.
  - **Reading: one device's work.** Each device counts and sends what it
    wrote itself, so that two of a person's devices never send one piece
    of work twice; the person sees all of theirs across their devices.
  - `group-post-again` sends it again, the person having said so
    (`Core::send_again`, `space::succession::send_again`): each entry as
    one new entry written now, its application ops as the space that
    stands can take them. A node it has is named as it is; a `create`
    whose parent it lacks goes under the nearest node above that it has,
    or the root; a field naming a node it lacks is left out, and so is an
    op on such a node. Nothing is written beside, and `create` field 5 is
    never written. The ops' hash is noted in `succession.json` before the
    entry is written, so that one written just before a crash is found
    and not sent twice; which entry stands for which is kept there too,
    and 0.1.29's notes of what it posted again are read the same way, so
    work it posted is not counted again.
  - `create` field 5, written by 0.1.29 when it posted work again, is
    read as an unknown field: the node is a new node, and an op naming
    the id it had names nothing (`State::now_called`).
- **Two successions** (`spaces.md#ending-a-space`, "One successor
  stands"). A device that followed one that no longer stands follows the
  one that does, and counts there what it wrote in the other; the
  owner's devices note each successor of theirs that did not stand, which
  `groups` gives as `did_not_stand`, for the person to do again what it
  was for. Nothing asks before following, so a member left out of the one
  that stands is told so, and keeps the old group.
- **Tokens** (`hosts.md#delivery-tokens`, "A successor"). They do not
  rotate with epochs here ([Hosts](#hosts-spechostsmd)), so none is
  replaced on following either: the reach nodes the successor carried,
  and with them the tokens, serve it until each member sets its own
  afresh. Where the succession left someone out, a host gives the
  successor a token of its own in place of each one of its person's that
  the successor carried (`Core::own_entry_due`); the old one stays active,
  for those who have not followed, and nothing revokes it once everyone
  has (step 3). A token given in an old space is taken for the space that
  stands in its place; an envelope left under one opens with whichever
  space of the succession holds the epoch it names, so that a member who
  followed first reaches one who has not yet; and a session opened with
  one may reconcile the old space and the one in its place.

## State (`spec/state.md`, `spec/profiles.md`)

- **Checkpoints and light holders** (`state.md#checkpoints`,
  `#light-holders`, `space.rs`, `light.rs`, `cardinald/src/light.rs`,
  `tests/light.rs`). Built, with these readings where the specification is
  silent (`../core` branch `light-holders`, `proposals/light-holders-notes.md`):
  - **Who writes a checkpoint, and when.** The light device itself: as
    it starts, while it holds the whole history (or the state at its last
    checkpoint and everything since, which is the same state), and again
    once 1024 entries have come since its checkpoint. Its frontier is its
    valid heads, as the table says (the entry's own parents). Field 3, the
    state blob, is written (D140): one blob sealed under the checkpoint
    entry's own epoch, its chunks in the device's store. Full devices
    write none; any holder checks one against what it holds
    (`Space::check_checkpoint`).
  - **Starting from another device's checkpoint.** A device made light
    first looks for a valid checkpoint of its own identity, by any of its
    person's devices, with a root and a state blob and fewer than 1024
    entries after it; it fetches the blob, checks it against the root and
    starts there (`Space::go_light_from`). One that does not match or
    cannot be had is not tried again until a restart, and the device
    writes its own. A stale light holder still fetches the whole history
    rather than asking for a newer checkpoint.
  - **A reader's checkpoint.** `checkpoint` is an application op, a
    writer's. A device whose person is a reader in a space keeps a
    checkpoint of its own there, written nowhere: the same frontier, root
    and state, which it trusts because it worked them out.
  - **What a light holder keeps of what came before.** Not only sealed
    ids. Whether a new entry is valid turns on its author's role and on
    whether the space had ended, which are read from control entries, and
    on witnesses and keeps, which are read from entries' keys, cited heads
    and parents. So of each entry before the frontier this node keeps a
    skeleton: id, parents, author, signing key, cited head, epoch, time,
    its control ops and its own reach sets, and each other op's number
    once (so the role its ops need is the same). Whole: the genesis, the
    frontier, every entry that carries wraps or starts an epoch, every
    `succeed` and `keep` (the trail, `spaces.md#following`), and every
    entry that no entry signed by another key descends from (what only
    this device may hold). Validity is therefore judged as a full holder
    judges it, and a skeleton costs about 56 bytes and its sealed id 32.
  - **The triggers.** Fetched for exactly when its state could differ
    from a full holder's: an entry before the frontier starts or stops
    being valid (what a `keep`, a witness citing an old head, a removal,
    a guardian decision or a change in whether an identity is contested
    can do; the skeletons let this node see it, so it does not fetch for
    a `keep` or an old head that changes nothing there); a valid entry
    that does not descend from the whole frontier, or descends from one
    that does not; and a succession. Until the history is back such an
    entry is held as if it had not arrived: not applied, and never a
    parent of what the device writes.
  - **How it fetches.** It takes what it holds by id out of its set and
    reconciles with every holder in reach: no request for a checkpoint is
    sent, since the device writes its own once the history is here.
  - **Joining light.** A new device fetches every entry once, as a full
    one does, since it must open each to learn its id, parents and control
    ops; then it starts from one of its person's checkpoints, or one of
    its own, as above.
  - **What it cannot show.** Old versions, deleted files and history
    views read entries, and a skeleton has no ops: before the checkpoint a
    light holder shows none of them. The state is the same. Content that
    only those versions named is named by nothing here any more: the
    hourly pass leaves it, and `free-space --unnamed --delete` frees it.

- **A node made in the same entry** (`state.md#a-node-made-in-the-same-entry`,
  `entry.rs`, `tests/index.rs`, `vectors/state.json`). Field 2 of `create`
  and of `move` may hold an unsigned integer, the place of an earlier
  `create` in the same entry. It becomes the id in the one place an entry
  is read (`SpaceEntry::from_signed`), which a built entry goes through as
  well, so nothing after that step holds an index: an op's parsed form has
  the id and its record the bytes as written. An op read outside an entry
  that holds an index names no parent (`SpaceOp::from_record`). What names
  nothing parses as an op of that number that nobody defines: it is a
  profile op for validity, so a writer's entry is valid and a reader's is
  not, and it is not accepted for state.
  - **Reading: integers.** An index is read at the full width an integer
    has (below 2^60), and compared with the op's own place before it is
    used for anything. A negative integer, text, a list, and bytes of any
    length but 16 name nothing.
  - **Reading: "at which there is no `create`".** Asked of the parsed op:
    an op numbered 32 whose own fields are wrong is not one. Nothing can
    tell the difference, since such an op puts its entry out of the state
    by itself. For the same reason the test for a `create` at the index
    changes no result: the id derived for an op that creates nothing is
    the id of no node. It is kept because the specification states it.
  - **Reading: a `move` under a node the entry creates, and a cycle.** A
    `move` whose index names a node that the entry then moves under the
    moved node is a cycle like any other: the entry is accepted, and the
    merge skips the move that would close it.
- **A delete reads the ops before it in its own entry**
  (`state.md#deletion-yields-to-concurrent-work`). What is beneath the
  deleted node is what the delete's causal past and the `create`s and
  `move`s before it in its entry put there, in both ways the state is
  worked out and in the definition the tests compare them with
  (`State::compute_by_definition`). So `[move Photos under G, delete G]`
  takes Photos, and a concurrent edit of Photos keeps G, as with two
  entries.
- **Reach nodes** (`state.md#nodes`). A reach node is in no registry of
  created nodes, so an op that names one is refused exactly as an op that
  names a node nobody created, with one exception: a `set` by the identity
  whose reach node it is. Nothing here asks whether sixteen bytes are some
  identity's reach node, which could not be answered without knowing every
  identity; both reasons reject the entry, so the answer is never needed.
  A `set` written beside, and a cleared field, behave as on any node.
- **What a delete deletes** (`state.md#deletion-yields-to-concurrent-work`,
  which says it since 2026-11-21). A delete of N flags N and every node
  beneath N in the delete's causal past that is not already deleted and
  that no concurrent op touched; N is flagged delete conflict if touched.
  A `restore` of N clears N and the nodes beneath it that the same delete
  flagged, so a file deleted on its own before its folder stays deleted
  when the folder comes back. (Before, a delete flagged again what was
  already deleted, and such a file came back with its folder.) Views hide
  everything beneath a deleted node.
- **A delete of what is already deleted does nothing** (designer,
  2026-11-22). No flag is set and no delete conflict, whatever is
  concurrent with it, so a file made in a deleted folder since its delete
  is not flagged by a second delete, and comes back when the folder is
  restored. (Before, a second delete flagged it, and it stayed deleted.)
  Two deletes of one folder made at once still both yield, as before: each
  names the folder, which touches it.
- **The delete number** (designer, 2026-11-22; `state.md#canonical-state`;
  `vectors/state.json`, `a_restore`). Field 6 of a node record in the
  canonical state is 0 for a node not deleted, and otherwise the number of
  the delete that took it, the same for every node one delete took,
  counted from 1 in the order the records, sorted by node id, first reach
  each delete. A canonical state numbered any other way is refused, as one
  no device computes (a bool's `true` is the integer 1, so a state with one
  delete written as before still reads). A successor's initial state is
  read with each carried node's number, and a restore there clears the node
  and every node carried with the same number. The
  numbers are the canonical state's alone: a device keeps which op took a
  node, and numbers the deletes afresh each time it writes the state.
- **A restore of a node left in delete conflict** (designer, 2026-11-22;
  `state.md#deletion-yields-to-concurrent-work` and `#canonical-state`;
  `vectors/state.json`, `a_restore`, `after_both_numbers` and
  `conflict_in_a_successor`). A delete that yielded at N still took what
  beneath N nothing touched; a restore of N brings that back, as a restore
  of a deleted N brings back what its delete took, and clears N's delete
  conflict. The canonical state gives such an N the number of the delete
  that yielded there, with field 8 true, which says it is not deleted; so
  in a successor too a restore of N brings back what that delete took.
  A node flagged by a `delete` written beside has no delete there, and 0.
- **Any kind, anywhere** (`state.md#operations`). A `create` is accepted
  whatever its kind and wherever it puts the node, and the files and
  account profiles reject nothing for kind or place any more. What shows a
  space steps over what it has no meaning for, with everything beneath
  it: the files view lists only folders, files and links, and only in the
  root or in folders all the way up (`Files::list`, `Files::belongs`); a
  conversation is the conversation node, wherever it has been moved
  (`profiles.md#relationship`, "Which node is the conversation"), a
  message a message in it, a reaction a reaction under a message; an account's devices,
  contacts, hosts and spaces are those at the top, and a placement one
  under a space node. An op the profile does not define still puts its
  entry out of the state.
  A `move` is accepted wherever it takes a node, a cycle aside, which the
  merge skips. Conflicts in nodes the folder does not show are not listed
  by `cardinal conflicts` or counted in `status`.
- **File content and conflict copies** (D383, `crates/space/src/versions.rs`).
  Which versions a file has, and which of them are copies, is told by going
  through every entry that set its content, in log order, each time a value of
  a file with several changes; what comes of it is kept while the values are
  the same. A file with one value is that version, and its history is not gone
  through. One with the same value set by one entry and by another beside it is
  told from the history like any other. A light holder starts from its
  checkpoint, so to it the versions there have no known writer: it shows
  `name (conflict).ext` where a full holder shows a device's name. `conflicts`
  and `status` leave out a file whose several values are one version.
- **A copy in the mounted folder** (D383) is written to, truncated, saved over,
  renamed and moved like a file, and has the mode of its file: a `chmod` of it
  is refused with `EACCES`. Moved to a place that `.cardinalignore` keeps on
  this device, or into another space, it is refused with `EXDEV`, so that `mv`
  copies it. Some programs save by moving the old file aside, writing a new one
  and deleting the old, or by deleting it first. Where the file has copies and
  this happens within one burst, before anything is committed, it is taken for
  the save it is; later, the copy goes with the file that was moved aside.
- **Cost of state updates.** A valid entry that descends from every valid
  entry is applied incrementally, and one that is not valid changes nothing.
  A valid entry concurrent with one already applied is taken in touching
  only the nodes it touches (`State::insert`): a create or a set directly;
  a move by taking back the moves after it in log order and making them
  again (each move applied is kept with what it replaced, which is memory
  paid per move); a delete against the tree as it stood at its place. A
  delete concurrent with the entry is left as it was where the entry names
  nothing at or beneath that delete's node in the delete's past, which is
  read from the tree as it stands where no node on the way up was ever
  moved. The whole state is still recomputed, O(n log n) plus O(n) per
  `delete`, where that cannot be told: a node on the way up was moved at
  some time; the concurrent delete's entry also moves; the entry deletes
  and an entry concurrent with it before it moves; it deletes or restores
  and an entry after it in log order deletes or restores; it moves and an
  entry after it restores. Entries that become valid late, as when their
  author's log comes after them, up to 64 at once and with nothing valid
  after them, are taken in the same way in log order; any other change in
  which entries are valid, and any for a light holder, recomputes the
  state. Validity itself is not recomputed
  ([Spaces](#spaces-specspacesmd)).
- **Written beside.** A `set` written beside adds its value and supersedes
  none; a `delete` written beside deletes nothing and flags the node delete
  conflict, and does nothing on a node that is already deleted. They are
  written for a local change of what came from elsewhere and was not shown
  yet
  ([Daemon](#daemon-mount-and-cli-cardinald-cardinal), "What a local change
  has seen"), and `set`s for the versions of a file that a save leaves (D383).
- **Only folders, files and links have names** (D264,
  `state.md#nodes`). One function decides it
  (`cardinal_space::state::unnamed_kind`): every kind of the account,
  relationship, group and journal profiles but the shared folder's folder,
  file and link (5, 6, 7). Every entry the service writes goes through
  `state::as_written`, which gives a `create` or `move` of such a kind the
  empty name whatever the caller passed; the profiles' helpers still pass
  labels, which never reach an entry. A `create` or `move` that gives one
  another name is not accepted for state, as a whole. **Readings:** a
  retired kind (account 12, 19, 20) and relationship kind 9 ("not used")
  are read as kinds the profile does not define, so not held to it; an
  application's document node (kind 0) is not held to it either, the
  application not being one of the specification's profiles, and the
  service writes its title there as before.
## Applications (`spec/profiles.md#applications-normative`, `spec/apps.md#the-application-interface`)

Stage 3, first step: the application document, document nodes, approvals
and the application interface at `api` 1 (a draft), driven by
`cardinal-calendar`. What is not built, or was read one way:

- **Not built:** real-time channels, `open` and `preview` for
  handlers (and with them the formats a program handles, approval field
  7), and `persona`, which `apps.md` itself lists as not yet built, with
  no number. The "accept without asking" rule of
  `proposals/applications.md` is not in `apps.md` ("Offers are the
  person's"): it was for families, which D105 removed. No sandbox of its
  own is asked for: `apps.md#the-limit` asks a service to refuse a
  program that is not sandboxed or say plainly that it can read
  everything, and the questions say so.
- **How a program is named** (`apps.rs`). On Linux by its executable
  (`/proc/<pid>/exe` of the peer, `SO_PEERCRED`); on Windows by the image
  its process runs (the pipe's client, `GetNamedPipeClientProcessId` and
  `QueryFullProcessImageNameW`), on a pipe only the person's account may
  open. Neither is isolated, and the questions say so ("Any program on
  this device could read all of your Cardinal data"). On Android the
  socket is in the app's folder: a process of the app's own (this
  service's user) is named by its executable, one of another user is
  refused, and a program of another app comes through the app, over the
  bridge (`CARDINAL2_APP_BRIDGE`, `apps.rs`, The bridge), named as the app
  says, by its package and signing certificate, and isolated: `hello`
  says `isolated`, and its questions leave the sentence out. The bridge is
  this implementation's, between the service and its own app, as the
  Bluetooth bridge is; `apps.md` says the service "learns the program
  from its peer", which on Android is the app that hands the connection
  over. A packaged Windows program (a package family) is not named: an
  app container cannot open the pipe.
- **Questions are in memory.** A program's `approve`, `new-space` or
  `share` waits on its connection until the person answers
  (`cardinal approve`); a restart, or the program going, drops it. A
  question's number is never given again, a restart included
  (`asked.json`), so an answer to one that is gone answers no other.
- **File handles** of `file-put` and of files a program was given are
  kept in memory: a handle from before a restart must be had again from
  `nodes`. `file-put` takes a path on the device's disk, as the person's
  `put` does.
- **Joining** an offered space of an application (`app-join`, 225)
  writes the account's space node and an entry in the space, which is the
  joining (D162), and takes the window's answer about naming the person's
  hosts there in `reach`, as `group-join` does (`apps.rs` `join`,
  `groups::answer_reach`; D166, D182): left out, a no.
- **Declining** an offered space (`app-decline`, 230, D282) writes the
  account's space node for it with field 3 (declined), as `group-decline`
  does: `app-offers` lists it no longer, on every device of the person's
  once the account reaches it. Offered again, by the same person or by
  another, it is still not listed (`Core::declined`, which also covers a
  successor of a space declined), `app-join` finds nothing offered by
  that id, and nothing is written in the space. A share's *app question*
  carries `space_name` (8), the person's name for the space (the
  account's), beside `name`, the program's.
- **One document, one space at a time** (D105). A document with field 3,
  7 or 8, or a place that is not a kind of its own, is malformed, and a
  program that gives one in `hello` is refused. A program gives the
  documents it implements, each an application of its own; what it may
  write in a space is checked against that space's document alone, and
  what it reads is typed by its own copy of the space's document, or else
  by the space's document node. No child document node is ever written.
- **What a program may have is asked once** (D366, `approvals.rs`,
  `apps.rs` `may_have`). `approve` or `new-space` for an application the
  person has not said of asks for it and for every other application given
  in `hello` they have not said of, by title in alphabetical order; the
  answer is written by `app-answer` itself, in one entry of the account,
  before the program hears of it. A second connection of the same program
  waits for that answer and takes it as its own. Readings and choices:
  - The question's sentence lists titles after a colon, as written, at most
    six and then how many more; a title is cut at 60 characters and a
    sentence at 240, control characters taken out, as a program's name is.
  - `approve` to change, of a program let only see, asks once more, and a
    yes sets field 5. `new-space` needs any yes, one only to see included.
  - The noes are in `asked.json`, on this device: two for one application,
    since the last yes, and `approve` answers nothing and `new-space`
    error 5 without asking. `approvals` lists them in `refused`. A question
    that goes unanswered, as when its program goes, is no answer.
  - A program sees only `allowed`, never whether that is all or a choice.
  - `app-answer` and `approval-set` with `spaces` name the whole choice: a
    space listed and not named is taken back. One this device does not
    hold is not listed, and stays as it was.
  - An approval for one space whose space is of an application turned off
    for the program is listed `revoked`, though its own field 6 is not set.
  - Fields 1 (`family`) of `hello`'s and `approve`'s *approval* are no
    longer used. An approval 0.1.29 wrote names an application in field 4:
    it covers nothing, and `approvals` says so in `covers`.
- **The calendar's document** is the one `basics/calendar.md` gives
  (checked against core `fresh-start` 41205af in round 1216e): fields 0,
  1, 2, 4 (`{1: 1, 2: 0}`), 5 and 6, no field 8, the three kinds and
  their fields as its table has them, none author-owned, and its words
  byte for byte (`the_document_is_the_one_basics_describes` compares the
  words with a core checkout). A calendar space started before field 8
  was dropped is of an application no program here implements, and is
  shown as one.
- **Sequence numbers** count the entries this device took since the
  service started, above a base that rises with each start, so one from
  before a restart is answered whole.

### What the suite needs (D318 to D322, node round 1220a)

`api` stays 1 for the application interface and 5 for the person's:
requests, fields and an event are only added. A window from before sees
`unshare`, `set-role` and `propose` questions by their `what`, and can say
yes or no to the first two; its yes to a `propose` is refused, since it
names no conversation. A program from before is sent no `received` event
unless it is approved for a space someone sends in.

- **One handle per person** (D319). The account's handle key (kind 22)
  is made by the first request that gives or takes a member's handle
  (`spaces`, `members`, `nodes`, `write`, `share`, `unshare`, `set-role`,
  a `received` event), written as `{1: 32 random bytes}`; of two, the one
  with the smaller node id is read, and one whose field 1 is not 32 bytes
  is none. Spaces and files stay handles per program and device, as
  before. **A program that kept a per-space handle** from before finds it
  names nobody: `write` refuses it ("no member of the space has that
  handle") and `members` gives the new one. Nothing released depends on
  them.
- **What is recorded for a space holds for its successor**
  (`profiles.md#account`, "A successor takes its place"): an approval, and
  a space taken for programs, covers the space that stands now
  (`Core::current`). The successor's handle is a new one, the handle of
  its id; `unshare` and `set-role` answer it.
- **Taken for programs** (D320). `app-join` writes the journal's node
  (kind 6, `{1: space, 2: application}`) after the joining; where the
  journal is not here it is logged, and the joining stands. It is given
  to the programs with a yes for that application (D366): an approval for
  it, to change where that says so, or, with none, one for a single space
  held here whose profile is that application, to change where any such
  says so; but not to one it was taken away from, by an approval for the
  space that is revoked. `app-join` deletes such approvals.
  `app-taken` (232) lists each space taken once, by the id it has now,
  with the programs on this device it is given to; `app-taken-revoke`
  (233) sets field 3 on every node naming that space, or one it goes on
  from. A copy into a journal (two made one, started
  again, the old taken in) carries each node not revoked that the new one
  lacks; a revoked one gives nothing, and is not carried.
- **`unshare` and `set-role`** (D321, 12 and 13) need a space the program
  may change, and a member's handle, not the person's. Refused before the
  person is asked: a member who left; `unshare`, or a lowering, by anyone
  but the owner; a raise by a reader or writer. A role the member holds
  already is answered done, nobody asked. On a yes, a raise is
  `add_member` in place, and a lowering or a removal the owner's
  succession (`following::succeed`, as `group-role` and `group-remove`).
  The reply is `{2: done, 3: the space's handle now}`.
- **`app-leave`** (234) leaves an application's space the person took, by
  its id (8 hex digits at least, or bytes), as `group-leave` leaves a
  group, D89's questions and all (`groups::leave_found`), and revokes
  what took it for programs. Since D369 it deletes the space besides
  (below).
- **`leave`** (D367, 17) and the question it asks. `app-answer` itself
  leaves the space, by `apps::leave` as `app-leave` does, before the program
  hears; where that asks first or fails, the question goes on waiting. What
  the question says (`what`, `leaving`, `choose_admins`, `relayed_for`) is made
  each time `app-questions` is asked. **Readings:**
  - "Nobody else is in it" counts someone offered it who has not taken it,
    as D89's asking does here (`groups::Leaving`): while a share waits to be
    taken the question is of leaving, and an owner is asked whom to choose.
  - "Left by other means" is looked for at each change here, on this device
    or arrived from another. The question then goes and the program is
    answered done.
  - A question asked of a space that was succeeded while it waited is of the
    one in its place. One that ended for the person meanwhile is deleted
    (D369).
  - `gone` (event 4) is sent only on a watch begun with `gone` true, every
    one of a look before its `changed` events. A space held and for the
    moment not open here is not said to be gone.
  - What a program had before a succession, for `was` in `spaces`
    (`approvals::given_before`), is read from what the account keeps and by
    the times of its entries: an approval for that one space or one before
    it, or a yes for the application, or one that lets the program have what
    was taken from an offer, which stood as it stands now before the account
    was told of the successor. A yes since turned off and on again, or
    narrowed and widened, does not show it. A device whose clock is wrong may
    leave one out, or give a program the handle, which means nothing to it,
    of one it never had.
  - Nothing counts the noes, as nothing does for `share`.
  - `relayed_for` was never given of an application's space before this:
    only a group's passing on was noted (`Core::note_relayed`). It is noted
    for both now, from when this version runs, so `app-leave` warns too.
- **Copies** (D368, `basics/copies.md`): `send-copy` (18), the `copy` a
  `share` may be answered with, and `copy-keep` (240). The form is
  `cardinal_space::copy`, the rest `sent_copies.rs`. `app-answer` itself makes
  and sends the copy, so it waits for photos that are not here. **Readings:**
  - "As the program orders them" is by the time of the entry, then log order
    and the order of the ops, in a copy and in `nodes` alike.
  - Of a field set apart the value of the last entry by id goes, as a
    message's text is read.
  - Kept, everything is made in one instant, and a tie goes by an id, which
    is chance. So the sender's service gives each thing of a kind with an
    `order` field (`basics/looks.md`) a new place: its number in its list, as
    everyone in that space sees it, in 11 hex digits and an `8`. It says
    nothing of when a thing was made or moved, and leaves out how the sender
    alone has the list stand. One thing sent alone gets none, and comes last
    where it is kept; what is in it does get them. A kind with no such field
    still stands by its ids.
  - A copy is written in entries of at most 96 KiB. Things come first, and
    then what names other things and what is over 16 KiB with its node, each in
    a `set`. A whole space is listed in the account once all of it is there; a
    device stopped before that has a space nobody sees. One thing is added
    under one lock, but in more than one entry where it is large, so that
    another device may for a moment have part of it.
  - The journal setting is one node for each message, set again where a copy
    is kept again. Where two devices wrote one each, the last that still
    stands is shown.
  - A message's `copy` is not given of one written with a key since removed
    and not reviewed; it can be kept once it is.
  - A whole copy, and one thing kept by itself, is written as taken for
    programs (journal kind 6), as an accepted space is, and `app-taken` lists
    it.
- **`rename`** (19) and `app-rename` (244) (D370). Which of several names
  counts is `account::space_names`. **Readings:**
  - A question that waits is shown by the space's name as it is then where it
    is of a share or a copy (`what`, `space_name`, `copy`), and of the others
    `space_name` is. What a program may have lists the names as they were when
    it was asked.
  - A rename on one device beside a leave on another keeps the account's node
    for the space, since a delete yields to a change beside it. The space was
    left all the same, and no program or window lists it; but added again, a
    person who had not written there would be in it without being asked. The
    same is so of any other change of that node (a no to hosts, how many
    copies).
  - `new-space` still takes a longer name than `rename` does.
- **The person's own window** (D372): `app-window` (246), `app-check` (247),
  `look` (20) and `set-look` (21). A window is a connection whose program has no name
  (`apps::WINDOW`), which no platform gives a program. What draws a look is
  `crates/look`, with the applications, looks and fonts that come along, one
  copy for every window; the service reads looks by it too. What a window
  says and hears over the connection, for every platform, is
  `crates/opens`. **Readings:**
  - `spaces` gives this window alone the whole id of a space (`id`, 10): it
    asks of a space in the person's interface by that.
  - The document a space holds is parsed anew for each request that needs
    it, as `nodes` and `write` do of a program's fields.
  - `spaces` gives a space whose document is not there or is malformed,
    without `title`. `look` of it is an empty reply, not a refusal, and it
    has no things: `nodes` gives what fits nothing as `fits` false.
  - Whose look counts is worked out on every read (`space::looks`), as
    `basics/looks.md` says. In an application whose document has a kind for
    it, a value whose entry this space does not have was carried by a
    succession, and is taken as the word of the owner who made it.
  - `look` gives one of those in its encoding, and `set-look` writes it as
    text; where it is one that comes along, in that one's own words, so
    that a program for lists knows it again by name.
  - `set-look` changes the newest node where that is the owner's, and else
    makes one, so that a program that takes the newest shows the same.
  - A window's `was` names every space the one came in place of: there is
    nothing it did not have.
  - A question of the window's own waits in `app-questions` like a
    program's, so another window of the same person's may answer it.
  - A calendar or a game is a space like another here.
- **Pages into a space with the help of an AI** (D373, `basics/import.md`):
  `crates/import` makes the text and reads the answer, `opens::Bring` puts
  what it made in a space, and `cardinal2 import` does the whole on Linux.
  No window has it yet. **Readings:**
  - What a document says of an import, it says by the names of its fields,
    which `crates/import/src/form.rs` lists. An application without them is
    asked for too, without repeats.
  - It is written in lists of at most 100 things and 160 KiB. Until the last
    of them the thing at the top is called "This is not whole. Delete it, and
    import it again."; if one is refused, what there is is deleted.
  - A PDF is made into pictures by `pdftoppm`, a program of its own, for two
    minutes at most. Each page is cleaned as a person's picture is (D371),
    and a photo that is stored lying on its side is refused, with why.
  - Whether a row comes to as many stitches as it should is said only where
    every word in it is known. A doubt is shown, and keeps nothing out.
- **`propose`** (D318, 14). **Readings:** the kind is any 32 bytes, not
  only the hash of a document given in `hello`: a Basic such as
  `basics/links.md` is no application document a program can give there.
  Fields are a record of keys from 1, not 15, its values as they are: a
  conversation has no member or file a program could name by handle.
  Files are paths on the device's disk, as `file-put`'s `from`, attached
  to the message as `say` attaches them, each checked to be a file
  before the person is asked; text and node together at most 64 KiB. The
  choices are the conversations of contacts not refused whose
  relationship is open here, and the groups joined, standing and not
  left, where the person may write, by name. A yes names one of them,
  even where only one is listed; with none at all, nobody is asked and
  `sent` is absent. On a yes the message, its node (author-owned) and
  its files are one entry, as `basic-set` with `text` writes them; where
  that fails, `sent` is absent and the service logs why.
- **`send` and `received`** (D322, 15 and event 2). The message is `{0:
  the application, by its document's hash; 1: the space's id; 2: the
  payload}`, at most 192 bytes encoded (`calls::MAX_SIGNAL`), so a payload
  of at most 118; field 0 being bytes tells it from a call's signal
  (`calls.md#signals`) and its name from the clipboard's. It goes in the
  real-time class to the devices of the other members who have not left
  and whose devices this one is in session with as a contact's; a member
  who is no contact is not reached (G5: relaying is unsaid). Taken only
  from a contact's device (or an invitation's, once proven): one larger
  or not of three fields of those types is reset as malformed; the rest
  is dropped in silence unless the space is held and joined here, of
  that application, the sender is a member who has not left, the person
  has not left, and the sender is not known to be contested or frozen.
  Each `watch` of a program that may see the space is sent `{0: 2, 1:
  space, 2: the sender's handle, 3: payload}`.

### Deleted spaces (D369, `spaces.md#deleting-a-space`)

What the account says is read in `core/deleted.rs`; counting the days and
erasing are in `deleted.rs`, whose head gives the order of the steps.

- **30 days**, `deleted::DAYS`. Looked at every ten minutes, a minute after
  start, and whenever the account changed. Days are counted as old versions'
  are, by `elapsed.rs`: `deleted/waits` holds since when for each space, and
  is only this device's.
- **Hidden** where `Core::is_joined` is asked, so from every program and
  window; and from `app-offers`, `app-taken`, `space-usage` and the reviews
  that wait. `status` still counts it among the spaces held, for diagnosis.
- **What goes**: the space's folder, by one rename out of `spaces`; its
  nodes in the account and the journal; its line in `config.toml`; the
  tokens given in it; and its pieces. Every reference in any entry held is
  looked at for that, older versions and entries set aside included.
- **What waits**: a piece any other space held here names in any entry stays.
  While a space held for this person, or an entry in one, cannot be read
  here, or an index one names and the deleted one did too is not here, no
  piece goes: its key is gone with the space, so it can be read no more, but
  its room is not free. So do pieces stored or read in the last hour. What is
  held sealed for a contact names nothing of this person's and is not waited
  for.
- **Whoever stores for the person** (`filling::erased`) is told once the
  space is erased here, by the first of the person's devices to reach them,
  and again by each other that erases it. Pieces another space of theirs
  names stay. `deleted/erasing` keeps whom to tell, over restarts.
- **Brought back while another device erases it**: `bring_back` sets the name
  on the account's nodes for the space again, so that the other's deletes of
  them yield; and a space is refused from the moment it is taken out, not
  from the next look, so that it is asked for however soon that comes.
- **Taken back**: a device that refused a space asks whoever is in touch for
  it at the look after the deletion is gone, or the offer new, and not only
  at the next round.
- **Not known of a space a device does not hold** is whether it is an
  application's. A deletion naming the files space, which only faulty
  software writes, keeps a new device from taking that space until a device
  that has it takes the deletion back, which it does at its next look.
- **Added again after leaving a successor** (`spaces.md#holding-a-space`): in
  a space the person ever left, `core::joined_in` counts no account node that
  has field 4. A device that followed late can set field 4 on the node of a
  person who joined again before the space opened for them; they are then
  asked once more. It takes three things at once, and costs one tap.
- **The name** of a deleted space, which its account node may no longer say,
  is read in one place, `account::name_ever`, by the rule for names (D370)
  over the deleted nodes too.
- **How much one look at the clock counts for at most**, a week, is
  `elapsed::MOST`, in no other place, for old versions as for this.
- **What a window is told before it asks**, *leaving*, is filled in one place
  (`groups::leaving_shown`), for `app-members` and for a question alike.
  `days` is always `deleted::DAYS`, whole, since nothing is counting yet.
- **A question about a deleted space** goes the next time questions are
  listed or answered, not at the moment of the deletion: the program waits
  for its no until then.
- **A copy kept into a list** is checked against the lists it could go in
  under the lock it is written with (`sent_copies::fill`). Where the list was
  deleted while photos were fetched, those stored for it are named by
  nothing, and go as such pieces do.
- **One that went on while it was deleted** gets its account node when it is
  brought back, with field 4, so `was` names what came before it.
- **For tests**: `CARDINAL2_TEST_DELETED_MS`, how often it looks;
  `CARDINAL2_TEST_RETENTION_DAY_MS` and `CARDINAL2_TEST_FREE_MIN_AGE_MS`
  hold here as for old versions.

### What the window and the suite found (node round 1220b)

Proposed rows and text for the spec are in the round's report; until they
are in, these are the node's own.

- **A space left is not offered again** (`app-offers`): one this person
  has left, until someone adds them again, as a group left is not theirs
  to find. Before, leaving took the account's node for it away, and the
  offer in the relationship showed again.
- **`app-taken` after leaving.** *app taken* gains 7 `left` bool, absent
  where the person has not left; since D369 one left is deleted with it, and
  listed by `deleted-spaces` instead, so only one left before is so marked. Leaving takes the account's node for the
  space away, and with it the person's name for it; `name` is then the
  name it was offered to them by (of it, or of a space it succeeds).
- **What leaving asks, as fields** (D89, D321). Error 1 to `app-leave`
  and `group-leave` that asks first keeps its words and carries, as error
  fields, 4 `choose_admins` [*someone*] (whom the person may name in
  `admins`, by the name they see and the start of their id; *someone* is
  1 `id` bytes, 2 `name` text) or 5 `relayed_for` [*relayed for*], which
  `anyway` leaves all the same. No other error has them.
- **`basic-nodes` in log order.** `interface.md` (D311 4) says "in order
  of node id"; `basics/mail.md` takes "the first in log order" as a
  letter's heading, which a window could not tell from that order. The
  nodes come in the order they were made: those an initial state carried
  first, as it ranked them, then by their creating entry's place in log
  order, and within an entry by the order of its ops (`state.md`, field
  10). Pages by `after` count in that order.
- **`send` to the person's own other devices** (D322; round-1220a's
  reading 2). Also to each own device in session on whose approvals (in
  the account) the same program, by name, is approved for that space,
  spaces taken for programs included; taken from an own device as from a
  contact's, as from the person, so `received` names the person's own
  handle. One cap for both, 192 bytes a message and 118 a payload, though
  the base lets an own device send more. On the receiving device every
  program that may see the space is told, as for a contact's: the message
  does not name the program that sent it.
- **A space that ended for the person** (G33). Where an application's
  space has ended and nothing here stands in its place (the person was
  left out of its successor, or did not follow), the program keeps it,
  to read as it was (`spaces.md#what-a-member-left-out-keeps`): `spaces`
  lists it with 6 `ended` text, why, as `groups`' `ended` says it, and
  without `change`; `write` and the rest that change it are refused as
  for a space the program may not change. `watch` tells it once per
  connection, at the start or as it happens: event 3 `ended`, `{1: the
  space's handle, 2: why}` (the person is told, "Left out"). It is not
  dropped from `spaces` once seen: the spec has the member keep the old
  space.
- **A member's own name** (G27). The application interface's *member*
  gains 6 `suggested` text: the last name the member gave themselves that
  this person's devices saw (`names`' `self_given`, D148, D283), or a
  contact's suggested name where none was seen; never of the person. Field
  2 stays the person's own name for them, empty for someone who is not
  their contact.

## Link (`spec/link.md`)

Deviations:

- **Deviation: a device without an identity sends an empty `device proof`
  frame `{0: 14}` instead of omitting it.** The spec omits the proof in
  invitation sessions whose invitee has no identity; but a receiver cannot
  tell "no proof will come" from "the proof is late" (on UDP the proof and
  the following `rekey` travel in different packets, since together they
  exceed a packet). An empty proof is explicit, keeps "device proof first"
  true for every session, and is accepted only in sessions opened with a
  secret (or the restore case) whose expectation names no identity. A
  token holder that leaves its proof out (D156) sends it too. A real
  proof after an empty one is a protocol error, as D156 has a proof after
  one left out; an empty one again is a resend. A peer that truly omits
  the frame and sends `rekey` first is still waited on for a proof: on
  UDP, "sends another frame first" cannot be told from a proof whose
  packet came late (listed for the spec).
- **Stricter reading: application data waits for the first rekey.** The
  spec forbids frames other than proofs, rekey, ack, and padding until both
  proofs are verified. This implementation also holds streams and
  datagrams until the mandatory post-quantum rekey has completed, so no
  application byte is ever protected only by the handshake keys (which, in
  invitation sessions, have no ML-KEM component). This costs one round
  trip at session start. `close` is also allowed before the proofs.

Readings of ambiguous text:

- **Counter in the transcript.** `MixHash(counter)` hashes the 8 bytes of
  the counter as they appear on the wire (little-endian).
- **mac1 of a response.** `m1` is defined with `R.x25519`. Read as "the
  static key of the packet's receiver", as in WireGuard: a response's mac1
  is keyed with `H("cardinal 1 mac1" || I.x25519)`.
- **No cookies** (D103, `link.md#silence`). Nothing counts initiations or
  answers them under load; a packet of type 3, the cookie reply, is dropped
  as any packet of a type nobody defined.
- **The proof of an initiation** (D336). Nothing is answered, and no counter
  taken, before the tag of step 8 is checked
  (`tests/endpoint.rs`, `a_name_without_its_private_key_is_met_with_silence`).
  The last counter taken from a device is kept across a restart, of
  contacts' devices as of the person's own: otherwise a recorded initiation
  would be answered once more. *Reading:* the specification does not say so.
- **An initiation overtaken by a later one** (D336). A device that tries two
  paths at once may have its later initiation arrive first, and the earlier
  is then dropped. The initiator makes a new one after a second on UDP, as
  before, and after four over TCP and Bluetooth, where it used to wait for
  good.
- **Reading: the newer of two sessions** (`link.md#identity-binding`, rule
  2). Of two that one device initiated, as when it tries several paths at
  once, the newer is the one with the greater initiation counter, not the
  one established last: that can differ between the two ends, and each then
  closed the session the other kept (`endpoint.rs`, `supersede`).
- **Data nonce.** "4 zero bytes ∥ counter": the counter is little-endian.
- **Low-order points.** Any all-zero X25519 result in the handshake aborts
  it (contributory behaviour).
- **Zero ML-KEM ciphertext in a response.** The initiator accepts it (the
  responder does not know the invitee's ML-KEM key); the session relies on
  the rekey.
- **How the two sides switch key phase.** The responder sends `rekey
  reply` in the old phase, installs the new receive key, and switches its
  sending key on the first packet that authenticates under the new receive
  key. The initiator switches both directions when it processes the reply
  and acknowledges at once, so that first packet follows immediately. The
  previous phase is accepted for 5 seconds after each side's switch.
  Retransmitted `rekey` frames get the same reply (same ciphertext).
- **Rekey timing.** "Every two minutes of activity": two minutes since the
  last rekey, provided at least one packet was sent or received since. The
  2^40 count is of ack-eliciting packets sent.
- **Ack ranges.** Ranges are listed from the largest counter down, and
  written as in QUIC: `length` is one less than the number of acknowledged
  counters in the range, and `gap`, after the first range, one less than
  the number of unacknowledged counters between it and the range before.
  QUIC has no gap before its first range, which starts at the largest
  counter; here that range carries gap 0, and an ack whose first gap is
  anything else is malformed (`frame.rs`, `ack_ranges_are_written_as_in_quic`).
- **What is acknowledged.** Datagram frames are ack-eliciting but never
  retransmitted. Unknown frame types are acknowledged and ignored.
  Acknowledgements are sent after 32 ack-eliciting packets on reliable
  carriers (2 on UDP), at once for rekey, proof, path, and ping frames, and
  otherwise within 10 ms.
- **Reliable carriers.** Over TCP, packets are never lost, so stream data
  is released as soon as it is packetized and nothing is retransmitted;
  acks are still sent and accepted.
- **Stream frame fields.** Offset and data are always present (offset 0
  and empty data are encoded, not omitted); `fin` is present only when
  true (as 1); `service` and `priority` are on every frame at offset 0,
  including resent ones. A stream whose first-arriving frame is not at
  offset 0 is surfaced to the application once the offset-0 frame names
  its service.
- **`reset`** aborts the stream in both directions (there is no separate
  stop-sending frame). Dropping a stream handle whose sending side is not
  finished resets it with reason 0. Reasons (D158): a stream of a service
  this device does not serve is reset with 1; a first message too long or
  not a record, a sync message that cannot be read, and a call's
  malformed signal with 3; a call's signal between two people of a kind
  not known with 2; every other refusal with 0. A
  reason above 3 is read as 0. Hearing 1 or 2 on a stream this device
  opened, or a call's signal of a kind not known, puts "<device> speaks
  something this app doesn't" in the `unreadable` of `status` or
  `contacts` until the device is seen under another link key; it is not
  persisted across restarts, and nothing is dialled less often for it.
- **Reading: one static key, two ML-KEM keys.** Nothing shows that a log's
  owner holds the X25519 half of a link key it lists, so a contact can list
  another's beside an ML-KEM half of their own, and `link.md` (Responder,
  step 4) does not say which of the two is "the initiator's ML-KEM key".
  This device's own person's log decides for its devices. Between contacts'
  logs, the key of the last session whose device claim checked out is used,
  and until there is one, each in turn, an identity at a time, for each
  initiation (`directory.rs`). The initiator sends a new one each second
  over UDP, so its session opens at the next.
- **Reading: open streams.** `link.md` sets no limit on how many streams a
  peer may have open. A session closes, as for any broken rule, when the
  peer opens a stream with 4,096 of its own open already. A stream refused
  instead has to be kept until its sender ends it, to count its data, so a
  peer that ended none was kept without end. This device keeps to 1,024 of
  its own: the peer may count some for a moment longer than their opener
  does. The most seen in use was 52, by 64 programs reading files at once;
  a folder of 20,000 files and group calls stay below ten.
- **Session window.** The session limit counts, as QUIC's MAX_DATA, the sum
  over streams of the highest offset received. Windows are raised when
  half of the window has been consumed.
- **Windows that grow** (`link.md` gives only the initial windows). A
  receive window raised less than two round trips after its last raise is
  doubled first, as QUIC implementations tune theirs: so a window settles
  at about twice what the path carries in a round trip. The session's
  grows to 16 MiB at most, and all sessions of a device together grow by
  32 MiB at most, beyond their initial 1 MiB each; a stream's grows with
  them, up to the session's. A stream's send buffer, which holds what is
  not yet acknowledged, may hold as much as the peer's window lets go out.
  Without a measured round trip (over TCP) windows keep their initial
  size.
- **Identity binding when the peer's log is not known yet.** In sessions
  opened with a secret (invitations, pairing), a device proof whose
  signature verifies but whose identity log is not held is accepted
  provisionally if it matches what the secret's issuer expected
  (`ExpectedPeer`: the invitation's `for` identity, the inviter identity,
  the pairing signing key). `PeerIdentity::verified_by_log` says which;
  `Endpoint::recheck_peers` upgrades provisional proofs once the log
  arrives and closes sessions whose verified key is no longer effective.
- **Simultaneous sessions.** "The device with the smaller static key" is
  the bytewise-smaller X25519 key. The rule applies when sessions with the
  same peer initiated by different sides are established within 10 seconds
  of each other; otherwise the newer session replaces the older (a
  reconnect).
- **An invitation's session beside an ordinary one** (now
  `link.md#identity-binding`, rules 3 and 4, as built here). Two contacts with a session open
  reach each other again by an invitation (D109): the invitee opens a
  second session with the inviter's device, with the secret. Where the
  open one was opened by the inviter within 10 seconds, the rule above
  took the two for simultaneous handshakes and closed whichever the
  larger key had initiated, and so the invitation's in one direction of
  each pair: "Could not reach them ... (session closed: replaced by a
  newer session)". The open one is as often the session of an invitation
  just taken up the other way, which stays open as their session. A
  session opened with a secret (an invitation, a token, pairing) was
  opened on purpose while the other was open, so it is no pair of
  handshakes that crossed, and both ends know a secret was used. Of two
  such sessions, now: where only one was opened with a secret, that one
  survives on both ends, whatever the keys; where both were, the one
  whose initiation counter is larger (milliseconds since 1970 by its
  initiator's clock), a number both ends read alike, and with equal
  counters the smaller key's, as before. Two devices whose clocks differ
  by more than the time between two invitations taken up each way still
  lose the later one. Outside those 10 seconds nothing changed, and a
  direct session still beats one through a host or over Bluetooth first
  (`an_invitation_session_outlives_an_ordinary_one_just_opened`,
  `the_later_of_two_invitation_sessions_survives`,
  `contacts_with_a_session_open_reach_each_other_again`).
- **Paths.** A packet that authenticates from a new path triggers a path
  challenge there (retried up to 3 times, a second apart). A session
  keeps up to 4 paths, the current one included; a new one beyond that
  replaces one not yet validated, else the oldest. `observed address` is
  sent once when the session is established and after each move.
  - *When the session moves.* If the peer sent more than path challenges
    and responses on the new path (it moved there, as QUIC's non-probing
    packets), the session moves once the path validates. A path this
    device adds itself (`Endpoint::add_path`), or one the peer only
    probed, is kept beside the current one.
  - *Lowest smoothed round trip.* Every path's round trip is measured the
    same way, by its challenges (smoothed 7/8 old, 1/8 new; a retried
    challenge counts from its first sending), not by acks, which on the
    current path include the queue its own traffic builds. Traffic moves
    when another validated path's is strictly lower; a new path is
    compared once the current one has been measured too. Moving starts
    congestion control afresh and takes the new path's round trip.
  - *Keeping them current.* While a session has more than one validated
    path, each is challenged again 5 seconds after it last answered, if
    the session was in use since (something more than acks and path
    frames sent or received): checks alone keep nothing open. A path that
    leaves three challenges unanswered is given up, unless traffic is on
    it. A path whose carrier closed is dropped; if it was the current one,
    traffic moves to the best validated path left, and the session closes
    only when none is left or being validated.
  - *A current path that stops working.* After two probe timeouts in a
    row, with other validated paths, the current path is challenged at
    once; if it leaves three challenges unanswered, traffic moves to the
    validated path with the lowest round trip and the dead one is given
    up. Alone, a path is never given up this way: the idle and answer
    timeouts decide, as before.
  - *Real-time traffic duplicated.* A packet whose first traffic is of
    the real-time class (a datagram or stream of priority 0) is sent, the
    same bytes, on the current path and on the validated path with the
    next lowest round trip (`SessionConfig::duplicate_real_time`, on by
    default). The peer takes the first copy and drops the other as a
    replay. The copy is not counted by congestion control, since
    real-time traffic never waits on it, and is counted in
    `packets_duplicated`. A peer that does not have the second path as
    validated reads the copy as traffic from a new path, follows it there
    once it validates, and comes back at the next check if it is slower.
- **Idle and keepalive.** The idle timeout sends a `close` frame. The
  keepalive interval is a per-endpoint setting (off by default).
- **Unanswered pings** (`link.md#keepalive-and-idle` now allows it). A
  session with keepalive
  closes when something that wants an answer has gone 10 seconds with
  nothing heard, asking again every second. The three-minute idle timeout
  alone left a device listed as online, and stopped it being dialled, for
  that long after a network change. Sessions without keepalive follow the
  spec.
- **Persistence of counters.** The initiation counter and the confirmed
  counters are kept in memory; the daemon persists them through
  `Endpoint::{last_counter, set_last_counter, confirmed_counter,
  set_confirmed_counter}`.
- **TCP framing** follows `link.md#carriers`: a 16-bit length prefix,
  little-endian like every integer in link.md.
- **Every device listens on TCP too.** `link.md#carriers` has personal
  devices listen only on UDP, because a TCP port shows up to scanners. Devices
  dial UDP first and give it two seconds; TCP stays for older devices and
  networks that block UDP.
- **Congestion control** (`link.md#priority`, `cc.rs`). One window for the
  session, answering to loss and to queueing delay beyond 60 ms; a LEDBAT-style
  limit with a 25 ms target for background traffic; a token-bucket pacer,
  because timers here are about a millisecond. Real-time traffic skips the
  window, as "never queued behind other classes" asks. A loss with almost no
  queue counts for less, so that a radio link is not read as a full one.
  Background traffic stands back briefly every 30 seconds so a flow that
  started late does not take the queue for the path. Being delay-based, a
  session gives way to loss-based traffic sharing a deep queue.
- **The restore case** (`hosts.md#restore`). This layer gives only the
  `allow_restore` switch and marks such a session `Admission::Restore`.
  With no public service (D103), restore is the one case where a host
  takes a handshake from an unknown key with no secret. `prove` is
  answered above this layer, by the daemon's host (`host.rs`,
  `is_unproven`, `prove`, `PROVE_WITHIN`; [Hosts](#hosts-spechostsmd),
  "Storage ops").

## Contact (`spec/contact.md`, `spec/hosts.md#local-discovery`)

- **Reading a code.** Codes use only BIP-39 English words, as
  `contact.md#pairing`'s `4-anchor-harbor-quick`; the parser rejects other
  words. Parsing accepts any case and spaces or hyphens between the parts.
- **The session identifier takes no address** (ASK 6 = b, now in
  `contact.md`): each attempt starts with the typer's `{0: 4, 1: r, 2: 2}`
  and the shower's answer, 16 random bytes each (field 2, D313, below),
  and the session id is `BLAKE3("cardinal 2 pair" || varint(channel) ||
  shower's r || typer's r)`, on every carrier. A start is no guess: the shower keeps the last 16
  starts, one per sender, answers a start sent again with the same value,
  and takes a share only from a sender whose start it answered. Before, the
  UDP addresses each side's datagrams carried went in, which broke on
  dual-stack sockets and several addresses, and could not work over
  Bluetooth.
- **Spec ambiguity: the confirmation order.** The shower sends its share
  and then its tag at once; the typer always sends its tag, even when the
  shower's tag is wrong, so that a wrong code counts against the code.
- **What counts as a failed attempt.** A wrong typer tag, or an attempt
  in which the shower sent its tag and no valid typer tag followed (another
  typer started, or 10 seconds passed). After three, `Shower::run` returns
  `TooManyAttempts` and the caller shows a new code.
- **The admin device names the power** (ASK 5 = a, now in `contact.md`):
  the typer's information carries field 7, 1 device or 2 admin (`cardinal
  pair <code> --admin`, `pair-type`'s `admin`); the new device signs its
  proof for exactly that and shows it (`pair-status` `power`, "This device
  will join as an admin device"), and the typer accepts only a proof for
  the power it sent (else `BadProof`, "did not agree to join at the power
  this device chose"). A typer's information to a device with no identity
  without field 7, or with another value, ends the pairing with a visible
  error on the new device. The new device no longer chooses: `cardinal
  pair --admin` without a code is refused, and `pair-show`'s `admin`
  (field 1) is no longer used, so a client that sends it gets an error.
  Field 7 is sent whenever the typer adds devices, also to a shower that
  has an identity, which ignores it.
- **Proofs only from a device without an identity.** When two people meet,
  neither sends a proof (a proof would let the other list your device in
  their own log). A typer must have an identity.
- **Pairing info encryption.** XChaCha20-Poly1305 with a random nonce and
  the sender's role as associated data, as `contact.md#pairing` step 5 says.
  The info message (it carries a full link key) is
  about 1450 bytes, more than the link's 1232: it relies on the LAN's MTU
  or IP fragmentation.
- **Retransmission.** Lost pairing datagrams are retransmitted every 300
  ms by the typer (its start, its share, its tag with its information);
  the shower answers duplicates with its earlier replies. Over a channel
  nothing is sent twice.
- **The link session after pairing.** The typer initiates to the shower's
  link endpoint (info field 4) with both full link keys and the single-use
  secret `derive("invite", K)`; each side expects the other's signing key
  (and identity, if any) from the pairing. Over Bluetooth it runs on the
  pairing's own channel.
- **mDNS** is a minimal DNS-SD over IPv4 multicast: unsolicited
  announcements (PTR, SRV, TXT, and A when known), answers to PTR queries,
  and browsing; no probing, conflict resolution, known-answer
  suppression, or IPv6. Instance and host names are random and, for
  device discovery, change with every refresh along with the nonce. A
  browser uses the packet's source address when there is no A record.
- **Trusted contacts find each other nearby** (D74,
  `hosts.md#local-discovery`, `presence.rs`, `daemon.rs`
  `start_discovery`, `rendezvous.rs` `found_nearby`). On the LAN here;
  over Bluetooth in the next entry.
  - **The purpose `presence`** is used as `hosts.md` writes it,
    `derive("presence", secret)`, context `cardinal 1 presence`. It is in
    `crypto.md`'s table, with `one-time` and `pairing channel`, and the
    three are in `Purpose::ALL` and the derivation vectors
    (`vectors/derive.json`), core's and this implementation's.
  - **Reading: the secret node's purpose** is the text `presence`, as the
    discovery secret's is `discovery`.
  - **When a secret is made.** When the person first has a trusted
    contact whose relationship is open on the device, and again when
    someone refused or no longer trusted holds, in field 2 of the
    person's reach node in their relationship, a secret still in the
    account. A new one deletes every presence secret node and creates
    one, in one entry. Each device does this on its own at its next look
    (the delivery loop), so two that act at once leave two, as the text
    allows.
  - **When a device is removed**, by the person or by a recovery, both
    the discovery secret and the presence secret are made anew by the
    device that removes it (`recovering.rs` `after_removal`): the removed
    device held them, and whoever has it could recognize the person's
    other devices nearby. The text says nothing of it. What the person's
    contacts gave them stays known to the removed device, until each
    contact makes a new one, which a contact's device does once their
    log says a device that knew it was removed (D347): it compares the
    encryption key field 2 was sealed to with the one they have now. It
    waits until every trusted contact can be told without being met
    nearby, by a session or a host.
  - **Taken back.** Field 2 in the relationship with someone refused or
    no longer trusted is cleared (a `set` with no value), as well as the
    secret renewed. Whether someone holds a secret still in use is read
    from field 2 in every relationship with them held here, ended or
    left too, where nothing more is written. Trusted again, they are
    given the one in use.
  - **Two records of one contact** (designer, ASK 11 = b + merge,
    2026-11-22; `profiles.md#account`). Every record counts, and the
    cautious answer wins: trusted and taking introductions only if every
    record says so, refused if any does; a field in conflict within one
    record is read the same way, and so is "is a guardian" (field 5). The
    same rule decides whether a session is a contact's
    (`Daemon::classify`, `account::connects`) and whether a guardian or a
    recovery helper is given sets to hold (`core::holds_for`). The next
    change the person makes to the contact (`contact-set`, a petname, a
    category, a picture, marking guardians) merges, in the same entry, the
    records into the one with the lowest node id (`account::contact_change`):
    the cautious fields 6 to 8, the petname written last by its entries'
    times (then log order), the target's other fields kept and what it lacks
    filled from the others, newest first, and the others deleted; then the
    change is set on what is left. Where a concurrent change touches a
    deleted record its delete yields and the record stays, still counted
    (tested, `two_records_of_one_contact_merge_and_a_race_stays_safe`).
    **Reading, against the spec:** only records naming the same
    relationship space as the lowest are merged; one naming another
    relationship stays, and is set like the others, since deleting it
    would take that relationship out of the person's contacts. A recovery's
    relationship is no contact and is never merged.
  - **Reading: "accept every value a contact gave"** is every value field
    2 of their reach node holds now in the relationship, two where two of
    their devices set it at the same moment; not values set before.
  - **`c=` is left out** until the person has given the secret to a
    trusted contact, and the advertisement is made again within two
    seconds of that changing.
  - **What is taken from the network.** Only a packet from the local
    link counts (link-local, or a subnet the device has a route to with
    no gateway; loopback only where a test runs discovery there), and
    only its source address is dialled, whatever its records name. At
    most four instances are read from one packet, each once. Own devices'
    `t=` is checked first, always; only the first `c=` of an instance is
    checked, and at most eight from one source in ten seconds. The keys
    of the contacts' tags are derived once for the state they come from.
  - **What a match does.** Each of the contact's devices with no session
    is dialled at that address and the advertised port (the TCP link
    port, as for own devices), UDP first, until the first answers. A
    contact is tried at one address at most once in 10 seconds, at most
    three times a minute at any addresses, and one try at a time, apart
    from the looks through hosts: a replayed tag costs a try and no
    more. Tries are kept apart from the looks too: `contact-status`
    `nearby_tries`, and in `cardinal contacts NAME` "Where their tag was
    seen on the local network", say "found on the local network" only
    once a session opened. Nothing anywhere says a contact is nearby
    from a tag.
  - **`contact-status` gives `nearby`**: `you_give_secret` and
    `they_give_secret`, whether each reach node in the relationship holds
    one.
- **Bluetooth Low Energy** (`carriers/ble.md`, D74; `contact/src/ble.rs`,
  `cardinald/src/bluetooth.rs`, `bluez.rs`, `link` `Endpoint::attach`). The
  draft, with D81's narrowing (Daniel, 2026-11-21) ahead of the draft
  text: the UUID, service data of the PSM (little-endian) and always four
  16-byte tags with **no type byte**, `nonce (8) || first8` as on a local
  network, in a random order, the places this device has no tag for
  filled with random bytes, which look like tags; no legacy (short) form
  (ASK 13, Daniel 2026-11-22); L2CAP LE
  credit-based channels with packets length-prefixed as over TCP, and the
  person's three states. A device checks each tag against every key it
  holds: its own devices' (`discovery`), each trusted contact's
  (`presence`) and each one-time secret it waits on (`one-time`), which,
  derived for different purposes, never match each other's tags. So an
  advertisement no longer shows whether its device has trusted contacts,
  or how many invitations are open. Readings:
  - **Purpose `one-time`** is used as `crypto.md` (draft) lists it,
    context `cardinal 1 one-time`, in `Purpose::ALL` and its vectors
    like `presence`.
  - **The service UUID is in the advertisement too**, as a 128-bit UUID
    list: scanners filter on
    it (BlueZ's discovery filter and Android's `ScanFilter` match the UUID
    list, not service data keys). The extended form is then flags, the
    UUID list and the service data: 3 + 18 + 18 + 2 + 64 = 105 bytes.
  - **Which four** (`TAGS`): the own devices' and the contacts' tags when
    there are any, and one-time tags in the places left, a random few of
    them at each refresh when there are more; with nothing to say, nothing
    is advertised. A replayed tag is a known limit, as on a local network.
  - **No short form; a radio too old says so** (ASK 13 = a). Service data
    of any length but 2 + 4 × 16 is not an advertisement. A radio that
    cannot send extended advertisements is too old
    (`NotAvailable::TooOld`): Bluetooth stays off whatever the setting,
    nothing is advertised, and `status`/`bluetooth` say `too_old` (with
    `available` false and `why_not` in words) for a client to show "This
    phone's Bluetooth is too old for Cardinal to find people nearby. Wi-Fi
    and the internet still work." On BlueZ: an adapter whose
    `SupportedCapabilities` `MaxAdvLen` is shorter than the advertisement
    (105 bytes); one that does not say is tried. Through Android's bridge:
    the app's `state` always carries `extended`
    (`isLeExtendedAdvertisingSupported`).
  - **The app's bridge is the node's own** (`crates/contact/src/ble/bridge.rs`,
    not in the specification): where an app drives the radio, its messages
    are records declared with the local interface's (`streams!`:
    `BRIDGE_SAYS`, `BRIDGE_ASKS`) and exported with them, on a stream
    socket, each with its length before it. The two ends are of one build:
    each says `BRIDGE_VERSION` first, and an app of another, or one whose
    messages are not these (JSON lines, before version 1), is refused with
    why, which `why_not` then says; nothing is passed over and nothing
    older is worked with. A test fails when a message changes without the
    version rising.
  - **BlueZ only with privacy on.** Without the controller's privacy
    (`Privacy = device` in `/etc/bluetooth/main.conf`), BlueZ advertises
    and opens channels from the adapter's fixed public address, which
    would let anyone follow the computer whatever the tags do. Privacy is
    read from the kernel's management interface (Read Controller
    Information, current settings bit 13; no privilege needed), and where
    that cannot be read, from `main.conf`; without it the radio is not
    used, and `why_not` says how to turn it on. Android advertises and
    connects from resolvable private addresses already.
  - **One channel, every key at once.** A tag says whose device, not
    which: own devices' or a contact's device is dialled
    by opening one channel and starting a handshake to each of the
    person's devices without a session at once on it
    (`Endpoint::connect_on`); only the one at the other end can answer,
    and the others give up. Over a LAN each is dialled in turn instead.
  - **Limits.** A contact at one place once in 10 s, and three times a
    minute on each carrier: a tag replayed over Bluetooth does not use up
    the tries on the LAN, nor the other way, and each carrier has its own
    one-try-at-a-time. A place where a contact's tag led to a session
    before (the last 64 kept), or a LAN address the peer book has for one
    of their devices, does not count against the minute. Own devices'
    tag: at one address once in 10 s, and three times a minute at all
    addresses, since a recorded tag can be played again from a new
    address each time. Bluetooth tries of own devices are counted apart
    from the tries over IP, and never hold those up. The same
    advertisement from one address is looked at again only after 2 s (a
    radio reports it many times a second), of at most 512 addresses kept;
    at most 50 advertisements are looked at a second, whoever sends them;
    the keys they are checked against are derived once for the state they
    come from, as on the LAN.
  - **Channels others open:** at most 16 at once and 2 from one address;
    when all are taken, the oldest with no session over it gives way. A
    channel with no session over it for 10 s is closed, from its start or
    after its session ended or moved. Over any stream carrier (TCP too),
    the rest of a packet must come within 20 s of its length.
  - **Reading: a session over Bluetooth is not direct enough.** It holds
    only while the two are in range, so own devices and contacts reached
    over Bluetooth alone go on being looked for over IP, and a direct
    session over IP replaces one over Bluetooth whichever came first, as
    a direct session replaces one through a host
    (`link.md#identity-binding`, extended: relayed, then Bluetooth, then
    direct over IP). Both ends can tell which a session is.
  - **A one-time tag is advertised only by the device an invitation names**
    (`responder_static`), and only while it is outstanding. An invitation
    naming the person's host leads to the host's key, which no device in
    range has, so nothing advertises it (spec question).
  - **Accepting an invitation** dials its address first, as before; when
    that fails, or the invitation has no IP address, and Bluetooth is on,
    it looks for the one-time tag for 30 s and runs the invitation's
    handshake over a channel to the device that has it. The invitation's
    endpoint is left as it was; with no address at all `invite` still
    fails ("no address to give").
  - **Pairing over Bluetooth** (ASK 1 = b, now in `contact.md` and
    `carriers/ble.md`). The device showing a code advertises, with its
    other tags, one made from the channel alone, `k = derive("pairing
    channel", varint(channel))` (context `cardinal 1 pairing channel`,
    in `Purpose::ALL` and its vectors like `one-time`), so it
    says no more than `c=` on a LAN; the words never go into a tag. While
    the code shows, the first message on each channel opened to the device
    says what it carries: a record (header's low three bits 5) is pairing,
    anything else a link packet, handed to the link with the message given
    back first. Pairing messages are prefixed by their length,
    little-endian, as link packets over a stream; the link session follows
    on the same channel. The shower counts failed attempts over UDP and
    channels together against the one code, one attempt at a time; at most
    4 channels are read at once, each closed after 15 s with no message,
    and a channel whose attempt failed is closed. The typer (`cardinal pair
    <code>` without `--at`) looks on the LAN and, where Bluetooth is on,
    for the tag for 20 s, whichever answers first. Recovery invitations
    over Bluetooth are out (decision (2): recovery needs a network).
  - **Reading: dialling again after joining.** Over Bluetooth the new
    device knows no address of the admin's to reconnect to as a member, so
    the admin dials it again over Bluetooth, where it was seen, once the
    pairing session ends (up to 10 tries a second apart), unless a
    session came otherwise; the new device also tries the admin's IP
    endpoint from field 4, as on a LAN.
- **Reach: what goes where** (`profiles.md#reach`, `relationship.rs`).
  Field 1 holds host entries; field 2 the presence secret, only in a
  relationship; any other field of the node is untouched by a `set` of
  one field, as state keeps fields apart. A host entry's fields beyond
  1, 2 and 3 are kept as they came (`Reach::extra`) and written again
  with the entry.
- **Invitations.** Base32 is RFC 4648 lowercase without padding; decoding accepts any case
  and rejects non-zero trailing bits.

## Link implementation notes

- Throughput, one stream over loopback TCP, release build, on an
  i7-8650U held at 0.9–1.0 GHz by its power governor and shared with other
  builds: 35–40 MB/s for 512 MiB–1 GiB. The session core alone (both ends
  in one thread, no I/O) does about the same, so the cost is per packet
  (two AEAD operations and bookkeeping per ~1150 bytes), not the carrier.
  RustCrypto's AVX2 Poly1305 backend has a large fixed cost per message on
  this machine (about 6 µs at 0.9 GHz); building with `RUSTFLAGS='--cfg
  poly1305_backend="soft"'` makes sealing a 1200-byte packet about twice as
  fast. Worth revisiting before tuning anything else.

- **A reset carries its final size** (decision on ASK review item, Daniel
  2026-11-22, ahead of the `link.md` text; QUIC's RESET_STREAM). `reset`
  is `{0: 5, 1: stream id, 2: reason, 3: final size}`, the final size the
  highest offset the sender sent on the stream, written even when 0; a
  reset without field 3 is malformed and closes the session. The receiver
  counts every byte below the final size against the session window, at
  once and as consumed, arrived or not, and drops what arrives later for
  it (data past the final size, a final size below data received, or one
  that differs from a fin already received, closes the session). A side
  that receives a reset while still sending answers with a reset of its
  own, carrying how much it sent, unless its fin has gone where it surely
  arrives (over a reliable carrier, or acknowledged). A stream reset
  locally is kept until the peer's fin or reset gives its final size.
  This replaces the node's earlier workaround without a wire change,
  which on UDP lost the credit of data lost before a reset.
  - **Reading: a reset for a stream never seen** (its data lost, or
    overtaken) opens and ends it at once: its final size is counted, and
    it is answered with a reset of final size 0, so the sender can forget
    the stream too; a peer stream reset before the frame naming its
    service arrived is never offered to the application.
- **Reading: streams whose first frames arrive out of order.** `link.md`
  does not say whether a frame for a peer stream id below the highest one
  seen, never seen before, opens that stream or belongs to one that ended.
  Streams get ids when opened but send when written, so a later stream
  often writes first. This implementation used to drop such frames as
  belonging to an ended stream: the request on that stream was lost, and
  the blob fetcher waited for its 20 s timeout (the stalls seen while
  syncing a large folder). Chosen, as QUIC: a new id opens every lower
  unseen id of the peer's parity; their first frames are accepted later.
- **Deferred reader wake-ups.** A stream reader waiting for more than is
  ready is woken once 32 KiB (or what it asked for) is ready, at the end
  of the stream, or when the carrier has passed on every packet it has
  buffered, not on every packet. Local only.
- Per-packet cost, measured again (same machine, loaded by parallel
  builds): sealing a 64-byte packet takes 5.2 µs with the AVX2 Poly1305
  backend and 1.3 µs with the soft one; a 1200-byte packet 9.2 vs 7.8 µs;
  the session core alone moves 52 MB/s vs 61 MB/s. The soft backend is
  still not forced (it is a global build flag and slows the large-message
  AEAD of blob chunks).

## Daemon, mount, and CLI (`cardinald`, `cardinal`)

- **The store's format** (`format.rs`; not in the specification). The data
  directory holds `format`, one decimal number and a newline: 2. Whatever
  makes a store writes it first: `init`, pairing in as a new device, and
  restoring all install an identity through one function. A directory with
  an identity, a space or an object and no marker is format 1. The daemon,
  `init`, and anything else that opens the store refuse another format
  before reading or writing anything in it, in words that name the
  directory, say an earlier (or later) version wrote it, that this one
  cannot read it and changed nothing, and what to do; every command says
  the same when no daemon answers. A marker that is not a number is
  another version's. **Reading: a marker that cannot be read** (it is a
  directory, or may not be opened) says nothing, and the store may be one
  that works: nothing starts on it, `--store` says `unreadable` with the
  reason in words, and `cardinald --clear` refuses it. `interface.md` gives
  the service's program "data this version cannot read" to remove: here
  that is a store of another format with an identity, a space or an
  object in it, and never a directory that holds no store, whatever in
  it has a name the service would use. `cardinal clear` removes any of
  these, and asks first.
- **One process on a data directory** (`lock.rs`; not in the
  specification). A service holds an exclusive lock on its data directory
  (on the directory itself, so that nothing is written to take it; on
  Windows on a file `lock` in it) from before it reads anything there
  until it exits,
  and a second one on the same directory does not start. `cardinal clear`
  and `cardinald --clear` take the same lock, so neither removes a store a
  service is running on, whatever the directory was called this time and
  wherever the command looks for the socket. The data directory is taken
  by its canonical path, so the socket's name does not turn on a trailing
  slash or a link. On Windows the lock is a file opened sharing nothing,
  which is written and has never been run.
  - **Limit: a data directory on a network file system.** The lock is
    `flock` on the directory. On Linux NFS a directory's `flock` is, as
    far as its documentation says, local to the machine (not checked
    against a kernel here), so two machines that share a home over NFS
    can each run a service on the same data, and each would empty
    `blobs/tmp` and cut log tails under the other. Nothing here detects
    that. Where a file system refuses the lock instead (some FUSE, 9p and
    CIFS mounts), the service does not start and says that the directory
    cannot be locked and to keep the data on a local disk.
  - **Who takes it, and when.** The service takes it before it reads or
    saves its settings. `cardinal init` with no service running holds it
    while it writes the identity and the first spaces; with one running
    it writes under that service's hold and tells it to load, as before.
    A command that finds the directory held and nothing answering on the
    socket says a service is starting (or listens elsewhere), and `init`
    waits up to 15 seconds for it. A directory that cannot be opened to
    look is an error, not "no service".
- **`cardinal clear`** (`clear.rs`) removes what the node wrote in the
  data directory, by name and without reading it, so it works on a store
  of any format: the keys, the identity log, the spaces, the objects,
  files being written, other people's logs, the mailbox, the state files
  and the marker. It leaves `config.toml`, anything there the node did not
  write, and the files kept on this device only, which it removes with
  `--including-local`. Those are `local/` and also `local-shared/`, which
  holds the same kind of file for folders shared with someone. It refuses
  while a daemon answers on that directory, says what is there first, and
  without `--yes` asks for the word `clear`. The marker goes first and the
  identity log last, so that an interrupted clear leaves a directory that
  nothing opens and that clearing again finishes. Every name the node
  uses in the data directory is in one list (`paths.rs`, `IN_HOME`), with
  what a clear does with it, and no path is made there but from that list,
  so nothing the node writes is left behind for want of a name. What the
  device stores for contacts goes too, theirs or not: without the identity
  it can neither give it back nor be asked for it. How much there is, and
  for how many people, is said before.
  On Unix it leaves anything called `lock` there: the node never writes
  one (0.1.13 removed it, a folder too).
- **A client that starts the service itself** (`bin/cardinald.rs`; not in
  the specification). A phone and Windows have no `cardinal` command to
  say why the service did not start, or to clear a store. `cardinald
  --store` answers with one base-encoded record on standard output, numbered
  as a reply is (`interface.md`, The local interface), and starts nothing: `store`
  (`empty`, `current`, `other`), what the directory `holds` as `clear`
  counts it, and for another version's store `written_by` (`earlier`,
  `later`, `another`) and the `refusal` in the daemon's words. `cardinald
  --clear` removes what `cardinal clear` removes, never the files kept on
  this device only, answers done (status 0) or failed with why, and refuses while a
  service answers on that directory. It also refuses a store this version
  can read: nothing in it asks the person, so it cannot remove one that
  works. The client says what will be removed and asks first
  (`clients.md`).
- **Objects that nothing names** (`cleanup.rs`, `cardinal free-space
  --unnamed [--delete]`). An object is named if it is reachable, through
  indexes at every level, from a blob reference anywhere in any op of any
  entry this device could open in any space it holds: valid or not,
  waiting for its parents or not. That takes in current values, every
  value of a field in conflict, and every old version, kept or not: an
  old version past its keep period is still named, and `free-space`
  frees it, so the two passes never delete the same thing. What is being
  written is covered as in the hourly pass: no commit runs meanwhile, and
  nothing stored or read in the last hour is counted. The count may be
  too high, and nothing is deleted, when a space is held and not open,
  when entries of a space cannot be opened yet, or when an index that an
  entry names is missing or unreadable. On a device that keeps files on
  demand most indexes are missing, so there it can only count; making room
  there drops them once keepers prove them ("Dropping a chunk").

- **What a flush promises, and what a crash leaves**
  (`profiles.md#mapping-to-a-disk-guidance`, `fs/staging.rs`). Beside each
  staging file lies one that says where it belongs, its place: the path,
  the mode, the node, the versions it was written over, and whether it was
  flushed. It is written with the first bytes, and a line is added when one
  of these changes. An `fsync` through the mount flushes both and their
  directory; `fsyncdir` says again where everything flushed is now. What a
  commit leaves unsaved, because it failed or was not accepted, is flushed
  the same way by the service. Staging file names carry a random part, so a
  restart never reuses one.
  A mount starting up takes up every staging file a run before it left, and
  deletes none for not knowing it. One with the content its file has is
  done. One that was flushed is an edit of its node over the versions it was
  written over, and over any this device wrote itself, so that a version
  from elsewhere is kept beside it; or a new file at its path. One that was
  not flushed may be cut short: a new file is at its path, as on a disk, and
  an edit is a file `name (recovered)` beside the one it was to change. One
  whose place is lost is in the folder `Recovered files`. What was set aside
  is so among the person's files, not in a folder of the service's own, so
  that it cannot pile up unseen; `status` counts it (`recovered_files`)
  until the next start.
  A file deleted while an application has it open leaves the disk at once. A
  staging folder of a shared space that is shown no longer is left as it is:
  nobody is told of it yet.
- **The folder while no files are shown in it** (not in the specification;
  `fs/bare.rs`). What a program saved in the folder while the service was
  stopped reached no other device, and kept the folder from being mounted
  again, since only an empty one is mounted on. So the folder beneath the
  mount is read-only for its owner from the first mount on, through a stop,
  a kill and `cardinal2 unmount`: a program says at once that it cannot
  save. `closed-folder` in the data directory names it, and `clear` leaves
  that. It is made writable just before each mount, which `fusermount3` asks
  for; for good once the files are shown in another folder, or Cardinal is
  uninstalled; and before `cardinal2 update` puts an older version back,
  which could not mount there. A folder that keeps no permissions is mounted
  all the same, with a line in the log. A folder with something in it is
  refused as before and not touched, and `status` names what is in the way
  (`mount_unavailable`, a whole sentence now). Programs run by root can
  still write there.
- **Dropping a chunk** (`blobs.md#dropping-a-chunk`, D329, D330,
  `dropping.rs`). Lock, prove, delete, for the content of every space
  open here, not the files' alone: the text names no space, and the budget
  is the device's. In this order, going further only while room is still
  wanted: what others wrote, once two hold it; the person's own pieces this
  device only viewed, with one keeper; own pieces it keeps, with N others;
  what others wrote, with one; own ones kept, below N, with one keeper; and
  last own ones that only a space's other members hold, with two and then
  one. Within each, what was used least lately first, and an index only
  after everything beneath it that is here. What could not be dropped is in
  `cardinal2 status` under `old.only_here`, and `old.unchecked` says no
  other keeper answered.
  - **Reading: whom to ask about what was viewed.** "Some of the space's
    other members", and this person's own devices and those that store for
    them too. A member counts once, however many devices of theirs prove it;
    each of the person's own devices counts by itself, as it does for N.
  - **Reading: a device from before `prove`** resets the stream. A fetch of
    the piece, checked against its id, is then the proof: a keeper's, where
    the account says that device keeps everything, and else a viewer's. So a
    household of two versions can still make room beside a full device.
  - **Reading: "short of its person saying so".** There is no way yet for
    the person to say "remove it anyway" of a last copy: it stays.
  - **Reading: a piece nothing here reaches**, its index being gone, counts
    against the budget. Whose it is cannot be told, so it goes only as a
    piece this device keeps does, on keepers' proofs and never on members'
    alone. The device also fetches the indexes that are not here, each once,
    a few hundred a round, until it finds what such pieces belong to
    (`spread.rs`). Earlier builds left them: they dropped a file's index
    before its pieces.
  - What was dropped is not fetched again in the background, as images on a
    device that keeps files on demand otherwise are: `kept` notes it.
- **Keepers and viewers** (`blobs.md#whose-copy-it-is`, `keeping.rs`). What
  a device keeps is marked in the file `kept`, which never leaves it: what
  it wrote, took up, had pinned, or held while it kept everything. A mark
  stays when a pin or the setting goes, so nothing is let go without a
  proof. A mark lost, or never made, makes a viewer, which is the safe thing
  to say.
  - **Reading: which device wrote a piece** is the signer of the entry that
    set the value naming it. So a device updated from an earlier build keeps
    what it wrote and only viewed the rest.
  - **Reading: standing 3** is said only where every piece beneath was
    looked at and is kept here and not locked; an index too big to look
    through within one answer is said as 2.
- **Taking up copies** (`blobs.md#taking-up-copies`, D330, `spread.rs`).
  Rounds are every ten minutes, or a minute or so after a change; every six
  hours the others are asked about everything again. The text gives no
  numbers. **Reading: "room well beyond what it keeps free".** Copies are
  taken up only while all this device keeps stays within three quarters of
  its budget, and in the place of nothing but what was viewed; a gibibyte
  of the disk stays free. Below N it drops only once it is over its whole
  budget. So what it drops for want of room it takes up again only once a
  quarter of its room is free. Of files with too few copies the order is
  random; those with the fewest do not go first.
  - **Reading: silence** ages after 7 days, as a passed check does.
- **How many copies** (D329). Where the account says nothing this build
  goes by 2, and 1 away. **Reading:** a space's own number takes the place
  of `copies` for everything in that space, larger or smaller; content in
  several spaces goes by the largest. `cardinal2 copies --space` is refused
  for a space the account does not list. `copies` (143) is not in
  `interface.md`.

- **What its person may not change** (`profiles.md#mapping-to-a-disk-guidance`,
  `fs/tree.rs`, `fs/ops.rs`, `fs/commit.rs`). A node created author-owned
  by someone else is shown without write permission, and writing,
  truncating, changing its mode or time, renaming, replacing or removing
  it fails with `EACCES`; something may still be made under it. The commit
  path leaves such a node out of every entry. After each entry it writes
  for a folder it checks that the entry is valid and accepted for state.
  If it is not, nothing the entry carried is marked committed: files stay
  dirty with their staging files, and are not written again until they
  change. **Reading: "tells them".** The daemon logs an error, `status`
  has the count in `not_saved`, and `cardinal status` says so. Every
  change in the entry is held back, not only the one that was at fault,
  which the device cannot tell.
  - **What waits with it.** A file or folder put in a new folder that is
    held back has nowhere to go: it is held back too, counted, and neither
    written nor encoded until the folder changes (a rename), when the
    folder and everything held back beneath it are tried again.
  - **A delete or a settled conflict** that such an entry carried is
    undone, since nothing of it is kept: the file is back at the next
    refresh. `status` counts these in `not_saved` and by themselves in
    `not_saved_undone`, until a commit goes through with nothing refused.
    One that was behind such an entry and was not written, or in a commit
    that failed, stays and is written by the next.
  - **A conflict in a file that is someone else's to change** is not
    settled from here: renaming the copy, writing to it or deleting it
    fails with `EACCES`, and the commit path leaves such a settle out.
  - **Not kept across a restart:** the count starts at zero, and what was
    flushed is written once more.
- **A new folder and what is in it are one entry** (`fs/commit.rs`,
  `state.md#a-node-made-in-the-same-entry`). What a burst puts in a folder
  the same burst makes names it by the place of its `create`: new files
  and folders, and existing ones moved in. In a round what is new is
  written first, each in the order it was made here, and what is moved or
  edited after. A burst too large for one entry (96 KiB of ops) is cut,
  and what comes after a cut names by id what an earlier entry made. One
  case still takes a second entry: something new that was put under a
  folder made after it. Everything else that writes entries (`Core::write`
  and its callers) cuts ops into entries without regard to indexes, and
  none of it writes one.
- **Spec ambiguity: which device shows the pairing code.** `contact.md`
  and `experience.md` have the new device show the code and an admin type
  it; this is what is implemented (`cardinal pair` on the new device,
  `cardinal pair <code>` on the admin). The proof of possession only works
  that way round.
- **Discovery advertises the TCP port.** `hosts.md#local-discovery`
  advertises "this device's link endpoint". UDP and TCP use the same port
  here, so the SRV port is both.
- **The pairing endpoint may be unspecified.** A device listening on
  `0.0.0.0` sends that in pairing info field 4; the typer substitutes the
  address it reached the pairing socket at.
- **Spec ambiguity: how a device learns which spaces exist.** sync.md
  reconciles sets both sides are entitled to, but a new device knows no
  space ids. Here a device that receives a `reconcile` (or `heads`) for an
  unknown label *from one of its own devices* answers as if empty and then
  fetches the set, creating the space. The spec could say this, or have
  the account space list every space (it does list the files space).
- **Replacing a file by rename is an edit.** `rename(tmp, file)` over an
  existing file writes `set` of content on the replaced file's node and
  deletes the temporary node, so editors' atomic saves keep history and
  produce conflict copies. `profiles.md#files` does not say how renames
  onto an existing name map to ops.
- **Deleting one version of a file in conflict**
  (`profiles.md#mapping-to-a-disk-guidance`). The text says that deleting a
  conflict copy settles the conflict, and nothing of deleting the main file,
  which here once deleted every version. Here each name shown stands for its
  version: deleting it, the main one or a copy, drops that version and no
  other. It is one entry that descends from all versions: a `set` of one that
  stays, and each other that stays written beside it
  (`Files::without_versions`). The last in log order takes the file's name,
  and with two or more left they stay a conflict. Deleting the last one shown
  deletes the file; a version that arrived and was never shown stays. A
  version written again to keep it is from then on by the device that wrote
  it again, so its copy is named after that one. Moving a copy over the main
  file drops the main one's version and shows the copy's in its place.
- **An application's save over a file in conflict** (`write` on the local
  interface). The text has an edit of the main file settle the conflict: in
  the folder, the person sees the copies beside it. An application that
  saves through the interface worked on one version and may not know of the
  others, so its save replaces that one, and the others stay beside it.
- **Names no disk can hold** (`profiles.md#mapping-to-a-disk-guidance`). A
  node's name is any text, and a folder in which one name holds a slash
  cannot be listed at all. The view shows such a name with `-` for each
  slash and zero character, an empty one, `.` and `..` with `_` before, and
  one longer than 255 bytes cut before its extension; the node keeps its
  name. In the name of a conflict copy, `-` stands for whatever of the
  device's name no file can have on some system (`/ \ : * ? " < > |` and
  control characters), and it is cut to 64 bytes. Two versions by one device
  are `(conflict, name)` and `(conflict, name 2)`.
- **No `rotate_after`.** No epoch is started for the number of entries
  written under one: D102 removed rotating by count, and
  `spaces.md#when-to-rotate` no longer asks it.
- **Retired and lost devices.** `cardinal remove-device` treats a device as
  retired (`spaces.md#authors`): it syncs with every device it can reach,
  the one going away first, and witnesses what that device wrote. With
  `--lost` it witnesses nothing, and the removal's parents leave out what
  the key wrote that no other key built on (`identity.md`). The reply says
  what the removal leaves: the person's devices the removed key added,
  which stay (`keys_added`), and the members it added to spaces held here,
  by space (`members_added`), worked out before the removal is written.
  It says so after the removal, not before. What of a lost key's work is
  kept is not chosen before the removal: D212 has the person review each
  space after it, and the review writes the `keep` (`review`, `review-keep`,
  `cardinal2 review --keep SPACE --not-me ID`; [Guardians](#guardians-specidentitymdrecovery-personas-spechostsmdrestore),
  "After a loss the person reviews each space").
  `IdentityLog::remove_lost_key_keeping` is called with nothing to keep.
- **Telling a removed device.** The spec does not say. The device doing the
  removal delivers the removal to it before closing the session, because
  nobody answers it afterwards and until then it can pass the news on. A
  device that hears it was removed stops writing. One that was offline at
  the time never hears.
- **When a new epoch is due** (`spaces.md#when-to-rotate`, `core.rs`,
  `Reached`). A device keeps, with each epoch whose key it holds, what it
  held when it first held that key: the fingerprint of the encryption key
  of each member who has not left, and whom it knew to be frozen, in
  `spaces/<id>/epochs.json`. A member added by an entry that descends
  from the one that started the epoch joins the record with the first key
  the device holds for them. Any other member the record has no key for
  calls for a new epoch as soon as the device holds a key for them: it did
  not hold their identity log when the epoch reached it, or a `leave` of
  theirs has since stopped counting (`Space::added_since_epoch`). An epoch
  with no record there reaches the device now. Its next write starts a new epoch when,
  against the record of the current one, the key of a member who would be
  given the next one has changed, or it has learned that one is frozen;
  when the entries say so (a `leave` the epoch's first entry does not
  descend from, an `add_member` written under another epoch that it does
  not descend from); when the epoch was begun by a member it would leave
  out; or when the current epoch's wraps do not open with this identity's
  own current key. A device that cannot open the current key yet does not
  rotate; it could not tell, and its writes are held to the epoch it
  knows. A reader starts none. An addition made while one is due starts it
  in the same entry.
  - **What the entries say their writers knew** (D354,
    `Space::keys_known_to_epoch`). Where a key listed by the entry that
    started the epoch, or by one that added a present member under it, is one
    of a member's in their log, the record's key for them is set to it, one they
    have replaced before their current one. The comparison is then as above.
    It is not asked of a member this device leaves out, nor of its own person
    while it does not hold their current key. An entry from before D354, or
    kept as a skeleton, says nothing.
  - **What one changed key costs.** Counted in a group of ten with one device
    each, where one member's key changes and every device writes once after it
    hears (`core.rs`, `what_one_changed_key_costs_in_epochs`, ignored): one
    epoch of ten wraps, whether every device hears of the key before the new
    epoch reaches it or only after; and between one and six, three at the
    median, over twelve orders drawn at random, where several start one before
    any other's reaches them. Before D354 it was one, ten, and seven at the
    median.
  - **Reading: "descends from the one that started the epoch".** An
    `add_member` in the entry that starts the epoch counts too, since that
    entry wraps the key for whom it adds; so does the genesis for everyone
    it names. Read strictly, a device that joined a new group before it
    held every other member's log would start an epoch for each log as it
    came.
  - **Not written down: "the record says so".** Nothing marks a member
    the record has no key for. Having no key there and no addition since
    the epoch started is the mark.
  - **Spec ambiguity: an `add_member` of someone who was a member
    already.** "A member's `add_member` was written under another epoch,
    and the entry that started the current epoch does not descend from
    it" is true of a second addition of someone the epoch was wrapped
    for, made beside the rotation, though they were given the key. Chose:
    the rule as written, for any valid `add_member` of a member who has
    not left; it costs one epoch.
- **Retention: old versions for a while** (D85). `keep_old` (30 days
  unless set, a convention of this build) is history for that many days,
  and the placement records 3 with the days in field 5; `forever` is
  history, and records 2; `0` is full, and records 0. One setting for the
  device, unless `keep-old` with a `space` set one for that space (in
  `config.toml`, `keep_old_spaces`); only the files space has a
  placement, recording its own period. A blob the history of several
  spaces references stays as long as any of them keeps it. The hourly
  pass, and `history-empty` ("empty now", for one space or all), free what only history references in any
  space, by references found by their shape; what goes for want of room
  under on demand is of every space too ("Dropping a chunk"). `space-usage` counts each space's live, history-only
  and log bytes for what this device holds; `full` there is the device's
  retention.
  The period counts from when this device first saw a blob stop being
  current (`old-versions.json`), not from entry times, which are other
  devices' clocks. Only objects reachable from an expired blob and from
  no current or kept one are deleted; objects no blob names are left
  alone, and nothing stored or read in the last hour is deleted.
  **By time this device has seen pass** (`elapsed.rs`,
  `spaces.md#deleting-a-space`): this period, the 30 days and the week of mailboxes and
  the days of retention of what is stored for a contact are counted by the
  device's clock from one look at it to the next, and a week at most each
  time (D369), so that a clock set right after years behind, or ahead by
  mistake, does not make everything old at once. A device that was off for a
  month counts a week of it, and keeps things that much longer.
  A clock less than a minute behind the last look was only set right, as a
  network does all the time: the count stands still until the clock has
  passed that point (**reading** of "or back" in `spaces.md`, which names no
  least). After a step of more than a day, or back by a minute or more,
  `Elapsed::settled` is false until
  the clock has gone on for half an hour, and what a week can end does not
  end meanwhile: old versions, what is stored for a contact or let go at one
  who stores, and a mailbox a week after hosting ended; nor a deleted space.
  Another step before then counts from before the first. Mailboxes' own 30
  days do not wait for it.
  `cardinal free-space` deletes every old version on this device now.
  Restoring a version first makes sure all of it is on this device,
  fetching what is missing, and refuses when no online device has it.
- **What a local change has "seen": written beside** (designer, ASK 7 = c,
  2026-11-22). A device that holds an entry from elsewhere but has not
  *shown* it yet (it arrived in the quiet period before a commit, or the
  file had local changes so the mount kept the local view) writes its
  local changes as every entry is written, on all the valid heads, under
  the current epoch; but the op that would replace what it did not show is
  written **beside**, so the two stand in conflict and nothing is chosen
  silently. A content edit of a file with a version it has not shown is a
  `set` beside, and so is its mode or modified time where such a version
  set that field too (elsewhere a beside `set` of the mode would leave the
  mode in conflict with the value this device had seen; a file shows the
  mode that all who set it agree on, and else none). A delete of something changed elsewhere unseen, or of a
  folder with something changed beneath it unseen, is a `delete` beside:
  it deletes nothing and flags the node delete conflict, whatever beneath
  it was untouched (a delete that yields would have taken that). Where the
  version the edit was made over is still there beside the unseen one, the
  edit replaces that one and keeps the other (D383). (Before, such ops went in an entry of their own with
  older parents, `Space::write_concurrent`, and were written normally, with
  a warning, where an epoch had begun since; that is gone, and
  `write_concurrent` is left to tests, which play another device with it.)
- **A file edited here and deleted elsewhere, unseen,** is created again as
  a new node rather than kept as a delete conflict of the old one (as
  before); nothing is lost, but its history starts over.
- **No fixed time for a blob request** (ASK 12, now in `sync.md`: no reply
  for busy, no time set). A request waits as long as its session lasts;
  the fetcher moves on by what it learned of each device (`sched.rs`): a
  smoothed time per chunk and its variation as RFC 6298 keeps a round
  trip (SRTT, RTTVAR, gains 1/8 and 1/4), per chunk outstanding at the
  device when the request went, so a request is expected within `chunks
  outstanding × (srtt + 4 × rttvar)`, at least 0.75 s. A device not
  measured yet is given 1 s a chunk (16 s for a first request of 16),
  patient as TCP's first timeout is. Past that, its ids are asked of
  another holder with room as well, and the late device's expectation
  doubles (up to 64 times) until it answers; with no other holder, the
  request is waited for and looked at again after the longer wait.
  Lateness is never a failure and never makes a device lack anything:
  only a reply without an id is "not held" (believed 30 s). A request
  whose ids all came from elsewhere is dropped (its stream reset) and
  frees its device's room. Only errors (the stream or session closing, a
  bad reply) count toward leaving a device out. This replaces the
  fixed 20 s timeout.
- **Choosing which device to ask for blobs** is local policy (`sched.rs`):
  per-device throughput and latency estimates, work in proportion to
  throughput, hedged requests when a device is slow. A hedge makes a
  second device send the same objects; the spec does not limit this.
- **Implementation-specific link service: `speedtest`.** `cardinal
  speedtest` runs over the application service
  `BLAKE3("cardinal-node speedtest 1")` (`speedtest.rs`), which no spec
  defines and other implementations need not offer: round trips, then a
  fixed length of data each way, from memory. It is served only on
  sessions with the person's own devices, one test at a time, for a
  length the serving device sets (it resets a test that runs over), and
  for at most two minutes in any ten; other requests are refused with a
  reply, and devices without the service reset the stream. A link-level
  measurement could instead be a core service, or `ping` frames with
  padding.

## Other people (`spec/contact.md`, `spec/profiles.md#relationship`)

Two people connect, talk, share and look after each other. What follows
are readings and departures; what is still not built is said where it
falls.

### Accepting an invitation (`contact.md#accepting`)

- **An invitation is used once** (D125, `contact.md#invitations`). Field
  6, `uses`, is retired, and field 5 with it (D107): neither is written,
  and either is read as an unknown key. An invitation with a use recorded
  under it (account kind 11) is no longer outstanding; while an exchange
  under way on this device holds its use, no other exchange takes it. Two
  of the inviter's devices apart may each take it once, and both uses
  count: `invitations` gives `used` as the uses recorded, and `uses` as
  1, always, so that no client's reading changes
  (`an_invitation_is_used_once_whatever_field_6_says`).
- **Reaching a contact again (D109).** No message is added: the genesis
  of step 4 carries the answer (`contact.md#reaching-a-contact-again`).
  The inviter's device, once it has the other's log, answers the `hello`
  of someone its person already has as a contact, trusted or through
  hosts only, with the `genesis` of the space its contact record names, in
  place of a new one, after setting its reach node there (`write_reach`,
  as at any time). An invitee's device with the contact takes nothing new:
  where the genesis is of the space its record names, it takes their log,
  sets its reach node, reconciles the space and sends `done`, and the
  inviter then reconciles the space and counts the use; each tells its
  person "Reached Ana again" (`reached`; `accept` says `again`). The
  session reaches that space and their log, and nothing else. A trusted
  contact's device that their log already names opens what is a contact's
  session from the start: the `contact` service takes it all the same,
  when it came with an invitation of this person's. The invitee's `--name`
  is not used, and neither record changes. A refused identity is shut out
  at the handshake, as before. Through hosts only, the session ends
  afterwards, as a new one does
  (`two_contacts_reach_each_other_again_by_an_invitation`).
- **Only one side has the other as a contact** (D109, "Also decided").
  Where the invitee alone has the contact, the inviter's new genesis is of
  another space: the invitee answers with the `genesis` of its own
  record's space, with its reach node there set first, and reconciles the
  space once the inviter says `done`. The inviter that made a space takes
  that answer as a side with no record takes a genesis (below), records
  them with the name the invitation was meant for as the petname, or with none, and the name they suggest, counts the use, says `done`, and forgets the space it made:
  taken off this device, and the tokens it registered at this person's
  hosts for it taken back (`Core::forget_space`, `mailbox::unmeet`). An
  inviter that has a contact takes no answer: where the invitee answers
  its genesis with another one, as when the two records name different
  spaces, nothing is made. Where the inviter alone has the contact, the
  invitee's device has no record and takes the shared genesis as any. A
  side with no contact record checks the genesis as step 4 does, except
  that its author may be either of the two and it may hold the space
  already (`Core::take_relationship_back`); its reach node is set as two
  who just met set it where the space is new here, and as at any time
  where it was held
  (`the_inviter_alone_has_the_contact_and_it_is_taken_back`,
  `the_invitee_alone_has_the_contact_and_it_is_taken_back`).
- **Reading: whose person "had the other as a contact".** `contact.md`
  has a device whose person had the other as a contact say "Reached Ana
  again". A side with no contact record cannot tell a new genesis from
  the shared one by the message, since none is added. It reads the space
  it takes: where this device held it already, or its own person made
  it, the person had the other as a contact, and is told "Reached Ana
  again" (`reached`, `accept` says `again`); otherwise it is a new
  contact (`new contact`), as after a lost account whose device no longer
  holds the space the inviter made. Either way it is asked for a petname
  and records the contact as in step 6.
- **Reading: own devices may keep the forgotten space.** "Forgets the
  space it made, which nobody else holds": the inviter's device has set
  its reach node there before the answer comes (step 5), and pushed it to
  this person's other devices online at that moment, which keep the space,
  unused, as any space nobody names. Only the device that made it forgets
  it.
- **Reading: software from before.** An invitee's device with the contact
  takes `done` in place of a genesis as the shared space's (what the
  inviter's device sent between 1fc3c4d and this change), and one without
  ends with nothing made. A `genesis` with field 2, which software between
  89a1fa4 and this change sent for the shared space, reads as a genesis.
- **Whom an invitation was meant for (D110).** Field 3 of the invitation
  node holds the name, trimmed; an empty one is not written. It is a
  petname the person gave, so when the invitation makes a contact the
  inviter's device records it as the petname (field 2, `own` true), and
  field 12 is what the other suggests. `watch` tells event 3, `new
  contact`, on each device that ran the exchange, with the name shown
  (`contacts`' name), `own`, `suggested`, and on the inviter's
  `meant_for`; a window shows "You meant this for Bob. They call
  themselves Thunder." where the two differ. A name it was meant for that
  is already another of the person's own petnames is kept, and the
  event's `same_name` names the other (see "Same names" below). A person
  who drops it clears the petname as any (`contact` with `name` empty, `cardinal contact Bob
  name ""`): field 2 is written empty and the contact is shown by the
  name they give themselves. Nothing else keeps it for the contact: not
  `met`, and the event is kept only as `reached` is (below). An
  invitation meant for nobody gives no petname. A contact reached again
  (D109) keeps its name.
  - *Reading: the invitation node keeps field 3.* Dropping the petname
    leaves the invitation's own node as it was, so `invitations` still
    says "used, meant for Bob". It does not say who used it.
- **Telling the person "Reached Ana again".** `watch` carries event 2,
  `reached`, with the contact's identity and the name this person sees
  them by, when it happens. One told while no window watched (no `watch`
  with `window`), event 2 or 3, is kept in memory and sent to the next
  window that watches, after the reply and before event 1, then
  forgotten, as interface.md says. Interface.md sets no limit: at most 64
  are kept, the oldest forgotten first, so that a device no window opens
  does not grow without end. A watch that is no window hears it as it
  happens and does not take it. `accept`'s reply says `again` true, with that
  name, and `cardinal accept` prints "Reached Ana again.". The inviter's
  command line is not running then; the service's log says "reached bo
  (...) again".
- **Who records whom first.** The one who accepts records the contact,
  then says it is done; the inviter records them once it hears that,
  after reconciling the new relationship, a moment later. **Fixed on the
  way (D81):** a reconcile that failed there (the session gone, say) left
  the inviter without the contact while the other side had it; the
  contact is now recorded whatever that reconcile gives, and the rest
  comes with the next sync. The test that failed about half the time
  ("no contact called bo", `nat.rs`) asked the inviter within that
  moment: it waits now until each side lists the other.

### Read markers are the person's to give (`profiles.md#relationship`)

- **The setting** is a setting node (kind 6) named `read markers`, value
  false when off (`settings.rs`, request `read-markers`). It is off if any
  value of any node of that name says false. Off, no device of the
  person's creates or moves a marker, in a relationship or a group, and
  `mark-read` says why it wrote nothing. Markers written before stay.
- **`group-members` gives one order** (round 1216e): those in the group
  before whoever was taken out; of each, the person themselves first, then
  by the name this person sees, ignoring case, then by id. Before, the
  order followed the members' ids, so it differed from run to run
  (`group_members_come_in_one_order`). `interface.md` says no order.
- **The read position is the journal's** (D237, `profiles.md#read-positions`).
  `mark-read`, markers on or off, sets the journal's `read position` node
  for the space (kind 4, made if there is none) to each message from
  someone else that no later one of theirs comes after, and answers
  `kept`: in a relationship the last from the other side; in a group, two
  members' messages said at once come after neither, so each is a
  position, on a node of its own, the nodes held taking them in turn and
  any left over the first (round 1216e: before, the one position at the
  last message left the other unread for good;
  `marking_a_group_read_covers_messages_said_at_once`); with markers on
  it moves the person's marker there too, as a courtesy, and answers
  `marked`, and brings a marker that lags the position up to it (as after
  markers were turned on again). Off, it answers `{marked: false, kept,
  why}`. `unread`, in `conversations` and `groups`, counts from the
  journal alone: a message is read if any position for the space comes
  after it (its entry is the named message's or before it), or a position
  names none. The person's own marker is read only where the journal holds
  no position for the space (D238: as after a recovery with no host), and
  then, in a moved relationship, a marker of theirs in a later part that
  the journal holds no position for covers the earlier parts as D224 says.
  For an old part of a moved relationship, `mark-read` writes a position
  naming no message. A client withdraws a notice when another device of
  the person's moves it, from the `changed` event and the new count.
  Account field 6 of a space node is not read or written any more.
- The command line has no switch for it yet; clients set it.

### Names and pictures (D71, `profiles.md#account`)

- **An account made before the self node** has none. Until its person sets
  a name (`me` with `name`, `cardinal me NAME`), invitations, the hello,
  introductions and groups suggest the device's configured name, as 0.1.15
  did. Setting it creates the node from whichever device it is set on.
- **Who is named when nobody says.** `setup-finish` without `name`, and
  `cardinal init --yes` without `--name`, name the person after their
  login: the full name `/etc/passwd` gives it, or the login itself, or, with
  neither, the machine's name. `cardinal init` without `--yes` asks. The
  device is named after its machine (`/etc/hostname`, `COMPUTERNAME`), or
  `device` / `--device-name`.
- **Field 12 is recorded when the contact is made**, from the invitation or
  the hello (an introduction's invitation carries the introduced person's
  own name), and is not kept up to date afterwards from what is heard.
  Contacts made by 0.1.15 and earlier have none: they show the petname, or
  the start of the id where it is cleared.
- **A contact made before field 12 was kept** is introduced with no name of
  theirs, and offered to a group under the start of their id, unless this
  person saved a public name for them. The petname is never used (D143).
- **D143, each name with who claims it.** `introduce` writes field 8, the
  name the introduced person gives themselves (the contact's field 12),
  and field 3 only as this person's own claim: the name given with
  `introduce` (`name`, `cardinal introduce --name`), or else the public
  name saved for them (contact field 14: `contact` with `public_name`,
  `cardinal contact WHO public-name NAME`, "" clears it, listed in
  `contacts`). Either is left out where there is none. Passing on the
  other's yes writes the same of them; a group's admin, introducing its
  members unasked, gives the group's name for them as field 3. A member
  asking an admin to introduce them writes the group's name for the other
  as field 3 of their request: whom they think they mean, their own claim
  (`contact.md#introductions`).
- **An introduction request is shown, and answered unasked.** A request
  (an introduction node its introducer did not write) is listed to the
  introducer in `introductions`' `requests` while it waits (not declined,
  no invitation yet): the asker's field 3 as `asked_for`, beside this
  person's own name for the identity field 2 names (`name`: the petname,
  or else the name they give themselves, `own` false, or the group's
  name for them, or the start of their id; `contact`), with a same-name
  warning of whoever else `asked_for` matches. The command line says
  "Ana asks you to introduce them in Family to "Mom" (Ana's name for
  them). That is your contact "Jane Smith"". The device answers a
  request in a group unasked, as `profiles.md#group` has it, only where it
  names a member of that group who may be introduced: this person is the
  group's admin, the group introduces, asker and named are both members
  whose `introduce` is not false, and both are trusted contacts this
  person takes introductions from. Any other request (naming a
  non-member, or a member not to be introduced, or someone this person
  does not introduce) is neither answered nor declined: it waits, listed,
  for the person to decide. Before, it was declined at once. A yes
  (`introduction-accept` of the request's id, node round 1217c) makes
  the introduction as the group's would be made: in this person's space
  with the one the request names, the group's name for the asker as
  this person's claim, the asker's note, and the request's group (none
  for a request naming no group); the device answers the request with the
  other's invitation once they say yes. A yes where it is made already,
  not refused, writes nothing more. It is made whatever the group says of
  introducing either member: the person decides (`profiles.md#group`).
  Only a contact of this person's who takes introductions can be
  introduced, since an introduction is carried in this person's
  relationship with each; a request naming a member who is not their
  contact is refused with "*name* is not your contact, so you cannot
  introduce *asker* to them: say no instead, or meet *name* first", and
  only a no is left. **Proposed rows** (built, not in `interface.md`):
  *introduction request* `11 introduced bool`, true while an
  introduction of the asker this person made (by hand, by a yes, or
  unasked) to the one it names is answered neither way: not said no to,
  and not said yes to, its invitation not written (node round 1217e;
  before, one said yes to counted, so that a request asked again after a
  yes, D244, was said to be introduced, gtk2-7 node 1), and `12 refused
  bool` (D286, node round 1217e), true where the one it names said no to
  this person's introduction of the asker: the request is answered on
  this side, a yes to it again is refused ("*name* said no to meeting
  *asker*: this request is answered") and writes nothing, and the asker
  is not told (nothing is written in their space);
  *introduction* `10 contact_name text` and `11 contact_own bool`, where
  `contact` is true, what this person calls them, as `contacts` gives
  `name` and `own` (D257's "This is your contact Ana"). An introduction
  carrying the other's yes (`introduced`) of someone who is this
  person's contact already, naming no group, is listed only while that
  contact is still to reach after a recovery by guardians here (D242,
  `recovering::unreached_identity`): one answered both ways made them a
  contact, or reached them, and is not listed again. Before, the second
  to say yes saw it again, `contact` true.
  `introduction-decline` takes a request's id too and declines it; of a
  request `refused`, it writes nothing in the asker's space (node round
  1217g, gtk2-9 node 2, D300): the journal's setting `introductions:
  dismissed <id>` = true (D301, node round 1217h), `<id>` the request's
  node in lower-case hex, so that none of the person's devices lists it
  again and the asker sees no decline. The
  command line says both under each request. Whether to answer a group's
  requests unasked is the person's for each group (D167): the account's
  field 7 on the group's space node, true if absent, and a false in any
  value on any node for the group or what it succeeds is a no. The
  service sets it (`groups::set_introduce_unasked`), as `group-set`
  field 5 asks. Leaving a
  group deletes the account's node for it (D75), and with it a no to
  introducing unasked; a rejoin, or joining again when added back, writes
  the no again where the node the last leave deleted (the latest made)
  said no (D300, node round 1217g, gtk2-9 node 5, as D280 keeps a yes
  to sharing). The asker's field 3 is kept as the
  asker's claim (`asked_as`, source `asker` with `asker` set), never as
  the introducer's, and is never passed on: the introduction the device
  makes carries the group's name or the public name, and answering the
  request writes only the invitation into it. Adding to a
  group offers the public name, or else the name they give themselves, or
  else the start of their id. `introductions` gives field 3 as `name`
  (empty where none: an old one's field 3 reads the same way) and field 8
  as `self_given`; the command line says whose each is. Saying yes to an
  introduction records the contact as any invitation taken up without a
  name: with no petname, shown by the name its maker gives themselves in
  it, as theirs, never by a name the introduction carries. Field 14 is cleared by setting it to nothing, not
  written empty.
- **A picture is copied whole, not made smaller,** and at most 16 MiB. It is
  encoded with the account space's current epoch key, as an attachment is
  in its space, and the reference is field 11. Each device keeps a copy as
  a file under the data directory (`pictures/<blob id>.<ending by content>`)
  for windows to open, fetching it from the person's other devices in the
  background; the listing gives `picture` only once that file is there. The
  account space's other blobs are not fetched ahead of need. `picture`
  names a file of the one folder, or an absolute path on this device; the
  command line makes a relative path that exists absolute. A picture a
  contact suggests for themselves is not known here (the card is a Basic).
- **Where windows are given a contact's name** they also get `own`,
  `suggested` and `picture`: `contacts`, `conversations`, and contacts among
  `group-members`; `call` and a group's `messages` give `picture`.
- **People named by id** (D283, node round 1217d). A group's *message*
  and *last message* carry `author`, the first 8 bytes of the writer's
  identity, as `group-members` gives `id`, beside `from`; left out of the
  person's own, and of a conversation with one contact. Every *member*
  has `suggested`: a contact's as before, anyone else's (taken out too)
  the last name they gave themselves that this device saw
  (`core::last_self_given`, the people seen), none for the person's own
  row; `names` with `group` gives the same as `self_given` of a member who
  is no contact (before, nothing). `guardians` gives `asked_ids`,
  `ready_ids` and `ids`, and `guarding` and its four answers `asked_ids`,
  each the start of each identity in the order of the names beside it.
  Every request that takes a person takes them by id (`ref` as bytes,
  the identity whole or its first 8 bytes), but `inspect-identity` and
  `recover-start`, which take the identity whole only; `app-answer`'s
  `people` took 8 bytes only, read as hex text, and now takes either as
  the others do.

- **One call at a time.** A call needs a session with the other person, so
  someone reached through hosts only cannot be called, and a group call
  reaches only the members linked by sessions, through hosts never. A device
  links with every member device it has a session with: the sound settles onto
  two of them per voice, but each link still hears an empty `have` every two
  seconds, which a group of hundreds who all know each other would feel.
  Nothing wakes a sleeping phone: `ring` goes only to devices that are online.
- **Whether a network is metered is known only on Android**
  (`hosts.md#devices-that-help`). Linux takes no network to be metered, so a
  laptop plugged in on a phone's hotspot helps others. On Windows the service
  cannot read the power supply itself: it helps until the window says the
  machine is on battery, and the window cannot tell it about metering.
- **A read marker covers what the device writing it had seen.** `profiles.md`
  says field 1 is the last message read, which is still what is written, but a
  message counts as read if the entry that wrote the marker descends from it. A
  message that arrives in the moment between a client's last look and its
  `mark-read` therefore counts as read.
- **A contact can ring five times in two minutes.** Past that a ring finds this
  person busy, and nothing rings; that is the reference value
  `calls.md#timers-and-limits` lists. A
  ring from a contact gives way to a call this person makes, and refusing them
  ends it. Two people ringing each other at once each find the other busy.
- **A message can read as `sent` with a very long backlog.** A reconcile that
  stops at its limit of wanted ids still counts as confirming.
- **The local interface's messages** (`interface.md`,
  `api/`, `transport.rs`). Each message is one base-encoded record on a
  `SOCK_SEQPACKET` socket (a named pipe in message mode on Windows), at most
  256 KiB. Readings and choices:
  - **Typed records, replacing the way by name.** A request's arguments,
    its reply and each record in it are Rust values, declared once in
    `crates/interface/src/table.rs` with `typed!`: the declaration is the
    struct, its row in the tables, and its encoding both ways
    (`crates/interface/src/typed.rs`), so they cannot drift. What the
    declaration compiles to is the list of its fields (`Fields::each`, a
    call per field with its row, shown to one visitor, `Pass`, that
    measures, checks or writes) and its reading (a slot for each field,
    filled by `read_slots` over the record's rows, then the struct made of
    the slots); measuring, checking, writing, reading a field of each type
    (`Slot`), a list (`read_list`, over a `dyn` reader of its items), a
    record held in another (`read_held`), a reply (`read_reply_into`, which
    `read_reply` and a client's `Pages` are thin over), a request's
    arguments, and paging are written once per field type or once in all,
    so that the release binaries are no larger than they were by name.
    A field's Rust type gives its type in the tables: `String` or
    `Cow<'static, str>` text, `bool`, `u64` uint, `i64` int,
    `api::typed::Kind` a kind, `api::typed::Scalar` int or text, `[u8; N]`
    bytes of that length (read back only at exactly N), `bytes::Bytes`
    (re-exported as `cardinal_interface::Bytes`) bytes of any length, `api::typed::Reference` a ref, `Vec<T>` a list, a
    typed record, and `Option<T>` a field sent only when it is `Some`.
    `n gone name: T` is a number no longer used: its row stays, with the
    type it had, and there is no struct field. A record that holds itself
    (inspection's `value`, which holds values and lists of them, and the
    `value field` that holds one) names its row outright, `n field:
    Option<Box<T>> as {ROW}` or `as [ROW]`, since that row cannot be had
    from the type; `Box<T>` is T on the wire. A record's row is written
    out in its static, so that it can name itself.
  - **What a record must have.** A field that is not an `Option` is one
    this service always sends: there is no `Default`, and a record is made
    with `new!(Name { field: value, .. })`, which names exactly those
    fields, each once, in the order of their numbers, or does not compile
    (a const check of the names against the declaration's, `Fields::REQUIRED`),
    so a handler cannot forget one, nor give two fields of one type each
    other's values; it compiles to the struct itself. A record with none
    of them is also `Name::new()`; the positional constructor `new!` calls
    is hidden (`__new`). Read back, a missing one is an error. **A field added to a record after it was first
    released is an `Option` for ever**, so that a newer client reads an
    older service still running (the state after every update until the
    service restarts).
    `cardinal_interface`'s `tests::what_the_last_release_lacked_is_an_option` holds
    every field the last release's tables lack (requests' arguments and
    replies, the program's replies, records) to that, against a copy of
    those tables, `crates/interface/src/released-tables.md` (now
    v0.2.1's), which moves forward with each release: written from the
    released source with `CARDINAL2_API_TABLES=<file> cargo test -p
    cardinal-interface --lib tables_for_the_specification` (before this
    crate, `-p cardinald`).
    A reply a client cannot read is
    `api::typed::Unreadable`, and the command line says it could not read
    it, naming the field, not that the service is not running. `Option` is
    only a record's field: an `Option` in a list, or of an `Option`, does
    not compile. A uint of 2^60 or more anywhere in a reply is the error it
    was by name: in a debug build the request fails (`internal: <where>
    should be below 2^60, not <n>`), in a release build that field is left
    out and logged; a client's arguments are refused before they are sent.
  - **A request, declared once.** `asks!(ROW: n "name" Args -> Reply,
    how)` gives its row, and `how` is `reads`, `reads unless <field>`
    (or `reads unless <a> or <b>`, while neither is given),
    `writes`, or `stream` (`watch`, `call-media`, answered by the
    connection itself); a paged one adds `after <list>` (with `by <id>`
    where its records have one), `after <list>, <list>, ...` for a reply
    paged through several lists in turn (`groups`), each `by <id>` where
    its records have one, `after <list> precut` for a reply the handler
    cuts itself (inspection's entries and nodes, which it renders only for
    the page: it answers with where the page begins and how many there
    are in all, `api::typed::Precut`, cut by `page_precut` as the old
    pager cut a reply that said `_page_from` and `_page_total`), or
    `before <list> by
    <id>`. Every request is listed once, in `each_request!` (`ask Args`,
    `stream Args`, `gone ROW`), from which `REQUESTS` is made and a
    request listed as a stream is checked to be declared one; the service
    makes from the same list how each is answered (`control::typed`'s
    `ANSWERERS`: `answering::<Args>`, which takes `impl Answer for
    Args`), so a typed request without a handler does not compile;
    handlers are async. The page's list, `more`
    and `next` are found by their names in the declaration, the page cut by
    encoded length (`api::typed::page_after`, `page_before`, counting as
    `api::page` did), and the command line's paging (`Ask::next_page`,
    `join`) comes from the same declaration. The frames of `call-media`
    and the events of `watch` are declared with `streams!`, the program's
    replies (`--store`, `--clear`) with `program!`. No JSON tree and no hex
    on the typed way; ids stay bytes from the store to the socket. The
    command line reads typed replies with `control::ask`, which also joins
    pages; `--trace` is unchanged.
  - **Every request is typed; a release build has no way by name.** The
    service decodes and encodes typed only, and the command line asks and
    reads typed only. The converter by name (`api/by_name.rs`: a request
    and its reply as JSON trees by the tables' names, hex for bytes,
    `encode_request`, `decode_request`, `page`, `encode_reply`,
    `error_reply_with`, `decode_reply`, the streams' by name) and the
    client by name the tests use (`api/blocking.rs`) are compiled only in
    test and debug builds and with the `by-name` feature, which the
    command line's tests turn on as a dev-dependency. In a release build
    `serde_json` is left only for the service's own files (what it keeps
    on disk between runs) and the command line's `--json` output, which
    it writes from the typed reply by the tables (`cardinal/src/output.rs`).
  - **One crate of declarations, shared; one export for other languages.**
    The declarations, the `Wire` trait and field types, the encoding of
    requests, replies, events and frames both ways, both sides of paging,
    `Reference` and `Ref`, the tables and the text rendering by their names
    are the crate `cardinal-interface` (`crates/interface`), which holds no
    service code and depends on `cardinal-encoding` and `bytes` only
    (`tracing` too with its `tracing` feature, which the service turns on,
    to log a value the encoding cannot hold; without it such a field is
    left out all the same, unsaid). `cardinald::api` re-exports it whole,
    by the same paths, with the way by name beside it; the command line
    uses it directly. Its `client` module is a client's view with no I/O:
    `Pages` (what to ask next and what to make of each reply, which the
    command line drives over its own socket) and `ask` over a `Transport`
    a client gives. A client's errors are the crate's own, `Unencodable`
    and `Unreadable`, in place of `anyhow`. An id's fixed length is in its
    row (`Ty::BytesOf(n)`, `bytes` in the tables). Clients in other
    languages generate their records from `crates/interface/interface.bin`,
    the declarations as one record in the base encoding (every request with
    its arguments, reply, paging, lists, whether a stream, gone or the
    node's own, which is what interface.md marks † (D299: 29 requests,
    the three no longer answered among them; node round 1217j); every record, event and frame; each field's number, name,
    type, whether optional and whether gone), with its text rendering by
    the export's own names beside it, `interface.txt`; both are written by
    `CARDINAL2_INTERFACE_EXPORT=write cargo test -p cardinal-interface --lib
    export`, and a test fails while they are not what the declarations
    give (`crates/interface/src/export.rs` says what they hold). Besides
    the requests and records, the export holds every status with its name,
    the layout of a message (the keys of a request's number and first
    argument, a reply's status, why and first field, a stream's kind and
    first field), the largest message, whether each request `reads`
    (`unless` some argument is given), and a text field's `known` values.
    The program's options, numbered apart from the requests, had been given
    the paging of the requests of their numbers (`--clear` that of
    `status`); they have none. The export's own records have a `schema`
    version, which rises when a generator must change; their field numbers
    are only added (`export-schema.txt`, and a test that fails when one is
    moved, retyped or given again). It does not say what each id
    identifies: the names do not settle it (38 fields called `id` name
    messages, calls, devices and more), so it would need a declaration on
    each of some 260 fields of ids and refs. Nor, of a `ref`, which form a
    request takes (text a person typed, an id's bytes, or either): the
    handlers decide that, and the declarations know it only of the cursor
    back from the newest, `before`, the id of the oldest item had, which
    the export says (`form` `id`); the rest would need a declaration on
    each of the 96 fields of refs. A request of the node's own that is its
    tooling, not a window's, is marked `tooling`: inspection and
    measuring (`TOOLING`, requests 200 to 210), which only the command line
    asks, so that a generator for a window may leave them out.
  - **The way by name, kept to compare.** While requests are converted,
    main's handlers of the typed requests are kept whole, as `*_by_name`
    (with main's lookups and main's arms in `control::handle`), compiled
    only in test and debug builds and with the `by-name` feature, and
    sharing nothing of the new code. In test and debug builds (not with
    `by-name` alone, which the benchmark uses) a request declared `reads`
    is answered by name too, beside the typed answer, and fails
    (error 1, `internal: the typed reply to <request> is not the bytes it
    was by name`, both shown) if the bytes differ: every test that asks it
    compares; the two ways are asked in turn, up to eight times, until one
    answer is the other's before it, for what changes between two asks (a
    live call's counts). The clock a reply reads its times in
    milliseconds by (`control::clock`: `status`'s copies, when a
    contact's device was last heard) is held still while the two are
    asked, so that a time read twice is one time; elsewhere it is the
    clock. A request that writes cannot be answered twice; its cases are
    written by hand in `api/same_bytes.rs`, on twins (two services on
    copies of one device, one asked by name, one typed), covering success,
    each refusal, and optional fields present and absent. What the twins
    make apart (a group's id, a message's id and time, a path of each) is
    swapped before the bytes are compared. The kept copies and the
    comparison stay until the typed way has been released once; they are
    every item gated `#[cfg(any(test, debug_assertions, feature =
    "by-name"))]` but the two `mod` lines in `api/mod.rs` that keep the
    converter and the client by name for the tests, with
    `inspect/by_name.rs`, `api/same_bytes.rs`, and `control::typed::beside`
    with what holds the clock still for it (`#[cfg(any(test,
    debug_assertions))]`): removing them is deleting those. `interface.md`'s tables of numbers are generated
    from `crates/interface/src/table.rs`
    (`CARDINAL2_API_TABLES=<file> cargo test -p cardinal-interface --lib
    tables_for_the_specification`).
  - **Old oddities kept, to be fixed one by one.** No byte changes while a
    request is typed, even to something better. Kept so far, each with its
    test in `api/same_bytes.rs`: a refused contact named by an id given as
    bytes is named in the error NUL first ("you have refused \0<hex>");
    `before` as text that is a space, then NUL and an id, is taken as that
    id given as bytes (the way by name trimmed before telling them apart);
    a `mount` reply of a path that is not UTF-8, which by name ended the
    connection (a serializing panic), is sent with the bytes replaced; a
    member named by an id given as bytes is named NUL first in
    `group-remove`'s "<who> is not in <group> any more", `group-role`'s
    "<who> is not in <group>" and `group-leave`'s "<who> has left
    <group>", and a group so given in `group-rejoin`'s "only an owner or
    admin of <group> can add themselves back"; and `group-member` without
    `shown`, for a member with no node of their own, writes the ref as the
    way by name held it as the name the others see: NUL and hex, for an id
    given as bytes. One reply differs,
    only from data this software never writes: a group's last call is
    noted with its ids in hex, and one not in hex failed `groups` by name
    in a debug build (and in a release build left the whole list of
    groups out); typed, that call alone is left out, and logged.
    `status` sends the setting `listen` (as `host:port` written in the
    config), not the address the service listens at: main wrote both under
    the one name, and the setting, written second, replaced the other.
    `contact-status` with `at`, for someone not trusted, names an id given
    as bytes NUL first ("you do not trust \0<hex>"), and `group-connect`
    the same in "you know <who> already" and "no admin of <group> that you
    know can introduce you" (its earlier errors name it in hex). An
    introduction's id as text is its id in lower-case hex, whole: in upper
    case `introduction-accept` and `-decline` find nothing, where
    `cancel-invitation` takes either case. Error 4 for one item of
    `status` too large for a message names no `id` typed, where by name an
    item of `spaces` would have; a space's record is some 40 bytes, so it
    cannot happen. A change of guardians names its entry by all 32 bytes,
    in `guardians` and in `guarding` alike (D300, node round 1217g;
    before, its first eight in `guarding`; the way by name kept in step). `recover-start` names an `identity` given as bytes that is
    not 32 of them NUL first ("\0<hex> is not an identity id"). `recover`
    is not answered twice where the tests run: asked after a finish cut
    short, it shows the words once and clears what was kept. A key, an
    identity or a group the service keeps in hex in its own files
    (`recovering.json`, `recovered.json`) and is asked for in a reply is
    read back to bytes; one not in hex, which this software never writes,
    failed the request by name in a debug build, and in a release build
    left out the whole field it was in; typed, that item alone is left out,
    and logged. `host-offer` ("only a trusted contact can be hosted: trust
    <who> first") and `host-accept` ("you do not trust <who>", "<who> has
    not offered to host you") name a contact given as bytes NUL first. A
    space named by bytes in `keep-old` and `history-empty` is the start of
    an id, any length, as the way by name read its hex, where a `ref` as
    bytes is otherwise an id alone (empty bytes start every id, and are
    refused as naming more than one). `inspect-space` of a space with
    sealed entries waiting to be opened said so in each epoch's `pending`,
    a field with no number: the reply was this build's mistake, so in a
    debug build the request fails (`internal: inspect-space.epochs[<i>].pending
    has no number`) and in a release build the whole list of epochs is
    left out, and the old pager counted such an epoch as no bytes; typed,
    the same (`api::EpochShown`). `contact` with `setting`
    `name-hosts` or `no-hosts`, for someone refused, names a contact given
    as bytes NUL first ("you have refused \0<hex>"). `approval-revoke`
    and `app-join` read an id given as bytes as the start of one, any
    length, as the way by name read its hex, and `app-join` names it NUL
    first in "nothing offered to you is <space>" and "more than one offer
    is <space>". `app-answer` saying yes to a question of sharing without
    `people` is refused, and the question is gone all the same: the
    program asking it is told nothing, as if the person had not answered.
    `recover-start` with an `identity` given as text that is a space, NUL,
    then an id's 64 hex digits takes it as that id and starts a recovery,
    as the way by name trimmed before it told text from an id given as
    bytes (as `before` above). `host-offer`'s `relay_mb` whose bytes are
    2^60 or more, which a grant cannot hold, is refused ("<mb> MB a day is
    more than a quota can say").
  - **Read straight from the bytes.** A request in the service, and a
    reply, an event or a frame in a client, is read field by field from
    its bytes (`Wire::read`, `Fields::read_fields` on a `Walk` through the
    record; `request_of` then `Ask::read_request`; `read_reply`;
    `Event::read`, `Frame::read`), with no `Record` tree between, so the
    only allocations are the values' own. Every check is the tree's: the
    structural ones are `cardinal_encoding::Cursor`'s, which the encoding's
    own decoder now reads with too, and the fields' are those of
    `Wire::take`, with the same words; a message found wrong in a field is
    checked whole (`check_record`, no tree) before that is said, so a
    message that is not one canonical record is refused for that first,
    as decoding it whole first refuses it. The way through the tree is kept
    (`decode_record`, `Ask::from_request`, `read_reply_tree`,
    `Event::read_tree`, `Frame::read_tree`), and a property test holds the
    two alike for random and mutated messages of every request, reply,
    event, frame and program reply (`crates/interface/src/direct.rs`).
    The service still reads the frames a window sends through the tree
    and field by field, leniently (`calls::media`): typed, a malformed one
    would be passed over whole, which is a change of what it takes.
  - **A refusal as the reply said it.** `Failed::why` is key 1 exactly,
    empty where the service said nothing more; `Failed::words` (and its
    `Display`, which the command line prints) gives the status's name for
    an empty one, or `failed` (`status::UNNAMED`) for a status with no
    name here, as `why` held before. An error's reply without text in key
    1, or whose `at` or `id` is not of its row's type, is unreadable, said
    as such (the old readers passed over the field and showed the status):
    the spec says key 1 says why, and strict is the rule. The export holds
    `why`'s row and `unnamed_status`, so that every client words it alike.
  - **Going on past an item too large.** `Ask::past`, made from each paged
    request's declaration, is the same arguments with `after` one more than
    error 4's `at`, or `before` its `id` (none for another error, or one
    naming an item before where the page began: its place must move on, or
    the asking ends with that error). `client::ask` and `Pages::new` stop at
    error 4, as before (the command line's choice); `client::ask_past` and
    `Pages::past_too_large` (a `Pages<A, GoPast>`; the default `Stop` costs
    nothing) go on past it, leaving the item out and keeping each error 4
    that named one (`Whole::left_out`), for a window to say how many were
    left out: no message can hold such an item, so it cannot be had at all.
    A listing whose every item is too large is answered empty, as the old
    pagers answered it. A page that adds no item ends the asking. A request
    asks for one page when its arguments give its cursor or `limit`
    (`Ask::ONE_PAGE`, in the export as `one_page`). `Pages::every_page`,
    `so_far` and `more` let a client read pages as they come and stop when
    it has enough (a conversation back from the newest).
  - **The oldest service a client works with** is `MIN_SERVICE`, 0.2.0,
    the 2 line's first (D194; round 1216e, from 0.1.27: nothing of the 1
    line is read), in the export as `min_service`, and `new_enough`
    compares `hello`'s `version` with it strictly: three decimal numbers
    with no leading zeros and nothing before them (`v0.2.0` is refused),
    then nothing or a semver pre-release, which comes before its release
    (`0.2.0-rc1` is older than 0.2.0); anything else is not new enough. The service says
    its package's version, three numbers.
  - **What the last release always sent stays always sent.**
    `tests::what_the_last_release_sent_always_is_still_sent_always` holds
    every field of the last release's tables that is always sent to stay
    always sent, by the same number, name and exact type, against
    `crates/interface/src/released-always.txt` (written with
    `CARDINAL2_API_RELEASED=write cargo test -p cardinal-interface --lib
    sent_always` from the release's source, as `released-tables.md` is,
    and moved forward with it): a client reads such a field strictly.
  - **Closed sets of text.** A text field whose values are a closed set
    says so in its declaration (`10 state: Cow<'static, str> where "calling"
    | "ringing" | "live"`): exported as the field's `known` values for
    generators, still text on the wire. In a debug build one holding
    another value is said in the log as this build's mistake (`<field> is
    "<value>", which is none of the values its row names`), and sent as it
    is. (Failing the request there instead, as a uint of 2^60 does, found
    one value outside the sets in the whole release tier: a same-bytes
    test's own `how: "ended"`, which the service never writes.)
  - **A reply field without a number** is this build's mistake. In a debug
    build, where the tests run, the request then fails; in a release build
    the field is left out and the service logs an error. A field no test
    reaches can be missing from the table without anything failing.
  - **Linux's send buffer.** Linux refuses a datagram larger than the
    sender's buffer, about 208 KiB by default. Both ends here ask for 512 KiB,
    which the kernel caps at twice `net.core.wmem_max` (416 KiB unless
    lowered), so 256 KiB always fits. A reply larger than that is answered
    with error 4 (`too large`): `messages` of a very long conversation,
    `files` of a huge folder, `inspect-entry` of the largest entries. None of
    them pages yet.
  - **The service sends a reply first on `watch` and `call-media`**, an
    ordinary one, before the events or frames: an error, as for no call, has
    somewhere to go. Before, `call-media` without a call closed at once.
  - **`inspect` is a request for each view** (`inspect`, the overview, and
    `inspect-identity`, `-space`, `-entries`, `-entry`, `-nodes`, `-node`)
    in place of one with `what`, since each view answers with fields of its
    own. An op's `kind` no longer reads `"reach"` for a reach node: that is
    `reach` (1), and the sizes of an entry's ops are records
    (`op`, `kind`, `reach`, `bytes`) in place of lists.
  - **A `ref` sent as bytes is an id alone**: of a contact, their
    identity whole or the first eight bytes `contacts` gives; of a device,
    its key likewise; of a group, its id, or an id it had before; of a
    member, their identity; of a message, an invitation or an
    introduction, its id. Never a name or the start of an id, which text
    names as before. Inside, it is NUL and the hex, and text that begins
    with NUL is malformed.
  - **Error 4 for one item too large** says which in `at` (its place, as
    `after` counts) and `id` (where its records have one): keys 2 and 3 of
    the error reply. A reply too large that is not paged says nothing more.
  - **A host's key is bytes** in `recovery-sheet`, `host` and `host-off`
    (`host`'s field 4; field 2, text, is no longer used). Not
    `restore-from-host`, which takes it as the sheet prints it (argument
    3, text, D312): the service reads it as the sheet's reader does and
    checks its 3 check bytes, refusing a slip with "that key has a slip in
    it" before anything is dialled. Argument 4, the key in bytes, is no
    longer used and is passed over, as any number no longer used is: a
    request with only it has no key (`hosts.md#restore`).
  - **An inspected entry's signatures** carry the signature's bytes
    (`signature`'s field 3; field 2, its length, is no longer used).
  - **A speed test** gives round trips in whole microseconds
    (`rtt_min_us`, `rtt_median_us`) and the phase in milliseconds (`ms`):
    the encoding has no fractions.
  - **On Windows** the pipe is driven with overlapped I/O on threads of its
    own, since Tokio's pipes read through a buffer that loses where a message
    ends. Tried on Windows 11 with a .NET client in message mode (a
    reply, a malformed and a too large message, `watch`); the tests here
    run on Linux.
- **On Windows the client's pipe trusts whoever holds its name.** Another account
  on the machine could take the name while no daemon runs, and the client would
  talk to it, recovery words included. The service's pipes, the person's and the
  application interface's, have their own access list (this user alone); the
  rest of the cure is a client that checks the pipe's owner.
- **Read markers are always written.** `profiles.md` has no setting to keep them
  back, so reading a conversation tells the other person. Messages written
  before 0.1.13 lack the author-owned field, so anyone in the space could change
  those, though no software here offers it.
- **An invitation names the person's own host, which answers it as one of
  their devices.** Invitations are kept in the account space, and every device
  of the person lets their holders in, so the host answers one while the device
  that made it is off, and a restart loses none. `contact.md#accepting` has an
  invitation to a host carry a token and send the invitee on to an inviter
  device through rendezvous. Here the host is an inviter device itself, so the
  invitation names it as one, with no token. With no host, it names the device
  that made it. Front doors are gone (D103), and contact field 10's how = 4
  is shown as `unknown`. Join requests are retired (D107), and an
  invitation is used once (D125). An invitation lasts 30 days, by the clock of the device
  that made it, which is this software's local policy.
- **An invitation node also says how its user will be regarded**, in fields 6
  and 7 as a contact node does, which `profiles.md#account` does not list.
- **Whoever invites is not asked for a petname.** `contact.md#accepting` has
  each device ask its person. The inviter's device runs the exchange
  unattended, so it records the name the invitation was meant for as the
  petname, where it has one, and otherwise none (field 2 written empty),
  with the name the other gave in `hello` as field 12; its person gives
  or clears one afterwards with `contact`. The one accepting has a
  petname only if they give one (`accept` `name`, `cardinal accept
  --name`); saying yes to an introduction gives none. Without one the
  contact is shown by the name they give themselves, `own` false, in
  `contacts` and in the replies and events of `accept`,
  `introduction-accept`, `new contact` and `reached`, and the command
  line says "(their name)" (step 6, D141). Contacts recorded before this
  with the offered name as their petname keep it (`own` true): nothing
  is changed in data already written.
- **Same names: only another own petname is refused.** A petname the
  person gives (`contact` `name`, `accept` `name`) that matches another of
  their own petnames (NFC, default case folded, trimmed: D141) is
  refused, as `contact.md#who-a-person-knows` allows; `accept` refuses it
  before anything is sent. Any other match, such as the name a contact
  with no petname gives themselves, is allowed and warned of. A name an
  invitation was meant for becomes the petname with nobody asked, so it
  is never refused: one that matches another own petname is kept and
  named in `new contact`'s `same_name`, for the person to mend. Two
  contacts named alike that way, or kept from before, are each found by
  id only: the command line says "more than one contact is called".
- **Both people must be online to connect.** A device finds a trusted
  contact's devices at addresses it has seen, and through the hosts their reach
  nodes name: every 30 seconds while any device in their log has no session with
  it, and at once, for up to 12 seconds, when a call is made with no session at
  all. A device of theirs that is gone for good keeps this up, at the cost of an
  ask to their host and a word to each of their present devices. A host names at
  most 8 devices, each with its addresses, so a trusted contact's host could aim
  this person's devices at that many places every 30 seconds. Nobody can look
  for someone with no host, so they can be rung only while one of their devices
  holds the session it found, which their devices keep looking for.
- **Which identity's log comes first** (`contact.md#accepting`: both sides
  reconcile each other's logs, each fetching the other's itself). The
  invitee fetches the inviter's log before `hello`, so that whatever comes
  of the exchange, a silent refusal (D139) included, each side has the
  other's; the inviter fetches the invitee's before creating the space.
- **Spec gap: the conversation is not its creator's alone.** `profiles.md`
  makes messages, reactions and read markers author-owned, but not the
  conversation node, so a contact can delete it, which hides every
  message until it is restored. Moved, it is the conversation still.
- **Groups are made with an owner and writers only.** Nothing makes anyone
  an admin or a reader. A group is offered only
  to the creator's or an admin's contacts, since the offer goes in a
  relationship space. `groups` counts the people this person refuses in
  each group they joined (`refused`), naming none; nothing tells them when
  one is added (that needs a note, per space, of whom they were told of),
  and an offer does not count them (`contact.md#who-a-person-knows`). And
  members who are nobody's contact here are shown by the name the group
  gives them. Whether a name matches someone else's (D141: NFC, default
  case folded, and trimmed here, against contacts, their public names, past
  self-given names, group members and the names introductions carry, each
  introducer's own, each passed on and each a request's asker's, D143),
  each name's source, and the
  self-given names seen before (the account's `seen as` nodes, D164) are
  worked out (`core/names.rs`). The interface carries the warning as
  `same_name`, each match with its identity's start, the name, its source
  and, of a group's, an introducer's or an asker's, which: in the replies
  of `accept`, `contact`, `introduction-accept`, `group-create` and
  `group-add` (the names the group gives those added), in the `new
  contact` and `reached` events, on each row of `contacts` (the name
  shown), `group-members` (the name shown and the group's), and
  `introductions` (the introducer's name and the one passed on, and a
  request's `asked_for`). A list works out every remembered name once
  (`Core::name_index`), not once a row. A contact renamed by renaming
  their folder (`People/<name>`) has no reply to carry it: the service
  logs each match and tells the `renamed` event (4), with the name and
  `same_name`. A name they gave themselves before that is also their
  name now is given once, as theirs now. `group-add` answers with a reply of
  its own now, not `done`: its one field is optional, so an older client
  reads it as before. Renaming a member within a group (`group-member`
  `shown`) does not warn. `names` gives every name of one person, each
  with its source (`Core::names_of`): this person's petname and public
  name, the name they give themselves and those seen before (with when
  first seen and how), each introducer's claim, each name passed on and
  each asker's, with whose it is, the groups they are seen in with each
  group's name for them, and how they met. It finds a contact, or with
  `group` a member of that group; someone known here only by an
  introduction is not found, since an *introduction* gives no identity to
  ask by. A group member who is a contact is given with the public name
  this person saved (`public_name`), which `clients.md` leads with in a
  group. Groups are not in the one folder.
- **Everyone seen** (D148). `contacts`, `locked-out` and `refresh` are
  standard now, not marked as the node's own. `contacts` with `seen` (4)
  lists, after the contacts, everyone this device remembers having seen
  who is no contact (`Core::people_seen`): whoever gave themselves a name
  it saw, every member of the groups it holds, left or not,
  and everyone the introductions it holds name, introduced or asking;
  never this person, nor anyone a contact record names, refused or not.
  Each is marked `not_contact` (24) with where it saw them: `seen_in`
  (25), the groups held here they are in, each with the group's name for
  them, as `names` gives them; `introduced` (26), each introduction of
  them held here as a *met* (`introduced`, `by`, `group`), each
  introducer and group once, never a request; and `heard` (27), the names
  they gave themselves that it saw, as `past_names`. Such a row is shown by the first group's name for them, else the
  last name they gave themselves that this device saw (also
  `suggested`), else a name passed on or claimed for them, else
  "Someone", never as `own`; it is not `trusted`, takes introductions
  (no contact record of theirs says otherwise), and has no category, picture,
  `met` or public name. They come by name (matched as names are), then
  identity, so pages keep one order. Members of spaces other than groups
  (an application's, a shared folder's) are not counted, as `names` and
  the same-name warning do not count them. `names` finds a contact,
  refused or not, or a member of a named group, or anyone else listed
  here, by the start of their identity (typed in hex or as bytes) or by
  their identity whole as bytes, never by a name; of someone only seen
  it gives `name` as the row does and `self_given` as the last name seen.
  An id a contact also starts with, which did not find that contact,
  finds no one seen. The application
  interface lists no people: `members` gives a space's members only to a
  program approved for that space, named as handles, and `share` asks the
  person, whose window answers with `people` from `contacts`; the service
  draws no picker of its own, and `share` takes only contacts, since an
  offer goes in the relationship space. `cardinal contacts --seen` prints
  them.
- **A profile's members.** The rules judge every space alike, whatever its
  profile: a space offered as a group is taken as it is. One whose genesis
  names no owner is a group nobody can add to and that all its first
  members end together. Only a relationship is checked, by whoever is
  invited into it (`contact.md#accepting`, step 4;
  `Core::accept_relationship`): the genesis is valid by the inviter's log
  and written by the inviter, its profile is the relationship's, its
  `add_member` ops are exactly two, one for each of the
  two as a writer, and the space is not held already. Other ops in the
  genesis are not looked at: the conversation is one, and nothing says
  there may be no others. `public` in `groups`, on each group, each
  offer and each `reach`, and an approval's `family`, are no longer used
  (D102, D105) and no longer sent, as `interface.md` says of what is no
  longer used. A window made for api 3 that reads one as always sent
  (`released-always.txt`) refuses `groups` or `approvals`: it is updated
  with its service.
- **Leaving a group** (`spaces.md#members-and-roles`). `group-leave` writes
  `leave`, and in the same entry sets this person's reach node to an empty
  list (`relationship::leave_ops`). From then on the device finds no such
  group and writes nothing in it, and if it is a host it ends the tokens
  its person gave out there. The others show that the member left (`left`
  in `group-members`), send them nothing more of the group, leave them out
  of its calls, and whoever writes next starts a new epoch in that entry,
  not wrapped for them. A reader cannot start one, and waits for a writer.
  - **What the device keeps.** The member's software "keeps or deletes
    what it holds of it as its person chooses". Here it keeps it, and
    nothing asks: it must go on holding the space to learn that it was
    added again, and what it holds stays named, so `cardinal free-space
    --unnamed` leaves it alone.
  - **Added again** (`spaces.md#holding-a-space`, `Judge::accepted`).
    Someone added again is offered the group again, and is in it once
    they write something valid that descends from that addition, once
    more after each time they leave. What another of their devices wrote
    meanwhile, without the addition in its past, accepts nothing.
  - Leaving forgets the answer about hosts: the account's node for the
    group goes, "no hosts here" and "not this host here" with it (D75),
    and an offer always asks where there is a host to name and someone
    who is not a contact. A `leave` whose entry does not empty the reach node is a
    `leave` all the same.
  - **A yes stands after a rejoin** (D280, round 1217b). `group-rejoin`
    reads the person's answer from the group itself: the last list their
    own valid entries set in their reach node, in log order, but for the
    empty one each leave writes. Where it named hosts, the hosts are named
    again at once (`share_reach`, as a yes by hand: a host not reached now
    is kept as a yes that waits), and `shared` (or `waiting`) answers so.
    An empty list, or none, stays a no. A yes kept on a device while no
    host could be reached, and never written, is not seen and counts as
    no answer.
  - `group-rejoin` warns as `group-create` does (D283): its `same_name`
    is whoever else this device remembers by the name the group gives
    the person coming back, the only name a rejoin gives.
  - A token ended on leaving never comes back. Joining again sets the
    reach node again, with new tokens.
  - Someone who left still asks the others for the group when they meet,
    and is given nothing.
- **Contacts are not told apart from members by more than this device's account
  space.** A device opens a session with a contact's devices only for what they
  share (`spaces.md#holding-a-space`), and notices for a set go only to contacts
  who are entitled to it.
- **Through hosts only works in a relationship space, with hosts that are a
  person's own.** Each person's reach node gives the other a token, and they
  leave entries in each other's mailboxes. An entry too long for an envelope
  goes as a `heads` message, and is fetched from the writer's host. Someone with
  no host of their own cannot be told anything, so every five minutes they fetch
  from the other's host, and what they write that is too long for an envelope
  waits for a connection.
- **Silence is only as good as the carrier.** Over UDP an untrusted device hears
  nothing, as the spec asks. A device also listening on TCP accepts the
  connection before it can stay silent, so TCP shows that something is there,
  though not how anyone is regarded.
- **No introductions keeps someone out of introductions, and nothing more.**
  Contacts do not help each other meet as hosts yet, and no application
  passes things along over several hops, so there is nothing else for it to
  stop. An introduction asked for outside a group waits for the introducer
  to make one by hand; only a group's are made unasked. An introduction's
  invitation names the introduced person's host if they have one, and the
  device that said yes if not, which someone elsewhere cannot reach.
- **Which space is the account** (`profiles.md#account`, `Core::account`).
  The space with the account profile whose genesis this identity wrote,
  that counts, and that names it as owner and nobody else; the files space
  is found the same way where the account does not name one yet.
- **The journal** (D235–D238, `profiles.md#journal`, `core/journal.rs`).
  Made with the account by the device that creates it (`setup`), listed
  with a space node named `Journal` (no placement) and named by a journal
  node (account kind 21). A device takes as the journal only a space a
  journal node names, held and open here, whose genesis has profile 6,
  was written by the identity and names it alone as owner. Two named at
  once are both read; the next write to the journal (people seen, a read
  position) first copies into the one the lowest journal node names what
  it lacks of the others (a person's earlier first seen and later last
  seen set on its lowest node, each name, group and read position it
  lacks as a node of its own), then deletes the others' journal and space
  nodes in the account, and forgets them here. Another device forgets a
  journal of the person's once every space node the account has for it is
  deleted. *Starting it again* (`Core::replace_journal`) is asked for by
  `journal-replace` (229, D249; `cardinal2 journal-replace`), and done
  by the service on its own (`journal::tend`, the software's choice) when
  the journal's log holds more than `journal_replace_factor` (4) times the
  entries a fresh copy of its state would write, and at least
  `journal_replace_min_entries` (1000), no sooner than
  `journal_replace_every_days` (30) after the journal it replaces was
  started (its genesis time), and only while `conditions` says the device
  is plugged in (a window's word, else Linux's power supplies). The three
  are settings in the config file, not the spec's. An account that names no journal at all
  (one made before this build) gets one at the service's first look after
  it starts with the account held; a device that gets its account later,
  by pairing, waits for the journal it names. What such an account holds
  of the retired kinds 12, 19, 20 and field 6 is kept in its state and
  read as nothing; the person's devices see those people again as they
  meet them. After a recovery by guardians (D246) a new journal is
  started at once, host or no host, named in the journal node in place of
  the old, whose space node stays (`journal_after_recovery`); the old ones
  are kept in the local recovery file. When one is held and open here
  again (a host gave it back) and nothing of it awaits the person's
  review (all of it was written by removed keys, so it counts only once
  reviewed, D212), what the new one lacks of it is copied in, its space
  nodes are deleted, and it is dropped (`absorb_old_journal`). Until then
  (D258) its people seen, seen as and seen in are read with every entry
  of the person's counted (`Core::old_seen`, worked out again only when
  the journals change), added to what the journal holds, and marked where
  the journal lacks them: `contacts` gives someone only seen `old_devices`
  (*contact* 32) where the journal holds nothing of them, and a *past
  name* `old_devices` (5) for a name only the old journal holds. Its
  read positions are not read. `review` lists it as one line, "Your
  journal", with no entries shown; `review-keep` takes it in at once. Until it
  comes, `review` lists it unheld as "Your journal". A recovered device
  never asks a contact for any journal. `status` gives a
  journal's kind as `journal`; `review` names it "Your journal".
  **Settings** (journal kind 5, D301, node round 1217h) are read as the
  account's: `introductions: dismissed`, `take on: declined` (D311),
  `recovery steps` and the node's
  own note `guardians: applied`, each read from every journal read, and
  nothing of them from the account (what an earlier build wrote there is
  left as it is, and read as nothing). Every copy above carries them (two
  journals made one, starting it again, the old journal taken in): a
  name the journal written to lacks, with the value read where it comes
  from (the latest written; for `recovery steps` the latest `begun`), and
  `recovery steps` also where the one copied was begun after every one
  the journal holds; a name it holds keeps its value there. So an old
  journal taken in after a recovery by guardians never brings its earlier
  recovery's steps over the new one's. **Reading:** the spec says only
  "read as the account's are" for two values of one name across two
  journals; this is that reading for a copy. A setting not of its shape
  counts as not written (D311): an `<id>` that is not the id's bytes in
  lower-case hex (16 for an introduction request's node, 32 for the
  entry of a take-on ask), a flag whose value is not true, `recovery
  steps` with no `begun` or a step set aside outside 5 to 7, or any
  field of another type (`journal::flagged`, `recovering::Steps::read`).
  A copy carries a malformed one as it is, still not read.
- **The people seen are in the journal** (D164, amended 2026-12-12, moved
  by D235, `profiles.md#people-seen`). Everyone listed above is kept as a
  `person seen` node (journal kind 1), with a `seen as` node (2) for each
  name they gave
  themselves in a hello or an invitation that a device of the person's saw,
  and a `seen in` node (3) for each group they are a member of that the
  person is in (a group only offered, or one they left, is not held: an
  offer writes nothing in the journal), with who added them (the author of
  the earliest valid `add_member` of them in the log). A device writes a
  node where the journal holds none of that identity, name or group, and
  last seen (field 3) when something they wrote or sent arrives: a hello,
  an invitation, or an entry of theirs, valid, in a group the person is
  in, which the device had not held since it started looking at that group
  (what a group holds when this device first looks at it after a start is
  not new). Last seen is written at most once in 24 hours from the latest
  the journal holds, first seen once. Two nodes for one identity are read
  together (earliest first seen, latest last seen, the names and groups
  under both, each name and each group once, at its earliest), and more
  goes under the lowest. A node not written as its table says, a `seen as`
  of a `how` other than 1 or 2 among them, is read as nothing. What is
  kept for a space is worked out again only when whom it shows changes or
  an entry arrives, and a device writes what is missing in as few entries
  as it fits in. Someone forgotten (their node deleted) who is still in a
  group the person is in is kept again the next time that group changes
  or the device starts. `contacts` with `seen`, `names`, `past_names`,
  `heard` and the same-name warning read these nodes; `seen_in` and
  `introduced` still give the groups and introductions held on this
  device, as `interface.md` says. A *past name*'s field 4 `space` is
  marked no longer used in the interface table (D164, round 1216e): a
  `seen as` holds none, so it was never given. The device's own file `names-seen`
  is read once, on the first start with a journal: each name in it is
  kept as a `seen as` node with its first seen and how, without its space,
  the person first and last seen at the earliest and latest of those, and
  the file removed. A name it took from the account's contact record (how
  3 there) is left: it was not one this device saw, and the record still
  holds it. The contact record's field 12 is no longer copied as a past
  name: the device that heard the name keeps it. A space
  a contact offers with the account or the relationship profile is still
  fetched and held, as any offered space is until it is opened and its
  profile is known. It is then never shown as an offer, cannot be joined,
  and nothing is written in it; nothing removes it from the disk.
- **Account kinds 8 and 9 are not in base 1** (D121,
  `profiles.md#not-in-base-1`): `storage label` and `token`.
  Nothing here writes them; a node of one, written elsewhere, is a node of
  a kind this software does not know, kept in the state and read as
  nothing (`account_kinds_outside_base_1_are_kept_and_read_as_nothing`).
  Spaces at a host are kept under their ids, not under labels.
- **Refuse is for contacts.** A `person seen` node has no refused field. Nothing
  warns when someone refused is added to a group with this person, except
  where their hosts are named there ([Hosts](#hosts-spechostsmd), "Whoever
  is added later, or refused while there"). A host revokes its tokens for someone
  refused as soon as the account space reaches it, wherever the refusal was
  made: those of the relationship and of every space the refused person is
  a member of (`hosts.md#delivery-tokens`). Where others not refused are
  members, the space gets a fresh token; the relationship gets new ones if
  the person is taken back.
- **A token being abused** (`hosts.md#delivery-tokens`, "it is being
  abused: at once") is not detected, and so not revoked: nothing here says
  what abuse is. What bounds a holder is the quota and the four sessions a
  token may hold.
- **A contact can fill a disk.** A device stores an entry before it judges it,
  so a contact, or a host someone fetches from, can send junk that is kept. A
  token holder cannot: a host takes no objects from one, and nor does a device
  from someone using an invitation. Identity logs are kept apart: an entry
  that can never count, a `recover` its new root did not sign or one signed
  by a key nothing in its past names, is refused before it is kept and
  never passed on (`identity.md#refused-on-arrival`, D149), and what waits
  for its parents is bounded. What else is stored before it is judged
  still costs more there: junk in a log travels to its owner and their
  contacts, and evaluating a log is quadratic in what it holds (a minute at
  2000 entries).
- **A log can name any link key.** `add_key` proves the signing key and not the
  link key, so a log can list a device it does not hold. It gains nothing: a
  handshake proves the static key and a device proof names the identity, so a
  session is matched to the identity that proved itself, and a key can have
  more than one claimant.
- **A removed device can pass as itself to a stranger.** Each side of an
  invitation checks the other's device against a log that device served, so
  one removed from its identity can show a copy from before.
- **A contact's memory limit is per session.** A session serves 32 of a
  contact's streams at once, each opening with at most 256 KiB, and a
  reconcile learns at most 65,536 ids before fetching them, so one holds a few
  MiB of a device's memory for each stream. Someone can add devices to their
  own identity, and each gets a session.
- **A host counts itself as having fetched nothing.** Taking envelopes in
  records the host as a fetcher that never acknowledges, so acknowledgements
  from the owner's other devices free nothing and retention does. Nothing asks
  a host for envelopes yet except itself, which lets go of them one by one.

### After a loss (D241–D247, D252)

- **Contacts to reach again** (D242, `hosts.md#restore`). After a
  recovery by guardians that removed the person's devices here (the local
  recovery file), `contacts` gives every contact `unreached` true, with no
  time limit, until a contact session (`PeerKind::Contact`) with one of
  their devices opens on this device, or an invitation's exchange with one
  of their devices ends with them reached, or the person refuses them.
  `added_by` is given with `unreached` only: the account's name for the
  device whose key wrote the contact node (a removed device's name too,
  from its deleted device node).
- **Reaching one again whose relationship never came back** (D242,
  D253, D269). The invitee of a contact's invitation, after a recovery by
  guardians here, whose record names a relationship this device does not
  hold, or holds with a genesis that does not count, goes on as a side
  with no record: it takes the genesis the other sends, and its record is
  repointed at it. The side that has the recovered person as a contact,
  whose record's relationship no longer counts only because their
  recovery by guardians (in effect in their log) removed the key that made
  its genesis, carries it (`Core::carried_after_their_recovery`): it
  sends, or answers with, that genesis, and writes its reach node there
  once the relationship counts, after the session's reconcile. The
  recovered side takes it though its genesis is set aside (`TakenBack`
  `carried`), keeps its genesis at once (`Core::keep_geneses`, as "the
  genesis first" keeps every space's the account lists), sets its reach
  node, and fetches it: it counts again for both, and both write in it at
  once. The person's old messages there wait in `review`, shown marked
  (`unconfirmed`, or `not_theirs` once left out) until then. There is no
  fresh relationship where none of the old messages is kept (D269
  withdraws it). A recovered inviter whose record names a relationship
  not held here, with a contact still to reach, goes on as with no record
  too: it sends a fresh genesis, and takes the old one the contact answers
  with. Each side reconciles a record's relationship that is held and
  does not count at an invitation session's start, so that a keep the
  other wrote already decides.
- **Reviews waiting** (D243). `status` `reviews_waiting` is
  `Core::to_review` counted: the spaces held here with work of a removed
  key awaiting the person's review, on whichever device asks. Spaces the
  account lists that are not held yet (`review`'s `held` false) are not
  counted. It changes only with entries arriving or written and keys
  removed, each of which bumps `watch`.
- **Asking to be introduced again** (D244, D256). `group-connect` (81)
  with `via` (4, the contact asked) and `who` (a contact of the asker's),
  no group, writes the request in the relationship with `via` (field 3
  the asker's petname for them, no field 6). Both `group` and `via` given
  is refused as malformed (error 2); neither, as a missing `group`. The introducer's devices never
  make it unasked (only a group's are); the introducer introduces by hand
  (`introduce`). The introduced person's `introductions` lists an
  introduction naming no group even of someone who is their contact
  already; their yes writes an invitation, which the asker's device uses
  once (tried again a minute later where it did not reach them), reaching
  them again in the same relationship. The typed *introduction* gives
  `contact` (9) true where the one introduced is a contact already
  (D257).
- **Whom the person guards** (D247). On `remove-device --lost` and at a
  recovery's finish the device notes, in a local file, the guardian
  personas in the account not burned; `guarding` (154) gives, while any
  of them is not burned, `lost_held` (whom, by what the person calls them)
  and `lost_held_words`. Only the device that removed the lost one, or the
  recovered device, tells: the log does not say a removal was of a lost
  device, so another device cannot know.
- **A succession that did not stand** (D334). `groups` gives each succession
  of the person's that did not stand, a lost device's or one a
  recovery undid among them, in `did_not_stand` and `did_not_stand_changes`,
  which now carry `device` (the device of the person's that made it, not
  this one) and `by`, beside `taken_out` and `roles`, and `waits`, true
  until the person's review answers it: "Your lost laptop removed cy from
  Garden club. That waits for you.", and then "That was undone." One kept
  leaves the list. Each also carries `lost` (D282): true where
  the entry that wrote the `succeed` is work of a removed key that was not
  kept (the space's unwitnessed entries), which is a device removed as
  lost or by a recovery; a retired device's work was kept first, and a
  device still in use made one that fell for another reason. The log
  does not say a removal was of a lost device; what was kept does. A
  change of the person's own log (a removal written here) runs the
  following again (`Daemon::identity_changed`), so a succession followed
  here before the loss was learned falls and is noted at once, without
  waiting for an entry to arrive (node round 1217c: it waited, and was
  never noted where nothing more came).
- **Pairing a device again** (D268, `contact.md#pairing`). `cardinal2
  pair` on a device whose status says it was removed asks "Pair it
  again?"; `pair --again` does it without asking, also on a device that
  has not heard of its removal (the person's devices no longer answer it,
  so it may never hear). Both ask `pair-again` (18, D273, args none, reply
  `done`): the service takes the name its device node had (in config),
  keeps its key's fingerprint in `removed-key`, writes a `pair-again`
  mark in its data directory, and stops; the
  process starts again in its own place with the same arguments (`exec`,
  Unix only; elsewhere at its next start). At the start, before anything
  reads them, a marked directory loses its identity log, `device.key` and
  `link.json`, then the mark: new device, link and space keys are made,
  and it is a device with no identity that shows a code as any. Every
  space it holds, the logs of others, its blobs and its other settings
  stay. Once the log adds it, the held spaces and logs are opened
  (`Core::install_identity`), judged by the new log, in which its old key
  is removed: its old work counts only where witnessed or kept in the
  review. It serves them as any device of the person's does. As the
  shower, it sends the kept fingerprint in field 6 of pairing step 5
  (D270); a field 6 of another length, or one from the typer, ends the
  attempt (`pairing.rs` `joined`). The admin device carries across the
  node of that key, if its log has removed the key and the account has a
  node for it (`pair.rs` `replaced_node`; of several, the one with the
  lowest node id, D311), whatever its name: a node for
  the new key with the old one's name and fields 4 to 6 (host, mailbox,
  endpoints) and the restore point setting, not field 3, whether it helps
  others, which only the device itself writes, when its conditions are
  next read (node round 1217j, review N5), then the old one's
  setting and every node of the old key deleted. Otherwise (a key still in
  effect, no node, as after a removal, which deletes it, or no field 6)
  the device is added as new, under a name none of the person's devices
  has, and nothing else is written. Meanwhile the device paired again
  writes no device node of its own while it keeps `removed-key`
  (`ensure_placement`): the admin device writes one in either case. Once
  a node of its new key is in the account, it forgets `removed-key`.
- **A new device reached at once** (D312, node round 1218c). On the LAN
  the admin device, once it has added a device, waits for the pairing
  session to close and then dials the new device itself, at the address
  pairing reached it at, whatever its conditions (`pair.rs`
  `reach_once_closed`: five tries a second apart, until either side has a
  session). Over Bluetooth `dial_again` already did. **Reading:** "as soon
  as the pairing session closes" is read as the link session of step 6,
  which closes once the new device has the log.
- **A code on show can be stopped** (D315, node round 1219c).
  `pair-stop` (19) and `cardinal2 pair --stop`. The service keeps the
  code on show by a number given to each showing (`pair.rs` `OnShow`):
  ending it aborts its task, which closes its socket and drops its LAN
  advertisement, and clears the Bluetooth tag. A showing's task, at its
  end, writes pairing's state, adds the pairing secret or follows on
  Bluetooth only while it is still the code on show and pairing still
  says `showing` (`shower_ended`), so one ended or replaced touches
  nothing of a later one. `pair-show` ends the code on show first, and,
  as it registers its own, any begun beside it. After a pairing `failed`,
  `pair-stop` clears it: `pair-status` says `idle` and `status` gives no
  `pairing` (D317, node round 1219h; before, the failure stood), and
  `cardinal2 pair --stop` says it was cleared. A pairing `joined` is left
  as it is. **Readings:** a restore
  from a host (`restore-from-host`) ends a code on show as it says
  `joining`, since the device is then being added. The command line
  waiting on a code ends where pairing goes `idle` (it did already) or
  shows another code.
- **A recovery invitation's refusal** (node round 1220a, gtk2-18): where
  an invitation between a recovery helper and a guardian has no address
  to name, the refusal leaves out "give the address this device is
  reached at": a guardian's is the persona's service's, at a port of its
  own, which the person cannot know (`addresses::NONE_TO_OFFER_RECOVERY`).
- **The addresses a device offers** (D316, node rounds 1219f and 1219h;
  `addresses.rs`). Every interface's IPv4 address is judged loopback,
  link-local, a mobile carrier's, a VPN's or a local network's: by the
  platform's word where it gives one (Windows' interface type; the app's,
  below), else carrier by name (`rmnet`, `ccmni`, `seth_`, `v4-`,
  `clat`, `wwan`, `wwp`, `pdp`), VPN by the point-to-point flag or name
  (`wg`, `tun`, `tap`, `utun`, `ppp`, `tailscale`, `zt`, `ipsec`),
  carrier by range (100.64/10, 192.0.0.0/29) on any other, and a local
  network otherwise. A code's `addrs`, an invitation with no host,
  `cardinal2 host`'s suggestion and a guardian's persona `at` give local
  networks' addresses, then VPNs'; of two local networks, first one whose
  subnet holds a device in a direct session, then the default route's,
  then the system's order. **Readings:** IPv4 only, since the service
  listens on 0.0.0.0 unless told otherwise. A host an invitation names
  is named at its grant's first address that is not loopback, link-local
  or a carrier's by range, IPv4 first. Interface flags of 0 are taken as
  not read (bionic), not as down. **The app's word** (node round 1219h):
  where `CARDINAL2_INTERFACE_KINDS` names a file, the embedding app says
  in it which interfaces are a mobile carrier's (`cellular NAME`) or a
  VPN's (`vpn NAME`), one line each, and writes it again as its networks
  change (on Android, from `ConnectivityManager`: the emulator's carrier
  interface is `eth0`). It is read each time addresses are judged and
  taken over the names and flags, never over loopback or link-local; a
  file malformed is refused whole, said in the log, and the rules judge.
  This is no request of the interface (`api` stays 5): it is the
  platform's word to the service, as the Bluetooth bridge is. Not
  changed: the rendezvous' own addresses, the LAN sweep and
  `is_local_ip` still use the default route's source alone.
- **Meeting Cardinal 0.1** (node round 1218c, the author's words of
  2026-12-18; pairing by D313, node round 1218d). A pairing code shown by
  a device of 0.1 and typed here, and an invitation made by one and taken
  up here, are refused with "That is from Cardinal 0.1. Both devices need
  Cardinal Contact." (`pair::BEFORE_FRESH_START`). **Pairing is D313's**:
  each start says the labels it speaks, field 2 = 2; a shower that
  answers without it is 0.1, and the typer ends the attempt at once,
  before any share, so no attempt is spent (a mistyped code is three
  attempts again); a start without it is answered with nothing and
  counted as nothing. 0.1.31 reads a start with field 2 as any other and
  answers it without one (its record reader passes over fields it does
  not know), so a 0.1 code typed here is told at once. **Reading, not in
  the spec:** a field 2 other than 2 — a start is answered with nothing,
  as one without; an answer with one ends the attempt with "the device
  showing the code speaks something this app doesn't"
  (`ContactError::OtherLabels`), counted as nothing. **The invitation**
  (reading, not in the spec): each line is silent to the other's
  handshake, so an invitation that goes unanswered is tried once, over
  UDP, with an initiation under 0.1's handshake labels from a key made
  for it alone; a response whose mac1 holds under `cardinal 1 mac1` is
  0.1 (`cardinal_link::line1`, 3 seconds at most, after the dial has
  failed). Nothing is admitted either way. Where 0.1 is the one that
  types or takes up, this line stays silent (`link.md#silence`), and the
  0.1 device says what it says.
- **Whether a move is possible** (D290, node round 1217e). *contact* 33
  and *group* 29 `move_to`: the first suite this software implements
  (`suites::space_suites`) whose list of replaced suites names the
  space's suite, and for which every current member (not left) has a log
  held here whose devices and admin devices in effect each list a space
  key of it (`Core::move_to`). A member whose log is not held, or with
  no key in effect, means none. Of a group, only where this person is its
  owner. Left out where there is none.
- **Conditions either alone, lapsing with the window** (D291, D300, node
  round 1217e, 1217g). `conditions` takes `plugged_in` or `metered` alone; each
  field is kept with the connection it was said on, and one left out
  keeps what was said of it, on that connection or another, or else the
  service's own reading (power as read, a network taken as not metered):
  a window saying `metered` alone leaves a `plugged_in` another connection
  said (gtk2-9, node 1). Each control connection is numbered (a
  task-local while its requests are answered), and what was said on it
  lapses as it closes (`Conditions::lapse`), field by field, back to the
  service's own reading; a field another connection said since is that
  connection's. What the service tells itself (a host, tests' switches)
  does not lapse. The test
  helper says `conditions` on a connection kept open per service, as an
  open window would. *space usage* 9 `kind`, as `status`' *space*.
- **A removed device is answered with its removal** (D287,
  `link.md#identity-binding`, node round 1217e). The link lets a device
  finish the handshake and make its claim where its X25519 static is the
  link key of a key that a log this device holds once listed and has
  since removed, this person's own or a contact's who may reach this
  device (`PeerDirectory::removed_link_key`, `removed_device`;
  `directory::removed_in`). Such a claim is accepted as the removed
  device's, the session marked `peer_removed`, and the service does
  nothing else with it (`Daemon::on_session`): no stream it opens is
  served. It sends, on one sync stream, an `objects` message under the
  claimed identity's label carrying the log as far as its removal (D296,
  node round 1217f): the entries that removed the key (the `removal`
  relation: a `remove_key` in effect, or an applied `recover` that keeps
  it not) and their causal past, in log order; then, of the guardians'
  logs held (attached under the label, this person's own, a contact's),
  only the confirmations of a decision in that past, each with its causal
  past in its own log (`IdentityLog::removal_past`). Nothing written
  after the removal or concurrent with it, no guardian's endorsement
  alone, no whole guardian's log. It then asks for the removal entry
  until held, for at most 10 s, and closes the session ("removed"). Only
  a device that dials is answered so: nothing dials a removed key. Its
  person then sees `removed` in `status` and is offered to pair again
  (D268); the work it did not see witnessed is set aside on it as on the
  others. **Reading:** "the log entry that removed it" is sent with what
  it rests on, the whole log, which is signed and no secret; the spec's
  "only claim frames until both claims are checked" is read as kept, the
  removed device's claim being checked, as removed.
- **Guardians alert the person's devices** (D292,
  `identity.md#how-guardians-act`, node round 1217f). A guardian's device
  that holds a recovery of someone it guards with a threshold of
  endorsements and not in effect, or a `set_recovery` changing their
  policy not in effect, sends their devices the entries that show it:
  each decision and its causal past in the person's log, with every
  endorsement and confirmation of it held (attached, or this person's
  persona logs), each with its causal past
  (`IdentityLog::decision_evidence`), as an `objects` message under the
  person's label. Sent to each of the person's devices in touch when the
  person's log changes here, when this person endorses or confirms, and
  whenever a device of the person's is reached
  (`guardians::alert_soon`); once for each new set of decisions, where
  none is in touch, the person's devices are dialled
  (`Daemon::turned_to`). Where none of the person's devices is in touch
  then (D298, node round 1217g), the same entries go as carried entry
  nodes (kind 17, field 1 the person's id) in the relationship this
  person shares with them, each entry once (`guardians::carry_alert`,
  through `carry`), which reach the person's devices through their hosts
  and mailbox as any entry there: an identity entry never fits an
  envelope, so the person's devices fetch it from the guardian's host
  (`hosts.md#envelopes`); a guardian with no host reaches no one this
  way, a gap D300 accepts: a person kept to hosts only hears of it when
  their devices and the guardian's meet. The person's devices take each
  carried entry of their own log,
  by the contact the relationship is with, as an entry of that log
  delivered over a session (`guardians::take_alert`, on any arrival in a
  relationship). Only the guardian's own identity carries: a persona has
  no relationship with the person. On the person's devices `guardians`
  gives each recovery's `pending` (*recovery* 12): a threshold endorsed
  it and it is not in effect.
- **A group handed on to a member who agrees** (D293, node round 1217f;
  who is in it and the no, D311). `group-hand-on` (92) sets field 4
  ("asked to take on", bool) of the member's member node, creating one
  that names them where there is none; with `3 ask` false it clears it:
  withdrawn (D298). Field 4 counts only as the group's owner set it
  (`group::Member::asked_to_take_on`). The member's `groups` gives `32
  take_on`, the owner's name, until answered; the owner's gives `33
  asked_take_on` and `34 asked_take_on_ids`, whom it asked who have not
  taken it on (D298, interface.md). `group-take-on` (93) yes makes the
  group the member will own (`Core::make_handed`), every member who has
  not left at their role (frozen ones too), the old owner as an admin,
  as D311 has it; everyone, the old owner included, is offered it as any
  space handed on. Its sealed genesis is kept in the
  old group's set and reconciled with peers (a notice alone did not bring
  a sealed genesis of another space). No is the journal setting `take
  on: declined <id>` = true, the ask's entry id in hex (D311), read on
  every device of the person (`Core::take_on_asked`; a setting not of
  that shape counts as not written), and the owner is not told. The
  owner's device, following, hands the group on to a group a member it
  asked made from it, on its own (`Core::hand_on_asked`, then
  `Core::hand_on`'s checks), and then holds the successor offered, as
  every member's device does (D311; before node round 1218c it joined it
  as its person's own doing): the old owner joins it as an admin, or
  declines it. Refused: not the owner; not a member who has
  not left; the owner themself; a member known frozen; take-on with no
  ask standing. The ask is in the group's state, so every member's device
  holds it.
- **A fresh start** (D294, node round 1217f). `group-start-fresh` (94):
  the owner succeeds the group with every member who has not left, at
  their role, as D311 has it: members known frozen stay, for the owner to
  remove, and whoever had left is not in it,
  `start` field 9 set, the initial state the state at the cut without
  every node deleted there and everything beneath one
  (`State::without_deleted`: the canonical form counted again over what
  is left, read back). Followers compute the state at the cut so for a
  fresh start, and a successor whose initial state is otherwise fails
  check 3. Reconciled first as any succession (D175).
- **Additions after the cut, carried work** (D295, node round 1217f).
  *group* 30 `not_added`, 31 `not_added_ids` (starts): in the group a
  successor succeeds, held here, each `add_member` in a valid entry by
  this person the cut did not carry, of someone the successor does not
  name, counted when following (`Core::count_not_added`). `remove-device`
  6 `carried`: in each group held that succeeds another held here, the
  carried nodes, not deleted, whose creating entry in the old group was
  signed by the removed key: messages by node id, the rest counted
  (`Core::carried_from`).
- **Four things a window needs** (D305, node round 1217i).
  `remove-device` 4 `preview` answers `name`, `keys_added`,
  `members_added` and `carried` as the removal would, and writes nothing:
  refused as the removal is (this device; the log's own check,
  `IdentityLog::check_removal_by`), but it neither syncs first nor keeps
  the device's work, which a removal of a device not lost does before it
  counts. It needs no words (D310, node round 1218a): where the removal
  would ask for them (an admin, or from a device that is no admin) it is
  checked as a root in effect would sign it, and refused as words naming
  one would be (`recovery::root_in_effect`, contested); words given are
  checked as the removal checks them. **Reading:** `dropped`, which a field always sent, is 0 in a
  preview: what no longer counts is known only once the key is removed.
  `group-not-added-seen` (231, typed only, as `group-refused-seen` is)
  keeps whom `not_added` named then in the space's notes on this device
  (`not_added_seen`, in hex), and `not_added` leaves them out; one added
  again drops off as before, and one left out later is still given.
  *guardian change* 19 `device`, in `guardians`: the name the account
  gives the device whose key signed the change in the person's log, as
  *group change* `device` names one (a removed device by its deleted
  node), absent on the device that wrote it and where a root signed it.
  **Reading:** not in `guarding`, whose row names the fields a guardian
  is given, and whose device holds none of the person's device names.
  *group change* 10 `fresh` is true wherever a *group change* is made
  from a successor held here that is a fresh start (`moved`,
  `to_confirm`, `did_not_stand_changes`), absent otherwise; a *kept
  change* has no such field. The command line: `remove-device
  --preview`, the carried work on a removal and a preview, and the
  device that asked for a change of guardians.
- **A successor's lists in byte order** (D307, node round 1217j). A
  `start` whose cut, field 8's items (by identity id) or an item's entry
  ids are not strictly ascending by their bytes (one twice among them)
  reads as no `start`, and a genesis carrying it is refused when the
  space is opened, "genesis without start" (`entry.rs` `ascending`). The
  node writes them so: the cut from the sorted heads, `judged_with`
  sorted by identity and by head.
- **A Basic's nodes** (D297, node round 1217f). `basic-nodes` (52),
  `basic-set` (53), `basic-delete` (54), typed only (no way by name). The
  space is a group by name, a contact by name (their relationship), or a
  space held by id; only a relationship or a group, and for set and delete
  only as a writer who has not left. A kind not 32 bytes is "a kind the
  base defines". `basic-nodes` gives nodes of the kind not deleted, by
  node id, each value of each field but 15 as its encoding (a field in
  conflict gives each value, each a *basic field* with the same key), in
  pages by `3 after` and `4 limit`, answering `3 more` and `4 next`, as
  `contacts` is paged (D311). `basic-set` without `node` creates one
  under `parent` (or the root), name empty, field 15 = 1 and the fields
  given; with `node`, sets each field given on a node of that kind this
  person made (no `parent`). Field keys 1 to 2^60-1 but 15; each value
  must decode. `basic-delete` deletes a node of a kind named by hash
  this person made. `parent` names an existing node. With `6 text` (and
  `7 reply_to`, a message in that space; D298, D300, node round 1217g) a new
  node goes under a message this person writes now with that text, the
  message first in the same entry and the node made under it by index
  (`create_under`); the reply gives `3 message`. Refused with `node` or
  `parent`, an empty text, a `reply_to` that names no message there, or
  `reply_to` without `text`; where the two would not fit one entry,
  refused after the write (never seen: a Basic's node is small).
- **The recovery steps the service holds** (clients.md, "Recovery, step
  by step", node round 1217e; D296, D300, and interface.md's rows, D299).
  `recover` gives
  `words` after a recovery here until `recover-words-written` (D199), and,
  once enough guardians endorsed, `22 confirm_from_ms` and `23 now_ms`:
  the policy's delay (doubled after an objection) after this device first
  saw it, by its clock, noted in `recovering.json` (each guardian's own
  wait runs from when they saw it). *pair again* `3 back`: a key whose
  device node D270 carried to a new key, the old node deleted, is listed
  back by the name the deleted node had. `179 recover-steps`: `1 step`
  of 5 to 7 with `2 set_aside` (default true), or `3 device` (a key or
  its start, any key the person's log ever named for a device) with
  `4 had` (default false); reply `2 set_aside`, `3 no_longer_had`,
  `4 still_had`. They are held in the journal (D301, node round 1217h;
  before, in the account), a setting node (journal kind 5) named
  `recovery steps`, its value a record `{1 begun (writer's clock, ms), 2
  by the sheet, 3 the device that came back, 4 set aside [uint], 5 no
  longer had [key], 6 still had [key]}`, written by the device that
  recovered once the journal is here, deleting any before: after a
  guardians' finish, in the new journal started at once; after
  `restore-from-host`, once the journal arrives. The latest `begun`
  counts; `recover-steps` sets the value on that node. `recover`
  gives `24 set_aside`, `25 no_longer_had`, `26 still_had` (key starts)
  and `27 restored` (the way back was the sheet) on every device of the
  person's. `recover-steps` without such a node first writes it where a
  recovery here has not yet (D300, node round 1217g: a slow account after
  `restore-from-host` refused the person's first word), then applies the
  word; with no recovery here, or the journal not here, it is refused
  ("there is no recovery to carry on"); a step other than 5 to 7, or a
  device that names none or more than one, likewise.
- **Adding to a space with history** (D241). Every space has a history,
  from its genesis on, so a window says it wherever it adds someone; the
  command line says it before a `share` question's answer and with
  `group add`.

### A group's settings (D101, `profiles.md#group`, `state.md#operations`)

- **What does not count is still an op of its entry** when the entry is
  accepted for state or not: one that names a node that does not exist, a
  field key too large, or an author-owned node of somebody else's makes the
  whole entry one that is not accepted, whether or not it would count
  (but for what the owner takes down, below).
- **A `create` whose fields do not count** makes a node that is not
  author-owned either, as it has no field 15; and its field 3 (kind 1) does
  not count with the rest, though any `set` of it does.
- **The fields a successor's genesis sets again** are those of every member
  node it carries, the deleted ones too, which an admin there can restore.
- **Of two member nodes for one person**, the one read is the one with the
  smaller id, as before. Nothing in the specification says which; a `move`
  must not change it.

### What a group's owner takes down (D335, `state.md#what-the-owner-takes-down`)

- **Where it is.** The state decides it for every space with an owner
  (`State::takes_down`): the owner's `delete` or `restore` of an
  author-owned node somebody else created. Such an op touches nothing,
  takes part in no other delete or restore, and sets `Node::taken_down`
  alone, by the last of them in log order. A `delete` of one written
  beside puts its entry out of the state, as any op on somebody else's
  node does: beside is for a delete that yields, and this one does not.
- **What asks for it.** Only the interface's `delete-message`, of a message
  in a group (`groups::delete_message`), with `back` (4) to put it back.
  Removing a file from a folder, and an application's delete, are refused
  for a node of somebody else's as before.
- **What shows it.** *message* `taken_down` (17), the message with none of its
  text, attachments, reactions, what it answers or whether it was edited.
  A message taken down that its writer deleted too is still shown as taken
  down (**reading**: "shows where it stood that the owner took it down").
  It is not unread, not the message a group is listed by, and answering,
  reacting to, changing or saving from it is refused with "the group's
  owner removed that message". An application is given such a node as
  deleted, with no fields.
- **Its pictures and files** (**reading**). The files a message carries are
  in the message, and go with it. The copies its writer's software put in
  the group's folder are ordinary files, nobody's own, so the owner's
  `delete-message` deletes them in the same entry, and `back` restores
  those the owner deleted (`relationship::folder_copies`: the files made in
  the message's entry with the content of one of its attachments, or in a
  successor, where that entry is not held, by the same person at the same
  moment). That deletion is an ordinary one: it yields to work beside
  it, and any writer may restore the copy. The specification says nothing
  of these copies.
- **A message of a lost device, not kept yet.** A set-aside message is in no
  state, so the owner's op on it is not accepted, and cannot take it down;
  the owner can once it is kept. One taken down before it was set aside is
  given emptied among the set-aside ones (`set_aside_messages`), so that
  its writer does not bring it back by removing their device.
- **Whose node it is in a successor** is field 15 as carried. A writer who
  cleared it before a succession has a node that is nobody's own there,
  carried as taken down, which the owner's `restore` no longer puts back;
  and a member who becomes the owner of a group in which their own message
  was taken down cannot put it back, since only what somebody else created
  is. Both stay down, which is the safe side; the specification does not
  say.
- **Posted again** (`succession::send_again`): what an owner took down
  after the cut is taken down again in a successor the same person owns,
  and left out of the entry where somebody else owns it, since the entry
  would not be accepted there.

### Calls with several people (D92 to D94, `profiles.md#a-group-made-for-a-call`)

Readings chosen where the specification is silent, and what is not built:

- **`last_call` and *call ended* `at`** are milliseconds since 1970 by this
  device's clock, as a message's `time` is. `last_call` is kept in the
  space's notes on this device, so it is there for every group this device
  holds (open or only offered); a ring that came before the group was held
  never rang, so nothing is lost.
- **A kept ring** (one for a group not offered yet, or not open) is kept
  only for a space this person has not joined or declined and does not
  hold as anything but a group. A ring from a member who did not offer the
  group is kept too, since the device cannot tell yet that it will never
  ring, and lapses.
- **"Fetched from that contact's devices"** is not checked: this device
  fetches an offered group, and the identity logs of those it names, from
  whoever offered it and from nobody else, but does not record where the
  copy it holds came from.
- **The identity logs that go with an offer** ("everyone the space's
  entries name", `spaces.md#holding-a-space`) are read from the entries
  held, judged or not: their authors, whom an `add_member` adds, and whom
  a successor's genesis says it was judged with (`start` field 8), but not
  `agent_of`, which is display only. They go between two contacts only for
  a group one of them offered the other, held, and on the side offered
  not joined or declined; any other space gives nothing.
- **"A device on a call between two"**, for a group's ring that comes
  before that call has ended, is one whose call held is between this
  person and the caller, whatever it stands at: calling, ringing or live.
  The kept ring rings only if what let it ring still holds when that call
  ends.
- **`ring` names** are resolved as `group-members` names them (a contact's
  petname, the group's name for a member, or an id). A recovery's
  relationship is not "a contact" for this purpose: ringing it is refused.
- **`3:` on a `ring` between two people** is not defined, and is not
  looked at there.
- **`call` `caller`**, while the device rings, is set by the first `ring`
  for the call that came from the caller's own device, even after the
  device already rang for a ring passed on.
- **`group-set` `for_call` true** is refused before anything else in the
  request is looked at, so a name given with it is not written either.
  `for_call` false on a call group writes `set` field 3 false; on any other
  group it writes nothing. Only an owner or admin may send it, as the rest
  of `group-set`.
- **Not built**: anything in `later.md` "Calls with several people" (a move
  nobody hears, a move over the live call, ringing a member who is not a
  contact, who may send what, the note for the one in the middle); leaving
  a call group by itself, which the specification leaves to software and
  this service does not do. A call under way when its group is succeeded
  is noted for the successor when it ends, which is all
  `profiles.md#a-group-made-for-a-call` asks.

## A person's card (`basics/card.md`, D371)

`cardinal_space::card` and `cardinal_space::picture` are the form, and
`cards.rs` the rest. The kind is the draft's name until the Basic is
published. **Readings and choices:**

- The person's own card in the account carries the name as well as the self
  node does. Where the two differ, a device from before cards changed the
  name: the self node's counts, as chosen when it was written.
- Whether a contact has yet to get the card is looked at whenever something
  changes and each minute, one contact at a time, 5 to 25 seconds apart,
  also before the first. What of it another device chose is left to that one
  for ten minutes, by the time of its entry.
- "A name the person never went by" is looked for among the names the self
  node has had, as far back as the account's log goes, and the names of the
  person's devices. Whoever used an invitation that gives another, as `invite
  --name` makes one, gets no card, however else the two have met since.
- A relationship that moved shows the card of the space it moved from until
  one is in the new one.
- A contact's name goes to field 12 of their contact and to the journal as a
  name they gave themselves, `heard` `card`. Of a contact with more than one
  record all are set.
- Pictures are kept as files in `pictures/cards/` of the service's own
  folder, by the blob's id, and removed when no card names them, a minute
  after they were made at the soonest. One that cannot be fetched is asked
  for again at growing intervals, and at once when its owner is next in
  touch. One that is none a card holds is not asked for again until the
  service starts anew.
- What a person puts on their card is refused, with nothing written, for the
  reasons `picture.rs` gives: among them colours stored for print and
  arithmetic coding, which few programs draw.
- Of the services this one runs for the person's personas and for a recovery
  somebody else asked help with, none gives a card or takes one.
- An application is given no picture, a contact's or anyone's: `members`
  gives names alone.

## Calls (`spec/calls.md`)

Calls 1 (D129) is built in `cardinald/src/calls.rs` and `mesh.rs`. The
readings that concern calls with several people are under [Calls with
several people](#calls-with-several-people-d92-to-d94-profilesmda-group-made-for-a-call),
and the limit on rings from one contact under the daemon's
(`calls.md#timers-and-limits` lists it as the reference value). Besides:

- **None taken** (`calls.md#formats`). The service rings for any `ring`,
  whatever formats it offers: which formats a device takes is its client's
  to say, in `call-answer`, and the service holds no list of them. A
  client that takes none of those offered is left to say that someone
  called and it cannot take the call.

## Hosts (`spec/hosts.md`)

**What a member in touch has.** A new entry goes to a member in touch as a
notice, which nothing acknowledges. Three seconds after the device finds one
not noted as with them, it reconciles the space with them and notes it (`make_sure`). One that does not go through is tried again only
when there is more to send, or on another session. Without this, what was
written in touch counted as undelivered once they left, and they were looked
for, or left an envelope, for nothing.

- **Error codes by refusal (D163 #1).** Rendezvous, relay and mailbox
  answer a known op the requester is not one to ask (a token holder's
  `present`, `fetch` from anyone but the owner) with 1, and an op the
  service does not have with 3, the rest as the table says. A mailbox
  that does not serve now (`outside::serving` false) answers 1.
- **How many tokens a hosted contact may have.** Not in the text. A
  serving device remembers at most 8,192 for a contact, revoked ones
  among them (`mailbox.rs`, `MOST_TOKENS`), and answers a `register` that
  would pass it with error 2, taking none of it. Each costs memory and a
  look at every handshake, and a revoked one is never forgotten.
- **An envelope's sequence is never given twice.** A deposit is answered
  once the envelope is on disk and the count of sequences given out
  before it; where the count cannot be saved it is refused with error 2.
- **Refusing someone (D163 #2)** revokes every token this host gave in
  the relationship with them and in every space they are in; where
  others not refused are members, `keep_own_entry` then names this host
  there with a fresh token, and in the relationship with them it gives
  none (`refusing_gives_a_fresh_token_where_others_share_the_space`).
- **Local addresses (D163 #3)** go to a token holder only where its
  observed IP address is the owner device's, the port aside
  (`rendezvous::same_router`); to a contact asking `connect`, none.
- **Addresses first across a list (D163 #4).** Leaving envelopes,
  fetching from a member's host and looking for a contact at their hosts
  dial every host's addresses before looking up any host's name. Dialling
  one of the person's own devices tries its addresses, then its names,
  device by device: those are devices, not a list of hosts.

- **Known paths** (D86, `hosts.md#known-paths`; `known.rs`). The address
  of a path is kept across restarts in `peers.json`, as other addresses
  are, but only one a session this device opened worked at; when it was
  confirmed is not kept, so after a restart every path is checked at once,
  as on waking. Keepalives are every 20 s, as on every session (120 s on a
  neighbour's by a device that does not help, where no anchor keeps any of
  its sessions alive), not adapted to a NAT's timeout: lengthening them safely needs telling a NAT that forgot a
  mapping from a device that went away, which takes a second session or
  socket to try the longer wait on, and the tests' NAT forgets nothing to
  check it against. Whether a device can receive connections is read as
  whether it is a host of its own: any other reaches out on waking.
- **Neighbours** (`sync.md#neighbours`; `neighbours.rs`). A group is a
  space this person is in with three or more members present. The
  numbers are the spec's defaults: 6 a group (3 for a device that does not
  help), at least 8 lifelines (3), at most 32 in all (8). One not in touch
  for 60 s, or kept 20 to 40 minutes, is replaced, and chosen again only
  when no other is left, for 10 minutes. Neighbours are dialled at the
  addresses known for them, as a person's own devices are, with the same
  backoff; they are not looked for through hosts or by a probe of the
  network, which stay for the contacts in use.
  An anchor is known by its pings: a contact's session the other side
  pinged twice within 60 s is kept alive by one, and one that then
  goes quiet for 60 s is let go (the phone that only answers has no ping of
  its own to go unanswered), so that it is dialled again or replaced.
- **A person's own host is its device node** (D107,
  `hosts.md#a-persons-own-host`). A device with `cardinal host`, or one
  that names itself (D72), says so in its device node in the account:
  field 4, a host; field 5, a mailbox; field 6, its endpoints
  (`account::own_host_ops`). Nothing grants itself. Each device reads
  them as a grant its person's devices stand for (`Core::own_hosts`),
  with the identity log's link key. A grant to itself, as 0.1.29 wrote,
  is no grant (D107): it is not read, and names no host. It holds spaces as any of the person's devices does, under
  their space ids, not random labels, and it can read them. Hosts that
  cannot read what they store are not implemented: storage for others
  waits for R15, and its record in the account, kind 8, is out of base 1
  (D121).
- **Envelopes are padded** (D189, `hosts.md#envelopes`). The plaintext is
  the payload and zero bytes to 3,072 or 4,096, the smaller that holds the
  payload and, for an entry, the payload less its signature records (the
  sum of each record's encoding) plus 2,560; 3,141 or 4,165 bytes encoded.
  A host refuses any other size (error 4). An entry that fits neither goes
  as heads, and a heads message that fits neither is not left. The owner
  drops a plaintext of another size, or padding that is not zero; it does
  not check that the smaller size was the one chosen. A page of `fetch` is
  14 envelopes, which a reply of at most 64 KiB holds.
- **A host's mailbox has one quota, set in the code:** 256 envelopes
  waiting and 1024 deposits a day per token, kept 30 days: at most about
  4.1 MB waiting and 4.2 MB a day per token, at 4,165 bytes each. A grant to a
  contact carries its one quota in field 9 (D107); field 4, retired, is
  never written and is read as any unknown key, so a grant whose only
  quota is classes in field 4 has none. `register` sends no class. `usage` is served
  and nothing asks for it.
- **A host collects its own mailbox.** It is one of the owner's devices, and
  what it takes in reaches the others by sync, so they do not poll it, which
  costs a device on a metered connection nothing. `fetch` and `ack` are served
  for the day a host is not its owner's, and nothing else uses them yet.
- **A depositor says nothing of who it is (D156).** A session a device
  opens with a token to leave envelopes, or to `connect` or `relay`
  (`rendezvous.rs`), carries no device proof: the host learns the token
  and the session's static key, not the identity. One to fetch the
  token's space carries the proof, since a host serves that space only to
  a current member's device (D150). The proof left out is sent as the
  empty proof `{0: 14}` (see Link), and a proof after it closes the
  session as a protocol error.
- **Tokens do not rotate with epochs.** A device removed from one person keeps
  the other's token, until that person refuses and restores them. A deposit is
  bounded by the token's quota, and it can open nothing.
- **Someone with no host cannot pass on a log or a new epoch** to someone
  through hosts only: neither fits a mailbox, and there is no host to fetch them
  from. What they write after adding or removing a device waits for a connection.
- **A session opened with a token is limited in the code:** four at a time for
  one token, eight streams each, and 256 KiB for a sync message, since a holder
  can make keys and streams without limit. An envelope that cannot be opened yet
  waits, one at a time and up to the token's quota, and the host fetches what it
  needs at most once a minute.
- **Whether a reach node names its person's hosts** (D68, D75,
  `hosts.md#telling-others-where-to-reach-you`, `core.rs` `Telling`,
  `mailbox.rs` `write_reach`, `say_reach`, `share_reach`,
  `take_out_host`, `groups.rs`, `account.rs` `hosts_no`). To everyone
  else the list is the answer; the person's own devices also read the
  account: kind 2 field 5, "no hosts here", and kind 14, "not this host
  here", under the space's node.
  - **The person's no** (`contact NAME no-hosts`, `group-reach` with
    `share` false, `group-join` with `reach` false or none, `app-join`,
    which has no field for it, where the person has a host) is noted on the device (`pending-no.json` beside
    the mailbox), then recorded in the account, then the empty list
    written, and the note taken out. A write that fails, or a crash,
    leaves the note, and the next look finishes the no. Where the
    account has no node for the space (a relationship or group, which
    this version did not give one before) one is made, named after the
    contact or the group.
  - **The person's yes** (`contact NAME name-hosts`, `group-reach` with
    `share` true, `group-join` with a yes) takes out "no hosts here" and
    every "not this host here" for the space, then names every host it
    can. Reading: a yes names all the person's hosts, so it clears the
    record for all of them, those it cannot reach now included.
  - **Joining always writes an entry (D162).** `group-join` and
    `app-join` write, where the list said nothing and no entry of this
    person's counts there yet, an entry with no ops in the space
    (`groups::accept_with_an_entry`): the other members see the person
    accepted, and the account node for the space is written as before.
    A space not open here yet gets none then: whenever a space brings
    new entries, the device writes the joining it owes in every space
    open, recorded as joined in the account, where the person has a role
    and no entry yet (D170 #6). Accepting an invitation writes one in
    the relationship too, where nothing else is said there.
  - **Taking one host out by hand** (`contact NAME no-host DEVICE`,
    `group-reach` with `share` false and `host`; `cardinal group reach G
    keep --host DEVICE`) records "not this host here" for its static key
    and writes the list without it. A list left empty that way is not a
    no: the person's other hosts still name themselves there.
  - **Reading: a record in conflict.** "No hosts here" counts if any
    value of field 5 on any node for the space is true: a no is never
    overridden. A yes clears the field on every node.
  - **Under a succession** (`profiles.md#account`, "from then on
    everything recorded for the old space holds for the successor").
    The record for a space is read with the record for every space it
    succeeds (`Core::chain`: what each space held here says it succeeds,
    else field 4 of the account's node for it; `account::hosts_no_in`),
    so a no said in the old space after the successor's node was
    written still counts there. A yes clears "no hosts here" and the
    host's "not this host here" along the whole chain; taking a host out
    that a space before recorded is nothing more. A device that follows
    where another of the person's wrote the successor's node first sets
    on it what it lacks: field 4, "no hosts here", and each "not this
    host here" (`account::successor_ops`).
  - **Reading: a no said after the cut** (`core/succession.rs`
    `say_no_again`). The successor carries the list as it was at the
    cut, and no `set` of a reach node is sent again, so a no said in
    the old space on a device that had not followed yet would leave the
    successor naming the hosts. Where the person's list in the old space
    was set after the cut and the record still says the no, their device
    sets the successor's list to it: empty, where the old list is empty
    and the record says "no hosts here"; without each host the record
    takes out that the old list does not name, otherwise. The `no record`
    the old list rested on goes beside it. Nothing is written where the
    successor's list says so already, and a yes clears the record, so a
    list set since by a yes is never emptied. This is the record emptying
    a list, which it otherwise never does, read as the person's own no
    carried across.
  - **Unasked, a host names itself** only in a relationship (D166) the
    person is in, with a contact (a trusted one, for a device that named
    itself or a contact's serving device), where the account says
    neither "no hosts here" nor "not this host here" for it, and to an
    empty list too. In any other space the person is asked as they join
    or accept it if they have a host, among contacts too, and no answer
    is a no. A list never set is the joining, and names
    every host of theirs not recorded as a no. No device adds another to
    a list already set.
  - **The list says which record it rests on**
    (`hosts.md#telling-others-where-to-reach-you`). The list a no writes,
    and the one taking a host out writes, carry beside them in the reach
    node the extension field `no record` (key: the first 7 bytes of the
    name, `evolution.md#fields-in-a-base-node`), `{1: the id of the
    account entry that records the no}`. A host names itself to a list
    that is set only once its account holds every entry that field
    names; then it goes by the record. The two are in two spaces and may
    arrive in either order, through different devices: a host that had
    the list and not the record would otherwise fill in a no, for good. A
    list emptied with no such field (by mistake, or before this) is
    filled at once. The field names an account entry to every member,
    which says nothing of what is in it. **Fixed (D81):** until 0.1.18
    this node wrote the field as `no-record`, whose first 7 bytes, and so
    whose key, differ from the spec's; it writes `no record` now and reads
    both, the old one first where only the last counts.
  - **A `set` key wider than 32 bits** was written cut down to 32 bits by
    `SpaceOp::set`, which an extension's key (56 bits) is. It is written
    whole now.
  - **A device writes the list when it has something to say.** Joining
    with nothing to name, on meeting, at a look, or by `group-join`, writes
    nothing in the space at all (Daniel: "a device writes when it has
    something useful to say"). A group joined so is kept as joined in
    the account: a space node for it that is not a decline
    (`Core::is_joined`), until the person writes there, which accepts it
    as before. Leaving deletes that node, and with it any "no hosts here"
    and "not this host here", so an offer made again asks afresh.
    `profiles.md#group` still says joining "sets their reach node, which
    is the first entry of theirs"; that line is to be fixed in core. A
    yes by hand with no host reachable is kept on the device as before,
    against the list as it is, unset or not, and writes nothing.
  - **Lists emptied before D75** have no record, so a host fills them in.
    A no said with 0.1.17 or earlier is not kept: say it again. There
    are no users whose data that touches: 0.1.13 made older data
    unreadable, and the field 5 that versions before D68 wrote (their
    yes as true) is from before that.
  - **What `groups` gives** in `reach` also has `said_no`.
- **`conversations` gives `reach` for each person** too, shaped as a
  group's: `shared`, `waiting`, `said_no`, and `named`, the hosts the
  relationship's list names by the device names `no-host` takes (or the
  start of the key in hex, for a host that is no longer the person's).
- **`nearby`** in `conversations` and `contacts` (D74): a session with
  one of their devices that is direct and whose address is on the local
  link, now. Never from a tag.
  - **On its own, a device changes only its own entry** (D70,
    `mailbox.rs` `keep_own_entry`, `Core::own_entry_due`): a host sets a
    token where the one its entry has is not active, and changed
    addresses; a device that is a host no longer takes itself out, when
    `host --off` is said on it and at every look after. Nothing takes out
    another device's entry, and nothing writes only to make two lists
    one: `former_hosts`, `reach_due`, `reach_settled` and
    `reach_is_settled` are gone. Whoever writes starts from the list as
    read, each host once, the others unchanged.
  - **Reading: one host in two lists** (`relationship::reach_of`). A host
    is told by its static key. Named in both lists, or twice in one, it is
    read once, where it first stands reading the later list first, with
    the endpoints and token it has there. The text says a host named in
    both "is one host" and not which entry is read.
  - **Not quite "unchanged".** What a device writes of another's entry
    is the endpoints, the key, the token and any other fields as it read
    them (D74). A host whose endpoint list holds something that is no
    record, or whose key or token is not of its length, is not read and
    so not written again.
  - **Reading: every token serves** (`Core::space_of_token`,
    `Core::tokens_given`, `relationship::reach_ever`). The space of a
    token is looked for in the list as read and then in every value the
    person ever set there, so what is left under a token the list names
    no longer is opened. A no, leaving, and refusing a contact revoke
    every token this host ever gave in that space, whether hosting is on
    at that moment or not. A host that needs a token for a space gives
    one it gave there before that is still active, and makes a new one
    only if none is.
  - **Reading: "takes itself out when it stops serving"** is done when
    both the device's own setting and its own account say it is no host;
    while only one does (the moment `host` or `host --off` is being
    carried out) it waits. A device whose grant another device removed,
    and whose own setting still says host, keeps its entry: nothing here
    lets one device stop another being a host.
  - **Reading: a yes to two lists.** `group-reach` with `share` true where
    the node holds two lists writes the list as read, once, even with no
    host to add: the text has them become one when "the person says yes
    or no".
  - **A write decided before a wait is looked at again** (`mailbox.rs`
    `Decided`, `set_as_decided`; not in the text). What software sets on
    its own is decided, then a token is registered, which may wait on
    another device, then the list is written. If the entries that set the
    list, or anything `Telling` reads, changed meanwhile, nothing is
    written, the token is revoked, and the next look decides afresh. The
    person's own act (`group-join`, `group-reach`) is not checked this
    way: it is the later act.
  - **A write of the list that fails** (a log that cannot be written, a
    space that has ended) revokes the tokens registered for it and is put
    off for that space: a minute, doubling to an hour, until one works.
    Not saved: a restart tries again at once.
  - **Reading: `ask` once joined.** A list that is set, empty or not, is
    the person's answer, so `ask` is true only for an offer, or where they
    are in the space and never set it. A person who takes up a host later
    is not asked by `groups`: the client asks once, when the host is set
    up (`clients.md`), and `group-reach` is the answer.
  - **A yes that cannot be finished** (`core.rs` `KeptYes`,
    `kept-yes.json` beside the space's entries): kept where `group-join`
    shares, or `group-reach` or `name-hosts` says yes, and no host can be
    reached for a token. Whoever made a group among contacts keeps none:
    their hosts name themselves there once they can (D75). It holds
    the entries whose lists the reach node held then, and stands while
    the node holds exactly those. `write_reach` names the hosts once a
    token is registered. `groups` gives `reach.waiting` too, so that a
    window can still say so after a restart; `interface.md` gives it only in
    the replies.
  - **Reading: so that a no can be later than a kept yes,** a no writes
    an empty list even where the list is empty already. Without that
    entry a yes kept on another device would be finished after the person
    said no.
  - **Whoever is added while a yes waits** is told of when it is finished
    (R6): the kept yes notes the additions that counted when it was kept,
    and anyone added since who is not a contact goes in `reach.added`,
    though the entry that names the host has their addition in its past.
    A note kept by 0.1.13 has no such list and is finished as before.
  - **A yes kept for a host that then stops serving** is given up.
- **Whoever is added later** (D69, `hosts.md`, "A yes is to the space, and
  to whoever it comes to hold"). Where this person's reach node names their
  hosts, `groups` names in `reach.added` each member who is not their
  contact, came while the hosts were named, and of whom this device has
  not told them; `cardinal groups` says who can see what, and how to stop.
  Nothing waits for it: the list is kept current all the while.
  `group-reach`, with `share` true or false, notes everyone added so far
  as told of on this device, and with `share` true and nothing to add to
  the list writes nothing in the group.
  - **The note** is `arrivals.json` beside the space's entries
    (`core.rs` `Arrivals`), per device, never synced. A device set up
    later, or one whose note is lost, tells of everyone who came while the
    hosts were named.
  - **Reading: who is a contact** is judged when the device first sees the
    addition with the hosts named. Someone who was a contact then and is
    refused later is not told of as added.
  - **Refusing someone** is asked about as part of refusing and is not
    tracked: `contact` with `setting` `refuse` answers with `reach`, the
    groups that person is in where this person's hosts are named, each
    with `group`, `name` and `what`. `cardinal contact NAME refuse` prints
    them. Only the device refused on asks. The relationship with the person
    refused is not among them, and its reach node is not kept current
    while they are refused.
  - **Spec gap: only groups have a way to be told or to answer.** Any
    other space shared with someone who is not a contact is not something
    this build makes.
- **A device that can be reached names itself** (D72,
  `hosts.md#a-device-that-can-be-reached-names-itself`, `outside.rs`).
  - **Only the router's address counts as outside.** The address a
    router gives by PCP, NAT-PMP or UPnP is named; a forwarded port or a
    public address is named only by `cardinal host --address`, which makes
    an explicit host, whose endpoints stay what the person gave and to
    which none of this applies. Addresses on the device's own interfaces
    are not looked at: a global IPv6 address behind a firewall would name
    a device nobody reaches.
  - **Turned off** stops asking the router, gives the port back, and the
    device takes itself out. Two switches (D76): `cardinal router off`
    (`router` with `on` false) writes a setting node (kind 6, name `ask
    routers`, value false) in the account, for every device of the
    person's; `cardinal router off --this-device` (`this_device` true)
    sets this device's `port_mapping`. Asking needs both on. **Reading:**
    the text's "each device has its own setting ... and one switch turns
    off asking any router" is read as one switch for all the person's
    devices; a setting that any value says false is off. `router on`
    turns the account's switch on and this device's too. There is no
    separate switch for asking without naming. `cardinal host --off`
    also forgets what the device named itself at, so it names itself
    again only from the next address, and unasked only in a relationship
    with a trusted contact (D166).
  - **Only on the person's networks** (D76, `networks.rs`). A network is
    its default gateway's hardware address, read from `/proc/net/route`
    and `/proc/net/arp`; where the neighbour table has no complete entry
    yet, one empty datagram to the gateway's discard port (9) makes one,
    and nothing is asked of the router. The account keeps a network node
    (kind 15): field 1 the six bytes of the address, field 2 mine, field
    3 the name the person gave (`--name`), else none.
    - **Reading: two answers at once** for one network, a yes and a no,
      are a no, as no is the default. A network with no node is not
      answered, which is a no too.
    - **Where the router cannot be told** (no default route, or a system
      that does not say which is the gateway: Windows, Android), no
      network can be marked, so no router is asked there, ever (Daniel,
      2026-11-21). Before D76 UPnP found one by itself on such systems.
      Where no complete neighbour entry is there, an empty datagram to
      the gateway's port 9 is sent, and the table read again, three
      times, waiting longer each time.
    - **A network is its gateway's hardware address alone** (Daniel,
      2026-11-21). One that copies it passes for the person's network:
      the device asks that router for a port and names the address it
      gives, so the person's trusted contacts dial an address the copier
      holds. That gains metadata (their addresses as they dial), and no
      more: the session proves the device's key. Accepted.
    - **The switches are looked at every second** by the port-mapping
      loop, which runs as long as the service does: turned off on another
      device, it gives its port back; turned on there, it asks again.
    - **Off the person's networks** the device asks nothing and sends the
      router nothing. A mapping it held on its own network is let go
      without a word (it lapses at the old router), the addresses it named
      stay named, and it names no new one. The loop looks every second for
      another network, or a mark, and asks at once on one marked as theirs.
    - **For clients**: `status` and `network` give `network`: `known`,
      `router`, `name`, `answered`, `mine`, `ask` (a known network not
      answered for, on a device whose switches are on: show the quiet
      "Is this your network?") and `routers`. `network` with `mine` true
      or false (and `name`) answers for the network the device is on now.
      `router` in `status` gives `this_device`, `everywhere` and `network`
      too.
    - **Tests** name the router's address with
      `CARDINAL2_TEST_ROUTER_MAC` (or `none`), beside
      `CARDINAL2_TEST_GATEWAY`.
  - **Told apart by an account setting** (a reading; D107 leaves no
    field for it). The device node says only that a device is a host;
    a host by the person's act also has the account setting `restore
    point <device key in hex>`, true, written and deleted with it, and is
    read as serving storage. A host without it is one that named
    itself: named unasked only in a relationship with a trusted contact
    (D166), by whichever
    device sets the list, and not on the recovery sheet. A grant 0.1.29
    wrote tells them apart as it did, by storage. Needs the author's
    word: the specification keeps both kinds and no longer says how a
    device tells another of its person's apart.
  - **"Never where its person said no"** (D75) is the account's record:
    a device that named itself adds itself unasked in a relationship with
    a trusted contact (D166) where the record says no no, to an empty
    list too.
  - **When it takes itself out** of a list it leaves empty, that is no
    no: named again, it names itself there again.
  - **The month is kept on the device** (`outside.json`): the addresses it
    names, when each was last its own, saved at most hourly, and the
    network (its router's hardware address) it was last its own on, which
    an address shown to have stopped working is judged on. What two
    people's devices see is believed, as the text says; a session counts
    only where it is direct, from outside the network, and with a device
    of the person's or a trusted contact's.
  - **Not in the text: an address is named only once it has held, and
    seldom.** The router must have given it for ten minutes, and after
    the first, at most one new address is named a day (the newest waits
    till then). A device on the network answering as a router, or a
    router giving a new address at each short renewal, would otherwise
    have it write in the account and in every space where it is named,
    every renewal, and send trusted contacts to addresses it chose.
    Where the gateway is known, UPnP is taken only from it; where it is
    not (Windows, Android), from the first device to answer, and only
    the hold and the day bound what that can do. What a router says of
    its own address outside is believed.
  - **Where the contact of a relationship stops being trusted** (D163
    #5, D170 #2), a device that named itself there takes itself out at
    once, and gives no new address or token. In a group it named itself
    only by the person's yes (D166), and is kept current as any host is.
    Reading: in a relationship this device cannot tell a naming the
    person asked for from one made unasked, and takes itself out either
    way (listed in round-1212.md).
  - **A mapping where another of the person's devices is reached** (a
    host's grant endpoints, or an address in the peer book) is given back
    with lifetime 0, and one other port outside is asked for, the same
    each time for a device and port; if that clashes too, there is no
    mapping, and status says why.
  - **The outside address an own device presents** is kept in the peer
    book after the address it was last reached at.
  - **Deposited reach nodes.** Nothing here deposits the reach node for a
    new address on its own: the entry that writes it goes to contacts'
    mailboxes as every entry does.
- **An endpoint this version cannot use** (D68, `hosts.md#grants`,
  `grant.rs` `Endpoint`, contact `EndpointAddr`) is held as the record it
  came in and written again as it is. An entry of an endpoint list that is
  no record is dropped, which the text does not speak of.
  - **Addresses first, names after** (D142). Wherever a host's endpoints
    are dialled (a host's own device node, a reach list, a grant), the
    addresses in the list are dialled first, and a name is looked up only
    when none of them answered, giving what was not tried already. An
    invitation has one endpoint: an address is dialled, and a name, in one
    written before D142, is looked up. The machine's own resolver is
    asked, at most once a minute for a name and 5 s at most; what cannot
    wait (`status`, which address a router's port leads to) reads what the
    name gave last (`resolved.rs`, `Names`). **Reading:** the addresses of
    every host in a reach list come before the names of any of them; a
    host this device already has a session with is not looked up.
  - **A name is never written alone** (D142). `cardinal host` given a
    name writes the addresses it resolves to after it, and refuses a name
    that resolves to none ("… does not resolve to an address here … give
    its address too"). What the person gave is kept (`config.host_given`),
    and the host looks its names up again every 5 minutes and writes its
    endpoints again when they give other addresses; a name that resolves
    to nothing then leaves the list as it is. A list another device wrote
    before D142 that names its host only by names is copied (into a reach
    node, a grant this device signs, the grants it serves under) with what
    the names last gave here, or not copied at all. An invitation names a
    host by an address, IPv4 first, and where its grant gives only names
    and nothing is known for them, names this device instead.
- **A new host does not tell contacts it is there** unless a mailbox of theirs
  can carry the reach node. Someone through hosts only who had no host when
  they were invited stays out of reach of the other until then.
- **No join requests** (D107): core kind 8 is retired, and an invitation
  names one of the inviter's devices, their host where they have one,
  which answers it whichever device made it. The invitee tries again
  while it does not answer.
- **A host named by DNS** (D107, `implementing.md#a-host-named-by-dns`).
  What a name this device dials resolved to is kept, with when, in
  `resolved.json` (256 names at most), and tried when the name does not
  resolve or gives nothing (`resolved::lookup`, `Names`): for every
  name looked up after a list's addresses, for addresses the person gave by
  name (manual peers, also only after the addresses), and for
  `restore-from-host`.
- **Rendezvous and relay with a token are a host's, for its own person.**
  Every device of a person offers both to the others, host or not, as D49 has
  it, and a host serves trusted contacts with the token their reach node gives.
  A trusted contact's devices that help others may host them under a grant
  their relationship holds (`hosts.md#hosting-a-contact`, D87, `hosting.rs`);
  no other grant to another identity exists (R15).
- **Which error code rendezvous and relay give is a reading.**
  `hosts.md#service-messages` has 1 not permitted, 2 full, 3 unknown and 4
  malformed, and says no more of when each is due. Here a device that is not
  there, or did not agree (`hosts.md#relay`, "refused as one that is not
  there"), is 3; a device that will not relay now (on battery) and a token
  holder asking again within a second are 2; a request missing a field it
  needs is 4.
- **A token's relay bytes count** (`hosts.md#relay`). A person's own host
  gives each token 50 MB a day, the quota it sets itself
  (`#a-persons-own-host`), and one given to a contact who may reach the
  person directly 5,000 MB, or what `relay_mb_a_day` in its `config.toml`
  says; a contact's host counts all of the person's
  tokens together against the grant's field 9.3. **Reading:** a token with
  nothing left today is refused with 2, full, rather than given a channel
  that carries nothing. A person's own devices relaying for each other, and
  to a contact's device they have a session with, count nothing.
- **A trusted contact may use a token on the session it has.** The link keeps
  one session between two devices, so a contact connected to the host directly
  asks there, with the token in the request, instead of opening another.
- **`connect` names the device to reach** (D151, `rendezvous.rs`
  `connect_asks`, `named_devices`). A device asks a helper once for each
  device it wants, at once, field 2 that device's signing key (with field
  3 for a contact's). Served without a token, a request with no field 2,
  or one not 32 bytes, is malformed (4); otherwise the helper tells the
  device named, if it is there and not the asker, and replies with it or
  with an empty list. **Reading:** software from before D151 sends its own
  key there, so a helper of this version finds nothing for it; the other
  way round works, the older helper answering for every device present.
- **Which devices refuse to relay.** `hosts.md#help-from-a-persons-own-devices`
  asks a device on battery or a metered connection to. Here one on battery
  does. Nothing here can tell that a connection is metered.
- **A relay is a path beside a direct one.** Told an address for a device
  it reaches through a relay (`connect`, `incoming`), a device adds it as a
  path of that session (`Endpoint::add_path`), beside the relay, and
  traffic moves there once it validates with a lower round trip, keeping
  the session's streams. A direct session made another way (a dial to a
  known address) still replaces the relayed one, which
  `link.md#identity-binding` allows. A session over Bluetooth alone is
  still replaced, not moved.
- **A group call answered on another device counts as rung for** (`calls.rs`
  `settled_elsewhere`). `calls.md#how-a-persons-devices-stop-ringing` says
  so of `declined`, and of `join` only that a device ringing stops. A `join`
  from this person's own device can come before the ring, which is on its
  way over another session. **Reading:** both count the call as rung for, so
  a ring that comes after does not ring, unless its caller rings this person
  by name.
- **A look that went without is made once more** (D86, `rendezvous.rs`
  `look_again`). A device that does not help dials nothing on a timer, and
  looks for a contact new to it once. Where none of its person's devices
  was in session to be asked then, or the contact's space was not here yet
  or named no host, that look is made again when there is one. **Reading:**
  this is the same turning to them, not a timer: nothing is sent to find
  out, and a look that had both is not repeated.
- **A relay is between two devices, not two sessions.** `hosts.md#relay`
  has the host check that a channel belongs to the address a packet came
  from, and does not say what becomes of it when one of the two makes a
  newer session with the host (as one that came by a token does when it
  comes back as a contact). **Reading:** the channel goes on over the newer
  session, and the budget it was given with it; a device whose way to its
  host changed so sends through it by the new way. It ends with a session
  that ended for any other reason, a token revoked among them.
- **A token session fetches its space for a current member only** (D150,
  `hosts.md#storage`, `Core::token_member`, `net.rs` `access`). Each
  request is judged against the space that stands in place of the token's
  (the successor, where it was succeeded): the session's device proof must
  name an identity whose log here has that device with the session's
  static key, with a role there, not left, not frozen or contested, and
  not withheld ([D146, amended](#behind-the-specification-a-space-only-grows)).
  Otherwise the owner's identity log alone. **Reading:** "not removed" is
  read as having a role in the space that stands now, so one a succession
  left out is served neither it nor the old one.
- **Storage ops.** A person's own device answers `prove` (op 5) alone; one
  that stores for a contact also `drop`, `list` and `allow`
  ([Storing for a contact](#storing-for-a-contact-spechostsmdstorage-to-restore-d331-to-d333)).
  Ops 3 and 4, retired (D103), are answered with error 3, unknown.
- **Restore step 5 differs.** A restoring device does not list labels and
  open sets itself. Once it has added itself to the log it reconnects as one
  of the person's devices, and the host's ordinary sync brings every set.
  That is for a host that is one of those devices; from a contact's
  the steps are the text's.
- **A session that proves the root key** may sync only the identity log,
  though `hosts.md#restore` calls it an owner session: that is all the steps
  need, until the device reconnects as itself.
- **The restore binding** (D350, `Session::restore_binding`): kept from the
  session's first rekey, apart from `ck`, and none before it. A `prove` that
  came before it would be answered as a failed one.
- **Releases signed twice** (D350) are this project's own matter:
  `docs/releasing.md`. No second key is made yet, so builds need the first
  signature alone.
- **Reading: a failed `prove`** is answered with error 1, not permitted, and
  the session stays open until `PROVE_WITHIN` (30 seconds) passes. Any other
  request before a proof closes it, as the spec says.
- **A grant with no limit** (designer, 2026-11-22). Storage bytes (field 5)
  and retention (field 6) left out mean no limit, and 0 means none at all.
  A person's own device leaves both out, since it keeps what it holds. A
  grant with either field there and not a uint is no grant. (Before, 0
  stood for no limit, and both fields had to be there.)
- **Spec ambiguity: how the sheet writes a host's key.** It says only "the
  address and static key". Chose lower-case Crockford base 32 of the 32-byte
  X25519 key and the first 3 bytes of its BLAKE3 hash, in groups of 4, so
  that a mistyped key is caught at once instead of looking like a host that
  is down. Reading ignores case and separators, and takes `o` as 0 and `i`
  and `l` as 1.

## An invitation used from far away (`spec/contact.md#an-invitation-used-from-far-away`, D348)

`helped.rs` picks the friend's host and keeps the token, as it does for a
code; `contacts.rs` makes the invitation and uses it (`dial_help`). The
readings are in D351 of the specification; here is what else was chosen.

- **Which friend.** The first, in the order the account gives them, whose
  device hosts this person, relays, is in direct session now and gives an
  address that is none of a local network's. A device of the person's own with
  such an address is what keeps a friend from being named; whether anyone
  outside has reached it is not asked.
- **The tokens** are in `help-tokens.json` with the codes'. Each device notes
  those of every invitation in the account that names a host, so any of them
  can revoke one, and forgets it 40 days after. One whose maker stopped
  between registering the token and writing the invitation is revoked at the
  next start.
- **The wait** is the command's: `cardinal2 accept` looks again every 20
  seconds, and gives up after five looks in a row that failed for another
  reason. The graphical windows do not wait yet, nor offer `from_afar`.
- **A gap, as with any invitation.** Which host reaches Ana is written into
  the new conversation within about a second. If the session ends before that
  has crossed, and neither can be reached otherwise, Bo has no way to her but
  another invitation.

## Coming back with a contact's help (`spec/hosts.md#with-a-contacts-help`, D341, D342)

`helped.rs` is both sides of the help, `old.rs` and `core/old.rs` the old
account that turns up later. Requests 237 `help-back` and 238
`restore-with-help`. The readings are in D342 of the specification; here is
what else was chosen.

- **How long a code lasts.** Until it is used, its screen is closed, three
  proofs were wrong, or an hour has passed. It is in memory only, so it ends
  with the service too. A new one for the same person takes its place.
- **Whom a device can help.** One whose identity log it holds. One whose
  identity is contested or frozen it refuses at once, and it says why to the
  person helping; the device that proves is told only error 1.
- **The hosts told of** are at most 16, this person's own storing devices
  first. One with no usable address is left out. Each address is tried in
  turn, 25 seconds for an answer and two minutes for the account.
- **A stop partway.** The log, the removals, the fresh encryption key and the
  account are written in that order, and each is done again or passed over
  when the same words and a code are given again. The devices removed are
  noted as lost before the first is removed, since the log does not say it.
  The encryption key is set anew each time until there is an account.
- **Asking for the old account.** Only a device of an account that was
  started again asks, each contact's device it has a session with, ten times
  at most in one run of the service and a minute apart: one that stores says
  no until it has the person's log as it is now. Nothing is dropped from a
  device that stores before what it keeps has been brought.
- **Third people's words** in what comes back are held and not shown until
  their log comes, as for any return from one who stores (below).
- **Two copies of the old files.** If two devices copy them at once in spite
  of the wait (D342), each entry of a name twice in `Old files` is shown as
  any two files of one name are.
- **A helper who is far away** (D343, D344). `passing_host` picks the host
  when the code is made and keeps to it: a host that goes away while the code
  is on the screen is not replaced, and showing the code again picks anew. An
  address counts as reachable from outside where it is none of a local
  network's; whether anyone outside has reached it is not asked. A device
  that is a host itself names no other, since its own address is in the code.
- **Not offered: the yes by hand** that would name a friend's host to a
  contact this person does not trust. The code then works only nearby.
- **The new device's tries.** The address in the code and Bluetooth first;
  after four seconds the host too, asked three times at most. The first to
  answer is used and the others are dropped.
- **The code's token** is noted in `help-tokens.json` before the host is asked
  to take it, and revoked by the loop that looks after hosting, every ten
  seconds and at once when a code ends. Where the host cannot be reached the
  loop goes on trying; one that is this person's host no longer is not asked.

## Storing for a contact (`spec/hosts.md#storage` to `#restore`, D331 to D333)

`storing.rs` is the agreement, `stored.rs` what a device keeps for a
contact, `filling.rs` how the person's own devices fill such a device and
drop from it, `allowing.rs` and `through.rs` the members of a space reading
there, `returning.rs` coming back from one by the recovery words.

- **Reading: whose identity logs a contact's device keeps.** "Identity logs,
  under their identity log label" are among the sets, and the offer says the
  device never learns who is in a space. Logs of a space's other members
  would tell it exactly that, so none is sent: it keeps the log of the one
  it stores for, which it holds as their contact, and serves that to their
  token holders. **What follows:** a person who comes back from a friend by
  the words has everything they and that friend wrote, and the names and
  geneses of the rest; what a third person wrote is held and not shown until
  that person's log comes, from a device of theirs or of a member's.
- **Reading: what counts against the storage bytes** is everything on the
  disk for that person, what they dropped and is waiting out its days
  included. Otherwise a device that drops and fills over and over would fill
  the disk of whoever stores.
- **Reading: "a device sends entries first".** While pieces are sent, a
  sixteenth of the room is left for entries, so that what is written
  tomorrow has a place. Where entries find no room, the device says so in
  its log and tries again each hour, or when the limit is raised.
- **Reading: what the host asks for.** In an exchange opened by an owner
  device it asks for the entries it lacks, as any device does. Of the pieces
  it asks for none: which go, and in what order, only the owner's devices
  know. A held piece damaged on its disk leaves its set, so that it is sent
  again.
- **Reading: a space the one stored for offered the host's person**, not
  joined yet: what comes of it is taken both ways, and the host says it
  lacks an entry until both sides of it hold it.
- **Reading: an end by losing trust.** "The days count from when an owner
  device first heard of the end from this host", but where the host's person
  trusts the other no longer, their devices get no session to hear it in.
  The days count then from when the host learns of it. The end is written
  too, from either side, as for hosting.
- **The numbers an offer gives.** An offer gives from 1 to 36,500
  days of retention, 30 if the person says nothing, and 1 GB a day for the
  members of the other's spaces.
- **Reading: how many copies away a device counts.** Only those of contacts'
  devices in session now, caught up with and compared in this session, as
  the text says of any count of theirs. So two friends who store and are
  never on at once may each be given a piece where M is 1.
- **Reading: metered networks.** Entries are sent on one, pieces are not.
- **Reading: "no longer live, by its retention".** A piece says nothing of
  which space it was in, so what nothing live names waits as long as the
  longest time any space's old versions are kept here, from when this device
  first saw it so, and is then dropped; never where any are kept for good.
  Nothing is dropped while a space the account lists is not open here or an
  index is missing, since then what is live is not known.
- **Reading: `allow` is one answer for all it names.** With one label that is
  not a space of theirs stored there, or a token not active, nothing of it is
  taken. Once the storing ended it is answered "not permitted".
- **Reading: a token is judged from where it was given.** The text
  speaks of "a succession that leaves nobody out". A token carried through
  one that left someone out, and then through one that did not, is still
  known to them, so it is replaced whichever succession since left someone
  out; and so it is where it was written again since, as it is whenever
  anything else in the list of hosts changes. A device that cannot tell,
  because it does not hold the space the token came from or holds the
  history as a light holder, allows nothing, and leaves it to one that can.
  A person's own host goes by the same: in a successor that left someone out
  it gives a new token, and not one they know, also where the list was
  written again there first.
- **Reading: "active there".** Tokens are registered with a mailbox, so only
  a device that hosts the person for reach too, with a mailbox, can serve
  the members of their spaces.
- **Reading: a grant whose quota gives no relay bytes** gives token holders
  nothing, as it relays nothing (D87).
- **Not possible by the text: a member who is the storing person's contact.**
  Two devices keep one session, and theirs is a contact's, not one opened
  with a token. So that member gets no pieces and no space from it, though
  a stranger with the token does. Nothing here improvises a way.
- **Pieces at a member's host are fetched without saying who asks**
  (`link.md#identity-binding`): only when no device in session holds them,
  from the hosts named by members nobody of whom is in touch.
- **Reading: who may come back from a device that stores.** One that keeps
  anything for a contact answers a restore handshake, as a restore point
  does; `prove` then finds the contacts it keeps things for, and its own
  person only where it is a restore point of theirs too. Until the new
  device is in the log it gets the log alone. From then on it is a contact's
  device as any. Where the connection ends before everything came, the same
  words, address and key go on from there.
- **What the two share is asked for as from a contact.** The conversation
  with the friend who stores, and the groups both are in, are not among the
  sets stored: that device holds them as a member's. The new device asks it
  for them on the same session, as D228 has a recovered device ask its
  contacts.
- **A member's device names itself at a member's own device only.** Where a
  space is fetched at a host that is not a device of that member's, the
  session carries no device claim, so that a contact who stores does not
  learn who is in the space.
- **Reading: the address on the contact's own screen.** For a device nothing
  outside reaches, the addresses it has on the networks it is on now: for a
  new phone in the same house.

## Counting copies (`spec/blobs.md#counting-copies`)

- **Spec ambiguity: which devices "should keep" a space.** Chosen:
  devices in effect in the identity log whose placement (account kind 7)
  under the files space's node says retention 0 (full) or 2 (history),
  plus this device when its own setting is full. Placements are written
  at `init` and when a device joins, and now also updated when a device's
  retention changes (`cardinal retention`, or `config.toml` at the next
  start); a device running 0.1.3 or earlier may still show the retention
  it had when it was set up. Host grants are not counted yet.
- **Spec ambiguity: what checks sample, and from when.** "Chunks chosen
  at random from those the holder should keep": chosen from the blobs of
  the current state (every version of a file in conflict), weighted by
  size, then down the indexes this device holds in proportion to the
  bytes beneath, sometimes stopping at an index (indexes are kept too),
  else the top id. All current content is sampled, whatever its age.
- **Reading: "once the checker has had it for a while".** A piece is old
  when this device first saw its blob more than an hour ago: first seen
  is the birth time of the top object in the store (its modification
  time where the file system has no birth time; reads touch that, which
  only delays it), or when this run first saw the reference. The age is
  the blob's, not the chunk's: a chunk an old file and a new file share
  is old if either is. So the count is still of copies of everything
  older than an hour, and status says so.
- **Reading: what a check comes to.** A piece that comes back and hashes
  to its id counts for the holder at any age. One "not held" counts
  against it only if it is old; one that does not hash to its id always
  does. With nothing against it, a check passes if every old piece asked
  for came, or, where none asked for was old, if every piece came.
  Otherwise it is neither a pass nor a failure: the holder lacks only
  what is new, and stands as it stood. The text does not say what a
  check of new pieces alone, some of them not held, comes to.
- **Reading: "still copying" and "missing pieces".** `state` is `copying`
  for a holder that has answered a check and never passed one, whether
  its last check found old pieces missing, damaged ones, or only new
  ones not there yet; `missing` for one that passed and whose last check
  then found pieces missing or damaged; `unconfirmed` (no longer
  `failed`) for one whose last check went unanswered; and `unchecked`
  one that has answered none. This device says the same of itself.
- **Silence confirms nothing and fails nothing** (ASK 12, `blobs.md`). A
  check waits as long as its holder is expected to take
  (`PeerStats::expect`, from what fetching learned of it, patient with
  one not measured); with no answer by then (a closed session is not a
  check) the holder is `unconfirmed`: not counted as a copy, so nothing
  is dropped on its word, but neither failed nor missing pieces, and it
  is asked again at its next check, however many go unanswered. Only a
  reply that says not held counts against it. A failure an earlier build
  recorded for two silent checks is read as none.
- **Readings: "recently".** A passed check
  counts for 7 days while the holder is not checked again (an offline
  laptop), and status gives its time. Results are persisted
  (`copies.json`), so a restart neither drops offline holders nor shows
  them as unchecked.
- **Copies on devices that keep a part** (D330, `spread.rs`). Each of the
  person's own files, versions in conflict and pictures counts by itself.
  Who keeps it is what each device last said of its top piece; one from
  before `held` counts for every file while the account says it keeps
  everything and it passes its checks. A file some device keeps in part is
  counted piece by piece, by the piece with the fewest copies, where all its
  indexes are here. Where they are not it is said to be short, and not
  that no copy is known. Files
  younger than an hour are not said to be short. `status` has it in
  `copies.tally`, `copies.partly`, `copies.wanted` and `copies.wanted_away`,
  not in `interface.md`; `copies.count` and `copies.holders` stay the
  devices meant to keep everything.
  - A device that keeps a part is asked for four pieces of files it said it
    keeps whole, every ten minutes: to prove those that are here too, to
    send the others. One it cannot give takes back what it said of that
    file, and it is asked about everything again.
  - Each hour a device that helps others reads through a part of its own
    store, all of it in about a month, and deletes what no longer matches
    its id, which is then fetched again.
  - **What a target costs in room** (`experience.md`) can only be told for
    this device: no message says how much room another has. `tally` gives
    the bytes still to be copied and the room here.
- **Only the files space, for devices meant to keep everything.** Checks sample it alone: what its folder
  shows, and whatever else its current state references. Checks ask for chunks and indexes only: content under
  1 KiB lives in entries, which every device holds.

- **Which network, on Windows** (`networks.rs`): the default route is
  read from `GetIpForwardTable2` and the router's hardware address from
  `GetIpNetTable2`; on Linux, as before, from `/proc/net/route` and
  `/proc/net/arp`. Where Windows has more than one default route, the one
  with the lowest route metric is taken (Windows itself also adds the
  interface's metric). A neighbour counts from probing to permanent, not
  while incomplete or unreachable. The subnets on the link, for nearby
  discovery, come from the same table.
