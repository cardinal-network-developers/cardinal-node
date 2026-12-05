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
  4 is `leave`. Nothing 0.1.13 or earlier wrote is valid here. Such a data
  directory is refused whole and left as it is, and has to be set up
  again ([The store's format](#daemon-mount-and-cli-cardinald-cardinal),
  `docs/install.md`, "Upgrading").
- **Succession** is built for groups: the owner writes one to take
  someone out or lower a role, members' devices follow it, count what of
  their person's work it did not carry, and move to the successor that
  stands when two
  conflict ([Succession](#succession-specspacesmdsuccession), below,
  which says what is still missing: above all, nothing keeps a
  succession made by a device that is then removed, and a relationship
  is never succeeded).
- **A member who can no longer be trusted.** A frozen identity's entries are
  judged like anyone's, devices open no session with it, it is left out of
  the next epoch this device starts, and this device starts one rather
  than write under an epoch the frozen member began, or one that reached
  it before it learned of the freeze. But a new epoch is still wrapped for
  whoever a frozen admin added, heard of before the freeze or not, nothing
  offers the owner a succession without it (`group-remove` writes one when
  asked), and nothing shows the members it added.
- **A conversation shows its messages in log order.** `profiles.md` now has
  a device show messages in the order they became valid on it, so that one
  written with old parents appears when it arrives and not among what was
  already read. `relationship::messages` still sorts by log order.

The specification then answered what building this found (decisions D59 to
D61, and the commits beside them): what an id covers, a reach node that is
never created, and when to rotate. This implementation follows those
answers now, and the readings it had to choose in doing so are recorded
below, each under its section.

## The simplified specification (D102 to D113)

`../core` simplified the specification on its branch `simplify` (decisions
D102 to D113). This implementation follows it as each section below says;
what it reads, and what it keeps for data written by 0.1.29 and before:

- **D102, no public spaces.** Nothing is public, and nothing written before
  was: what 0.1.29 wrote reads as it did ([Spaces](#spaces-specspacesmd)).
- **D103, nothing for strangers.** No cookie replies, mac2 zero and
  checked, core kind 10 retired, no front door; restore is the only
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
  device records them by that name, with the name they suggest in field
  12, and `watch` tells `new contact` with both. `invitations` shows it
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

- **Spec ambiguity: how nesting depth is counted.** "Nesting depth MUST NOT
  exceed 32" does not say what depth a scalar has. Chose: a scalar has
  depth 0, and a list or record has depth one more than its deepest item.
  So 32 nested lists around an integer are accepted and 33 are rejected
  (`vectors/encoding.json`, "depth 32 (maximum)" and "depth 33").
- **Spec ambiguity: whether a signed object's body must itself be
  canonical.** The table says the body is "the canonical encoding of the
  inner record". Chose: reading a signed object rejects it unless the body
  decodes as exactly one canonical record. An empty signature list is
  structurally valid; whether the signers suffice is the caller's question.
- **An object with several signers.** Who signs is settled before anyone
  does (`encoding.md#signed-objects`): `SignedObject::sign_with` takes all
  the keys at once and replaces whatever signatures were there, and there
  is no way to add one signer to an object and keep its id.
- **Reading: where a signature that does not verify is refused.** "A
  device that can check it rejects it." Entries and grants are checked
  when they are decoded, so an object with a bad signature is never held
  as an entry. Reading a signed object alone (`SignedObject::decode`)
  checks its shape and not its signatures.

## Cryptography (`spec/crypto.md`)

- **Spec ambiguity: "96 bytes of `derive(...)`" when `derive` outputs 32
  bytes.** Chose the BLAKE3 extended output of the same derivation: the
  first 96 bytes of `BLAKE3.derive_key(context, material)` read as an XOF.
  Its first 32 bytes equal `derive`'s output (`vectors/derive.json`,
  `derive_96`).
- **Spec ambiguity: how the root Ed25519 key is "generated from" the root
  key seed.** Chose: the 32-byte seed is the RFC 8032 private key (the
  "secret" that is hashed with SHA-512 and clamped), so any standard
  library reproduces it.
- **Spec ambiguity: unknown fields in a hybrid public key record.** Chose to
  preserve them; they are part of the encoding and therefore of the
  fingerprint.
- **Spec ambiguity: validation of ML-KEM encapsulation keys.** Chose to
  apply the FIPS 203 encapsulation-key input check (every coefficient less
  than q) when a hybrid public key is parsed, and to reject keys that fail.
- **Spec ambiguity: low-order X25519 points.** The spec does not say whether
  an all-zero X25519 output must be rejected. Chose not to reject it inside
  `seal`/`open` (the ML-KEM secret and the AEAD still protect the result);
  `x25519::is_all_zero` is available for protocols that need contributory
  behaviour, such as the link handshake.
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
- **Spec ambiguity: recovery phrase input.** Chose to accept any whitespace
  between words and to ignore ASCII case when parsing a phrase; the
  checksum is still required. Output is lowercase words joined by single
  spaces.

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
- **Shared files come from the two people's own devices, while online.**
  A device with full retention keeps every file of a shared folder and every
  attachment as they arrive, and one on demand keeps images up to 16 MiB, so
  a person's always-on device soon holds what they were sent. A host keeps no
  copy for someone else, and `storage` `allow` is not used. Their chunks are
  never freed, by `free-space` or otherwise. A media type comes from the
  file's ending.
- **Spec ambiguity: the gear table's range.** "for `i` in `0..255`" reads
  as 255 entries, but the table is indexed by a byte. Chose all 256 byte
  values, `i` in `0..=255` (`vectors/blob.json`, `gear_table_blake3`).
- **Spec ambiguity: the level of an index above level 0.** "otherwise the
  level of the indexes they name" would give an index naming level-0
  indexes level 0, the same as one naming chunks. Chose one more than the
  level of the indexes it names, which agrees with the reference's
  "levels = top index level + 1".
- **Spec ambiguity: "plaintext length" of an entry naming an index.**
  Chose the number of blob bytes beneath that index, not the length of the
  index's own encoding: it is what a reader needs to seek without fetching
  every lower index. Readers reject a tree whose lengths do not add up to
  the parent's (and to the reference's `size`) or whose levels do not
  match their position.
- **Spec ambiguity: the empty blob.** The chunking loop yields no chunks
  for empty content. Chose: an empty blob is one empty chunk (its
  ciphertext is the 16-byte tag), `size = 0`, `levels = 0`
  (`vectors/blob.json`, `empty_blob_reference`). Content under 1 KiB
  should be inline anyway.
- **Spec ambiguity: the key of an index.** "Encrypted and identified the
  same way as a chunk" is read as: the index's canonical encoding is the
  plaintext `m`, with `k = keyed_hash(convergence secret, m)`, zero nonce,
  empty associated data, `id = BLAKE3(c)`, under the writer's current
  epoch, even when its entries reuse chunk references of an older epoch.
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
  sets' counts in symbols. The opener sends at most 4 × its count +
  4,096 symbols in all (or 2^20); asked for more, it resets.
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
  are taken in.** Taking in rebuilds a space, so a worker takes in what
  came once nothing more is to be asked just then, or 16 MiB has come, not
  after every `want`; it reconciles again for missing parents only once
  its exchange has ended.
- **Spec ambiguity: "list of object bytes".** Chose a list of byte strings,
  each the stored encoding of one object (objects travel as their
  original bytes, `encoding.md#unknown-fields`). An `objects` message is
  packed up to 64 KiB; an object larger than that travels alone.
- **Spec ambiguity: bundle contents.** Chose: field 1 is a list of
  `objects` message records embedded as records; the sealed form seals
  the canonical encoding of that same list (a top-level list value).
  Bundles holding any other message are rejected.
- **Notices reach only the devices in touch.** `sync.md#notices` is
  implemented for a person's own devices, which are all a device has
  sessions with here, and to the contacts' devices it has sessions with
  that are entitled to the set: its neighbours among them (see Hosts).
  Deposits for offline members wait for sharing and hosts.
  Notices that would reach a mailbox go nowhere, and a device that was
  offline catches up by reconciling when it returns.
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
- **Model gaps: ops the model does not name.** `world.py`'s `ALLOWED` has
  no `wrap` or `endorse`. Chose: `wrap` may be signed by admin and root keys
  (as the op table says) and has no effect on the rules; `endorse` may be
  signed by any key of the guardian and has no effect. A malformed op, or an
  op number this implementation does not define, may be signed by no key, so
  its entry is invalid but stays in the graph.
- **Spec ambiguity: what an invalid proof of possession does.** "Verifiers
  MUST reject an `add_key` without a valid proof." Chose: the op reads as
  one no key may sign, so the whole entry is invalid (rather than dropping
  the entry from the graph, which would strand its descendants). The same
  applies to an `add_key` of a device or admin key without a link key, of a
  root without a recovery public key, or with a power outside 1–3.
- **A malformed ML-KEM public key makes its entry invalid** (designer,
  2026-11-22). A hybrid public key whose ML-KEM part fails the FIPS 203
  input check, or has the wrong length, makes the op that carries it
  malformed: an `add_key`'s link or recovery key, the new key of a
  `set_encryption_key`, a policy's guardian key, a `recover`'s link or
  recovery key. Its entry is invalid, and stays in the graph
  (`log.rs`, `a_malformed_ml_kem_key_makes_its_entry_invalid`).
- **Spec ambiguity: the proof message for a key without a link key.** Roots
  have no link key; chose to append nothing for "encoding of link key".
- **Spec ambiguity: contexts in the genesis entry.** Wraps, recovery wraps,
  and key chains use `"..." || identity id`, but the genesis entry's id
  depends on them. Chose, as the proof of possession does, the genesis root
  key in place of the identity id for seals made in the genesis entry.
- **Spec ambiguity: the wrapped "encryption private key material".** Chose
  the hybrid key pair's 96-byte secret: X25519 private key then the ML-KEM
  seed `d || z` (`HybridKeyPair::secret_bytes`).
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
  base, the draft's, 32 zero bytes. A genesis with no protocol record
  speaks it, and is valid now; a genesis written here still names it,
  since 0.1.29 refuses a genesis without one. A log whose genesis, or a
  `set_protocol` in an entry that is valid or in effect by the rules,
  names any other base is evaluated to nothing: no entry valid, no key,
  root or encryption key in effect (`IdentityState::unknown_base`). Its
  entries are kept and served as before, and an entry its keys signed in
  a space waits, as for an author whose log is not here. No session opens
  with its devices. `contacts` gives such a contact's `unreadable` as
  "Update to check Ben's identity", by this person's name for them, in
  place of what their devices sent. Where it is this person's own log, the
  device writes nothing ("Update to check your identity"), and `status`
  does not call it removed (`a_base_this_software_does_not_know`,
  `an_identity_of_a_base_this_software_does_not_know`).
- **Reading: which `set_protocol` counts, and the concurrent ones.** Only
  one in an entry the rules hold valid, or in effect (a root replacement
  is judged with the others), counts: one a device key signs is invalid,
  and changes nothing. One that names another base takes the whole log,
  the entries before it included, since a log is never read in part.
  With one base known, two concurrent `set_protocol`s naming different
  bases always name one this software does not know, so the log is held
  unchecked by the first, and a later one that settles them on this base
  does not bring it back: what was written under the other base between
  them cannot be checked here. Nothing tells the person which of their
  own devices did it.
- **Not built: a guardian's log on an unknown base.** A guarded log is
  evaluated together with its guardians' logs, and a confirmation from a
  guardian whose log names an unknown base still counts there; only the
  guardian's own state is held unchecked.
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
shares, one recovery of a person shown at a time, starting over, and the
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
  **five-word fingerprint** (this implementation's: BIP-39 words from
  `BLAKE3("cardinal change fingerprint" || entry id || commitments)`, the
  spec has one for `recover` only), and `cardinal guardians object FP`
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
  (`"guardians: applied "`); each step is done again harmlessly after a
  stop. The first guardians go through the same steps at once. The
  personas the new policy no longer names are burned. The same serves for
  the new root's first `set_recovery` after a recovery: the personas that
  acted are never burned while the policy naming them is the current one,
  since "the guardians who just acted confirm it", and `finish` asks the
  person to name guardians again. **Reading of the chain rule:** a
  guardian confirms no decision under a policy unless every decision it
  confirmed under it is in the new one's past, and once it confirmed a
  change not in effect it confirms no other change under that policy; the
  "dead" part, which lets a guardian move on from a split vote, is not
  built. So a guardian who confirmed a change that stalls (given up, or
  short of its threshold) can confirm no recovery that does not descend
  from it either, and guardians' proposals leave changes not in effect out
  of a recovery's parents: such a guardian sits the recovery out. **Not
  built:** a change back to naming no guardians, and the alerts.
- **Reading: asking someone to be a guardian.** `cardinal guardians ask
  NAME` writes a guardian request in the relationship (kind 67, this
  implementation's); `cardinal guarding` shows it until a guardian persona
  node of this person's is newer, and `cardinal guarding accept NAME`
  answers it. Accepting without a request works too.
- **Was not built until this round: changing guardians.** Only the first
  guardians, under a policy naming none, could be named. A `set_recovery` under a policy naming
  guardians is a decision the guardians confirm; guardian software here
  confirms recoveries only, so `cardinal guardians set` refuses once there
  are guardians. With it go the "dead" part of the chain rule (which only
  concerns changes), asking a new guardian to accept the role
  ("SHOULD still ask"), and the `set_recovery` with a new guardian key and
  shares that the new root SHOULD append after a recovery.
- **Not built: alerts.** "Each guardian's software alerts the person's
  devices" is not a message of its own: the person's devices hold the
  `recover` and the guardians' acts in their own log's set, and
  `cardinal guardians` shows a recovery under way as a warning, with how
  many endorsed and confirmed. Contacts are not shown it.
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
  the log). **Not built:** a guardian's other devices running the persona.
  Only the device that accepted runs it, and endorsing, confirming and
  inviting are refused elsewhere, saying so; the spec has each device add
  a device key of its own to the persona's log. Its encryption key is
  opened with the root's entropy. The policy's commitments and sealed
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
  however long (D79's "burned once a recovery it acted in is in effect"
  is not built; the 30 days after a recovery that ended one before are
  gone). Burning reads what is held for the person first, writes `leave`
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
- **Reading: how a relationship is marked "recovery for" the person.**
  The spec says guardian software shows it so, never as a contact, but
  gives the account's contact node no field for it. Chose: contact field
  13, the identity recovered (32 bytes), written by both sides when the
  contact is recorded from an invitation with field 9; on a guardian's
  side the contact is in the persona's service, never the guardian's own
  account. Such a contact is trusted (sessions open) and takes no
  introductions, and is left out of `contacts`, `conversations`, lookups by
  name, the one folder and calls. Neither side may be the person
  recovered, nor already a contact. The persona **retires** a relationship
  (refuses its helper: no sessions, no calls, its delivery tokens revoked,
  nothing carried into it) once the guardian said never to its `recover`,
  or once another recovery of that person is in effect; one whose
  `recover` has not arrived yet is not retired, since it may be the one in
  effect.
- **Reading: what travels through a recovery relationship.** The spec
  says the `recover` and the endorsements travel through the
  relationships, not how. Chose two relationship node kinds of this
  implementation's, both author-owned and read as their author created
  them, numbered past the spec's relationship kinds (which reach 11) and
  apart from the account's (which reach 16): 64, a **recovery proposal**
  by the guardian's persona (`1: identity recovered; 2: parents; 3:
  policy`), and 65, a **carried entry** (`1: identity recovered; 2: an
  identity entry`), one identity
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
- **Reading: an invitation before the identity is known.** A new device
  that has used no guardian's invitation yet can still make one (`cardinal
  recover invite`): field 9 then holds 32 zero bytes, "for whomever the
  guardian names", and the guardian, taking it up, names the person from
  their own contacts (`cardinal accept CODE --for NAME`); their device
  checks it guards them, as for any recovery invitation, and the persona
  meets the helper as usual. The new device learns whom it recovers from
  that persona's proposal (field 1). The spec gives field 9 as the
  identity; the person rarely knows it, and the sheet does not hold it.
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
  `CARDINAL_TEST_GIVE_NO_ACCOUNT`, in debug builds only, makes a guardian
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
  each guardian named, a **held copy** node (relationship kind 66, this
  implementation's: `1: label`, author-owned), naming the account space;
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
  node, kind 68, this implementation's), and the person's `cardinal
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
  || field 3)`": field 1 is the root's 32 bytes; field 3, a hybrid public
  key record, is its canonical encoding (the bytes `encode` gives, as the
  sealed share's link key is), and nothing when absent. The 55 bits are
  read most significant first and cut into five 11-bit word indexes in
  order, as BIP-39 maps bits to words; shown joined by single spaces.
  The guardian types what the person reads: case and separators do not
  matter, and four letters or more of a word stand for it (they tell every
  BIP-39 word apart). The spec does not say how "||" encodes a record
  field, nor the bit order.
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
  that and before the end, the next `cardinal recover` shows the words
  once, then removes the file and the helper.
- **Reading: what the new device does on finishing.** Once the log the
  guardians carried shows the recovery in effect, the device makes, on
  that log and signed by the new root, one entry adding itself as admin
  with a wrap (the current key opened from the newest recovery wrap to the
  guardian key rebuilt from the shares, the current key's, else the
  policy's field 6) and one `set_encryption_key` with a fresh key whose
  chain carries the current one, and takes up the sets the guardians gave
  back: the account and their relationships with the person, opened with
  that chain. Every entry of them was written by keys the recovery
  removed, so all of it is set aside until kept: the device keeps it whole
  (a `keep` per removed key, of all it wrote there), since the spec says
  contacts, spaces and settings come back; what a thief wrote with a
  stolen device before the copy was last synced comes back with it. With
  no account among them, new account and files spaces are made, as
  `cardinal init` makes them, and only on the person's word
  (`--without-account`): otherwise `finish` refuses until a guardian has
  given the account back. `finish` marks itself first; a `cardinal
  recover` after one cut short takes up the copies from the helper's
  store, keeps them and makes the spaces if need be, and only then shows
  the words and drops the helper. What the removed devices wrote
  elsewhere is set aside, as after any recovery that kept none of them,
  and `finish` lists each with how much, and asks when they were lost:
  `keep-work DEVICE --up-to TIME`, by that device's own clock, or
  `--lost-at` at once (D77: "a device and a time"); the account and
  relationships given back stay kept whole. The words for the new root are shown, and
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
- **Reading: keeping a lost device's work after a recovery.** A recovery
  that kept none of the old keys leaves everything they wrote unwitnessed,
  every space's genesis included; the spec lets the person keep "those
  the person recognizes, up to the point they choose". `cardinal
  keep-work DEVICE` lists that device's set-aside entries with the time
  each says it was written, and `--up-to TIME|all` writes, in each space,
  a `keep` listing the latest of those written by then, on every head of
  the graph, valid or set aside (with nothing valid there is nothing else
  to build on), sealed under the current epoch or a head's. Only a device
  or admin key the person's own log named and has removed, and only the
  person's own entries, can be kept. The point is the device's own clock,
  which a thief controls: entries with no time are kept only with `all`.
  `cardinal status --json` gives per space how many entries are valid and
  set aside.
- **After a recovery, as each space arrives** (`recovering.rs`,
  `recovered.json`). The keys the recovery removed, and the time lost if
  given, are kept past `finish`; for a week after it (`AFTER_FINISH`,
  `finished_ms`), each time new entries arrive, a lost device's work up to
  that time is kept there too, not only in the spaces held at the moment
  it was said (`recover-lost-at` sets it later); after the week only
  `keep-work` keeps more, since a thief sets the clock those entries give.
  **Successions nothing kept fall; those kept before the loss stand**
  (D81, and the designer, 2026-11-22): a `succeed`, or a successor's
  genesis and everything in that successor, that a removed key wrote is
  never kept by the new device on its own, neither as spaces arrive nor by
  `keep-work`. But a `keep` another of the person's devices wrote before
  the loss (when they confirmed the succession there, or with a retired
  device's work) is the person's work: the new device keeps every entry of
  theirs, by a removed key, that holds a `keep`, whenever written
  (`Core::keep_earlier_keeps`, as each space arrives, before the rest), and
  what it kept stands again. So the old space's `succeed` counts, the
  device follows the successor from the trail's genesis though that
  genesis is still set aside (its cut is checked under the genesis's own
  epoch), keeps the earlier `keep` of the genesis there, and the successor
  stands. Nothing is asked: what nothing kept falls, the old space stands
  again, whoever followed returns to it, and the person redoes the change
  by hand if it was theirs (`core.rs`,
  `a_succession_kept_before_the_loss_stands_after_a_recovery`, both ways).
  **Each group change so kept is listed to undo** (D84): `recover` gives
  `kept_changes`, every succession of a group a removed key of the
  person's signed whose `keep` this device wrote again, with what it
  changed and what undo does, until `recover-kept-seen` dismisses it.
  `recover-undo` moves the group on again as its owner, adding back whoever
  it left out with the role they had and giving back each role it changed,
  to whoever still has the one it gave. A group handed on is refused: its
  new owner holds it. Nothing is asked or held back (`core.rs`,
  `a_change_kept_after_a_recovery_is_listed_and_can_be_undone`). Whoever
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
  counts for nobody on the new device until it writes the keep again, so
  it is synced with those its genesis names, who hold that keep
  (`guardians.rs`, `a_move_confirmed_before_the_loss_stands_after_a_recovery`).
  A contact gives a recovered device a successor by the narrow path only
  where an entry there of the person's, by a removed key, keeps its
  genesis. **What a contact gives a recovered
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
  here, and the spaces its own offers in that relationship name (its own
  signed entries, kept), not here, but none it asked for that came
  (`got`), so that one the person lets go of since stays gone, nor one
  they said no to; for a week after the finish (`ASKING_FOR`), and of
  each contact until a round of asks all went through with nothing left
  to ask (`answered`): a contact whose device answers this one as the
  person's knows of the recovery, so what it gives nothing of it has
  refused. **The person's leaves are kept** (`Core::keep_leaves`), every
  `leave` of theirs a removed key signed, whenever written and however
  late its space comes, beside the keep up to the time lost: unkept, the
  person is in every group they left again, and its members serve it to
  them. A keep of a leave keeps what that key wrote before it there too,
  and `keep-work` keeps leaves past its point. Without this, the old group in the test stood for nobody: bo's
  copy was all set aside, and cy never heard of the recovery. **Not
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
- **Spec ambiguity: who owns a personal space.** `profiles.md` says an
  account space has "one identity: yourself" and a files space "usually
  yourself", and gives neither a role. Chose: the genesis names its author
  as owner, so that the person alone can add someone to a files space and
  succeed either.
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
- **Spec ambiguity: a `leave` with fields.** `leave` has none. Chose: one
  that carries any is still a `leave`, and they are kept like any unknown
  field. (What 0.1.13 wrote as `remove_member` reads this way.)
- **Model mapping of space ops.** `rotate` and every profile op (32 and up,
  known or not) but the author's own reach node count as `app` (writers and
  up); control ops this implementation does not define, `set_policy`
  and `set_protocol` among them (retired, D111 and D112), ops whose key 0
  is not an integer (D104), and malformed ops are allowed to no role. An
  `add_member` outside a genesis
  with a role above admin is allowed to no role, whether it names an owner
  or a role there is not (`rules.md` says so only of an owner; `world.py`
  of both).
- **Writing into a space that has ended** (`spaces.md#ending-a-space`).
  Once an entry on the valid heads would be closed, `Space::write` refuses
  anything but an entry with no ops, or with `keep` ops only. A space with
  no owner never ends: a `succeed` there is allowed to no role (D106), and
  the model's `quorum` is gone (`a_space_with_no_owner_never_ends`).
- **Not yet witnessed** (`spaces.md#authors`, `Space::has_unwitnessed`).
  What ends or begins a space is left out of the answer, though it too is
  not yet witnessed until a `keep` lists it: the answer decides whether a
  device being retired writes an empty entry, which keeps none of those,
  and the `keep` for each succession it made is not written yet
  ([Succession](#succession-specspacesmdsuccession)).
- **Spec ambiguity: what else changes an entry later.** "Only a signature
  changes an entry later": an identity log, a witness, a `keep`. A `keep`
  can also be held before an entry it lists, and then that entry arriving
  is what makes its ancestors count. It is handled, and is one more thing
  that reaches an entry from outside its causal past.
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
  (`a_space_of_a_base_this_software_does_not_know`). Nothing here writes
  field 5.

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

What is not built:

- **A succession by a device that is later removed**
  (`spaces.md#a-succession-by-a-device-that-is-later-removed`).
  `Core::keep_succession` writes, on the person's word, the `keep` of a
  `succeed` (on it) and of the successor's genesis that another of their
  devices made, and a device retired (not lost) has its successions kept
  so with its work (`keep_successions_of`). **Not built:** nothing shows the
  person on their other devices what one device's successions did, so no
  request asks to confirm one yet (the tests call it), and nothing shows a
  lost device's successions before its removal. After a recovery, those
  nothing kept fall, and those kept before the loss stand (see
  Guardians). Validity already says that an unkept one by a removed
  key does not count; a device then finds that no successor stands, takes
  the old space for current again and counts there what it wrote in the
  successor, for its person to send again. Tested after a recovery (`guardians.rs`,
  `a_recovery_undoes_the_lost_devices_successions`): the old group stands
  again for the person, for the member who followed, and for the one
  taken out.
- **Relationships, and spaces with no owner** (D106). Nothing here writes
  a `succeed` in one, and no request asks to. One written anyway, by
  0.1.29 or anyone, is allowed to no role: the space never ends, and
  nothing follows from it.
- **Offers.** A successor handed on, written by an owner
  this device knows to be frozen, or that does not match the space it
  ends is not followed, as the specification says, and is shown only as
  the group's `ended` reason: not as an offer that can be accepted.
- **Fresh starts.** Nothing writes a successor marked a fresh start (one
  that arrives is followed, and nothing is counted as not carried there).
- **History** (`spaces.md#what-comes-across`, "History"). The old space
  is kept as any space is; nothing keeps it until every member named has
  written in the successor, or drops it after, and the old history is not
  shown behind the successor's (what the cut carried is in the
  successor's state, which is what clients show). `start` field 7 is
  retired (D106): not written, and read as an unknown field where
  0.1.29 wrote it. A member added to a successor later reads its initial
  state and nothing of the history before.
- **Light holders** ask nobody for the state at a cut: a succession is
  one of the things a light holder fetches its whole history for, and it
  follows once that is here ([State](#state-specstatemd-specprofilesmd),
  Light holders). **Storage
  labels** at hosts are not carried (the old space's chunks stay under
  its label; the successor's entries get one as any space does).
- **Who was taken out** stays named: a group's member nodes are carried,
  so those taken out are listed (`group::taken_out`) by the name the
  others saw, and what they wrote before shows them by it. Display only.
- **Carried over** is not shown: what a member who holds no space before
  sees of a successor's initial state is shown as anything else is.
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
- **What else the genesis says.** No policy (D111), no protocol record,
  and no `start` field 7 (D106).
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
  device reconcile the old space with its peers. The trail's `keep` ops
  are not written (above).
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
  here", where the person had read up to, every placement and every "not
  this host here" (`account::successor_ops`). Only where the person had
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
    state blob, is left out: no device here starts from a checkpoint it
    cannot check, so none fetches one. Full devices write none; any holder
    checks one against what it holds (`Space::check_checkpoint`).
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
    ops; then it starts from a checkpoint of its own as above. (The
    library also starts from one of its person's checkpoints, checked:
    `Space::go_light` with the checkpoint entry.)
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
- **File content and conflict copies.** The version "last in log order" is
  the value whose writing entry is last in log order; same-name siblings
  are ordered by the log position of their creating entry.
- **Cost of state updates.** A valid entry that descends from every valid
  entry is applied incrementally, and one that is not valid changes nothing.
  A valid entry concurrent with one already applied, and any change in
  which entries are valid, recomputes the state from scratch: O(n log n)
  plus O(n) per `delete`, since each delete replays positions in its causal
  past and scans concurrent entries. `state.md#cost` asks for recomputation
  "only for the nodes it touches"; that is not done yet. Validity itself is
  not recomputed ([Spaces](#spaces-specspacesmd)).
- **Written beside.** A `set` written beside adds its value and supersedes
  none; a `delete` written beside deletes nothing and flags the node delete
  conflict, and does nothing on a node that is already deleted. They are
  written for a local change of what came from elsewhere and was not shown
  yet
  ([Daemon](#daemon-mount-and-cli-cardinald-cardinal), "What a local change
  has seen").
## Applications (`spec/profiles.md#applications-normative`, `spec/apps.md#the-application-interface`)

Stage 3, first step: the application document, document nodes, approvals
and the application interface at `api` 1 (a draft), driven by
`cardinal-calendar`. What is not built, or was read one way:

- **Not built:** `send` and real-time channels, `open` and `preview`,
  `persona`, handlers and formats of plain files, the "accept without
  asking" rule, and a sandbox of its own.
- **How a program is named** (`apps.rs`). On Linux by its executable
  (`/proc/<pid>/exe` of the peer, `SO_PEERCRED`); on Windows by the image
  its process runs (the pipe's client, `GetNamedPipeClientProcessId` and
  `QueryFullProcessImageNameW`), on a pipe only the person's account may
  open. Neither is isolated, and the questions say so ("Any program on
  this device could read all of your Cardinal data"). On Android the
  socket is in the app's folder: a process of the app's own (this
  service's user) is named by its executable, one of another user is
  refused, and a program of another app comes through the app, over the
  bridge (`CARDINAL_APP_BRIDGE`, `apps.rs`, The bridge), named as the app
  says, by its package and signing certificate, and isolated: `hello`
  says `isolated`, and its questions leave the sentence out. The bridge is
  this implementation's, between the service and its own app, as the
  Bluetooth bridge is; `apps.md` says the service "learns the program
  from its peer", which on Android is the app that hands the connection
  over. A packaged Windows program (a package family) is not named: an
  app container cannot open the pipe.
- **Questions are in memory.** A program's `approve`, `new-space` or
  `share` waits on its connection until the person answers
  (`cardinal approve`); a restart, or the program going, drops it.
- **File handles** of `file-put` and of files a program was given are
  kept in memory: a handle from before a restart must be had again from
  `nodes`. `file-put` takes a path on the device's disk, as the person's
  `put` does.
- **Joining** an offered space of an application writes the account's
  space node only: the question of naming one's hosts there (D75) is not
  asked, and the reach node is left unset.
- **One document, one space at a time** (D105). A document with field 3,
  7 or 8, or a place that is not a kind of its own, is malformed, and a
  program that gives one in `hello` is refused. A program gives the
  documents it implements, each an application of its own; what it may
  write in a space is checked against that space's document alone, and
  what it reads is typed by its own copy of the space's document, or else
  by the space's document node. No child document node is ever written.
- **Approvals name a space** (D105). Field 4 of an account approval node
  is the space's id. `approve` takes `application` (argument 3) and asks
  the person which of their spaces of it, joined and not left, and not
  approved as asked already, to approve; with none, nobody is asked and
  nothing is answered. A program that sends only `family` (argument 1) is
  answered nothing. `new-space` asks every time, and its yes approves
  the new space, to change it. `hello` gives `approved` as `{2: change,
  3: space handle}`, field 1 no longer used. An approval 0.1.29 wrote
  names an application in field 4: it covers nothing, and `approvals`
  says so in `covers`.
- **The picker is the window's** (a reading; the interface's tables have
  no field for it): `app-questions` gives a `space` question its choices
  in `spaces` (*app space*: `name`, `space`), and `app-answer` names the
  one picked in `space` (argument 5). A yes without `space` approves the
  one space listed where there is only one, as a window made before this
  sends; otherwise it is refused, saying to choose. `cardinal approve
  --space`. The interface says `api` 4 for these.
- **Not decided: the calendar's document.** `basics/calendar.md` on
  `simplify` still gives the calendar's document a field 8 (`en`), which
  D105 makes malformed. `cardinal-calendar` gives its document without
  it, so its name changed: a calendar space started before is of an
  application no program here implements, and is shown as one.
- **Sequence numbers** count the entries this device took since the
  service started, above a base that rises with each start, so one from
  before a restart is answered whole.

## Link (`spec/link.md`)

Deviations:

- **Deviation: a data packet carrying a `rekey` frame is up to 1224 bytes,
  not 1200.** An ML-KEM-768 public key is 1184 bytes, so a `rekey` frame
  encodes to 1190 bytes, which does not fit in the 1168 bytes of plaintext
  a 1200-byte data packet allows. The packet carrying it holds nothing else
  (at most a small ack) and is at most 1224 bytes, which with the 8-byte
  relay header is exactly the 1232-byte carrier limit
  (`packet::DATA_MAX_LEN_REKEY`). Every other data packet stays within
  1200. The spec should either raise the data limit to 1224 or split the
  key across two frames.
- **Deviation: a device without an identity sends an empty `device proof`
  frame `{0: 14}` instead of omitting it.** The spec omits the proof in
  invitation sessions whose invitee has no identity; but a receiver cannot
  tell "no proof will come" from "the proof is late" (on UDP the proof and
  the following `rekey` travel in different packets, since together they
  exceed a packet). An empty proof is explicit, keeps "device proof first"
  true for every session, and is accepted only in sessions opened with a
  secret (or the restore case) whose expectation names no identity.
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
- **No cookies** (D103, `link.md#silence`). mac2 is written as 16 zero
  bytes, and an initiation or a response with anything else there is
  dropped before anything else is looked at, from a key this device knows
  as from any other. A packet of type 3, the cookie reply, is dropped as
  any packet of a type nobody defined. Nothing counts initiations or
  answers them under load (`tests/endpoint.rs`,
  `a_handshake_with_a_mac2_is_dropped`). 0.1.29 sent a cookie reply only
  past 200 initiations a second, and never to its own person's devices in
  practice, so the two still meet.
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
- **Ack ranges.** Ranges are listed from the largest counter down. For
  each `{1: gap, 2: length}`, `gap` is the number of unacknowledged
  counters between the previous range (or, for the first range, the
  largest counter plus one) and this range, and `length` the number of
  acknowledged counters in it. Unlike QUIC, neither is stored minus one;
  the first range always has gap 0.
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
  finished resets it with reason 0.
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
- **Reading: an invitation's session beside an ordinary one** (the spec
  is silent; needs the author's word). Two contacts with a session open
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
  challenge there (retried up to 3 times, a second apart); the session
  moves when the response arrives from that path. `observed address` is
  sent once when the session is established and after each move.
- **Idle and keepalive.** The idle timeout sends a `close` frame. The
  keepalive interval is a per-endpoint setting (off by default).
- **Unanswered pings (the spec is silent).** A session with keepalive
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

Not implemented yet (the next milestone):

- Multiple simultaneous paths, choosing the path by smoothed RTT, and
  duplicating real-time traffic across paths. A session uses one validated
  path at a time.
- Delivery tokens as a secret source, and the restore case beyond the
  `allow_restore` switch (`prove` is not implemented at this layer). With
  no public service (D103), restore is the one case where a host takes a
  handshake from an unknown key with no secret (`Admission::Restore`).
- Local radio carriers.

## Contact (`spec/contact.md`, `spec/hosts.md#local-discovery`)

- **Spec bug: the example code is not made of BIP-39 words.**
  `4-amber-harbor-quiet`: "amber" and "quiet" are not in the BIP-39
  English list (only "harbor" is). Codes here use only list words, e.g.
  `4-anchor-harbor-quit`; the parser rejects other words. Parsing accepts
  any case and spaces or hyphens between the parts.
- **The session identifier takes no address** (ASK 6 = b, now in
  `contact.md`): each attempt starts with the typer's `{0: 4, 1: r}` and
  the shower's answer, 16 random bytes each, and the session id is
  `BLAKE3("cardinal 1 pair" || varint(channel) || shower's r || typer's
  r)`, on every carrier. A start is no guess: the shower keeps the last 16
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
  empty associated data. The info message (it carries a full link key) is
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
  - **Spec gap: the purpose `presence`** is not in `crypto.md`'s table of
    derivation purposes. It is used as `hosts.md` writes it,
    `derive("presence", secret)`, context `cardinal 1 presence`, and is
    left out of `Purpose::ALL` and the derivation vectors until the table
    has it.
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
    context `cardinal 1 one-time`, and like `presence` kept out of
    `Purpose::ALL` and its vectors until published.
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
    kept out of `Purpose::ALL` and its vectors like `one-time`), so it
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
- **Invitations.** The `uses` field is omitted when it is 1 (the default).
  Base32 is RFC 4648 lowercase without padding; decoding accepts any case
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
  nothing opens and that clearing again finishes.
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
  demand most indexes are missing, so there it can only count.

- **What a flush promises** (`profiles.md#mapping-to-a-disk-guidance`). An
  `fsync` through the mount flushes the staging file and, the first time
  or when anything recorded changed, appends a record to `staging/journal`
  (the path, the staging file, the mode, the node and the versions it was
  written over), flushed with the staging directory; `fsyncdir` writes the
  journal again from where everything recorded is now. A mount starting up
  takes up every staging file the journal names: as an edit of its node
  over the recorded versions, so a version from elsewhere is kept beside
  it, or as a new file at its path (`name (recovered)` if the name is
  taken). It writes the journal again naming what it took up, and removes
  staging files nothing names. An unmount that cannot commit names every
  dirty staging file in the journal and keeps it. Staging file names carry
  a random part, so a restart never reuses one. Writes never flushed are
  lost in a crash, as on a disk. A crash between a commit and the journal
  being written again can bring a new file back once more, as `name
  (recovered)`: a duplicate, not a loss.
- **Dropping a chunk** (`blobs.md#dropping-a-chunk`). Only this person's own
  devices with full retention are checked, through the copy-check sessions
  (`copies.rs`); storage hosts are not asked yet, so a person whose only
  full holder is a host keeps everything on an on-demand device. The check
  fetches each chunk back, 16 at a time. What could not be dropped is in
  `cardinal status` under `old.only_here`, and `old.unchecked` says no full
  holder was reachable; `cardinal free-space` says either. No client shows
  them yet.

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
    settled from here: renaming the copy onto the file fails with
    `EACCES`, as deleting the copy does, and the commit path leaves such a
    settle out.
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
- **Settling a conflict of three or more versions.** Deleting one conflict
  copy writes a `set` of the main version, which also drops the other
  copies (they remain in history). A `set` cannot keep two of three values.
- **Not implemented: `rotate_after`.** No epoch is started for the number of
  entries written under one (`spaces.md#when-to-rotate`, a SHOULD).
- **Retired and lost devices.** `cardinal remove-device` treats a device as
  retired (`spaces.md#authors`): it syncs with every device it can reach,
  the one going away first, and witnesses what that device wrote. With
  `--lost` it witnesses nothing, and the removal's parents leave out what
  the key wrote that no other key built on (`identity.md`). Three things are
  not implemented yet: showing the person those entries to choose from, the
  `keep` op from the command line, and showing the keys a removed key added,
  which identity.md requires when writing a removal.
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
  - **What one changed key costs.** A device records what *it* holds when
    an epoch reaches it, not what the epoch's writer held. If the writer
    wrapped for a member's new key and this device hears of that key only
    afterwards, it starts another epoch for a change the current one
    already has. Counted in a group of ten with one device each, where
    one member's key changes and every device writes once after it hears
    (`core.rs`, `what_one_changed_key_costs_in_epochs`, ignored): one
    epoch of ten wraps where every device hears before the new epoch
    reaches it; ten epochs, a hundred wraps, where the new epoch reaches
    each device before it hears; and between two and eight epochs, seven
    at the median, over twelve orders drawn at random.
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
  space, by references found by their shape; eviction under on demand
  stays the files'. `space-usage` counts each space's live, history-only
  and log bytes for what this device holds; `full` there is the device's
  retention.
  The period counts from when this device first saw a blob stop being
  current (`old-versions.json`), not from entry times, which are other
  devices' clocks. Only objects reachable from an expired blob and from
  no current or kept one are deleted; objects no blob names are left
  alone, and nothing stored or read in the last hour is deleted.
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
  mode in conflict with the value this device had seen, which a file shows
  as no mode). A delete of something changed elsewhere unseen, or of a
  folder with something changed beneath it unseen, is a `delete` beside:
  it deletes nothing and flags the node delete conflict, whatever beneath
  it was untouched (a delete that yields would have taken that). **Readings:**
  where the version this device had seen is still a value beside the unseen
  one (two that were in conflict), the `set` beside leaves it too, a
  conflict of three. (Before, such ops went in an entry of their own with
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

The first step of sharing: two people connect and talk. Much of what the spec
asks for around that is not built yet.

### Accepting an invitation (`contact.md#accepting`)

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
  them by the name the invitation was meant for or else the one they
  suggest, counts the use, says `done`, and forgets the space it made:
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
  node holds the name, trimmed; an empty one is not written. Whoever invites
  is still not asked for a petname (below): their device records the name
  the invitation was meant for, where it has one, and otherwise the name
  the other suggests. Field 12 is what they suggest, either way. `watch`
  tells event 3, `new contact`, on each device that ran the exchange, with
  the name recorded, `suggested`, and on the inviter's `meant_for`; a
  window shows "You meant this for Bob. They call themselves Thunder."
  where the two differ. That event is kept as `reached` is (below):
  `contacts`, with `own` and `suggested`, is what lasts, and it does not
  say that the name came from the invitation. A contact reached again
  (D109) keeps its name.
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
- **The private read position** (core 1a6f754): with markers off,
  `mark-read` sets field 6 of the account's node for the space (made if
  there is none) to the last message read, and answers `{marked: false,
  kept, why}`. `unread`, in `conversations` and `groups`, counts from the
  marker and from every value of field 6 together: a message is read if
  either comes after it. A client withdraws a notice when another device
  of the person's moves it, from the `changed` event and the new count.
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
- **A contact made before field 12 was kept** is introduced, and offered to
  a group, under the petname, which began as the name they suggested.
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
  person busy, and nothing rings; `profiles.md#calls-guidance` sets no limit. A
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
    v0.1.27's), which moves forward with each release: written from the
    released source with `CARDINAL_API_TABLES=<file> cargo test -p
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
    node's own; every record, event and frame; each field's number, name,
    type, whether optional and whether gone), with its text rendering by
    the export's own names beside it, `interface.txt`; both are written by
    `CARDINAL_INTERFACE_EXPORT=write cargo test -p cardinal-interface --lib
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
    (`CARDINAL_API_TABLES=<file> cargo test -p cardinal-interface --lib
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
    given as bytes; `accept` with a `name` of spaces answers that name,
    while the contact it made reads back by the name the invitation
    suggests (a blank petname is none), not their own. One reply differs,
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
    cannot happen. A change of guardians names its entry by all 32 bytes in
    `guardians` and by its first eight in `guarding`, in one record
    (`guardian change`, field 11), so typed that field is bytes of any
    length. `recover-start` names an `identity` given as bytes that is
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
  - **The oldest service a client works with** is `MIN_SERVICE`, 0.1.27,
    in the export as `min_service`, and `new_enough` compares `hello`'s
    `version` with it strictly: three decimal numbers with no leading zeros
    and nothing before them (`v0.1.27` is refused), then nothing or a
    semver pre-release, which comes before its release (`0.1.27-rc1` is
    older than 0.1.27); anything else is not new enough. The service says
    its package's version, three numbers.
  - **What the last release always sent stays always sent.**
    `tests::what_the_last_release_sent_always_is_still_sent_always` holds
    every field of the last release's tables that is always sent to stay
    always sent, by the same number, name and exact type, against
    `crates/interface/src/released-always.txt` (written with
    `CARDINAL_API_RELEASED=write cargo test -p cardinal-interface --lib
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
    (`host`'s field 4; field 2, text, is no longer used), and
    `restore-from-host` takes it as bytes (argument 4); the command line
    writes and reads it as the sheet does (`hosts.md#restore`).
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
  is shown as `unknown`. Join requests and `for` are not implemented, and
  `uses` is always 1. An invitation lasts 30 days, by the clock of the device
  that made it, which is this software's local policy.
- **An invitation node also says how its user will be regarded**, in fields 6
  and 7 as a contact node does, which `profiles.md#account` does not list.
- **Whoever invites is not asked for a petname.** `contact.md#accepting` has
  each device ask its person. The inviter's device records the name the
  invitation was meant for (D110), or else the name the other person gave in
  `hello`, from their self node, as the petname, and the latter as field
  12, and its person can change or clear it afterwards with `contact`. The
  one accepting takes the invitation's suggested name as the petname unless
  they give another (`cardinal accept --name`), so a contact starts with a
  petname of the person's own (`own` true) either way. A new name another contact already has is
  refused, where `contact.md#who-a-person-knows` asks for a warning, because the
  command line finds people by name.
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
- **Spec gap: which identity's log comes first.** `contact.md#accepting` has
  both sides reconcile logs before `genesis`. Here the inviter fetches the
  invitee's log before creating the space, and the invitee fetches the
  inviter's after receiving `genesis`.
- **Spec gap: the conversation is not its creator's alone.** `profiles.md`
  makes messages, reactions and read markers author-owned, but not the
  conversation node, so a contact can delete it, which hides every
  message until it is restored. Moved, it is the conversation still.
- **Groups are made with an owner and writers only.** Nothing makes anyone
  an admin or a reader. A group is offered only
  to the creator's or an admin's contacts, since the offer goes in a
  relationship space. Software does not warn when a refused identity is
  added to a group with this person (`contact.md#who-a-person-knows`), and
  members who are nobody's contact here are shown by the name the group
  gives them, with no warning when it matches someone else's. Groups are
  not in the one folder.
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
  is found the same way where the account does not name one yet. A space
  a contact offers with the account or the relationship profile is still
  fetched and held, as any offered space is until it is opened and its
  profile is known. It is then never shown as an offer, cannot be joined,
  and nothing is written in it; nothing removes it from the disk.
- **Refuse is for contacts.** `member seen` nodes do not exist yet. Nothing
  warns when someone refused is added to a group with this person, except
  where their hosts are named there ([Hosts](#hosts-spechostsmd), "Whoever
  is added later, or refused while there"). A host revokes its tokens for someone
  refused as soon as the account space reaches it, wherever the refusal was
  made, and gives them new ones if it is taken back.
- **A contact can fill a disk.** A device stores an entry before it judges it,
  so a contact, or a host someone fetches from, can send junk that is kept. A
  token holder cannot: a host takes no objects from one, and nor does a device
  from someone using an invitation. The same goes for identity logs, and there
  it costs more: junk in a log travels to its owner and their contacts, and
  evaluating a log is quadratic in what it holds (a minute at 2000 entries).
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

### A group's settings (D101, `profiles.md#group`, `state.md#operations`)

- **What does not count is still an op of its entry** when the entry is
  accepted for state or not: one that names a node that does not exist, a
  field key too large, or an author-owned node of somebody else's makes the
  whole entry one that is not accepted, whether or not it would count.
- **A `create` whose fields do not count** makes a node that is not
  author-owned either, as it has no field 15; and its field 3 (kind 1) does
  not count with the rest, though any `set` of it does.
- **The fields a successor's genesis sets again** are those of every member
  node it carries, the deleted ones too, which an admin there can restore.
- **Of two member nodes for one person**, the one read is the one with the
  smaller id, as before. Nothing in the specification says which; a `move`
  must not change it.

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
  this service does not do; and what becomes of a call under way when its
  group is succeeded, beyond noting it for the successor when it ends.

## Hosts (`spec/hosts.md`)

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
  with the identity log's link key. A grant to itself that 0.1.29 wrote
  is read the same way while its device's node has no endpoints, and the
  device itself writes its node from it, and deletes it, at start
  (`host::migrate_own_grant`; written once, nothing after). It holds spaces as any of the person's devices does, under
  their space ids, not random labels, and it can read them. Hosts that
  cannot read what they store are not implemented.
- **A host's mailbox has one quota, set in the code:** 256 envelopes
  waiting and 1024 deposits a day per token, kept 30 days. A grant to a
  contact carries its one quota in field 9 (D107); one 0.1.29 wrote, with
  classes in field 4, is read with its first class as the quota, and
  field 4 is never written. `register` sends no class. `usage` is served
  and nothing asks for it.
- **A host collects its own mailbox.** It is one of the owner's devices, and
  what it takes in reaches the others by sync, so they do not poll it, which
  costs a device on a metered connection nothing. `fetch` and `ack` are served
  for the day a host is not its owner's, and nothing else uses them yet.
- **An envelope says nothing of who left it, but its session has a key.** A
  depositor sends no device proof, so a host does not learn the identity. It
  does see the device's static key, the same each time, so a host run by
  someone else could link deposits. This matters only once such hosts exist.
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
    `share` false, `group-join` with `reach` false, or joining with a
    host and no yes) is noted on the device (`pending-no.json` beside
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
  - **Unasked, a host names itself** where the person is in the space,
    every other member is a contact (a trusted one, for a device that
    named itself, D72), and the account says neither "no hosts here" nor
    "not this host here" for it: in a relationship or a group alike, and
    to an empty list too. A list never set is the joining, and names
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
    again only from the next address, and only where every other member
    is trusted.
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
      `CARDINAL_TEST_ROUTER_MAC` (or `none`), beside
      `CARDINAL_TEST_GATEWAY`.
  - **Told apart by an account setting** (a reading; D107 leaves no
    field for it). The device node says only that a device is a host;
    a host by the person's act also has the account setting `restore
    point <device key in hex>`, true, written and deleted with it, and is
    read as serving storage. A host without it is one that named
    itself: named unasked only among trusted contacts, by whichever
    device sets the list, and not on the recovery sheet. A grant 0.1.29
    wrote tells them apart as it did, by storage. Needs the author's
    word: the specification keeps both kinds and no longer says how a
    device tells another of its person's apart.
  - **"Never where its person said no"** (D75) is the account's record:
    a device that named itself adds itself unasked wherever every other
    member is trusted and the record says no no, to an empty list too.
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
  - **Not in the text: where a member stops being trusted,** a device that
    named itself gives that space no new address or token: where it
    would, it takes itself out instead. While nothing changes its entry
    stays, as the person's agreement does.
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
  - **A host name is kept and shown, and never dialled** from a grant or a
    reach list: only `cardinal restore` resolves one.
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
  resolve or gives nothing (`resolved::lookup`): for addresses the person
  gave by name, and for `restore-from-host`. Names in a host's endpoints
  are still not dialled ([above](#hosts-spechostsmd)).
- **Rendezvous and relay with a token are a host's, for its own person.**
  Every device of a person offers both to the others, host or not, as D49 has
  it, and a host serves trusted contacts with the token their reach node gives.
  Trusted contacts are not hosts for each other: there are no grants to another
  identity.
- **Rendezvous and relay answer with codes the spec does not list.**
  `hosts.md#service-messages` has 1 not permitted, 2 full, 3 unknown and 4
  malformed. Here 4 means a device that is not present, and 5 one that will
  not relay (on battery) or a token holder asking again within a second, and a
  request missing a field is answered 3.
- **A token's relay counts nothing.** There is one quota, so relayed bytes
  count against no limit. What bounds a holder is the four sessions a token may
  hold, and a device's agreement.
- **A trusted contact may use a token on the session it has.** The link keeps
  one session between two devices, so a contact connected to the host directly
  asks there, with the token in the request, instead of opening another.
- **Which devices refuse to relay.** `hosts.md#help-from-a-persons-own-devices`
  asks a device on battery or a metered connection to. Here one on battery
  does. Nothing here can tell that a connection is metered.
- **One path at a time.** A relay is meant to be another path of a session,
  abandoned when a direct one validates. Here a direct session replaces the
  relayed one, which `link.md#identity-binding` allows, and a device looks for
  one once a minute.
- **A host's address must be a literal to be used day to day.** Devices dial
  the addresses in a grant, but never a name in one: names are for the
  recovery sheet. A device that reaches none of its own devices, because they
  have all moved, waits to meet one on a local network.
- **Storage ops.** Only `prove` (op 5). `drop` and `list` are answered
  with error 3, unknown, and so are ops 3 and 4, retired (D103). A host
  serves its sets and chunks to its owner's devices only.
- **Restore step 5 differs.** A restoring device does not list labels and
  open sets itself. Once it has added itself to the log it reconnects as one
  of the person's devices, and the host's ordinary sync brings every set.
  That needs a host that is one of those devices.
- **A session that proves the root key** may sync only the identity log,
  though `hosts.md#restore` calls it an owner session: that is all the steps
  need, until the device reconnects as itself.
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
- **Only the files space.** Checks sample it alone: what its folder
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
