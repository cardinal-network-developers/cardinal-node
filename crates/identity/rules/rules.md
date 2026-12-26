# Authority rules

Status: draft. **Normative.** These rules define which identity entries and
which space entries are valid, which keys are in effect, who is a member of
a space, which space succeeds it, and when an identity is frozen.
[identity.md](../spec/identity.md) and [spaces.md](../spec/spaces.md)
explain them in prose; where the prose and these rules disagree, these rules
win.

They are written as a small logic program, so that two properties can be
checked by machine instead of argued:

- **A unique answer.** The program is *stratified*: it is divided into
  layers, each layer only adds facts, and a rule may say "not" only about
  facts from an earlier layer. A stratified program has exactly one result
  for any set of entries, whatever order they arrived in. The checker in
  [check.py](check.py) verifies this for the rules below.
- **No hidden clock.** The inputs are facts about entries and nothing else.
  No input depends on when or in what order a device received anything.

## Notation

A rule `head :- a, b, not c.` means: `head` holds whenever `a` and `b` hold
and `c` does not. Names starting with a capital letter are variables.
`count{G : p(G), q(G)} >= T` counts the distinct `G` for which the listed
facts hold. `X != Y` and `P < 3` compare values. `%` starts a comment.

`@input` lists the facts computed directly from entries (defined in the
tables below). `@stratum` starts a layer. A predicate is defined in exactly
one layer. Positive uses may refer to the same or earlier layers; `not` and
`count` only to earlier ones.

The reference implementation is [datalog.py](datalog.py) (about 300 lines)
and the inputs are computed by [world.py](world.py).

## Identity logs

### Inputs

All facts are about the entries of one identity log, except `confirm_ok`,
which comes from guardians' logs, never from that log itself: nobody guards
themselves.

| Fact | Meaning |
|---|---|
| `entry(E)`, `genesis(E)` | E is an entry of the log; E is its genesis, which has one root and one `set_recovery`: any other is malformed ([identity.md](../spec/identity.md#operations)) and begins no log, so no rule asks |
| `anc(A,B)`, `ae(A,B)` | A is an ancestor of B; A is B or an ancestor of B |
| `conc(A,B)` | A and B are concurrent |
| `later(A,B)` | B comes after A in log order |
| `signer(E,K)` | E is signed by key K, of an algorithm the device's software has. An entry has one signer: its id covers it ([encoding.md](../spec/encoding.md#signed-objects)) |
| `unknown(K)` | an `add_key` of this log names K with an algorithm (field 7) the device's software does not have. A key's fingerprint covers its algorithm, so a key has one. Never a root: a root's algorithm is fixed ([D183](../decisions.md#d183-roots-are-fixed-device-keys-are-swappable)) |
| `unsigned(E,K)` | E's signature record names K, and `unknown(K)`: the device cannot check the signature, so E has no `signer` fact. Its ops are read as any are |
| `add(E,K,P)` | E contains `add_key` of K with power P (1 device, 2 admin, 3 root) |
| `readd(E)` | E contains `add_key` of a key already named in E's causal past, by an `add_key` or as a recovery's new root; a key of an algorithm the device lacks is never counted so, since it cannot check the proof of the earlier naming |
| `rem(E,K)` | E contains `remove_key` of K |
| `selfrep(E,R,N)`, `is_selfrep(E)` | E is a root replacement: signed by R, its ops are exactly `add_key` of root N and `remove_key` of R, and at most one `set_protocol` |
| `badops(E,P)` | E contains an op that a key of power P may not perform ([table](../spec/identity.md#operations)), one not written as the table says (no power may sign it, and it names no key and decides nothing), or one the table does not define; adds a key at a power above P or a root; contains `readd`; or is a decision. It is not asked of a genesis, in which such an op does nothing. `endorse` and `confirm` need root power ([D186](../decisions.md#d186-guardians-sign-with-their-personas-root)); `set_protocol` needs admin power; `add_space_key` needs admin power, or to name the key that signs E, and is alone in E. Whether a removal goes down in power is decided by the rules (`bad`) |
| `policy(E)` | E carries `set_recovery` |
| `change(D,P)` | D is a `set_recovery` after genesis, naming P as the policy it changes |
| `guardian(P,G)`, `threshold(P,T)`, `unguarded(P)` | the guardians and threshold of policy P; P names no guardians. The log holds [commitments](../spec/identity.md#hidden-guardians); a verifier learns G when G's confirmation reveals the salt, and a confirmation that does not open a commitment counts for nothing, so the model names guardians directly |
| `majority(P)`, `bad_policy(P)` | P names guardians and its threshold is more than half of them and no more than all; P names guardians and its threshold is not |
| `ctrl(P,R)` | P names no guardians and R controls it: the genesis root for the genesis policy, otherwise field 8 |
| `recover(D,N,P)`, `keeps(D,K)` | D is a `recover` naming new root N under policy P; it keeps key K |
| `bad_decision(D)` | D is a decision after genesis that is not alone in its entry, or a `recover` naming a key already named in its causal past |
| `confirm_ok(G,D)` | guardian G has a valid confirmation of decision D (below) |
| `confirm_held(G,D)` | guardian G has a confirmation of decision D that the device cannot judge: it holds G's log unjudged as of that confirmation (below) |
| `sek(E)` | E contains `set_encryption_key` |

**Confirmations.** A confirmation is an entry in the *guardian's own*
identity log. `confirm_ok(G,D)` holds if some entry `C` of G's log names
`D`, and `C` is valid and G is not frozen when G's log is evaluated over
`C`'s causal past. That past is strictly smaller than the set being
evaluated, so this recursion always ends, even when two people guard each
other. A confirmation is judged as of when it was made, and nothing later
in the guardian's log changes it: not a removal of the confirming key, and
not the guardian being frozen. Votes are counted per guardian, not per key.
A device that holds G's log unjudged over `C`'s causal past (`unjudged`
below) cannot say whether `C` counts: that is `confirm_held(G,D)`, and it
holds this log too.

**Algorithms a device lacks.** A device or admin key's `add_key` names its
algorithm. A device whose software lacks it judges the log as if that key
signed nothing (`unsigned` in place of `signer`), and holds the log
unjudged (`unjudged`) when that could change the result: when an entry
adding such a key is valid, an admin's entry removing one is valid, a
recovery in effect keeps one, a guardian decision whose signature it
cannot check is in effect, or a guardian's confirmation comes from a log
it holds unjudged. Otherwise its result is
the one a device that has the algorithm reaches: the fuzzer checks this
(property L).

### Rules

```datalog
@program identity

@input entry/1 genesis/1 anc/2 ae/2 conc/2 later/2 signer/2
@input add/3 readd/1 rem/2 selfrep/3 is_selfrep/1 badops/2
@input policy/1 change/2 guardian/2 threshold/2 unguarded/1 majority/1 bad_policy/1 ctrl/2
@input recover/3 keeps/2 bad_decision/1 confirm_ok/2 sek/1
@input unknown/1 unsigned/2 confirm_held/2

% ---- Layer 1: shapes. Facts read straight off the entries.
@stratum shape
power0(K,P) :- add(E,K,P), not readd(E).
% a recovery names a power, a root and a key only for the key that signed it
power0(N,3) :- recover(D,N,P), signer(D,N).
ambiguous(K) :- power0(K,P1), power0(K,P2), P1 != P2.
under(D,P) :- change(D,P).
under(D,P) :- recover(D,N,P).
replaced0(R,X) :- selfrep(Y,R,N), anc(Y,X).
root_add_entry(R,G) :- genesis(G), add(G,R,3).
root_add_entry(N,Y) :- selfrep(Y,R,N).
root_add_entry(N,D) :- recover(D,N,P), signer(D,N).
% who may change a policy that names no guardians: the root it names as
% controller, and each root that replaced that one in turn
croot(P,R,X) :- ctrl(P,R), ae(P,X).
croot(P,N,X) :- selfrep(Y,R,N), croot(P,R,Y), anc(Y,X).
named_in(K,X) :- add(E,K,Q), ae(E,X).
named_in(N,X) :- recover(D,N,P), signer(D,N), ae(D,X).
rem_in(K,X) :- rem(Y,K), anc(Y,X).
% the key a decision's signature record names, checked or not: guardians, or
% a controller, decide, so a decision is judged by whom it claims
claims(D,K) :- signer(D,K).
claims(D,K) :- unsigned(D,K).

% ---- Layer 2: votes. Powers, who signed what, how many guardians agreed.
@stratum votes
kpow(K,P) :- power0(K,P), not ambiguous(K).
kept_key(D,K) :- keeps(D,K), kpow(K,P), P < 3.
bad(X,P) :- badops(X,P).
% removals go strictly down
bad(X,3) :- rem(X,K), kpow(K,3), not is_selfrep(X).
% a device cannot check the proofs that give a key of an algorithm it lacks
% its power, so an admin's removal of one is judged as of a device key
bad(X,2) :- rem(X,K), kpow(K,Q), Q >= 2, not unknown(K).
votes(D) :- under(D,P), majority(P), threshold(P,T),
            count{G : guardian(P,G), confirm_ok(G,D)} >= T.
signer_ok(D) :- recover(D,N,P), signer(D,N).
signer_ok(D) :- change(D,P), majority(P), claims(D,K), named_in(K,D), not rem_in(K,D),
                not replaced0(K,D).
signer_ok(D) :- change(D,P), unguarded(P), claims(D,R), croot(P,R,D), not replaced0(R,D).
approved(D) :- votes(D).
approved(D) :- change(D,P), unguarded(P).

% ---- Layer 3: guardian decisions in effect.
@stratum decisions
live(P) :- genesis(P), policy(P), not bad_policy(P).
live(D) :- change(D,P), in_effect(D).
in_effect(D) :- under(D,P), live(P), anc(P,D), signer_ok(D), approved(D),
                not bad_decision(D), not bad_policy(D).
replaced_policy(P) :- change(S,P), in_effect(S).

% ---- Layer 4: evidence that guardians decided both ways.
@stratum taint
tainted(D1) :- in_effect(D1), in_effect(D2), under(D1,P), under(D2,P), conc(D1,D2).
tainted(D) :- in_effect(S), change(S,P), in_effect(D), under(D,P), anc(S,D).
chg_in(P,Y) :- change(S,P), in_effect(S), ae(S,Y).

% ---- Layer 5: what recoveries remove. A tainted decision stays in effect,
% and freezes the identity, but is not applied.
@stratum recovery
applied(D) :- in_effect(D), not tainted(D).
rec_removes(D,K) :- applied(D), recover(D,N,P), add(E,K,Q), ae(E,D), K != N,
                    not kept_key(D,K).
rec_removes(D,K) :- applied(D), recover(D,N,P), recover(D0,K,P0), applied(D0),
                    anc(D0,D), K != N.
kept_over(Y,K) :- rem(Y,K), kept_key(D,K), applied(D), ae(Y,D).
% a recovery keeps keys, not work done without knowledge of it
rec_conc(X) :- applied(D), recover(D,N,P), conc(X,D).
gone3(R,X) :- replaced0(R,X).
gone3(K,X) :- rec_removes(D,K), anc(D,X).
revoked3(X) :- signer(X,K), rec_removes(D,K), not ae(X,D).
revoked3(X) :- signer(X,R), selfrep(Y,R,N), Y != X, not ae(X,Y), not is_selfrep(X).
% what an applied recovery has settled
rec_past(X) :- applied(D), recover(D,N,P), anc(X,D).

% ---- Layer 6: roots.
@stratum roots
root_in(R,X) :- genesis(G), add(G,R,3), anc(G,X), not bad_policy(G).
root_in(N,X) :- selfrep(Y,R,N), valid3(Y), anc(Y,X).
root_in(N,X) :- recover(D,N,P), applied(D), anc(D,X).
valid3(G) :- genesis(G), not bad_policy(G).
valid3(X) :- signer(X,R), kpow(R,3), root_in(R,X), not gone3(R,X), not revoked3(X),
             not rec_conc(X), not bad(X,3).
root_added(R) :- genesis(G), add(G,R,3), not bad_policy(G).
root_added(N) :- selfrep(Y,R,N), valid3(Y).
root_added(N) :- recover(D,N,P), applied(D).
root_removed(R) :- selfrep(Y,R,N), valid3(Y).
root_removed(K) :- rec_removes(D,K), kpow(K,3).

% ---- Layer 7: contests. More than one root is in effect.
@stratum contest
root_eff(R) :- root_added(R), not root_removed(R).
contested :- root_eff(R1), root_eff(R2), R1 != R2.
% while contested, the contestants' ops other than root replacements wait
suspended(X) :- contested, signer(X,R), root_eff(R), not is_selfrep(X).
after_fork(E) :- sek(E), contested, root_eff(R), root_add_entry(R,Y), not ae(E,Y).
% the contest's cut: the root replacements in effect that fork, since the
% latest recovery
fork(Y) :- contested, is_selfrep(Y), valid3(Y), is_selfrep(Y2), valid3(Y2), conc(Y,Y2),
           not rec_past(Y).

% ---- Layer 8: root ops in effect, and admin removals.
@stratum rootops
rop(X) :- valid3(X), not suspended(X).
adm_rm(K,Y) :- rem(Y,K), kpow(K,2), rop(Y), not kept_over(Y,K).
adm_rm(K,D) :- rec_removes(D,K), kpow(K,2).
gone2(K,X) :- adm_rm(K,Y), anc(Y,X).
revoked2(X) :- signer(X,K), adm_rm(K,Y), not ae(X,Y).

% ---- Layer 9: admins.
@stratum admins
adm_in(K,X) :- add(E,K,2), rop(E), anc(E,X).
adm_in(K,X) :- add(E,K,2), valid2(E), anc(E,X).
adm_in(K,X) :- kept_key(D,K), applied(D), kpow(K,2), anc(D,X).
valid2(X) :- signer(X,K), kpow(K,2), adm_in(K,X), not gone2(K,X), not revoked2(X),
             not rec_conc(X), not bad(X,2).

% ---- Layer 10: device removals.
@stratum device_removals
dev_rm(K,Y) :- rem(Y,K), kpow(K,1), rop(Y), not kept_over(Y,K).
dev_rm(K,Y) :- rem(Y,K), kpow(K,1), valid2(Y), not kept_over(Y,K).
dev_rm(K,D) :- rec_removes(D,K), kpow(K,1).
gone1(K,X) :- dev_rm(K,Y), anc(Y,X).
revoked1(X) :- signer(X,K), dev_rm(K,Y), not ae(X,Y).

% ---- Layer 11: devices.
@stratum devices
dev_in(K,X) :- add(E,K,1), rop(E), anc(E,X).
dev_in(K,X) :- add(E,K,1), valid2(E), anc(E,X).
dev_in(K,X) :- kept_key(D,K), applied(D), kpow(K,1), anc(D,X).
valid1(X) :- signer(X,K), kpow(K,1), dev_in(K,X), not gone1(K,X), not revoked1(X),
             not rec_conc(X), not bad(X,1).

% ---- Layer 12: keys, policies, freezing.
@stratum keys
valid(X) :- rop(X).
valid(X) :- valid2(X).
valid(X) :- valid1(X).
key_added(K,E) :- add(E,K,P), kpow(K,P), P < 3, rop(E).
key_added(K,E) :- add(E,K,P), kpow(K,P), P < 3, valid2(E).
key_added(K,D) :- kept_key(D,K), applied(D).
removal(K,Y) :- adm_rm(K,Y).
removal(K,Y) :- dev_rm(K,Y).
removed(K) :- removal(K,Y).
removed_at(K,H) :- removal(K,Y), ae(Y,H).
current_policy(P) :- live(P), not replaced_policy(P).
% F1: guardians who decided both ways
frozen :- tainted(D).
% F2: a root contest that no guardians can settle: the controller of a policy
% naming no guardians replaced itself twice, concurrently, and on both sides
% that policy was still in effect
unsettled(Y1,Y2) :- live(P), unguarded(P), selfrep(Y1,R,N1), selfrep(Y2,R,N2), conc(Y1,Y2),
                    croot(P,R,Y1), croot(P,R,Y2), not chg_in(P,Y1), not chg_in(P,Y2).
frozen :- unsettled(Y1,Y2).
sek_ok(E) :- sek(E), valid(E), not after_fork(E).
newer_key(E) :- sek_ok(E), sek_ok(E2), later(E,E2).

% ---- Layer 13: results.
@stratum outcome
effective(K) :- key_added(K,E), not removed(K).
effective_at(K,H) :- key_added(K,E), ae(E,H), not removed_at(K,H).
% a frozen identity has no current encryption key: nothing is sealed to it (D154)
current_key(E) :- sek_ok(E), not newer_key(E), not frozen.
% the cut of an ambiguous identity: the last agreed state, the entries at
% which its claims part. A head is before the cut if none of them is in its
% causal past. For a decision under a policy already replaced, that is the
% decision alone: the change in its past is agreed by both claims
ambiguous_id :- contested.
ambiguous_id :- frozen.
cut(Y) :- fork(Y).
cut(D) :- tainted(D).
cut(Y) :- unsettled(Y,Y2).
past_cut(H) :- cut(C), ae(C,H).
% a key of an algorithm the device lacks could change the result: the device
% holds the log unjudged, and relies on nothing above
unjudged :- unknown(K), add(E,K,P), valid(E).
unjudged :- unknown(K), keeps(D,K), applied(D).
unjudged :- unsigned(D,K), in_effect(D).
unjudged :- unknown(K), rem(E,K), valid2(E).
unjudged :- confirm_held(G,D).
```

### Reading the rules

- **Layers follow authority.** Powers and guardians' decisions (layers 1–3)
  depend only on guardians' confirmations and on the shape of entries.
  Evidence that guardians decided both ways (4) depends on decisions. Roots
  (6) depend on decisions. Admins (9) depend on roots. Devices (11) depend
  on admins. A key's entries are invalidated only by a removal from a
  strictly higher layer, so nothing can loop.
- **Powers** (`kpow`): a key's power is the one its first `add_key` gives
  it. An `add_key` of a key already named in its causal past is invalid
  (`readd`), and a key first named at two powers concurrently never counts
  (`ambiguous`). A `recover` names its new root only if that root signed
  it: anyone can write an entry, and one naming another's key would
  otherwise give that key a second power. Removals must go strictly down
  (`bad`); a root replacing itself is the one exception.
- **Revocation** (`revoked1`–`revoked3`): an entry by a removed key is valid
  only if it is an ancestor of the removal. Entries descending from the
  removal fail authorization (`gone`). Backdating gains nothing.
- **Recoveries** remove every key added in their causal past that they do
  not keep, and every earlier recovery's root. Every entry concurrent with a
  recovery that is applied is invalid, whoever signed it: a recovery keeps
  keys, not work done without knowledge of it. A kept key's earlier removal,
  in the recovery's past, no longer counts (`kept_over`). Later removals
  apply normally.
- **Policies without guardians** are changed by their controller
  (`croot`): the root the policy names, or the genesis root for the genesis
  policy, and each root that replaced it in turn. This depends only on the
  shape of entries, so a root that a recovery removed never controls a
  policy named after it.
- **Contests** (`contested`): two roots in effect at once, which only
  concurrent root replacements can cause. The contestants' other ops wait
  (`suspended`), and so does the encryption key (`after_fork`). Guardians
  end a contest by recovery. A frozen identity has no current encryption
  key at all.
- **The cut** (`cut`, `past_cut`). A contested or frozen identity is
  ambiguous ([D146](../decisions.md#d146-an-ambiguous-identity-is-a-non-member-from-its-cut)),
  and its cut is the last agreed state, the entries at which its claims
  part: for a contest, the valid root replacements that are concurrent
  with another, outside the past of an applied recovery (`fork`); for
  guardians who decided both ways, the tainted decisions (`tainted`): two
  under one policy, neither an ancestor of the other, are both in it,
  while for a decision made under a policy already replaced it is that
  decision alone, since the change in its past is agreed and everything
  written on the change stands; for a contest no guardians can settle,
  the two root replacements (`unsettled`). A head is past the cut if one
  of them is in its causal past. The cut depends only on which entries
  exist: a later replacement on either side descends from a forking one,
  and a recovery ends the contest, after which only replacements outside
  its past can fork again. The space rules read `past_cut`.
- **Decisions only accumulate.** Whether a decision is in effect never
  depends on the absence of anything, so a decision in effect stays in
  effect as entries arrive. Confirmations can arrive in any order, so a rule
  that ignored a decision because of a change approved later would undo it.
  Instead, two decisions under one policy that do not know each other, or a
  decision under a policy that had already been changed in its own past, are
  evidence of misbehaving guardians (`tainted`). They freeze the identity,
  and they are not applied (`applied`), so that guardians acting on a policy
  they agreed to replace cannot take the identity's keys away.
- **Freezing** (`frozen`) is evidence that no rule can settle. It is
  monotone: adding entries never unfreezes an identity (the fuzzer checks
  this). The second rule needs care: it compares the controller's two
  replacements against changes of the policy in their own causal pasts,
  which depend only on the shape of entries once the policy is in effect.
- **Algorithms a device lacks** (`unknown`, `unsigned`, `unjudged`). A
  key of an algorithm the device lacks signs nothing: none of its entries
  is valid, since each needs a `signer`. Everything else is judged as
  usual, so an entry adding such a key is judged as any is. If it comes
  out valid, an honest admin added a key of a newer kind, and the device
  holds the log: the key's own entries could add and remove keys. If every
  such entry is invalid, written after its signer's removal, outside a
  removal's past, or by a key with too little power, the key never comes
  into effect on any device, its entries are invalid on every device, and
  the log is judged as usual. Two other ways bring such a key into effect
  or let it decide: a recovery in effect that keeps it, whether or not the
  entry that added it is valid, and a guardian decision it signed, which
  is judged by the key its signature claims (`claims`), since the signer
  only proposes and guardians, or the controller, decide. A guardian's
  confirmation from a log the device holds unjudged holds this one too.
  The device cannot check a proof of possession in that algorithm either,
  so it cannot tell which `add_key` of such a key gave it its power, or
  named it first: anyone may name it again with a proof made up. So such a
  key is never named again (`readd`) to it, and an admin's removal of one
  is judged as if the key were a device; if either entry comes out valid,
  the log is held. A root's removal is valid whatever the key's power, and
  a device's never. What else such a key's power decides concerns only that
  key, which comes into effect on no device unless the log is held.
  Nothing depends on `unjudged`, so it adds no layer.
- **The protocol record** has no effect in these rules: `set_protocol`
  matters only through `badops`, which allows it to admin and root keys,
  and to a root replacement beside its `add_key` and `remove_key`.
  `add_space_key` too matters only through `badops`, and which space keys
  are in effect follows from the results
  ([identity.md](../spec/identity.md#space-keys)). There
  are no extensions ([D104](../decisions.md#d104-no-protocol-extensions)):
  an op the table does not define is allowed to no key.

## Spaces

A space only grows ([spaces.md](../spec/spaces.md)): members are added and
roles are given, and nothing in a space takes either away. So these rules
have no layers by role, and no rule about what was written at the same time
as something else. The only "not" that reaches past an entry's own author is
the end of the space.

### Inputs

Facts about the entries of one space, plus the evaluated identity logs of
its authors, plus what the spaces that name it as the space they succeed say
of themselves (`succ_genesis`, `succ_owner`, `s_leads`), plus two facts
about suites: what each suite's document says it replaces, and which suites
the verifier's software has.

| Fact | Meaning |
|---|---|
| `s_entry(X)`, `s_anc`, `s_ae` | as for identity logs |
| `s_genesis(X)` | X is the space's genesis: the entry whose id is the space's. An entry has no parents only if it is the genesis of its own space ([spaces.md](../spec/spaces.md#entries-and-sealed-entries)), so a space has one |
| `author(X,A)`, `skey(X,K)`, `cites(X,H)` | X's author identity, signing key, and cited head of the author's log. An entry has one signing key: its id covers it ([encoding.md](../spec/encoding.md#signed-objects)) |
| `adds(X,M,R)` | X contains `add_member` of identity M with role R (0 reader, 1 writer, 2 admin, 3 owner) |
| `s_names(X,S)` | X contains `succeed` naming the space S |
| `s_keep(X,K,E)` | X contains `keep` for key K, listing entry E, and it is not one of the listed entries alone |
| `s_keep_alone(X,K,E)` | X contains `keep` for key K of the listed entries alone (field 4), listing entry E ([D338](../decisions.md#d338-a-group-outlives-the-phone-that-started-it)) |
| `s_handon(X)` | X hands the space on: it contains a `succeed` that names a new owner (field 5) |
| `s_badops(X,R)` | X contains an op that role R may not perform ([table](../spec/spaces.md#members-and-roles)). Outside a genesis, `start`, and an `add_member` whose role is not 0, 1 or 2, are allowed to no role. `succeed` is allowed to the owner only |
| `s_badgenesis(G)` | the genesis G is not formed as [spaces.md](../spec/spaces.md#members-and-roles) requires: it does not hold exactly one `start`; it does not name its author; it names an owner who is not its author, or names an owner twice; it names a role outside 0 to 3; it names no owner and names an admin; or it holds a `succeed`, or, besides `start` and `add_member`, an op that the highest role it gives its author may not perform |
| `decider(M)` | who names a successor: the owner the genesis names. A space whose genesis names no owner has none, and never ends ([D106](../decisions.md#d106-succession-is-the-owners-and-carries-what-the-cut-holds)) |
| `id_effective_at(A,K,H)`, `id_removed(A,K)`, `id_removed_at(A,K,H)` | `effective_at`, `removed`, `removed_at` from A's identity log |
| `id_past_cut(A,H)` | `past_cut` from A's identity log: A is contested or frozen, and H is past its cut |
| `s_suite(Q)` | the space's genesis names space suite Q (protocol record field 3). A genesis that names none, or two, is badly formed (`s_badgenesis`, [D136](../decisions.md#d136-a-space-names-its-suite-and-a-device-lists-its-space-keys)) |
| `replaces(Q2,Q1)` | the document of suite Q2 lists Q1 among the suites it replaces ([proposal §5](../proposals/pq-signatures.md#what-a-suite-is)) |
| `known(Q)` | the verifier's software has suite Q |
| `succ_genesis(T,A,Q)` | T is a space whose genesis names this space in `start` field 3, was written by A, names suite Q, and counts: `root` holds when T is evaluated (below) |
| `succ_owner(T,M)` | T's genesis names M as its owner |
| `s_leads(T)` | `leads` holds when T is evaluated: a suite move descends from T, by successions a device follows on its own (below) |

**Successors.** `succ_genesis`, `succ_owner` and `s_leads` come from
evaluating each space T whose genesis names this one, over everything the
verifier holds of T, as `confirm_ok` comes from guardians' logs. T's
genesis names this space by its id, which is a hash, so T's genesis was
made after this space's, and the chain of spaces each names before it ends:
no evaluation of a space depends on itself, and the recursion always ends.
Nothing in a space's own evaluation depends on the spaces before it.

**Suite moves** (M1–M4,
[proposal §7](../proposals/pq-signatures.md#7-moving-an-owned-space-to-another-suite)):
decided by the author 2026-12-12 once this model and the fuzzer held them
([D190](../decisions.md#d190-a-space-moves-to-a-stronger-suite-by-its-genesis),
[spaces.md](../spec/spaces.md#moving-to-a-stronger-suite)). A **suite
move** of a space is a successor whose genesis counts, was written by the
space's owner, and names a suite that the verifier has and whose document
lists the space's suite as replaced. A move into a suite that does not list
the old one is an ordinary succession.

Whether an author is contested or frozen enters only through the cut: what
it wrote citing a head before the cut is judged like anyone's
([spaces.md](../spec/spaces.md#authors)).

### Rules

```datalog
@program space

@input s_entry/1 s_genesis/1 s_anc/2 s_ae/2
@input author/2 skey/2 cites/2
@input adds/3 s_names/2 s_keep/3 s_keep_alone/3 s_handon/1 s_badops/2 s_badgenesis/1 decider/1
@input id_effective_at/3 id_removed/2 id_removed_at/3 id_past_cut/2
@input s_suite/1 replaces/2 known/1 succ_genesis/3 succ_owner/2 s_leads/1

% ---- Layer 1: authors. Depends only on identity logs, never on members.
@stratum authors
% an ambiguous author's signature counts only at a head before its cut
attrib(X) :- author(X,A), skey(X,K), cites(X,H), id_effective_at(A,K,H),
             not id_past_cut(A,H).
author_ok(X) :- attrib(X), author(X,A), skey(X,K), not id_removed(A,K).
author_ok(X) :- attrib(X), witnessed(X).
% built on by another of the author's keys, while that key was still trusted;
% a succeed that hands the space on is never witnessed this way
witnessed(X) :- author(X,A), skey(X,K), not s_handon(X), s_anc(X,W), author(W,A),
                skey(W,K2), K2 != K, author_ok(W), cites(W,H), not id_removed_at(A,K,H).
% listed, or an ancestor of an entry listed, by a keep of the author's that
% another key signed: a keep for its own key keeps nothing
witnessed(X) :- author(X,A), skey(X,K), s_keep(W,K,E), s_ae(X,E), author(W,A), author_ok(W),
                skey(W,K2), K2 != K.
% a keep of the listed entries alone reaches none of their ancestors
witnessed(X) :- author(X,A), skey(X,K), s_keep_alone(W,K,X), author(W,A), author_ok(W),
                skey(W,K2), K2 != K.
% a space whose suite the verifier's software lacks is held, unjudged
root(G) :- s_genesis(G), author_ok(G), not s_badgenesis(G), s_suite(Q), known(Q).
% who named which successor, and which entries have that naming behind them
named(M,S,Y) :- s_names(Y,S), author(Y,M), decider(M), author_ok(Y), s_genesis(G),
                adds(G,M,R), not s_badops(Y,R).
named_before(M,S,X) :- named(M,S,Y), s_anc(Y,X).

% ---- Layer 2: the end of the space. What descends from the owner's naming
% of a successor is closed.
@stratum closing
closed(X) :- root(G), named_before(M,S,X).

% ---- Layer 3: members. Roles are only given, so this layer has no "not"
% about members: an entry is judged by what its own causal past gave its author.
@stratum members
valid(G) :- root(G).
role_in(M,R,X) :- adds(E,M,R), valid(E), s_anc(E,X).
valid(X) :- author(X,A), role_in(A,R,X), author_ok(X), not s_badops(X,R), not closed(X).
vnamer(M,S) :- s_names(Y,S), author(Y,M), decider(M), valid(Y).

% ---- Layer 4: the successors named, and the suite moves.
@stratum successors
ordinary(S) :- vnamer(M,S).
% M1: a suite move is decided by its genesis, whether or not a succeed names it
move(T) :- root(G), succ_genesis(T,M,Q2), decider(M), s_suite(Q1), replaces(Q2,Q1),
           known(Q2).
% a successor a device follows on its own: written by the owner, naming the owner
auto(T) :- succ_genesis(T,M,Q), decider(M), succ_owner(T,M).
% M3: a suite move descends from it, by successions a device follows on its own
leads_to(S) :- ordinary(S), auto(S), s_leads(S).
moved :- move(T).
led :- leads_to(S).

% ---- Layer 5: which successors may stand. M2: a suite move stands over
% every successor named in the old suite; M3: of those, one that leads to a
% suite move stands over one that does not.
@stratum choice
candidate(T) :- move(T).
candidate(S) :- ordinary(S), leads_to(S), not moved.
candidate(S) :- ordinary(S), not led, not moved.
leads :- move(T).
leads :- leads_to(S).

% ---- Layer 6: which successor stands.
@stratum ranking
beaten(S) :- candidate(S), candidate(T), T < S.

% ---- Layer 7: results.
@stratum outcome
member(M,R) :- adds(E,M,R), valid(E).
successor(S) :- candidate(S), not beaten(S).
```

### Reading the rules

- **Authors first.** Whether a signature counts (`author_ok`) depends only on
  the author's identity log: the key was in effect at the cited head, and
  either it is still in effect or the entry is witnessed by another of the
  author's keys, or listed in a `keep`. Members never enter into it, so
  witnessing cannot loop through them. A witness or a `keep` counts by its
  own signature alone, so it works in a space that has closed.
- **An ambiguous author is a non-member from its cut** (`id_past_cut`).
  An entry citing a head past the cut of its contested or frozen author
  does not count, and so witnesses and keeps nothing. It is held, not
  dropped, and is judged again when a recovery ends the contest. What the
  author wrote citing a head before the cut, a stolen device key's work
  with old parents included, is judged like anyone's: it counts until the
  key is removed, and then falls unless witnessed.
- **A hand-on is kept, never witnessed** (`s_handon`). Building on an
  entry is something a device does without its person, and a space handed
  on is out of its owner's hands. So a `succeed` that names a new owner, by
  a key that has been removed, counts only if a `keep` lists it, however
  much was built on it. Every other `succeed`, and every genesis, is
  witnessed like any entry
  ([D334](../decisions.md#d334-a-group-change-survives-the-device-that-made-it)):
  its maker still owns the successor, and can put it right there.
- **A `keep` may be of the listed entries alone** (`s_keep_alone`). Any
  other vouches for all that the entries it lists build on, so keeping the
  entry that added someone would keep everything the lost device said before
  it. Software keeps a lost device's geneses and the members it added this
  way, unasked, and the rest waits for the person
  ([D338](../decisions.md#d338-a-group-outlives-the-phone-that-started-it)).
- **Roles are only given** (`role_in`). An identity holds, in an entry's
  causal past, every role a valid entry there gave it. An entry is valid if
  one of those roles may perform all of its ops. There is no removal and no
  lowering, so nothing written beside an entry or after it changes what its
  author could do, and this layer needs no "not" about members.
- **One owner, or none.** Only a genesis names an owner, and only its own
  author (`s_badgenesis`, `s_badops`). The owner alone names a successor
  (`decider`). A genesis that names no owner names no admins either, so
  nobody can add to it, and nobody can end it.
- **The end of the space** (`closed`). An entry that descends from the
  owner's `succeed` is invalid. Entries that do not descend from it stay
  valid: their authors had not seen it.
- **Two steps, one meaning.** `closed` is worked out from namings whose
  signatures count (`named`), before validity, and the successor from
  namings that are valid (`vnamer`), after it. They differ only in namings
  that are themselves closed, and a closed naming closes nothing new:
  whatever descends from it already descends from what closed it. So an
  invalid `succeed` names nothing, and the rules stay in layers.
- **Which successor stands** (`successor`). Two devices of an owner can each
  name a successor before hearing of the other. Each closes what descends
  from it, and of the successors that may stand (`candidate`) the one with
  the smallest id stands.
- **A suite move is decided by its genesis** (M1, `move`). Whoever breaks
  the old suite can write anything there, as anyone, with any parents, so
  nothing about a move may rest on what the old space holds. A move is a
  successor whose genesis counts in its own space, was written by the old
  space's owner, and names a suite the verifier has whose document lists the
  old space's suite. It needs no `succeed`. It closes nothing in the old
  space: the owner's `succeed`, while it counts, closes what descends from
  it, as before. "Closed at its cut" is read as: the space has ended, and
  the successor carries the cut. What anyone writes there afterwards, a
  forger included, may be valid in the old space; it is carried nowhere and
  changes no successor. Closing more would void work in flight that a
  `succeed` leaves valid, and would make validity in one space turn on what
  arrives in another.
- **A move stands over every successor named in the old suite** (M2,
  `candidate`). Of several moves, the smallest id stands.
- **One that leads to a move stands over one that does not** (M3,
  `leads_to`, `leads`). Of the ordinary successors, one from which a move
  descends stands over those from which none does, so a rival named in an
  older space cannot unseat the chain a move rests on, and a member who
  returns after years walks to the move. Only successions a device follows
  on its own count (`auto`: written by the owner, naming the owner as
  owner), so the move at the end is the same owner's. A hand-on does not
  count: a forger can end an old-suite space in favour of a space its own
  identity owns, and that identity can really move it.
- **A device that followed a move does not go back** (M3's first sentence)
  is not a rule: a device walks from the earliest space it holds
  ([world.py](world.py) `walk`), and the fuzzer checks that nothing the
  forger writes changes a walk that passes a move (property F). It yields
  to the person: a move whose genesis stops counting, because the device
  that wrote it was removed and nothing kept it, falls like any succession
  by a lost device.
- **A move is kept in the new suite** (M4). This is the rule above: a
  `keep` counts only in its own space, so a successor's genesis is kept by
  a `keep` in the successor, signed in the new suite. A `keep` in the old
  space keeps nothing there.
- **A suite the verifier lacks counts for nothing** (`root` reads
  `known`). Its space is held, unjudged, so a rival move in a suite the
  forger wrote itself is no move, and a device that lacks the new suite is
  not protected by the move: the old space is the forger's to it. A move
  goes only to a suite whose document lists the old one (`replaces`): a
  "move" into a suite that does not is an ordinary succession, which needs
  a `succeed` in the space it ends, in that space's suite.
- **What can still change an entry.** Only signatures: a key removed, a
  recovery, a witness, a `keep`, a contest or a freeze of its author. A signature that stops counting voids its
  entry and what rested on it: the members it added, and what they wrote. A
  `succeed` whose signature comes to count closes what descends from it.
  Nothing else in a space reaches an entry from outside its own causal
  past, which is what the fuzzer's property M checks.
- **Leaving** is not in these rules. A `leave` is a member's statement and
  changes nothing about what is valid.
- **Across spaces.** The rules judge one space, reading of later spaces
  only what their geneses say and whether a move descends from them. Whether
  a device follows a successor, and what it shows of the work the successor
  did not carry, is what software does with these results
  ([spaces.md](../spec/spaces.md#succession)); [world.py](world.py) `walk`
  models the checks of [Following](../spec/spaces.md#following) other than
  the initial state. Its condition 2, that the cut is in the causal past of
  *each* valid `succeed` naming the successor, lets a forger veto an
  old-suite succession by one more `succeed` with old parents; M1 exempts
  a move, and the fuzzer passes with *some* in place of *each*
  ([notes](../proposals/suite-moves-model.md)), which spaces.md now says
  (D190).
