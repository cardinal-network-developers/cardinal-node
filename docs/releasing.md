# Releasing `cardinal2`

`cardinal2` is the 0.2 line, the service of Cardinal Contact. It releases
apart from 0.1.x (`cardinal`): its own key, its own source, its own names.

## The release key

Every `cardinal2` binary embeds one Ed25519 public key,
`packaging/cardinal2-release-key.pub` (this line's own; 0.1.x's is
`packaging/release-key.pub`, and this line never takes it), and installs
only releases whose `manifest` is signed by the matching secret key. Every
build embeds the committed file, not only `scripts/release.sh`'s; while it
is absent, a build embeds an all-zero placeholder that verifies nothing. That secret key is the most sensitive
thing in the project: whoever holds it can push code to every installation.

- **Location:** `~/.config/cardinal2-release/release.key` (hex seed, mode
  0600), outside the repository. `CARDINAL2_RELEASE_KEY` points elsewhere.
- **Creation:** the first run of `scripts/release.sh` generates it, writes
  the public half to `packaging/cardinal2-release-key.pub`, and prints a notice. Commit
  the public key; never commit the secret key.
- **Backup:** immediately, offline (encrypted USB stick, password manager).
  If it is lost, installed binaries will refuse all future releases; users
  have to reinstall a binary that carries a new key.
- **Leak:** generate a new key (below), release a version carrying it signed
  with the *old* key so installations move to the new key, and tell users.
  An attacker with the old key can still sign updates for anyone who has not
  updated yet, so be loud about it.
- **Fingerprint:** `cardinal2 version` and
  `cardinal-release-sign fingerprint --public packaging/cardinal2-release-key.pub` show
  the same short fingerprint. Publish it somewhere independent of the
  release host (project page, README) so people who use `install.sh` can
  compare.

`scripts/release.sh` refuses to run if `packaging/cardinal2-release-key.pub` exists
but the secret key does not, so a missing backup is never silently replaced
by a new key. To rotate deliberately: move the old secret key aside, set
`CARDINAL2_RELEASE_NEW_KEY=1`, run the script, and commit the new public key.

### The second key

Ed25519 falls to a large enough quantum computer, and a forged release would
be the worst forgery of all. So a second key signs each release as well,
with SLH-DSA (hash-based, not known to fall to one) and Ed25519 together,
the pair a person's root key uses
([D350](https://github.com/cardinal-network-developers/cardinal-core/blob/main/decisions.md#d350-four-repairs-from-the-encryption-review)).
Its signature is a file of its own, `manifest.sig2`, so binaries already
installed, which look only at `manifest.sig`, go on updating.

A build made with `packaging/cardinal2-release-key-2.pub` present embeds
that key and installs only releases that carry **both** signatures, both
good. A build made without it needs `manifest.sig` alone. Until the file is
there, `scripts/release.sh` signs once, and says so.

To begin, once:

1. `scripts/release.sh --make-key-2`. It writes the secret half to
   `~/.config/cardinal2-release/release-2.key` (mode 0600;
   `CARDINAL2_RELEASE_KEY_2` points elsewhere) and the public half to
   `packaging/cardinal2-release-key-2.pub`, and builds no release.
2. Back up the secret half offline, as the first, in a place of its own if
   you can. **From the next release on, losing either key stops all
   updates**: installed binaries refuse a release that only one of them
   signed, and people have to reinstall.
3. Commit the public half, and publish its fingerprint beside the first:
   `cardinal2 version` prints it as `release key 2`.
4. Release as usual. `scripts/release.sh` now signs with both, and refuses
   to run without the second secret key.

The first release that carries the second key is still guarded by the old
signature alone, since the binaries that fetch it know only the first key.
From then on a binary that has taken it needs both. So make the second key
well before anyone could forge the first.

To change either key, release a version that embeds the new public key,
signed with the **old** keys, since that is what installed binaries check;
from the release after it, sign with the new. `scripts/release.sh` cannot do
that by itself yet, for either key: it refuses a secret key that does not
match the public key the build embeds. Build with it, then sign the manifest
by hand with `cardinal-release-sign sign` (`--second` for the second key) and
the old key files.

## Making a release

1. Set the version in the root `Cargo.toml` (`[workspace.package]
   version`), commit, and tag (`git tag v0.2.0`). Releases are built from a
   clean tree; a dirty one is marked `-dirty` in `cardinal2 version`.
2. Optionally `rustup target add x86_64-unknown-linux-musl` for a static
   binary that runs on any distribution (the script checks it is static).
   `musl-tools` is not needed: without a musl C compiler, the host's gcc
   compiles `ring`'s C, which uses no libc headers. Without the target the
   release is glibc-only, and the script prints the minimum glibc it
   needs.
3. Run:

   ```sh
   scripts/release.sh
   ```

   This builds the signing helper (`cardinal-release-sign`), creates the key
   if needed, builds `cardinal2` for each target with the version, commit,
   and date embedded, checks each binary reports that version and embeds
   the release key, then writes and signs:

   ```text
   dist/<version>/
     cardinal2-<version>-x86_64-unknown-linux-musl   (if built)
     cardinal2-<version>-x86_64-unknown-linux-gnu
     manifest        version, commit, date; per target: file, size, BLAKE3, SHA-256
     manifest.sig    Ed25519 over "cardinal release manifest v1\n" || manifest
     manifest.sig2   the second key's signature, once there is one
     install.sh      the first install (an asset, not in the manifest)
   ```

4. Test it: `cardinal2 update --from dist/<version> --check`, or install it
   into a scratch account.

Artifacts are raw, stripped binaries (no archive), so `install.sh` needs
nothing beyond `curl`/`wget` and `sha256sum`.

## Publishing

A release source is just a directory served over HTTPS whose top level holds
the current `manifest`, `manifest.sig`, `manifest.sig2` once there is a
second key, and the files the manifest names. `cardinal2 update` fetches
`<source>/manifest`, `<source>/manifest.sig`, `<source>/manifest.sig2` where
it carries the second key, and `<source>/<file>`. Leaving `manifest.sig2`
out stops every such installation's updates, loudly.

### Any static host

```sh
rsync -av dist/0.2.0/ host:/srv/www/cardinal2/releases/0.2.0/
# Point "latest" at it: copy the binaries first, then the signatures, then
# the manifest, so clients never see a manifest without its files.
ssh host 'cd /srv/www/cardinal2/releases &&
  cp 0.2.0/cardinal2-* 0.2.0/install.sh . && cp 0.2.0/manifest.sig* . && cp 0.2.0/manifest .'
```

Users then set `source = "https://host/cardinal2/releases"` under `[update]`
in `~/.config/cardinal2/config.toml`. Earlier versions can stay in their
subdirectories (`--from https://host/cardinal2/releases/0.2.0`) but clients
refuse to downgrade unless `CARDINAL2_ALLOW_DOWNGRADE=1`.

### This line's own source

The built-in default (`DEFAULT_SOURCE` in
`crates/update/src/ops.rs`, and `install.sh`'s default) is
`https://www.stonecottageweb.com/cardinal/downloads/cardinal2/latest`, on the
author's site rather than GitHub, so that 0.1.x, which follows
cardinal-node's latest GitHub release, never meets it. Publish as for any
static host, into the site's `cardinal/downloads/cardinal2/`:

```sh
rsync -av dist/0.2.0/ SITE:stonecottageweb.com/cardinal/downloads/cardinal2/0.2.0/
ssh SITE 'cd stonecottageweb.com/cardinal/downloads/cardinal2 && mkdir -p latest &&
  cp 0.2.0/cardinal2-* 0.2.0/install.sh latest/ &&
  cp 0.2.0/manifest.sig* latest/ && cp 0.2.0/manifest latest/'
```

Install: `curl -fsSL https://www.stonecottageweb.com/cardinal/downloads/cardinal2/latest/install.sh | sh`.
The site's own deploy leaves `cardinal/downloads/` alone, so publishing the
site never removes a release.

### Not GitHub Releases

0.1.x releases on GitHub, and its `cardinal update` follows
`https://github.com/cardinal-network-developers/cardinal-node/releases/latest/download`.
This line's binaries are not uploaded there, so that the newest GitHub
release stays 0.1.x's. (0.1.x would refuse a `cardinal2` manifest anyway:
another key, another name.)

## Development releases

```sh
scripts/dev-release.sh
cardinal2 update
```

builds version `<workspace version>-dev.<UTC timestamp>` for glibc only,
signs it with the release key (and the second, once there is one), and publishes it into
`~/.local/share/cardinal2-dev-releases` (keeping the newest three). A dev
build with no configured source updates from that directory, so the loop is
edit, `dev-release.sh`, `cardinal2 update`. Dev versions sort before the
release of the same number, so `0.2.0` replaces any `0.2.0-dev.*`.

## Tests

- `cargo test -p cardinal-update`: manifest parsing and signatures, hash and
  size mismatches, downgrade refusal, atomic swap and rollback, install,
  uninstall, and purge confirmation, all in temporary directories with a
  fake `systemctl`.
- `scripts/test-update-e2e.sh`: builds dev releases with throwaway keys and
  walks install, the change to a second key, a release refused without the
  second signature or with a wrong one, update from the default dev source, a failing
  update that rolls back, downgrade refusal, a tampered manifest,
  `install.sh` from a directory, and uninstall, in a temporary `HOME` with
  `systemctl` stubbed. It uses the deployment-only front end
  `cardinal-deploy` unless `E2E_PACKAGE=cardinal E2E_BIN=cardinal2`.

- `cargo check -p cardinald --no-default-features --bin cardinald2 --locked`:
  the build with no folder (no `mount` feature), which phones and other
  clients use. `fs/none.rs` stands in for `fs/fuse.rs` there, and 0.1.13
  shipped with the two apart. CI and `scripts/release.sh` both run it; run
  it before every release.

- `CARDINAL2_OLD_BIN=<the release before> cargo test -p cardinal --test
  versions`: this build beside the release before. For this line's first
  release that is 0.1.31 (`cardinal-0.1.31-x86_64-unknown-linux-musl` from
  0.1.x's GitHub release): it checks that the two install and run side by
  side without touching each other, and that pairing and invitations across
  them make nothing. After that, `dist/<previous>/cardinal2-<previous>-x86_64-unknown-linux-gnu`,
  which runs the tests of working beside the release before (a store it
  wrote, one device of two updated, pairing either way, contacts, a host, a
  new device's contacts' logs); run it a second time with the real 0.1.31,
  for the checks against 0.1.x. Each test says, and passes, when the binary
  is of the other line. Without the variable it skips;
  `scripts/test-tier release --old-bin <path>` runs it with the rest,
  strictly. Run it before every release.
  `--beside-bin` is another setting: the last build that connects to this
  one, for the days at home (`at_home`) with two builds side by side.
  Until 0.2.5 is out that is `0.2.5-trial.3`, since D336 changed the
  handshake and 0.2.4 connects to nothing after it; then it is the release
  before again, as `--old-bin` is.

- `scripts/lab.sh`: real daemons behind real kernel NAT in network namespaces,
  with no root and no way out to the real network. `punch` tries hole punching
  through ordinary, strict and carrier-grade NAT, and `people` has two people
  with hosts and laptops talk through hosts only while one is off and roams.

## Files

| File | Purpose |
|---|---|
| `packaging/cardinal2-release-key.pub` | This line's release public key, compiled into every build once committed |
| `packaging/cardinal2-release-key-2.pub` | The second key's public half, once made; from then on each build requires both signatures |
| `crates/update` | `install`, `update`, `uninstall`, `version`; `cardinal-release-sign` |
| `scripts/release.sh` | Build, package, sign |
| `scripts/dev-release.sh` | Development release into the local dev channel |
| `scripts/test-update-e2e.sh` | End-to-end test |
| `install.sh` | First install from a URL or directory |
