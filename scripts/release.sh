#!/usr/bin/env bash
# Build, package, and sign a Cardinal release.
#
#   scripts/release.sh [--out DIR] [--build-only]
#   scripts/release.sh --make-key-2
#
# Produces DIR (default: dist/<version>) containing
#   cardinal2-<version>-<target>  one raw binary per target built
#   manifest                      version, targets, sizes, BLAKE3 + SHA-256
#   manifest.sig                  Ed25519 signature over the manifest
#   manifest.sig2                 the second signature, SLH-DSA and Ed25519,
#                                 once there is a second key (below)
#   install.sh                    the first install, a release asset as
#                                 0.1.x's were (not in the manifest)
#
# --build-only builds and checks the binaries as a release does, and stops
# before signing: it needs no secret key, makes none, and signs nothing (no
# manifest, no manifest.sig, no install.sh). The binaries embed the
# committed public key, checked as a release checks it. The release tier of
# scripts/test-tier runs it, so that a build only a release makes (no test
# features, no debug assertions) cannot fail first at release time. Each
# target given or found must build: the musl build is not skipped.
#
# Targets: x86_64-unknown-linux-musl (static, preferred) when that rustup
# target is installed and builds, and x86_64-unknown-linux-gnu always.
#
# The release secret key lives OUTSIDE the repository, at
#   ${CARDINAL2_RELEASE_KEY:-~/.config/cardinal2-release/release.key}
# This is the "2" line: its key is its own, never 0.1.x's
# (packaging/release-key.pub). Its public half goes to
# packaging/cardinal2-release-key.pub: commit it, and every build (not only
# this script's) embeds it in place of the all-zero placeholder
# `LINE_RELEASE_PUBLIC_KEY` (crates/update/build.rs).
#
# --make-key-2 makes the second release key, which signs beside the first
# and resists quantum computers (D350), and stops, so that it is backed up
# and its public half committed before anything is built with it. Its secret
# half goes to ${CARDINAL2_RELEASE_KEY_2:-~/.config/cardinal2-release/release-2.key},
# its public half to packaging/cardinal2-release-key-2.pub. Until that file
# is there, releases carry the first signature alone and say so. Once it is,
# every build embeds it, needs both signatures of a release, and no release
# is made without the second secret key.
#
# Environment:
#   CARDINAL2_VERSION              version to release (default: workspace version)
#   CARDINAL2_RELEASE_KEY          secret key path (see above)
#   CARDINAL2_RELEASE_PUBKEY_FILE  public key path (default: packaging/cardinal2-release-key.pub)
#   CARDINAL2_RELEASE_KEY_2          second secret key path (see above)
#   CARDINAL2_RELEASE_PUBKEY_2_FILE  second public key path; empty for none
#                                 (default: packaging/cardinal2-release-key-2.pub)
#   CARDINAL2_RELEASE_PACKAGE/BIN  cargo package and binary to ship
#                                 (default: cardinal / cardinal2)
#   CARDINAL2_RELEASE_TARGETS      space-separated targets, overriding detection
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo"

out=""
build_only=""
make_key_2=""
while [ $# -gt 0 ]; do
    case "$1" in
        --out) out="$2"; shift 2 ;;
        --build-only) build_only=1; shift ;;
        --make-key-2) make_key_2=1; shift ;;
        -h|--help) sed -n '2,/^set -e/p' "$0" | sed 's/^# \{0,1\}//;$d'; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

workspace_version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)"
version="${CARDINAL2_VERSION:-$workspace_version}"
secret="${CARDINAL2_RELEASE_KEY:-$HOME/.config/cardinal2-release/release.key}"
public="${CARDINAL2_RELEASE_PUBKEY_FILE:-$repo/packaging/cardinal2-release-key.pub}"
secret_2="${CARDINAL2_RELEASE_KEY_2:-$HOME/.config/cardinal2-release/release-2.key}"
public_2="${CARDINAL2_RELEASE_PUBKEY_2_FILE-$repo/packaging/cardinal2-release-key-2.pub}"
package="${CARDINAL2_RELEASE_PACKAGE:-cardinal}"
bin="${CARDINAL2_RELEASE_BIN:-cardinal2}"
out="${out:-$repo/dist/$version}"
target_dir="${CARGO_TARGET_DIR:-$repo/target}"

say() { printf '==> %s\n' "$*" >&2; }

# The signing helper. It does not need the release key to build, and is
# built without it: on the line's first release the key is made below, by
# this helper, and a build told to embed a key file that is not there yet
# fails.
say "building the signing helper"
env -u CARDINAL2_RELEASE_PUBKEY_FILE CARDINAL2_RELEASE_PUBKEY_2_FILE= \
    cargo build --quiet --release -p cardinal-update --bin cardinal-release-sign
signer="$target_dir/release/cardinal-release-sign"

# The second key, made on purpose and alone.
if [ -n "$make_key_2" ]; then
    if [ -z "$public_2" ]; then
        echo "error: CARDINAL2_RELEASE_PUBKEY_2_FILE is empty; where should the public key go?" >&2
        exit 1
    fi
    if [ -e "$public_2" ]; then
        echo "error: $public_2 exists: there is a second release key already" >&2
        exit 1
    fi
    "$signer" --second keygen --secret "$secret_2" --public "$public_2" >&2
    cat >&2 <<EOF

  ************************************************************************
  *  SECOND RELEASE SIGNING KEY CREATED                                  *
  *                                                                      *
  *  Secret key: $secret_2
  *  Public key: $public_2
  *                                                                      *
  *  BACK UP THE SECRET KEY NOW, as you did the first. Once a release    *
  *  carrying the public key is out, no installed binary accepts one     *
  *  that both keys did not sign: losing either stops updates.           *
  *  Then commit the public key file; never commit the secret key.       *
  ************************************************************************

EOF
    exit 0
fi

# The key. A build only takes the committed public key, as every build
# does, and never reads or makes the secret one.
if [ -n "$build_only" ]; then
    if [ ! -f "$public" ]; then
        echo "error: --build-only needs the public key $public" >&2
        exit 1
    fi
elif [ ! -f "$secret" ]; then
    if [ -f "$public" ] && [ -z "${CARDINAL2_RELEASE_NEW_KEY:-}" ]; then
        echo "error: $public exists but the secret key $secret does not." >&2
        echo "Restore the secret key from your backup. To deliberately start over with a" >&2
        echo "NEW key (installed binaries will then reject your releases until users" >&2
        echo "reinstall), rerun with CARDINAL2_RELEASE_NEW_KEY=1." >&2
        exit 1
    fi
    say "generating a release key"
    rm -f "$public"
    "$signer" keygen --secret "$secret" --public "$public"
    cat >&2 <<EOF

  ************************************************************************
  *  NEW RELEASE SIGNING KEY CREATED                                     *
  *                                                                      *
  *  Secret key: $secret
  *  Public key: $public
  *                                                                      *
  *  BACK UP THE SECRET KEY NOW (offline, e.g. an encrypted USB stick    *
  *  or a password manager). If it is lost, no installed binary will     *
  *  accept a future release. If it leaks, anyone can ship "updates".    *
  *  Commit the public key file; never commit the secret key.            *
  ************************************************************************

EOF
fi
# Every binary built from here on embeds the key it is signed with.
export CARDINAL2_RELEASE_PUBKEY_FILE="$public"
# And the second, both ways or not at all: a build that carries it needs
# releases it signed, this one among them.
if [ -n "$public_2" ] && [ -f "$public_2" ]; then
    if [ -z "$build_only" ] && [ ! -f "$secret_2" ]; then
        echo "error: $public_2 exists but the second secret key $secret_2 does not." >&2
        echo "Restore it from your backup. A release without its signature would be" >&2
        echo "refused by every installation that carries the public key." >&2
        exit 1
    fi
elif [ -n "${CARDINAL2_RELEASE_PUBKEY_2_FILE:-}" ]; then
    echo "error: the second public key $public_2 is not there" >&2
    exit 1
else
    public_2=""
    say "no second release key: this release is signed with Ed25519 alone"
    say "(to make one: scripts/release.sh --make-key-2; see docs/releasing.md)"
fi
export CARDINAL2_RELEASE_PUBKEY_2_FILE="$public_2"
if [ -z "$build_only" ]; then
    perm="$(stat -c %a "$secret")"
    if [ "$perm" != 600 ] && [ "$perm" != 400 ]; then
        echo "error: $secret has mode $perm; run: chmod 600 '$secret'" >&2
        exit 1
    fi
fi

# Targets.
if [ -n "${CARDINAL2_RELEASE_TARGETS:-}" ]; then
    read -r -a targets <<<"$CARDINAL2_RELEASE_TARGETS"
else
    targets=()
    if rustup target list --installed 2>/dev/null | grep -qx x86_64-unknown-linux-musl; then
        targets+=(x86_64-unknown-linux-musl)
    else
        say "x86_64-unknown-linux-musl is not installed; building glibc only"
        say "(for a portable static build: rustup target add x86_64-unknown-linux-musl)"
    fi
    targets+=(x86_64-unknown-linux-gnu)
fi

commit="$(git rev-parse --short=12 HEAD)"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    commit="$commit-dirty"
    say "warning: the working tree has uncommitted changes"
fi
date="$(date -u +%Y-%m-%d)"
export CARDINAL2_VERSION="$version" CARDINAL2_GIT_COMMIT="$commit" CARDINAL2_BUILD_DATE="$date"
export CARGO_PROFILE_RELEASE_STRIP=symbols
# One codegen unit: the compiler optimizes each crate as a whole, instead
# of in sixteen parts that cannot share or inline across each other. The
# binaries come out about an eighth smaller, for about 100 s more build.
# Set here and not in Cargo.toml, so that only a release pays for it.
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1

# ring (TLS for update downloads) compiles C. Without a musl cross
# compiler, the host's gcc serves: ring's C uses no libc headers.
if [[ " ${targets[*]} " == *" x86_64-unknown-linux-musl "* ]] \
    && [ -z "${CC_x86_64_unknown_linux_musl:-}" ] \
    && ! command -v x86_64-linux-musl-gcc >/dev/null && ! command -v musl-gcc >/dev/null; then
    export CC_x86_64_unknown_linux_musl=gcc
fi

# The build with no folder, which other clients use and no target below
# covers. A release (not a dev build) does not go out without it. In the
# release profile, as the clients build it: code kept for tests and debug
# builds is not there.
if [ "$package" = cardinal ] && [[ "$version" != *-dev.* ]]; then
    say "checking the build without the mount feature"
    cargo check --quiet --release --locked -p cardinald --no-default-features --bin cardinald2
fi

rm -rf "$out"
mkdir -p "$out"
specs=()
for t in "${targets[@]}"; do
    say "building $package ($bin) $version for $t"
    if ! cargo build --quiet --release --locked -p "$package" --bin "$bin" --target "$t"; then
        if [ "$t" = x86_64-unknown-linux-musl ] && [ -z "${CARDINAL2_RELEASE_TARGETS:-}" ] \
            && [ -z "$build_only" ]; then
            say "warning: the musl build failed; skipping it"
            continue
        fi
        exit 1
    fi
    built="$target_dir/$t/release/$bin"
    file="cardinal2-$version-$t"
    cp "$built" "$out/$file"
    chmod 755 "$out/$file"

    # The binary must carry the key we are about to sign with.
    reported="$("$out/$file" version)"
    want_fp="$("$signer" fingerprint --public "$public")"
    if ! grep -q "^release key: $want_fp\$" <<<"$reported"; then
        echo "error: $file does not embed the release key $want_fp:" >&2
        echo "$reported" >&2
        exit 1
    fi
    want_2=""
    [ -z "$public_2" ] || want_2="release key 2: $("$signer" --second fingerprint --public "$public_2")"
    if [ "$(grep '^release key 2:' <<<"$reported" || true)" != "$want_2" ]; then
        echo "error: $file does not embed the second release key as it should (${want_2:-none}):" >&2
        echo "$reported" >&2
        exit 1
    fi
    if ! grep -qx "cardinal2 $version" <<<"$(head -n1 <<<"$reported")"; then
        echo "error: $file reports '$(head -n1 <<<"$reported")', expected 'cardinal2 $version'" >&2
        exit 1
    fi
    case "$t" in
        *-linux-musl)
            if ! ldd "$out/$file" 2>&1 | grep -qE 'statically linked|not a dynamic executable'; then
                echo "error: $file is not static:" >&2
                ldd "$out/$file" >&2 || true
                exit 1
            fi
            say "$file is static"
            ;;
        *-linux-gnu)
            if command -v objdump >/dev/null; then
                glibc="$(objdump -T "$out/$file" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n1)"
                say "$file needs glibc >= ${glibc:-unknown}"
            fi
            ;;
    esac
    specs+=("$t=$out/$file")
done
if [ "${#specs[@]}" -eq 0 ]; then
    echo "error: nothing was built" >&2
    exit 1
fi
if [ -n "$build_only" ]; then
    say "built $version without signing, in $out"
    ls -l "$out" >&2
    echo "$out"
    exit 0
fi

say "writing and signing the manifest"
"$signer" manifest --version "$version" --commit "$commit" --date "$date" \
    --out "$out/manifest" "${specs[@]}"
"$signer" sign --secret "$secret" --public "$public" "$out/manifest"
"$signer" verify --public "$public" "$out/manifest" >&2
if [ -n "$public_2" ]; then
    "$signer" --second sign --secret "$secret_2" --public "$public_2" "$out/manifest"
    "$signer" --second verify --public "$public_2" "$out/manifest" >&2
fi
# The first install, published beside the binaries.
cp "$repo/install.sh" "$out/install.sh"
chmod 755 "$out/install.sh"

say "release $version is in $out"
ls -l "$out" >&2
echo "$out"
