#!/bin/sh
# Install the service of Cardinal Contact (`cardinal2`) for the current
# user (no root needed).
#
#   curl -fsSL https://www.stonecottageweb.com/cardinal/downloads/cardinal2/latest/install.sh | sh
#   curl -fsSL <a release source>/install.sh | sh -s -- <a release source>
#   sh install.sh /path/to/release/directory
#   CARDINAL2_RELEASES=<a release source> sh install.sh
#
# The release source is
# https://www.stonecottageweb.com/cardinal/downloads/cardinal2/latest unless
# one is given, as the first argument or in CARDINAL2_RELEASES.
#
# Downloads the binary for this machine named in the release's `manifest`,
# checks its size and hash against the manifest (BLAKE3 with b3sum, else
# SHA-256), and runs `cardinal2 install`, which puts it in ~/.local/bin and
# starts the systemd user service. Extra arguments after the source are
# passed to `cardinal2 install` (e.g. --force).
#
# What this script does NOT do: verify the release signature. POSIX sh has
# neither of the signatures' algorithms, so the hash check here only catches corrupted or truncated
# downloads. You are trusting this script and the host you fetched it from
# (over HTTPS). From then on, every `cardinal2 update` verifies the signed
# manifest against the release key compiled into the binary, and against the
# second one where it carries two. The script prints their fingerprints at
# the end: compare them with those the project publishes.
set -eu

die() { echo "install.sh: $*" >&2; exit 1; }

base="${1:-${CARDINAL2_RELEASES:-https://www.stonecottageweb.com/cardinal/downloads/cardinal2/latest}}"
[ $# -gt 0 ] && shift
base="${base%/}"

[ "$(uname -s)" = Linux ] || die "only Linux is supported"
case "$(uname -m)" in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) die "unsupported architecture $(uname -m)" ;;
esac
# The glibc build where it runs (it is faster: musl's allocator slows
# sync); else the static musl build, which runs anywhere.
targets="$arch-unknown-linux-gnu $arch-unknown-linux-musl"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/cardinal2-install.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT INT TERM

fetch() { # fetch NAME DEST
    case "$base" in
        https://*)
            if command -v curl >/dev/null 2>&1; then
                curl --proto '=https' --tlsv1.2 -fsSL "$base/$1" -o "$2" || die "could not download $base/$1"
            elif command -v wget >/dev/null 2>&1; then
                wget -q --https-only -O "$2" "$base/$1" || die "could not download $base/$1"
            else
                die "need curl or wget to download"
            fi
            ;;
        http://*) die "refusing plain http://; use https://" ;;
        file://*) cp "${base#file://}/$1" "$2" || die "could not read ${base#file://}/$1" ;;
        *://*) die "unsupported source $base" ;;
        *) cp "$base/$1" "$2" || die "could not read $base/$1" ;;
    esac
}

# value SECTION KEY: a quoted or bare value from the manifest.
value() {
    awk -v sec="[$1]" -v key="$2" '
        /^[ \t]*\[/ { inside = ($0 == sec); next }
        inside {
            line = $0
            sub(/^[ \t]*/, "", line)
            k = line; sub(/[ \t]*=.*/, "", k)
            if (k != key) next
            v = line; sub(/^[^=]*=[ \t]*/, "", v); sub(/[ \t]*$/, "", v)
            gsub(/"/, "", v)
            print v; exit
        }' "$tmp/manifest"
}

fetch manifest "$tmp/manifest"
version="$(awk -F'"' '/^version *=/ { print $2; exit }' "$tmp/manifest")"
[ -n "$version" ] || die "the manifest has no version"

# get TARGET: downloads and checks the build for TARGET into
# $tmp/cardinal; fails if it is missing, damaged, or does not run here.
get() {
    file="$(value "artifact.$1" file)"
    [ -n "$file" ] || return 1
    case "$file" in
        .*|*[!A-Za-z0-9._+-]*) die "unsafe file name in manifest: $file" ;;
    esac
    size="$(value "artifact.$1" size)"
    b3="$(value "artifact.$1" blake3)"
    sha="$(value "artifact.$1" sha256)"
    echo "Downloading cardinal2 $version ($1)..."
    fetch "$file" "$tmp/cardinal2"
    actual_size="$(wc -c <"$tmp/cardinal2" | tr -d ' ')"
    [ "$actual_size" = "$size" ] || die "size mismatch: got $actual_size bytes, manifest says $size"
    if command -v b3sum >/dev/null 2>&1 && [ -n "$b3" ]; then
        got="$(b3sum --no-names "$tmp/cardinal2")"; want="$b3"; algo=BLAKE3
    elif [ -n "$sha" ] && command -v sha256sum >/dev/null 2>&1; then
        got="$(sha256sum "$tmp/cardinal2" | cut -d' ' -f1)"; want="$sha"; algo=SHA-256
    elif [ -n "$sha" ] && command -v shasum >/dev/null 2>&1; then
        got="$(shasum -a 256 "$tmp/cardinal2" | cut -d' ' -f1)"; want="$sha"; algo=SHA-256
    else
        die "need b3sum, sha256sum, or shasum to check the download"
    fi
    [ "$got" = "$want" ] || die "$algo mismatch for $file; refusing to install it"
    echo "$algo hash matches the manifest."
    chmod 755 "$tmp/cardinal2"
    if ! "$tmp/cardinal2" version >/dev/null 2>&1; then
        echo "That build does not run on this system."
        return 1
    fi
}

ok=""
for t in $targets; do
    if get "$t"; then ok=1; break; fi
done
[ -n "$ok" ] || die "release $version has no build for $arch Linux that runs on this system"
"$tmp/cardinal2" version
"$tmp/cardinal2" install "$@"

echo
echo "Release key fingerprint (compare with the one the project publishes):"
"$tmp/cardinal2" version | sed -n -e 's/^release key: */  /p' -e 's/^release key 2: */  second: /p'
