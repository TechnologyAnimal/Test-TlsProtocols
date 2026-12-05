#!/bin/sh
# Update the embedded Chrome Root Store reference dataset (ADR-005).
#
# Usage: tools/chrome-root-store/update.sh <chromium-commit-sha>
#
# Downloads root_store.textproto, root_store.certs, additional.certs and
# Chromium's LICENSE at the given commit from chromium.googlesource.com, keeps
# only the PEM blocks of the two .certs files (root_store.pem, additional.pem;
# upstream interleaves an openssl text dump), and writes provenance.json with
# the upstream and embedded SHA-256 digests. Run by a maintainer; scans
# never download trust material. Review the diff, then run
# `go test ./internal/chain`, which checks the files against provenance.json
# and the anchors against the textproto.
set -eu

commit=${1:?usage: $0 <chromium-commit-sha>}
case $commit in
  *[!0-9a-f]* | "") echo "commit must be a full lowercase hex SHA" >&2; exit 2 ;;
esac
[ ${#commit} -eq 40 ] || { echo "commit must be 40 hex characters" >&2; exit 2; }

root=$(cd "$(dirname "$0")/../.." && pwd)
out="$root/internal/chain/data/chrome-root-store"
base="https://chromium.googlesource.com/chromium/src/+/$commit"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fetch() { # path, destination
  curl -fsS --proto '=https' "$base/$1?format=TEXT" | base64 -d > "$2"
}
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

fetch net/data/ssl/chrome_root_store/root_store.textproto "$tmp/root_store.textproto"
fetch net/data/ssl/chrome_root_store/root_store.certs "$tmp/root_store.certs"
fetch net/data/ssl/chrome_root_store/additional.certs "$tmp/additional.certs"
fetch LICENSE "$tmp/LICENSE"

pem() { awk '/^-----BEGIN CERTIFICATE-----$/,/^-----END CERTIFICATE-----$/' "$1"; }
pem "$tmp/root_store.certs" > "$tmp/root_store.pem"
pem "$tmp/additional.certs" > "$tmp/additional.pem"
version=$(sed -n 's/^version_major: *\([0-9][0-9]*\).*/\1/p' "$tmp/root_store.textproto")
[ -n "$version" ] || { echo "no version_major in root_store.textproto" >&2; exit 1; }

mkdir -p "$out"
cp "$tmp/root_store.textproto" "$tmp/root_store.pem" "$tmp/additional.pem" "$tmp/LICENSE" "$out/"
cat > "$out/provenance.json" <<JSON
{
  "source": "chromium/src net/data/ssl/chrome_root_store",
  "url": "$base/net/data/ssl/chrome_root_store/",
  "commit": "$commit",
  "retrieved_at": "$(date -u +%Y-%m-%d)",
  "version_major": $version,
  "license": "BSD-3-Clause",
  "upstream_sha256": {
    "root_store.textproto": "$(sha "$tmp/root_store.textproto")",
    "root_store.certs": "$(sha "$tmp/root_store.certs")",
    "additional.certs": "$(sha "$tmp/additional.certs")",
    "LICENSE": "$(sha "$tmp/LICENSE")"
  },
  "embedded_sha256": {
    "root_store.textproto": "$(sha "$tmp/root_store.textproto")",
    "root_store.pem": "$(sha "$tmp/root_store.pem")",
    "additional.pem": "$(sha "$tmp/additional.pem")",
    "LICENSE": "$(sha "$tmp/LICENSE")"
  }
}
JSON
echo "updated $out to Chrome Root Store v$version at $commit"
