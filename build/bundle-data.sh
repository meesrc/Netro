#!/usr/bin/env bash
# Fills the data folder that is shipped in a release archive, so that a fresh
# download works without fetching anything first:
#
#   data/geo/    the geoip / geosite data, the same copy that is embedded in
#                the program (internal/geo)
#   data/xray/   the Xray core for the target, with the installed.json note
#                that internal/xray writes after its own download
#
# Usage: bundle-data.sh <data dir> <xray tag> <xray asset>...
#
#   build/bundle-data.sh bin/data v26.11.9 windows-64
#   build/bundle-data.sh Netro.app/Contents/MacOS/data v26.11.9 macos-arm64-v8a macos-64
#
# An asset is the middle of the archive name (Xray-<asset>.zip). With two
# assets (macOS) the two cores are joined into one universal binary.
#
# Used by .github/workflows/release.yml; runs in Git Bash on Windows as well.
set -euo pipefail

data=$1 tag=$2
shift 2
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

mkdir -p "$data/geo" "$data/xray"
cp "$root/internal/geo/cn.txt" "$root/internal/geo/sites.txt.gz" "$data/geo/"

binary=xray
case $1 in windows-*) binary=xray.exe ;; esac

first_sum= first_url=
parts=()
for asset in "$@"; do
  url="https://github.com/XTLS/Xray-core/releases/download/$tag/Xray-$asset.zip"
  curl -fsSL --retry 3 -o "$work/$asset.zip" "$url"
  curl -fsSL --retry 3 -o "$work/$asset.dgst" "$url.dgst"
  # The project publishes checksums beside each archive, as "SHA2-256= <hex>".
  want=$(grep -iE '^SHA(2-)?256[[:space:]]*=' "$work/$asset.dgst" | sed -E 's/^[^=]*=[[:space:]]*//' | tr -d '\r[:space:]' | tr 'A-F' 'a-f')
  got=$(sha256 "$work/$asset.zip")
  if [ -z "$want" ] || [ "$want" != "$got" ]; then
    echo "Xray-$asset.zip does not match its published checksum (want '$want', got '$got')" >&2
    exit 1
  fi
  mkdir "$work/$asset"
  # The Windows runners no longer have unzip, but they do have 7z.
  if command -v unzip >/dev/null 2>&1; then
    unzip -q -j "$work/$asset.zip" "$binary" -d "$work/$asset"
  else
    7z e -y -bso0 -bsp0 -o"$work/$asset" "$work/$asset.zip" "$binary"
  fi
  parts+=("$work/$asset/$binary")
  if [ -z "$first_url" ]; then first_sum=$got first_url=$url; fi
done

if [ ${#parts[@]} -eq 1 ]; then
  cp "${parts[0]}" "$data/xray/$binary"
else
  lipo -create -output "$data/xray/$binary" "${parts[@]}"
fi
chmod 755 "$data/xray/$binary"

# The note the app keeps beside the core. The checksum is what its update
# compares with the published one to tell that nothing is new; of a universal
# binary it is the first asset's.
cat > "$data/xray/installed.json" <<EOF
{
  "version": "${tag#v}",
  "sha256": "$first_sum",
  "source": "$first_url"
}
EOF
echo "bundled: geo data, Xray ${tag#v} ($*)"
