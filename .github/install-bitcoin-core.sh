#!/bin/sh
# Put bitcoind and bitcoin-cli into the directory $1. The checksums were copied from
# https://bitcoincore.org/bin/bitcoin-core-30.2/SHA256SUMS on 2026-12-28.
set -eu
version=30.2
case "$(uname -s)-$(uname -m)" in
Linux-x86_64) target=x86_64-linux-gnu sum=6aa7bb4feb699c4c6262dd23e4004191f6df7f373b5d5978b5bcdd4bb72f75d8 ;;
Linux-aarch64) target=aarch64-linux-gnu sum=73e76c14edc79808a0511c744d102ffbb494807ee90cbcba176568243254b532 ;;
Darwin-arm64) target=arm64-apple-darwin sum=c2ecab62891de22228043815cb6211549a32272be3d5d052ff19847d3420bd10 ;;
Darwin-x86_64) target=x86_64-apple-darwin sum=99d5cee9b9c37be506396c30837a4b98e320bfea71c474d6120a7e8eb6075c7b ;;
*) echo "no Bitcoin Core build for this machine" >&2; exit 1 ;;
esac
file=bitcoin-$version-$target.tar.gz
mkdir -p "$1"
cd "$1"
curl -fsSLO --retry 5 --retry-all-errors "https://bitcoincore.org/bin/bitcoin-core-$version/$file"
echo "$sum  $file" | shasum -a 256 -c -
tar xzf "$file" --strip-components 2 "bitcoin-$version/bin/bitcoind" "bitcoin-$version/bin/bitcoin-cli"
rm "$file"
