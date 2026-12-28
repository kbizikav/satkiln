#!/bin/sh
# Build the release archive for this machine into dist/.
set -eu
target=$(rustc -vV | sed -n 's/^host: //p')
cargo build --release --locked
name=satkiln-$target
rm -rf "dist/$name"
mkdir -p "dist/$name"
cp target/release/satkiln README.md LICENSE-MIT LICENSE-APACHE "dist/$name/"
cd dist
tar czf "$name.tar.gz" "$name"
rm -r "$name"
shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256"
