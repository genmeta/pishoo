#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
for project in profile group/wasm message calendar/lib journal; do
    cargo build --locked --target wasm32-wasip2 --manifest-path "../$project/Cargo.toml" --target-dir "$PWD/target/wave2"
done
