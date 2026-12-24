#!/bin/sh
# Build a disposable guest, then run only the isolated developer walkthrough.
set -eu
host=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
fixture="$host/tests/fixtures/lib-http-demo"
if [ "${1:-}" = --init ] && [ "$#" -eq 2 ]; then
    # Copy only source inputs. mkdir fails if a developer already owns this path.
    mkdir -- "$2"
    mkdir -p -- "$2/wasm/src"
    cp "$fixture/jade.toml" "$fixture/.gitignore" "$2/"
    cp "$fixture/wasm/Cargo.toml" "$fixture/wasm/Cargo.lock" "$fixture/wasm/openapi.json" "$2/wasm/"
    cp "$fixture/wasm/src/lib.rs" "$2/wasm/src/"
    printf 'Created %s\n' "$2"
    exit 0
fi
if [ "$#" -gt 1 ] || [ "${1:-}" = --init ]; then
    echo "usage: sh tests/scripts/try-wasi-http.sh [--init NEW_DIR | DIR]" >&2
    exit 2
fi
project=$(CDPATH='' cd -- "${1:-$fixture}" && pwd)
cd "$host"
# Use the host checkout's Rust toolchain even for a copy outside the repository.
cargo build --locked --release --target wasm32-wasip2 \
    --manifest-path "$project/wasm/Cargo.toml" --target-dir "$project/wasm/target"
printf '%s\n' 'Testing the declared domains for https://www.baidu.com/ in a temporary identity'
PISHOO_HTTP_DEMO="$project" cargo test --locked --lib -- \
    --ignored --exact server::tests::network::ordinary::tutorial::try_http_demo \
    --test-threads=1 --nocapture
