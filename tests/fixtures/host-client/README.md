# Host capability acceptance component

Exports standard WASI HTTP incoming-handler and CLI run. Imports the SDK's
`pishoo:host@1.0.0` and standard WASI outgoing HTTP. The HTTP handler
exercises identity, managed databases and managed files, or calls `/std/native`.
The CLI checks that it has no caller and writes its result through the host DB.

Rebuild from outside the parent integration Cargo configuration:

```sh
cd /private/tmp
cargo build --offline --locked --manifest-path /absolute/path/to/pishoo/tests/fixtures/host-client/Cargo.toml --target wasm32-wasip2 --release
cp /absolute/path/to/pishoo/tests/fixtures/host-client/target/wasm32-wasip2/release/pishoo_host_client.wasm /absolute/path/to/pishoo/tests/fixtures/pishoo-host-client.wasm
```

`host_client` unit tests execute the checked-in component, including local
streaming and bounded background runs. `host_client_real_dhttp_transport` is
ignored by default; run it alone with `--ignored` because it sets global
TLS/DNS/home resources and requires OpenSSL and loopback UDP.
