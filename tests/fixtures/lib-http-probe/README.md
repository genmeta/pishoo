# Local Lib HTTP probe

The probe calls `/std/profile` and a fixture dependency that reports its
`LocalService` caller. The host acceptance test makes real HTTP/3 requests
as Alice and Bob and checks their names and subjects at both invocation levels.

Build outside the parent transport override configuration:

```sh
cd /tmp
cargo build --locked --release --target wasm32-wasip2 --manifest-path /path/to/pishoo/tests/fixtures/lib-http-probe/Cargo.toml
```

Run `dependent_libs_use_standard_local_http_with_real_caller_identity` alone
with `--ignored`. Set `PISHOO_PROFILE_REPO` to the Profile checkout and
`PISHOO_PROFILE_COMPONENT` to the matching WASM if it is outside
`dist/lib.wasm`. `PISHOO_LIB_HTTP_PROBE` can override the probe artifact.
The test uses isolated credentials and databases.

The `/sdk/` cases exercise the local SDK's ordinary HTTP client against
isolated HTTP/1.1 and HTTP/2 (TLS) peers. Rebuild the component after SDK changes,
then run the following from the Pishoo repository. These tests use a fresh
test catalog and the digest of the built component. They need no Profile
checkout or external network service.

```sh
cargo build --locked --release --target wasm32-wasip2 --manifest-path tests/fixtures/lib-http-probe/Cargo.toml
cargo test --locked --lib transport::wasi::sdk -- --ignored --test-threads=1
```
