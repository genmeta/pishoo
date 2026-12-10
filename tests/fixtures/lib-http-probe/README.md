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
