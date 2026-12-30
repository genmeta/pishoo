# Pishoo Rust SDK

The SDK provides guest bindings for the `guest` world in `pishoo:host@1.0.0`.
Build components for `wasm32-wasip2` and export the standard WASI HTTP incoming
handler for HTTP services.

## Ordinary HTTP and HTTPS

Use `http::get`, `http::post` or `http::request(method, url)` only with
explicit WAZ v2 network addressing. Before sending credentials, check that
`jade build --json` reports `result.addressing.mode` as `explicit` and that
the deployed version declares the exact origin in `network.domains`.
An empty list denies ordinary HTTP. Omitting the declaration retains legacy
addressing, which can interpret an HTTPS hostname as a DHttp identity.
When Jade builds Rust sources with this SDK, it passes the selected
addressing mode to Cargo. A known legacy build returns `HttpErrorKind::Denied`
for ordinary URLs before dispatch. DHttp requests remain available. This
build-time check cannot inspect the running release. Older builders,
standalone Cargo builds and prebuilt components still require explicit
verification of the final WAZ.

For a controlled loopback example, declare `http://127.0.0.1:18084` in
`network.domains`. The application supplies authentication as appropriate.

```rust,no_run
use pishoo_sdk::http;
use serde_json::Value;

fn exchange(input: &Value) -> Result<(u16, Option<Value>), http::HttpError> {
    let response = http::post("http://127.0.0.1:18084/session-exchange")?
        .json(input)?
        .send()?;
    let status = response.status();
    if status != 200 {
        return Ok((status, None));
    }
    Ok((status, Some(response.json(64 * 1024)?)))
}
```

Use `.header(name, value)` for application headers and `.body(bytes)` for
raw bytes. Set the body once. The SDK sets Content-Length from the encoded
bytes so the host can reject oversized requests before connecting.
Check `status()` and `headers()` before consuming
the response with `bytes(limit)` or `json(limit)`. Both reject oversized bodies.
`HttpError::kind()` distinguishes transport, TLS, timeout, permission, size
and format failures. `HttpError::status()` preserves a received status on
read or decode failure. Reading an early success response can continue the
upload. Reading an early refusal stops producing request data while keeping
the response readable. Requests use host limits without automatic redirects
or retries. For direct streaming access see the
[WASI HTTP example](../docs/wasi-http-lib.md).

## Private storage

The host preopens the Lib's private volume at `/db` only when the final
component imports neither `pishoo:host/db` nor `pishoo:host/fs`. Transitive
imports count. Identity and HTTP alone leave the directory available. A
different version may lose path access while its data remains intact.
See the [import table and bounded configuration reader](../docs/lib-storage.md).

## Identity and host services

- `identity::current()` returns one host-verified invocation context. Direct
  callers, delegates, local services and anonymous requests have distinct
  variants. Local services also carry the authenticated origin of their call.
- `signatures::sign` binds bytes to the executing package and a domain of 1–64
  characters in `[a-z0-9._-]`. Verification uses the local or active TLS peer
  key and checks the name, subject, certificate sequence and algorithm.
- `db::HostDb` implements `Executor` and `Database` for the Lib's private SQLite
  database. Pass an alternate implementation to `migrate_with` in native tests.
- `fs` manages files by scope and ID. Use `create` for a resumable upload or
  `open_temp` for a one-shot upload. The host unlinks an uncommitted temporary
  file when it drops the handle.
- `http::client` supports DHttp requests in synchronous and Pollable loops.
  `Target::Local` uses `~`. `Target::Peer` accepts a short name such as
  `team.lab`, its shorthand `team.lab~`, or a full name such as
  `team.lab.dhttp.net`. A root dot is allowed only on names without `~`.
  The SDK rejects the bare namespace `dhttp.net` and repeated suffixes.
  It expands the name before adding a certificate sequence. For example,
  `team.lab` with sequence `443` produces `team.lab.dhttp.net:443`. Use
  `RequestBuilder::expect_subject` to bind a peer certificate subject.
  The SDK encodes certificate sequences up to 2147483647. Wasmtime WASI
  HTTP 48.0.12 passes the full sequence to Pishoo for certificate matching.
  Ordinary TCP ports remain limited to 1–65535. Some hosts, including those
  using 49.0.4, reject larger sequences in `set_authority`. Never retry
  without the sequence.
  The SDK's TLS subject mismatch mapping is DHttp-specific.

```rust,no_run
use pishoo_sdk::{db::{self, MigrationPlan}, identity};

fn prepare_storage() -> Result<(), db::MigrateError> {
    db::migrate(&MigrationPlan {
        target: 2,
        fresh: "CREATE TABLE item (id INTEGER PRIMARY KEY, label TEXT)",
        upgrades: &[(1, 2, "ALTER TABLE item ADD COLUMN label TEXT")],
    })
}

fn can_update() -> bool {
    identity::current().is_owner_or_delegated()
}
```

A migration returns immediately when the database is current. Otherwise it
checks the version again under an immediate transaction. A version-zero
database must have an empty user schema. For upgrades, supply ordered steps
from each supported version to the target. The version update and schema
changes commit together. `Transaction::commit` and `rollback` consume the
handle.

`http::ParsedPath` decodes the path once for multiple template matches. Use
`{param}` for a single segment or `{*rest}` at the end of a template for a
nonempty suffix. Keep the query separate and use the `http::query` helpers to
reject duplicate parameters. `http::incoming` includes bounded JSON reads and
response writers. `http::sse_event` rejects control characters in event names
and IDs. `file_http::serve_file` serves ready files with HTTP validators and
ranges. Set `ServeOptions::media_type` when a representation has a media type
different from the stored metadata.
