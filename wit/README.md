# Pishoo Rust SDK

The SDK provides guest bindings for the `guest` world in `pishoo:host@1.0.0`.
Build components for `wasm32-wasip2` and export the standard WASI HTTP incoming
handler for HTTP services.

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
- `http::client` supports synchronous requests and Pollable loops. Use
  `RequestBuilder::expect_subject` to bind a peer certificate subject.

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

For a transition release, `db::open_with(&db::HostDb, &plan, &[(version, check)])`
accepts an additional, explicitly tested layout without running an upgrade.
Provide a read-only SQL check that returns a single integer 1 when the required
columns, views, triggers and constraints are present. A failed check stops
the open. Unlisted versions follow the normal migration plan. Use
`migrate_with` to upgrade after all users of the shared database have drained.
Test the actual old statements against the target layout, including conflict
handling, generated IDs and affected row counts. A compatibility view alone
cannot change the version check in a previously compiled component.

`http::ParsedPath` decodes the path once for multiple template matches. Use
`{param}` for a single segment or `{*rest}` at the end of a template for a
nonempty suffix. Keep the query separate and use the `http::query` helpers to
reject duplicate parameters. `http::incoming` includes bounded JSON reads and
response writers. `http::sse_event` rejects control characters in event names
and IDs. `file_http::serve_file` serves ready files with HTTP validators and
ranges. Set `ServeOptions::media_type` when a representation has a media type
different from the stored metadata.
