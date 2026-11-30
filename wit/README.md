# Pishoo Rust SDK

## Interface sources

`pishoo.wit` contains the Pishoo identity packages and their binding worlds.
The Rust SDK uses the `sdk` world, which combines `identity-v1`, `identity-v2`,
and `call-context`. The host selects these worlds individually. Each interface
package carries its own version in its declaration.

The SDK crate and developer bundle include `pishoo.wit`. The host's separate
`pishoo-execution/` directory defines `pishoo:execution/runtime@0.1.0` and its
standard WASI dependencies for command execution.

## Verified identity

`context::caller_service()` exposes `pishoo:identity/call-context@0.3.0`.
It returns the direct same-identity calling Lib as `(author/package,
author_owner_hash, version)`. The verified author subject belongs to the running
Lib resource and is retained during package replacement. Owner-managed previews
use the verified execution owner's hash as their service subject. External HTTP requests return
`None`. Original visitor identity is available through `identity::caller()`.

`pishoo-sdk` exports `identity` for the two-function
`pishoo:identity/request-identity@0.2.0` interface. The host reads verified
identity facts directly; the tuple is `(name, owner_hash from certificate SKI)`.
The old `request_identity` export (@0.1.0) remains available for existing Libs.
`signatures` keeps its @0.1.0 interface.

```rust
use pishoo_sdk::identity;

let local: (String, String) = identity::local();
let caller: Option<(String, String)> = identity::caller();
let owner = caller.as_ref() == Some(&local);
```

Both name and hash must match. Anonymous HTTP requests and background runs return
`None` for caller. Invalid SKI on a named identity traps rather than returning an
empty hash. Outgoing calls do not change these invocation facts.

For a Rust Lib targeting Pishoo 0.9.2, add the SDK dependency from crates.io to
the Lib's `Cargo.toml`.

```toml
[dependencies]
pishoo-sdk = "=0.1.0"
wasip2 = "=1.0.4"
```

When building against an extracted developer bundle, add `path = "../sdk"` to
the `pishoo-sdk` dependency if the Lib and SDK directories are siblings.

```rust
use pishoo_sdk::{request_identity, signatures};

let local: String = request_identity::local_name();
let caller: Option<String> = request_identity::caller_name();
let owner: bool = request_identity::caller_is_owner();

let data = b"hello";
let signature = signatures::sign(data)?;
let valid = signatures::verify(&signature, data, &local)?;
```

The signing example assumes a function returning an appropriate `Result`.
`caller_name()` returns `None` for anonymous callers. `caller_is_owner()` requires
both the normalized name and certificate owner hash to match. Signature inputs
are limited to 1 MiB, signatures to 8 KiB; verification uses only the current local
or verified caller identity. Other identities return `VerifyError::Unavailable`.

Build HTTP components for `wasm32-wasip2`, exporting the standard
`wasip2::exports::http::incoming_handler::Guest` handler with
`wasip2::http::proxy::export!`. The SDK identity functions are WASM imports supplied
by Pishoo. They cannot run as a native client or authenticate a caller themselves.
Ordinary installed Libs use standard WASI HTTP through their Endpoint and native API resources; daccess still authorizes each
complete HTTP method/path. Use a Pishoo host with the request-identity interface.

The developer bundle contains the SDK, WIT and documentation. Build and publish
signed WAZ packages with Jade; the retired embedded-signature packer is not bundled.
Business App/Lib sources are maintained in independent product repositories and are
not bundled with the SDK. Online package installation applies runtime resources
immediately and does not change access rules.

Standard HTTP streaming uses WASI P2 Body, output streams and clocks directly;
no SDK event interface is required.
The experimental `pishoo:events/change@0.1.0` import is no longer provided.
Components built against that experiment must be rebuilt using supported imports.
