# Standard HTTP stream lifecycle probe

A real WASI P2 component using only standard HTTP and monotonic-clock imports.
It has no Message, database, identity, CLI, or events dependency. `/sse`, `/ndjson`
and `/text` exercise different response content types with periodic bytes;
`/binary?count=16` exercises bounded output backpressure. `/idle` waits on a
60-second standard timer, `/eof` closes its body then waits, and `/trap` fails
after sending headers. `/budget?count=20` combines real one-second waits and
bounded computation to exercise replenishment beyond the CLI deadline. The optional `count` query bounds periodic output.

`/authority?<authority>` returns the value read back from a WASI outgoing
request or `rejected` if its setter fails. It never sends that request.

The `/exchange/` probes use the standard outgoing handler. With no query they
address an in-memory fixture. A raw query of `https://localhost:<port>`
selects the isolated loopback TLS server. The test driver advances the guest
with request bytes.
`future` drops a pending response, `stream` drops the input stream and parent
body separately, and `trailers` finishes that body and drops the pending
trailers after sending another upload byte. With the upload still open,
`cancel` waits for cancellation and `trap` fails before returning headers.
`waitbody` blocks on another response byte and requires a stream error on
revocation. `finish` closes just the upload and verifies the remaining response. Run
`cargo test --locked --lib lifecycle::outgoing -- --nocapture` from the host
repository to see the order of resource drops under the paused Tokio clock.

The `/network?<url>` probe performs a GET and reports the status and body or
the WASI error. `/network/duplex` uses one response byte to compute a second
upload chunk. `/network/early` polls both the response and upload,
`/network/stall` waits with an open upload, and `/network/short` requests
a shorter idle timeout. These tests use normal target selection and
authorization. Run `cargo test --locked --lib materials::transport::wasi`
from the host repository. This fixture only belongs in isolated tests.

Build with `cargo build --locked --release --target wasm32-wasip2` in this directory.
Copy `target/wasm32-wasip2/release/lib_stream_probe.wasm` to
`../pishoo-stream-probe.wasm` after changing the source. Native tests use the
checked-in component, so they do not require a guest compiler.
