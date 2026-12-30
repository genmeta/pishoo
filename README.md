<p align="center">
  <img src="https://media.dhttp.net/img/pishoo/pishoo-readme-title.jpg" alt="PISHOO — It's the gateway that keeps your data private and secure." width="900">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.9.5--dev-1f6feb?style=flat-square" alt="Development version 0.9.5">
  <img src="https://img.shields.io/badge/Rust-2024-dea584?style=flat-square&logo=rust&logoColor=white" alt="Rust 2024">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-4c956c?style=flat-square" alt="Apache-2.0 license"></a>
</p>

Pishoo takes its name from Pixiu (貔貅), an auspicious creature in ancient Chinese mythology. The name reflects its role in protecting local data, securing the network boundary, and controlling external access. Like Nginx in the conventional HTTP stack, Pishoo provides web serving, reverse proxying, load balancing, and support for NAT traversal in the DHttp stack. The key difference is how services are exposed. A conventional Nginx deployment typically exposes a service through a fixed listening port on a publicly reachable address. With DHttp, the service itself does not need a fixed public IP address or port, allowing Pishoo to be deployed on any endpoint.

## Why Pishoo?

**Gateways Protect Data Assets:** Why does your private data often seem more exposed than the data held by large platforms? One reason is that large platforms place gateways in front of their services. Like a gate that protects private territory, a gateway helps control what a service exposes and who can access it. Put Pishoo in front of the data and services you run yourself to retain that control.

- **Personal Server:** Cloud servers are not your only option. With Pishoo, you are free to choose any device as your personal server.
- **Agent Home:** The best way to access your AI agent is directly in your browser, not through a chat app. To make that possible, run your agent behind Pishoo.

## How it works

- **DHttp Inside:** Pishoo is a DHttp-native gateway that lets any endpoint expose services without requiring a public IP address or a fixed listening port.
- **APIs Everywhere:** The agentic internet is driving a new wave of API openness, in which every agent ultimately has its own open API.
- **Access Control:** Open APIs do not mean unrestricted access. Pishoo grants API access to authorized names rather than requiring a traditional login.

## Getting started

Pishoo 0.9 uses per-identity SQLite configuration, name-based access control,
and WASM components. See the [Pishoo documentation](https://docs.dhttp.net/en/docs/core-components/pishoo) for configuration and usage.

This development branch supports independent package upgrades and retains compatible store versions. See the [release notes](CHANGELOG.md#unreleased) and [package format](WAZ.md).

### Local development build

Use Rust 1.97.1 and a native C/C++ toolchain. The locked build resolves Daccess 0.3.0 and the transport crates from crates.io.

```sh
cd pishoo
cargo build --locked -p pishoo --bin pishoo
cargo test --locked --workspace -- --test-threads=1
cargo check --locked --workspace --all-targets
```

The host build is independent of frontend tooling. Business products live in six independent repositories: Workspace, Introduction, Profile, Message, Calendar and Journal. Calendar and Journal each keep their App and Lib together, publishing one signed .waz per product. Pishoo contains native services, reserved std APIs, WASM runtime, WIT/SDK and transport test fixtures. Host release packages contain no business App/Lib artifacts; install Workspace explicitly after starting Pishoo, as shown below. First-time host builds need access to GitHub and crates.io. Run `./target/debug/pishoo` with credentials in your account’s `~/.dhttp`. Ancestor or user-level Cargo path patches can override registry dependencies; use a checkout outside those configured directories when reproducing it.

### Package releases

New `.waz` releases use WAZ v2 with `manifest.toml`, a final embedded `[signature]`, `wasm/<name>.wasm`, `web/` and English man-style `docs/manual.md`. README and CHANGELOG use external links. Historical WAZ v1 JSON releases retain their original verification rules. See [WAZ format](WAZ.md). Publication and installation reject legacy WEBC releases; rebuild application packages and update both registry and host readers before rollout. Existing installed resources and private data are retained. This preparation does not migrate, delete or re-sign stored releases.

### Install Pishoo

Pishoo supports mainstream Linux distributions and macOS on both Arm and x86 architectures. Install the `gmutils` operations toolkit alongside Pishoo to manage identities and install Apps from the store. The two host packages can be installed in either order; Pishoo has no runtime dependency on gmutils.

#### Linux (Debian 11+)

```sh
sudo install -d -m 0755 /etc/apt/keyrings
wget -qO- https://download.dhttp.net/ppa/key/public.key | gpg --dearmor | sudo tee /etc/apt/keyrings/genmeta.gpg > /dev/null

sudo tee /etc/apt/sources.list.d/genmeta.sources > /dev/null <<'EOF'
Types: deb
URIs: https://download.dhttp.net/ppa/genmeta
Suites: stable preview
Components: main
Signed-By: /etc/apt/keyrings/genmeta.gpg
EOF

sudo apt update
sudo apt install pishoo gmutils
```

The Linux package runs `pishoo.service` as root. It loads the DHTTP global home
(default `/etc/dhttp`) and `.dhttp` under each account's actual home from the
system account database. This supports `/root`, `/home`, `/var/home` and custom
home locations across distributions. Account discovery uses `getent passwd`
(NSS), with `/etc/passwd` as the fallback on systems without `getent`.

Each identity keeps its configuration, credentials and data in its original
directory. Reloading the service configuration discovers new accounts and identities.
Duplicate normalized identity names are rejected with both paths in the diagnostic.
Upgrades remove the previous unmodified package-generated single-user override.
Administrator unit files and customized overrides are preserved. An explicit
`DHTTP_HOME` in a service override selects that home for hosting and process
logging. No `dhttp` group membership is required.

#### macOS

```sh
brew tap genmeta/preview https://github.com/genmeta/homebrew-preview
brew trust genmeta/preview
brew update
brew install pishoo gmutils
```

### Create an identity

You can purchase a name and certificate, then place them in the appropriate location. However, we recommend using `gmutils` to install them automatically.

```sh
genmeta identity apply
```

### Install Workspace from the store

Install a gmutils version that provides `genmeta install`, configure your identity,
then check or start the Pishoo service:

```sh
# Debian/Ubuntu: the package normally enables and starts the system service.
systemctl status pishoo

# macOS (current user's service)
brew services start pishoo
```

On Debian/Ubuntu, manual startup is only needed if the service is disabled or
installation-time startup was prevented by system policy. Use
`sudo systemctl enable --now pishoo` when you want to enable and start it.

Once Pishoo has loaded the identity and is reachable, run the following **as the
account that owns the identity**, replacing `alice.smith` with its name:

```sh
genmeta install workspace --id alice.smith
```

The running identity's host downloads and verifies Workspace and its required dependencies. Open `https://<identity>/app/workspace/` after installation. Update discovery uses Registry history and installed constraints. The host checks the signed archive, retained dependencies and [shared database requirements](WAZ.md#shared-database-compatibility) at installation. Independent upgrades retain older store releases and leave other packages unchanged.

Installing a newer version of an existing store package requires a direct request from the identity owner, including through the legacy installation route. Omitting `from_version` does not grant upgrade authority. A batch checks the same condition for every selected package before downloading.

Pishoo package installation and startup initialize native services and databases
without downloading business Apps or invoking gmutils. Store unavailability does
not prevent host installation or startup. Installing an App is an explicit step
for each identity; it preserves the normal ACL and dependency rules.

Package installation and upgrades require the registry's `author` / `.waz` protocol.
Deploy the compatible registry and publish the application releases before upgrading
through Workspace. The requested package and dependencies that need updating are
validated and committed together. WAZ v2 dependencies and host requirements use Cargo version requirements.
A bare `1.2.3` permits compatible releases. Use `=1.2.3` to pin a release.
Pishoo reuses matching installed dependencies and honors explicit targets.
For a missing range, the host searches the authenticated publisher's version
history for the newest compatible release whose dependencies can be resolved.
It verifies the selected archives before committing. Requests, downloads and
responses use concrete versions. Conflicts with other installed applications
reject the update, and failures restore the previous installation. Same-author API
and capability changes preserve existing ACL rules and private data. See the
[preview.5 release notes](CHANGELOG.md#090-preview5---2026-10-23).

### Deploy a development build directly

For a Lib with a `[network]` declaration, start with the
[WASI HTTP tutorial in Chinese](docs/wasi-http-lib.md). It runs a Rust
component on a temporary identity and sends one HTTPS GET to www.baidu.com.
Use Jade 0.1.6 or later to build, deploy and publish these projects. See the
[Jade developer guide](https://github.com/genmeta/gmutils/blob/v0.9.6/jade/NETWORK.zh-CN.md).

Use a running development identity for unsigned builds. In a Jade project,
`jade deploy` builds a WAZ and installs it persistently on the local development
identity. To let a different machine deploy, the target owner first binds the
caller's contact and grants access to the required operations. In Workspace,
the **Application deployment** permission set groups POST and DELETE on
`/std/sys/deploy`. You can grant either method independently.

```sh
# On the target owner's machine
genmeta access --id dev.alex.chen /std/sys/deploy allow bob.lee.dhttp.net --method POST
# Optional permission to remove development releases
genmeta access --id dev.alex.chen /std/sys/deploy allow bob.lee.dhttp.net --method DELETE

# In the project on Bob's machine
jade deploy dev.alex.chen --id bob.lee
```

Grant these permissions only to trusted developers. POST installs or replaces
unsigned builds that can use existing application data and ACLs. DELETE removes
one exact development release. Each method requires its own named grant on
this path. Wildcards, parent paths and store installation grants do not qualify.
To revoke one grant, use `remove` in place of `allow` with the same method.

Jade sends the unsigned WAZ v2 build and any local `path` dependencies together.
Pishoo reuses compatible installed versions and fetches missing dependencies
from its authenticated store. Downloaded releases undergo the usual publisher,
receipt and signature checks. The caller only needs deployment permission.
A standard Lib in the upload requires its standard publisher as the caller.

Pishoo checks the full graph, host requirements and routes before committing
the installation. Failure keeps the previous applications and dependencies.
Installed packages and data persist after Jade exits and Pishoo restarts.
A single development build can coexist with store releases under the same
author and a distinct version. It takes precedence for unversioned requests.
Every version shares the same data, so grant deployment only to developers
trusted with that data. Removing the build restores the saved store default.
The upload supports up to 100 packages and 64 MiB of compressed or expanded
content. The full installation can include up to 100 new or replaced packages.

Use `jade undeploy dev.alex.chen --id bob.lee` from the same project to
remove that exact development release. Pishoo retains data and dependencies.
See [development deployments](docs/jade-deploy.md) for the wire format and checks.

### Configuration

Database SQL stays with its owning module: related runtime statements use named constants in `sql.rs`; schemas and migrations stay under `sql/` (enforced by `tests/repo_layout.rs`). Test-only historical schemas remain in `tests/fixtures/`.

Listening is stored in `<identity>/.volume/sys/database` as the `setting` key `listen`; an absent key keeps the identity stopped across discovery and restarts. `genmeta listen --id NAME internal` opts in, `all` selects both internal and external scopes, and `genmeta listen --id NAME off` deletes the key after confirmation. Proxy rows use `proxy_location`. Legacy `db/config.db` is preserved but ignored. Valid v3 settings are retained.

Local mounts allow 30 seconds for TCP connection and HTTP setup together.
For ordinary HTTP, a 300-second idle timer starts at dispatch. Each nonempty
request body chunk consumed by the HTTP sender restarts the timer. Empty
frames, the end of the upload, trailers and informational responses leave
the deadline unchanged. A continuous upload can take longer than 300 seconds.
The timer stops at the final response headers. Response bodies stream without
a total time limit. A successful response can finish while an upload continues.
An early rejection stops the upload and preserves the upstream response.
Proxy timeouts return 504. The proxy never retries a write.

Local proxies support HTTP/3 WebSocket extended CONNECT (`:protocol=websocket`,
version 13). Pishoo translates the upstream HTTP/1.1 upgrade into an H3 200.
The upstream upgrade request and handoff share a separate 30-second
deadline. An established tunnel has no proxy idle timer. Pishoo
forwards frames, including Ping and Pong, unchanged in both directions.
For disconnects, set `RUST_LOG=warn,pishoo::routes::proxy=debug` and restart.
The global `log/error.log` records a session number, the loopback address,
elapsed time and how the tunnel ended. The access log records the handshake
only. Use `trace` briefly for the direction and size of each forwarded chunk.

All system HTTP routes are reserved under `/std`, including Lib execution for authenticated publisher `std.dhttp.net` at its declared path prefixed with `/std`. Other Libs use `/<name>` plus their declared path; a nonstandard journal declaring `/std/xxxx` is exposed only at `/journal/std/xxxx`. Missing system paths return 404 and unsupported Lib methods return 405 without reaching proxies. Ordinary `/api/*` and `/file/*` belong to configured proxies independently of loaded Libs. Home Assistant and OpenCode can use their native upstream paths.

Listen and mount management require the verified identity owner. HTTP writes
commit the desired settings and trigger reconciliation. Use `genmeta mount`
and `genmeta unmount` to manage proxy destinations from the CLI.

**HTTP and WebSocket mounts** send the verified DHttp domain as the
upstream `Host` on both new and existing mounts. For example, with
`genmeta mount --id alice.smith / 127.0.0.1:8080`, an external request for
`alice.smith.dhttp.net` connects to `127.0.0.1:8080` and sends
`Host: alice.smith.dhttp.net`. No remount or additional option is required.
Before upgrading, check that the upstream accepts this domain and selects
the intended virtual host. Pishoo returns upstream rejections without
retrying with the loopback address.

Pishoo checks the HTTPS authority against the local TLS identity and
replaces any client-supplied `Host` with the canonical identity name.
It discards incoming `Forwarded` and `X-Forwarded-*` headers. For external
requests, `X-Forwarded-Host` carries the canonical name plus the verified
certificate sequence if supplied, and `X-Forwarded-Proto` is `https`.
The sequence stays out of `Host` because HTTP interprets that suffix as
a TCP port. Local calls without a handshake keep the loopback address
and port as `Host` and carry neither forwarded field. Trust these two
fields only from Pishoo. Treat `X-Scheme`, `X-Real-IP` and `X-Original-Host`
as client input. No forwarding field authenticates a visitor.

ACL management uses `/std/acl/rule/list` and resources under `/std/acl/rule/{grantee}`. Rules address a grantee, method and resource path. Reviews use `/std/acl/review/list` and `/std/acl/review/{id}`, with decisions submitted by PATCH to the review resource. `GET /std/acl/permission/list` exposes host permission groups and groups declared by loaded Libs.

Startup creates `.volume/sys/{setting,pkg,access,contact}/`, `lib/std/`, `app/`, `log/`, and `repo/`. New configuration stays stopped until listening is explicitly configured. Install Workspace and configure access as the verified owner. Publishing an App does not publish its backend APIs. Existing authorization decisions are preserved. No business package or templates directory is created automatically. Package registration and the capability catalog are initialized before runtime loading, and Libs load before Apps. Legacy archive layouts require explicit reinstallation.

Pishoo writes ACL defaults once when it initializes an identity authorization database. Authenticated identities may submit contact applications and read their own review and application receipts. Visitors may read the permission catalog and profile. The contact list requires the verified owner. Access is managed in Workspace or with `genmeta access`. Restarts and package installation never reapply defaults. ACL rules belong to the identity and are evaluated by path and method independently of package authors. Installation accepts packages with matching ACL rules. Uninstallation retains ACL rules and business data. After explicit removal, a different signed author can be installed under the same name and the existing path rules continue to apply.

Submit a contact application with `POST /std/contact/{name}`. Local submissions require the verified owner. An authorized caller can submit through the self-forward route, which authenticates the inner request as the owner. The receiving owner decides the application with `PATCH /std/contact/{name}`, where `name` identifies the applicant. The applicant reads the receipt with `GET /std/contact` on the receiving host. The host binds the receipt to the authenticated applicant's name and subject. With `compat-wire`, the host selects the outbound Contact protocol using the peer's permission catalog before it sends the application or reads the receipt.

Communication rules use the canonical short name of the peer or the complete group name in one URL segment, such as `POST /std/comm/message/zero.ai` or `PUT /std/comm/group/usopp.li~%23dev/member/zero.ai`. Full identity names disambiguate reserved literal routes such as `/std/comm/message/history.dhttp.net`. The host normalizes communication paths before dispatch and authorization. File reads and metadata checks have independent GET and HEAD permissions. Within an executing Lib, the host serves those operations on private native files at `/std/file/{id}` with the same range and ETag semantics as the original file reader. An invitation or a friendship grant never confers the ability to speak for the workspace owner.


Existing daccess schema v0 databases are backed up through SQLite before the library upgrades them through schema v3. The older 0.8.2 `location_rule_sets/location_rules` format is unsupported and stops startup with the original database preserved; it is never silently replaced with new defaults. Missing, corrupt, incomplete, and unsupported databases are distinguished. Pishoo does not create identity credentials, `server.conf`, or an instance configuration file. Linux packages use `User=root` and discover global and account identity homes by default. Set an explicit `DHTTP_HOME` in `/etc/systemd/system/pishoo.service.d/` to select one home.

`<identity-home>/<identity>/file/` is the personal file library. It has no static HTTP endpoint; explicit business actions copy verified content into it. `/std/file` is an internal per-Lib storage capability only. Ordinary `/file/*` paths still use configured proxies.

Authenticated callers with ACL permission for the forwarding method and path can forward requests using the workspace identity. Forward ACLs use canonical target names and communication resource paths. App HEAD responses include `pishoo-owner-subject` only when the authenticated caller matches the local owner name and subject. For pending approvals, `pishoo-review-hops` identifies the reviewing host by its distance from the browser-facing host, starting at zero. The DHTTP forwarding route streams request bytes through the native request writer. Request trailers are currently unsupported: declared trailers are rejected before forwarding, and trailers discovered during upload cancel that upload. Response bodies and trailers retain their native streaming behavior.

### Run

Start the development build as the account that owns the selected identity
home. The process discovers configured identities at startup. Device user
changes and successful HTTP configuration writes trigger reconciliation.
For filesystem changes or local CLI configuration changes, run
`pishoo reload --pid PID` or use the device reload operation. Both reload
running packages and reconcile hosting. SIGHUP also refreshes DHTTP and DNS.
Disabling listening preserves mounts and business data. To load a replacement
certificate and key, restart the host or disable and re-enable that identity.

Pishoo 0.9.5 introduces [explicit WASI HTTP addressing](WAZ.md#network-declaration-pishoo-095-and-later).
Legacy packages keep DHttp addressing. An installed Lib with a network
declaration can reach the exact origins listed in its own version. Bare
domains allow HTTPS on port 443. For plain HTTP, IP addresses or custom
ports declare an exact origin such as `http://api.internal:8080`.
An empty list blocks ordinary outbound requests. To change the list,
deploy a new build. Workspace shows each version's declaration in its
package details.

**DNS and local services.** After a host upgrade, existing and new WAZ
declarations allow DNS to return public addresses, private IPv4 (RFC 1918),
IPv6 ULA (`fc00::/7`) and loopback (`127.0.0.0/8` and `::1`). No rebuild
or extra setting is required. DNS changes can direct requests to a service
listening only on loopback in Pishoo's network namespace. Review installed
Libs' domains before upgrading and require authentication on local services.
The declared scheme, host and port still apply. HTTPS verifies the original
name. See the [address rules](WAZ.md#network-declaration-pishoo-095-and-later).

The ordinary WASI HTTPS client requires read access to the
system trust store. Unset both `SSL_CERT_FILE` and `SSL_CERT_DIR` in the
service environment, including empty values. Either override blocks use of
system roots, even on a cache hit. Diagnostics name the variable and omit its
value. Restart the process after changing system roots. Each process caches
its first successful load. DHttp has a separate trust store.

Pishoo uses DHTTP's built-in interface selection by default. Set
`DHTTP_NIC_NAMES=lo,eth0,wlan0` in the process environment to bind DHTTP UDP
sockets only on the named interfaces with usable addresses. Names are matched
exactly with surrounding whitespace removed. An empty list selects no
interfaces. Pishoo reads this setting at startup.

Pishoo starts listening with any verified, unexpired OCSP proof. If the
cache is missing, expired or invalid, the identity stays offline until a
verified proof is available. Each identity renews in the background halfway
between the leaf's `thisUpdate` and `nextUpdate`, or 72 hours after
`thisUpdate`, whichever comes first. Restarting preserves this deadline.
Overdue renewals run immediately on startup and catch up after sleep.

Pishoo adopts a verified proof with a later expiry from disk or the responder.
It writes fetched proofs atomically and updates the running endpoint.
Failed requests and responses that do not extend expiry trigger retries
after 10 seconds, 30 seconds, 1 minute, 2 minutes and then every 5 minutes.
A new non-loopback network binding wakes pending retries early. Pishoo
rechecks the profile and listening configuration before a startup retry.
Disabling or removing an identity cancels its retries. TLS continues to
reject expired proofs even while renewal is pending.

Per-identity loading, configuration and listener failures are logged.
The next reconciliation can retry the affected identity while healthy
identities continue serving.

The `pishoo` executable appends Nginx-style runtime diagnostics (`YYYY/MM/DD HH:MM:SS.mmm [level] pid#tid: target: message, key: value`) to `<identity-home>/log/error.log` and also writes them to stderr. Linux root uses `/etc/dhttp/log/error.log` by default. This process-wide log includes shared network diagnostics and identity failures. The default level is `warn`; set `RUST_LOG=debug` for more detail in the same file. New log directories and files use permissions 0700 and 0600 on Unix. Failure to open the log stops startup with a stderr diagnostic. Each listening identity appends Nginx-combined style request records (`<peer|-> - [<time>] "<method> <path> <version>" <status> <bytes|-> "<referer|->" "<user-agent|->" <request_time>`) to its own `log/access.log`, recording the verified DHTTP peer identity (or `-` when anonymous) instead of a client IP. Both `error.log` and `access.log` rotate automatically at 10 MiB, keeping up to 5 historical files (`*.1`..`*.5`). Access records are written when response headers are ready, independently of `RUST_LOG`; request bodies and query strings (including `Referer` queries) are not logged. For matched mounts, both logs use the configured prefix or `/[exact]` for an exact match. The access log omits the Referer for these requests. Host-generated 5xx responses and access-log write failures also produce diagnostics in the global `error.log`. See [HTTP diagnostics](docs/wasi-http-lib.md) for upstream errors. Failure to open an identity’s access log fails its listener setup. Per-identity `log/cert.log` remains the certificate-operation history written by gmutils.

For an interactive Echo over QUIC, use an already running Pishoo endpoint and a configured local DHTTP identity:

```sh
python3 tests/scripts/echo-interactive.py \
  --transport quic --identity client.dhttp.net \
  --url https://server.dhttp.net/std/echo
```

This diagnostic assumes an installed Lib published by `std.dhttp.net` declaring `POST /echo`, exposed as `/std/echo`. The endpoint must be reachable, and daccess must allow that source identity to call it. The script builds the isolated test-tool client and opens one full-duplex POST. Type lines and see each `echo>` reply without ending the upload; Ctrl-D finishes the request and Ctrl-C exits the client.

### Testing

The root Cargo package builds only the host. Private unit tests live in
`tests/unit/`, with shared test-only helpers in `tests/common/`. Production `src/`
contains only cfg-gated test module declarations, reexports and injection hooks.
`tests/` also holds CLI integration tests, WASM fixtures and opt-in scripts.
Diagnostic binaries have an independent, unpublished manifest at
`tests/tools/Cargo.toml` and are not host example targets. SDK/WIT and release
tooling remain in `wit/` and `xtask/`. Test and SQL layout rules are enforced by `tests/repo_layout.rs`.

Run the normal Rust checks from a release checkout with its registry lockfile:

```sh
cargo test --locked --workspace -- --test-threads=1
cargo check --locked --workspace --all-targets
```

For isolated real QUIC/H3 transport tests:

```sh
python3 tests/scripts/run-transport.py --soak-seconds 1800
python3 tests/scripts/run-transport.py --case process
```

The transport runner creates temporary test identities and local upstreams.
It requires Python 3, OpenSSL 3, cached Cargo dependencies, local TCP/UDP access
and about 1.3 GiB of free fixture space. Set `DHTTP_TEST_OPENSSL` to select OpenSSL 3.
Results and logs are written under `target/transport-*`. Local transport tests
do not establish cross-device, NAT or release-build performance.

Named clients and servers require valid OCSP staples as well as valid certificate
chains, names and handshake signatures. Anonymous callers follow the configured
anonymous authorization rules. Older named clients that omit OCSP must upgrade.

### Build your own Lib

A Lib exports a standard WASI HTTP backend. Package metadata and exact runtime dependencies belong to one manifest. A package may contain a backend, static pages, or both; its OpenAPI describes business APIs and is embedded in the backend component.

Rust components can use the [Pishoo SDK](wit/README.md) for verified identity and signature interfaces. Run `python3 tools/package-sdk.py` to produce a verified SDK `.crate` and a standalone archive containing SDK source, WIT and documentation. The current SDK candidate is 0.2.1. Published SDK 0.2.0 remains usable for packages that need only its existing interfaces.

To try ordinary HTTP without a running service, follow
[写一个能发 HTTP 请求的 Pishoo Lib](docs/wasi-http-lib.md).

1. Build the WASI HTTP backend and separate browser frontend, with the required package metadata and exact package dependencies.
2. Use `jade build` to create an unsigned WAZ locally.
3. Use `jade publish` to sign and upload the build to a compatible store, then install its exact release with `genmeta install`. Workspace uses the same store-only installation path; local .waz upload and `--file` installation are not supported.

Online installation/update/removal publishes runtime changes immediately. `pishoo reload` is for identity/configuration reconciliation and is not an extra package activation step.

A `.waz` (Wasm Archive Zip) is a standard ZIP archive. WAZ v2 stores the signed `manifest.toml`, optional `wasm/<name>.wasm`, frontend `web/` and documentation `docs/`. Installation writes each backend to `lib/<name>.wasm.<version>` and each frontend to `app/<name>.<version>/`. Standard names such as `std/comm/message` map directly into these directories. The host opens the active frontend directory directly from the package registry. Standard App paths omit the leading `std/`. Store updates retain compatible releases. Users can uninstall specific versions or the entire package. Each package's versions share its private business volume. Historical WAZ v1 signatures and legacy runtime filenames remain readable.

An owner upgrade replaces older Lib versions that cannot share the target database. An older caller losing its last compatible provider also retires if a newer version of the same package is already active or included in the update. A current caller without a replacement blocks the update. Busy versions stay active and the entire request fails. This uses the existing upgrade request and preserves business data, attachments and ACLs. The updated Lib runs its own schema migration when it opens the volume.

Requests use `/app/<name>/` for the active frontend and the existing business API paths for Lib execution. Standard APIs are dispatched through the selected Lib's embedded OpenAPI paths after removing `/std`. Local WASI HTTP requests are constrained by the caller’s declared dependencies. Compiled resources are indexed by complete package identity and version.

Within one identity, two `std/` Libs from trusted standard publishers can call each other's business APIs directly. The receiving Lib gets the calling package and original caller in `Caller::LocalService` and enforces its own business permissions. External requests, third-party Libs, ACL probes and host management APIs retain their existing access checks. An internal call grants the original caller no new ACL rights.

Lib calls use one Cargo requirement in `Accept-Version`. All comma-separated comparisons must match. The response reports the executing release in `Version`. The default [compat-wire adapter](src/routes/lib_version/compat_wire.rs) also accepts the legacy exact pin `Pishoo-Package-Version` and echoes the same release. With `--no-default-features`, the host rejects legacy pins before execution.

Package, listen and mount requests use one Cargo requirement in `Accept-Version` to check the running Pishoo release. A mismatch returns 406 with `Supported-Version` set to that release before dispatch. Both native and Lib routes reject invalid requirements and the old plural header spelling with 400. Native responses omit the Lib execution header `Version`.

Starting with Pishoo 0.9.5, clients can negotiate the host release, select Lib versions and manage retained package releases. Request the package list without a selector first. Read the running version from `Server` on the authenticated response. For example, after receiving `Server: pishoo/0.9.5`, send `Accept-Version: =0.9.5` on related management calls. Older hosts use the legacy protocol. Never replay a rejected write with a different selector.

Local responses identify the running host with `Server: pishoo/<version>` using the build version. Proxied responses retain the upstream server identity. With `compat-wire`, only package requests without a version selector also receive `Pishoo-Version` for released genmeta and Workspace clients. Native management responses include `Supported-Version` only when the running release fails a valid requirement.

Before Wasm runs, the router returns `409 dependency_version_conflict` when `Accept-Version` falls outside the caller’s declared dependency. A compatible request with no installed match returns `406 package_version_unavailable`. In either case, `Supported-Version` lists eligible releases for that operation in descending SemVer order, subject to the caller's declared dependency. The host omits an empty list and both execution headers. A Lib that executes and returns 406 or 409 still gets its execution version and cannot advertise alternatives for another hop.

Lib compilation uses Wasmtime's persistent machine-code cache. Installation validation, runtime loading, and later service starts reuse compiled code when the WASM content, compiler version, and engine settings match. Each load reads and prepares installed runtime resources, including necessary compilation/linking; source signature and package-policy checks occur at installation/update. Wasmtime uses its platform cache directory and optional standard `wasmtime/config.toml` configuration; no cache setup is required. Cache initialization failures log a warning and fall back to ordinary compilation. A newly built WASM still needs its first compilation. Development builds optimize Cranelift and its register allocator to reduce this first-compilation cost while retaining Pishoo debug information and the normal WASM execution optimization level. Building these dependencies initially takes longer; release builds already optimize them.

### Access

You can access Pishoo with [`genmeta-curl`](https://docs.dhttp.net/docs/core-components/utils/cli-curl), [DHttp SDK](https://docs.dhttp.net/docs/core-components/sdk), or [AnySee browser](https://docs.dhttp.net/zh/docs/core-components/anysee).

```bash
genmeta curl https://your.name~/welcome
```

For directive reference and additional reverse-proxy examples, see the official [Pishoo documentation](https://docs.dhttp.net/en/docs/core-components/pishoo).

### Management commands

Use gmutils for identity settings and host APIs. Pishoo itself only runs the host
and accepts `reload`, `--help`, and `--version`.

```sh
genmeta listen --id alice.smith all
genmeta listen --id alice.smith internal
pishoo reload
genmeta mount --id alice.smith /test 127.0.0.1:8080
genmeta install alice/note --version 1.0.0 --id alice.smith
genmeta install --list --id alice.smith
```

Identity settings update the local database. Proxy and package commands use the
running host's existing authenticated APIs. Manage process start/stop/restart/status
with systemctl or brew services. For a foreground process, use `pishoo reload --pid PID`.
Run `genmeta --help` for the available management commands.

### Friend access reviews

An ordinary request is the application for access. The host uses the authenticated
visitor and the actual route. If an ACL rule matches, including an inherited
denial, that rule wins. On a miss, a contact with the same full name, verified
subject and active local relationship can request approval. Other visitors
receive the usual denial. See [route resolution](src/routes/review.rs) and
[authorization](src/routes/access.rs).

The host uses registered ACL operations, mounted Apps, the selected Lib's
OpenAPI declaration and configured proxies. There is no per-package list or
risk classification. Writes and ACL-controlled administrative requests can
also generate reviews. Owner-only checks, required named grants, signatures
and application-level checks still apply. An explicit denial prevents requests
for the matching operation from opening reviews.

App pages, assets, deep links and HEAD share the full App mount's root GET.
An access group can include that root by declaring `app: true`. The host
combines pending requests for the same verified visitor and declaration in
the review list. A remembered decision confirms the displayed snapshot and
writes one rule per operation in a transaction. The actual package, subject,
method and matched template determine access. Newly added endpoints receive
no implicit grant. Ungrouped operations retain single-request handling.

The review list reports `friend_default` as the reason. A one-time decision
either resumes a single live request or allows the next matching call without a timer. Matching uses the authenticated name, subject, method and resource
path. A query, body or message ID does not narrow the grant. A business
rejection after admission does not restore the grant. Status reads, probes
and stream rechecks never create a review or consume an allowance.

App and Lib developers must distinguish `202 pending_review` from accepted business jobs and keep pending-review requests bound to the authenticated caller and review ID.

### Local configuration with gmutils

Use matching gmutils and Pishoo releases. `genmeta listen` and identity service
activation delegate to Pishoo locally, even when HTTP listening is off:

```sh
pishoo configure --profile /absolute/path/to/identity --init
pishoo configure --profile /absolute/path/to/identity --listen all
pishoo configure --profile /absolute/path/to/identity
```

New identities use schema v6. Reading settings, including the `--init` call
made by older gmutils clients, leaves existing v4 and v5 databases unchanged.
The host upgrades enabled identities before serving them. Writing
`--listen` or installing a development package also upgrades the identity.
Discovery skips disabled identities. The migration preserves installed releases
and dependencies in one transaction. Existing releases keep legacy addressing
and receive no network permissions. Older hosts cannot open a v6 database.

Pishoo stores settings, package registrations, access rules and contacts in
`.volume/sys/database`. It archives imported legacy databases under
`.volume/sys/.legacy-backup-identity-v1/`. The `--listen` option updates listening
and preserves mounts and other data. Success prints a JSON object containing
`listen`. Errors use stderr and a nonzero exit status. gmutils finds Pishoo on
PATH or via `PISHOO_BIN`.

Startup uses the same per-identity reconciliation as later scans. Failed identities
are logged and retried without stopping healthy identities. Identities with old or
empty host configuration get fresh defaults; credentials alone do not enable hosting.
Unsupported future schemas, corrupt databases and filesystem errors are reported
without overwriting those files or terminating the whole host.

Developer-signed package installation is introduced in Pishoo 0.9.1.
The host independently checks the whole dependency closure, signed
Registry publication receipts and independently distributed issuer CRLs.
See [developer installation policy](docs/developer-install-policy.md) for the
schema migration, structured errors and offline trust configuration. Historical
compliant versions do not require the author to keep paying a current annual
subscription. The exact official author is `dev.genmeta.tech.dhttp.net`; only historical
`std.dhttp.net` keeps standard runtime placement. The production author-transfer
authorization list is empty, so this candidate does not automatically transfer
old installations or publish replacement application releases.

Debug sandbox builds may set PISHOO_REGISTRY_NAME and PISHOO_REGISTRY_OWNER_HASH
at compile time together with an isolated DHTTP_ROOT_CA_PEM and target directory.
Release builds reject either Registry override, even if its value is empty.
The official Registry pins are used when no override is supplied; setting these
variables when running an already built executable does not change its pins.
Pishoo startup and logging honor DHTTP_HOME. Registry supports REGISTRY_SCOPE=internal
with local mDNS discovery, or REGISTRY_SCOPE=loopback for explicit localhost peers;
the default scope remains external.


## Static files and caching

Host-served App files support conditional GET/HEAD and single
byte ranges. Successful GET responses use `private, no-cache`: browsers can
retain files and validate them without downloading unchanged contents. App HEAD
identity responses and local development App responses remain `no-store`.
Multiple ranges and If-Range fall back to full responses in this version.
See [static file HTTP behavior](docs/static-files.md) for conditions, status codes
and file publication requirements. Profile avatars are WASM responses and need
their own caching policy.

## Rehearse a WAZ dependency release

Pishoo, its standalone test tools and Pishoo Registry pin `jade-waz = "=0.1.0"`
from crates.io. A normal `cargo build --locked` uses the published checksum.
To check all three resolutions and build the two production binaries, run

```sh
python3 tools/check-waz-release.py --registry ../pishoo-registry --build
```

Use a local `.crate` from `cargo package --locked -p jade-waz` in gmutils.
The verifier stages tracked release inputs in separate temporary trees, checks
the exact version and builds with the unpacked archive. No live identity,
test trust root or service installation is required.

```sh
python3 tools/check-waz-release.py --registry ../pishoo-registry --crate /path/to/jade-waz-0.1.0.crate --build
```

When switching a staged source to the published release, remove any temporary
patch in all three manifests. Use `--refresh-locks` instead of
`--crate` to adopt Cargo's registry source and checksum for Pishoo, tests/tools
and Registry. Review those lockfiles and repeat with only `--registry` and
`--build` to verify the public build. The command never publishes a crate.
