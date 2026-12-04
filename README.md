<p align="center">
  <img src="https://media.dhttp.net/img/pishoo/pishoo-readme-title.jpg" alt="PISHOO — It's the gateway that keeps your data private and secure." width="900">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.9.3--preview.1-1f6feb?style=flat-square" alt="Version 0.9.3-preview.1">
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

The local **0.9.3-preview.1** candidate implements signed forwarding, identity appointments and upgradeable communication permissions. Published Pishoo 0.9.2 is its upgrade baseline. [Candidate release notes](CHANGELOG.md#093-preview1---unreleased)

### Local development build

Place the matching local `pishoo` and `daccess` source trees in the same parent directory. This candidate's Cargo manifest resolves `../daccess`, whose crate version is 0.2.0. Its working tree supplies `AccessService::auth_scoped` and the resource-based ACL and review routes. The published 0.2.0 crate predates these interfaces. All acceptance builds, including the Linux and compatibility-removal builds, used paired source trees.

A standalone distributable Cargo dependency requires publishing these daccess changes under a new version and updating the host manifest and lockfile, or pinning an accessible revision containing these changes. For the local candidate, use Rust 1.97.1 with a native C/C++ toolchain and run the following from the directory containing the two candidate source trees.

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
directory. New accounts and identities are discovered while the service runs.
Duplicate normalized identity names are rejected with both paths in the diagnostic.
Upgrades remove the previous unmodified package-generated single-user override;
administrator unit files and customized overrides are preserved. Pishoo no longer
uses `DHTTP_HOME`. No `dhttp` group membership is required.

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

The command calls the running identity's Pishoo installation API. Pishoo downloads and verifies the Workspace package and its declared exact dependencies. The page is available at `https://<identity>/app/workspace/` after installation. Selected versions must already be published to the store. Installation and updates use `POST /std/sys/pkg/install` with exactly `author`, `name` and `version`; there is no local-package upload fallback.

Pishoo package installation and startup initialize native services and databases
without downloading business Apps or invoking gmutils. Store unavailability does
not prevent host installation or startup. Installing an App is an explicit step
for each identity; it preserves the normal ACL and dependency rules.

Package installation and upgrades require the registry's `author` / `.waz` protocol.
Deploy the compatible registry and publish the application releases before upgrading
through Workspace. The requested package and dependencies that need updating are
validated and committed together at the exact versions declared by the new package;
matching loaded dependencies are reused. Conflicts with other installed applications
reject the update, and failures restore the previous installation. Same-author API
and capability changes preserve existing ACL rules and private data. See the
[preview.5 release notes](CHANGELOG.md#090-preview5---2026-10-23).

### Configuration

Database SQL stays with its owning module: related runtime statements use named constants in `sql.rs`; schemas, migrations, and cohesive standalone scripts stay in `sql/`. See the [SQL layout and naming rules](docs/sql.md). Test-only historical schemas remain in `tests/fixtures/`.

Linux root runs load the DHTTP global home and system accounts' actual `~/.dhttp` directories. Other runs use the current user's home. Listening is stored in `<identity>/.volume/sys/setting/database` as the `setting` key `listen`; an absent key keeps the identity stopped across discovery and restarts. `genmeta listen --id NAME internal` opts in, `all` selects both internal and external scopes, and `genmeta listen --id NAME off` deletes the key after confirmation. Proxy rows use `proxy_location`. Legacy `db/config.db` is preserved but ignored. Current-path setting v1/v2 directories, including SQLite sidecars, are archived before fresh v3 initialization; old listener and proxy settings are not migrated. Valid v3 settings are retained. Endpoint and shared Network lifetimes are unchanged. See [Review implementation](REVIEW-IMPLEMENTATION-2026-10-21.md).

Local proxies support HTTP/3 WebSocket extended CONNECT (`:protocol=websocket`, version 13), translating the upstream HTTP/1.1 upgrade into an H3 200 and streaming opaque frames in both directions. Handshake attempts have bounded timeouts; established sessions have no 30-second lifetime limit. All system HTTP routes are reserved under `/std`, including Lib execution for authenticated publisher `std.dhttp.net` at its declared path prefixed with `/std`. Other Libs use `/<name>` plus their declared path; a nonstandard journal declaring `/std/xxxx` is exposed only at `/journal/std/xxxx`. Missing system paths return 404 and unsupported Lib methods return 405 without reaching proxies. Ordinary `/api/*` and `/file/*` belong to configured proxies independently of loaded Libs. Home Assistant and OpenCode can use their native upstream paths.

Database configuration is available over H3 through `GET/PATCH/DELETE /std/sys/listen` and `GET/PATCH/DELETE /std/sys/mount`. These resources and `/std/sys/pkg` operations use daccess's verified caller identity and method/path ACLs; explicitly authorized delegates can manage them without an additional identity-owner restriction. The listen resource returns only `{"listen":"internal"}` and accepts internal/external/all/off. The mount resource returns an array of location/proxy_pass rules; PATCH updates one rule and DELETE requires both query values to match. CLI uses `genmeta mount [--id NAME] [PATH URL]` and `genmeta unmount [--id NAME] PATH URL [--yes]`. Writes are transactional; the running process applies proxy and listen changes automatically.

ACL management selects resources through query parameters: `/std/acl/access?api=PATH`, `/std/acl/allow?name=NAME`, `/std/acl/review?id=ID` for expired review deletion, and `/std/acl/status?id=ID`. Review lists use `/std/acl/review/list`; decisions still use `PATCH /std/acl/review` with a JSON body. Local contact submissions require the verified workspace owner. A caller authorized to use forwarding can submit through the host’s self-forward route, which authenticates the inner request as that owner. Incoming peer applications remain bound to their authenticated applicant; authenticated outbound peer bindings use daccess internally, without contact HTTP PUT. The contact queue stores selected operation snapshots and persists the review ID, verified peer, method and operation path in schema v5, so a historical POST message selection is never reinterpreted as PUT. Pending jobs poll `/std/acl/status?id=ID` rather than replaying business calls. Denial or expiry ends that task without changing the contact relationship.

`GET /std/acl/permissions` exposes installed Lib declarations. Owner-only PUT and DELETE with `?name=NAME` replace or remove declarations, preserving ACL rules. Package installation, updates, reinstallation, removal and HTTP writes call the same internal `permissions` operation. It receives the caller's SQLite transaction, replaces or deletes declarations, and leaves locking and commit/rollback to that caller; package files and registration retain the existing recovery mechanism. Profile 0.3.0 uses independent profile-field and avatar endpoints; Message 0.2.1 uses PUT for sending, receiving and retrying. Existing POST grants and approvals remain separate and do not authorize PUT.

Startup creates `.volume/sys/{setting,pkg,access,contact}/`, `lib/std/`, `app/`, `log/`, and `repo/`. New configuration stays stopped until listening is explicitly configured. New ACLs contain only native contact and permission-discovery rules. Business pages and APIs, including Workspace, Introduction and Profile, have no preconfigured grants or denials. Install Workspace and configure access as the verified owner; publishing an App does not publish its backend APIs. Existing authorization decisions are preserved. No business package or templates directory is created automatically. Package registration and the capability catalog are initialized before runtime loading; Libs load before Apps. Legacy archive layouts require explicit reinstallation.

Pishoo writes ACL defaults once when it initializes an identity authorization database. Authenticated identities may POST/GET `/std/contact` and GET `/std/acl/status`. Visitors may GET `/std/acl/permissions` and the `nickname`, `avatar`, `introduction`, and `permission` resources under `/std/profile`. GET requests for `/std/contact/list` and `/std/profile/permission/list` require permission from the owner. There is no defaults configuration file or provider exemption during installation. Access is managed in Workspace or with `genmeta access`; restarts and package installation never reapply defaults. ACL rules belong to the identity and are evaluated by path and method independently of package authors. Installation never rejects a package merely because matching rules exist. Uninstallation retains both ACL rules and business data without a backup; after explicit removal, a different signed author can be installed under the same name and the existing path rules continue to apply. Same-name cross-author replacement remains blocked while the old package is installed.

Friend applications use `POST /std/contact/{peer}`. The host derives the applicant and recipient from the authenticated connection. The receiving workspace decides an application with `PATCH /std/contact/requests/{application_id}`, and its applicant can read the receipt at the same URL. Both endpoints accept the original Contact wire format on the collection route. The authenticated permission catalog advertises named Contact resources with the response header `Pishoo-Contact-Resources: 1`.

Communication rules use the canonical short name of the peer or the complete group name in one URL segment, such as `POST /std/comm/message/zero.ai` or `PUT /std/comm/group/usopp.li~%23dev/member/zero.ai`. Full identity names disambiguate reserved literal routes such as `/std/comm/message/history.dhttp.net`. The host normalizes communication paths before dispatch and authorization. File reads and metadata checks have independent GET and HEAD permissions. Within an executing Lib, the host serves those operations on private native files at `/std/file/{id}` with the same range and ETag semantics as the original file reader. An invitation or a friendship grant never confers the ability to speak for the workspace owner.


Existing daccess schema v0 databases are backed up through SQLite before the library upgrades them through schema v3. The older 0.8.2 `location_rule_sets/location_rules` format is unsupported and stops startup with the original database preserved; it is never silently replaced with new defaults. Missing, corrupt, incomplete, and unsupported databases are distinguished. Pishoo does not create identity credentials, `server.conf`, or an instance configuration file. Linux packages use `User=root` without setting `DHTTP_HOME`. Existing manual overrides remain authoritative; custom deployments can set them in `/etc/systemd/system/pishoo.service.d/`.

`<identity-home>/<identity>/file/` is the personal file library. It has no static HTTP endpoint; explicit business actions copy verified content into it. `/std/file` is an internal per-Lib storage capability only. Ordinary `/file/*` paths still use configured proxies.

Authenticated callers with ACL permission for the forwarding method and path can forward requests using the workspace identity. Forward ACLs use canonical target names and communication resource paths. App HEAD responses include `pishoo-owner-subject` only when the authenticated caller matches the local owner name and subject. For pending approvals, `pishoo-review-hops` identifies the reviewing host by its distance from the browser-facing host, starting at zero. The DHTTP forwarding route streams request bytes through the native request writer. Request trailers are currently unsupported: declared trailers are rejected before forwarding, and trailers discovered during upload cancel that upload. Response bodies and trailers retain their native streaming behavior.

### Run

Start the development build as the account that owns the identities in `~/.dhttp`. Identities and configuration load at startup; the running process automatically discovers new identities and applies listen and proxy changes. Setting listen to off stops hosting and preserves mounts and business data. Loaded identities require restart or disable/enable to replace certificate/key credentials. Libs load at startup, while online installation/update/removal changes the running Lib collection immediately. SIGHUP requests the existing serial identity/configuration reconciliation. Pishoo checks OCSP proofs for loaded identities every 72 hours. If the system sleeps through a check, Pishoo checks once after it wakes. It validates both the in-memory proof and the actual profile's cache and skips fetching when the longer-lived proof has more than 144 hours remaining, leaving at least one full refresh period after the next check. Within that window, it fetches and validates a response and replaces the existing proof only if its `nextUpdate` is later; equal or shorter lifetimes retain the existing proof. Changed caches are written atomically, and changed credentials refresh TLS registration, DNS publishers, and application outbound credentials. Cache writes and TLS reloads use each loaded identity's actual profile directory, including when a root service hosts identities from other accounts or the global home. A failed refresh logs the identity and reason and retains its previous in-memory credentials; the next attempt is at the next scheduled refresh. Refreshes do not renew expired identity certificates.

Startup skips identities with invalid credentials, including expired certificates, and logs the identity name and reason. Other identities continue loading. A skipped identity is retried by the periodic identity scan. Per-identity configuration, database, Lib and listener failures are logged and retried without stopping healthy identities. When an identity starts, Pishoo fetches an OCSP response if the cached response is missing, invalid, or has 72 hours or less before its next update. The running process checks OCSP every 72 hours. Certificate and key changes require a restart.

The `pishoo` executable appends runtime diagnostics to `<identity-home>/log/error.log` (Linux root default `/etc/dhttp/log/error.log`; other runs `~/.dhttp/log/error.log`) and also writes them to stderr. This process-wide log includes shared network diagnostics and identity failures. The default level is `warn`; set `RUST_LOG=debug` for more detail in the same file. New log directories and files use permissions 0700 and 0600 on Unix. Failure to open the log stops startup with a stderr diagnostic. Each listening identity appends request records to its own `log/access.log`, including the timestamp, server and verified peer names (or anonymous), HTTP version, method, path, and response status. These records are written when response headers are ready, independently of `RUST_LOG`; request bodies and query strings are not logged. HTTP 5xx responses and access-log write failures also produce diagnostics in the global `error.log`. Failure to open an identity’s access log fails its listener setup. Per-identity `log/cert.log` remains the certificate-operation history written by gmutils.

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
tooling remain in `wit/` and `xtask/`. See [test layout](docs/testing-layout.md).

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

Pishoo 0.9.2 ships with `pishoo-sdk` 0.1.0 on crates.io. Rust components can use it to read the verified caller identity, identify a directly calling Lib, and work with signatures. Run `python3 tools/package-sdk.py` to build a verified `.crate` and a standalone archive containing the SDK source, WIT and documentation. See the [SDK guide](wit/README.md).

1. Build the WASI HTTP backend and separate browser frontend, with the required package metadata and exact package dependencies.
2. Use `jade build` to create a signed .waz release locally.
3. Publish the signed source package to a compatible store, then install its exact release with `genmeta install`. Workspace uses the same store-only installation path; local .waz upload and `--file` installation are not supported.

Online installation/update/removal publishes runtime changes immediately. `pishoo reload` is for identity/configuration reconciliation and is not an extra package activation step.

A `.waz` (Wasm Archive Zip) is a standard ZIP archive. WAZ v2 stores the signed `manifest.toml`, optional `wasm/<name>.wasm`, frontend `web/` and documentation `docs/`. Installation writes each backend to `lib/<name>.wasm.<version>` and each frontend to `app/<name>.<version>/`. Standard names such as `std/comm/message` map directly into these directories. The host opens the active frontend directory directly from the package registry. Standard App paths omit the leading `std/`. The package registry in `.volume/sys/pkg/database` preserves all installed versions and their exact dependencies. Each package's versions share its private business volume. Historical WAZ v1 signatures and legacy runtime filenames remain readable.

Requests use `/app/<name>/` for the active frontend and the existing business API paths for Lib execution. Standard APIs are dispatched through the selected Lib's embedded OpenAPI paths after removing `/std`. Local WASI HTTP calls select their declared exact dependency version. Browser and remote requests can select an installed release with `Pishoo-Package-Version`; default requests use the active version. Responses report the actual executing version. Compiled resources are indexed by complete package identity and version.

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

App pages, assets and deep links share one `GET /app/<name>` access rule, including HEAD requests. Workspace exposes a public/closed control for this root. Backend methods and paths retain their independent ACL rules.

Access review decisions require an explicit boolean `remember` alongside `id`, `kind` and `action` (`allow` or `deny`). Only remembered choices write ACL rules. Once allowance admits the next call matching verified name, SubjectId, method and normalized path; query, body and message IDs do not participate. It expires after ten minutes and is consumed atomically on admission, including when the business operation later fails. Live once decisions release only the selected waiter. Review lists advertise `decision_modes: ["once", "always"]`; visitor-scoped status supports `consumed` and does not consume an allowance. Authorization schema v3 preserves historical decisions and IDs across restart.

Pishoo uses daccess 0.2.0 from crates.io in `Cargo.toml`, with the exact resolved package and checksum recorded in `Cargo.lock`. Host compilation and VM testing should use the locked dependencies and matching independently built business packages.

App and Lib developers must distinguish `202 pending_review` from accepted business jobs. See the [approval integration guide](docs/approval-handling.md) for response handling, live waits, timeouts, identity-bound status queries, idempotency and pending-state UI guidance.

### Local configuration with gmutils

Use matching gmutils and Pishoo releases. `genmeta listen` and identity service
activation delegate to Pishoo locally, even when HTTP listening is off:

```sh
pishoo configure --profile /absolute/path/to/identity --init
pishoo configure --profile /absolute/path/to/identity --listen all
pishoo configure --profile /absolute/path/to/identity
```

`--init` creates the current v3 schema with listening off, or preserves an existing
configuration. `--listen internal|external|all|off` initializes when needed and
updates listening; `off` preserves mounts and other data. With no option the
command only reads. Success prints a JSON object containing `listen`; errors use
stderr and a nonzero exit status. gmutils finds Pishoo on PATH, or via `PISHOO_BIN`.

Pishoo owns database initialization. `.volume/sys/` contains `setting`, `pkg`,
`access`, and `contact`; package registration uses `pkg/database`. New identities
never create `sys/app` or `sys/lib`. Legacy `db/config.db` files are ignored and
left untouched. If configuration v1/v2 occupies the current setting path, Pishoo
archives the complete setting directory (including SQLite sidecars) under a unique
`.volume/sys/.setting-vN-*/setting/` directory, then creates fresh v3 defaults.
Old settings are not migrated; default listening is off until explicitly enabled.
Valid v3 settings, package registrations, credentials and business data are retained.

Startup uses the same per-identity reconciliation as later scans. Failed identities
are logged and retried without stopping healthy identities. Identities with old or
empty host configuration get fresh defaults; credentials alone do not enable hosting.
Unsupported future schemas, corrupt databases and filesystem errors are reported
without overwriting those files or terminating the whole host.

Developer-signed package installation is introduced in Pishoo 0.9.1.
The host independently checks the whole exact dependency closure, signed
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

## Local development with Jade

Run an unpublished project with `jade run --id dev.zero.ai` using an already
running local Pishoo process and the selected development identity. Local
development requires no developer certificate or subscription. It provides isolated test data, file watching, atomic reloads and
cleanup when the command exits. Formal publication and installation continue to
require signed releases. See [the local development guide](docs/jade-run.md).
