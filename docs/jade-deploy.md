# Development deployments

For projects declaring `[network]`, see the [WASI HTTP Lib tutorial](wasi-http-lib.md).
Jade 0.1.6 and later can build these projects with `jade deploy`. API and
fullstack projects start with an empty list. Declare the required destinations
and redeploy to change the active list. To deploy an existing unsigned build,
use `jade deploy --path FILE.waz`.

Start Pishoo with the target identity listening. In a project, use `jade deploy`
to build and install the application. With no arguments, the project author
is the caller and target. For another target, use the commands below.

```sh
jade deploy dev.alex.chen --id bob.lee
jade undeploy dev.alex.chen --id bob.lee
```

The [Application deployment permission set](../README.md#deploy-a-development-build-directly)
groups two independently authorized methods on `/std/sys/deploy`. Grant POST
for installation and replacement, DELETE for removal, or both for the full set.
The caller needs ordinary DHTTP credentials. Grant these operations only to
trusted developers. A developer with POST access can change a Lib's declared
destinations by deploying a new build, even at the same development version.
A bare domain permits HTTPS on port 443. Declared names can resolve to
public addresses, private IPv4, IPv6 ULA and loopback, including in
installed releases. A DNS change can therefore reach a local service on
the declared port. An explicit HTTP or HTTPS origin can also select a
custom port or a literal IP.
Review the [network declaration](../WAZ.md#network-declaration-pishoo-095-and-later)
before granting deployment access.
Reading pages, invoking APIs and managing signed packages require the
corresponding permissions.

## Installation

Jade posts one unsigned WAZ v2 with `application/zip`, or a root and its local
dependencies with `application/vnd.pishoo.waz-batch.v1`. Each WAZ in a batch
is preceded by its four-byte big-endian length. The host checks reachability
from the root, version constraints and host compatibility, then resolves missing
dependencies through its authenticated store. Standard Lib uploads require
the declared standard publisher as caller. A development build cannot
replace the files or signature of a store release.

A successful response identifies the root by `id`, `version` and `package_sha256`.
Batches also include `batch_sha256`. The host commits the files, registrations
and running code together. Edit the source and repeat the command to update
the installation. Data and installations persist across restarts.

## Coexistence with store releases

A package can have multiple store releases and one development build by the
same declared author. Pick a distinct numeric version in `jade.toml`. An
attempt to deploy any installed store version returns `409 package_version_conflict`.
Deploying the same development version refreshes its files. Changing its version
replaces the previous development release after the dependency graph passes
validation.

The development release is active for unversioned requests, even when a higher
store release exists. Explicit pins and ranges still use normal version selection.
All versions keep their usual versioned paths and share one business volume.
Importing either host db or fs removes the WASI `/db` preopen for that component.
Check the [private volume rules and configuration example](lib-storage.md)
before changing storage APIs.
Every retained Lib must satisfy the database compatibility requirements. Use
an isolated test identity if a development build needs an incompatible schema.

The package version detail reports the active `default_version`. During
coexistence it also reports `store_default_version`. A development release
has `development: true` and carries no store signature or owner binding.
The stored default survives a restart. Withdrawing a build restores that
selection, including when it is lower than the highest installed version.
If the selected release is unavailable, withdrawal fails and the development
build stays installed. Data written while testing remains in the shared volume.

## Removal

To remove one development release, Jade sends an `application/json` body to
`DELETE /std/sys/deploy`.

```json
{"id":"dev.alex.chen.dhttp.net/hello","version":"0.1.0"}
```

The host checks the full author-qualified ID, exact version and unsigned
registration under the catalog lock. Busy releases and dependencies needed by
other packages remain installed. A successful response contains the same ID
and version with `removed` and `data_retained` both true. Data, access rules
and dependencies remain on the target.

Jade reads the project manifest without rebuilding. If the project has moved
to another version, pass `--path` with the original unsigned WAZ. After an
unknown outcome, check the target before retrying the same request.
