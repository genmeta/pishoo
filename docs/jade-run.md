# Local development with Pishoo and Jade

Build the component and frontend with your project toolchain, then register the
build on a configured local identity.

```sh
pishoo configure --profile "$PWD/dev.zero.ai" --init
pishoo dev-install --profile "$PWD/dev.zero.ai" \
  --name std/comm/group --author dev.genmeta.tech.dhttp.net --version 0.1.5 \
  --wasm ./group.wasm --app ./dist --dep std/profile=0.3.0
```

Use the absolute path to your identity. The identity needs its normal DHTTP
credentials and an enabled listener for network requests. Supply `--wasm`,
`--app`, or both to specify which runtime resources the package provides.
The Wasm component must declare the supplied version in its embedded OpenAPI.
Each `--dep NAME=VERSION` must resolve to the exact registered version on the
same identity.

The CLI publishes the requested resources and dependency rows under the
identity lock. It records development builds without package or signer hashes.
Use the normal signed store API for formal installation. Jade can build local
projects with `path` dependencies. The existing Jade watcher requires a
separate update to use the host's `dev-install` entry point.

## Files and routes

```text
<identity>/
├── lib/std/comm/group.wasm.0.1.5
├── app/comm/group.0.1.5/
└── .volume/
    ├── sys/database
    └── std/comm/group/
        ├── database
        └── .files/
            └── database
```

App files are served at `/app/comm/group/`. Standard packages use their declared
OpenAPI paths below `/std`. Ordinary packages use their package name as the
URL prefix. Development builds use the same ACL and dependency resolution as
installed packages.

The running host checks registered files about once per second. Replacing a
registered Wasm file loads the new component and cancels streams from the
previous component. Replacing an App directory refreshes its directory handle.
Changes to files inside that directory are visible on the next request.
File replacements at the current version do not require another CLI call.
New packages and version changes use `dev-install` to update the package catalog.

Development installs persist when the build process exits. The package's
business volume is shared across its versions. Host-managed databases and files
live in the business volume. Legacy components that use WASI storage retain the
`/db` preopen.
