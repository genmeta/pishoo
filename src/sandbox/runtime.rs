//! Component loading, Store isolation, invocation execution, and response lifecycle.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use http::{Request, Response};
use http_body_util::{BodyExt, StreamBody};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
#[cfg(test)]
use tokio_util::task::TaskTracker;
use wasmtime::{
    Config, Engine, Store, StoreLimitsBuilder, UpdateDeadline,
    component::{Component, Linker, ResourceTable},
};
use wasmtime_wasi::{
    WasiCtx, WasiCtxView, WasiView,
    cli::{WasiCli, WasiCliView},
    filesystem::WasiFilesystemView,
    random::WasiRandomView,
};
use wasmtime_wasi_http::{
    WasiHttpCtx, WasiHttpCtxView, WasiHttpView,
    p2::bindings::{Proxy, ProxyPre, http::types},
};

use super::{
    Admission, Invocation, Lib, Outgoing, StoreData, WasmRuntime,
    host::{
        bindings::pishoo::host::{
            db, fs,
            identity::{self, Caller, Context, DelegatedCaller, Origin, Principal, ServiceCaller},
            signatures,
        },
        db::Pool,
        files::Storage,
    },
};
use crate::{Body, Error, Result, package::valid_id};

// Create namespace levels through no-follow handles, with the identity's owner.
fn ensure_data_parent(volume: &Path, parent: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let flags = rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC;
    let mut directory = std::fs::File::from(
        rustix::fs::open(volume, flags, rustix::fs::Mode::empty()).map_err(std::io::Error::from)?,
    );
    let owner = directory.metadata()?;
    for part in parent
        .strip_prefix(volume)
        .map_err(|_| Error::InvalidComponent("invalid Lib volume path".into()))?
        .components()
    {
        let std::path::Component::Normal(part) = part else {
            return Err(Error::InvalidComponent("invalid Lib volume path".into()));
        };
        match rustix::fs::mkdirat(&directory, part, rustix::fs::Mode::from_raw_mode(0o700)) {
            Ok(()) => directory.sync_all()?,
            Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(std::io::Error::from(error).into()),
        }
        let child = std::fs::File::from(
            rustix::fs::openat(&directory, part, flags, rustix::fs::Mode::empty())
                .map_err(std::io::Error::from)?,
        );
        if child.metadata()?.dev() != owner.dev() {
            return Err(Error::InvalidComponent(
                "Lib volume crosses filesystems".into(),
            ));
        }
        if rustix::process::geteuid().is_root() {
            rustix::fs::fchown(
                &child,
                Some(rustix::fs::Uid::from_raw(owner.uid())),
                Some(rustix::fs::Gid::from_raw(owner.gid())),
            )
            .map_err(std::io::Error::from)?;
        }
        directory = child;
    }
    Ok(())
}

// Component compilation, per-version filesystem grants, and Store limits.

impl WasmRuntime {
    pub fn new() -> Result<Self> {
        let mut config = Config::new();
        config
            .wasm_component_model(true)
            .consume_fuel(true)
            .epoch_interruption(true)
            .wasm_threads(false);
        // Installation checks and Lib::load compile the same backend. Reuse
        // Wasmtime's version/configuration/content-keyed machine code across
        // those calls, identities, and process restarts. Package validation is
        // performed by installation; loading only prepares executable resources.
        match wasmtime::Cache::from_file(None) {
            Ok(cache) => {
                config.cache(Some(cache));
            }
            Err(error) => {
                tracing::warn!(%error, "WASM compilation cache unavailable; compiling without cache");
            }
        }
        let engine = Engine::new(&config).map_err(Error::Guest)?;
        let mut linker = Linker::new(&engine);
        wasmtime_wasi_http::p2::add_to_linker_async(&mut linker).map_err(Error::Guest)?;
        // Rust's HashMap seed imports are outside the HTTP proxy world.
        // Use the invocation's existing WasiCtx random resources.
        wasmtime_wasi::p2::bindings::random::insecure_seed::add_to_linker::<
            StoreData,
            wasmtime_wasi::random::WasiRandom,
        >(&mut linker, StoreData::random)
        .map_err(Error::Guest)?;
        // The HTTP proxy world omits filesystem interfaces, but Libs have a
        // private WASM /db grant. Register only those missing interfaces.
        wasmtime_wasi::p2::bindings::filesystem::types::add_to_linker::<
            StoreData,
            wasmtime_wasi::filesystem::WasiFilesystem,
        >(&mut linker, StoreData::filesystem)
        .map_err(Error::Guest)?;
        // Rust's WASI libc imports CLI metadata and terminal resource types.
        // WasiCtx retains its empty environment and non-terminal default I/O.
        use wasmtime_wasi::p2::bindings::cli;
        cli::environment::add_to_linker::<StoreData, WasiCli>(&mut linker, StoreData::cli)
            .map_err(Error::Guest)?;
        cli::exit::add_to_linker::<StoreData, WasiCli>(&mut linker, StoreData::cli)
            .map_err(Error::Guest)?;
        cli::terminal_input::add_to_linker::<StoreData, WasiCli>(&mut linker, StoreData::cli)
            .map_err(Error::Guest)?;
        cli::terminal_output::add_to_linker::<StoreData, WasiCli>(&mut linker, StoreData::cli)
            .map_err(Error::Guest)?;
        cli::terminal_stdin::add_to_linker::<StoreData, WasiCli>(&mut linker, StoreData::cli)
            .map_err(Error::Guest)?;
        cli::terminal_stdout::add_to_linker::<StoreData, WasiCli>(&mut linker, StoreData::cli)
            .map_err(Error::Guest)?;
        cli::terminal_stderr::add_to_linker::<StoreData, WasiCli>(&mut linker, StoreData::cli)
            .map_err(Error::Guest)?;
        wasmtime_wasi::p2::bindings::filesystem::preopens::add_to_linker::<
            StoreData,
            wasmtime_wasi::filesystem::WasiFilesystem,
        >(&mut linker, StoreData::filesystem)
        .map_err(Error::Guest)?;
        use wasmtime::component::HasSelf;
        identity::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state)
            .map_err(Error::Guest)?;
        signatures::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state)
            .map_err(Error::Guest)?;
        db::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state).map_err(Error::Guest)?;
        fs::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state).map_err(Error::Guest)?;
        // The sender lives exactly as long as this runtime. The thread owns
        // only Engine, never Arc<WasmRuntime>, so there is no ownership cycle.
        let (shutdown, stopped) = std::sync::mpsc::channel();
        let clock_engine = engine.clone();
        std::thread::Builder::new()
            .name("wasm-epoch".into())
            .spawn(move || {
                while matches!(
                    stopped.recv_timeout(Duration::from_millis(10)),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    clock_engine.increment_epoch();
                }
            })
            .map_err(Error::Io)?;
        Ok(Self {
            engine,
            linker,
            _epoch_shutdown: shutdown,
            volumes: Default::default(),
            network: Default::default(),
        })
    }

    pub fn compile(&self, bytes: &[u8]) -> Result<Component> {
        let component = Component::from_binary(&self.engine, bytes)
            .map_err(|error| Error::InvalidComponent(error.to_string()))?;
        let pre = self
            .linker
            .instantiate_pre(&component)
            .map_err(|error| Error::InvalidComponent(error.to_string()))?;
        ProxyPre::new(pre).map_err(|error| Error::InvalidComponent(error.to_string()))?;
        Ok(component)
    }
}

pub(super) fn component_digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) struct CompiledLib {
    pub(crate) sha256: String,
    component: Component,
    pub(crate) openapi: oas3::OpenApiV3Spec,
}

fn profile_volume(id: &str) -> bool {
    super::package_name(id) == "std/profile"
        || (super::package_name(id) == "profile"
            && id
                .split_once('/')
                .is_some_and(|(author, _)| crate::package::is_standard_author(author)))
}

fn imports(component: &Component, runtime: &WasmRuntime, interface: &str) -> bool {
    component
        .component_type()
        .imports(&runtime.engine)
        .any(|(name, _)| name.split('@').next() == Some(interface))
}

impl CompiledLib {
    pub(crate) fn inspect_storage(
        &self,
        runtime: &WasmRuntime,
        root: &std::fs::File,
        profile: &crate::identity::IdentityProfile,
        id: &str,
    ) -> Result<Option<super::StorageCheck>> {
        if !imports(&self.component, runtime, "pishoo:host/db") {
            // No published read-only adapter for private WASI volumes.
            // Do not run a guest entry point to guess the schema.
            return Ok(None);
        }
        super::StorageCheck::capture(&runtime.volumes, root, profile, id, profile_volume(id))
            .map(Some)
    }

    pub(crate) fn check_version(&self, id: &str, version: &str) -> Result<()> {
        if self.openapi.info.version != version {
            return Err(Error::InvalidComponent(format!(
                "{id} {version} declares runtime version {}",
                self.openapi.info.version
            )));
        }
        Ok(())
    }
}

impl WasmRuntime {
    pub(super) fn compile_lib(
        &self,
        id: &str,
        bytes: &[u8],
    ) -> Result<(CompiledLib, Option<String>)> {
        valid_id(id).map_err(|_| Error::InvalidComponent("invalid Lib id".into()))?;
        let (api, versions) =
            crate::package::component_metadata(bytes, crate::package::ComponentSource::Installed)?;
        Ok((self.compile_validated_lib(id, bytes, api)?, versions))
    }

    pub(crate) fn compile_validated_lib(
        &self,
        id: &str,
        bytes: &[u8],
        openapi: oas3::OpenApiV3Spec,
    ) -> Result<CompiledLib> {
        // In a batch the component that failed to link can be a transitive
        // dependency. Retain the linker's reason and identify that release.
        let component = self.compile(bytes).map_err(|error| match error {
            Error::InvalidComponent(reason) => {
                Error::InvalidComponent(format!("{id} {}: {reason}", openapi.info.version))
            }
            other => other,
        })?;
        Ok(CompiledLib {
            component,
            openapi,
            sha256: component_digest(bytes),
        })
    }
}

pub(super) fn runtime_openapi(bytes: &[u8]) -> Result<oas3::OpenApiV3Spec> {
    use crate::package::{ComponentSource, component_metadata};
    component_metadata(bytes, ComponentSource::Installed).map(|(api, _)| api)
}

impl Lib {
    #[cfg(test)]
    pub(crate) fn load(
        runtime: Arc<WasmRuntime>,
        id: String,
        bytes: &[u8],
        data_dir: &Path,
    ) -> Result<Self> {
        let (compiled, _) = runtime.compile_lib(&id, bytes)?;
        let release = crate::package::ReleaseBinding {
            origin: crate::package::ReleaseOrigin::Unverified,
            package_sha256: None,
            component_sha256: Some(compiled.sha256.clone()),
            network: jade_waz::archive::Network::Legacy,
        };
        Self::load_precompiled(runtime, id, release, compiled, data_dir)
    }

    pub(crate) fn load_registered(
        runtime: Arc<WasmRuntime>,
        entry: &crate::package::Registration,
        compiled: CompiledLib,
        profile: &crate::identity::IdentityProfile,
    ) -> Result<Self> {
        let release = entry.binding()?.with_component(&compiled.sha256)?;
        entry.check_host()?;
        compiled.check_version(&entry.id, entry.version.as_str())?;
        let mut lib = Self::load_precompiled(
            runtime,
            entry.id.clone(),
            release,
            compiled,
            &super::lib_data_path(profile, &entry.id),
        )?;
        if matches!(lib.release.network, jade_waz::archive::Network::V1 { .. }) {
            lib.network_source = Some(super::network::Source::new(
                profile.clone(),
                lib.id.clone(),
                lib.openapi.info.version.clone(),
                lib.release.clone(),
                lib.stream_retired.clone(),
            )?);
        }
        lib.db_lib_versions = entry.display.db_lib_versions.clone();
        lib.dependencies = entry.runtime_dependencies();
        Ok(lib)
    }

    fn load_precompiled(
        runtime: Arc<WasmRuntime>,
        id: String,
        release: crate::package::ReleaseBinding,
        CompiledLib {
            component, openapi, ..
        }: CompiledLib,
        data_dir: &Path,
    ) -> Result<Self> {
        // Each Lib gets one private volume; the signed publisher selects std/.
        // Move legacy data only when its new destination does not exist.
        let parent = data_dir
            .parent()
            .ok_or_else(|| Error::InvalidComponent("Lib data has no parent".into()))?;
        let volume = data_dir
            .ancestors()
            .find(|p| p.file_name().is_some_and(|n| n == ".volume"));
        let _volume_lock = if let Some(volume) = volume {
            let locked = std::fs::File::from(
                rustix::fs::open(
                    volume,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW,
                    rustix::fs::Mode::empty(),
                )
                .map_err(std::io::Error::from)?,
            );
            rustix::fs::flock(&locked, rustix::fs::FlockOperation::LockExclusive)
                .map_err(std::io::Error::from)?;
            ensure_data_parent(volume, parent)?;
            Some(locked)
        } else {
            None
        };
        for directory in [parent, data_dir] {
            match directory.symlink_metadata() {
                Ok(metadata) if metadata.file_type().is_dir() => {}
                Ok(_) => {
                    return Err(Error::InvalidComponent(
                        "Lib data must be a real directory".into(),
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let database_root = parent;
        let owner = database_root.symlink_metadata().map_err(Error::Io)?;
        if !owner.is_dir() {
            return Err(Error::InvalidComponent(
                "Lib database root must be a real directory".into(),
            ));
        }
        match std::fs::symlink_metadata(data_dir) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(Error::InvalidComponent(
                    "Lib data must be a real directory".into(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                use std::os::unix::fs::DirBuilderExt;
                let name = data_dir.file_name().ok_or_else(|| {
                    Error::InvalidComponent("Lib data has no directory name".into())
                })?;
                runtime
                    .volumes
                    .check_missing(&parent.canonicalize()?.join(name))?;
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(data_dir)
                    .map_err(Error::Io)?;
            }
            Err(error) => return Err(Error::Io(error)),
        }
        if rustix::process::geteuid().is_root() {
            use std::os::unix::fs::MetadataExt;
            for directory in [data_dir.parent().unwrap(), data_dir] {
                let file = rustix::fs::open(
                    directory,
                    rustix::fs::OFlags::RDONLY
                        | rustix::fs::OFlags::DIRECTORY
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                )
                .map_err(std::io::Error::from)?;
                let permissions = rustix::fs::fstat(&file)
                    .map_err(std::io::Error::from)?
                    .st_mode;
                rustix::fs::fchown(
                    &file,
                    Some(rustix::fs::Uid::from_raw(owner.uid())),
                    Some(rustix::fs::Gid::from_raw(owner.gid())),
                )
                .map_err(std::io::Error::from)?;
                rustix::fs::fchmod(&file, rustix::fs::Mode::from_raw_mode(permissions as _))
                    .map_err(std::io::Error::from)?;
            }
        }
        let parent = data_dir
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = std::fs::canonicalize(parent).map_err(Error::Io)?;
        let data = std::fs::canonicalize(data_dir).map_err(Error::Io)?;
        if data.parent() != Some(parent.as_path())
            || std::fs::symlink_metadata(data_dir)
                .map_err(Error::Io)?
                .file_type()
                .is_symlink()
        {
            return Err(Error::InvalidComponent(
                "Lib data resolves outside its directory".into(),
            ));
        }
        let database = runtime.volumes.get(&data)?;
        let host_db = imports(&component, &runtime, "pishoo:host/db");
        let host_fs = imports(&component, &runtime, "pishoo:host/fs");
        if host_db && profile_volume(&id) {
            migrate_profile_database(&data, &database)?;
        }
        let mut builder = WasiCtx::builder();
        let db_preopened = !host_db && !host_fs;
        if db_preopened {
            builder
                .preopened_dir(&data, "/db", wasmtime_wasi::FsPerms::ReadWrite)
                .map_err(Error::Guest)?;
        }
        let filesystem = builder.build().filesystem().clone();
        let files = if host_fs && let Some(identity) = volume.and_then(Path::parent) {
            let profile = crate::identity::IdentityProfile::try_from(identity.to_path_buf())
                .map_err(|error| Error::InvalidIdentity(error.to_string()))?;
            let storage = Storage::new(profile, super::package_name(&id).into(), &data)?;
            Some(Arc::new(storage))
        } else {
            None
        };
        tracing::debug!(
            stage = "lib_storage",
            package = super::package_name(&id),
            version = %openapi.info.version,
            host_db, host_fs, db_preopened,
            "Lib storage capabilities"
        );
        Ok(Self {
            groups: crate::routes::release_groups(&id, &openapi),
            id,
            release,
            network_source: None,
            db_lib_versions: None,
            dependencies: std::collections::HashMap::new(),
            stream_retired: tokio_util::sync::CancellationToken::new(),
            openapi,
            fingerprint: None,
            component,
            runtime,
            filesystem,
            database,
            files,
        })
    }
}

pub(super) fn migrate_profile_database(data: &Path, pool: &Arc<Pool>) -> Result<()> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags, open, renameat_with, statat};

    let directory = std::fs::File::from(
        open(
            data,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?,
    );
    match statat(&directory, "database", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => return Ok(()),
        Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(std::io::Error::from(error).into()),
    }
    match statat(&directory, "profile.db", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {}
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(error) => return Err(std::io::Error::from(error).into()),
        Ok(_) => {
            return Err(Error::InvalidConfig(
                "profile.db must be a regular file".into(),
            ));
        }
    }
    // Installation may hold the publication lock. Do not wait here: an
    // active preopened legacy volume must remain untouched until a retry.
    let _pause = pool
        .pause()
        .filter(|guard| guard.is_drained())
        .ok_or_else(super::package_unavailable)?;
    match statat(&directory, "profile.db-wal", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {
            use rusqlite::{Connection, OpenFlags};

            let db = Connection::open_with_flags(
                data.join("profile.db"),
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?;
            db.busy_timeout(Duration::from_secs(3))?;
            let busy: bool =
                db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
            if busy {
                return Err(Error::InvalidConfig("profile.db WAL is in use".into()));
            }
        }
        Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(std::io::Error::from(error).into()),
        Ok(_) => {
            return Err(Error::InvalidConfig(
                "profile.db-wal must be a regular file".into(),
            ));
        }
    }
    renameat_with(
        &directory,
        "profile.db",
        &directory,
        "database",
        RenameFlags::NOREPLACE,
    )
    .map_err(std::io::Error::from)?;
    crate::fs::secure_database_files(&directory)?;
    directory.sync_all()?;
    Ok(())
}

fn principal(name: &str, certificates: &[qtls::CertificateDer<'_>]) -> Result<Principal> {
    let name =
        crate::identity::normalize_name(name).ok_or_else(|| Error::InvalidIdentity(name.into()))?;
    let ski = dhttp_identity::identity::extract_dhttp_subject_key_identifier(certificates)
        .map_err(|error| Error::InvalidIdentity(error.to_string()))?;
    Ok(Principal {
        name,
        subject: ski.owner_hash().as_str().into(),
    })
}

impl StoreData {
    pub(super) fn for_lib(
        lib: &Lib,
        admission: Arc<Admission>,
        outgoing: Outgoing,
        local: dhttp::LocalAuthority,
        remote: Option<dhttp::RemoteAuthority>,
    ) -> Result<Self> {
        let mut wasi = WasiCtx::builder().build();
        *wasi.filesystem() = lib.filesystem.clone();
        let local_principal = principal(local.name(), local.certificates())?;
        let caller = remote
            .as_ref()
            .map(|remote| principal(remote.name(), remote.certificates()))
            .transpose()?;
        Ok(Self {
            identity: Context {
                local: local_principal,
                caller: caller.map_or(Caller::Anonymous, Caller::Direct),
            },
            namespace: super::package_name(&lib.id).to_owned(),
            admission,
            transactions: Arc::new(tokio::sync::Semaphore::new(4)),
            files: lib.files.clone(),
            file_handles: Arc::new(tokio::sync::Semaphore::new(16)),
            table: ResourceTable::new(),
            wasi,
            http: WasiHttpCtx::new(),
            memory: execution_limits(),
            outgoing,
            local,
            remote,
        })
    }
}

impl WasiView for StoreData {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for StoreData {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.outgoing,
        }
    }
}

impl Outgoing {
    // Always replace any previous caller with this exact selected Lib, including
    // its immutable release binding, before installing the invocation authority.
    fn bind_lib(
        &mut self,
        endpoint: &dhttp::Endpoint,
        lib: &Arc<Lib>,
    ) -> Result<Option<&mut axum::Router>> {
        let Self::Granted {
            endpoint: granted,
            source,
            api,
            ..
        } = self
        else {
            return Ok(None);
        };
        check_endpoint(endpoint, granted)?;
        *source = Some(Arc::clone(lib));
        let native = api.clone();
        *api = native
            .clone()
            .layer(axum::Extension(super::InternalApi(native)))
            .layer(axum::middleware::from_fn(crate::routes::normalize_uri));
        Ok(Some(api))
    }
}

// One invocation owns its Store and tracked guest task.

impl Invocation {
    #[cfg(test)]
    pub(crate) fn new(
        lib: Arc<Lib>,
        endpoint: dhttp::Endpoint,
        handshake: &dhttp::HandshakeSummary,
        tasks: TaskTracker,
        outgoing: Outgoing,
    ) -> Result<Self> {
        let admission = lib.admit(&tasks)?;
        Self::admitted(lib, endpoint, handshake, admission, outgoing)
    }

    pub(super) fn admitted(
        lib: Arc<Lib>,
        endpoint: dhttp::Endpoint,
        handshake: &dhttp::HandshakeSummary,
        admission: Arc<Admission>,
        mut outgoing: Outgoing,
    ) -> Result<Self> {
        let local = handshake.local.as_ref().ok_or(Error::MissingHandshake)?;
        if Some(local.name()) != endpoint.name() {
            return Err(Error::IdentityMismatch);
        }
        if let Some(api) = outgoing.bind_lib(&endpoint, &lib)? {
            let actual = endpoint.local_authority()?.ok_or(Error::MissingHandshake)?;
            let actual = dhttp_identity::identity::extract_dhttp_subject_key_identifier(
                actual.certificates(),
            )
            .map_err(|_| Error::InvalidIdentity("invalid execution owner".into()))?;
            let invoked = dhttp_identity::identity::extract_dhttp_subject_key_identifier(
                local.certificates(),
            )
            .map_err(|_| Error::InvalidIdentity("invalid invocation owner".into()))?;
            if actual.owner_hash() != invoked.owner_hash() {
                return Err(Error::IdentityMismatch);
            }
            let handshake = handshake.clone();
            *api = api.clone().layer(axum::middleware::from_fn(
                move |mut request: Request<axum::body::Body>, next: axum::middleware::Next| {
                    let handshake = handshake.clone();
                    async move {
                        // WASI strips guest extensions before Router matching.
                        // Keep Axum's trusted route parameters while replacing
                        // only authentication facts for this invocation.
                        request.extensions_mut().remove::<access_control::Visitor>();
                        request.extensions_mut().remove::<dhttp::LocalAuthority>();
                        request.extensions_mut().insert(handshake);
                        next.run(request).await
                    }
                },
            ));
        }
        Ok(Self {
            lib,
            local: local.clone(),
            remote: handshake.remote.clone(),
            admission,
            outgoing,
        })
    }

    pub(crate) async fn execute(self, mut request: Request<Body>) -> Result<Response<Body>> {
        let caller_service = request.extensions().get::<Arc<Lib>>().map(|source| {
            let package = super::package_name(&source.id);
            // A nonstandard publisher may use a std-like package name, but
            // cannot act as a trusted local service under that short name.
            if package.starts_with("std/") && !source.is_standard_service() {
                source.id.clone()
            } else {
                package.to_owned()
            }
        });
        let delegation = request
            .extensions()
            .get::<crate::routes::signatures::Verified>()
            .filter(|proof| proof.0["appointment_id"].is_string())
            .cloned();
        request.headers_mut().remove("pishoo-source-lib");
        let Self {
            lib,
            local,
            remote,
            admission,
            outgoing,
        } = self;
        let scheme = match request.uri().scheme_str() {
            Some("http") => types::Scheme::Http,
            Some("https") => types::Scheme::Https,
            Some(other) => types::Scheme::Other(other.to_owned()),
            None => return Err(Error::BadRequest("missing request scheme".into())),
        };
        let request: Request<wasmtime_wasi_http::WasiBody> = request.map(|body| {
            body.map_err(|error| types::ErrorCode::InternalError(Some(error.to_string())).into())
                .boxed_unsync()
        });
        // All HTTP invocations share one budget and retire with their Lib version.
        let cancelled = lib.stream_retired.child_token();
        // Construct before spawning/awaiting; even an unpolled returned Body
        // must cancel. Transfer this guard from execute to its response body.
        let cancel_on_drop = cancelled.clone().drop_guard();
        let mut store_data = StoreData::for_lib(&lib, admission.clone(), outgoing, local, remote)?;
        if caller_service.is_none()
            && lib.id.split_once('/').is_some_and(|(author, name)| {
                name == "std/comm/group" && crate::package::is_standard_author(author)
            })
            && let Some(scope) =
                crate::routes::TaskGroupCall::from_request(request.method(), request.uri().path())
            && let Outgoing::Granted { api, .. } = &mut store_data.outgoing
        {
            *api = api.clone().layer(axum::Extension(scope));
        }
        if let Some(files) = &store_data.files {
            files
                .migrate(&store_data.identity.local.subject, admission.clone())
                .await?;
        }
        if let Some(verified) = delegation {
            if let Caller::Direct(agent) = &store_data.identity.caller {
                store_data.identity.caller = Caller::Delegated(DelegatedCaller {
                    agent: agent.clone(),
                    appointment_id: verified.0["appointment_id"].as_str().unwrap().to_owned(),
                });
            }
            if let Outgoing::Granted { api, .. } = &mut store_data.outgoing {
                *api = api.clone().layer(axum::Extension(verified));
            }
        }
        if let Some(package) = caller_service {
            let origin = match store_data.identity.caller {
                Caller::Anonymous => Origin::Anonymous,
                Caller::Direct(actor) => Origin::Direct(actor),
                Caller::Delegated(agent) => Origin::Delegated(agent),
                Caller::LocalService(_) => unreachable!("new invocation has no service caller"),
            };
            store_data.identity.caller = Caller::LocalService(ServiceCaller { package, origin });
        }
        if let Outgoing::Granted { invocation, .. } = &mut store_data.outgoing {
            *invocation = Some(Arc::new(super::HttpInvocation {
                subject: store_data.identity.local.subject.clone(),
                cancelled: cancelled.clone(),
            }));
        }
        let (response_tx, response_rx) = oneshot::channel();
        let execution_task = tokio::spawn(async move {
            let _admission = admission;
            let _ownership = scopeguard::guard(lib.filesystem.clone(), |filesystem| {
                if let Err(error) = repair_guest_ownership(filesystem) {
                    tracing::error!(%error, "cannot restore Lib data ownership");
                }
            });
            let execute = async {
                let mut store = Store::new(&lib.runtime.engine, store_data);
                store.limiter(|state| &mut state.memory);
                configure_execution(&mut store, true).map_err(Error::Guest)?;
                let proxy =
                    Proxy::instantiate_async(&mut store, &lib.component, &lib.runtime.linker)
                        .await
                        .map_err(Error::Guest)?;
                let incoming = store
                    .data_mut()
                    .http()
                    .new_incoming_request(scheme, request)
                    .map_err(Error::Guest)?;
                let outparam = store
                    .data_mut()
                    .http()
                    .new_response_outparam(response_tx)
                    .map_err(Error::Guest)?;
                proxy
                    .wasi_http_incoming_handler()
                    .call_handle(&mut store, incoming, outparam)
                    .await
                    .map_err(Error::Guest)
            };
            tokio::pin!(execute);
            let result = tokio::select! {
                biased;
                _ = cancelled.cancelled() => {
                    // Standard output errors can let guests clean up. A guest
                    // waiting on I/O or a timer may use the entire grace period.
                    // Traps do not guarantee guest destructors or database cleanup.
                    tokio::time::timeout(Duration::from_secs(3), &mut execute).await
                        .unwrap_or_else(|_| Err(Error::Guest(wasmtime::Error::msg("invocation cancellation deadline"))))
                },
                result = &mut execute => result,
            };
            if let Err(error) = &result {
                tracing::warn!(?error, "WASM HTTP execution stopped");
            }
            result
        });
        let response = match response_rx.await {
            Ok(response) => response,
            Err(_) => {
                execution_task.await.map_err(Error::Task)??;
                return Err(Error::GuestExitedWithoutResponse);
            }
        }
        .map_err(Error::GuestRejectedResponse)?;
        let mut response = response;
        response
            .headers_mut()
            .entry(http::header::X_CONTENT_TYPE_OPTIONS)
            .or_insert(http::HeaderValue::from_static("nosniff"));
        // Captures are owned before first poll; cancellation does not depend
        // on downstream ever polling the body. Frames/trailers stay unchanged.
        Ok(response.map(|mut body| {
            let frames = async_stream::try_stream! {
                let _cancel_on_drop = cancel_on_drop;
                let _execution_task = execution_task;
                while let Some(frame) = body.frame().await {
                    yield frame.map_err(|error| Error::Guest(wasmtime::Error::new(error)).body_error())?;
                }
                // EOF also cancels a guest that finishes its response but
                // continues waiting/computing. Never wait on it to deliver EOF.
                // WASI body errors propagate above; the tracker owns cleanup.
            };
            StreamBody::new(frames).boxed_unsync()
        }))
    }

    #[cfg(test)]
    pub(crate) async fn run(
        lib: Arc<Lib>,
        endpoint: dhttp::Endpoint,
        tasks: TaskTracker,
        mut outgoing: Outgoing,
    ) -> Result<()> {
        let local = endpoint.local_authority()?.ok_or(Error::MissingHandshake)?;
        if let Some(api) = outgoing.bind_lib(&endpoint, &lib)? {
            let authority = local.clone();
            *api = api.clone().layer(axum::middleware::from_fn(
                move |mut request: Request<axum::body::Body>, next: axum::middleware::Next| {
                    let authority = authority.clone();
                    async move {
                        request.extensions_mut().remove::<access_control::Visitor>();
                        request.extensions_mut().remove::<dhttp::HandshakeSummary>();
                        request.extensions_mut().insert(authority);
                        next.run(request).await
                    }
                },
            ));
        }
        let admission = lib.admit(&tasks)?;
        let store_data = StoreData::for_lib(&lib, admission.clone(), outgoing, local, None)?;
        let mut task = scopeguard::guard(
            tokio::spawn(async move {
                let _admission = admission;
                let _ownership = scopeguard::guard(lib.filesystem.clone(), |filesystem| {
                    if let Err(error) = repair_guest_ownership(filesystem) {
                        tracing::error!(%error, "cannot restore Lib data ownership");
                    }
                });
                let mut store = Store::new(&lib.runtime.engine, store_data);
                store.limiter(|state| &mut state.memory);
                configure_execution(&mut store, false).map_err(Error::Guest)?;
                let command = wasmtime_wasi::p2::bindings::Command::instantiate_async(
                    &mut store,
                    &lib.component,
                    &lib.runtime.linker,
                )
                .await
                .map_err(Error::Guest)?;
                command
                    .wasi_cli_run()
                    .call_run(&mut store)
                    .await
                    .map_err(Error::Guest)?
                    .map_err(|()| {
                        Error::Guest(wasmtime::Error::msg(
                            "background component returned an error",
                        ))
                    })
            }),
            |task| task.abort(),
        );
        match tokio::time::timeout(std::time::Duration::from_secs(15), &mut *task).await {
            Ok(result) => result.map_err(Error::Task)?,
            Err(_) => {
                task.abort();
                let _ = (&mut *task).await;
                Err(Error::Deadline)
            }
        }
    }
}

// Use the actual preopened directory, including on cancellation, rather than
// retaining a second path or identity in Lib or StoreData.
pub(super) fn repair_guest_ownership(
    mut filesystem: wasmtime_wasi::filesystem::WasiFilesystemCtx,
) -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    use wasmtime_wasi::p2::bindings::filesystem::preopens::Host;
    let mut table = ResourceTable::new();
    let directories = wasmtime_wasi::filesystem::WasiFilesystemCtxView {
        ctx: &mut filesystem,
        table: &mut table,
    }
    .get_directories()
    .map_err(Error::Guest)?;
    for (descriptor, _) in directories {
        if let wasmtime_wasi::filesystem::Descriptor::Dir(directory) = table
            .get(&descriptor)
            .map_err(|error| Error::Guest(error.into()))?
        {
            if directory.perms.write_not_permitted() {
                continue;
            }
            let directory = directory.dir.try_clone()?;
            crate::fs::repair_ownership(&directory, &directory.metadata()?)?;
        }
    }
    Ok(())
}

// Endpoint ownership is validated before moving a granted capability into a Store.
fn check_endpoint(actual: &dhttp::Endpoint, granted: &dhttp::Endpoint) -> Result<()> {
    if actual.name() != granted.name() {
        return Err(Error::IdentityMismatch);
    }
    let actual = actual.local_authority()?.ok_or(Error::MissingHandshake)?;
    let granted = granted.local_authority()?.ok_or(Error::MissingHandshake)?;
    let actual =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(actual.certificates())
            .map_err(|_| Error::InvalidIdentity("invalid execution owner".into()))?;
    let granted =
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(granted.certificates())
            .map_err(|_| Error::InvalidIdentity("invalid outgoing owner".into()))?;
    if actual.owner_hash() != granted.owner_hash() {
        return Err(Error::IdentityMismatch);
    }
    Ok(())
}

// Conservative starting limits, not process-wide memory accounting. Two
// memories accommodate adapted components; each is bounded independently.
pub(super) fn execution_limits() -> wasmtime::StoreLimits {
    StoreLimitsBuilder::new()
        .memory_size(128 * 1024 * 1024)
        .memories(2)
        .tables(8)
        .table_elements(100_000)
        .instances(32)
        .build()
}

const HTTP_BURST_FUEL: u64 = 500_000_000;
const CLI_FUEL: u64 = 100_000_000;
const REFILL_FUEL_PER_SECOND: u64 = 10_000_000;

fn replenished_fuel(remaining: u64, elapsed: Duration) -> u64 {
    let refill = elapsed
        .as_nanos()
        .saturating_mul(u128::from(REFILL_FUEL_PER_SECOND))
        / 1_000_000_000;
    u128::from(remaining)
        .saturating_add(refill)
        .min(u128::from(HTTP_BURST_FUEL)) as u64
}

fn configure_execution<T: Send + 'static>(
    store: &mut Store<T>,
    replenish: bool,
) -> wasmtime::Result<()> {
    store.set_fuel(if replenish { HTTP_BURST_FUEL } else { CLI_FUEL })?;
    store.fuel_async_yield_interval(Some(10_000))?;
    store.set_epoch_deadline(1);
    if replenish {
        let mut accounted_at = Instant::now();
        store.epoch_deadline_callback(move |mut context| {
            let now = Instant::now();
            let fuel = replenished_fuel(context.get_fuel()?, now.duration_since(accounted_at));
            accounted_at = now;
            context.set_fuel(fuel)?;
            Ok(UpdateDeadline::Yield(1))
        });
    } else {
        store.epoch_deadline_async_yield_and_update(1);
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/sandbox/runtime/streaming.rs"]
mod streaming_tests;
