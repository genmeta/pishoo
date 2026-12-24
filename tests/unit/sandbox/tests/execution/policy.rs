use super::*;

#[path = "policy/dial.rs"]
mod dial;

#[tokio::test]
async fn guest_http_outgoing_is_denied() {
    let directory = tempfile::tempdir().unwrap();
    let lib = load(OUTGOING, directory.path());
    let tasks = TaskTracker::new();
    let result = invoke(lib, &tasks)
        .await
        .execute(request("/absent/small/normal?probe=1", empty()))
        .await;
    assert!(result.is_err());
    reaped(&tasks).await;
}

#[tokio::test]
async fn identity_signatures_enforce_bounds_and_handshake_scope() {
    use crate::sandbox::host::bindings::pishoo::host::signatures::{
        Algorithm, Host, SignError, VerifyError,
    };
    let directory = tempfile::tempdir().unwrap();
    let lib = load(READ, directory.path());
    let mut store = StoreData::for_lib(
        &lib,
        lib.admit(&TaskTracker::new()).unwrap(),
        Outgoing::Denied,
        authority("alice.dhttp.net"),
        None,
    )
    .unwrap();
    let data = b"message".to_vec();
    let domain = "message.v1".to_owned();
    let signature = store.sign(domain.clone(), data.clone()).await.unwrap();
    store
        .verify(domain.clone(), data.clone(), signature.clone())
        .await
        .unwrap();
    assert!(matches!(
        store
            .verify("other.v1".into(), data.clone(), signature.clone())
            .await,
        Err(VerifyError::InvalidSignature)
    ));
    assert!(matches!(
        store
            .verify(domain.clone(), b"changed".to_vec(), signature.clone())
            .await,
        Err(VerifyError::InvalidSignature)
    ));
    let mut changed = signature.clone();
    changed.algorithm = Algorithm::Ed25519;
    assert!(matches!(
        store.verify(domain.clone(), data.clone(), changed).await,
        Err(VerifyError::InvalidSignature)
    ));
    let mut changed = signature.clone();
    changed.key_sequence += 1;
    assert!(matches!(
        store.verify(domain.clone(), data.clone(), changed).await,
        Err(VerifyError::InvalidSignature)
    ));
    let namespace = std::mem::replace(&mut store.namespace, "std/other".into());
    assert!(matches!(
        store
            .verify(domain.clone(), data.clone(), signature.clone())
            .await,
        Err(VerifyError::InvalidSignature)
    ));
    store.namespace = namespace;
    let mut changed = signature.clone();
    changed.signer.subject = "0".repeat(64);
    assert!(matches!(
        store.verify(domain.clone(), data.clone(), changed).await,
        Err(VerifyError::SignerNotPresent)
    ));
    let mut changed = signature;
    changed.bytes.resize(8193, 0);
    assert!(matches!(
        store.verify(domain.clone(), data.clone(), changed).await,
        Err(VerifyError::InputTooLarge)
    ));
    assert!(matches!(
        store.sign(domain, vec![0; 1024 * 1024 + 1]).await,
        Err(SignError::InputTooLarge)
    ));
    assert!(matches!(
        store.sign("Illegal/Domain".into(), data).await,
        Err(SignError::InvalidDomain(_))
    ));
}

#[test]
fn wasi_http_rejects_conflicting_lengths_and_handles_long_unicode_paths() {
    use wasmtime::component::Resource;
    use wasmtime_wasi_http::{
        WasiHttpCtxView,
        p2::bindings::http::types::{HostFields, HostOutgoingRequest},
    };
    let mut table = ResourceTable::new();
    let mut http = WasiHttpCtx::new();
    let mut outgoing = Outgoing::Denied;
    let mut view = WasiHttpCtxView {
        ctx: &mut http,
        table: &mut table,
        hooks: &mut outgoing,
    };
    assert!(
        HostFields::from_list(
            &mut view,
            vec![
                ("content-length".into(), b"1".to_vec()),
                ("content-length".into(), b"2".to_vec()),
            ]
        )
        .is_err()
    );
    let fields = HostFields::new(&mut view).unwrap();
    let request = HostOutgoingRequest::new(&mut view, fields).unwrap();
    // The query offset wraps into the UTF-8 character in vulnerable http versions.
    let path = format!("/é{}?query=1", "a".repeat(65_535));
    let _ = HostOutgoingRequest::set_path_with_query(
        &mut view,
        Resource::new_borrow(request.rep()),
        Some(path),
    )
    .unwrap();
    assert!(
        HostOutgoingRequest::set_path_with_query(
            &mut view,
            Resource::new_borrow(request.rep()),
            Some("/normal?query=1".into()),
        )
        .unwrap()
        .is_ok()
    );
    HostOutgoingRequest::drop(&mut view, request).unwrap();
}

#[tokio::test]
async fn sqlite_caps_query_results_and_consumes_transaction_handles() {
    use wasmtime::component::Resource;

    use crate::sandbox::host::bindings::pishoo::host::db::{
        ConstraintKind, DbError, Host, HostTransaction, TxMode,
    };

    let directory = tempfile::tempdir().unwrap();
    let lib = load(READ, directory.path());
    let mut store = StoreData::for_lib(
        &lib,
        lib.admit(&TaskTracker::new()).unwrap(),
        Outgoing::Denied,
        authority("alice.dhttp.net"),
        None,
    )
    .unwrap();
    assert!(matches!(
        Host::execute_batch(&mut store, "ATTACH ':memory:' AS other".into()).await,
        Err(DbError::Denied(_))
    ));
    Host::execute_batch(&mut store, "CREATE TABLE test (id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL CHECK(code <> '')); INSERT INTO test VALUES (1, 'first')".into()).await.unwrap();
    for (sql, kind) in [
        (
            "INSERT INTO test VALUES (1, 'new')",
            ConstraintKind::PrimaryKey,
        ),
        (
            "INSERT INTO test VALUES (2, 'first')",
            ConstraintKind::Unique,
        ),
        ("INSERT INTO test VALUES (2, NULL)", ConstraintKind::NotNull),
        ("INSERT INTO test VALUES (2, '')", ConstraintKind::Check),
    ] {
        let Err(DbError::Constraint((actual, _))) =
            Host::execute_batch(&mut store, sql.into()).await
        else {
            panic!("missing constraint for {sql}");
        };
        assert_eq!(
            std::mem::discriminant(&actual),
            std::mem::discriminant(&kind)
        );
    }
    assert!(matches!(
        Host::query(&mut store, "WITH RECURSIVE r(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM r WHERE i<10001) SELECT i FROM r".into(), vec![]).await,
        Err(DbError::ResultTooLarge)
    ));
    assert!(matches!(
        Host::query(&mut store, "SELECT zeroblob(16777217)".into(), vec![]).await,
        Err(DbError::ResultTooLarge)
    ));
    for commit in [true, false] {
        let tx = store.begin(TxMode::Immediate).await.unwrap();
        let rep = tx.rep();
        HostTransaction::execute_batch(
            &mut store,
            Resource::new_borrow(rep),
            "UPDATE test SET code='changed'".into(),
        )
        .await
        .unwrap();
        if commit {
            store.commit(tx).await.unwrap();
        } else {
            store.rollback(tx).await.unwrap();
        }
        assert!(
            store
                .table
                .get(&Resource::<crate::sandbox::host::db::Transaction>::new_borrow(rep))
                .is_err()
        );
    }
    assert_eq!(store.transactions.available_permits(), 4);
}
