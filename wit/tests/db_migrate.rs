use std::cell::{Cell, RefCell};

use pishoo_sdk::db::{
    Database, DbError, ExecResult, Executor, MigrateError, MigrationPlan, Row, TxMode, Value,
    migrate_with, open_with,
};

const PLAN: MigrationPlan<'_> = MigrationPlan {
    target: 3,
    fresh: "create schema",
    upgrades: &[(1, 2, "first upgrade"), (2, 3, "second upgrade")],
};

#[derive(Default)]
struct MockDb {
    version: Cell<i32>,
    existing_tables: bool,
    version_after_lock: Option<i32>,
    fail_on: Option<&'static str>,
    calls: RefCell<Vec<String>>,
}

impl MockDb {
    fn record(&self, operation: &str) -> Result<(), DbError> {
        self.calls.borrow_mut().push(operation.into());
        if self.fail_on == Some(operation) {
            return Err(DbError::InvalidSql(operation.into()));
        }
        Ok(())
    }

    fn query(&self, version: i32, sql: &str) -> Result<Vec<Row>, DbError> {
        let value = if sql == "PRAGMA user_version" {
            self.record("read version")?;
            Some(Value::from(version))
        } else if matches!(sql, "SELECT 0" | "SELECT 1") {
            self.record(sql)?;
            Some(Value::from(i32::from(sql == "SELECT 1")))
        } else {
            assert!(sql.contains("sqlite_schema"));
            self.record("check empty")?;
            self.existing_tables.then(|| Value::from(1))
        };
        Ok(value
            .into_iter()
            .map(|value| Row {
                values: vec![value],
            })
            .collect())
    }
}

impl Executor for MockDb {
    fn query(&self, sql: &str, _: &[Value]) -> Result<Vec<Row>, DbError> {
        self.query(self.version.get(), sql)
    }

    fn execute(&self, _: &str, _: &[Value]) -> Result<ExecResult, DbError> {
        panic!("unexpected write without a transaction");
    }

    fn execute_batch(&self, _: &str) -> Result<(), DbError> {
        panic!("unexpected batch without a transaction");
    }
}

struct MockTransaction<'a> {
    db: &'a MockDb,
    version: Cell<i32>,
}

impl Executor for MockTransaction<'_> {
    fn query(&self, sql: &str, _: &[Value]) -> Result<Vec<Row>, DbError> {
        self.db.query(self.version.get(), sql)
    }

    fn execute(&self, sql: &str, _: &[Value]) -> Result<ExecResult, DbError> {
        self.db.record(sql)?;
        self.version.set(
            sql.strip_prefix("PRAGMA user_version = ")
                .unwrap()
                .parse()
                .unwrap(),
        );
        Ok(ExecResult {
            rows_affected: 0,
            last_insert_rowid: 0,
        })
    }

    fn execute_batch(&self, sql: &str) -> Result<(), DbError> {
        self.db.record(sql)
    }
}

impl<'a> Database for &'a MockDb {
    type Tx = MockTransaction<'a>;

    fn transaction<T, E>(
        &self,
        mode: TxMode,
        run: impl FnOnce(&Self::Tx) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<DbError>,
    {
        assert_eq!(mode, TxMode::Immediate);
        self.record("begin")?;
        let tx = MockTransaction {
            db: self,
            version: Cell::new(
                self.version_after_lock
                    .unwrap_or_else(|| self.version.get()),
            ),
        };
        let value = run(&tx).and_then(|value| {
            self.record("commit")?;
            self.version.set(tx.version.get());
            Ok(value)
        });
        if value.is_err() {
            self.record("rollback")?;
        }
        value
    }
}

impl Executor for &MockDb {
    fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, DbError> {
        Executor::query(*self, sql, params)
    }

    fn execute(&self, sql: &str, params: &[Value]) -> Result<ExecResult, DbError> {
        Executor::execute(*self, sql, params)
    }

    fn execute_batch(&self, sql: &str) -> Result<(), DbError> {
        Executor::execute_batch(*self, sql)
    }
}

#[test]
fn shared_layout_is_verified_under_lock_and_never_migrated_implicitly() {
    for version in [2, 4] {
        let db = MockDb {
            version: Cell::new(version),
            ..MockDb::default()
        };
        open_with(&&db, &PLAN, &[(version, "SELECT 1")]).unwrap();
        assert_eq!(
            db.calls.take(),
            [
                "read version",
                "begin",
                "read version",
                "SELECT 1",
                "commit"
            ]
        );
        assert_eq!(db.version.get(), version);
        assert!(matches!(open_with(&&db, &PLAN, &[(version, "SELECT 0")]),
            Err(MigrateError::UnsupportedVersion(v)) if v == version));
        assert_eq!(db.calls.take().last().unwrap(), "rollback");
        assert_eq!(db.version.get(), version);
    }
    let db = MockDb {
        version: Cell::new(2),
        version_after_lock: Some(5),
        ..MockDb::default()
    };
    assert!(matches!(
        open_with(&&db, &PLAN, &[(2, "SELECT 1")]),
        Err(MigrateError::UnsupportedVersion(5))
    ));
    assert!(!db.calls.take().iter().any(|sql| sql == "SELECT 1"));
}

#[test]
fn ambiguous_shared_layouts_are_rejected_before_access() {
    let db = MockDb::default();
    for list in [
        &[(0, "SELECT 1")][..],
        &[(3, "SELECT 1")],
        &[(1, " ")],
        &[(2, "SELECT 1"), (2, "SELECT 0")],
    ] {
        assert!(matches!(
            open_with(&&db, &PLAN, list),
            Err(MigrateError::InvalidPlan(_))
        ));
    }
    assert!(db.calls.take().is_empty());
}

#[test]
fn installs_fresh_schema_and_skips_a_current_database_without_a_write_lock() {
    let db = MockDb::default();
    migrate_with(&&db, &PLAN).unwrap();
    assert_eq!(db.version.get(), 3);
    assert_eq!(
        db.calls.take(),
        [
            "read version",
            "begin",
            "read version",
            "check empty",
            "create schema",
            "PRAGMA user_version = 3",
            "commit"
        ]
    );
    migrate_with(&&db, &PLAN).unwrap();
    assert_eq!(db.calls.take(), ["read version"]);
}

#[test]
fn rechecks_the_version_after_taking_the_lock() {
    let db = MockDb {
        version_after_lock: Some(3),
        ..MockDb::default()
    };
    migrate_with(&&db, &PLAN).unwrap();
    assert_eq!(
        db.calls.take(),
        ["read version", "begin", "read version", "commit"]
    );
}

#[test]
fn applies_a_chain_and_rolls_back_if_commit_or_a_script_fails() {
    let db = MockDb {
        version: Cell::new(1),
        ..MockDb::default()
    };
    migrate_with(&&db, &PLAN).unwrap();
    assert_eq!(db.version.get(), 3);
    assert_eq!(
        db.calls.take(),
        [
            "read version",
            "begin",
            "read version",
            "first upgrade",
            "second upgrade",
            "PRAGMA user_version = 3",
            "commit"
        ]
    );
    for failure in ["second upgrade", "commit"] {
        let db = MockDb {
            version: Cell::new(1),
            fail_on: Some(failure),
            ..MockDb::default()
        };
        assert!(
            matches!(migrate_with(&&db, &PLAN), Err(MigrateError::Db(DbError::InvalidSql(sql))) if sql == failure)
        );
        assert_eq!(db.version.get(), 1);
        assert!(
            db.calls
                .take()
                .ends_with(&[failure.to_owned(), "rollback".to_owned()])
        );
    }
}

#[test]
fn rejects_unreachable_gaps_and_duplicate_origins_before_opening_the_database() {
    let db = MockDb {
        version: Cell::new(4),
        ..MockDb::default()
    };
    for upgrades in [
        &[(1, 2, "stranded"), (3, 4, "valid")],
        &[(1, 4, "first"), (1, 4, "second")],
    ] {
        let plan = MigrationPlan {
            target: 4,
            upgrades,
            ..PLAN
        };
        assert!(matches!(
            migrate_with(&&db, &plan),
            Err(MigrateError::InvalidPlan(_))
        ));
        assert!(db.calls.take().is_empty());
    }
}

#[test]
fn uses_the_actual_upgrade_origin_after_taking_the_lock() {
    let db = MockDb {
        version: Cell::new(1),
        version_after_lock: Some(2),
        ..MockDb::default()
    };
    migrate_with(&&db, &PLAN).unwrap();
    assert_eq!(
        db.calls.take(),
        [
            "read version",
            "begin",
            "read version",
            "second upgrade",
            "PRAGMA user_version = 3",
            "commit"
        ]
    );
}

#[test]
fn rejects_unknown_versions_and_nonempty_version_zero_databases() {
    let db = MockDb {
        existing_tables: true,
        ..MockDb::default()
    };
    assert!(matches!(
        migrate_with(&&db, &PLAN),
        Err(MigrateError::UnexpectedTablesAtVersionZero)
    ));
    assert!(!db.calls.take().iter().any(|entry| entry == PLAN.fresh));

    db.version.set(42);
    assert!(matches!(
        migrate_with(&&db, &PLAN),
        Err(MigrateError::UnsupportedVersion(42))
    ));

    let invalid = MigrationPlan {
        upgrades: &[(2, 1, "invalid")],
        ..PLAN
    };
    db.calls.take();
    assert!(matches!(
        migrate_with(&&db, &invalid),
        Err(MigrateError::InvalidPlan(_))
    ));
    assert!(db.calls.take().is_empty());
}
