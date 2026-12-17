//! Typed SQLite values, column access and schema migrations.

pub use crate::bindings::pishoo::host::db::*;

macro_rules! optional_conversion {
    ($value:ty => $type:ty) => {
        impl<'a> TryFrom<$value> for Option<$type> {
            type Error = &'static str;

            fn try_from(value: $value) -> Result<Self, Self::Error> {
                match value {
                    Value::NullVal => Ok(None),
                    value => <$type>::try_from(value).map(Some),
                }
            }
        }
    };
}

macro_rules! value_conversion {
    ($type:ty, $variant:ident, $kind:literal, $encode:expr, $decode:expr) => {
        impl From<$type> for Value {
            fn from(value: $type) -> Self {
                Self::$variant(($encode)(value))
            }
        }

        impl TryFrom<Value> for $type {
            type Error = &'static str;

            fn try_from(value: Value) -> Result<Self, Self::Error> {
                match value {
                    Value::$variant(value) => ($decode)(value),
                    _ => Err($kind),
                }
            }
        }

        impl TryFrom<&Value> for $type {
            type Error = &'static str;

            fn try_from(value: &Value) -> Result<Self, Self::Error> {
                match value {
                    Value::$variant(value) => ($decode)(value.to_owned()),
                    _ => Err($kind),
                }
            }
        }

        optional_conversion!(Value => $type);
        optional_conversion!(&'a Value => $type);
    };
}

value_conversion!(i64, Integer, "i64", std::convert::identity, Ok);
value_conversion!(i32, Integer, "i32", i64::from, |value| {
    i32::try_from(value).map_err(|_| "i32")
});
value_conversion!(bool, Integer, "bool", i64::from, |value| match value {
    0 => Ok(false),
    1 => Ok(true),
    _ => Err("bool"),
});
value_conversion!(f64, Real, "f64", std::convert::identity, Ok);
value_conversion!(String, Text, "String", std::convert::identity, Ok);
value_conversion!(Vec<u8>, Blob, "Vec<u8>", std::convert::identity, Ok);

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::Text(value.into())
    }
}

impl<'a> TryFrom<&'a Value> for &'a str {
    type Error = &'static str;

    fn try_from(value: &'a Value) -> Result<Self, Self::Error> {
        match value {
            Value::Text(text) => Ok(text),
            _ => Err("str"),
        }
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::NullVal, Into::into)
    }
}

optional_conversion!(&'a Value => &'a str);

impl From<&[u8]> for Value {
    fn from(value: &[u8]) -> Self {
        Self::Blob(value.to_vec())
    }
}

impl<'a> TryFrom<&'a Value> for &'a [u8] {
    type Error = &'static str;

    fn try_from(value: &'a Value) -> Result<Self, Self::Error> {
        match value {
            Value::Blob(bytes) => Ok(bytes),
            _ => Err("blob"),
        }
    }
}

optional_conversion!(&'a Value => &'a [u8]);

/// An absent column or a value that cannot be decoded to the requested type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError {
    pub column: usize,
    pub expected: &'static str,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "column {}: expected {}", self.column, self.expected)
    }
}

impl std::error::Error for DecodeError {}

impl From<DecodeError> for DbError {
    fn from(error: DecodeError) -> Self {
        DbError::InvalidSql(error.to_string())
    }
}

pub trait RowExt {
    fn get<'a, T>(&'a self, column: usize) -> Result<T, DecodeError>
    where
        T: TryFrom<&'a Value, Error = &'static str>;
}

impl RowExt for Row {
    fn get<'a, T>(&'a self, column: usize) -> Result<T, DecodeError>
    where
        T: TryFrom<&'a Value, Error = &'static str>,
    {
        self.values
            .get(column)
            .ok_or(DecodeError {
                column,
                expected: std::any::type_name::<T>(),
            })?
            .try_into()
            .map_err(|expected| DecodeError { column, expected })
    }
}

impl Transaction {
    pub fn commit(self) -> Result<(), DbError> {
        commit(self)
    }

    pub fn rollback(self) -> Result<(), DbError> {
        rollback(self)
    }
}

pub trait Executor {
    fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, DbError>;
    fn execute(&self, sql: &str, params: &[Value]) -> Result<ExecResult, DbError>;
    fn execute_batch(&self, sql: &str) -> Result<(), DbError>;

    fn query_optional(&self, sql: &str, params: &[Value]) -> Result<Option<Row>, DbError> {
        let mut rows = self.query(sql, params)?.into_iter();
        let first = rows.next();
        if rows.next().is_some() {
            return Err(DbError::InvalidSql("expected at most one row".into()));
        }
        Ok(first)
    }

    fn query_one(&self, sql: &str, params: &[Value]) -> Result<Row, DbError> {
        self.query_optional(sql, params)?
            .ok_or_else(|| DbError::InvalidSql("expected one row".into()))
    }
}

pub trait Database: Executor {
    type Tx: Executor;

    fn transaction<T, E>(
        &self,
        mode: TxMode,
        f: impl FnOnce(&Self::Tx) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<DbError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct HostDb;

impl Executor for HostDb {
    fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, DbError> {
        query(sql, params)
    }

    fn execute(&self, sql: &str, params: &[Value]) -> Result<ExecResult, DbError> {
        execute(sql, params)
    }

    fn execute_batch(&self, sql: &str) -> Result<(), DbError> {
        execute_batch(sql)
    }
}

impl Executor for Transaction {
    fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, DbError> {
        self.query(sql, params)
    }

    fn execute(&self, sql: &str, params: &[Value]) -> Result<ExecResult, DbError> {
        self.execute(sql, params)
    }

    fn execute_batch(&self, sql: &str) -> Result<(), DbError> {
        self.execute_batch(sql)
    }
}

impl Database for HostDb {
    type Tx = Transaction;

    fn transaction<T, E>(
        &self,
        mode: TxMode,
        f: impl FnOnce(&Transaction) -> Result<T, E>,
    ) -> Result<T, E>
    where
        E: From<DbError>,
    {
        let tx = begin(mode)?;
        match f(&tx) {
            Ok(value) => {
                tx.commit()?;
                Ok(value)
            }
            Err(error) => {
                let _ = tx.rollback();
                Err(error)
            }
        }
    }
}

pub fn transaction<T, E>(mode: TxMode, f: impl FnOnce(&Transaction) -> Result<T, E>) -> Result<T, E>
where
    E: From<DbError>,
{
    HostDb.transaction(mode, f)
}

pub struct MigrationPlan<'a> {
    pub target: i32,
    pub fresh: &'a str,
    pub upgrades: &'a [(i32, i32, &'a str)],
}

#[derive(Debug)]
pub enum MigrateError {
    InvalidPlan(String),
    UnsupportedVersion(i32),
    UnexpectedTablesAtVersionZero,
    Db(DbError),
}

impl std::fmt::Display for MigrateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPlan(detail) => write!(f, "invalid migration plan: {detail}"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported database version {version}")
            }
            Self::UnexpectedTablesAtVersionZero => {
                f.write_str("version-zero database contains tables")
            }
            Self::Db(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for MigrateError {}

impl From<DbError> for MigrateError {
    fn from(error: DbError) -> Self {
        Self::Db(error)
    }
}

pub fn migrate(plan: &MigrationPlan<'_>) -> Result<(), MigrateError> {
    migrate_with(&HostDb, plan)
}

/// Validate every declared upgrade path without opening a database.
pub fn validate_plan(plan: &MigrationPlan<'_>) -> Result<(), MigrateError> {
    if plan.target <= 0
        || plan
            .upgrades
            .iter()
            .any(|&(from, to, _)| from <= 0 || from >= to || to > plan.target)
        || plan.upgrades.windows(2).any(|pair| pair[0].0 >= pair[1].0)
    {
        return Err(MigrateError::InvalidPlan(
            "expected ordered upgrades to a positive target version".into(),
        ));
    }
    // Every edge moves forward and every origin is unique. Checking that each
    // nonterminal destination has a successor proves all chains terminate.
    for &(_, to, _) in plan.upgrades {
        if to != plan.target
            && plan
                .upgrades
                .binary_search_by_key(&to, |edge| edge.0)
                .is_err()
        {
            return Err(MigrateError::InvalidPlan(format!(
                "missing upgrade from version {to}"
            )));
        }
    }
    Ok(())
}

pub fn migrate_with(db: &impl Database, plan: &MigrationPlan<'_>) -> Result<(), MigrateError> {
    open_with(db, plan, &[])
}

/// Open an explicitly supported layout without changing its version. Supply a
/// Lib-owned SELECT per alternate version that returns integer 1 only when
/// the required objects (including compatibility views and triggers) exist.
/// A failed check never falls through to a migration.
///
/// Other origins use the normal plan. To upgrade a compatible older layout
/// after draining all its users, call migrate_with explicitly.
pub fn open_with(
    db: &impl Database,
    plan: &MigrationPlan<'_>,
    compatible: &[(i32, &str)],
) -> Result<(), MigrateError> {
    validate_plan(plan)?;
    for (i, &(version, check)) in compatible.iter().enumerate() {
        if version <= 0
            || version == plan.target
            || check.trim().is_empty()
            || compatible[..i].iter().any(|&(other, _)| other == version)
        {
            return Err(MigrateError::InvalidPlan(
                "invalid shared database layout".into(),
            ));
        }
    }
    let read_version = |executor: &dyn Executor| -> Result<i32, DbError> {
        Ok(executor.query_one("PRAGMA user_version", &[])?.get(0)?)
    };
    if read_version(db)? == plan.target {
        return Ok(());
    }
    db.transaction(TxMode::Immediate, |tx| {
        let mut version = read_version(tx)?;
        if version == plan.target {
            return Ok(());
        }
        if let Some(&(_, check)) = compatible.iter().find(|&&(v, _)| version == v) {
            return match tx
                .query_one(check, &[])?
                .get::<i32>(0)
                .map_err(DbError::from)?
            {
                1 => Ok(()),
                _ => Err(MigrateError::UnsupportedVersion(version)),
            };
        }
        if version == 0 {
            let existing = tx.query_optional(
                "SELECT 1 FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' LIMIT 1",
                &[],
            )?;
            if existing.is_some() {
                return Err(MigrateError::UnexpectedTablesAtVersionZero);
            }
            tx.execute_batch(plan.fresh)?;
        } else {
            while version != plan.target {
                let &(_, next, sql) = plan
                    .upgrades
                    .iter()
                    .find(|&&(from, _, _)| from == version)
                    .ok_or(MigrateError::UnsupportedVersion(version))?;
                tx.execute_batch(sql)?;
                version = next;
            }
        }
        tx.execute(&format!("PRAGMA user_version = {}", plan.target), &[])?;
        Ok(())
    })
}
