use rusqlite::{Transaction, types::ValueRef};

use crate::{Error, Result};

pub(super) fn upgrade_v2(tx: &Transaction<'_>) -> Result<()> {
    // Check the original storage classes before either table is rebuilt.
    // Released hosts also stored the 64 ASCII hex digits as a byte vector.
    for table in ["administrator", "managed_user"] {
        let mut stmt = tx.prepare(&format!("SELECT name,subject_id FROM {table}"))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            match row.get_ref(1)? {
                ValueRef::Blob(raw) if raw.len() == 32 => {}
                ValueRef::Blob(hex) | ValueRef::Text(hex)
                    if hex.len() == 64 && hex.iter().all(u8::is_ascii_hexdigit) => {}
                _ => {
                    return Err(Error::InvalidConfig(format!(
                        "invalid system v2 {table}.subject_id for {}",
                        row.get::<_, String>(0)?
                    )));
                }
            }
        }
    }
    tx.execute_batch(include_str!("migrations/v3_text_subject_id.sql"))?;
    Ok(())
}
