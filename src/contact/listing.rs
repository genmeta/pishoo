//! The directory is a paged view of the shared contacts table.
use std::time::Duration;

use dhttp_home::identity::IdentityProfile;
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};

use super::{Failure, fail, integer, page, parameter};

fn storage(error: rusqlite::Error) -> Failure {
    fail(500, format!("contact database: {error}"))
}

const FILTER: &str = "status<>6 AND updated_at>=?2
    AND (?1='all' OR (instr(name,'~#')>0)=(?1='group'))
    AND (?3='' OR instr(lower(name), lower(?3))>0 OR instr(lower(coalesce(alias,'')),lower(?3))>0
         OR instr(lower(description),lower(?3))>0)";

pub(super) fn read(profile: &IdentityProfile, target: &str, kind: &str) -> Result<Value, Failure> {
    let (number, size) = page(target)?;
    let minimum = integer(target, "modified_since", 0)?;
    if minimum < 0 {
        return Err(fail(400, "invalid modified_since"));
    }
    let search = parameter(target, "search")?.unwrap_or_default();
    let sort = parameter(target, "sort")?.unwrap_or_else(|| "updated_at".into());
    let sort = match sort.as_str() {
        "name" | "names" => "name",
        "alias" | "class" | "created_at" | "updated_at" => &sort,
        _ => return Err(fail(400, "invalid contact sort")),
    };
    let order = parameter(target, "order")?.unwrap_or_else(|| "desc".into());
    if !matches!(order.as_str(), "asc" | "desc") {
        return Err(fail(400, "invalid contact order"));
    }
    // Resolve the profile root (macOS may expose it through /var) before
    // asking SQLite to refuse symlinks within the access database path.
    let root = profile
        .path()
        .canonicalize()
        .map_err(|error| fail(500, format!("contact profile directory: {error}")))?;
    let mut db = Connection::open_with_flags(
        root.join(".volume/sys/access/database"),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(storage)?;
    db.busy_timeout(Duration::from_secs(2)).map_err(storage)?;
    let tx = db.transaction().map_err(storage)?;
    let total: i64 = tx
        .query_row(
            &format!("SELECT count(*) FROM contacts WHERE {FILTER}"),
            params![kind, minimum, search],
            |r| r.get(0),
        )
        .map_err(storage)?;
    let mut items = Vec::new();
    {
        let mut select=tx.prepare(&format!(
            "SELECT name,CAST(subject_id AS TEXT),alias,class,description,status,created_at,updated_at,requests,offers
             FROM contacts WHERE {FILTER} ORDER BY {sort} {order},name {order} LIMIT ?4 OFFSET ?5")).map_err(storage)?;
        let mut rows = select
            .query(params![kind, minimum, search, size, (number - 1) * size])
            .map_err(storage)?;
        while let Some(row) = rows.next().map_err(storage)? {
            let person: String = row.get(0).map_err(storage)?;
            let subject: Option<String> = row.get(1).map_err(storage)?;
            let mut item = json!({"name":person,"alias":row.get::<_,Option<String>>(2).map_err(storage)?,
                "created_at":row.get::<_,i64>(6).map_err(storage)?,"updated_at":row.get::<_,i64>(7).map_err(storage)?});
            if person.contains("~#") {
                item["kind"] = "group".into();
                item["class"] = "Group".into();
                item["bound_subject"] = json!(subject);
            } else {
                let status =
                    access_control::ContactStatus::try_from(row.get::<_, i32>(5).map_err(storage)?)
                        .map_err(|_| fail(500, "invalid contact status"))?;
                item["kind"] = "name".into();
                item["subject_id"] = json!(subject);
                item["status"] = json!(status);
                item["class"] = row
                    .get::<_, Option<String>>(3)
                    .map_err(storage)?
                    .unwrap_or_default()
                    .into();
                item["description"] = row.get::<_, String>(4).map_err(storage)?.into();
                item["requested_access"] = decode(row, 8)?;
                item["offers"] = decode(row, 9)?;
                item["granted_access"] = json!({});
                if status == access_control::ContactStatus::Active
                    && let Some(subject) = &subject
                {
                    let mut rules = tx
                        .prepare(
                            "SELECT api,method,effect FROM access_rules WHERE grantee=? AND
                        (grantee_subject IS NULL OR grantee_subject=?) ORDER BY api,method",
                        )
                        .map_err(storage)?;
                    let mut rows = rules
                        .query(params![person, subject.as_bytes()])
                        .map_err(storage)?;
                    while let Some(row) = rows.next().map_err(storage)? {
                        let path: String = row.get(0).map_err(storage)?;
                        let method: String = row.get(1).map_err(storage)?;
                        let effect: String = row.get(2).map_err(storage)?;
                        let effects = item["granted_access"]
                            .as_object_mut()
                            .unwrap()
                            .entry(path)
                            .or_insert_with(|| json!({"allow":[],"deny":[],"review":[]}));
                        effects[effect]
                            .as_array_mut()
                            .ok_or_else(|| fail(500, "invalid grant effect"))?
                            .push(json!(method));
                    }
                }
            }
            items.push(item);
        }
    }
    let deleted = if parameter(target, "modified_since")?.is_some() {
        let mut select = tx
            .prepare(
                "SELECT name,updated_at FROM contacts WHERE status=6 AND updated_at>=?2
            AND (?1='all' OR (instr(name,'~#')>0)=(?1='group')) ORDER BY updated_at,name",
            )
            .map_err(storage)?;
        select
            .query_map(params![kind, minimum], |row| {
                Ok(json!({"name":row.get::<_,String>(0)?,"updated_at":row.get::<_,i64>(1)?}))
            })
            .map_err(storage)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(storage)?
    } else {
        Vec::new()
    };
    tx.commit().map_err(storage)?;
    Ok(json!({"page":number,"page_size":size,"total":total,"items":items,"deleted":deleted}))
}

fn decode(row: &rusqlite::Row<'_>, column: usize) -> Result<Value, Failure> {
    serde_json::from_str(&row.get::<_, String>(column).map_err(storage)?)
        .map_err(|_| fail(500, "invalid contact permission snapshot"))
}

#[cfg(test)]
#[path = "../../tests/unit/contact/listing.rs"]
mod tests;
