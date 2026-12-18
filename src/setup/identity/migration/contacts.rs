//! Only released split databases use these application receipts and grant maps.
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{Error, Result};

pub(super) fn import(
    access: &Connection,
    drafts: Option<&Connection>,
    owner: &str,
    dest: &Connection,
) -> Result<()> {
    let mut read = access.prepare(
        "SELECT rowid,name,CASE WHEN length(subject_id)=32 THEN lower(hex(subject_id))
             ELSE lower(CAST(subject_id AS TEXT)) END,alias,coalesce(description,''),status,
             coalesce(requests,'{}'),coalesce(offers,'{}'),expired_after,created_at,updated_at FROM contacts")?;
    let mut insert = dest.prepare(
        "INSERT INTO contact (name,subject_id,alias,description,status,requests_json,offers_json,expired_after,created_at,updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")?;
    let mut rows = read.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        let subject: String = row.get(2)?;
        let mut description: String = row.get(4)?;
        let requests: String = row.get(6)?;
        let offers: String = row.get(7)?;
        let invalid =
            || Error::InvalidConfig(format!("invalid legacy permission snapshot for {name}"));
        let mut grants: Value = serde_json::from_str(&offers).map_err(|_| invalid())?;
        let status = match row.get::<_, i64>(5)? {
            0 => {
                let id = row.get(0)?;
                let inbound = received(access, owner, id)?;
                let outbound = sent(drafts, row, &name, &subject, &requests, &grants)?;
                match (inbound, outbound) {
                    (true, None) => "applicant",
                    (false, Some((status, text))) if description.is_empty() => {
                        description = text;
                        status
                    }
                    _ => {
                        return Err(Error::InvalidConfig(format!(
                            "unverified legacy contact direction for {name}"
                        )));
                    }
                }
            }
            2 => "active",
            4 => "expired",
            status => {
                return Err(Error::InvalidConfig(format!(
                    "unsupported legacy contact status {status} for {name}"
                )));
            }
        };
        // Only an allow-only proposal is representable in the modern contact
        // view. Actual policy is imported independently from access_rules.
        for methods in grants.as_object_mut().ok_or_else(invalid)?.values_mut() {
            if let Some(group) = methods.as_object_mut() {
                if group
                    .keys()
                    .any(|k| !matches!(k.as_str(), "allow" | "deny" | "review"))
                    || ["deny", "review"].iter().any(|k| {
                        group
                            .get(*k)
                            .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
                    })
                {
                    return Err(invalid());
                }
                *methods = group.remove("allow").ok_or_else(invalid)?;
            }
            if !methods
                .as_array()
                .is_some_and(|v| v.iter().all(Value::is_string))
            {
                return Err(invalid());
            }
        }
        insert.execute(params![
            name,
            subject,
            row.get::<_, Option<String>>(3)?,
            description,
            status,
            requests,
            grants.to_string(),
            row.get::<_, Option<i64>>(8)?,
            row.get::<_, i64>(9)?,
            row.get::<_, i64>(10)?
        ])?;
    }
    Ok(())
}

// daccess 0.2 serialized NewContactBody in declaration order. The snapshots
// are the serialized maps from that generation, including empty effect lists.
fn received(access: &Connection, owner: &str, id: i64) -> Result<bool> {
    let mut receipts = access.prepare(
        "SELECT a.payload_hash, json_object('from',c.name,'to',?2,'application_id',a.application_id,
            'class',c.class,'description',c.description,'requested_access',json(c.requests),'offers',json(c.offers)),
            a.applicant_sid=c.subject_id AND a.received_at=c.created_at AND a.expired_after=c.expired_after
         FROM contacts c JOIN contact_applications a ON a.applicant_name=c.name
         WHERE c.id=?1 AND a.status='pending'")?;
    let mut rows = receipts.query(params![id, owner])?;
    let Some(row) = rows.next()? else {
        return Ok(false);
    };
    let body: String = row.get(1)?;
    if !row.get::<_, bool>(2)?
        || row.get::<_, String>(0)? != format!("{:x}", Sha256::digest(body))
        || rows.next()?.is_some()
    {
        return Err(Error::InvalidConfig(format!(
            "conflicting legacy incoming receipt for contact {id}"
        )));
    }
    Ok(true)
}

fn sent(
    drafts: Option<&Connection>,
    row: &rusqlite::Row<'_>,
    name: &str,
    subject: &str,
    requests: &str,
    offers: &Value,
) -> Result<Option<(&'static str, String)>> {
    let Some(drafts) = drafts else {
        return Ok(None);
    };
    let receipt = drafts.query_row(
        "SELECT description, json_extract(requested,'$.access'), json_extract(offered,'$.access'),
             contact_id=?2 AND target_subject=?3 AND created_at=?4
             AND updated_at>=?5 AND min(local_deadline,remote_deadline)=?6 AND ?6>?4
             AND length(application_id)=64 AND application_id NOT GLOB '*[^0-9a-f]*', state
         FROM outbound_contact_request WHERE target_name=?1",
        params![name,row.get::<_,i64>(0)?,subject,row.get::<_,i64>(9)?,row.get::<_,i64>(10)?,row.get::<_,i64>(8)?],
        |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,Option<bool>>(3)?,r.get::<_,String>(4)?)),
    ).optional()?;
    let Some((description, requested, offered, valid, state)) = receipt else {
        return Ok(None);
    };
    let invalid =
        || Error::InvalidConfig(format!("conflicting legacy outbound receipt for {name}"));
    let parse = |text: &str| serde_json::from_str::<Value>(text).map_err(|_| invalid());
    if valid != Some(true) || parse(&requested)? != parse(requests)? || parse(&offered)? != *offers
    {
        return Err(invalid());
    }
    // 0.9.2 could finish the outbound request while contacts.status was still 0.
    // Only a receipt bound to this generation can settle the relationship.
    let status = match state.as_str() {
        "pending" => "recipient",
        "denied" => "rejected",
        "expired" => "expired",
        _ => return Err(invalid()),
    };
    Ok(Some((status, description)))
}
