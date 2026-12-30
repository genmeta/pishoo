//! Application-level example. This file contains no credentials and grants no network access.
use std::{
    fs::File,
    io::{ErrorKind, Read},
};

pub(super) fn policy_origin() -> Result<String, &'static str> {
    const LIMIT: usize = 16 * 1024;
    let file = File::open("/db/config.json").map_err(|error| match error.kind() {
        ErrorKind::NotFound => "config_not_found",
        _ => "config_read_failed",
    })?;
    let mut bytes = Vec::new();
    file.take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "config_read_failed")?;
    if bytes.len() > LIMIT {
        return Err("config_too_large");
    }
    let config: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| "config_invalid")?;
    match config["policy_origin"].as_str() {
        Some(origin @ "http://127.0.0.1:18084") => Ok(origin.to_owned()),
        _ => Err("policy_origin_invalid"),
    }
}
