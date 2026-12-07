//! Published transport and authorization adapters. Remove together after old clients retire.
use super::{
    resource::{GROUP, MESSAGE, conversation, invalid},
    *,
};
fn query(uri: &http::Uri, key: &str) -> Result<Option<String>> {
    let mut matches =
        form_urlencoded::parse(uri.query().unwrap_or("").as_bytes()).filter(|(k, _)| k == key);
    let first = matches.next().map(|(_, v)| v.into_owned());
    if matches.next().is_some() {
        return Err(invalid());
    }
    Ok(first)
}

async fn json_request(request: &mut Request<AxumBody>, limit: usize) -> Result<serde_json::Value> {
    let body = std::mem::replace(request.body_mut(), AxumBody::empty());
    let bytes = axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| Error::BadRequest("invalid bounded request body".into()))?;
    let doc =
        serde_json::from_slice(&bytes).map_err(|_| Error::BadRequest("invalid JSON".into()))?;
    *request.body_mut() = AxumBody::from(bytes);
    Ok(doc)
}

fn wire_name(value: &str, reserved: &[&str]) -> Result<String> {
    conversation(&value.replace("~#", "~%23"), reserved)
}

// Retain the original URI and body for the legacy handler and its receipt.
// Authorization (including a one-shot review) runs once for the business resource.
pub(super) async fn operation(
    request: &mut Request<AxumBody>,
    visitor: Option<&access_control::Visitor>,
    resolves_files: bool,
) -> Result<Option<(Method, String)>> {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let local = request
        .extensions()
        .get::<dhttp::Endpoint>()
        .map(|endpoint| endpoint.name().to_owned());
    let actor = visitor.map(|visitor| visitor.name());
    let owner = actor.is_some() && actor == local.as_deref();
    let message_name = |name| wire_name(name, &["list", "history"]);
    let member_name = |name| identity_segment(name, &["list"]);
    let original = || Ok(Some((method.clone(), path.clone())));
    let operation = match (path.as_str(), &method) {
        (GROUP, &Method::GET) => {
            let (Some(group), Some(person)) =
                (query(request.uri(), "membership")?, local.as_deref())
            else {
                return original();
            };
            let group = wire_name(&group, &[])?;
            let member = member_name(person)?;
            (method, format!("{GROUP}/{group}/member/{member}"))
        }
        (GROUP, &Method::POST) => {
            let doc = json_request(request, 3 * 1024 * 1024).await?;
            if doc["type"] != "request_join" {
                return original();
            }
            let group = wire_name(doc["topic"].as_str().ok_or_else(invalid)?, &[])?;
            let member = member_name(local.as_deref().ok_or(Error::MissingHandshake)?)?;
            (Method::PUT, format!("{GROUP}/{group}/member/{member}"))
        }
        ("/std/comm/message/list", &Method::GET) => {
            let events = request
                .headers()
                .get_all(header::ACCEPT)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .any(super::accepts_events);
            if events {
                return Ok(Some((method, format!("{MESSAGE}/history"))));
            }
            if query(request.uri(), "view")?.as_deref() == Some("conversations") {
                return original();
            }
            let Some(name) = query(request.uri(), "name")? else {
                return original();
            };
            let name = message_name(&name)?;
            (method, format!("{MESSAGE}/{name}/history"))
        }
        (MESSAGE, &Method::POST) => {
            if request
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|value| value.as_bytes().starts_with(b"multipart/"))
            {
                return if resolves_files { Ok(None) } else { original() };
            }
            let doc = json_request(request, 3 * 1024 * 1024).await?;
            let kind = doc["type"].as_str().unwrap_or("");
            if resolves_files
                && matches!(
                    kind,
                    "file_read"
                        | "file_info"
                        | "download"
                        | "retry"
                        | "upload_status"
                        | "upload_cancel"
                        | "file_save"
                        | "group_attachment_offer"
                )
            {
                // The Message adapter resolves the file and checks its concrete ACL.
                return Ok(None);
            }
            let send = if owner { Method::PUT } else { Method::POST };
            let (peer, verb, suffix) = match kind {
                "text" | "image" | "file" => {
                    let group = ["from", "to"]
                        .into_iter()
                        .filter_map(|field| doc[field].as_str())
                        .find(|value| value.contains("~#"));
                    let peer = if owner { doc["to"].as_str() } else { actor };
                    (group.or(peer), send, "")
                }
                "group_history" => (doc["topic"].as_str(), Method::GET, "/history"),
                "group_push" | "broadcast" => (doc["from"].as_str(), Method::POST, ""),
                "file_import" | "upload" => (doc["peer"].as_str(), Method::POST, "/file"),
                _ => return original(),
            };
            let Some(peer) = peer.filter(|name| *name != "~") else {
                return original();
            };
            let name = message_name(peer)?;
            (verb, format!("{MESSAGE}/{name}{suffix}"))
        }
        _ => {
            let (Some(slug), Some(local)) =
                (path.strip_prefix("/std/comm/group/"), local.as_deref())
            else {
                return original();
            };
            let parts: Vec<_> = slug.split('/').collect();
            if parts[0].contains("%23") {
                return original();
            }
            let recipient = member_name(local)?;
            let local = identity_segment(local, &[])?;
            let group = wire_name(&format!("{local}~#{}", parts[0]), &[])?;
            let root = format!("{GROUP}/{group}");
            match method {
                Method::GET | Method::DELETE => {
                    let suffix = match (parts.as_slice(), actor, &method) {
                        ([_, "member", "list"], _, _) => "/member".into(),
                        ([_, "member", person, field], _, _) => {
                            format!("/profile/{}/{field}", member_name(person)?)
                        }
                        ([_, "member"], Some(actor), _) | ([_], Some(actor), &Method::GET) => {
                            format!("/member/{}", member_name(actor)?)
                        }
                        ([_, "avatar"], _, _) => "/avatar".into(),
                        ([_], _, _) => String::new(),
                        _ => return original(),
                    };
                    (method, format!("{root}{suffix}"))
                }
                Method::POST => {
                    let doc = json_request(request, 3 * 1024 * 1024).await?;
                    let action = doc["type"].as_str().unwrap_or("");
                    match parts.as_slice() {
                        [_, "broadcast"] => (Method::POST, format!("{MESSAGE}/{group}")),
                        [_] if action == "create" => (Method::PUT, root),
                        [_, "member"] if action == "invite" => {
                            let group = wire_name(doc["group"].as_str().ok_or_else(invalid)?, &[])?;
                            (Method::PUT, format!("{GROUP}/{group}/member/{recipient}"))
                        }
                        [_, "member"] => {
                            let (verb, member) = match action {
                                "apply" => (Method::PUT, actor),
                                "approve" | "add" | "resend" => (Method::PUT, doc["name"].as_str()),
                                "dismiss" | "cancel" | "remove" => {
                                    (Method::DELETE, doc["name"].as_str())
                                }
                                "leave" => (Method::DELETE, actor),
                                "nickname" => (Method::PATCH, actor),
                                _ => return original(),
                            };
                            let Some(member) = member else {
                                return original();
                            };
                            (verb, format!("{root}/member/{}", member_name(member)?))
                        }
                        _ => return original(),
                    }
                }
                _ => return original(),
            }
        }
    };
    Ok(Some(operation))
}

// The old flat RPC grants have a defined meaning only for authenticated inbound
// group operations. Keep the newer concrete operation whenever its method has
// a configured rule on the resource or any ancestor (including deny/review).
pub(super) async fn compatibility_operation(
    access: &access_control::AccessService,
    method: Method,
    path: String,
    visitor: Option<&access_control::Visitor>,
    local: Option<&str>,
) -> Result<(Method, String)> {
    let (Some(visitor), Some(local)) = (visitor, local) else {
        return Ok((method, path));
    };
    let actor = visitor.name();
    let subject = visitor.subject_id().as_bytes().to_vec();
    let Some((service @ ("group" | "message"), tail)) = path
        .strip_prefix("/std/comm/")
        .and_then(|resource| resource.split_once('/'))
    else {
        return Ok((method, path));
    };
    if actor == local {
        return Ok((method, path));
    }
    // A legacy private Message RPC grant included authenticated reads of shared
    // files. Never derive those reads from a new conversation-only POST grant.
    let params: [sea_orm::Value; 4] = [
        actor.into(),
        path.as_str().into(),
        method.as_str().into(),
        subject.into(),
    ];
    let peer = identity_segment(actor, &["list", "history"])?;
    let peer_file = format!("{peer}/file/");
    if service == "message"
        && matches!(method, Method::GET | Method::HEAD)
        && tail
            .strip_prefix(&peer_file)
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
    {
        const LEGACY_READ: &str = "
            SELECT EXISTS(SELECT 1 FROM contacts WHERE name=?1 AND subject_id=?4 AND status=2)
            AND EXISTS(SELECT 1 FROM access_rules WHERE api='/std/comm/message' AND method='POST' AND grantee IN (?1,'**','*?'))
            AND NOT EXISTS(SELECT 1 FROM access_rules WHERE method IN (?3,'*') AND grantee IN (?1,'**','*?')
                           AND (api='/' OR api=?2 OR instr(?2,api||'/')=1))
            AND NOT EXISTS(SELECT 1 FROM access_rules WHERE method='POST' AND grantee IN (?1,'**','*?')
                           AND length(api)>length('/std/comm/message') AND (api=?2 OR instr(?2,api||'/')=1)) AS legacy";
        let legacy = matches_legacy_rule(access, LEGACY_READ, params).await?;
        return Ok((if legacy { Method::POST } else { method }, path));
    }
    let actor_short = identity_segment(actor, &[])?;
    let local_short = identity_segment(local, &[])?;
    let mut parts = tail.split('/');
    let Some((host, topic)) = parts.next().and_then(|name| name.split_once("~%23")) else {
        return Ok((method, path));
    };
    let suffix = (parts.next(), parts.next(), parts.next());
    let legacy_path = if service == "group" {
        let intake = matches!(suffix, (Some("member"), _, None))
            && host == local_short
            && suffix.1 == Some(peer.as_str())
            && matches!(method, Method::PUT | Method::PATCH | Method::DELETE);
        if !intake {
            return Ok((method, path));
        }
        format!("{GROUP}/{topic}/member")
    } else {
        if host != local_short && host != actor_short {
            return Ok((method, path));
        }
        match suffix {
            (None, None, None) if method == Method::POST => format!("{GROUP}/{topic}/broadcast"),
            (Some("history"), None, None) if method == Method::GET => MESSAGE.to_owned(),
            (Some("file"), Some(id), None)
                if !id.is_empty()
                    && matches!(method, Method::GET | Method::HEAD | Method::PATCH) =>
            {
                MESSAGE.to_owned()
            }
            _ => return Ok((method, path)),
        }
    };
    const LEGACY_GROUP: &str = "
        SELECT EXISTS(SELECT 1 FROM contacts WHERE name=?1 AND subject_id=?4 AND status=2)
        AND EXISTS(SELECT 1 FROM access_rules WHERE (api=?5 OR instr(?5,api||'/')=1) AND method IN ('POST','*') AND grantee IN (?1,'**','*?'))
        AND NOT EXISTS(SELECT 1 FROM access_rules WHERE method IN (?3,'*') AND grantee IN (?1,'**','*?')
                       AND (api='/' OR api=?2 OR instr(?2,api||'/')=1) AND api NOT IN ('/std/comm/message','/std/comm/group')) AS legacy";
    let params = params.into_iter().chain([legacy_path.as_str().into()]);
    if matches_legacy_rule(access, LEGACY_GROUP, params).await? {
        Ok((Method::POST, legacy_path))
    } else {
        Ok((method, path))
    }
}

async fn matches_legacy_rule(
    access: &access_control::AccessService,
    sql: &str,
    params: impl IntoIterator<Item = sea_orm::Value>,
) -> Result<bool> {
    use sea_orm::{ConnectionTrait, DatabaseBackend, Statement};
    let statement = Statement::from_sql_and_values(DatabaseBackend::Sqlite, sql, params);
    let row = access
        .database()
        .query_one_raw(statement)
        .await
        .map_err(|error| Error::InvalidConfig(error.to_string()))?;
    Ok(row
        .and_then(|row| row.try_get::<bool>("", "legacy").ok())
        .unwrap_or(false))
}
