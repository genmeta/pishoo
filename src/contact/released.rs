//! Published Contact wire adapter. Canonical application, binding and ACL decisions remain local.
use super::*;

pub(super) fn accepts(request: &Request<Body>) -> bool {
    request.uri().path() == "/std/contact"
        && (request.method() != Method::DELETE || request.uri().query().is_some())
}

pub(super) async fn serve(
    db: Arc<std::sync::Mutex<rusqlite::Connection>>,
    profile: IdentityProfile,
    endpoint: dhttp::Endpoint,
    access: Arc<AccessService>,
    request: Request<Body>,
) -> Result<(u16, Value), Failure> {
    if request.method() != Method::GET
        && request
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|v| v == "cross-site")
    {
        return Err(fail(403, "cross-origin request denied"));
    }
    let (mut parts, body) = request.into_parts();
    let query = parts.uri.path_and_query().unwrap().as_str();
    let incoming = parts.extensions.get::<access_control::Visitor>().cloned();
    let actor = access::owner(&endpoint)?;
    let owner = incoming
        .as_ref()
        .is_some_and(|v| v.name() == actor.name() && v.subject_id() == actor.subject_id());
    let bytes = axum::body::to_bytes(body, 65536)
        .await
        .map_err(|_| fail(400, "invalid contact body"))?;
    let mut content = Body::from(bytes.clone());
    let mut outgoing = None;
    let mut removal = false;
    let mut detail = None;
    let resource = match parts.method {
        Method::GET | Method::PATCH | Method::DELETE => {
            if let Some(id) = parameter(query, "application_id")? {
                if parts.method != Method::GET
                    || parts
                        .uri
                        .query()
                        .is_none_or(|q| form_urlencoded::parse(q.as_bytes()).count() != 1)
                    || !decisions::valid_id(&id)
                {
                    return Err(fail(400, "invalid application_id"));
                }
                format!("/std/contact/requests/{id}")
            } else {
                let other =
                    parameter(query, "name")?.ok_or_else(|| fail(400, "name is required"))?;
                if other.contains("~#") {
                    format!(
                        "/std/contact/{}",
                        directory::group_name(&other)?.replace("~#", "~%23")
                    )
                } else {
                    let other = name(&other)?;
                    detail = Some(other.clone());
                    format!("/std/contact/{}", segment(&other)?)
                }
            }
        }
        Method::POST => {
            let mut doc: Value =
                serde_json::from_slice(&bytes).map_err(|_| fail(400, "invalid JSON"))?;
            let from = name(string(&doc, "from")?)?;
            let to = name(string(&doc, "to")?)?;
            if from == to {
                return Err(fail(400, "cannot contact yourself"));
            }
            let other = if from == endpoint.name() {
                if !owner || parts.extensions.get::<Arc<crate::sandbox::Lib>>().is_some() {
                    return Err(fail(403, "verified owner required"));
                }
                let current = outbound_request(
                    &*db.lock()
                        .map_err(|_| fail(500, "contact database lock poisoned"))?,
                    &to,
                )?;
                if let Some(current) = current.filter(|d| {
                    matches!(d["status"].as_str(), Some("queued" | "pending"))
                        && d["valid_before"].as_i64().is_some_and(|t| t > now())
                }) {
                    return Ok((
                        409,
                        json!({"error":"contact request already pending","application_id":current["application_id"]}),
                    ));
                }
                parts.method = Method::PUT;
                outgoing = Some(to.clone());
                to
            } else {
                if to != endpoint.name() {
                    return Err(fail(400, "contact recipient does not match this identity"));
                }
                from
            };
            let fields = doc.as_object_mut().unwrap();
            fields.remove("from");
            fields.remove("to");
            content = Body::from(doc.to_string());
            format!("/std/contact/{}", segment(&other)?)
        }
        Method::PUT => {
            let doc: Value =
                serde_json::from_slice(&bytes).map_err(|_| fail(400, "invalid JSON"))?;
            let service = parts.extensions.get::<Arc<crate::sandbox::Lib>>();
            if !service.is_some_and(|lib| directory::is_group_provider(&lib.id)) {
                return Err(fail(403, "local_group_required"));
            }
            let group = directory::group_name(string(&doc, "name")?)?;
            let subject = string(&doc, "bound_subject")?;
            if doc["type"] == "remove_group" {
                let id = doc["id"]
                    .as_i64()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| fail(400, "missing contact generation"))?;
                if subject.len() != 64
                    || !subject
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(fail(400, "invalid owner hash"));
                }
                parts.method = Method::DELETE;
                parts.headers.insert(
                    http::header::IF_MATCH,
                    format!("\"{id}-{subject}\"")
                        .parse()
                        .map_err(|_| fail(400, "invalid binding"))?,
                );
                removal = true;
                content = Body::empty();
            } else {
                if doc["kind"] != "group" || doc.as_object().is_none_or(|v| v.len() != 3) {
                    return Err(fail(400, "invalid group contact fields"));
                }
                content = Body::from(json!({"bound_subject":subject}).to_string());
            }
            format!("/std/contact/bindings/{}", group.replace("~#", "~%23"))
        }
        _ => return Err(fail(405, "method not allowed")),
    };
    let read_detail = parts.method == Method::GET;
    parts.uri = resource
        .parse()
        .map_err(|_| fail(400, "invalid contact resource"))?;
    let result = dispatch(
        db.clone(),
        profile,
        endpoint.clone(),
        access.clone(),
        Request::from_parts(parts, content),
    )
    .await;
    if removal && matches!(result, Ok((204, _)) | Err((404 | 412, _))) {
        return Ok((200, json!({"status":"ok"})));
    }
    let (status, mut value) = result?;
    if let Some(other) = outgoing
        && status == 202
    {
        let contact = match contact(&access, &endpoint, &other).await {
            Ok(v) => v,
            Err((404, _)) => Value::Null,
            Err(e) => return Err(e),
        };
        let db = db
            .lock()
            .map_err(|_| fail(500, "contact database lock poisoned"))?;
        if let Some(draft) = outbound_request(&db, &other)? {
            value = project_contact(contact, &draft);
        }
    }
    if read_detail
        && value["status"] == "active"
        && let Some(other) = detail
        && let Some(subject) = value["subject_id"].as_str()
    {
        let rows = crate::routes::grants::visible_capability_rules(
            access.database(),
            &other,
            subject.as_bytes(),
            true,
        )
        .await
        .map_err(|error| fail(500, error.to_string()))?;
        if let Some(grants) = value.get_mut("granted_access").filter(|g| g.is_object()) {
            access::merge_capabilities(grants, rows);
        }
    }
    Ok((status, value))
}
fn segment(name: &str) -> Result<String, Failure> {
    crate::routes::identity_segment(name, &["list", "requests", "bindings"])
        .map_err(|_| fail(400, "invalid contact name"))
}

pub(super) fn delivery(
    from: &str,
    to: &str,
    id: &str,
    body: Option<Value>,
) -> (Method, String, Option<Value>) {
    match body {
        Some(mut body) => {
            body["from"] = from.into();
            body["to"] = to.into();
            body["class"] = "Human".into();
            (Method::POST, "/std/contact".into(), Some(body))
        }
        None => (
            Method::GET,
            format!("/std/contact?application_id={id}"),
            None,
        ),
    }
}
