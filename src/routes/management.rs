use std::sync::Arc;

use access_control::{
    AccessService, Action, Effect, Grantee, Method, ReviewId, ReviewKind, Visitor,
};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    response::{IntoResponse, Response},
};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

type Access = State<Arc<AccessService>>;
type Service = Option<Extension<Arc<crate::sandbox::Lib>>>;

struct Failure(StatusCode, String);

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        crate::error::status_failure(self.0, self.1)
    }
}

impl From<access_control::Error> for Failure {
    fn from(error: access_control::Error) -> Self {
        use access_control::Error::*;
        let status = match &error {
            InvalidInput(_) | Policy(_) => StatusCode::BAD_REQUEST,
            NotFound(_) => StatusCode::NOT_FOUND,
            Conflict(_) => StatusCode::CONFLICT,
            Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self(status, crate::error::public_message(status, error))
    }
}

type Result<T> = std::result::Result<T, Failure>;

pub(super) fn router(apis: &mut crate::routes::api::Catalog, access: Arc<AccessService>) -> Router {
    super::api::native_routes! { apis;
        "/std/acl/rule/list" => get(rules, Acl, "List access rules");
        "/std/acl/rule/{grantee}" => get(grantee_rules, Acl, "Read rules for a grantee");
        "/std/acl/rule/{grantee}/{method}" => put(set_root_rule, Owner, "Set a root rule"),
            delete(delete_root_rule, Owner, "Remove a root rule");
        "/std/acl/rule/{grantee}/{method}/{*resource}" => put(set_rule, Owner, "Set an access rule"),
            delete(delete_rule, Owner, "Remove an access rule");
        "/std/acl/review/list" => get(reviews, Acl, "List access reviews");
        "/std/acl/review/{id}" => get(review, Acl, "Read a review"),
            patch(decide, Acl, "Decide an access review"),
            delete(delete_review, Acl, "Remove an access review");
    }
        .with_state(access)
        .layer(axum::middleware::from_fn(crate::routes::no_store))
}

fn render_rules(records: Vec<access_control::RuleRecord>) -> Json<Value> {
    let items = records.into_iter().map(|rule| json!({
        "grantee":rule.grantee,"method":match &rule.method { Method::Unspecified => "*", Method::Specified(method) => method.as_str() },"path":rule.api,"effect":rule.effect,
        "created_at":rule.created_at,"updated_at":rule.updated_at,
    })).collect::<Vec<_>>();
    Json(json!({"items":items}))
}

async fn rules(State(access): Access) -> Result<Json<Value>> {
    Ok(render_rules(access.list_rules().await?))
}

async fn grantee_rules(State(access): Access, Path(grantee): Path<String>) -> Result<Json<Value>> {
    Ok(render_rules(access.list_rules_for_grantee(&grantee).await?))
}

#[derive(Deserialize)]
struct Rule {
    effect: String,
}

async fn set_root_rule(
    State(access): Access,
    Path((grantee, method)): Path<(String, String)>,
    service: Service,
    Json(rule): Json<Rule>,
) -> Result<StatusCode> {
    write_rule(&access, &grantee, &method, "/", service, Some(rule)).await
}

async fn delete_root_rule(
    State(access): Access,
    Path((grantee, method)): Path<(String, String)>,
) -> Result<StatusCode> {
    write_rule(&access, &grantee, &method, "/", None, None).await
}

async fn set_rule(
    State(access): Access,
    Path((grantee, method, _)): Path<(String, String, String)>,
    uri: http::Uri,
    service: Service,
    Json(rule): Json<Rule>,
) -> Result<StatusCode> {
    write_rule(
        &access,
        &grantee,
        &method,
        resource(&uri)?,
        service,
        Some(rule),
    )
    .await
}

async fn delete_rule(
    State(access): Access,
    Path((grantee, method, _)): Path<(String, String, String)>,
    uri: http::Uri,
) -> Result<StatusCode> {
    let path = resource(&uri)?.replace("%7B", "{").replace("%7D", "}");
    write_rule(&access, &grantee, &method, &path, None, None).await
}

fn resource(uri: &http::Uri) -> Result<&str> {
    uri.path()
        .match_indices('/')
        .nth(5)
        .map(|(index, _)| &uri.path()[index..])
        .ok_or_else(|| Failure(StatusCode::BAD_REQUEST, "missing rule resource".into()))
}

async fn write_rule(
    access: &AccessService,
    grantee: &str,
    method: &str,
    resource: &str,
    service: Service,
    rule: Option<Rule>,
) -> Result<StatusCode> {
    let grantee = grantee
        .parse::<Grantee>()
        .map_err(access_control::Error::from)?;
    let method = method
        .parse::<Method>()
        .map_err(access_control::Error::from)?;
    if let Some(rule) = rule {
        if resource.contains("%7B") || resource.contains("%7D") || resource.contains(['{', '}']) {
            return Err(Failure(
                StatusCode::BAD_REQUEST,
                "use a concrete resource for a direct rule".into(),
            ));
        }
        let effect = rule
            .effect
            .parse::<Effect>()
            .map_err(access_control::Error::from)?;
        if service.is_some() && effect != Effect::Allow {
            return Err(Failure(
                StatusCode::FORBIDDEN,
                "service rules must allow".into(),
            ));
        }
        access.set_rule(method, resource, effect, grantee).await?;
    } else {
        access.remove_rule(method, resource, grantee).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

fn permission_hash(set: &access_control::PermissionSet) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(set).expect("serializable permission set"))
    )
}

async fn reviews(State(access): Access) -> Result<Json<Value>> {
    let pending = access.list_pending_reviews().await?;
    let expired = access.list_expired_reviews().await?;
    let render = |items: Vec<access_control::ReviewItem>| {
        items
            .into_iter()
            .map(|item| {
                let kind = match item.kind {
                    ReviewKind::Persistent => "persistent",
                    ReviewKind::Live => "live",
                };
                let mut row = json!({
                    "id":item.id,"kind":kind,"visitor":item.visitor,"method":item.method,
                    "api":item.api,"reason":item.reason,"requested_at":item.requested_at,
                    "expired_after":item.expired_after,
                });
                if let Some(set) = item.permission {
                    row["permission_hash"] = permission_hash(&set).into();
                    row["permission"] = json!(set);
                    row["request_count"] = item.request_count.into();
                }
                row
            })
            .collect::<Vec<_>>()
    };
    Ok(Json(
        json!({"pending":render(pending),"expired":render(expired)}),
    ))
}

async fn review(
    State(access): Access,
    Extension(visitor): Extension<Visitor>,
    Path(id): Path<i64>,
) -> Result<Json<Value>> {
    use access_control::ReviewStatus::*;
    let info = access.review_status(id, &visitor).await?;
    let status = match info.status {
        Pending => "pending",
        Allowed => "allowed",
        Denied => "denied",
        Expired => "expired",
        Consumed => "consumed",
    };
    Ok(Json(
        json!({"status":status,"remember":info.remember,"valid_before":info.valid_before}),
    ))
}

#[derive(Deserialize)]
struct Decision {
    action: String,
    #[serde(default)]
    remember: bool,
    #[serde(default)]
    live: bool,
    permission_hash: Option<String>,
}

async fn decide(
    State(access): Access,
    routes: Option<Extension<Arc<std::sync::RwLock<crate::sandbox::Sandbox>>>>,
    host: Option<Extension<super::HostRoutes>>,
    Path(id): Path<i64>,
    Json(decision): Json<Decision>,
) -> Result<StatusCode> {
    let action = match decision.action.as_str() {
        "allow" => Action::Allow,
        "deny" => Action::Deny,
        _ => {
            return Err(Failure(
                StatusCode::BAD_REQUEST,
                "invalid review action".into(),
            ));
        }
    };
    let source = if decision.live {
        ReviewId::Live(id)
    } else {
        ReviewId::Persistent(id)
    };
    let routes = routes.map(|Extension(routes)| routes.read().unwrap().clone());
    let proxies = host
        .as_ref()
        .map(|Extension(h)| h.proxies.read().unwrap().clone())
        .unwrap_or_default();
    let native = host.as_ref().map(|Extension(h)| h.native.as_ref());
    access
        .decide_with(source, action, decision.remember, |db, target| {
            // A client that only saw a single endpoint must never silently
            // approve the entire set. Membership comes from the host snapshot.
            let confirmed = match (target.permission(), decision.permission_hash.as_deref()) {
                (Some(set), Some(hash)) => permission_hash(set) == hash,
                (Some(_), None) => !decision.remember,
                (None, None) => true,
                (None, Some(_)) => false,
            };
            Ok(confirmed
                && routes
                    .as_ref()
                    .is_some_and(|s| super::review::exists(s, native, &proxies, target))
                && super::review::active_friend(db, target)?)
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_review(State(access): Access, Path(id): Path<i64>) -> Result<StatusCode> {
    access.delete_expired_review(id).await?;
    Ok(StatusCode::NO_CONTENT)
}
