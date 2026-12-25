//! Authentication and role-based authorisation middleware.
//!
//! One middleware is mounted on `/api/v1`. It resolves the credential (bearer
//! token first, then the session cookie), inserts a [`Principal`] into the
//! request extensions, and then checks the required permission:
//!
//! | role     | read | alert state / suppressions / watchlist writes | everything else |
//! |----------|------|-----------------------------------------------|-----------------|
//! | `viewer` | yes  | no                                            | no              |
//! | `analyst`| yes  | yes                                           | no              |
//! | `admin`  | yes  | yes                                           | yes             |
//!
//! `/audit*`, `/settings*`, `/users*`, `/system/operations*` and
//! `/system/ntp/*` (including `GET /system/ntp/status`) are admin-only for
//! both reads and writes.
//! A `read` scoped API token is capped at `viewer` regardless of its owner.
//!
//! Cookie-authenticated unsafe requests (anything other than GET/HEAD/
//! OPTIONS) must carry `X-CSRF-Token` matching the session; bearer-token
//! requests are exempt because a non-browser client cannot be tricked into
//! sending its own `Authorization` header from another origin.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, OriginalUri, Request, State};
use axum::http::{HeaderMap, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::Utc;

use crate::api::ApiError;
use crate::config::parse_ip_network;

use super::token::Scope;
use super::{
    AuthError, AuthState, AuthVia, CSRF_HEADER, ClientIp, Principal, Role, SESSION_COOKIE,
    csrf_token_for_session, session, token,
};

/// Health, the OpenAPI document and login are reachable without credentials.
const PUBLIC_PATHS: [(&str, Method); 3] = [
    ("/api/v1/health", Method::GET),
    ("/api/v1/openapi.json", Method::GET),
    ("/api/v1/auth/login", Method::POST),
];

/// What an operation needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    /// Any authenticated user, including `viewer`.
    Read,
    /// Alert triage and suppression changes: `analyst` and `admin`.
    AlertWrite,
    /// User, token, settings, rule and asset administration: `admin` only.
    Admin,
}

/// Whether `method path` is reachable without authentication.
#[must_use]
pub fn is_public(method: &Method, path: &str) -> bool {
    PUBLIC_PATHS
        .iter()
        .any(|(public_path, public_method)| *public_method == *method && *public_path == path)
}

/// Classify an operation by method and path.
///
/// Alert triage, suppression and watchlist writes are the only non-GET
/// operations `analyst` may perform; logout is available to every
/// authenticated role.
#[must_use]
pub fn required_permission(method: &Method, path: &str) -> Permission {
    // Audit and settings are admin-only for reads too, matching the OpenAPI
    // descriptions and the `403` responses on the handlers.
    if path == "/api/v1/audit"
        || path.starts_with("/api/v1/audit/")
        || path == "/api/v1/settings"
        || path.starts_with("/api/v1/settings/")
        || path == "/api/v1/users"
        || path.starts_with("/api/v1/users/")
        || path == "/api/v1/system/operations"
        || path.starts_with("/api/v1/system/operations/")
        || path == "/api/v1/system/ntp"
        || path.starts_with("/api/v1/system/ntp/")
    {
        return Permission::Admin;
    }
    // Admins may delete anyone's token; every user may delete their own. The
    // handler enforces ownership for non-admins.
    if *method == Method::DELETE && path.starts_with("/api/v1/auth/tokens/") {
        return Permission::Read;
    }
    if *method == Method::GET || *method == Method::HEAD {
        return Permission::Read;
    }
    if path == "/api/v1/auth/logout" {
        return Permission::Read;
    }
    if path.starts_with("/api/v1/alerts")
        || path.starts_with("/api/v1/suppressions")
        || path.starts_with("/api/v1/watchlist")
    {
        return Permission::AlertWrite;
    }
    Permission::Admin
}

/// The role a request actually acts with, after applying a token scope.
#[must_use]
pub fn effective_role(principal: &Principal) -> Role {
    match principal.token_scope {
        Some(Scope::Read) => Role::Viewer,
        _ => principal.role,
    }
}

fn permits(principal: &Principal, permission: Permission) -> bool {
    match permission {
        Permission::Read => true,
        Permission::AlertWrite => effective_role(principal) >= Role::Analyst,
        Permission::Admin => effective_role(principal) == Role::Admin,
    }
}

/// Middleware entry point.
pub async fn authorize(State(auth): State<AuthState>, mut req: Request, next: Next) -> Response {
    let ip = client_ip(&req, &auth.config.trusted_proxies);
    req.extensions_mut().insert(ClientIp(ip));

    if !auth.config.require_auth {
        // Open mode still resolves a credential when one is supplied, so
        // `sentinel user token create` works against a deliberately open API.
        match authenticate(&auth, req.headers()).await {
            Ok(Some(principal)) => {
                req.extensions_mut().insert(principal);
            }
            Ok(None) | Err(_) => {
                req.extensions_mut().insert(Principal::anonymous());
            }
        }
        return next.run(req).await;
    }

    let method = req.method().clone();
    let path = request_path(&req);
    if is_public(&method, &path) {
        return next.run(req).await;
    }

    let principal = match authenticate(&auth, req.headers()).await {
        Ok(Some(principal)) => principal,
        Ok(None) => {
            return ApiError::unauthorized("authentication required").into_response();
        }
        Err(AuthError::Database(err)) => {
            return ApiError::internal("failed to load the credential", &err).into_response();
        }
        Err(err) => return ApiError::unauthorized(err.to_string()).into_response(),
    };

    let permission = required_permission(&method, &path);
    if !permits(&principal, permission) {
        return ApiError::forbidden(format!(
            "role {} may not perform this operation",
            role_name(&principal)
        ))
        .into_response();
    }

    if principal.via == AuthVia::Session
        && method != Method::GET
        && method != Method::HEAD
        && method != Method::OPTIONS
        && !csrf_valid(req.headers())
    {
        return ApiError::csrf_failed(
            "cookie-authenticated writes must send the X-CSRF-Token header matching the login session",
        )
        .into_response();
    }

    req.extensions_mut().insert(principal);
    next.run(req).await
}

/// Whether a cookie-authenticated unsafe request carries the matching token.
fn csrf_valid(headers: &HeaderMap) -> bool {
    let Some(secret) = cookie_value(headers, SESSION_COOKIE) else {
        return false;
    };
    let Some(supplied) = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return false;
    };
    constant_time_eq(&csrf_token_for_session(&secret), supplied)
}

fn constant_time_eq(expected: &str, supplied: &str) -> bool {
    let expected = expected.as_bytes();
    let supplied = supplied.as_bytes();
    if expected.len() != supplied.len() {
        return false;
    }
    expected
        .iter()
        .zip(supplied)
        .fold(0u8, |diff, (left, right)| diff | (left ^ right))
        == 0
}

fn role_name(principal: &Principal) -> &'static str {
    effective_role(principal).as_str()
}

/// Resolve the request credential. `Ok(None)` means none was supplied.
async fn authenticate(
    auth: &AuthState,
    headers: &HeaderMap,
) -> Result<Option<Principal>, AuthError> {
    if let Some(secret) = bearer_token(headers) {
        return token::load_token(auth.pool(), &secret, Utc::now()).await;
    }
    if let Some(secret) = cookie_value(headers, super::SESSION_COOKIE) {
        return session::load_session(auth.pool(), &secret, Utc::now()).await;
    }
    Ok(None)
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, value) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// Read one cookie from the `Cookie` header.
#[must_use]
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|pair| {
        let (key, value) = pair.trim().split_once('=')?;
        (key == name).then(|| value.to_owned())
    })
}

/// The path as the client sent it.
///
/// The API router is nested at `/api/v1`, and axum strips the prefix from
/// `req.uri()` inside the nested router. `OriginalUri` keeps `/api/v1/...`,
/// which is what the public-path list and the permission table compare.
fn request_path(req: &Request) -> String {
    req.extensions().get::<OriginalUri>().map_or_else(
        || req.uri().path().to_owned(),
        |OriginalUri(uri)| uri.path().to_owned(),
    )
}

/// Canonicalise IPv4-mapped IPv6 addresses so `::ffff:10.0.0.1` matches
/// `10.0.0.0/8`.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn ip_in_network(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (canonical_ip(ip), canonical_ip(network)) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            let mask = if prefix == 0 {
                0
            } else if prefix >= 32 {
                u32::MAX
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            (u32::from(ip) ^ u32::from(net)) & mask == 0
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            let mask = if prefix == 0 {
                0
            } else if prefix >= 128 {
                u128::MAX
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            (u128::from(ip) ^ u128::from(net)) & mask == 0
        }
        _ => false,
    }
}

/// Client address for audit and login throttling.
///
/// The direct peer (`ConnectInfo`) is authoritative. `X-Forwarded-For` is only
/// consulted when that peer is listed in `auth.trusted_proxies`, and then the
/// rightmost hop that is not itself a trusted proxy is the client. Headers are
/// ignored entirely without a known peer, so a test or misconfigured server
/// cannot be spoofed through them.
fn client_ip(req: &Request, trusted_proxies: &[String]) -> String {
    let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() else {
        return "unknown".to_owned();
    };
    let peer = canonical_ip(addr.ip());
    let trusted: Vec<(IpAddr, u8)> = trusted_proxies
        .iter()
        .filter_map(|entry| parse_ip_network(entry))
        .collect();
    let peer_trusted = trusted
        .iter()
        .any(|(network, prefix)| ip_in_network(peer, *network, *prefix));
    if peer_trusted
        && let Some(value) = req
            .headers()
            .get(header::HeaderName::from_static("x-forwarded-for"))
            .and_then(|value| value.to_str().ok())
    {
        let mut leftmost_trusted: Option<IpAddr> = None;
        for hop in value
            .split(',')
            .map(str::trim)
            .filter(|hop| !hop.is_empty())
            .rev()
        {
            let Ok(hop_ip) = hop.parse::<IpAddr>() else {
                continue;
            };
            let hop_ip = canonical_ip(hop_ip);
            if trusted
                .iter()
                .any(|(network, prefix)| ip_in_network(hop_ip, *network, *prefix))
            {
                leftmost_trusted = Some(hop_ip);
            } else {
                return hop_ip.to_string();
            }
        }
        if let Some(ip) = leftmost_trusted {
            return ip.to_string();
        }
    }
    peer.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthVia;

    fn principal(role: Role, scope: Option<Scope>) -> Principal {
        Principal {
            user_id: "u".to_owned(),
            username: "u".to_owned(),
            role,
            via: AuthVia::Session,
            token_scope: scope,
            session_id: None,
            token_id: None,
        }
    }

    #[test]
    fn health_login_and_the_contract_are_public() {
        assert!(is_public(&Method::GET, "/api/v1/health"));
        assert!(is_public(&Method::GET, "/api/v1/openapi.json"));
        assert!(is_public(&Method::POST, "/api/v1/auth/login"));
        assert!(!is_public(&Method::GET, "/api/v1/alerts"));
    }

    #[test]
    fn writes_are_classified_by_area() {
        assert_eq!(
            required_permission(&Method::GET, "/api/v1/alerts"),
            Permission::Read
        );
        assert_eq!(
            required_permission(&Method::POST, "/api/v1/alerts/1/state"),
            Permission::AlertWrite
        );
        assert_eq!(
            required_permission(&Method::POST, "/api/v1/suppressions"),
            Permission::AlertWrite
        );
        // Watchlist reads follow Read; writes are analyst+ like suppressions.
        assert_eq!(
            required_permission(&Method::GET, "/api/v1/watchlist/targets"),
            Permission::Read
        );
        assert_eq!(
            required_permission(&Method::GET, "/api/v1/watchlist/groups"),
            Permission::Read
        );
        assert_eq!(
            required_permission(&Method::GET, "/api/v1/watchlist/export"),
            Permission::Read
        );
        for (method, path) in [
            (Method::POST, "/api/v1/watchlist/targets"),
            (Method::PUT, "/api/v1/watchlist/targets/t-1"),
            (Method::DELETE, "/api/v1/watchlist/targets/t-1"),
            (Method::POST, "/api/v1/watchlist/groups"),
            (Method::PUT, "/api/v1/watchlist/groups/g-1"),
            (Method::DELETE, "/api/v1/watchlist/groups/g-1"),
            (Method::POST, "/api/v1/watchlist/import"),
        ] {
            assert_eq!(
                required_permission(&method, path),
                Permission::AlertWrite,
                "{method} {path} must not fall through to Admin"
            );
        }
        assert_eq!(
            required_permission(&Method::POST, "/api/v1/auth/tokens"),
            Permission::Admin
        );
        assert_eq!(
            required_permission(&Method::POST, "/api/v1/auth/logout"),
            Permission::Read
        );
        assert_eq!(
            required_permission(&Method::GET, "/api/v1/audit"),
            Permission::Admin
        );
        assert_eq!(
            required_permission(&Method::GET, "/api/v1/audit/x"),
            Permission::Admin
        );
        assert_eq!(
            required_permission(&Method::GET, "/api/v1/settings"),
            Permission::Admin
        );
        assert_eq!(
            required_permission(&Method::POST, "/api/v1/settings/syslog/test"),
            Permission::Admin
        );
        for (method, path) in [
            (Method::GET, "/api/v1/users"),
            (Method::POST, "/api/v1/users"),
            (Method::PATCH, "/api/v1/users/u-1"),
            (Method::POST, "/api/v1/users/u-1/reset-password"),
            (Method::GET, "/api/v1/system/operations"),
            (Method::GET, "/api/v1/system/operations/op-1"),
            (Method::POST, "/api/v1/system/restart"),
            (Method::POST, "/api/v1/system/suricata/reload"),
            (Method::GET, "/api/v1/system/ntp/status"),
            (Method::POST, "/api/v1/system/ntp/apply"),
            (Method::POST, "/api/v1/system/ntp/resync"),
        ] {
            assert_eq!(
                required_permission(&method, path),
                Permission::Admin,
                "{method} {path}"
            );
        }
        assert_eq!(
            required_permission(&Method::DELETE, "/api/v1/auth/tokens/abc"),
            Permission::Read
        );
        // A viewer deleting a token still only reaches the handler, which
        // checks ownership; creating tokens remains admin-only.
        assert_eq!(
            required_permission(&Method::POST, "/api/v1/auth/tokens"),
            Permission::Admin
        );
    }

    #[test]
    fn the_role_matrix_is_the_one_documented() {
        let viewer = principal(Role::Viewer, None);
        let analyst = principal(Role::Analyst, None);
        let admin = principal(Role::Admin, None);

        assert!(permits(&viewer, Permission::Read));
        assert!(!permits(&viewer, Permission::AlertWrite));
        assert!(!permits(&viewer, Permission::Admin));

        assert!(permits(&analyst, Permission::AlertWrite));
        assert!(!permits(&analyst, Permission::Admin));

        assert!(permits(&admin, Permission::Admin));
    }

    #[test]
    fn a_read_token_caps_an_admin_at_viewer() {
        let capped = principal(Role::Admin, Some(Scope::Read));
        assert_eq!(effective_role(&capped), Role::Viewer);
        assert!(!permits(&capped, Permission::AlertWrite));

        let writable = principal(Role::Analyst, Some(Scope::Write));
        assert!(permits(&writable, Permission::AlertWrite));
        assert!(!permits(&writable, Permission::Admin));

        let watchlist_write = required_permission(&Method::POST, "/api/v1/watchlist/import");
        assert_eq!(watchlist_write, Permission::AlertWrite);
        assert!(permits(&principal(Role::Analyst, None), watchlist_write));
        assert!(!permits(&capped, watchlist_write));
    }

    #[test]
    fn cookies_are_found_among_others() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "theme=dark; sentinel_session=abc123; other=1"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            cookie_value(&headers, "sentinel_session").as_deref(),
            Some("abc123")
        );
        assert!(cookie_value(&headers, "missing").is_none());
    }

    #[test]
    fn xff_is_only_trusted_from_configured_proxies() {
        use axum::body::Body;

        let request = || {
            let mut request = Request::builder()
                .uri("/api/v1/settings")
                .header("x-forwarded-for", "203.0.113.9, 10.0.0.1")
                .body(Body::empty())
                .unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 5], 4000))));
            request
        };

        // Default: XFF is ignored, the peer is the client.
        assert_eq!(client_ip(&request(), &[]), "10.0.0.5");
        // Peer is not a trusted proxy: still ignored.
        assert_eq!(
            client_ip(&request(), &["192.168.0.0/16".to_owned()]),
            "10.0.0.5"
        );
        // Peer is trusted: take the rightmost non-trusted hop.
        assert_eq!(
            client_ip(&request(), &["10.0.0.0/8".to_owned()]),
            "203.0.113.9"
        );
        // Rightmost hop is itself untrusted and untrusted proxies are skipped.
        let mut spoof = Request::builder()
            .uri("/api/v1/settings")
            .header("x-forwarded-for", "203.0.113.9, 198.51.100.7, 10.0.0.2")
            .body(Body::empty())
            .unwrap();
        spoof
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 5], 4000))));
        assert_eq!(
            client_ip(&spoof, &["10.0.0.0/8".to_owned()]),
            "198.51.100.7"
        );
        // Without ConnectInfo headers cannot spoof the client.
        let bare = Request::builder()
            .uri("/api/v1/settings")
            .header("x-forwarded-for", "203.0.113.9")
            .body(Body::empty())
            .unwrap();
        assert_eq!(client_ip(&bare, &["0.0.0.0/0".to_owned()]), "unknown");
    }

    #[test]
    fn csrf_tokens_are_compared_in_constant_time_shape() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
    }

    #[test]
    fn the_bearer_scheme_is_case_insensitive() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            "bEaReR snl_deadbeef".parse().unwrap(),
        );
        assert_eq!(bearer_token(&headers).as_deref(), Some("snl_deadbeef"));

        headers.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert!(bearer_token(&headers).is_none());
    }
}
