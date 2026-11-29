pub mod agent;
pub mod auth0;
pub mod database;
pub mod jwt;
pub mod pool_asns;
pub mod pool_prefixes;
pub mod securebit;

use axum::{
    Router,
    extract::{Extension, Request, State},
    http::StatusCode,
    middleware::Next,
    response::Json,
    response::Response,
    routing::{get, post},
};
use hex;
use ipnet::Ipv6Net;
use metrics::counter;
use sha2::{Digest, Sha256};
use std::str::FromStr;
use tower_http::trace::TraceLayer;
use tracing::{debug, error, warn};

use agent::AgentStore;
use database::Database;
use pool_asns::AsnPool;
use pool_prefixes::PrefixPool;
use securebit::SecurebitClient;

#[derive(Clone)]
pub struct AppState {
    pub agent_store: AgentStore,
    pub agent_key: String,
    pub database: Database,
    pub asn_pool: AsnPool,
    pub prefix_pool: PrefixPool,
    pub auth0_jwks_uri: Option<String>,
    pub auth0_issuer: Option<String>,
    pub auth0_management_api: Option<String>,
    pub auth0_m2m_app_id: Option<String>,
    pub auth0_m2m_app_secret: Option<String>,
    pub bypass_jwt_validation: bool,
    pub securebit: Option<SecurebitClient>,
}

// Client-facing API (requires JWT authentication)
pub fn create_client_app(state: AppState) -> Router {
    let protected_routes = Router::new()
        .route("/user/info", get(get_user_info))
        .route("/user/asn", post(request_asn))
        .route("/user/prefix", post(request_prefix))
        .route(
            "/user/prefix/{prefix}",
            axum::routing::delete(revoke_prefix),
        )
        .route(
            "/user/prefix/{prefix}/rpki",
            axum::routing::put(set_prefix_rpki),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            jwt::jwt_middleware,
        ));

    Router::new()
        .merge(protected_routes)
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}

// Service-facing API (for downstream services to query mappings)
// Requires agent authentication
pub fn create_service_app(state: AppState) -> Router {
    Router::new()
        .route("/mappings", get(get_all_mappings))
        .route("/mappings/{user_hash}", get(get_user_mapping))
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            state,
            validate_agent_key,
        ))
        .layer(TraceLayer::new_for_http())
}

// API key validation middleware
async fn validate_agent_key(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let auth_header = request
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));

    match auth_header {
        Some(key) if key == state.agent_key => Ok(next.run(request).await),
        _ => {
            warn!("Unauthorized access attempt to service API");
            Err(StatusCode::UNAUTHORIZED)
        }
    }
}

// Combined app with both client and service endpoints
pub fn create_app(state: AppState) -> Router {
    let client_router = create_client_app(state.clone());
    let service_router = create_service_app(state);

    Router::new()
        .nest("/api", client_router)
        .nest("/service", service_router)
}

/// Compute a consistent hash for a user identifier
pub fn hash_user_identifier(user_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(user_id.as_bytes());
    hex::encode(hasher.finalize())
}

// Request/Response types (ASN request no longer needs a body)

#[derive(serde::Deserialize)]
struct RequestPrefixRequest {
    duration_hours: i32,
}

#[derive(serde::Serialize)]
struct UserInfoResponse {
    user_hash: String,
    asn: Option<i32>,
    max_leases: Option<i32>,
    active_leases: Vec<PrefixLeaseResponse>,
}

#[derive(serde::Serialize)]
struct PrefixLeaseResponse {
    prefix: String,
    start_time: String,
    end_time: String,
    rpki_enabled: bool,
}

#[derive(serde::Serialize)]
struct RequestAsnResponse {
    asn: i32,
    message: String,
}

#[derive(serde::Serialize)]
struct RequestPrefixResponse {
    prefix: String,
    start_time: String,
    end_time: String,
    rpki_enabled: bool,
    message: String,
}

#[derive(serde::Deserialize)]
struct SetRpkiRequest {
    enabled: bool,
}

#[derive(serde::Serialize)]
struct SetRpkiResponse {
    prefix: String,
    rpki_enabled: bool,
    message: String,
}

#[derive(serde::Serialize)]
struct UserMappingResponse {
    user_hash: String,
    user_id: String,
    email: Option<String>,
    asn: i32,
    prefixes: Vec<String>,
}

#[derive(serde::Serialize)]
struct AllMappingsResponse {
    mappings: Vec<UserMappingResponse>,
}

// Handler implementations

/// Get user information (ASN and active leases)
async fn get_user_info(
    Extension(auth_info): Extension<jwt::AuthInfo>,
    State(state): State<AppState>,
) -> Result<Json<UserInfoResponse>, (StatusCode, Json<serde_json::Value>)> {
    let user_hash = hash_user_identifier(&auth_info.sub);

    match state.database.get_user_info(&user_hash).await {
        Ok(Some((asn_mapping, leases))) => {
            // Fetch current ROA state from Securebit only when the user has active leases
            let roa_prefixes: Vec<String> = if !leases.is_empty() {
                if let Some(ref securebit) = state.securebit {
                    match securebit.list_roas().await {
                        Ok(roas) => roas.into_iter().map(|r| r.prefix).collect(),
                        Err(err) => {
                            warn!("Failed to fetch ROA list from Securebit: {}", err);
                            Vec::new()
                        }
                    }
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            let active_leases = leases
                .into_iter()
                .map(|lease| {
                    let rpki_enabled = roa_prefixes.iter().any(|p| p == &lease.prefix);
                    PrefixLeaseResponse {
                        prefix: lease.prefix,
                        start_time: lease.start_time.to_rfc3339(),
                        end_time: lease.end_time.to_rfc3339(),
                        rpki_enabled,
                    }
                })
                .collect();

            Ok(Json(UserInfoResponse {
                user_hash,
                asn: asn_mapping.as_ref().map(|m| m.asn),
                max_leases: asn_mapping.map(|m| m.max_leases),
                active_leases,
            }))
        }
        Ok(None) => Ok(Json(UserInfoResponse {
            user_hash,
            asn: None,
            max_leases: None,
            active_leases: Vec::new(),
        })),
        Err(err) => {
            error!("Failed to get user info: {}", err);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to retrieve user information"
                })),
            ))
        }
    }
}

/// Request an ASN for the user (auto-assigned from pool)
async fn request_asn(
    Extension(auth_info): Extension<jwt::AuthInfo>,
    State(state): State<AppState>,
) -> Result<Json<RequestAsnResponse>, (StatusCode, Json<serde_json::Value>)> {
    let user_hash = hash_user_identifier(&auth_info.sub);

    // Check if user already has an ASN
    match state.database.get_user_asn(&user_hash).await {
        Ok(Some(existing)) => {
            debug!("User {} already has ASN {}", user_hash, existing.asn);
            return Ok(Json(RequestAsnResponse {
                asn: existing.asn,
                message: "ASN already assigned".to_string(),
            }));
        }
        Ok(None) => {}
        Err(err) => {
            error!("Failed to check existing ASN: {}", err);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to check ASN assignment"
                })),
            ));
        }
    }

    // Find an available ASN from the pool (checks database for assigned ASNs)
    let available_asn = match state.asn_pool.find_available_asn(&state.database).await {
        Ok(Some(asn)) => asn,
        Ok(None) => {
            warn!("No available ASNs in the pool");
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": 503,
                    "message": "No available ASNs at this time"
                })),
            ));
        }
        Err(err) => {
            error!("Failed to find available ASN: {}", err);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to check ASN availability"
                })),
            ));
        }
    };

    // Assign the ASN with user_id (max_leases will use database default)
    match state
        .database
        .get_or_create_user_asn(&user_hash, Some(&auth_info.sub), available_asn)
        .await
    {
        Ok(mapping) => {
            counter!("peerlab_gateway_asn_assignments_total").increment(1);
            debug!("Assigned ASN {} to user {}", mapping.asn, user_hash);
            Ok(Json(RequestAsnResponse {
                asn: mapping.asn,
                message: "ASN assigned successfully".to_string(),
            }))
        }
        Err(err) => {
            error!("Failed to assign ASN: {}", err);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to assign ASN"
                })),
            ))
        }
    }
}

/// Revoke a prefix lease for the user
async fn revoke_prefix(
    Extension(auth_info): Extension<jwt::AuthInfo>,
    State(state): State<AppState>,
    axum::extract::Path(prefix): axum::extract::Path<String>,
) -> Result<StatusCode, (StatusCode, Json<serde_json::Value>)> {
    let user_hash = hash_user_identifier(&auth_info.sub);

    // Parse the prefix
    let prefix_net = match Ipv6Net::from_str(&prefix) {
        Ok(p) => p,
        Err(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": 400,
                    "message": "Invalid prefix format"
                })),
            ));
        }
    };

    // Ensure RPKI ROA is enabled before revoking (for RPKI stability)
    if let Some(ref securebit) = state.securebit {
        if let Err(err) = securebit.ensure_roa(&prefix).await {
            warn!(
                "Failed to ensure RPKI ROA for {} before revocation: {}",
                prefix, err
            );
        }
    }

    // Delete the prefix lease
    match state
        .database
        .delete_prefix_lease(&user_hash, &prefix_net)
        .await
    {
        Ok(true) => {
            counter!("peerlab_gateway_prefix_leases_revoked_total").increment(1);
            debug!("Revoked prefix lease {} for user {}", prefix, user_hash);
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": 404,
                "message": "Prefix lease not found or already expired"
            })),
        )),
        Err(err) => {
            error!("Failed to revoke prefix lease: {}", err);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to revoke prefix lease"
                })),
            ))
        }
    }
}

/// Request a prefix lease for the user
async fn request_prefix(
    Extension(auth_info): Extension<jwt::AuthInfo>,
    State(state): State<AppState>,
    Json(request): Json<RequestPrefixRequest>,
) -> Result<Json<RequestPrefixResponse>, (StatusCode, Json<serde_json::Value>)> {
    let user_hash = hash_user_identifier(&auth_info.sub);

    // Validate duration (e.g., max 24 hours)
    if request.duration_hours < 1 || request.duration_hours > 24 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": 400,
                "message": "Duration must be between 1 and 24 hours"
            })),
        ));
    }

    // Get user's ASN mapping to check max_leases
    let user_mapping = match state.database.get_user_asn(&user_hash).await {
        Ok(Some(mapping)) => mapping,
        Ok(None) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": 400,
                    "message": "You need an ASN before requesting a prefix"
                })),
            ));
        }
        Err(err) => {
            error!("Failed to get user ASN mapping: {}", err);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to check user permissions"
                })),
            ));
        }
    };

    // Check if user has reached their lease limit
    let current_lease_count = match state.database.count_active_user_leases(&user_hash).await {
        Ok(count) => count,
        Err(err) => {
            error!("Failed to count user leases: {}", err);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to check lease limit"
                })),
            ));
        }
    };

    if current_lease_count >= user_mapping.max_leases as i64 {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": 403,
                "message": "Maximum lease limit reached."
            })),
        ));
    }

    // Get all currently leased prefixes
    let active_leases = match state.database.get_all_active_leases().await {
        Ok(leases) => leases,
        Err(err) => {
            error!("Failed to get active leases: {}", err);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to check available prefixes"
                })),
            ));
        }
    };

    let leased_prefixes: Vec<Ipv6Net> = active_leases
        .iter()
        .filter_map(|lease| Ipv6Net::from_str(&lease.prefix).ok())
        .collect();

    // Find an available prefix
    let available_prefix = match state.prefix_pool.find_available_prefix(&leased_prefixes) {
        Some(prefix) => prefix,
        None => {
            warn!("No available prefixes in the pool");
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": 503,
                    "message": "No available prefixes at this time"
                })),
            ));
        }
    };

    // Create the lease
    match state
        .database
        .create_prefix_lease(&user_hash, &available_prefix, request.duration_hours)
        .await
    {
        Ok(lease) => {
            counter!("peerlab_gateway_prefix_leases_created_total").increment(1);
            debug!(
                "Created prefix lease {} for user {} until {}",
                lease.prefix, user_hash, lease.end_time
            );

            // Add RPKI ROA for the leased prefix
            let rpki_enabled = if let Some(ref securebit) = state.securebit {
                match securebit.add_roa(&lease.prefix).await {
                    Ok(_) => true,
                    Err(err) => {
                        warn!("Failed to add RPKI ROA for {}: {}", lease.prefix, err);
                        false
                    }
                }
            } else {
                false
            };

            Ok(Json(RequestPrefixResponse {
                prefix: lease.prefix,
                start_time: lease.start_time.to_rfc3339(),
                end_time: lease.end_time.to_rfc3339(),
                rpki_enabled,
                message: "Prefix leased successfully".to_string(),
            }))
        }
        Err(err) => {
            error!("Failed to create prefix lease: {}", err);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to create prefix lease"
                })),
            ))
        }
    }
}

/// Enable or disable RPKI ROA for a leased prefix
async fn set_prefix_rpki(
    Extension(auth_info): Extension<jwt::AuthInfo>,
    State(state): State<AppState>,
    axum::extract::Path(prefix): axum::extract::Path<String>,
    Json(request): Json<SetRpkiRequest>,
) -> Result<Json<SetRpkiResponse>, (StatusCode, Json<serde_json::Value>)> {
    let user_hash = hash_user_identifier(&auth_info.sub);

    let prefix_net = match Ipv6Net::from_str(&prefix) {
        Ok(p) => p,
        Err(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": 400,
                    "message": "Invalid prefix format"
                })),
            ));
        }
    };

    // Verify the user has an active lease for this prefix
    match state
        .database
        .get_active_prefix_lease(&user_hash, &prefix_net)
        .await
    {
        Ok(Some(_)) => {}
        Ok(None) => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "error": 404,
                    "message": "Active prefix lease not found"
                })),
            ));
        }
        Err(err) => {
            error!("Failed to get prefix lease: {}", err);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to check prefix lease"
                })),
            ));
        }
    }

    let securebit = match state.securebit {
        Some(ref s) => s,
        None => {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": 503,
                    "message": "RPKI management is not configured"
                })),
            ));
        }
    };

    // Check current state from Securebit (source of truth)
    let currently_enabled = match securebit.has_roa(&prefix).await {
        Ok(v) => v,
        Err(err) => {
            error!("Failed to check RPKI ROA state for {}: {}", prefix, err);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to check RPKI ROA state"
                })),
            ));
        }
    };

    if currently_enabled == request.enabled {
        return Ok(Json(SetRpkiResponse {
            prefix,
            rpki_enabled: currently_enabled,
            message: format!(
                "RPKI ROA already {}",
                if request.enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            ),
        }));
    }

    // Apply the change via Securebit
    let result = if request.enabled {
        securebit.add_roa(&prefix).await
    } else {
        securebit.remove_roa(&prefix).await
    };

    match result {
        Ok(_) => {
            debug!(
                "RPKI ROA {} for prefix {} by user {}",
                if request.enabled {
                    "enabled"
                } else {
                    "disabled"
                },
                prefix,
                user_hash
            );
            Ok(Json(SetRpkiResponse {
                prefix,
                rpki_enabled: request.enabled,
                message: format!(
                    "RPKI ROA {}",
                    if request.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    }
                ),
            }))
        }
        Err(err) => {
            error!(
                "Failed to {} RPKI ROA for {}: {}",
                if request.enabled { "add" } else { "remove" },
                prefix,
                err
            );
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to update RPKI ROA"
                })),
            ))
        }
    }
}

/// Get all user mappings (for downstream services)
async fn get_all_mappings(
    State(state): State<AppState>,
) -> Result<Json<AllMappingsResponse>, (StatusCode, Json<serde_json::Value>)> {
    match state.database.get_all_user_mappings().await {
        Ok(mappings) => {
            let mut response_mappings = Vec::new();

            for (asn_mapping, leases) in mappings {
                // Fetch email from Auth0 if we have the necessary configuration
                let email = if let (Some(user_id), Some(api_url), Some(app_id), Some(app_secret)) = (
                    &asn_mapping.user_id,
                    &state.auth0_management_api,
                    &state.auth0_m2m_app_id,
                    &state.auth0_m2m_app_secret,
                ) {
                    match auth0::get_user_email(user_id, api_url, app_id, app_secret).await {
                        Ok(email) => email,
                        Err(e) => {
                            warn!("Failed to fetch email for user {}: {}", user_id, e);
                            None
                        }
                    }
                } else {
                    None
                };

                response_mappings.push(UserMappingResponse {
                    user_hash: asn_mapping.user_hash.clone(),
                    user_id: asn_mapping.user_id.clone().unwrap_or_default(),
                    email,
                    asn: asn_mapping.asn,
                    prefixes: leases.into_iter().map(|l| l.prefix).collect(),
                });
            }

            Ok(Json(AllMappingsResponse {
                mappings: response_mappings,
            }))
        }
        Err(err) => {
            error!("Failed to get all mappings: {}", err);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to retrieve mappings"
                })),
            ))
        }
    }
}

/// Get mapping for a specific user (for downstream services)
async fn get_user_mapping(
    State(state): State<AppState>,
    axum::extract::Path(user_hash): axum::extract::Path<String>,
) -> Result<Json<UserMappingResponse>, (StatusCode, Json<serde_json::Value>)> {
    match state.database.get_user_info(&user_hash).await {
        Ok(Some((Some(asn_mapping), leases))) => {
            // Fetch email from Auth0 if we have the necessary configuration
            let email = if let (Some(user_id), Some(api_url), Some(app_id), Some(app_secret)) = (
                &asn_mapping.user_id,
                &state.auth0_management_api,
                &state.auth0_m2m_app_id,
                &state.auth0_m2m_app_secret,
            ) {
                match auth0::get_user_email(user_id, api_url, app_id, app_secret).await {
                    Ok(email) => email,
                    Err(e) => {
                        warn!("Failed to fetch email for user {}: {}", user_id, e);
                        None
                    }
                }
            } else {
                None
            };

            Ok(Json(UserMappingResponse {
                user_hash: asn_mapping.user_hash.clone(),
                user_id: asn_mapping.user_id.clone().unwrap_or_default(),
                email,
                asn: asn_mapping.asn,
                prefixes: leases.into_iter().map(|l| l.prefix).collect(),
            }))
        }
        Ok(Some((None, _))) => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": 404,
                "message": "User has no ASN assigned"
            })),
        )),
        Ok(None) => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": 404,
                "message": "User not found"
            })),
        )),
        Err(err) => {
            error!("Failed to get user mapping: {}", err);
            Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": 500,
                    "message": "Failed to retrieve user mapping"
                })),
            ))
        }
    }
}
