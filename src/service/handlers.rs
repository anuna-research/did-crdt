//! axum route handlers for the DID resolution HTTP API.
//!
//! Each handler maps directly to one endpoint in the DID Resolution spec and
//! the did-crdt service API (see SPEC-032 §7 REQ-012 / CON-003).
//!
//! | Method | Path              | Handler          |
//! |--------|-------------------|------------------|
//! | POST   | /dids             | [`create_did`]   |
//! | GET    | /:did             | [`resolve_did`]  |
//! | POST   | /dids/:did/deltas | [`submit_delta`] |
//! | GET    | /metrics          | [`get_metrics`]  |
//! | GET    | /health           | [`get_health`]   |

use std::time::Instant;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use serde::{Deserialize, Serialize};

use crate::core::{
    delta::{SignedDelta, MAX_DELTA_SIZE},
    did::Did,
    document::Document,
    resolve::ResolutionResult,
    validate, Error,
};

use super::server::AppState;

// ── Request / response bodies ─────────────────────────────────────────────────

/// Body for `POST /dids`.
#[derive(Debug, Deserialize)]
pub struct CreateDidBody {
    /// Public key in Multibase encoding (e.g. `z<base58btc-bytes>`).
    #[serde(rename = "publicKeyMultibase")]
    pub public_key_multibase: String,
}

/// Response body for `POST /dids` (201 Created).
#[derive(Debug, Serialize)]
pub struct CreateDidResponse {
    pub did: String,
    pub document: ResolutionResult,
}

// ── Error helper ──────────────────────────────────────────────────────────────

pub(super) fn core_error_response(err: Error) -> Response {
    match err {
        Error::InvalidDid(_) | Error::Serialisation(_) => {
            (StatusCode::BAD_REQUEST, err.to_string()).into_response()
        }
        Error::InvalidSignature | Error::Unauthorised(_) => {
            (StatusCode::FORBIDDEN, err.to_string()).into_response()
        }
        Error::DeltaRejected(_) => (StatusCode::CONFLICT, err.to_string()).into_response(),
        // Causal predecessors not yet available: the delta is not invalid, only
        // undecidable. 409 signals the client to deliver the missing ancestors
        // (listed in the body) and re-submit (SPEC-036 REQ-363, Reject policy).
        Error::DeltaPending { .. } => (StatusCode::CONFLICT, err.to_string()).into_response(),
        Error::DeltaTooLarge { .. } => {
            (StatusCode::PAYLOAD_TOO_LARGE, err.to_string()).into_response()
        }
    }
}

// ── POST /dids ────────────────────────────────────────────────────────────────

/// Create a new DID document from a public key.
///
/// Accepts `{ "publicKeyMultibase": "z..." }` and returns 201 with the new
/// DID string and its resolved W3C DID document.
pub async fn create_did(
    State(state): State<AppState>,
    Json(body): Json<CreateDidBody>,
) -> Response {
    let (doc, _creation_delta) = match Document::new(&body.public_key_multibase) {
        Ok(pair) => pair,
        Err(err) => return (StatusCode::BAD_REQUEST, err.to_string()).into_response(),
    };

    let did = doc.did.clone();
    let did_str = did.to_string();

    let resolution_result = match doc.resolve() {
        Ok(r) => r,
        Err(err) => return core_error_response(err),
    };

    let state_bytes = doc.to_bytes().map(|b| b.len() as i64).unwrap_or(0);
    state
        .metrics
        .record_delta_accepted(&truncate_did(&did_str), state_bytes);

    state.docs.lock().insert(did.clone(), doc);

    // Write the snapshot through to durable storage before announcing, so a
    // crash between the two loses a broadcast rather than the document.
    #[cfg(feature = "sync")]
    persist(&state, &did).await;
    #[cfg(not(feature = "sync"))]
    if let Some(store) = &state.snapshots {
        if let Err(err) = store.persist(&state.docs, &did).await {
            eprintln!("snapshot failed: {err}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    // Announce the new DID to peers so they can reconcile (CON-004 step 4).
    #[cfg(feature = "sync")]
    if let Some(node) = &state.live_node {
        if let Err(e) = node.announce(&did).await {
            eprintln!("did-crdt: announce failed for {did}: {e}");
        }
    }

    // DHT publication — this node is now a first-time holder (CON-006 trigger 1).
    // Runs in the background: publication is best-effort and non-fatal, so a
    // slow or unreachable relay must not delay the HTTP response. Repeat POSTs
    // for the same DID are deduplicated inside DhtNode::publish.
    #[cfg(feature = "sync")]
    if let (Some(dht), Some(live_node)) = (&state.dht, &state.live_node) {
        let dht = dht.clone();
        let live_node = live_node.clone();
        let did = did.clone();
        tokio::spawn(async move {
            match live_node.node_addr().await {
                Ok(node_addr) => {
                    if let Err(e) = dht.publish(&did, &node_addr).await {
                        eprintln!("did-crdt: DHT publish failed for {did}: {e}");
                    }
                }
                Err(e) => {
                    eprintln!("did-crdt: could not get node addr for DHT publish of {did}: {e}");
                }
            }
        });
    }

    (
        StatusCode::CREATED,
        Json(CreateDidResponse {
            did: did_str,
            document: resolution_result,
        }),
    )
        .into_response()
}

// ── GET /:did ─────────────────────────────────────────────────────────────────

/// Resolution options accepted on `GET /{did}`.
///
/// DID Resolution 1.0 §12.1 carries resolution options as query parameters, and
/// method-specific options SHOULD be registered in the DID Resolution
/// Extensions registry. `includeClosure` is one such option.
#[derive(Debug, Default, serde::Deserialize)]
pub struct ResolutionQuery {
    /// Return the signed deltas the document was materialised from.
    ///
    /// Defaults to false, and an absent or malformed value is false rather than
    /// an error: an unrecognised resolution option is not a bad request, and a
    /// caller that needs the closure detects its absence in the response.
    #[serde(default, rename = "includeClosure", deserialize_with = "flag")]
    pub include_closure: bool,
}

/// Accept only the two spellings a boolean query parameter has, and treat
/// anything else as false. `?includeClosure` with no value reads as true, which
/// is how a bare flag is normally spelled.
fn flag<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<bool, D::Error> {
    let raw = Option::<String>::deserialize(d)?;
    Ok(matches!(raw.as_deref(), Some("true") | Some("")))
}

/// Resolve a DID to a W3C DID document.
///
/// - 200 with DID document on success
/// - 404 if not found in local state
/// - 410 Gone if the DID is deactivated
pub async fn resolve_did(
    State(state): State<AppState>,
    Path(did_str): Path<String>,
    Query(options): Query<ResolutionQuery>,
) -> Response {
    let start = Instant::now();

    let did: Did = match did_str.parse() {
        Ok(d) => d,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid DID format").into_response(),
    };

    // If not locally held, attempt cold-start bootstrap via DHT (CON-006).
    #[cfg(feature = "sync")]
    {
        let not_held = !state.docs.lock().contains_key(&did);
        if not_held {
            if let (Some(node), Some(_dht)) = (&state.live_node, &state.dht) {
                match node.cold_start_bootstrap(&did, state.resolve_timeout).await {
                    Ok(()) => {}
                    Err(e) => {
                        eprintln!("did-crdt: cold-start failed for {did}: {e}");
                        return StatusCode::NOT_FOUND.into_response();
                    }
                }
            } else {
                return StatusCode::NOT_FOUND.into_response();
            }
        }
    }

    let (result, elapsed, field_count) = {
        let guard = state.docs.lock();
        let Some(doc) = guard.get(&did) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let mut result = match doc.resolve() {
            Ok(r) => r,
            Err(err) => return core_error_response(err),
        };
        // The `includeClosure` resolution option. A caller that will replay the
        // deltas rather than trust the projection asks for them here; everyone
        // else is not charged for the history.
        //
        // A failure to extract is a refusal, not a degraded success: answering
        // 200 with the option silently unhonoured would let a verifier believe
        // it had checked signatures it never received.
        if options.include_closure {
            match doc.closure_bundle() {
                Ok(bundle) => result.did_document_metadata.signed_closure = Some(bundle),
                Err(err) => return core_error_response(err),
            }
        }
        let result = result;
        let elapsed = start.elapsed().as_secs_f64();
        let field_count = result
            .did_document
            .as_ref()
            .map(|d| d.verification_method.len() + d.service.len() + d.extra.len())
            .unwrap_or(0);
        (result, elapsed, field_count)
    };

    state.metrics.observe_resolution(elapsed, field_count);

    if result.did_document_metadata.deactivated {
        return (StatusCode::GONE, Json(result)).into_response();
    }

    (StatusCode::OK, Json(result)).into_response()
}

// ── POST /dids/:did/deltas ────────────────────────────────────────────────────

/// Submit a signed delta for a DID.
///
/// - 202 Accepted on success
/// - 400 if the path DID mismatches the delta DID or the DID is unknown
/// - 403 if signature verification fails or the signer is not authorised
/// - 409 if the delta is structurally rejected (deactivated DID, etc.)
pub async fn submit_delta(
    State(state): State<AppState>,
    Path(did_str): Path<String>,
    Json(delta): Json<SignedDelta>,
) -> Response {
    // Size gate — reject oversized deltas early (ADR-004, 64 KiB limit).
    if let Ok(bytes) = serde_json::to_vec(&delta) {
        if bytes.len() > MAX_DELTA_SIZE {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "delta too large: {} bytes exceeds maximum {} bytes",
                    bytes.len(),
                    MAX_DELTA_SIZE
                ),
            )
                .into_response();
        }
    }

    use crate::core::delta::{DeltaOp, SuiteType};
    if !matches!(delta.proof.suite, SuiteType::MlDsa87)
        || matches!(
            &delta.op,
            DeltaOp::AddVerificationMethod {
                suite_type: SuiteType::EcdsaSecp256k1Signature2019,
                ..
            }
        )
    {
        return (StatusCode::BAD_REQUEST, "ML-DSA-87 required").into_response();
    }

    if delta.did.to_string() != did_str {
        return (
            StatusCode::BAD_REQUEST,
            "DID in path does not match DID in delta",
        )
            .into_response();
    }

    let did = delta.did.clone();

    // Acquire the lock, run all synchronous checks and the merge, then
    // release before any async operations (CON-005).
    let (merge_result, state_bytes) = {
        let mut guard = state.docs.lock();
        let Some(doc) = guard.get_mut(&did) else {
            state.metrics.record_delta_rejected("unknown_did");
            return StatusCode::NOT_FOUND.into_response();
        };

        // ── Trust-boundary checks ────────────────────────────────────────────
        // Out-of-order delivery FIRST: if the delta's causal predecessors are not
        // all present, it is undecidable — hold it for retry. This must precede
        // signature verification, because a delta signed by a key introduced by a
        // not-yet-delivered AddVerificationMethod cannot be verified (the key is not
        // in the current document) and would otherwise be wrongly rejected as a bad
        // signature, breaking the key-transition retry protocol (SPEC-036 REQ-363).
        let missing = doc.missing_parents(&delta);
        if !missing.is_empty() {
            state.metrics.record_delta_rejected("pending");
            let body = serde_json::json!({
                "error": "delta_pending",
                "missing": missing.iter().map(|h| h.to_string()).collect::<Vec<_>>(),
            });
            return (StatusCode::CONFLICT, Json(body)).into_response();
        }
        // Cryptographic signature verification (the closure is complete, so the
        // signing key is resolvable). `merge()` does the current-state authorisation.
        if let Err(err) = validate::verify_signature(&delta, doc) {
            state.metrics.record_delta_rejected("invalid_signature");
            return (StatusCode::FORBIDDEN, err.to_string()).into_response();
        }
        // ────────────────────────────────────────────────────────────────────

        let result = doc.merge(delta);
        let bytes = if result.is_ok() {
            doc.to_bytes().map(|b| b.len() as i64).unwrap_or(0)
        } else {
            0
        };
        (result, bytes)
        // lock released here — no async operations held the mutex
    };

    match merge_result {
        Ok(()) => {
            state
                .metrics
                .record_delta_accepted(&truncate_did(&did_str), state_bytes);
            // Persist the merged state before announcing it (see create_did).
            #[cfg(feature = "sync")]
            persist(&state, &did).await;
            #[cfg(not(feature = "sync"))]
            if let Some(store) = &state.snapshots {
                if let Err(err) = store.persist(&state.docs, &did).await {
                    eprintln!("snapshot failed: {err}");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            }
            // Announce the updated state to peers so they can reconcile (CON-004 step 4).
            #[cfg(feature = "sync")]
            if let Some(node) = &state.live_node {
                if let Err(e) = node.announce(&did).await {
                    eprintln!("did-crdt: announce failed for {did}: {e}");
                }
            }
            StatusCode::ACCEPTED.into_response()
        }
        Err(Error::DeltaPending { missing }) => {
            // Undecidable: the delta's causal predecessors have not arrived.
            // Return the missing ancestor hashes so the client can fetch them and
            // retry (SPEC-036 REQ-363/366).
            state.metrics.record_delta_rejected("pending");
            let body = serde_json::json!({
                "error": "delta_pending",
                "missing": missing.iter().map(|h| h.to_string()).collect::<Vec<_>>(),
            });
            (StatusCode::CONFLICT, Json(body)).into_response()
        }
        Err(err) => {
            let reason = match &err {
                Error::DeltaRejected(msg) if msg.contains("deactivated") => "deactivated_did",
                Error::DeltaRejected(msg) if msg.contains("seq") => "stale_rotation",
                Error::Unauthorised(_) => "unauthorised",
                _ => "rejected",
            };
            state.metrics.record_delta_rejected(reason);
            core_error_response(err)
        }
    }
}

// ── GET /metrics ──────────────────────────────────────────────────────────────

/// Expose all prometheus metrics in the text exposition format.
pub async fn get_metrics(State(state): State<AppState>) -> String {
    state.metrics.encode()
}

// ── GET /health ───────────────────────────────────────────────────────────────

/// Liveness/readiness response for `GET /health`.
#[derive(Debug, Serialize)]
pub struct HealthResponse {
    /// Always `"ok"` — reaching the handler at all means the router is serving.
    pub status: &'static str,
    /// Documents currently held in memory.
    pub documents: usize,
    /// `"durable"` when snapshots are written to `STORAGE_PATH`, `"ephemeral"`
    /// when the in-memory store is the only copy.
    pub storage: &'static str,
    /// Whether the P2P sync layer is running.
    pub sync: bool,
}

/// Report service health.
///
/// Deliberately cheap and dependency-free: it touches only in-process state, so
/// it stays a true liveness signal. A check that reached for the DHT or a peer
/// would report unhealthy — and take the machine out of rotation — whenever a
/// remote service it does not control had a bad minute.
pub async fn get_health(State(state): State<AppState>) -> Response {
    let documents = state.docs.lock().len();

    #[cfg(feature = "sync")]
    let (storage, sync) = (
        if state.persistence.is_some() {
            "durable"
        } else {
            "ephemeral"
        },
        state.live_node.is_some(),
    );
    #[cfg(not(feature = "sync"))]
    let (storage, sync) = (
        if state.snapshots.is_some() {
            "durable"
        } else {
            "ephemeral"
        },
        false,
    );

    (
        StatusCode::OK,
        Json(HealthResponse {
            status: "ok",
            documents,
            storage,
            sync,
        }),
    )
        .into_response()
}

// ── helpers ───────────────────────────────────────────────────────────────────

/// Write the current snapshot of `did` through to the durable store.
///
/// Best-effort and non-fatal, matching how announce and DHT publication are
/// handled: the document is already committed to the in-memory `DocStore` and
/// the response reflects that. A failure here is logged and counted so it is
/// visible in `/metrics` rather than silent.
///
/// The lock is taken only to clone the document out — `save` is async and the
/// `DocStore` mutex must never be held across an await (CON-005).
#[cfg(feature = "sync")]
async fn persist(state: &AppState, did: &Did) {
    let Some(store) = &state.persistence else {
        return;
    };
    let snapshot = { state.docs.lock().get(did).cloned() };
    let Some(doc) = snapshot else {
        return;
    };
    if let Err(e) = store.save(&doc).await {
        eprintln!("did-crdt: persisting {did} failed: {e}");
        state.metrics.record_persist_failure();
    }
}

/// Return up to 16 characters of the method-specific ID to use as a metric
/// label, avoiding unbounded cardinality.
fn truncate_did(did_str: &str) -> String {
    let id = did_str.strip_prefix("did:crdt:").unwrap_or(did_str);
    id.chars().take(16).collect()
}

// ── selfsame SPEC-001 CON-005: signed-closure resolution ─────────────────────

/// `GET /dids/{did}/closure` — 200 | 404 | 410.
///
/// **Signed deltas, not a resolved document.** A resolved document carries no
/// signatures, so a verifier consuming one would be trusting this resolver's
/// authorisation decisions; the closure route hands back the signed deltas so
/// the verifier applies its own trust rules (selfsame SPEC-001 REQ-025, and
/// the same property `?includeClosure=true` gives resolution). `410 Gone`
/// answers a deactivated DID — a reason to refuse outright, not to go looking
/// for a more agreeable account of its state.
pub async fn get_closure(State(state): State<AppState>, Path(did_str): Path<String>) -> Response {
    let did: Did = match did_str.parse() {
        Ok(d) => d,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let guard = state.docs.lock();
    let Some(doc) = guard.get(&did) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if doc.is_deactivated() {
        return StatusCode::GONE.into_response();
    }
    match doc.closure_bundle() {
        Ok(bundle) => (
            StatusCode::OK,
            Json(serde_json::json!({ "did": did_str, "deltas": bundle.deltas })),
        )
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}
