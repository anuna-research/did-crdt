//! Verified evidence transport. Signing keys and issuance gates stay with clients.
//! Keep escrow replicas separate from the native unsigned bootstrap/store.
use super::handlers::core_error_response;
use crate::{
    core::{delta::DeltaHash, did::Did, escrow::Evidence},
    EscrowDocument,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::json;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

type Entry = Arc<Mutex<EscrowDocument>>;
type Store = Arc<Mutex<HashMap<Did, Entry>>>;

pub(super) fn router() -> Router {
    Router::new()
        .route("/escrow/:did", get(resolve).post(sync))
        .route("/escrow/:did/export", post(export))
        .with_state(Store::default())
}

async fn blocking(
    f: impl FnOnce() -> Result<Response, Box<Response>> + Send + 'static,
) -> Response {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(response)) => response,
        Ok(Err(response)) => *response,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn lookup(store: &Store, id: &Did) -> Option<Entry> {
    store.lock().expect("replica index").get(id).cloned()
}

async fn sync(
    State(store): State<Store>,
    Path(id): Path<Did>,
    Json(evidence): Json<Evidence>,
) -> Response {
    blocking(move || {
        let entry = match lookup(&store, &id) {
            Some(entry) => entry,
            None => {
                let fresh =
                    EscrowDocument::restore(&id, evidence.clone()).map_err(core_error_response)?;
                let mut map = store.lock().expect("replica index");
                match map.entry(id) {
                    std::collections::hash_map::Entry::Vacant(v) => {
                        let frontier = fresh.frontier();
                        v.insert(Arc::new(Mutex::new(fresh)));
                        return Ok((StatusCode::CREATED, Json(frontier)).into_response());
                    }
                    std::collections::hash_map::Entry::Occupied(o) => o.get().clone(),
                }
            }
        };
        let mut doc = entry.lock().expect("escrow replica");
        doc.sync(evidence).map_err(core_error_response)?;
        Ok(Json(doc.frontier()).into_response())
    })
    .await
}

async fn resolve(State(store): State<Store>, Path(id): Path<Did>) -> Response {
    blocking(move || {
        let entry = lookup(&store, &id).ok_or_else(|| StatusCode::NOT_FOUND.into_response())?;
        let doc = entry.lock().expect("escrow replica");
        let resolution = doc.resolve().map_err(core_error_response)?;
        let controller = doc.controller().map_err(core_error_response)?;
        let body = json!({
            "controller": controller,
            "frontier": doc.frontier(),
            "resolution": resolution
        });
        Ok(Json(body).into_response())
    })
    .await
}

async fn export(
    State(store): State<Store>,
    Path(id): Path<Did>,
    Json(heads): Json<Vec<DeltaHash>>,
) -> Response {
    blocking(move || {
        let entry = lookup(&store, &id).ok_or_else(|| StatusCode::NOT_FOUND.into_response())?;
        let doc = entry.lock().expect("escrow replica");
        Ok(Json(doc.evidence(&heads).map_err(core_error_response)?).into_response())
    })
    .await
}
