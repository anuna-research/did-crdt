use cbcl_core::{escrow::IssuanceLane, state::Act};
use did_crdt::core::{
    delta::{default_relationships, DeltaOp, SignedDelta, SigningKey},
    escrow::{public_key, EscrowDocument, Evidence, IssuanceGate},
    hlc::HlcTimestamp,
    validate::node_id_from_pubkey,
    Error,
};
use serde_json::json;

#[derive(Default)]
struct Gate(Vec<String>);
impl IssuanceGate for Gate {
    fn compare_and_append(
        &mut self,
        lane: &IssuanceLane,
        prev: &str,
        act: &Act,
    ) -> Result<(), String> {
        let slot = format!("{lane:?}/{prev}");
        if self.0.contains(&slot) {
            return Err("already spent".into());
        }
        assert!(act.fields.contains_key("digest"));
        self.0.push(slot);
        Ok(())
    }
}

fn alice() -> SigningKey {
    SigningKey::MlDsa87(did_crdt::mldsa::from_seed(&[1; 32]))
}
fn bob() -> SigningKey {
    SigningKey::MlDsa87(did_crdt::mldsa::from_seed(&[2; 32]))
}
fn genesis() -> EscrowDocument {
    EscrowDocument::new(&did_crdt::mldsa::from_seed(&[1; 32])).unwrap()
}
fn add(doc: &EscrowDocument) -> DeltaOp {
    DeltaOp::AddVerificationMethod {
        id: format!("{}#bob", doc.did()),
        public_key_multibase: public_key(&bob()),
        suite_type: bob().suite_type(),
        relationships: default_relationships(),
    }
}
fn rotate(doc: &EscrowDocument) -> DeltaOp {
    DeltaOp::RotateKey {
        seq: 1,
        key_ref: format!("{}#bob", doc.did()),
    }
}
fn write(value: i32) -> DeltaOp {
    DeltaOp::SetDocumentData {
        key: "score".into(),
        value: json!(value),
    }
}

#[test]
fn all_operations_survive_replay_without_trusted_snapshots() {
    let mut gate = Gate::default();
    let mut d = genesis();
    let a = format!("{}#key-0", d.did());
    let b = format!("{}#bob", d.did());
    assert_eq!(d.rights(&a).unwrap(), 1);
    d.issue(add(&d), 1, &alice(), &mut gate).unwrap();
    assert_eq!(d.rights(&b).unwrap(), 0);
    assert!(d.issue(write(1), 2, &bob(), &mut gate).is_err());
    d.issue(rotate(&d), 2, &alice(), &mut gate).unwrap();
    assert_eq!(d.rights(&a).unwrap(), 0);
    assert_eq!(d.rights(&b).unwrap(), 1);
    assert!(d.issue(write(1), 3, &alice(), &mut gate).is_err());
    d.issue(
        DeltaOp::RevokeVerificationMethod { key_id: a.clone() },
        3,
        &bob(),
        &mut gate,
    )
    .unwrap();
    d.issue(
        DeltaOp::SetAlsoKnownAs {
            uris: vec!["https://example.org/bob".into()],
        },
        4,
        &bob(),
        &mut gate,
    )
    .unwrap();
    d.issue(write(42), 4, &bob(), &mut gate).unwrap();
    d.issue(
        DeltaOp::AddServiceEndpoint {
            id: "svc".into(),
            service_type: "LinkedDomains".into(),
            endpoint: "https://example.org".into(),
        },
        5,
        &bob(),
        &mut gate,
    )
    .unwrap();
    assert_eq!(d.resolve().unwrap().did_document.unwrap().service.len(), 1);
    d.issue(
        DeltaOp::RemoveServiceEndpoint { id: "svc".into() },
        6,
        &bob(),
        &mut gate,
    )
    .unwrap();
    d.issue(
        DeltaOp::RevokeCredential {
            credential_id: "vc".into(),
        },
        7,
        &bob(),
        &mut gate,
    )
    .unwrap();
    assert_eq!(gate.0.len(), 3);
    let bytes = serde_json::to_vec(&d.evidence(&[]).unwrap()).unwrap();
    let mut wire: Evidence = serde_json::from_slice(&bytes).unwrap();
    wire.deltas.reverse();
    let mut peer = EscrowDocument::restore(d.did(), wire).unwrap();
    assert_eq!(peer.controller().unwrap(), Some(b.as_str()));
    assert!(peer.is_revoked("vc").unwrap());
    let doc = peer.resolve().unwrap().did_document.unwrap();
    assert_eq!(doc.also_known_as, ["https://example.org/bob"]);
    assert_eq!(doc.verification_method.len(), 1);
    assert_eq!(doc.extra["score"], 42);
    assert!(doc.service.is_empty());
    assert_eq!(peer.frontier(), d.frontier());
    d.issue(DeltaOp::Deactivate, 8, &bob(), &mut gate).unwrap();
    let diff = d.evidence(&peer.frontier()).unwrap();
    assert_eq!(diff.deltas.len(), 1);
    assert_eq!(peer.merge_batch(diff.deltas.clone()).unwrap(), 1);
    assert_eq!(peer.merge_batch(diff.deltas).unwrap(), 0);
    assert!(peer.resolve().unwrap().did_document.is_none());
    assert_eq!(peer.rights(&b).unwrap(), 0);
    assert!(peer.issue(write(2), 9, &bob(), &mut gate).is_err());
}

#[test]
fn authorize_at_signed_parents_and_reject_backdated_exercise_after_transfer() {
    let mut d = genesis();
    let mut g = Gate::default();
    d.issue(add(&d), 1, &alice(), &mut g).unwrap();
    let mut other = d.clone();
    let concurrent = other.issue(write(1), 3, &alice(), &mut g).unwrap();
    let transfer = d.issue(rotate(&d), 2, &alice(), &mut g).unwrap();
    let SigningKey::MlDsa87(sk) = alice() else {
        unreachable!()
    };
    let invalid = SignedDelta::new_with_parents(
        d.did().clone(),
        write(2),
        HlcTimestamp {
            wall_ms: 4,
            logical: 0,
            node_id: node_id_from_pubkey(&sk.public_key()),
        },
        d.frontier(),
        format!("{}#key-0", d.did()),
        &alice(),
    )
    .unwrap();
    assert!(matches!(d.merge(invalid), Err(Error::Unauthorised(_))));
    d.merge(concurrent).unwrap();
    other.merge(transfer).unwrap();
    assert_eq!(d.frontier(), other.frontier());
    assert_eq!(
        serde_json::to_value(d.resolve().unwrap()).unwrap(),
        serde_json::to_value(other.resolve().unwrap()).unwrap()
    );
    let joined = d.issue(write(3), 4, &bob(), &mut g).unwrap();
    assert_eq!(joined.parents.len(), 2);
    assert!(other.merge(joined).unwrap());
}

#[test]
fn fork_reservation_and_remote_equivocation_fail_closed() {
    let mut d = genesis();
    let mut g = Gate::default();
    let mut peer = d.clone();
    let grant = d.issue(add(&d), 1, &alice(), &mut g).unwrap();
    assert!(peer
        .issue(DeltaOp::Deactivate, 1, &alice(), &mut g)
        .is_err());
    assert!(peer.controller().unwrap().is_some());
    let burn = peer
        .issue(DeltaOp::Deactivate, 1, &alice(), &mut Gate::default())
        .unwrap();
    assert!(d
        .merge(burn)
        .unwrap_err()
        .to_string()
        .contains("owner fork"));
    assert!(peer.merge_batch(vec![grant]).is_err());
    for doc in [d, peer] {
        assert!(doc.is_faulted());
        assert!(doc.resolve().is_err());
        assert!(doc.controller().is_err());
        assert!(EscrowDocument::restore(doc.did(), doc.evidence(&[]).unwrap()).is_err());
    }
}

#[test]
fn forged_incomplete_and_foreign_evidence_cannot_mutate() {
    let mut d = genesis();
    let mut peer = d.clone();
    let mut g = Gate::default();
    let one = d.issue(add(&d), 1, &alice(), &mut g).unwrap();
    let two = d.issue(rotate(&d), 2, &alice(), &mut g).unwrap();
    assert!(matches!(
        peer.merge(two.clone()),
        Err(Error::DeltaPending { .. })
    ));
    let mut bad = two.clone();
    bad.op = DeltaOp::Deactivate;
    assert!(peer.merge_batch(vec![one.clone(), bad]).is_err());
    assert!(!peer.is_faulted());
    assert_eq!(peer.frontier(), genesis().frontier());
    let mut wire = d.evidence(&[]).unwrap();
    wire.genesis.proof.proof_value.clear();
    assert!(EscrowDocument::restore(d.did(), wire).is_err());
    let foreign = EscrowDocument::new(&did_crdt::mldsa::from_seed(&[7; 32])).unwrap();
    assert!(EscrowDocument::restore(foreign.did(), d.evidence(&[]).unwrap()).is_err());
    peer.merge_batch(vec![two, one]).unwrap();
    assert_eq!(d.frontier(), peer.frontier());
}

#[test]
fn repeated_transfer_and_retired_keys() {
    let mut d = genesis();
    let mut gate = Gate::default();
    let a = format!("{}#key-0", d.did());
    let b = format!("{}#bob", d.did());
    d.issue(add(&d), 1, &alice(), &mut gate).unwrap();
    d.issue(rotate(&d), 2, &alice(), &mut gate).unwrap();
    let back = DeltaOp::RotateKey {
        seq: 2,
        key_ref: a.clone(),
    };
    d.issue(back, 3, &bob(), &mut gate).unwrap();
    assert_eq!(d.rights(&a).unwrap(), 1);
    assert!(d.issue(rotate(&d), 4, &alice(), &mut gate).is_err());
    d.issue(
        DeltaOp::RevokeVerificationMethod { key_id: b.clone() },
        5,
        &alice(),
        &mut gate,
    )
    .unwrap();
    assert!(d.issue(add(&d), 6, &alice(), &mut gate).is_err());
    assert!(d
        .issue(
            DeltaOp::RotateKey { seq: 3, key_ref: b },
            7,
            &alice(),
            &mut gate
        )
        .is_err());
    assert_eq!(d.controller().unwrap(), Some(a.as_str()));
}

#[cfg(feature = "service")]
#[tokio::test]
async fn independent_http_replicas_only_accept_signed_evidence() {
    use axum::{
        body::{to_bytes, Body},
        http::Request,
        Router,
    };
    use did_crdt::service::server::{build_router, AppState};
    use tower::ServiceExt;
    async fn request(
        app: &Router,
        path: &str,
        input: Option<serde_json::Value>,
        expected: u16,
    ) -> serde_json::Value {
        let mut builder = Request::builder().uri(path);
        let body = if let Some(value) = input {
            builder = builder
                .method("POST")
                .header("content-type", "application/json");
            Body::from(value.to_string())
        } else {
            Body::empty()
        };
        let response = app
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            status.as_u16(),
            expected,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes).unwrap_or_default()
    }
    let a = build_router(AppState::new());
    let b = build_router(AppState::new());
    let mut d = genesis();
    let mut gate = Gate::default();
    let path = format!("/escrow/{}", d.did());
    let root = json!(d.evidence(&[]).unwrap());
    let heads = request(&b, &path, Some(root), 201).await;
    d.issue(add(&d), 1, &alice(), &mut gate).unwrap();
    d.issue(rotate(&d), 2, &alice(), &mut gate).unwrap();
    request(&a, &path, Some(json!(d.evidence(&[]).unwrap())), 201).await;
    let batch = request(&a, &format!("{path}/export"), Some(heads), 200).await;
    let mut forged = batch.clone();
    forged["deltas"][0]["proof"]["proof_value"] = json!("");
    request(&b, &path, Some(forged), 403).await;
    assert_eq!(
        request(&b, &path, None, 200).await["controller"],
        format!("{}#key-0", d.did())
    );
    request(&b, &path, Some(batch), 200).await;
    assert_eq!(
        request(&a, &path, None, 200).await,
        request(&b, &path, None, 200).await
    );
}

#[test]
fn incompatible_same_clock_writes_never_resolve_by_arrival_order() {
    let mut left = genesis();
    let mut right = left.clone();
    let mut g = Gate::default();
    let a = left.issue(write(1), 10, &alice(), &mut g).unwrap();
    let b = right.issue(write(2), 10, &alice(), &mut g).unwrap();
    assert!(left.merge(b).is_err());
    assert!(right.merge(a).is_err());
    assert!(left.resolve().is_err());
    assert!(right.resolve().is_err());
}

#[test]
fn reject_classical_successor_and_oversize_proof_before_reserving_control() {
    let mut doc = genesis();
    let mut gate = Gate::default();
    let classical = SigningKey::Secp256k1(k256::ecdsa::SigningKey::from_slice(&[3; 32]).unwrap());
    let op = DeltaOp::AddVerificationMethod {
        id: format!("{}#legacy", doc.did()),
        public_key_multibase: public_key(&classical),
        suite_type: classical.suite_type(),
        relationships: default_relationships(),
    };
    assert!(doc.issue(op, 1, &alice(), &mut gate).is_err());
    let oversized = DeltaOp::SetDocumentData {
        key: "payload".into(),
        value: json!("x".repeat(60_000)),
    };
    assert!(matches!(
        doc.issue(oversized, 1, &alice(), &mut gate),
        Err(Error::DeltaTooLarge { .. })
    ));
    assert!(gate.0.is_empty());
    doc.issue(add(&doc), 1, &alice(), &mut gate).unwrap();
}
