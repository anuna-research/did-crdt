//! Single transferable controller right, backed by CBCL 0.3.1.
mod counter;

use super::{
    delta::{DeltaHash, DeltaOp, SignedDelta, SigningKey, SuiteType, MAX_DELTA_SIZE},
    did::Did,
    document::Document,
    hlc::HlcTimestamp,
    resolve::ResolutionResult,
    validate::{node_id_from_pubkey, verify_signature},
    Error, Result,
};
use base64ct::{Base64UrlUnpadded, Encoding};
pub use cbcl_core::escrow::IssuanceGate;
use counter::{Counter, Plan};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

fn reject(e: impl std::fmt::Display) -> Error {
    Error::DeltaRejected(e.to_string())
}

/// Only signed evidence crosses the trust boundary. All CBCL state is derived.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub genesis: SignedDelta,
    pub deltas: Vec<SignedDelta>,
}

#[derive(Clone)]
struct Control {
    counter: Counter,
    holder: Option<String>,
    keys: BTreeSet<String>,
    retired: BTreeSet<String>,
    materials: BTreeSet<String>,
    sequence: u64,
}

impl Control {
    fn transition(
        &self,
        did: &Did,
        delta: &SignedDelta,
        hash: &DeltaHash,
    ) -> Result<(Plan, Option<Self>)> {
        let signer = &delta.proof.verification_method;
        let plan = self.counter.plan(signer, &delta.op, hash)?;
        let mut next = match &delta.op {
            DeltaOp::AddServiceEndpoint { .. }
            | DeltaOp::RemoveServiceEndpoint { .. }
            | DeltaOp::SetAlsoKnownAs { .. }
            | DeltaOp::SetDocumentData { .. }
            | DeltaOp::RevokeCredential { .. } => return Ok((plan, None)),
            _ => self.clone(),
        };
        next.counter = self.counter.after(&plan);
        if next.counter.balance(signer)? != 0 {
            return Err(reject("unspent controller right"));
        }
        match &delta.op {
            DeltaOp::RotateKey { seq, key_ref } => {
                if *seq <= self.sequence || next.counter.balance(key_ref)? != 1 {
                    return Err(reject("invalid rotation sequence or destination"));
                }
                next.sequence = *seq;
                next.holder = Some(key_ref.clone());
            }
            DeltaOp::Deactivate => next.holder = None,
            DeltaOp::AddVerificationMethod {
                id,
                public_key_multibase,
                suite_type,
                ..
            } => {
                if !id.starts_with(&format!("{did}#"))
                    || id.ends_with('#')
                    || self.retired.contains(id)
                    || !next.materials.insert(public_key_multibase.clone())
                    || !next.keys.insert(id.clone())
                {
                    return Err(reject("invalid or reused key identifier"));
                }
                validate_key(public_key_multibase, suite_type)?;
                next.counter = Counter::open(hash, signer, &next.keys)?;
            }
            DeltaOp::RevokeVerificationMethod { key_id } => {
                if key_id == signer || !next.keys.remove(key_id) {
                    return Err(reject(
                        "rotate before revoking the controller, and revoke only live keys",
                    ));
                }
                next.retired.insert(key_id.clone());
                next.counter = Counter::open(hash, signer, &next.keys)?;
            }
            _ => unreachable!(),
        }
        Ok((plan, Some(next)))
    }
}

fn validate_key(encoded: &str, suite: &SuiteType) -> Result<Vec<u8>> {
    let bytes =
        Base64UrlUnpadded::decode_vec(encoded.strip_prefix('u').ok_or(Error::InvalidSignature)?)
            .map_err(|_| Error::InvalidSignature)?;
    match suite {
        SuiteType::Ed25519Signature2020 => {
            let vk = ed25519_dalek::VerifyingKey::from_bytes(
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::InvalidSignature)?,
            )
            .map_err(|_| Error::InvalidSignature)?;
            if vk.is_weak() {
                return Err(Error::InvalidSignature);
            }
        }
        SuiteType::EcdsaSecp256k1Signature2019 => {
            if bytes.len() != 33 {
                return Err(Error::InvalidSignature);
            }
            k256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes)
                .map_err(|_| Error::InvalidSignature)?;
        }
    }
    Ok(bytes)
}

/// Canonical public verification material for a controller key.
pub fn public_key(key: &SigningKey) -> String {
    let raw = match key {
        SigningKey::Ed25519(sk) => sk.verifying_key().to_bytes().to_vec(),
        SigningKey::Secp256k1(sk) => sk
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec(),
    };
    format!("u{}", Base64UrlUnpadded::encode_string(&raw))
}

/// A DID with one transferable controller. The native projection is private so
/// that bare Document merges, snapshots or unsigned writes cannot bypass escrow.
#[derive(Clone)]
pub struct EscrowDocument {
    doc: Document,
    // Control operations form a single chain. Ordinary writes can branch.
    // Each accepted hash indexes the control state at that exact causal cut.
    cuts: BTreeMap<DeltaHash, usize>,
    history: Vec<Control>,
    // Preserve even the final spend of a closed roster for fork verification.
    spends: Vec<cbcl_core::state::Act>,
    fork: Option<SignedDelta>,
}

fn bootstrap(key: &str) -> Result<(Document, SignedDelta)> {
    let mut domain = b"did-crdt/escrow/v1\0".to_vec();
    domain.extend_from_slice(counter::pin().as_bytes());
    Document::new_in_domain(key, &domain)
}

impl EscrowDocument {
    /// Genesis uses Ed25519 as in the native bootstrap. Successors may use either suite.
    pub fn new(key: &ed25519_dalek::SigningKey) -> Result<Self> {
        let key = SigningKey::Ed25519(key.clone());
        let (doc, root) = bootstrap(&public_key(&key))?;
        let genesis = SignedDelta::new_genesis(
            doc.did.clone(),
            root.op,
            root.timestamp,
            format!("{}#key-0", doc.did),
            &key,
        )?;
        Self::from_genesis(&doc.did, genesis)
    }

    fn from_genesis(expected: &Did, genesis: SignedDelta) -> Result<Self> {
        let DeltaOp::AddVerificationMethod {
            id,
            public_key_multibase,
            ..
        } = &genesis.op
        else {
            return Err(reject("expected genesis key"));
        };
        let (mut doc, template) = bootstrap(public_key_multibase)?;
        if &doc.did != expected
            || genesis.signing_input()? != template.signing_input()?
            || genesis.proof.verification_method != *id
            || genesis.proof.suite != SuiteType::Ed25519Signature2020
        {
            return Err(reject("genesis does not match pinned escrow DID"));
        }
        // Genesis has a fixed zero clock, unlike regular node-bound writes.
        let bytes = validate_key(public_key_multibase, &genesis.proof.suite)?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::InvalidSignature)?,
        )
        .map_err(|_| Error::InvalidSignature)?;
        let sig = Base64UrlUnpadded::decode_vec(
            genesis
                .proof
                .proof_value
                .strip_prefix('u')
                .ok_or(Error::InvalidSignature)?,
        )
        .map_err(|_| Error::InvalidSignature)?;
        vk.verify_strict(
            &genesis.signing_input()?,
            &ed25519_dalek::Signature::from_slice(&sig).map_err(|_| Error::InvalidSignature)?,
        )
        .map_err(|_| Error::InvalidSignature)?;
        let hash = genesis.content_hash()?;
        let keys = BTreeSet::from([id.clone()]);
        let state = Control {
            counter: Counter::open(&hash, id, &keys)?,
            holder: Some(id.clone()),
            keys,
            retired: BTreeSet::new(),
            materials: BTreeSet::from([public_key_multibase.clone()]),
            sequence: 0,
        };
        doc.delta_log[0] = genesis;
        doc.rebuild_dag();
        Ok(Self {
            doc,
            cuts: BTreeMap::from([(hash, 0)]),
            history: vec![state],
            spends: Vec::new(),
            fork: None,
        })
    }

    pub fn did(&self) -> &Did {
        &self.doc.did
    }

    fn current(&self) -> Result<&Control> {
        if self.fork.is_some() {
            return Err(reject("conflicting signed operations"));
        }
        Ok(self.history.last().expect("genesis"))
    }

    pub fn controller(&self) -> Result<Option<&str>> {
        Ok(self.current()?.holder.as_deref())
    }
    pub fn rights(&self, id: &str) -> Result<i128> {
        self.current()?.counter.balance(id)
    }
    pub fn resolve(&self) -> Result<ResolutionResult> {
        self.current()?;
        self.doc.resolve()
    }
    pub fn is_revoked(&self, id: &str) -> Result<bool> {
        self.current()?;
        Ok(self.doc.is_revoked(id))
    }
    pub fn frontier(&self) -> Vec<DeltaHash> {
        self.doc.frontier()
    }
    pub fn is_faulted(&self) -> bool {
        self.fork.is_some()
    }

    /// Create and locally accept an update. The host gate must serialize spends
    /// across every process/device sharing this account, before signing.
    pub fn issue<G: IssuanceGate>(
        &mut self,
        op: DeltaOp,
        now_ms: u64,
        key: &SigningKey,
        gate: &mut G,
    ) -> Result<SignedDelta> {
        let state = self.current()?;
        let signer = state.holder.as_ref().ok_or_else(|| reject("deactivated"))?;
        let public = public_key(key);
        if !self.doc.verification_methods.entries().iter().any(|k| {
            k.id == *signer && k.public_key_multibase == public && k.suite_type == key.suite_type()
        }) {
            return Err(Error::Unauthorised("key does not hold control".into()));
        }
        let parents = self.frontier();
        let last = parents
            .iter()
            .map(|h| self.doc.dag.get(h).expect("frontier").timestamp)
            .max()
            .expect("genesis");
        let clock = last
            .clock()
            .advance(now_ms, None)
            .ok_or_else(|| reject("clock exhausted"))?;
        let timestamp = HlcTimestamp {
            wall_ms: clock.physical_ms,
            logical: clock.logical,
            node_id: node_id_from_pubkey(&validate_key(&public, &key.suite_type())?),
        };
        let mut draft = SignedDelta::unsigned(self.did().clone(), op, timestamp, signer.clone());
        draft.parents = parents;
        draft.proof.suite = key.suite_type();
        // Both supported signatures are 64 bytes. Check the final wire size
        // before reserving the account lane.
        draft.proof.proof_value = format!("u{}", Base64UrlUnpadded::encode_string(&[0; 64]));
        self.check_shape(&draft)?;
        let (plan, _) = state.transition(self.did(), &draft, &draft.content_hash()?)?;
        state.counter.reserve(plan, gate)?;
        let delta = SignedDelta::new_with_parents(
            self.did().clone(),
            draft.op,
            timestamp,
            draft.parents,
            signer.clone(),
            key,
        )?;
        self.merge(delta.clone())?;
        Ok(delta)
    }

    fn check_shape(&self, d: &SignedDelta) -> Result<()> {
        let size = serde_json::to_vec(d)?.len();
        if size > MAX_DELTA_SIZE {
            return Err(Error::DeltaTooLarge {
                size,
                max: MAX_DELTA_SIZE,
            });
        }
        if &d.did != self.did()
            || d.parents.is_empty()
            || d.parents.windows(2).any(|p| p[0] >= p[1])
        {
            return Err(reject("wrong DID or noncanonical parents"));
        }
        if let DeltaOp::SetDocumentData { key, .. } = &d.op {
            if matches!(
                key.as_str(),
                "@context"
                    | "id"
                    | "alsoKnownAs"
                    | "controller"
                    | "verificationMethod"
                    | "authentication"
                    | "assertionMethod"
                    | "keyAgreement"
                    | "capabilityInvocation"
                    | "capabilityDelegation"
                    | "service"
            ) {
                return Err(reject("metadata cannot replace a DID field"));
            }
        }
        let missing = self.doc.dag.missing_parents(d);
        if !missing.is_empty() {
            return Err(Error::DeltaPending { missing });
        }
        if d.parents
            .iter()
            .any(|p| self.doc.dag.get(p).unwrap().timestamp.clock() >= d.timestamp.clock())
        {
            return Err(reject("clock must advance past each parent"));
        }
        Ok(())
    }

    /// Verify before admitting. Returns false for duplicate delivery.
    pub fn merge(&mut self, d: SignedDelta) -> Result<bool> {
        self.current()?;
        self.check_shape(&d)?;
        verify_signature(&d, &self.doc)?;
        let hash = d.content_hash()?;
        if self.cuts.contains_key(&hash) {
            return Ok(false);
        }
        let cut = d
            .parents
            .iter()
            .map(|h| self.cuts[h])
            .max()
            .expect("nonempty parents");
        let (plan, next) = self.history[cut].transition(self.did(), &d, &hash)?;
        if next.is_some() && cut < self.spends.len() {
            let err = self.history[cut].counter.conflict(&self.spends[cut], &plan);
            self.fork = Some(d);
            return Err(err);
        }
        // The native LWW markers and service dots require unique timestamps
        // per signer. Never resolve two incompatible writes by arrival order.
        if self.doc.delta_log.iter().any(|old| {
            old.timestamp == d.timestamp
                && match (&old.op, &d.op) {
                    (
                        DeltaOp::SetDocumentData { key: a, value: x },
                        DeltaOp::SetDocumentData { key: b, value: y },
                    ) => a == b && x != y,
                    (DeltaOp::SetAlsoKnownAs { .. }, DeltaOp::SetAlsoKnownAs { .. }) => true,
                    (DeltaOp::AddServiceEndpoint { .. }, DeltaOp::AddServiceEndpoint { .. }) => {
                        true
                    }
                    _ => false,
                }
        }) {
            self.fork = Some(d);
            return Err(reject("conflicting writes at the same signer clock"));
        }
        self.doc.merge(d)?;
        let index = if let Some(state) = next {
            self.spends.push(plan.act);
            self.history.push(state);
            self.history.len() - 1
        } else {
            cut
        };
        self.cuts.insert(hash, index);
        Ok(true)
    }

    /// Merge a peer response for this DID. Ignore all derived state and
    /// reconstruct the policy from authenticated operations.
    pub fn sync(&mut self, evidence: Evidence) -> Result<usize> {
        Self::from_genesis(self.did(), evidence.genesis)?;
        self.merge_batch(evidence.deltas)
    }

    /// Supply an empty peer frontier for a full, replayable snapshot.
    pub fn evidence(&self, peer: &[DeltaHash]) -> Result<Evidence> {
        let genesis = self.doc.delta_log[0].clone();
        let mut deltas = self.doc.deltas_for_peer(peer)?;
        deltas.retain(|d| !d.parents.is_empty());
        deltas.extend(self.fork.clone());
        Ok(Evidence { genesis, deltas })
    }

    pub fn restore(expected: &Did, evidence: Evidence) -> Result<Self> {
        let mut replica = Self::from_genesis(expected, evidence.genesis)?;
        replica.merge_batch(evidence.deltas)?;
        Ok(replica)
    }

    /// Apply an unordered batch atomically. An authenticated fork also freezes
    /// resolution and further issuance, even when received through batch sync.
    pub fn merge_batch(&mut self, mut deltas: Vec<SignedDelta>) -> Result<usize> {
        let mut staged = self.clone();
        deltas.sort_by_key(|d| d.timestamp);
        let mut count = 0;
        for d in deltas {
            match staged.merge(d) {
                Ok(true) => count += 1,
                Ok(false) => {}
                Err(e) => {
                    if staged.is_faulted() {
                        *self = staged
                    }
                    return Err(e);
                }
            }
        }
        *self = staged;
        Ok(count)
    }
}
