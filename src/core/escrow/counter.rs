//! Deterministic CBCL projection. Only authenticated DID inputs reach this layer.
use super::*;
use cbcl_core::{
    dialect::{Dialect, DialectRegistry},
    escrow::{self, Outcome},
    intend::{intend, Instance},
    role::AgentKey,
    sexpr::{Atom, SExpr},
    state::Act,
    store::ThreadId,
};
use cbcl_parser::{parse, parse_dialect, parse_message};
use std::sync::OnceLock;

const SOURCE: &str = include_str!("control.cbcl");

fn dialect() -> &'static Dialect {
    static DIALECT: OnceLock<Dialect> = OnceLock::new();
    DIALECT.get_or_init(|| {
        let d = parse_dialect(&parse(SOURCE).expect("embedded syntax")).expect("embedded dialect");
        DialectRegistry::new()
            .install(d.clone())
            .expect("valid DID dialect");
        d
    })
}

pub(super) fn pin() -> &'static str {
    static PIN: OnceLock<String> = OnceLock::new();
    PIN.get_or_init(|| cbcl_core::canonical::dialect_hash(dialect()))
}

// Never interpolate DID fragments into protocol syntax.
fn account(id: &str) -> String {
    format!("@k{}", blake3::hash(id.as_bytes()).to_hex())
}

#[derive(Clone)]
pub(super) struct Counter {
    thread: String,
    acts: Vec<Act>,
}

impl Counter {
    pub fn open(root: &DeltaHash, owner: &str, keys: &BTreeSet<String>) -> Result<Self> {
        let thread = root.0.clone();
        let founder = account(owner);
        let pin = pin();
        let members: Vec<_> = keys.iter().map(|k| account(k)).collect();
        let roster = members.join(" ");
        let allocations = members
            .iter()
            .map(|k| format!("({k} {})", u8::from(k == &founder)))
            .collect::<Vec<_>>()
            .join(" ");
        let make = |s: String| {
            let expr = parse(&s).map_err(reject)?;
            Act::from_message(parse_message(&expr).map_err(reject)?, &founder).map_err(reject)
        };
        let hello = make(format!(
            r#"(with-roles ((founder {founder}) (member {roster})) :dialect {pin} (signed {founder} (hello :thread "{thread}" :caused-by begin)))"#
        ))?;
        let open = make(format!(
            r#"(signed {founder} (lang did-control (open ({roster}) :allocations ({allocations}) :from {founder} :thread "{thread}" :caused-by {})))"#,
            hello.address
        ))?;
        let this = Self {
            thread,
            acts: vec![hello, open],
        };
        if this.balance(owner)? != 1 {
            return Err(reject("invalid opening balance"));
        }
        Ok(this)
    }

    pub fn balance(&self, id: &str) -> Result<i128> {
        let d = dialect();
        let (_, rule) = escrow::rule_for(d, "close").expect("embedded control rule");
        match escrow::observe_in(d, &self.thread, rule, &self.acts) {
            Outcome::Ready(s) => Ok(*s.rights.get(&account(id)).unwrap_or(&0)),
            outcome => Err(reject(outcome.value().render())),
        }
    }

    pub fn plan(&self, signer: &str, op: &DeltaOp, hash: &DeltaHash) -> Result<Plan> {
        if self.balance(signer)? != 1 {
            return Err(Error::Unauthorised(
                "no controller right in signed ancestry".into(),
            ));
        }
        let mut fields =
            BTreeMap::from([("digest".into(), SExpr::Atom(Atom::Str(hash.0.clone())))]);
        let verb = match op {
            DeltaOp::RotateKey { key_ref, .. } => {
                fields.insert(
                    "recipient".into(),
                    SExpr::Atom(Atom::Symbol(account(key_ref))),
                );
                "handover"
            }
            DeltaOp::Deactivate
            | DeltaOp::AddVerificationMethod { .. }
            | DeltaOp::RevokeVerificationMethod { .. } => "close",
            DeltaOp::AddServiceEndpoint { .. }
            | DeltaOp::RemoveServiceEndpoint { .. }
            | DeltaOp::SetAlsoKnownAs { .. }
            | DeltaOp::SetDocumentData { .. }
            | DeltaOp::RevokeCredential { .. } => "write",
        };
        if verb != "write" {
            fields.insert("amount".into(), SExpr::Atom(Atom::Num(1)));
        }
        let agent = AgentKey(account(signer));
        let msg = intend(&self.instance()?, &agent, verb, fields.clone()).map_err(reject)?;
        let act = Act::from_message(msg, &agent.0).map_err(reject)?;
        Ok(Plan {
            agent,
            verb,
            fields,
            act,
        })
    }

    fn instance(&self) -> Result<Instance<'_>> {
        Instance::new(dialect(), ThreadId(self.thread.clone()), &self.acts).map_err(reject)
    }

    pub fn reserve<G: IssuanceGate>(&self, plan: Plan, gate: &mut G) -> Result<()> {
        if plan.verb != "write" {
            escrow::issue(&self.instance()?, &plan.agent, plan.verb, plan.fields, gate)
                .map_err(reject)?;
        }
        Ok(())
    }

    pub fn conflict(&self, prior: &Act, plan: &Plan) -> Error {
        let mut combined = self.after(plan);
        combined.acts.push(prior.clone());
        match combined.balance(&prior.signer) {
            Err(e) => e,
            Ok(_) => reject("two distinct spends of one control predecessor"),
        }
    }

    pub fn after(&self, plan: &Plan) -> Self {
        let mut next = self.clone();
        next.acts.push(plan.act.clone());
        next
    }
}

pub(super) struct Plan {
    agent: AgentKey,
    verb: &'static str,
    fields: BTreeMap<String, SExpr>,
    pub(super) act: Act,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn handover() {
        let h = DeltaHash("a".repeat(64));
        let c = Counter::open(&h, "a", &BTreeSet::from(["a".into(), "b".into()])).unwrap();
        let p = c
            .plan(
                "a",
                &DeltaOp::RotateKey {
                    seq: 1,
                    key_ref: "b".into(),
                },
                &h,
            )
            .unwrap();
        assert_eq!(c.after(&p).balance("b").unwrap(), 1);
    }
}
