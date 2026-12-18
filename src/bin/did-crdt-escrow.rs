//! Offline host for the CBCL controller profile. JSON evidence goes to stdout.
//! Signing commands read exactly 32 secret bytes from stdin.
use cbcl_core::{
    escrow::{IssuanceGate, IssuanceLane},
    intend::canonical_text,
    state::Act,
};
use did_crdt::{
    core::{
        delta::{DeltaOp, SigningKey},
        escrow::{public_key, Evidence},
    },
    EscrowDocument,
};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "did-crdt-escrow init < seed
did-crdt-escrow key SUITE < seed
did-crdt-escrow issue DID SNAPSHOT GATE_DIR MILLIS OP_JSON_FILE SUITE < seed
did-crdt-escrow resolve DID SNAPSHOT
did-crdt-escrow export DID SNAPSHOT FRONTIER_JSON_FILE
did-crdt-escrow sync DID SNAPSHOT PEER_EVIDENCE
SUITE is ed25519 or secp256k1. Use one existing private gate directory per signer across all runs.";

// Each lane predecessor can be consumed once. Publish the fully synced
// candidate by atomic, no-replace hard link. An exact retry is idempotent.
struct DirectoryGate<'a>(&'a Path);
impl DirectoryGate<'_> {
    fn reserve(&self, lane: &IssuanceLane, previous: &str, act: &Act) -> Result<()> {
        let slot = serde_json::to_vec(&[
            &lane.dialect,
            &lane.thread,
            &lane.opener,
            &lane.field,
            &lane.account,
            previous,
        ])?;
        let path = self.0.join(blake3::hash(&slot).to_hex().as_str());
        let candidate = canonical_text(&act.message);
        let temporary = self
            .0
            .join(format!(".{}.{}", std::process::id(), act.address));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        let result = (|| -> Result<()> {
            file.write_all(candidate.as_bytes())?;
            file.sync_all()?;
            match fs::hard_link(&temporary, &path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if fs::read(&path)? != candidate.as_bytes() {
                        return Err("controller predecessor already consumed".into());
                    }
                }
                Err(e) => return Err(e.into()),
            }
            File::open(self.0)?.sync_all()?;
            Ok(())
        })();
        let _ = fs::remove_file(temporary);
        result
    }
}
impl IssuanceGate for DirectoryGate<'_> {
    fn compare_and_append(
        &mut self,
        lane: &IssuanceLane,
        previous: &str,
        act: &Act,
    ) -> std::result::Result<(), String> {
        self.reserve(lane, previous, act).map_err(|e| e.to_string())
    }
}

fn seed() -> Result<[u8; 32]> {
    let mut buf = Vec::new();
    std::io::stdin().take(33).read_to_end(&mut buf)?;
    buf.try_into()
        .map_err(|_| "expected exactly 32 secret bytes on stdin".into())
}

fn key(suite: &str) -> Result<SigningKey> {
    match suite {
        "ed25519" => Ok(SigningKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(
            &seed()?,
        ))),
        "secp256k1" => Ok(SigningKey::Secp256k1(k256::ecdsa::SigningKey::from_slice(
            &seed()?,
        )?)),
        _ => Err("unsupported signing suite".into()),
    }
}

fn load(path: &str) -> Result<Evidence> {
    Ok(serde_json::from_reader(File::open(path)?)?)
}
fn emit(value: &impl serde::Serialize) -> Result<()> {
    serde_json::to_writer_pretty(std::io::stdout().lock(), value)?;
    println!();
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "--help" => {
            println!("{HELP}");
            Ok(())
        }
        [cmd] if cmd == "init" => {
            let d = EscrowDocument::new(&ed25519_dalek::SigningKey::from_bytes(&seed()?))?;
            emit(&d.evidence(&[])?)
        }
        [cmd, suite] if cmd == "key" => emit(&public_key(&key(suite)?)),
        [cmd, did, file, rest @ ..] => {
            let mut d = EscrowDocument::restore(&did.parse()?, load(file)?)?;
            match (cmd.as_str(), rest) {
                ("issue", [dir, ms, operation, suite]) => {
                    let op: DeltaOp = serde_json::from_reader(File::open(operation)?)?;
                    d.issue(
                        op,
                        ms.parse()?,
                        &key(suite)?,
                        &mut DirectoryGate(Path::new(dir)),
                    )?;
                }
                ("resolve", []) => {
                    return emit(
                        &json!({"controller":d.controller()?,"frontier":d.frontier(),"resolution":d.resolve()?}),
                    )
                }
                ("export", [heads]) => {
                    return emit(
                        &d.evidence(&serde_json::from_reader::<_, Vec<_>>(File::open(heads)?)?)?,
                    )
                }
                ("sync", [other]) => {
                    d.sync(load(other)?)?;
                }
                _ => return Err(HELP.into()),
            }
            emit(&d.evidence(&[])?)
        }
        _ => Err(HELP.into()),
    }
}
