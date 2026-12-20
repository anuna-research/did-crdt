# One transferable DID controller with CBCL 0.3.1

Use `EscrowDocument` when one signing key at a time should control a DID.
The controller can register a new key, transfer the right, and let the recipient
retire the old key. Other verification methods can remain in the resolved
document without gaining control.

The [dialect](../src/core/escrow/control.cbcl) uses the published
`cbcl-core` and `cbcl-parser` 0.3.1 crates. The
[host](../src/core/escrow/mod.rs) supplies DID policy and authentication as in
the [CBCL guide](https://cbcl-docs.anuna.io/v0.3.1/authority/index.html).
No changes to CBCL or dependency on issue #57 are required.

## Try it

Run these commands from the repository root. The demo uses temporary files and
fresh keys. It also checks an exact retry and a conflicting spend after restart.

```sh
cargo build --locked --bin did-crdt-escrow
python3 scripts/test_escrow_cli.py
cargo test --locked --features service --test escrow
```

For a manual transfer, the following shell example needs OpenSSL and jq. Keep
the seed files and the gate directory private. Always write output to a fresh
file and check the command succeeded before replacing any earlier snapshot.

```sh
set -eu
umask 077
bin="$PWD/target/debug/did-crdt-escrow"
work=$(mktemp -d)
cd "$work"
mkdir gate
openssl rand 32 > alice.seed
openssl rand 32 > bob.seed
"$bin" init < alice.seed > genesis.json
did=$(jq -r .genesis.did genesis.json)
bob=$("$bin" key ml-dsa-87 < bob.seed | jq -r .)
jq -n --arg id "$did#bob" --arg pk "$bob" \
  '{type:"add_verification_method", id:$id, public_key_multibase:$pk}' > add.json
"$bin" issue "$did" genesis.json gate 1 add.json ml-dsa-87 < alice.seed > registered.json
jq -n --arg id "$did#bob" '{type:"rotate_key",seq:1,key_ref:$id}' > rotate.json
"$bin" issue "$did" registered.json gate 2 rotate.json ml-dsa-87 < alice.seed > rotated.json
echo '{"type":"set_document_data","key":"name","value":"Bob"}' > update.json
"$bin" issue "$did" rotated.json gate 3 update.json ml-dsa-87 < bob.seed > updated.json
"$bin" resolve "$did" updated.json
```

The integer argument is wall time in milliseconds. The example uses fixed
values for reproducibility. Use the same snapshot, operation, time and key for
a retry. ML-DSA-87 can produce different signature bytes for the same signed
operation. The delta hash and resolved frontier stay the same. Keep the
inputs until publication succeeds. The CLI reads
32 raw secret bytes from stdin. Genesis and successor keys use `ML-DSA-87`.

## How authority is checked

| Signed operation | CBCL operation and DID rule |
| --- | --- |
| Genesis | A signed ML-DSA-87 root opens a thread with one right. The DID seed commits to the profile version and canonical dialect hash. |
| Add or revoke a verification method | Spend the old right with `close`. Open a new thread keyed by the signed change's hash with the updated cast. The same controller starts with one right. Other accounts start at zero. Retired identifiers and key material cannot be reused. |
| Rotate | Transfer one right to a different registered account with `handover`. Rotation sequence numbers must increase. |
| Update data or aliases, add/remove services or revoke a credential | Admit a `write` only if the signer owns the right at the signed parents. The balance stays unchanged. |
| Deactivate | Spend the right with `close` and leave the instance closed permanently. |

The host authenticates signed JSON deltas and reconstructs CBCL acts
deterministically. The thread commits to the opening delta. Each subsequent
act includes the delta digest. No independent CBCL message is accepted from
the wire. The host uses `intend` for protocol and shape checks, `observe_in`
for balances and `escrow::issue` for local spend reservations. The ordinary
write check and transition between fixed casts are host rules. Each counter
has an empty issuer set. A single right across successive threads depends on
validating the closing evidence before deriving the next opening.

Every delta indexes the latest control transition in its ancestry. Control
transitions must form one chain, so the greatest parent index identifies the
causal balance. An earlier controller's concurrent write remains admissible.
A descendant of the transfer signed by that earlier controller fails. A
missing parent requires retransmission. Two valid spends from one predecessor
produce a CBCL owner fork. Resolution and issuance stop on discovery. Reusing
the same signer timestamp for incompatible metadata values or service dots
also stops resolution.

## Exchange and storage

With the existing HTTP service running, submit the signed evidence from the
example. Pin the expected DID independently when receiving third-party data.

```sh
url="http://127.0.0.1:8080/escrow/$did"
curl -fsS -H 'Content-Type: application/json' --data-binary @updated.json "$url"
curl -fsS "$url"
curl -fsS -H 'Content-Type: application/json' --data '[]' "$url/export" > copy.json
"$bin" resolve "$did" copy.json
```

- `POST /escrow/:did` creates a verified replica or syncs signed evidence.
  It returns the resulting frontier. The server never needs private keys.
- `GET /escrow/:did` returns the controller, frontier and resolution.
- `POST /escrow/:did/export` takes an array of known frontier hashes. Send
  `[]` for a full snapshot. Apply an incremental response with
  `did-crdt-escrow sync DID SNAPSHOT PEER_EVIDENCE`.

HTTP replicas live in memory for the lifetime of the router. Save snapshots
for restart. The existing native DID routes, blob store and iroh gossip remain
separate. Existing native DIDs have a different genesis derivation.

## Operational limits

All signers of a shared account must use the same durable issuance gate. The
CLI reserves a successor per lane and predecessor with an atomic hard link
and file and directory sync. Use a trusted local directory on a filesystem
supporting those operations. Independent gate directories cannot prevent
equivocation. After a fork, preserve both inputs for investigation. The CLI
rejects conflicting evidence and leaves its input snapshots untouched.

There is no unilateral recovery from a lost controller key. Rotate before
revoking it. A compromised signer can still reference a pre-transfer history.
Neither escrow nor signatures prove that no competing history exists.
The implementation retains full evidence and control history. Replay costs
grow with history and roster size. No distributed issuance service, automatic
compaction or production capacity guarantee is included.
