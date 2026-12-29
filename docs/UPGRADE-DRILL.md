# Upgrade drill — pointer contract

## Why
A contract address is a fingerprint of its code + params. Any code change
re-keys it. The pointer contract is the stable signpost: its code never
changes, params are just the owner key, and only owner-signed records
(sequence increasing) can redirect it. Legacy addresses are individually
owner-signed and union append-only, so old addresses stay recorded.

## Run it (local node only)
```sh
scripts/upgrade-drill.sh
```
Publishes registry v1 + pointer(seq 1 → v1) to a local Freenet node,
publishes a re-keyed stand-in v2 contract, updates pointer
(seq 2 → v2, legacy = [v1]), then fresh-reads via the pointer only and
asserts it lands on v2. Note: a shard+1 registry holding a listing is
invalid by design (listings pin to their shard), so v2 uses the curator
contract as the re-keyed stand-in; pointer mechanics are identical.

## Real run, Dec 29, 2026 (local node, this repo)
```
registry v1: CwBQcS7KcKFPEEmuLRTEsbDnat7Lz4PP6Ao1qB17ehwx (shard 107)
pointer:     DSkcD3vUKdDFtnoP31xufjLy9SYZXoHrNmzH7JJyyLcw (seq 1 -> v1)
upgraded contract v2 (stand-in): Cxj1vbhXELT1n5PKBmUhe2r3QVSnbckLVy3KkRCAHFHg (re-keyed)
pointer updated: seq 2 -> v2, legacy includes v1
--- fresh read via pointer ---
sequence: 2
version: drill-v2
registry shard 108: Cxj1vbhXELT1n5PKBmUhe2r3QVSnbckLVy3KkRCAHFHg
legacy: CwBQcS7KcKFPEEmuLRTEsbDnat7Lz4PP6Ao1qB17ehwx
contract via pointer readable
DRILL PASS
```
First attempt failed honestly: shard+1 registry state was rejected
("not valid") — that validation is correct behaviour, drill adjusted.

## Operator procedure for a real upgrade
1. Publish new contract version; note its address.
2. `freeharbour pointer sign --sequence <old+1> --shard N=<new> --legacy <old> ...`
   (publish-live.sh does this automatically; previous manifest keys
   become legacy, sequence increments from `live-publish/pointer-sequence`).
3. Publish pointer state to the same pointer address.
4. Fresh machine: read pointer, follow it, verify. Keep old contract
   subscribed until traffic moves.
