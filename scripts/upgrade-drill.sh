#!/usr/bin/env bash
# Upgrade drill (LOCAL node only, never live network):
# publish registry v1 + pointer(seq1->v1), publish modified registry v2
# (different params = different address, simulating re-key), update
# pointer(seq2->v2, legacy=[v1]), fresh read via pointer lands on v2.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
PORT="${DRILL_PORT:-7511}"
WORK="$(mktemp -d)"; export FREEHARBOUR_HOME="$WORK/home"
CLI="$ROOT/target/release/freeharbour"
REG=target/wasm32-unknown-unknown/release/freeharbour_contract_registry.wasm
PTR=target/wasm32-unknown-unknown/release/freeharbour_contract_pointer.wasm
[ -x "$CLI" ] || cargo build --release -p freeharbour-cli
for p in registry pointer; do
  [ -f "target/wasm32-unknown-unknown/release/freeharbour_contract_$p.wasm" ] || \
  cargo build --release --target wasm32-unknown-unknown --features contract -p "freeharbour-contract-$p"
done
"$CLI" init --name Freeharbour >/dev/null
python3 scripts/gen-tiny-model.py >/dev/null
"$CLI" push examples/tiny-model --slug tiny-model >/dev/null

# registry states: v1 shard from listing, v2 = same listing, shard+1 params
python3 - "$WORK" <<'PY'
import hashlib, json, os, sys
from pathlib import Path
work = Path(sys.argv[1]); home = Path(os.environ["FREEHARBOUR_HOME"])
listings = json.loads((home/"registry.json").read_text())["listings"]
repo_id, listing = next(iter(listings.items()))
shard = int(hashlib.sha256(repo_id.encode()).hexdigest()[:2], 16)
for name, sh in [("v1", shard), ("v2", (shard+1) % 256)]:
    # Params bytes must match RegistryParams::for_repo exactly, crate
    # field order: {"shard":N,"shard_version":1,"pow_bits":16}.
    (work/f"reg-{name}-params.json").write_text(
        '{"shard":%d,"shard_version":1,"pow_bits":16}' % sh)
    (work/f"reg-{name}-state.json").write_text(json.dumps({"listings": {repo_id: listing}}))
(work/"shard.txt").write_text(str(shard))
PY
SHARD="$(cat "$WORK/shard.txt")"; SHARD2=$(( (SHARD+1) % 256 ))

freenet local --ws-api-address 127.0.0.1 --ws-api-port "$PORT" >"$WORK/node.log" 2>&1 &
NODE_PID=$!; trap 'kill $NODE_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do curl -fsS -m 2 "http://127.0.0.1:$PORT/" >/dev/null 2>&1 && break; sleep 1; done

pub() { # wasm params state -> key
  local key; key="$(fdev get-contract-id --code "$1" --parameters "$2" | tr -d '[:space:]')"
  fdev -p "$PORT" publish --code "$1" --parameters "$2" --subscribe contract --state "$3" >/dev/null
  echo "$key"
}
V1="$(pub "$REG" "$WORK/reg-v1-params.json" "$WORK/reg-v1-state.json")"
echo "registry v1: $V1 (shard $SHARD)"
"$CLI" pointer params --out "$WORK/ptr-params.json"
"$CLI" pointer sign --sequence 1 --version drill-v1 --shard "$SHARD=$V1" --out "$WORK/ptr1.json"
PTRKEY="$(pub "$PTR" "$WORK/ptr-params.json" "$WORK/ptr1.json")"
echo "pointer:     $PTRKEY (seq 1 -> v1)"

# v2 simulates a re-keyed contract (different code+params = new address):
# registry validation pins listings to their shard, so a shard+1 registry
# holding this listing is invalid by design. Use the curator contract as
# the stand-in upgraded contract; pointer mechanics are identical.
CUR=target/wasm32-unknown-unknown/release/freeharbour_contract_curator.wasm
[ -f "$CUR" ] || cargo build --release --target wasm32-unknown-unknown --features contract -p freeharbour-contract-curator
"$CLI" sign-curator --out "$WORK/curator-state.json"
python3 -c "import json,os; i=json.load(open(os.environ['FREEHARBOUR_HOME']+'/identity.json')); json.dump({'curator_id':i['owner_id'],'public_key':i['public_key']}, open('$WORK/curator-params.json','w'))"
V2="$(pub "$CUR" "$WORK/curator-params.json" "$WORK/curator-state.json")"
echo "upgraded contract v2 (stand-in): $V2 (re-keyed)"
"$CLI" pointer sign --sequence 2 --version drill-v2 --shard "$SHARD2=$V2" \
  --legacy "$V1" --note "upgrade drill" --out "$WORK/ptr2.json"
fdev -p "$PORT" publish --code "$PTR" --parameters "$WORK/ptr-params.json" \
  --subscribe contract --state "$WORK/ptr2.json" >/dev/null
echo "pointer updated: seq 2 -> v2, legacy includes v1"

# fresh read: follow pointer only
fdev -p "$PORT" execute get "$PTRKEY" -o "$WORK/ptr-read.json" >/dev/null
echo "--- fresh read via pointer ---"
"$CLI" pointer show "$WORK/ptr-read.json"
TARGET="$(python3 -c "import json;d=json.load(open('$WORK/ptr-read.json'));print(list(d['record']['registry_shards'].values())[0])")"
[ "$TARGET" = "$V2" ] || { echo "FAIL: pointer target $TARGET != v2 $V2"; exit 1; }
fdev -p "$PORT" execute get "$TARGET" -o "$WORK/reg-read.json" >/dev/null
python3 - "$WORK/reg-read.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); assert "curator_id" in d, d
print("contract via pointer readable, curator_id:", d["curator_id"])
PY
echo "DRILL PASS: pointer $PTRKEY seq2 -> $V2, legacy $V1 recorded"
