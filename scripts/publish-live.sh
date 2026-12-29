#!/usr/bin/env bash
# Freeharbour live publish: run a Freenet network node on this box, publish
# all contracts (incl. social + pointer) + the UI web container, and verify readback.
#
# This is an OPERATOR script for Christian's SSD boxes. It publishes to the
# LIVE Freenet network. It is never run by CI and was not run from the
# build VM. Read docs/LIVE-PUBLISH.md first.
#
# One command (after `freeharbour init` and at least one `freeharbour push`):
#   scripts/publish-live.sh --yes
#
# Safety properties:
#   * The node client API (port 7509) is bound to 127.0.0.1 ONLY. Anything
#     that can reach 7509 can read/modify contract state, identities and
#     keys. NEVER expose 7509 publicly, never port-forward it, never put
#     it behind a public reverse proxy. Seed peers expose UDP 31337 only.
#   * If a node is already listening on 7509 bound to a non-loopback
#     address, this script aborts.
#   * No secrets are printed or copied: only owner_id/public_key are read
#     from identity.json. The website signing key stays where fdev puts it
#     (~/.config/freenet/website-keys/); back it up, never commit it.
#   * --dry-run builds the plan (params/states/contract ids) and publishes
#     nothing, starts no node.
#
# Environment:
#   FREEHARBOUR_HOME       default ~/.freeharbour (identity + local registry)
#   FREEHARBOUR_OUT        default $FREEHARBOUR_HOME/live-publish (plan/manifest/logs)
#   FREENET_BIN, FDEV_BIN  default: freenet / fdev from PATH (~/.local/bin added)
#   WS_API_PORT            default 7509 (loopback only, see above)
#   NETWORK_PORT           default 31337 (UDP; open inbound for a seed peer)
#   FREEHARBOUR_GATEWAY=1  run as a gateway/seed peer; also requires
#                          PUBLIC_NETWORK_ADDRESS and PUBLIC_NETWORK_PORT
#   FREEHARBOUR_GATEWAY_PEERS  extra "--gateway ip:port,pubkey" entries,
#                          space-separated, passed through to freenet
set -euo pipefail

YES=0; DRY_RUN=0; SKIP_BUILD=0; SKIP_UI=0
for arg in "$@"; do
  case "$arg" in
    --yes) YES=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --skip-build) SKIP_BUILD=1 ;;
    --skip-ui) SKIP_UI=1 ;;
    -h|--help) sed -n '2,40p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg (try --help)" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
FREEHARBOUR_HOME="${FREEHARBOUR_HOME:-$HOME/.freeharbour}"
OUT="${FREEHARBOUR_OUT:-$FREEHARBOUR_HOME/live-publish}"
WS_API_PORT="${WS_API_PORT:-7509}"
NETWORK_PORT="${NETWORK_PORT:-31337}"
FREENET_BIN="${FREENET_BIN:-freenet}"
FDEV_BIN="${FDEV_BIN:-fdev}"
mkdir -p "$OUT/params" "$OUT/states" "$OUT/readback"
MANIFEST="$OUT/live-publish.json"
PLAN="$OUT/plan.tsv"

log() { printf '[publish-live] %s\n' "$*"; }
die() { printf '[publish-live] ERROR: %s\n' "$*" >&2; exit 1; }

command -v python3 >/dev/null || die "python3 is required"
[ -f "$FREEHARBOUR_HOME/identity.json" ] || die \
  "no identity at $FREEHARBOUR_HOME/identity.json — run: cargo build --release -p freeharbour-cli && ./target/release/freeharbour init --name <you> && ./target/release/freeharbour push examples/tiny-model --slug tiny-model"

# ------------------------------------------------------------------ build
if [ "$SKIP_BUILD" -eq 0 ]; then
  command -v cargo >/dev/null || die "cargo not found (install Rust, or use --skip-build with prebuilt WASM)"
  log "building contracts (wasm32-unknown-unknown, --features contract) + CLI"
  for pkg in profile repo registry chunk curator social pointer; do
    cargo build --release --target wasm32-unknown-unknown --features contract \
      -p "freeharbour-contract-$pkg"
  done
  cargo build --release -p freeharbour-cli
fi
for pkg in profile repo registry chunk curator social pointer; do
  wasm="target/wasm32-unknown-unknown/release/freeharbour_contract_${pkg}.wasm"
  [ -f "$wasm" ] || die "missing $wasm — build first (drop --skip-build)"
done

# ------------------------------------------------- plan: params + states
# Emits plan.tsv rows: name <TAB> wasm <TAB> params-file <TAB> state-file
# State files of size 0 mean "publish uninitialized" (no --state flag):
# profile/curator need signed states the CLI cannot mint yet, and empty
# state validates as uninitialized in every contract.
log "generating contract params/states in $OUT"
FREEHARBOUR_HOME="$FREEHARBOUR_HOME" OUT="$OUT" ROOT="$ROOT" FH_CLI="$ROOT/target/release/freeharbour" python3 - <<'PY'
import hashlib, json, os, re, subprocess, sys
from pathlib import Path

home, out, root = Path(os.environ["FREEHARBOUR_HOME"]), Path(os.environ["OUT"]), Path(os.environ["ROOT"])
identity = json.loads((home / "identity.json").read_text())
owner_id, public_key = identity["owner_id"], identity["public_key"]  # never the secret
registry_path = home / "registry.json"
listings = {}
if registry_path.exists():
    listings = json.loads(registry_path.read_text()).get("listings", {})

HEX64 = re.compile(r"^[0-9a-f]{64}$")
def publishable(listing):
    # Registry/repo contracts reject any manifest file without a hex64
    # sha256 (e.g. HF-imported non-LFS files). Publishing such a listing
    # would fail state validation, so skip it loudly instead.
    return all(HEX64.match(f.get("sha256", "")) for f in listing["manifest"]["files"])

valid, skipped = {}, []
for repo_id, listing in sorted(listings.items()):
    (valid.__setitem__(repo_id, listing) if publishable(listing) else skipped.append(repo_id))
    if repo_id in valid and not listing.get("pow"):
        print(f"[publish-live] WARNING: {repo_id} has no proof-of-work stamp "
              "(pre-PoW listing); the registry contract will drop it. Re-push it "
              "with the current CLI to mint a stamp + seq.", file=sys.stderr)
for repo_id in skipped:
    print(f"[publish-live] WARNING: skipping {repo_id}: some files have no sha256 "
          "(HF non-LFS import); registry/repo contracts would reject it", file=sys.stderr)

rows = []
def add(name, pkg, params, state):
    # params may be a raw string: key derivation hashes the exact bytes,
    # so registry/repo/social params must match the contract crates'
    # to_bytes() field order, NOT sorted JSON.
    pfile = out / "params" / f"{name}.json"
    sfile = out / "states" / f"{name}.json"
    pfile.write_text(params if isinstance(params, str)
                     else json.dumps(params, separators=(",", ":"), sort_keys=True))
    sfile.write_bytes(b"" if state is None else
                      json.dumps(state, separators=(",", ":"), sort_keys=True).encode())
    rows.append((name, f"target/wasm32-unknown-unknown/release/freeharbour_contract_{pkg}.wasm",
                 str(pfile), str(sfile)))

def cli_json(*argv):
    cli = os.environ.get("FH_CLI", "")
    if cli and Path(cli).exists():
        env = dict(os.environ, FREEHARBOUR_HOME=str(home))
        out = subprocess.run([cli, *argv], capture_output=True, text=True, env=env)
        if out.returncode == 0 and out.stdout.strip():
            return json.loads(out.stdout)
        print(f"[publish-live] WARNING: CLI {' '.join(argv)} failed: {out.stderr.strip()}", file=sys.stderr)
    return None

profile_state = cli_json("sign-profile")
curator_state = cli_json("sign-curator")
add("profile", "profile", {"owner_id": owner_id, "public_key": public_key}, profile_state)
add("curator", "curator", {"curator_id": owner_id, "public_key": public_key}, curator_state)

if valid:
    for repo_id, listing in valid.items():
        slug = listing["slug"]
        branches = {}
        bp = cli_json("sign-branch", "--repo", repo_id, "--rev", listing["latest_rev"],
                      "--counter", str(listing.get("updated_unix", 1)))
        if bp: branches["main"] = bp
        add(f"repo-{slug}", "repo",
            '{"repo_id":%s,"owner_id":%s,"public_key":%s}' % (
                json.dumps(repo_id), json.dumps(listing["owner_id"]),
                json.dumps(listing["public_key"])),
            {"repo_id": repo_id,
             "versions": {listing["latest_rev"]: listing["manifest"]},
             "branches": branches, "tombstones": {}})
        # SocialParams::to_bytes order: repo_id, pow_bits (default 14), sig_version omitted at 1.
        add(f"social-{slug}", "social",
            '{"repo_id":%s,"pow_bits":14}' % json.dumps(repo_id), None)
else:
    print("[publish-live] WARNING: no publishable listings in local registry; "
          "publishing an uninitialized repo instance for slug 'tiny-model'. "
          "Push a model first for a meaningful repo/registry state.", file=sys.stderr)
    add("repo-tiny-model", "repo",
        '{"repo_id":%s,"owner_id":%s,"public_key":%s}' % (
            json.dumps(f"{owner_id}/tiny-model"), json.dumps(owner_id),
            json.dumps(public_key)), None)

shards = {}
for repo_id, listing in valid.items():
    shard = int(hashlib.sha256(repo_id.encode()).hexdigest()[:2], 16)
    shards.setdefault(shard, {})[repo_id] = listing
if not shards:
    shards = {0: {}}
for shard, shard_listings in sorted(shards.items()):
    # Params bytes must match RegistryParams::for_repo exactly (key
    # derivation hashes them): {"shard":N,"shard_version":1,"pow_bits":16}
    # in crate field order (common DEFAULT_REGISTRY_POW_BITS=16).
    add(f"registry-shard-{shard}", "registry",
        '{"shard":%d,"shard_version":1,"pow_bits":16}' % shard,
        {"listings": shard_listings})

tiny = (root / "examples" / "tiny-model" / "model.safetensors").read_bytes()
chunk_sha = hashlib.sha256(tiny).hexdigest()
add("chunk-tiny-model", "chunk", {"sha256": chunk_sha},
    {"sha256": chunk_sha, "data_hex": tiny.hex()})

(out / "plan.tsv").write_text("".join("\t".join(r) + "\n" for r in rows))
print(f"[publish-live] plan: {len(rows)} contract instance(s), "
      f"{len(valid)} publishable listing(s), {len(skipped)} skipped")
PY

# Contract ids are a pure function of code+params: compute before publish.
: > "$OUT/contract-ids.tsv"
while IFS=$'\t' read -r name wasm params state; do
  if command -v "$FDEV_BIN" >/dev/null; then
    key="$("$FDEV_BIN" get-contract-id --code "$wasm" --parameters "$params" | tr -d '[:space:]')"
  else
    key="(fdev not installed)"
  fi
  printf '%s\t%s\n' "$name" "$key" >> "$OUT/contract-ids.tsv"
  log "  $name -> $key"
done < "$PLAN"


# ------------------------------------------------------------- pointer
# Stable signpost: pointer params are just the owner key, its code never
# changes, so its address never changes. Record points at current
# registry/curator/social addresses; previous manifest keys become legacy.
if [ -x "$ROOT/target/release/freeharbour" ]; then
  FREEHARBOUR_HOME="$FREEHARBOUR_HOME" "$ROOT/target/release/freeharbour" pointer params \
    --out "$OUT/params/pointer.json"
  seq_file="$OUT/pointer-sequence"
  seq=$(( $(cat "$seq_file" 2>/dev/null || echo 0) + 1 )); echo "$seq" > "$seq_file"
  shard_args=(); curator_key=""; social_key=""; legacy_args=()
  while IFS=$'\t' read -r name key; do
    case "$name" in
      registry-shard-*) shard_args+=(--shard "${name#registry-shard-}=$key") ;;
      curator) curator_key="$key" ;;
      social-*) [ -z "$social_key" ] && social_key="$key" ;;
    esac
  done < "$OUT/contract-ids.tsv"
  if [ -f "$MANIFEST" ]; then
    while read -r old; do [ -n "$old" ] && legacy_args+=(--legacy "$old"); done < <(
      python3 -c "import json,sys; print('\n'.join(json.load(open(sys.argv[1])).get('contracts',{}).values()))" "$MANIFEST" 2>/dev/null || true)
  fi
  FREEHARBOUR_HOME="$FREEHARBOUR_HOME" "$ROOT/target/release/freeharbour" pointer sign \
    --sequence "$seq" --version "0.3.0" "${shard_args[@]}" \
    --curator "$curator_key" ${social_key:+--social "$social_key"} \
    "${legacy_args[@]}" --note "publish-live $(date -u +%FT%TZ)" \
    --out "$OUT/states/pointer.json"
  printf 'pointer\ttarget/wasm32-unknown-unknown/release/freeharbour_contract_pointer.wasm\t%s\t%s\n' \
    "$OUT/params/pointer.json" "$OUT/states/pointer.json" >> "$PLAN"
  if command -v "$FDEV_BIN" >/dev/null; then
    pkey="$("$FDEV_BIN" get-contract-id --code target/wasm32-unknown-unknown/release/freeharbour_contract_pointer.wasm --parameters "$OUT/params/pointer.json" | tr -d '[:space:]')"
  else pkey="(fdev not installed)"; fi
  printf 'pointer\t%s\n' "$pkey" >> "$OUT/contract-ids.tsv"
  log "  pointer -> $pkey (sequence $seq; stable signpost, record this address)"
else
  log "WARNING: CLI binary missing; pointer not in plan (build without --skip-build)"
fi


# ------------------------------------------------------------- UI config
# G-5: the published UI must know where the contracts live, or it shows
# demo data. freeharbour-config.json (read by ui/src/freenet.js) pins the
# pointer contract (stable signpost) plus direct shard/curator/social
# addresses as fallback. Written to $OUT always; copied into ui/dist
# after the UI build below.
OUT="$OUT" python3 - <<'PY'
import json, os
from pathlib import Path
out = Path(os.environ["OUT"])
ids = {}
for line in (out / "contract-ids.tsv").read_text().splitlines():
    if "\t" in line:
        name, key = line.split("\t", 1)
        ids[name] = key
config = {
    "pointer": ids.get("pointer", ""),
    "registry_shards": {
        name.removeprefix("registry-shard-"): key
        for name, key in sorted(ids.items()) if name.startswith("registry-shard-")
    },
    "curator_address": ids.get("curator", ""),
    "social_address": next((k for n, k in sorted(ids.items()) if n.startswith("social-")), ""),
    "profile_address": ids.get("profile", ""),
}
(out / "freeharbour-config.json").write_text(json.dumps(config, indent=2) + "\n")
print(f"[publish-live] UI config: {out / 'freeharbour-config.json'} "
      f"(pointer={config['pointer'] or 'MISSING'}, {len(config['registry_shards'])} shard(s))")
PY

if [ "$DRY_RUN" -eq 1 ]; then
  log "dry-run: plan in $PLAN, ids in $OUT/contract-ids.tsv, UI config in $OUT/freeharbour-config.json — nothing published, no node started"
  exit 0
fi

# ------------------------------------------------------------- confirm
if [ "$YES" -ne 1 ]; then
  [ -t 0 ] || die "refusing to publish non-interactively without --yes"
  printf 'Publish %s contract instance(s) + UI to the LIVE Freenet network from this box? [y/N] ' \
    "$(wc -l < "$PLAN" | tr -d ' ')"
  read -r reply
  case "$reply" in y|Y|yes|YES) ;; *) die "aborted by operator" ;; esac
fi

command -v "$FREENET_BIN" >/dev/null || die "$FREENET_BIN not found — install Freenet 1.0 from freenet.org first"
command -v "$FDEV_BIN" >/dev/null || die "$FDEV_BIN not found — install Freenet 1.0 (ships fdev) from freenet.org first"

# ------------------------------------------------------------------ node
node_up() { curl -fsS -m 3 "http://127.0.0.1:${WS_API_PORT}/" >/dev/null 2>&1; }
if node_up; then
  log "node already answering on 127.0.0.1:${WS_API_PORT}; reusing it"
  if command -v ss >/dev/null; then
    if ss -ltn "sport = :${WS_API_PORT}" | awk 'NR>1 {print $4}' | grep -Eq '^(0\.0\.0\.0|\[::\]|\*):'; then
      die "port ${WS_API_PORT} is bound to a NON-loopback address. That exposes full node control (state + keys) to the network. Fix the bind to 127.0.0.1 and re-run."
    fi
  fi
else
  args=(network --ws-api-address 127.0.0.1 --ws-api-port "$WS_API_PORT"
        --network-port "$NETWORK_PORT")
  if [ "${FREEHARBOUR_GATEWAY:-0}" = "1" ]; then
    [ -n "${PUBLIC_NETWORK_ADDRESS:-}" ] && [ -n "${PUBLIC_NETWORK_PORT:-}" ] || die \
      "FREEHARBOUR_GATEWAY=1 requires PUBLIC_NETWORK_ADDRESS and PUBLIC_NETWORK_PORT"
    args+=(--is-gateway --public-network-address "$PUBLIC_NETWORK_ADDRESS"
           --public-network-port "$PUBLIC_NETWORK_PORT")
    log "starting as GATEWAY/seed peer (public ${PUBLIC_NETWORK_ADDRESS}:${PUBLIC_NETWORK_PORT}, UDP ${NETWORK_PORT} must be open inbound; ${WS_API_PORT} stays loopback-only)"
  else
    log "starting Freenet network node (API 127.0.0.1:${WS_API_PORT} loopback-only, UDP ${NETWORK_PORT})"
  fi
  # shellcheck disable=SC2206
  [ -n "${FREEHARBOUR_GATEWAY_PEERS:-}" ] && args+=(${FREEHARBOUR_GATEWAY_PEERS})
  nohup "$FREENET_BIN" "${args[@]}" >> "$OUT/freenet-node.log" 2>&1 &
  echo $! > "$OUT/freenet-node.pid"
  log "node pid $(cat "$OUT/freenet-node.pid"), log $OUT/freenet-node.log"
  for _ in $(seq 1 60); do node_up && break; sleep 2; done
  node_up || die "node did not answer on 127.0.0.1:${WS_API_PORT} within 120s — see $OUT/freenet-node.log"
fi
log "reminder: open UDP ${NETWORK_PORT} inbound for seed-peer reachability; keep TCP ${WS_API_PORT} closed to the public internet, always"

# ------------------------------------------------------- publish + verify
results=()
while IFS=$'\t' read -r name wasm params state; do
  key="$(awk -F'\t' -v n="$name" '$1==n{print $2}' "$OUT/contract-ids.tsv")"
  log "publishing $name ($key)"
  publish_args=(-p "$WS_API_PORT" publish --code "$wasm" --parameters "$params"
                --subscribe contract)
  [ -s "$state" ] && publish_args+=(--state "$state")
  # fdev quirk: first publish of a contract can fail with "Unexpected
  # contract response: update notification" even though it landed; the
  # retry then succeeds and readback below is the real verification.
  if ! "$FDEV_BIN" "${publish_args[@]}" 2>&1 | tee "$OUT/readback/${name}.publish.log"; then
    if grep -q 'update notification' "$OUT/readback/${name}.publish.log"; then
      log "fdev update-notification quirk on $name; retrying once"
      "$FDEV_BIN" "${publish_args[@]}" 2>&1 | tee -a "$OUT/readback/${name}.publish.log"
    else
      die "publish failed for $name — see $OUT/readback/${name}.publish.log"
    fi
  fi

  readback="$OUT/readback/${name}.state"
  if "$FDEV_BIN" -p "$WS_API_PORT" execute get "$key" -o "$readback" \
       > "$OUT/readback/${name}.get.log" 2>&1; then
    if [ -s "$state" ]; then
      python3 - "$state" "$readback" "$name" <<'PY' || die "readback mismatch (see above)"
import json, sys
want = json.load(open(sys.argv[1]))
raw = open(sys.argv[2], "rb").read()
try:
    got = json.loads(raw)
except Exception as exc:
    print(f"[publish-live] ERROR: {sys.argv[3]} readback is not JSON ({exc}): {raw[:200]!r}", file=sys.stderr)
    raise SystemExit(1)
if got != want:
    print(f"[publish-live] ERROR: {sys.argv[3]} readback JSON differs from published state", file=sys.stderr)
    raise SystemExit(1)
print(f"[publish-live] readback OK: {sys.argv[3]} ({len(raw)} bytes, JSON-identical)")
PY
    else
      log "readback: $name returned $(wc -c < "$readback" | tr -d ' ') byte(s) (published uninitialized; signed state comes later via CLI/delegate)"
    fi
  else
    if [ -s "$state" ]; then
      die "readback GET failed for $name — see $OUT/readback/${name}.get.log"
    fi
    log "WARNING: readback GET failed for uninitialized $name (see $OUT/readback/${name}.get.log); continuing"
  fi
  results+=("$name $key")
done < "$PLAN"

# -------------------------------------------------------------------- UI
ui_result="skipped"
if [ "$SKIP_UI" -eq 0 ]; then
  command -v npm >/dev/null || die "npm not found (needed to build the UI; or use --skip-ui)"
  log "building UI and publishing it as a Freenet website (web container)"
  (cd ui && npm run build)
  cp "$OUT/freeharbour-config.json" ui/dist/freeharbour-config.json
  log "injected ui/dist/freeharbour-config.json (pointer + shard addresses; UI reads live contracts, not demo data)"
  if ! "$FDEV_BIN" website list 2>/dev/null | grep -q freeharbour; then
    "$FDEV_BIN" website init freeharbour
    log "created website signing key 'freeharbour' (~/.config/freenet/website-keys/) — BACK IT UP offline; losing it loses the site address"
  fi
  "$FDEV_BIN" -p "$WS_API_PORT" website publish --key freeharbour ui/dist \
    2>&1 | tee "$OUT/readback/ui-website.publish.log"
  ui_result="published (see readback/ui-website.publish.log for the site key/URL)"
  log "verify the UI in a browser through your local node before announcing anything"
fi

# --------------------------------------------------------------- manifest
OUT="$OUT" WS_API_PORT="$WS_API_PORT" NETWORK_PORT="$NETWORK_PORT" \
UI_RESULT="$ui_result" python3 - <<'PY'
import json, os
from pathlib import Path
out = Path(os.environ["OUT"])
contracts = {}
for line in (out / "contract-ids.tsv").read_text().splitlines():
    name, key = line.split("\t")
    contracts[name] = key
manifest = {
    "contracts": contracts,
    "ui": os.environ["UI_RESULT"],
    "node": {"ws_api": f"127.0.0.1:{os.environ['WS_API_PORT']} (loopback only — never expose)",
             "network_udp_port": int(os.environ["NETWORK_PORT"])},
    "note": "Contract keys change if WASM or params change. Record these in the "
            "legacy-WASM/pointer registry before announcing; see docs/LIVE-PUBLISH.md.",
}
(out / "live-publish.json").write_text(json.dumps(manifest, indent=2) + "\n")
print(json.dumps(manifest, indent=2))
PY
log "done. Manifest: $MANIFEST"
log "next: second seed peer on the other box (same script), subscribe/pin from both, then Atlas/announcement steps in docs/LIVE-PUBLISH.md — nothing has been announced by this script"
