// Freenet 1.0 node client — real read path over the node's WebSocket API.
//
// The node API (ws://127.0.0.1:7509 by default) speaks FlatBuffers
// (freenet-stdlib 0.12.4 `ClientRequest` / `HostResponse`), not JSON —
// but ONLY when the socket asks for it: `encodingProtocol=flatbuffers`.
// `encodingProtocol=native` is bincode (what the Rust CLI uses); sending
// FlatBuffers frames on a native socket gets a bincode error reply the
// decoder below cannot read, so every GET silently failed (Dec 29 2026
// live publish: node connected, registry never loaded, demo fallback).
// This module hand-rolls the small subset Freeharbour needs, zero
// dependencies, so it stays gateway-CSP safe:
//
//   * Contract GET   ClientRequest{ContractRequest{Get{key}}}
//                    -> HostResponse{ContractResponse{GetResponse{state}}}
//                       or NotFound
//   * Delegate msg   ClientRequest{DelegateRequest{ApplicationMessages}}
//                    -> HostResponse{DelegateResponse{values}} where a
//                       value is an ApplicationMessage (the delegate's
//                       JSON reply) or a RequestUserInput (the node asks
//                       the user to approve/deny — see delegate gating)
//
// Registry discovery goes through the pointer contract when configured:
// config.pointer is the pinned pointer contract instance id; its state
// (PointerState JSON) names the current registry shard + curator
// addresses, so contracts can be re-keyed without changing the UI.
// Config comes from `freeharbour-config.json` next to the UI (written at
// publish time) or an inline object; shape:
//   { ws_url?, pointer?, registry_shards?: {"0": "<instance id>", ...},
//     curators?: [{id, label, address}], curator_address?,
//     delegate?: {key, code_hash, params?} }   // base58 key/code_hash
// With no config the client only probes node status and the app falls
// back to HTTP (/registry.json from the CLI) then bundled demo data.
//
// Publishing from the browser is deliberately NOT wired: the delegate
// can sign (with user confirmation, origin-allowlisted), but building a
// canonical signed listing + contract update in-page is not implemented,
// so signAndPublish() reports that plainly instead of faking success.

export const FREENET_WS_URL =
  'ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=flatbuffers';

/** True when publish-time config pins live contracts (pointer/shards). */
export function hasLiveConfig(config = {}) {
  return Boolean(config.pointer || config.registry_shards
    || config.curators || config.curator_address);
}

/**
 * HTTP registry fallbacks to try after the node read, in order.
 * With live config the legacy CLI-proxy probes (/registry.json, :8787)
 * are skipped entirely: they 404/CORS-noise the console and can never
 * be right for a published UI. Seed demo data stays as last resort.
 */
export function registryHttpAttempts(config = {}) {
  if (hasLiveConfig(config)) return [['seed', 'seed.json']];
  return [
    ['live', '/registry.json'],
    ['live', 'http://127.0.0.1:8787/registry.json'],
    ['seed', 'seed.json'],
  ];
}

// ---------- base58 (Bitcoin alphabet, as freenet-stdlib encodes ids) ----------
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function base58Decode(str) {
  const s = String(str ?? '').trim();
  if (!s) throw new Error('empty base58 string');
  let n = 0n;
  for (const ch of s) {
    const i = B58.indexOf(ch);
    if (i < 0) throw new Error(`invalid base58 character: ${ch}`);
    n = n * 58n + BigInt(i);
  }
  let hex = n === 0n ? '' : n.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  const body = hex ? Uint8Array.from(hex.match(/../g).map((h) => parseInt(h, 16))) : new Uint8Array(0);
  let zeros = 0;
  while (zeros < s.length && s[zeros] === '1') zeros++;
  const out = new Uint8Array(zeros + body.length);
  out.set(body, zeros);
  return out;
}
export function base58Encode(bytes) {
  const b = Uint8Array.from(bytes ?? []);
  let zeros = 0;
  while (zeros < b.length && b[zeros] === 0) zeros++;
  let n = 0n;
  for (const byte of b) n = n * 256n + BigInt(byte);
  let s = '';
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  return '1'.repeat(zeros) + s;
}
/** Instance id / delegate key text -> exactly 32 bytes, or throw. */
export function idBytes(text) {
  const b = base58Decode(text);
  if (b.length > 32) throw new Error(`id too long (${b.length} bytes): ${text}`);
  if (b.length === 32) return b;
  const out = new Uint8Array(32); // left-pad: base58 drops leading zeros
  out.set(b, 32 - b.length);
  return out;
}

// ---------- minimal FlatBuffers builder (tables, byte vectors, scalars) ----------
// Builds back-to-front like the reference implementation. Only what the
// two request shapes above need: u8/bool fields, byte-vector fields,
// table fields, and vectors of tables.
class FBBuilder {
  constructor() { this.bytes = []; }
  // Pad so that after writing `additional` more bytes the offset-from-end
  // is a multiple of `align` (final positions are total-offset, and the
  // finished buffer length is a multiple of 4, so this aligns objects).
  #prep(align, additional) {
    const pad = (align - ((this.bytes.length + additional) % align)) % align;
    for (let i = 0; i < pad; i++) this.bytes.push(0);
  }
  #push(bytes) { for (let i = bytes.length - 1; i >= 0; i--) this.bytes.push(bytes[i]); }
  offset() { return this.bytes.length; }
  u8(v) { this.bytes.push(v & 0xff); return this.offset(); }
  u32(v) {
    const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, true);
    this.#prep(4, 4); this.#push(b); return this.offset();
  }
  i32(v) {
    const b = new Uint8Array(4); new DataView(b.buffer).setInt32(0, v | 0, true);
    this.#prep(4, 4); this.#push(b); return this.offset();
  }
  byteVector(data) {
    const b = Uint8Array.from(data);
    this.#prep(4, b.length + 4);
    for (let i = b.length - 1; i >= 0; i--) this.bytes.push(b[i]);
    return this.u32(b.length);
  }
  tableVector(offsets) {
    this.#prep(4, 4 * (offsets.length + 1));
    for (let i = offsets.length - 1; i >= 0; i--) this.#relOffset(offsets[i]);
    return this.u32(offsets.length);
  }
  #relOffset(target) {
    // Stored value = finalPos(target) - finalPos(slot)
    //              = (total - target) - (total - slotOffset) = slotOffset - target.
    const slotOffset = this.offset() + 4;
    this.i32(slotOffset - target);
  }
  /** fields: array indexed by field id; value = {kind:'u8'|'bool'|'table'|'vector', value} or null. */
  table(fields) {
    const slots = fields.map(() => 0);
    for (let i = fields.length - 1; i >= 0; i--) {
      const f = fields[i];
      if (!f) continue;
      if (f.kind === 'u8') { if (f.value !== 0) { this.u8(f.value); slots[i] = this.offset(); } }
      else if (f.kind === 'bool') { if (f.value) { this.u8(1); slots[i] = this.offset(); } }
      else { this.#prep(4, 4); this.#relOffset(f.value); slots[i] = this.offset(); }
    }
    const vtLen = 4 + fields.length * 2;
    // Table offset-from-end once vtable + soffset slot are written.
    this.#prep(4, vtLen + 4);
    const tableOffset = this.offset() + vtLen + 4;
    const fieldOffsets = slots.map((s) => (s ? tableOffset - s : 0));
    const tableLen = tableOffset - Math.min(...slots.filter(Boolean), tableOffset);
    for (let i = fieldOffsets.length - 1; i >= 0; i--) {
      this.bytes.push((fieldOffsets[i] >> 8) & 0xff, fieldOffsets[i] & 0xff);
    }
    this.bytes.push((tableLen >> 8) & 0xff, tableLen & 0xff);
    this.bytes.push((vtLen >> 8) & 0xff, vtLen & 0xff);
    const vtOffset = this.offset();
    // soffset = tablePos - vtablePos = vtOffset - tableOffset (> 0:
    // vtable sits before the table in the final layout).
    this.i32(vtOffset - tableOffset);
    return this.offset();
  }
  finish(rootOffset) {
    this.#prep(4, 4);
    this.#relOffset(rootOffset);
    return Uint8Array.from(this.bytes.reverse());
  }
}
const u8f = (value) => ({ kind: 'u8', value });
const tbl = (value) => ({ kind: 'table', value });
const vec = (value) => ({ kind: 'vector', value });

// Union discriminants (freenet-stdlib 0.12.4 generated schema).
const CLIENT_CONTRACT = 1, CLIENT_DELEGATE = 2;
const CONTRACT_GET = 3;
const DELEGATE_APP_MSGS = 1;
const INBOUND_APP_MSG = 1;

/** ClientRequest{ContractRequest{Get{key:{instance:{data}}}}} as bytes. */
export function encodeGetRequest(instanceId) {
  const b = new FBBuilder();
  const data = b.byteVector(idBytes(instanceId));
  const instance = b.table([vec(data)]);                    // ContractInstanceId{data}
  const key = b.table([tbl(instance), null]);               // ContractKey{instance, code?}
  const get = b.table([tbl(key), null, null, null]);        // Get{key, fetch, subscribe, blocking}
  const contractReq = b.table([u8f(CONTRACT_GET), tbl(get)]);
  const root = b.table([u8f(CLIENT_CONTRACT), tbl(contractReq)]);
  return b.finish(root);
}

/** ClientRequest{DelegateRequest{ApplicationMessages{key, params, inbound[]}}} */
export function encodeDelegateMessage({ key, codeHash, params = new Uint8Array(0), payload }) {
  const b = new FBBuilder();
  const payloadVec = b.byteVector(payload);
  const contextVec = b.byteVector(new Uint8Array(0));
  const appMsg = b.table([vec(payloadVec), vec(contextVec), null]); // ApplicationMessage
  const inbound = b.table([u8f(INBOUND_APP_MSG), tbl(appMsg)]);     // InboundDelegateMsg
  const inboundVec = b.tableVector([inbound]);
  const paramsVec = b.byteVector(params);
  const keyVec = b.byteVector(idBytes(key));
  const codeVec = b.byteVector(idBytes(codeHash));
  const delegateKey = b.table([vec(keyVec), vec(codeVec)]);         // DelegateKey{key, code_hash}
  const appMsgs = b.table([tbl(delegateKey), vec(paramsVec), vec(inboundVec)]);
  const delegateReq = b.table([u8f(DELEGATE_APP_MSGS), tbl(appMsgs)]);
  const root = b.table([u8f(CLIENT_DELEGATE), tbl(delegateReq)]);
  return b.finish(root);
}

// ---------- minimal FlatBuffers reader ----------
class FBReader {
  constructor(bytes) {
    this.b = Uint8Array.from(bytes);
    this.dv = new DataView(this.b.buffer, this.b.byteOffset, this.b.byteLength);
  }
  u16(at) { return this.dv.getUint16(at, true); }
  u32(at) { return this.dv.getUint32(at, true); }
  i32(at) { return this.dv.getInt32(at, true); }
  root() { return this.u32(0); }
  /** Field slot position for field id, or 0 if absent. */
  field(table, id) {
    const vt = table - this.i32(table);
    const vtLen = this.u16(vt);
    const at = vt + 4 + id * 2;
    if (at + 2 > vt + vtLen) return 0;
    const off = this.u16(at);
    return off ? table + off : 0;
  }
  u8Field(table, id, dflt = 0) { const at = this.field(table, id); return at ? this.b[at] : dflt; }
  tableField(table, id) { const at = this.field(table, id); return at ? at + this.u32(at) : 0; }
  byteVectorField(table, id) {
    const at = this.tableField(table, id);
    if (!at) return null;
    const len = this.u32(at);
    return this.b.slice(at + 4, at + 4 + len);
  }
  tableVectorField(table, id) {
    const at = this.tableField(table, id);
    if (!at) return [];
    const len = this.u32(at);
    const out = [];
    for (let i = 0; i < len; i++) {
      const slot = at + 4 + i * 4;
      out.push(slot + this.u32(slot));
    }
    return out;
  }
}

const HOST_CONTRACT = 1, HOST_DELEGATE = 2, HOST_OK = 4, HOST_ERROR = 5, HOST_STREAM = 6;
const RESP_GET = 1, RESP_NOT_FOUND = 5;
const OUTBOUND_APP_MSG = 1, OUTBOUND_USER_INPUT = 2;

/** Decode a HostResponse frame into a plain object. Never throws. */
export function decodeHostResponse(bytes) {
  try {
    const r = new FBReader(bytes);
    const root = r.root();
    const type = r.u8Field(root, 0);
    const body = r.tableField(root, 1);
    if (type === HOST_OK) return { type: 'ok' };
    if (type === HOST_ERROR) {
      // Error{message: string} — string is a byte vector with no NUL in FB.
      const msg = r.byteVectorField(body, 0);
      return { type: 'error', message: msg ? new TextDecoder().decode(msg) : 'node error' };
    }
    if (type === HOST_STREAM) return { type: 'stream' };
    if (type === HOST_CONTRACT && body) {
      const rtype = r.u8Field(body, 0);
      const rbody = r.tableField(body, 1);
      if (rtype === RESP_NOT_FOUND) return { type: 'notfound' };
      if (rtype === RESP_GET && rbody) {
        const key = r.tableField(rbody, 0);
        const instance = key ? r.tableField(key, 0) : 0;
        const id = instance ? r.byteVectorField(instance, 0) : null;
        return {
          type: 'get',
          key: id ? base58Encode(id) : null,
          state: r.byteVectorField(rbody, 2) ?? new Uint8Array(0),
        };
      }
      return { type: 'contract', responseType: rtype };
    }
    if (type === HOST_DELEGATE && body) {
      const values = r.tableVectorField(body, 1).map((v) => {
        const vtype = r.u8Field(v, 0);
        const vbody = r.tableField(v, 1);
        if (vtype === OUTBOUND_APP_MSG && vbody) {
          return { type: 'app', payload: r.byteVectorField(vbody, 0) ?? new Uint8Array(0) };
        }
        if (vtype === OUTBOUND_USER_INPUT && vbody) {
          const msg = r.byteVectorField(vbody, 1);
          return {
            type: 'userinput',
            requestId: r.field(vbody, 0) ? r.u32(r.field(vbody, 0)) : 0,
            message: msg ? new TextDecoder().decode(msg) : '',
          };
        }
        return { type: 'other', valueType: vtype };
      });
      return { type: 'delegate', values };
    }
    return { type: 'other', responseType: type };
  } catch (e) {
    return { type: 'error', message: `undecodable node frame: ${e.message ?? e}` };
  }
}

// ---------- contract state helpers (pure) ----------

/** Contract state bytes are JSON (empty = uninitialized). Null if neither. */
export function parseStateJson(state) {
  if (!state || state.length === 0) return null;
  try { return JSON.parse(new TextDecoder().decode(state)); } catch { return null; }
}

/** Merge RegistryState objects: union, per repo keep (updated_unix, latest_rev) max. */
export function mergeRegistryStates(states) {
  const listings = {};
  for (const st of states ?? []) {
    for (const [id, listing] of Object.entries(st?.listings ?? {})) {
      const cur = listings[id];
      if (!cur
        || (listing.updated_unix ?? 0) > (cur.updated_unix ?? 0)
        || ((listing.updated_unix ?? 0) === (cur.updated_unix ?? 0)
          && String(listing.latest_rev ?? '') > String(cur.latest_rev ?? ''))) {
        listings[id] = listing;
      }
    }
  }
  return { listings };
}

/**
 * Resolve effective addresses from config + (optional) pointer state.
 * Pointer record wins over static config; static config is the fallback
 * for a UI published before the pointer existed.
 */
export function resolveAddresses(config = {}, pointerState = null) {
  const record = pointerState?.record ?? null;
  const shards = { ...(config.registry_shards ?? {}), ...(record?.registry_shards ?? {}) };
  const curators = [...(config.curators ?? [])];
  const pointerCurator = record?.curator_address || config.curator_address || '';
  if (pointerCurator && !curators.some((c) => c.address === pointerCurator)) {
    curators.unshift({ id: 'default', label: 'Freeharbour default curator', address: pointerCurator });
  }
  return { shards, curators, uiAddress: record?.ui_address || '', sequence: record?.sequence ?? null };
}

/** Fetch freeharbour-config.json (same origin). {} when absent/unparseable. */
export async function loadConfig(fetchFn = globalThis.fetch, urls = ['freeharbour-config.json', '/freeharbour-config.json']) {
  if (typeof fetchFn !== 'function') return {};
  for (const url of urls) {
    try {
      const res = await fetchFn(url, { headers: { accept: 'application/json' } });
      if (res.ok) {
        const cfg = await res.json();
        if (cfg && typeof cfg === 'object') return cfg;
      }
    } catch { /* not published with config — HTTP/demo fallback */ }
  }
  return {};
}

// ---------- client ----------
export class FreenetClient {
  constructor(url = FREENET_WS_URL, { WebSocketImpl = globalThis.WebSocket, config = {} } = {}) {
    // This client speaks FlatBuffers; a config ws_url asking for the
    // bincode "native" protocol would break every request (see header).
    this.url = (config.ws_url || url).replace('encodingProtocol=native', 'encodingProtocol=flatbuffers');
    this.config = config;
    this.WebSocketImpl = WebSocketImpl;
    this.ws = null;
    this.connected = false;
    this.listeners = new Set();
    this.waiters = []; // {match(decoded)->bool, resolve, timer}
    this.lastError = null; // last GET/registry failure, for the UI banner
  }

  onStatus(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  #emit() { for (const fn of this.listeners) { try { fn(this.connected); } catch { /* ignore */ } } }

  connect(timeoutMs = 2500) {
    if (this.connected) return Promise.resolve(true);
    return new Promise((resolve) => {
      let settled = false;
      const done = (ok) => { if (!settled) { settled = true; this.connected = ok; this.#emit(); resolve(ok); } };
      try {
        if (typeof this.WebSocketImpl !== 'function') return done(false);
        this.ws = new this.WebSocketImpl(this.url);
        this.ws.binaryType = 'arraybuffer';
      } catch { return done(false); }
      const timer = setTimeout(() => { try { this.ws?.close(); } catch { /* ignore */ } done(false); }, timeoutMs);
      this.ws.onopen = () => { clearTimeout(timer); done(true); };
      this.ws.onerror = () => { clearTimeout(timer); done(false); };
      this.ws.onclose = () => {
        clearTimeout(timer);
        if (this.connected) { this.connected = false; this.#emit(); }
        for (const w of this.waiters.splice(0)) { clearTimeout(w.timer); w.resolve({ type: 'error', message: 'node connection closed' }); }
        done(false);
      };
      this.ws.onmessage = (ev) => this.handleMessage(ev?.data);
    });
  }

  handleMessage(data) {
    const bytes = data instanceof ArrayBuffer ? new Uint8Array(data)
      : ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      : null;
    if (!bytes) return; // node API is binary; ignore text frames
    const decoded = decodeHostResponse(bytes);
    const i = this.waiters.findIndex((w) => w.match(decoded));
    if (i >= 0) {
      const [w] = this.waiters.splice(i, 1);
      clearTimeout(w.timer);
      w.resolve(decoded);
    }
  }

  #request(frame, match, timeoutMs = 8000) {
    if (!this.connected || !this.ws) return Promise.resolve({ type: 'error', message: 'node offline' });
    return new Promise((resolve) => {
      const waiter = { match, resolve, timer: null };
      waiter.timer = setTimeout(() => {
        this.waiters = this.waiters.filter((w) => w !== waiter);
        resolve({ type: 'error', message: 'node request timed out' });
      }, timeoutMs);
      this.waiters.push(waiter);
      try { this.ws.send(frame); } catch (e) {
        clearTimeout(waiter.timer);
        this.waiters = this.waiters.filter((w) => w !== waiter);
        resolve({ type: 'error', message: String(e.message ?? e) });
      }
    });
  }

  /**
   * GET one contract's state. Returns parsed JSON, or null
   * (missing/offline/error) with the reason in this.lastError — never
   * fail silently; the banner shows it.
   */
  async getContractState(instanceId, timeoutMs = 8000) {
    let frame;
    try { frame = encodeGetRequest(instanceId); } catch (e) {
      this.lastError = `bad contract id ${instanceId}: ${e.message ?? e}`;
      return null;
    }
    const want = base58Encode(idBytes(instanceId));
    const res = await this.#request(frame,
      (d) => d.type === 'notfound' || d.type === 'error' || (d.type === 'get' && (d.key === want || d.key === null)),
      timeoutMs);
    if (res.type === 'get') {
      const parsed = parseStateJson(res.state);
      if (parsed === null && res.state?.length) {
        this.lastError = `contract ${instanceId} state was not JSON (${res.state.length} bytes)`;
      }
      return parsed;
    }
    this.lastError = res.type === 'notfound'
      ? `contract ${instanceId} not found on node`
      : `GET ${instanceId}: ${res.message ?? res.type}`;
    return null;
  }

  /** Registry shard state by shard number, via resolved addresses. */
  async getRegistryShard(shard, addresses) {
    const id = addresses?.shards?.[String(shard)];
    if (!id) return null;
    return this.getContractState(id);
  }

  /**
   * Full read path: pointer (if configured) -> shard addresses -> GET
   * every published shard -> merged RegistryState. Null when no config
   * addresses exist or the node yields nothing.
   */
  async fetchRegistry(config = this.config) {
    if (!this.connected) { this.lastError = 'node offline'; return null; }
    this.lastError = null;
    const errors = [];
    let pointerState = null;
    if (config.pointer) {
      pointerState = await this.getContractState(config.pointer);
      if (!pointerState && this.lastError) errors.push(`pointer: ${this.lastError}`);
    }
    const addresses = resolveAddresses(config, pointerState);
    const shardIds = Object.values(addresses.shards).filter(Boolean);
    if (!shardIds.length) {
      this.lastError = errors.join(' · ')
        || 'config has no registry shard addresses (pointer unreadable?)';
      return null;
    }
    const states = [];
    for (const id of shardIds) {
      const st = await this.getContractState(id);
      if (st) states.push(st);
      else if (this.lastError) errors.push(this.lastError);
    }
    if (!states.length) {
      this.lastError = errors.join(' · ') || 'no registry shards answered';
      return null;
    }
    this.lastError = null;
    return { registry: mergeRegistryStates(states), addresses };
  }

  /** Curator states for resolved curator addresses: [{...curator, state}]. */
  async fetchCurators(addresses) {
    const out = [];
    for (const curator of addresses?.curators ?? []) {
      if (!curator.address) continue;
      const state = this.connected ? await this.getContractState(curator.address) : null;
      out.push({ ...curator, state });
    }
    return out;
  }

  /**
   * Send one JSON request to the Freeharbour delegate. Sensitive ops
   * (sign/export/import/remove) make the node prompt the user; this
   * resolves only with the delegate's final JSON reply, or
   * {ok:false,error} when unconfigured/offline/declined/timed out.
   */
  async delegateRequest(request, config = this.config, timeoutMs = 120000) {
    const d = config.delegate;
    if (!d?.key || !d?.code_hash) {
      return { ok: false, error: 'delegate not configured (freeharbour-config.json has no delegate key)' };
    }
    if (!this.connected) return { ok: false, error: 'node offline' };
    let frame;
    try {
      frame = encodeDelegateMessage({
        key: d.key,
        codeHash: d.code_hash,
        params: new TextEncoder().encode(JSON.stringify(d.params ?? {})),
        payload: new TextEncoder().encode(JSON.stringify(request)),
      });
    } catch (e) { return { ok: false, error: String(e.message ?? e) }; }
    const res = await this.#request(frame,
      (m) => m.type === 'error' || (m.type === 'delegate'
        && m.values.some((v) => v.type === 'app')),
      timeoutMs);
    if (res.type !== 'delegate') return { ok: false, error: res.message ?? 'delegate request failed' };
    const app = res.values.find((v) => v.type === 'app');
    try { return JSON.parse(new TextDecoder().decode(app.payload)); }
    catch { return { ok: false, error: 'delegate reply was not JSON' }; }
  }

  /**
   * Browser publish is not wired yet (see header). Reports that plainly;
   * the caller keeps the draft and offers the CLI path. Never fakes it.
   */
  async signAndPublish(_payload) {
    return {
      ok: false,
      offline: true,
      attempts: ['delegate: signing is gated (origin allowlist + user confirmation) '
        + 'but in-browser listing publish is not implemented yet — use the CLI'],
    };
  }

  close() { try { this.ws?.close(); } catch { /* ignore */ } this.connected = false; this.#emit(); }
}
