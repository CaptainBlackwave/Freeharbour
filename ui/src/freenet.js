// Freenet 1.0 node client — STUB.
//
// A local Freenet node exposes a WebSocket API at ws://127.0.0.1:7509
// (the standard freenet-core client port). The real protocol is a binary/
// JSON request-response + subscription channel for contract operations:
//   { type: 'get',    key: <contract key> }        -> contract state
//   { type: 'put',    contract, state }            -> publish/update
//   { type: 'update', key, delta }                 -> delta update
//   { type: 'subscribe', key }                     -> push notifications
// Freeharbour's registry is a set of shard contracts (see contracts/registry
// and RegistryState::shard_of in common/src/lib.rs); a full client would GET
// each shard, merge with the same union/LWW rule, and subscribe for updates.
//
// This stub only probes the socket so the UI can show node status. It never
// throws and never blocks rendering: on any failure the app falls back to
// HTTP (/registry.json from the CLI) and then to bundled seed.json demo data.

export const FREENET_WS_URL = 'ws://127.0.0.1:7509';

export class FreenetClient {
  constructor(url = FREENET_WS_URL) {
    this.url = url;
    this.ws = null;
    this.connected = false;
    this.listeners = new Set();
  }

  onStatus(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  #emit() { for (const fn of this.listeners) { try { fn(this.connected); } catch { /* ignore */ } } }

  /** Probe the node. Resolves true if the socket opened, false otherwise. */
  connect(timeoutMs = 2000) {
    return new Promise((resolve) => {
      let settled = false;
      const done = (ok) => { if (!settled) { settled = true; this.connected = ok; this.#emit(); resolve(ok); } };
      try {
        if (typeof WebSocket === 'undefined') return done(false);
        this.ws = new WebSocket(this.url);
      } catch { return done(false); }
      const timer = setTimeout(() => { try { this.ws?.close(); } catch { /* ignore */ } done(false); }, timeoutMs);
      this.ws.onopen = () => { clearTimeout(timer); done(true); };
      this.ws.onerror = () => { clearTimeout(timer); done(false); };
      this.ws.onclose = () => { if (this.connected) { this.connected = false; this.#emit(); } clearTimeout(timer); done(false); };
      this.ws.onmessage = (ev) => this.handleMessage(ev?.data);
    });
  }

  /** Placeholder for contract GETs once the registry contract key is wired. */
  async getRegistryShard(_shard) {
    if (!this.connected) return null; // caller falls back to HTTP/seed
    // TODO(freenet): send {type:'get', key: registryShardKey(_shard)} and
    // await the matching response; merge shards per RegistryState::merge.
    return null;
  }

  /**
   * Delegate signing stub for the publish flow. A real delegate holds the
   * owner's key inside the Freenet node, signs the manifest, derives
   * owner_id, and PUTs the registry-shard update — the page never sees a
   * private key. Until that delegate is wired, this reports not-ready and
   * the caller falls back to the CLI proxy endpoint (/api/publish).
   */
  async signAndPublish(_payload) {
    if (!this.connected) return { ok: false, offline: true, attempts: ['delegate: node offline'] };
    // TODO(freenet): send {type:'delegate', action:'sign-and-publish', payload}
    // and await the signed listing / repo_id.
    return { ok: false, offline: true, attempts: ['delegate: signing not wired yet'] };
  }

  handleMessage(_data) { /* TODO(freenet): dispatch subscription updates. */ }

  close() { try { this.ws?.close(); } catch { /* ignore */ } this.connected = false; this.#emit(); }
}
