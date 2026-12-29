//! Freenet node WebSocket client (G-1).
//!
//! Talks to a *local* Freenet node's client API (default
//! `ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native`,
//! override with `--node-url` or `$FREEHARBOUR_NODE_URL` /
//! `$FREENET_NODE_URL`). The node API can read/modify contract state and
//! keys, so it must stay loopback-only; this client refuses non-loopback
//! hosts unless `--allow-remote-node` is passed explicitly.
//!
//! Contract keys are derived client-side exactly as the node/`fdev`
//! derive them: `instance_id = blake3(blake3(wasm) || params)`, via
//! freenet-stdlib's `ContractKey::from_params_and_code`. `put` therefore
//! needs the contract WASM bytes (found via `--wasm-dir`,
//! `$FREEHARBOUR_WASM_DIR`, `./target/wasm32-unknown-unknown/release`, or
//! next to the installed binary); `get`/`update` need only the key.
//!
//! Wire protocol: bincode `ClientRequest`/`HostResponse` over one
//! WebSocket, handled by freenet-stdlib's native `WebApi` (the same
//! client `fdev` uses). Requests are issued one at a time and matched to
//! the next non-notification response; `UpdateNotification`s (from
//! subscriptions) are skipped, never mistaken for a reply.

use freenet_stdlib::client_api::{
    ClientRequest, ContractRequest, ContractResponse, HostResponse, WebApi,
};
use freenet_stdlib::prelude::{
    ContractCode, ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion,
    Parameters, RelatedContracts, State, UpdateData, WrappedContract, WrappedState,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub type Res<T> = Result<T, String>;

pub const DEFAULT_NODE_URL: &str =
    "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native";

/// Resolve the node URL: explicit flag > env > loopback default.
/// A bare `ws://host:port` (or `http://...`) gets the contract-command
/// path appended, so `--node-url ws://127.0.0.1:7511` just works.
pub fn resolve_node_url(flag: Option<&str>) -> String {
    let raw = flag
        .map(|s| s.to_string())
        .or_else(|| std::env::var("FREEHARBOUR_NODE_URL").ok())
        .or_else(|| std::env::var("FREENET_NODE_URL").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_NODE_URL.to_string());
    normalize_node_url(&raw)
}

pub fn normalize_node_url(raw: &str) -> String {
    let mut url = raw.trim().to_string();
    if let Some(rest) = url.strip_prefix("http://") {
        url = format!("ws://{rest}");
    } else if let Some(rest) = url.strip_prefix("https://") {
        url = format!("wss://{rest}");
    } else if !url.contains("://") {
        url = format!("ws://{url}");
    }
    // Append the command path when the URL has no meaningful path.
    let after_scheme = url.split("://").nth(1).unwrap_or("");
    let path = after_scheme.split_once('/').map(|(_, p)| p).unwrap_or("");
    if path.is_empty() || path == "?" {
        url = format!(
            "{}/v1/contract/command?encodingProtocol=native",
            url.trim_end_matches('/')
        );
    }
    url
}

fn url_host(url: &str) -> String {
    let after = url.split("://").nth(1).unwrap_or(url);
    let authority = after.split('/').next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_string();
    }
    authority.split(':').next().unwrap_or("").to_string()
}

pub fn is_loopback_url(url: &str) -> bool {
    matches!(url_host(url).as_str(), "127.0.0.1" | "::1" | "localhost")
}

/// Derive the contract key (instance id + code hash) client-side from
/// WASM bytes + parameter bytes — identical to `fdev get-contract-id`.
pub fn contract_key(wasm: &[u8], params: &[u8]) -> ContractKey {
    let code = ContractCode::from(wasm.to_vec());
    ContractKey::from_params_and_code(Parameters::from(params.to_vec()), &code)
}

pub fn contract_id(wasm: &[u8], params: &[u8]) -> String {
    contract_key(wasm, params).encoded_contract_id()
}

/// Locate a contract WASM file (`freeharbour_contract_<name>.wasm`).
/// Search order: explicit dir, `$FREEHARBOUR_WASM_DIR`, cwd target dir,
/// ancestors of cwd, then relative to the running executable
/// (`target/release/freeharbour` -> `target/wasm32-unknown-unknown/release`).
pub fn find_wasm(name: &str, wasm_dir: Option<&Path>) -> Res<PathBuf> {
    let file = format!("freeharbour_contract_{name}.wasm");
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(d) = wasm_dir {
        candidates.push(d.join(&file));
    }
    if let Ok(d) = std::env::var("FREEHARBOUR_WASM_DIR") {
        if !d.trim().is_empty() {
            candidates.push(PathBuf::from(d).join(&file));
        }
    }
    let rel = PathBuf::from("target/wasm32-unknown-unknown/release").join(&file);
    candidates.push(rel.clone());
    if let Ok(cwd) = std::env::current_dir() {
        let mut dir: Option<&Path> = Some(&cwd);
        while let Some(d) = dir {
            candidates.push(d.join(&rel));
            dir = d.parent();
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("../wasm32-unknown-unknown/release").join(&file));
            candidates.push(parent.join(&file));
        }
    }
    if let Ok(home) = std::env::var("FREEHARBOUR_HOME") {
        candidates.push(PathBuf::from(home).join("wasm").join(&file));
    }
    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }
    Err(format!(
        "contract WASM {file} not found (looked in: {}). Build it with \
         `cargo build --release --target wasm32-unknown-unknown --features contract \
         -p freeharbour-contract-{name}` or pass --wasm-dir / set FREEHARBOUR_WASM_DIR.",
        candidates
            .iter()
            .map(|c| c.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

pub fn load_wasm(name: &str, wasm_dir: Option<&Path>) -> Res<Vec<u8>> {
    let path = find_wasm(name, wasm_dir)?;
    std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
}

/// One connection to a local node. Sequential request/response.
pub struct NodeClient {
    api: WebApi,
    pub url: String,
    timeout: Duration,
}

impl NodeClient {
    pub async fn connect(url: &str, allow_remote: bool, timeout_secs: u64) -> Res<Self> {
        if !is_loopback_url(url) && !allow_remote {
            return Err(format!(
                "refusing non-loopback node URL {url:?}: the Freenet client API can \
                 read/modify contract state and keys and must stay on loopback. \
                 Pass --allow-remote-node only if you really mean it (e.g. an SSH tunnel)."
            ));
        }
        let timeout = Duration::from_secs(timeout_secs.max(1));
        let (conn, _resp) = tokio::time::timeout(
            Duration::from_secs(10),
            tokio_tungstenite::connect_async(url),
        )
        .await
        .map_err(|_| format!("timed out connecting to Freenet node at {url} (is `freenet local` running?)"))?
        .map_err(|e| {
            format!(
                "could not connect to Freenet node at {url}: {e}. \
                 Start a local node (`freenet local --ws-api-address 127.0.0.1 --ws-api-port 7509`) \
                 or pass --node-url. Nothing was published."
            )
        })?;
        Ok(NodeClient { api: WebApi::start(conn), url: url.to_string(), timeout })
    }

    async fn request(&mut self, req: ContractRequest<'static>) -> Res<ContractResponse> {
        self.api
            .send(ClientRequest::ContractOp(req))
            .await
            .map_err(|e| format!("node request failed: {e}"))?;
        loop {
            let resp = tokio::time::timeout(self.timeout, self.api.recv())
                .await
                .map_err(|_| {
                    format!(
                        "timed out after {}s waiting for node response from {}",
                        self.timeout.as_secs(),
                        self.url
                    )
                })?
                .map_err(|e| format!("node error: {e}"))?;
            match resp {
                HostResponse::ContractResponse(ContractResponse::UpdateNotification { .. }) => {
                    continue; // subscription noise, not our reply
                }
                HostResponse::ContractResponse(r) => return Ok(r),
                HostResponse::Ok => {
                    return Err("node replied Ok to a contract request (unexpected)".into())
                }
                other => return Err(format!("unexpected node response: {other:?}")),
            }
        }
    }

    /// PUT a contract instance (code + params + state). Returns the key.
    /// Idempotent for identical code/params/state; a re-PUT with newer
    /// state merges through the contract's update path on the node.
    pub async fn put(
        &mut self,
        wasm: &[u8],
        params: &[u8],
        state: &[u8],
        subscribe: bool,
    ) -> Res<ContractKey> {
        let contract = ContractContainer::Wasm(ContractWasmAPIVersion::V1(WrappedContract::new(
            Arc::new(ContractCode::from(wasm.to_vec())),
            Parameters::from(params.to_vec()),
        )));
        let expected = contract.key();
        let resp = self
            .request(ContractRequest::Put {
                contract,
                state: WrappedState::new(state.to_vec()),
                related_contracts: RelatedContracts::new(),
                subscribe,
                blocking_subscribe: false,
            })
            .await?;
        match resp {
            ContractResponse::PutResponse { key } => Ok(key),
            // Re-PUT of an instance the node already holds merges as an
            // update and answers UpdateResponse instead.
            ContractResponse::UpdateResponse { key, .. } => Ok(key),
            ContractResponse::NotFound { .. } => {
                Err(format!("node reported NotFound on PUT of {expected}"))
            }
            other => Err(format!("unexpected PUT response: {other:?}")),
        }
    }

    /// UPDATE an existing instance with a full state (merge delta).
    pub async fn update(&mut self, key: ContractKey, state: &[u8]) -> Res<()> {
        let resp = self
            .request(ContractRequest::Update {
                key,
                data: UpdateData::State(State::from(state.to_vec())),
            })
            .await?;
        match resp {
            ContractResponse::UpdateResponse { .. } => Ok(()),
            ContractResponse::NotFound { instance_id } => Err(format!(
                "contract {instance_id} not found on node; PUT it first (push --network does)"
            )),
            other => Err(format!("unexpected UPDATE response: {other:?}")),
        }
    }

    /// GET state by instance id. `Ok(None)` = node searched, not found.
    pub async fn get(&mut self, id: ContractInstanceId) -> Res<Option<Vec<u8>>> {
        let resp = match self
            .request(ContractRequest::Get {
                key: id,
                return_contract_code: false,
                subscribe: false,
                blocking_subscribe: false,
            })
            .await
        {
            Ok(r) => r,
            // Local-mode nodes answer unknown ids with a "missing
            // contract" client error instead of NotFound.
            Err(e) if e.contains("missing contract") || e.contains("not found") => {
                return Ok(None)
            }
            Err(e) => return Err(e),
        };
        match resp {
            ContractResponse::GetResponse { state, .. } => Ok(Some(state.as_ref().to_vec())),
            ContractResponse::NotFound { .. } => Ok(None),
            other => Err(format!("unexpected GET response: {other:?}")),
        }
    }

    /// PUT, and if the node already holds a different state, the PUT
    /// itself merges (contract update semantics). Then read back and
    /// return (key, state-bytes) so callers can verify what landed.
    pub async fn put_and_verify(
        &mut self,
        wasm: &[u8],
        params: &[u8],
        state: &[u8],
    ) -> Res<(ContractKey, Vec<u8>)> {
        let key = self.put(wasm, params, state, true).await?;
        let got = self
            .get(*key.id())
            .await?
            .ok_or_else(|| format!("PUT {key} succeeded but GET readback found nothing"))?;
        Ok((key, got))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_normalization_and_loopback() {
        assert_eq!(resolve_node_url(Some("ws://127.0.0.1:7511")),
            "ws://127.0.0.1:7511/v1/contract/command?encodingProtocol=native");
        assert_eq!(normalize_node_url("127.0.0.1:7509"),
            "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native");
        assert_eq!(normalize_node_url("http://localhost:7509/"),
            "ws://localhost:7509/v1/contract/command?encodingProtocol=native");
        let full = "ws://127.0.0.1:7509/v1/contract/command?encodingProtocol=native";
        assert_eq!(normalize_node_url(full), full);
        assert!(is_loopback_url(full));
        assert!(is_loopback_url("ws://[::1]:7509/x"));
        assert!(!is_loopback_url("ws://203.0.113.7:7509/x"));
        assert!(!is_loopback_url("ws://example.com:7509/x"));
    }

    #[test]
    fn key_derivation_is_deterministic_and_param_sensitive() {
        let wasm = b"\0asm fake contract bytes";
        let a = contract_id(wasm, br#"{"shard":0}"#);
        assert_eq!(a, contract_id(wasm, br#"{"shard":0}"#));
        assert_ne!(a, contract_id(wasm, br#"{"shard":1}"#));
        assert_ne!(a, contract_id(b"\0asm other", br#"{"shard":0}"#));
        // base58 instance ids round-trip
        let parsed: ContractInstanceId = a.parse().unwrap();
        assert_eq!(parsed.encode(), a);
    }
}
