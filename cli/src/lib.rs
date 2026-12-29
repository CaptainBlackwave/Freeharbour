//! Freeharbour CLI: local-first publish / search / pull / verify / import.
//!
//! Works fully offline against a local registry at
//! `$FREEHARBOUR_HOME` (default `~/.freeharbour/`):
//!   identity.json  (0600 keyring, includes secret key — never published)
//!   registry.json  (freeharbour_common::RegistryState)
//!   blobs/<sha256> (content-addressed file bytes)
//!
//! With `--network`, push/search/pull talk to a local Freenet node over
//! its WebSocket client API (see [`network`]): push PUTs the repo +
//! registry-shard contracts, search GETs and merges shards, pull
//! resolves from registry state. HTTPS transfer shells out to `curl`.

use freeharbour_common::{
    sha256_hex, CardMeta, FileEntry, Identity, Listing, Locator, Manifest, RegistryState,
    RepoKind, CHUNK_SIZE,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub mod keyexport;
pub mod network;

pub type Res<T> = Result<T, String>;

// ---------------------------------------------------------------- paths

pub fn home() -> PathBuf {
    if let Ok(h) = std::env::var("FREEHARBOUR_HOME") {
        if !h.trim().is_empty() {
            return PathBuf::from(h);
        }
    }
    let base = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(base).join(".freeharbour")
}
fn identity_path() -> PathBuf { home().join("identity.json") }
fn registry_path() -> PathBuf { home().join("registry.json") }
fn blobs_dir() -> PathBuf { home().join("blobs") }
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ---------------------------------------------------------------- identity

fn load_identity() -> Res<Identity> {
    let p = identity_path();
    let raw = fs::read_to_string(&p).map_err(|_| {
        format!("no identity at {} — run `freeharbour init` first", p.display())
    })?;
    serde_json::from_str(&raw).map_err(|e| format!("corrupt identity {}: {e}", p.display()))
}

fn display_name() -> Option<String> {
    let raw = fs::read_to_string(identity_path()).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    v.get("display_name")?.as_str().map(|s| s.to_string())
}

#[cfg(unix)]
fn chmod_600(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o600));
}
#[cfg(not(unix))]
fn chmod_600(_p: &Path) {}

fn cmd_init(args: &[String]) -> Res<()> {
    let mut name: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" => { i += 1; name = Some(args.get(i).ok_or("--name needs a value")?.clone()); }
            other => return Err(format!("init: unknown argument {other}")),
        }
        i += 1;
    }
    fs::create_dir_all(blobs_dir()).map_err(|e| e.to_string())?;
    let p = identity_path();
    if p.exists() {
        let id = load_identity()?;
        chmod_600(&p);
        println!("already initialized: {}", p.display());
        println!("owner_id: {}", id.owner_id);
        return Ok(());
    }
    let id = Identity::generate();
    let mut v = serde_json::to_value(&id).map_err(|e| e.to_string())?;
    if let Some(n) = &name {
        v["display_name"] = serde_json::Value::String(n.clone());
    }
    fs::write(&p, serde_json::to_string_pretty(&v).unwrap()).map_err(|e| e.to_string())?;
    chmod_600(&p);
    println!("identity created: {}", p.display());
    if let Some(n) = &name { println!("name: {n}"); }
    println!("owner_id: {}", id.owner_id);
    println!("public_key: {}", id.public_key);
    Ok(())
}

fn cmd_whoami() -> Res<()> {
    let id = load_identity()?;
    if let Some(n) = display_name() { println!("name: {n}"); }
    println!("owner_id: {}", id.owner_id);
    println!("public_key: {}", id.public_key);
    println!("home: {}", home().display());
    Ok(())
}

// ---------------------------------------------------------------- registry

fn load_registry() -> Res<RegistryState> {
    let p = registry_path();
    if !p.exists() { return Ok(RegistryState::default()); }
    let raw = fs::read_to_string(&p).map_err(|e| e.to_string())?;
    if raw.trim().is_empty() { return Ok(RegistryState::default()); }
    serde_json::from_str(&raw).map_err(|e| format!("corrupt registry {}: {e}", p.display()))
}

fn save_registry(state: &RegistryState) -> Res<()> {
    fs::create_dir_all(home()).map_err(|e| e.to_string())?;
    let tmp = home().join("registry.json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(state).unwrap()).map_err(|e| e.to_string())?;
    fs::rename(&tmp, registry_path()).map_err(|e| e.to_string())
}

fn resolve<'a>(state: &'a RegistryState, needle: &str) -> Res<&'a Listing> {
    if let Some(l) = state.listings.get(needle) { return Ok(l); }
    let by_slug: Vec<&Listing> = state.listings.values().filter(|l| l.slug == needle).collect();
    match by_slug.len() {
        1 => Ok(by_slug[0]),
        0 => Err(format!("not found in local registry: {needle} (try `freeharbour search`)")),
        _ => Err(format!(
            "ambiguous slug {needle}: {}",
            by_slug.iter().map(|l| l.repo_id.as_str()).collect::<Vec<_>>().join(", ")
        )),
    }
}

// ---------------------------------------------------------------- hashing

/// Stream a file once: overall sha256, size, and 1MiB chunk hashes.
fn hash_file(path: &Path) -> Res<(String, u64, Vec<String>)> {
    let mut f = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut overall = Sha256::new();
    let mut size: u64 = 0;
    let mut chunks = Vec::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let mut filled = 0;
        while filled < CHUNK_SIZE {
            let n = f.read(&mut buf[filled..]).map_err(|e| e.to_string())?;
            if n == 0 { break; }
            filled += n;
        }
        if filled == 0 { break; }
        overall.update(&buf[..filled]);
        chunks.push(sha256_hex(&buf[..filled]));
        size += filled as u64;
        if filled < CHUNK_SIZE { break; }
    }
    if chunks.is_empty() { chunks.push(sha256_hex(&[])); }
    Ok((hex::encode(overall.finalize()), size, chunks))
}

fn store_blob(src: &Path, sha: &str) -> Res<()> {
    fs::create_dir_all(blobs_dir()).map_err(|e| e.to_string())?;
    let dest = blobs_dir().join(sha);
    if dest.exists() { return Ok(()); }
    let tmp = blobs_dir().join(format!(".tmp-{sha}-{}", std::process::id()));
    fs::copy(src, &tmp).map_err(|e| e.to_string())?;
    match fs::rename(&tmp, &dest) {
        Ok(()) => Ok(()),
        Err(_) => { let _ = fs::remove_file(&tmp); if dest.exists() { Ok(()) } else { Err("blob store failed".into()) } }
    }
}

// ---------------------------------------------------------------- frontmatter

#[derive(Default, Debug, PartialEq)]
pub struct Frontmatter {
    pub licence: Option<String>,
    pub pipeline_tag: Option<String>,
    pub tags: Vec<String>,
    pub base_model: Option<String>,
    pub language: Vec<String>,
}

fn strip_quotes(s: &str) -> String {
    s.trim().trim_matches(|c| c == '"' || c == '\'').trim().to_string()
}
fn parse_list_value(v: &str) -> Vec<String> {
    let v = v.trim();
    if v.starts_with('[') && v.ends_with(']') {
        v[1..v.len() - 1].split(',').map(strip_quotes).filter(|s| !s.is_empty()).collect()
    } else if v.is_empty() {
        vec![]
    } else {
        vec![strip_quotes(v)]
    }
}

/// Minimal YAML-frontmatter reader for model-card fields we care about.
/// Handles `key: value`, `key: [a, b]`, and block lists (`key:` then `- item`).
pub fn parse_frontmatter(markdown: &str) -> Frontmatter {
    let mut fm = Frontmatter::default();
    let mut lines = markdown.lines();
    if lines.next().map(|l| l.trim()) != Some("---") { return fm; }
    let mut current_list: Option<String> = None;
    for line in lines {
        if line.trim() == "---" { break; }
        let trimmed = line.trim();
        if let Some(item) = trimmed.strip_prefix("- ") {
            match current_list.as_deref() {
                Some("tags") => fm.tags.push(strip_quotes(item)),
                Some("language") => fm.language.push(strip_quotes(item)),
                Some("base_model") if fm.base_model.is_none() => {
                    fm.base_model = Some(strip_quotes(item))
                }
                _ => {}
            }
            continue;
        }
        let Some((key, value)) = line.split_once(':') else { continue };
        // Only top-level keys (no leading indent) start a new field.
        if line.starts_with(|c: char| c.is_whitespace()) { continue; }
        let key = key.trim().to_lowercase();
        let value = value.trim();
        current_list = None;
        match key.as_str() {
            "licence" | "license" => fm.licence = Some(strip_quotes(value)),
            "pipeline_tag" => fm.pipeline_tag = Some(strip_quotes(value)),
            "base_model" => {
                let vals = parse_list_value(value);
                if vals.is_empty() { current_list = Some(key); }
                else { fm.base_model = vals.into_iter().next(); }
            }
            "tags" => {
                let vals = parse_list_value(value);
                if vals.is_empty() { current_list = Some(key); } else { fm.tags = vals; }
            }
            "language" | "languages" => {
                let vals = parse_list_value(value);
                if vals.is_empty() { current_list = Some("language".into()); }
                else { fm.language = vals; }
            }
            _ => {}
        }
    }
    fm
}

// ---------------------------------------------------------------- network opts

/// Flags shared by push/search/pull/import --network paths.
#[derive(Clone, Default)]
pub struct NetOpts {
    pub network: bool,
    pub node_url: Option<String>,
    pub wasm_dir: Option<PathBuf>,
    pub allow_remote: bool,
    pub timeout_secs: u64,
}
impl NetOpts {
    fn url(&self) -> String {
        network::resolve_node_url(self.node_url.as_deref())
    }
    fn timeout(&self) -> u64 {
        if self.timeout_secs == 0 { 60 } else { self.timeout_secs }
    }
}

/// Consume a network flag at args[i] if present. Returns Ok(true) if consumed.
fn take_net_flag(net: &mut NetOpts, args: &[String], i: &mut usize) -> Res<bool> {
    let next = |i: &mut usize, flag: &str| -> Res<String> {
        *i += 1;
        args.get(*i).cloned().ok_or_else(|| format!("{flag} needs a value"))
    };
    match args[*i].as_str() {
        "--network" => net.network = true,
        "--node-url" => { net.node_url = Some(next(i, "--node-url")?); net.network = true; }
        "--wasm-dir" => net.wasm_dir = Some(PathBuf::from(next(i, "--wasm-dir")?)),
        "--allow-remote-node" => net.allow_remote = true,
        "--node-timeout" => {
            net.timeout_secs = next(i, "--node-timeout")?.parse()
                .map_err(|_| "--node-timeout must be seconds".to_string())?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Publish one signed listing to a local node: repo contract (version +
/// signed main branch pointer) and its registry shard. Both PUTs merge
/// on the node, so re-publishing updates in place. Readback-verified.
fn publish_listing_network(id: &Identity, listing: &Listing, net: &NetOpts) -> Res<(String, String)> {
    // Fail before touching the node on listings contracts will reject.
    let unhashed: Vec<&str> = listing.manifest.files.iter()
        .filter(|f| f.sha256.len() != 64).map(|f| f.path.as_str()).collect();
    if !unhashed.is_empty() {
        return Err(format!(
            "refusing network publish: {} file(s) have no sha256 ({});              registry/repo contracts reject unhashed files",
            unhashed.len(), unhashed.join(", ")
        ));
    }
    if listing.manifest.files.len() > 1024 {
        return Err(format!(
            "refusing network publish: {} files exceeds registry cap 1024",
            listing.manifest.files.len()
        ));
    }
    let listing_bytes = serde_json::to_vec(listing).map(|v| v.len()).unwrap_or(0);
    if listing_bytes > 256 * 1024 {
        return Err(format!(
            "refusing network publish: listing is {listing_bytes} bytes, over the              256 KiB registry per-listing cap (card/files too large)"
        ));
    }
    let registry_wasm = network::load_wasm("registry", net.wasm_dir.as_deref())?;
    let repo_wasm = network::load_wasm("repo", net.wasm_dir.as_deref())?;
    let shard = RegistryState::shard_of(&listing.repo_id);
    // Params via the contract crate so new params fields (shard_version,
    // pow_bits, ...) are always the ones the contract expects.
    let registry_params =
        freeharbour_contract_registry::RegistryParams::for_repo(&listing.repo_id).to_bytes();
    // Params via the contract crate: key derivation hashes the exact
    // bytes, so field order must be the crate's, not sorted JSON.
    let repo_params =
        freeharbour_contract_repo::RepoParams::new(id, &listing.slug).to_bytes();
    let registry_state = serde_json::to_vec(&serde_json::json!({
        "listings": { listing.repo_id.clone(): listing }
    })).unwrap();
    let branch = freeharbour_contract_repo::sign_branch_pointer(
        id, &listing.repo_id, "main", &listing.latest_rev,
        listing.updated_unix.max(1),
    );
    let repo_state = serde_json::to_vec(&serde_json::json!({
        "branches": { "main": branch },
        "repo_id": listing.repo_id,
        "tombstones": {},
        "versions": { listing.latest_rev.clone(): listing.manifest },
    })).unwrap();
    let url = net.url();
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let mut client =
            network::NodeClient::connect(&url, net.allow_remote, net.timeout()).await?;
        println!("node: {url}");
        let (repo_key, repo_readback) =
            client.put_and_verify(&repo_wasm, &repo_params, &repo_state).await?;
        let repo_parsed: serde_json::Value = serde_json::from_slice(&repo_readback)
            .map_err(|e| format!("repo readback is not JSON: {e}"))?;
        if repo_parsed.pointer(&format!("/versions/{}", listing.latest_rev)).is_none() {
            return Err(format!(
                "repo contract {repo_key} readback does not contain rev {} — publish did not land as expected",
                listing.latest_rev
            ));
        }
        println!("repo contract: {repo_key}");
        let (registry_key, registry_readback) =
            client.put_and_verify(&registry_wasm, &registry_params, &registry_state).await?;
        let shard_state: RegistryState = serde_json::from_slice(&registry_readback)
            .map_err(|e| format!("registry readback is not a RegistryState: {e}"))?;
        match shard_state.listings.get(&listing.repo_id) {
            Some(l) if l.latest_rev == listing.latest_rev && l.verify() => {}
            Some(_) => return Err(
                "registry shard readback holds a different/stale listing for this repo                  (a higher-seq listing already exists on the node?)".into()),
            None => return Err(
                "registry shard readback does not contain this listing — the contract                  rejected it (unhashed file? card too large? PoW?)".into()),
        }
        println!("registry shard {shard} contract: {registry_key}");
        println!("network publish verified by readback (repo + registry shard {shard})");
        Ok((repo_key.encoded_contract_id(), registry_key.encoded_contract_id()))
    })
}

/// GET registry shards from the node and merge them. `shards=None` means
/// all 256 (16 concurrent connections); missing shards are skipped,
/// invalid listings dropped with a warning count.
fn fetch_registry_network(net: &NetOpts, shards: Option<Vec<u8>>) -> Res<RegistryState> {
    let wasm = std::sync::Arc::new(network::load_wasm("registry", net.wasm_dir.as_deref())?);
    let url = net.url();
    let all: Vec<u8> = shards.unwrap_or_else(|| (0..=255u8).collect());
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let states: Vec<RegistryState> = rt.block_on(async {
        let workers = 16usize.min(all.len().max(1));
        let mut handles = Vec::new();
        for w in 0..workers {
            let chunk: Vec<u8> = all.iter().cloned().skip(w).step_by(workers).collect();
            if chunk.is_empty() { continue; }
            let wasm = wasm.clone();
            let url = url.clone();
            let allow_remote = net.allow_remote;
            let timeout = net.timeout();
            handles.push(tokio::spawn(async move {
                let mut client =
                    network::NodeClient::connect(&url, allow_remote, timeout).await?;
                let mut found = Vec::new();
                for shard in chunk {
                    let params = freeharbour_contract_registry::RegistryParams {
                        shard,
                        ..freeharbour_contract_registry::RegistryParams::for_repo("")
                    }
                    .to_bytes();
                    let key = network::contract_key(&wasm, &params);
                    match client.get(*key.id()).await {
                        Ok(Some(bytes)) if !bytes.is_empty() => {
                            if let Ok(state) = serde_json::from_slice::<RegistryState>(&bytes) {
                                found.push(state);
                            }
                        }
                        Ok(_) => {}
                        Err(e) => return Err(e),
                    }
                }
                Ok::<Vec<RegistryState>, String>(found)
            }));
        }
        let mut out = Vec::new();
        for h in handles {
            out.extend(h.await.map_err(|e| format!("shard fetch task: {e}"))??);
        }
        Ok::<Vec<RegistryState>, String>(out)
    })?;
    let mut merged = RegistryState::default();
    for st in states {
        merged.merge(st);
    }
    let before = merged.listings.len();
    merged.listings.retain(|_, l| l.verify());
    let dropped = before - merged.listings.len();
    if dropped > 0 {
        eprintln!("warning: dropped {dropped} listing(s) from network state that failed signature verification");
    }
    Ok(merged)
}

// ---------------------------------------------------------------- push

fn walk(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) -> Res<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for p in entries {
        let name = p.file_name().unwrap_or_default().to_string_lossy().to_string();
        if name == ".git" { continue; }
        if p.is_dir() {
            walk(&p, base, out)?;
        } else if p.is_file() {
            out.push(p.strip_prefix(base).unwrap().to_path_buf());
        }
    }
    Ok(())
}

fn valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
        && !s.starts_with('.')
}

struct PushOpts {
    dir: PathBuf,
    slug: String,
    kind: RepoKind,
    licence: Option<String>,
    tags: Vec<String>,
    message: Option<String>,
    mirror_url: Option<String>,
}

fn parse_kind(s: &str) -> Res<RepoKind> {
    match s {
        "model" => Ok(RepoKind::Model),
        "dataset" => Ok(RepoKind::Dataset),
        "space" => Ok(RepoKind::Space),
        other => Err(format!("--kind must be model|dataset|space, got {other}")),
    }
}
fn kind_str(k: &RepoKind) -> &'static str {
    match k { RepoKind::Model => "model", RepoKind::Dataset => "dataset", RepoKind::Space => "space" }
}

/// Build, sign and register a manifest; shared by push and import.
fn register(id: &Identity, mut manifest: Manifest) -> Res<Listing> {
    let mut state = load_registry()?;
    let mut seq = 1u64;
    if let Some(prev) = state.listings.get(&manifest.repo_id) {
        if manifest.parent.is_none() {
            manifest.parent = Some(prev.latest_rev.clone());
        }
        // Counter-first LWW (G-22): every re-push increments seq so a
        // future-dated old listing cannot pin itself. Read via JSON so
        // this keeps working if common's counter field moves.
        seq = serde_json::to_value(prev)
            .ok()
            .and_then(|v| v.get("seq").and_then(|x| x.as_u64()))
            .unwrap_or(0)
            + 1;
    }
    manifest.tree_root = Manifest::compute_tree_root(&manifest.files);
    manifest.sign_with(id);
    let rev = manifest.rev_id();
    // Build via serde so new common fields (sig_version, pow, ...) take
    // their defaults instead of breaking struct literals.
    let mut listing: Listing = serde_json::from_value(serde_json::json!({
        "repo_id": manifest.repo_id.clone(),
        "slug": manifest.slug.clone(),
        "owner_id": id.owner_id.clone(),
        "public_key": id.public_key.clone(),
        "kind": manifest.kind.clone(),
        "card": manifest.card.clone(),
        "latest_rev": rev,
        "updated_unix": now(),
        "seq": seq,
        "manifest": manifest,
        "signature": "",
    }))
    .map_err(|e| format!("building listing: {e}"))?;
    // sign_with mints the registry PoW stamp (G-10) when common requires it.
    listing.sign_with(id);
    state.listings.insert(listing.repo_id.clone(), listing.clone());
    save_registry(&state)?;
    Ok(listing)
}

fn cmd_push(args: &[String]) -> Res<()> {
    let mut dir: Option<PathBuf> = None;
    let mut slug: Option<String> = None;
    let mut kind = RepoKind::Model;
    let mut licence: Option<String> = None;
    let mut tags: Vec<String> = vec![];
    let mut message: Option<String> = None;
    let mut mirror_url: Option<String> = None;
    let mut net = NetOpts::default();
    let mut seed = false;
    let mut seed_serve_secs: Option<u64> = None;
    let mut i = 0;
    let next = |i: &mut usize, flag: &str| -> Res<String> {
        *i += 1;
        args.get(*i).cloned().ok_or_else(|| format!("{flag} needs a value"))
    };
    while i < args.len() {
        if take_net_flag(&mut net, args, &mut i)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--slug" => slug = Some(next(&mut i, "--slug")?),
            "--kind" => kind = parse_kind(&next(&mut i, "--kind")?)?,
            "--licence" | "--license" => licence = Some(next(&mut i, "--licence")?),
            "--tag" => tags.push(next(&mut i, "--tag")?),
            "--message" | "-m" => message = Some(next(&mut i, "--message")?),
            "--mirror-url" => mirror_url = Some(next(&mut i, "--mirror-url")?),
            // G-13: seed bytes via iroh + torrent magnet into the manifest.
            "--seed" => seed = true,
            "--seed-serve" => { seed = true; seed_serve_secs = Some(u64::MAX); }
            "--seed-serve-seconds" => {
                seed = true;
                seed_serve_secs = Some(next(&mut i, "--seed-serve-seconds")?.parse()
                    .map_err(|_| "--seed-serve-seconds must be a number".to_string())?);
            }
            flag if flag.starts_with("--") => return Err(format!("push: unknown flag {flag}")),
            positional => {
                if dir.is_some() { return Err(format!("push: unexpected argument {positional}")); }
                dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }
    let opts = PushOpts {
        dir: dir.ok_or("usage: freeharbour push <dir> --slug <slug>")?,
        slug: slug.ok_or("push: --slug is required")?,
        kind, licence, tags, message, mirror_url,
    };
    if !valid_slug(&opts.slug) {
        return Err(format!("invalid slug {:?}: use lowercase letters, digits, - _ .", opts.slug));
    }
    if !opts.dir.is_dir() {
        return Err(format!("not a directory: {}", opts.dir.display()));
    }
    let id = load_identity()?;

    let mut rel_files = vec![];
    walk(&opts.dir, &opts.dir, &mut rel_files)?;
    if rel_files.is_empty() {
        return Err(format!("no files under {}", opts.dir.display()));
    }
    rel_files.sort();

    // Model card: README.md frontmatter supplies defaults; CLI flags win.
    let readme = opts.dir.join("README.md");
    let card_markdown = fs::read_to_string(&readme).unwrap_or_default();
    let fm = parse_frontmatter(&card_markdown);
    let mut all_tags = fm.tags.clone();
    for t in &opts.tags {
        if !all_tags.contains(t) { all_tags.push(t.clone()); }
    }
    // G-22: never guess a licence. Silently defaulting to apache-2.0
    // mislabels other people's work; require it stated somewhere.
    let licence = opts.licence.clone().or(fm.licence.clone())
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.eq_ignore_ascii_case("unknown"))
        .ok_or_else(|| format!(
            "push: no licence stated for {} — pass --licence <spdx-id> or add              `license: <spdx-id>` to README.md frontmatter. Refusing to guess              (the old apache-2.0 default silently mislabelled work).",
            opts.dir.display()
        ))?;
    let card = CardMeta {
        licence,
        pipeline_tag: fm.pipeline_tag.clone(),
        tags: all_tags,
        base_model: fm.base_model.clone(),
        language: fm.language.clone(),
    };

    let mut files = Vec::new();
    let mut total: u64 = 0;
    for rel in &rel_files {
        let abs = opts.dir.join(rel);
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let (sha, size, chunks) = hash_file(&abs)?;
        store_blob(&abs, &sha)?;
        total += size;
        let mut locators = vec![Locator { kind: "local".into(), ref_: format!("blobs/{sha}") }];
        if let Some(mirror) = &opts.mirror_url {
            locators.push(Locator {
                kind: "https".into(),
                ref_: format!("{}/{}", mirror.trim_end_matches('/'), rel_str),
            });
        }
        println!("  {rel_str}  {size} bytes  sha256:{sha}");
        files.push(FileEntry { path: rel_str, size, sha256: sha, chunks, locators });
    }

    // G-13 transport loop: --seed adds an iroh ticket locator per file
    // and one torrent magnet for the whole tree, automatically, before
    // signing — no hand-copying tickets into a manifest. The iroh store
    // + endpoint identity persist under FREEHARBOUR_HOME, so a later
    // `freeharbour seed <dir>` serves the same tickets.
    let mut seed_node: Option<freeharbour_transport::IrohNode> = None;
    let mut seed_rt: Option<tokio::runtime::Runtime> = None;
    if seed {
        let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
        let node = rt.block_on(spawn_iroh()).map_err(|e| format!("iroh seed node: {e}"))?;
        for entry in files.iter_mut() {
            let abs = opts.dir.join(&entry.path);
            let (_info, ticket) = rt.block_on(node.add_path(&abs))
                .map_err(|e| format!("iroh seed {}: {e}", entry.path))?;
            entry.locators.push(Locator { kind: "iroh".into(), ref_: ticket.encode() });
        }
        let torrent_opts = freeharbour_transport::torrent::TorrentOptions {
            piece_length: freeharbour_transport::torrent::suggested_piece_length(total),
            ..Default::default()
        };
        let exp = freeharbour_transport::torrent::create_torrent(&opts.dir, &torrent_opts)
            .map_err(|e| format!("torrent export: {e}"))?;
        for entry in files.iter_mut() {
            entry.locators.push(Locator { kind: "bittorrent".into(), ref_: exp.magnet.clone() });
        }
        println!("seed: iroh locators added per file; torrent magnet {}", exp.magnet);
        seed_node = Some(node);
        seed_rt = Some(rt);
    }

    let repo_id = format!("{}/{}", id.owner_id, opts.slug);
    // Cap embedded card markdown: registry listings are slim by contract
    // rule (G-14); the full README is itself a manifest file.
    let card_markdown = cap_card_markdown(&card_markdown);
    let manifest: Manifest = serde_json::from_value(serde_json::json!({
        "v": 1,
        "kind": opts.kind.clone(),
        "repo_id": repo_id.clone(),
        "slug": opts.slug.clone(),
        "owner_id": id.owner_id.clone(),
        "public_key": id.public_key.clone(),
        "parent": null,
        "created_unix": now(),
        "message": opts.message.clone().unwrap_or_else(|| format!("push {}", opts.slug)),
        "card": card,
        "card_markdown": card_markdown,
        "tree_root": "",
        "files": files,
        "signature": "",
    })).map_err(|e| format!("building manifest: {e}"))?;
    let listing = register(&id, manifest)?;
    println!("pushed {} ({})", listing.repo_id, kind_str(&listing.kind));
    println!("repo_id: {}", listing.repo_id);
    println!("rev_id: {}", listing.latest_rev);
    println!("tree_root: {}", listing.manifest.tree_root);
    println!("files: {}  total_bytes: {total}", listing.manifest.files.len());
    println!("registry: {}", registry_path().display());
    if net.network {
        publish_listing_network(&id, &listing, &net)?;
    }
    if seed {
        match seed_serve_secs {
            Some(secs) => {
                println!("seeding via iroh (Ctrl-C to stop)...");
                let rt = seed_rt.take().unwrap();
                let _node = seed_node.take();
                rt.block_on(async {
                    if secs == u64::MAX {
                        let _ = tokio::signal::ctrl_c().await;
                    } else {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {}
                            _ = tokio::time::sleep(std::time::Duration::from_secs(secs)) => {}
                        }
                    }
                });
            }
            None => {
                println!(
                    "note: seed locators are in the manifest and bytes are in {};                      seeding serves only while a seed process runs — start one with                      `freeharbour seed {}` (same store/endpoint, same tickets) or re-push with --seed-serve.",
                    home().join("iroh-store").display(),
                    opts.dir.display()
                );
            }
        }
    }
    Ok(())
}

/// Registry listings embed the card; keep it slim (full README travels as
/// a manifest file with its own hash/locators).
pub const MAX_CARD_MARKDOWN_BYTES: usize = 16 * 1024;
pub fn cap_card_markdown(md: &str) -> String {
    if md.len() <= MAX_CARD_MARKDOWN_BYTES {
        return md.to_string();
    }
    let note = format!(
        "\n\n[card truncated at {} bytes in registry listing; full README.md is a manifest file]\n",
        MAX_CARD_MARKDOWN_BYTES
    );
    let mut cut = MAX_CARD_MARKDOWN_BYTES.saturating_sub(note.len());
    while cut > 0 && !md.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{}", &md[..cut], note)
}

// ---------------------------------------------------------------- search

fn cmd_search(args: &[String]) -> Res<()> {
    let mut net = NetOpts::default();
    let mut shards: Vec<u8> = Vec::new();
    let mut query_parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if take_net_flag(&mut net, args, &mut i)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--shard" => {
                i += 1;
                shards.push(args.get(i).ok_or("--shard needs a value")?.parse()
                    .map_err(|_| "--shard must be 0-255".to_string())?);
                net.network = true;
            }
            flag if flag.starts_with("--") => return Err(format!("search: unknown flag {flag}")),
            positional => query_parts.push(positional.to_string()),
        }
        i += 1;
    }
    let query = query_parts.join(" ").to_lowercase();
    let state = if net.network {
        let st = fetch_registry_network(
            &net,
            if shards.is_empty() { None } else { Some(shards) },
        )?;
        println!("source: network {} ({} listing(s) merged from registry shards)",
            net.url(), st.listings.len());
        st
    } else {
        load_registry()?
    };
    let mut rows: Vec<&Listing> = state
        .listings
        .values()
        .filter(|l| {
            query.is_empty()
                || l.slug.to_lowercase().contains(&query)
                || l.repo_id.to_lowercase().contains(&query)
                || l.card.licence.to_lowercase().contains(&query)
                || l.card.tags.iter().any(|t| t.to_lowercase().contains(&query))
                || l.card.pipeline_tag.as_deref().unwrap_or("").to_lowercase().contains(&query)
        })
        .collect();
    rows.sort_by(|a, b| a.repo_id.cmp(&b.repo_id));
    if rows.is_empty() {
        println!("no listings match {:?}", query_parts.join(" "));
        return Ok(());
    }
    println!("{:<40} {:<8} {:<12} {:<20} {}", "REPO", "KIND", "LICENCE", "PIPELINE", "TAGS");
    for l in rows {
        println!(
            "{:<40} {:<8} {:<12} {:<20} {}",
            l.repo_id,
            kind_str(&l.kind),
            l.card.licence,
            l.card.pipeline_tag.as_deref().unwrap_or("-"),
            l.card.tags.join(",")
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- pull / verify

fn safe_join(base: &Path, rel: &str) -> Res<PathBuf> {
    let p = Path::new(rel);
    if p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("unsafe path in manifest: {rel}"));
    }
    Ok(base.join(p))
}

fn curl_download(url: &str, dest: &Path) -> Res<()> {
    let status = Command::new("curl")
        .args(["-fL", "--silent", "--show-error", "-o"])
        .arg(dest)
        .arg(url)
        .status()
        .map_err(|e| format!("could not run curl (needed for https locator {url}): {e}"))?;
    if !status.success() {
        return Err(format!("curl failed ({status}) downloading {url}"));
    }
    Ok(())
}

/// Download with a hard size cap (curl --max-filesize): a hostile or
/// misreported upstream file cannot fill the disk / memory (G-7).
fn curl_download_capped(url: &str, dest: &Path, max_bytes: u64) -> Res<()> {
    let status = Command::new("curl")
        .args(["-fL", "--silent", "--show-error", "--max-filesize"])
        .arg(max_bytes.to_string())
        .arg("-o")
        .arg(dest)
        .arg(url)
        .status()
        .map_err(|e| format!("could not run curl (needed for {url}): {e}"))?;
    if !status.success() {
        let _ = fs::remove_file(dest);
        return Err(format!(
            "curl failed ({status}) downloading {url} (cap {max_bytes} bytes;              file may exceed the cap or the URL is dead)"
        ));
    }
    let size = fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
    if size > max_bytes {
        let _ = fs::remove_file(dest);
        return Err(format!("download of {url} exceeded cap {max_bytes} bytes"));
    }
    Ok(())
}

fn curl_fetch(url: &str) -> Res<String> {
    let out = Command::new("curl")
        .args(["-fsSL", "--connect-timeout", "10", "--max-time", "30",
               "--max-filesize", "8388608", url])
        .output()
        .map_err(|e| format!("could not run curl: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "curl failed ({}) fetching {url}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("non-utf8 response from {url}: {e}"))
}

fn check_file(path: &Path, entry: &FileEntry) -> Res<()> {
    if entry.sha256.is_empty() {
        eprintln!("warning: {} has no recorded sha256 (imported non-LFS file); unverified", entry.path);
        return Ok(());
    }
    let (sha, size, _) = hash_file(path)?;
    if sha != entry.sha256 {
        return Err(format!(
            "SHA256 MISMATCH for {}: expected {}, got {} — refusing corrupt/tampered bytes",
            entry.path, entry.sha256, sha
        ));
    }
    if entry.size != 0 && size != entry.size {
        return Err(format!("size mismatch for {}: expected {}, got {}", entry.path, entry.size, size));
    }
    Ok(())
}

fn cmd_pull(args: &[String]) -> Res<()> {
    let mut needle: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    let mut net = NetOpts::default();
    let mut reseed_secs: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        if take_net_flag(&mut net, args, &mut i)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--out" => { i += 1; out = Some(PathBuf::from(args.get(i).ok_or("--out needs a value")?)); }
            // G-13: downloaders become seeders.
            "--reseed" => reseed_secs = Some(u64::MAX),
            "--reseed-seconds" => {
                i += 1;
                reseed_secs = Some(args.get(i).ok_or("--reseed-seconds needs a value")?.parse()
                    .map_err(|_| "--reseed-seconds must be a number".to_string())?);
            }
            flag if flag.starts_with("--") => return Err(format!("pull: unknown flag {flag}")),
            positional => {
                if needle.is_some() { return Err(format!("pull: unexpected argument {positional}")); }
                needle = Some(positional.to_string());
            }
        }
        i += 1;
    }
    let needle = needle.ok_or("usage: freeharbour pull <repo_id|slug> [--out dir] [--network] [--reseed]")?;
    let state = if net.network {
        // Exact repo_id -> only its shard; bare slug -> merge all shards.
        let shards = if needle.contains('/') {
            Some(vec![RegistryState::shard_of(&needle)])
        } else {
            None
        };
        let st = fetch_registry_network(&net, shards)?;
        println!("source: network {} ({} listing(s) in registry state)",
            net.url(), st.listings.len());
        st
    } else {
        load_registry()?
    };
    let listing = resolve(&state, &needle)?.clone();
    if net.network {
        // Cache the network listing locally so verify/pull work offline.
        let mut local = load_registry()?;
        let one: RegistryState = serde_json::from_value(serde_json::json!({
            "listings": { listing.repo_id.clone(): listing.clone() }
        })).map_err(|e| e.to_string())?;
        local.merge(one);
        save_registry(&local)?;
    }
    if !listing.verify() {
        return Err(format!("SIGNATURE/TREE_ROOT VERIFICATION FAILED for {} — not pulling", listing.repo_id));
    }
    let out_dir = out.unwrap_or_else(|| PathBuf::from(&listing.slug));
    fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;

    for entry in &listing.manifest.files {
        let dest = safe_join(&out_dir, &entry.path)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let blob = blobs_dir().join(&entry.sha256);
        if !entry.sha256.is_empty() && blob.is_file() {
            fs::copy(&blob, &dest).map_err(|e| e.to_string())?;
            println!("  {} (local blob)", entry.path);
        } else if let Some(loc) = entry.locators.iter().find(|l| l.kind == "iroh") {
            println!("  {} (iroh ticket)", entry.path);
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            rt.block_on(freeharbour_transport::fetch_ticket_str(&loc.ref_, &dest))
                .map_err(|e| format!("iroh fetch {}: {e}", entry.path))?;
        } else if let Some(loc) = entry.locators.iter().find(|l| l.kind == "https") {
            println!("  {} (https {})", entry.path, loc.ref_);
            curl_download(&loc.ref_, &dest)?;
        } else if let Some(loc) = entry.locators.iter().find(|l| l.kind == "local") {
            let src = home().join(&loc.ref_);
            if !src.is_file() {
                return Err(format!("no local blob and no https locator for {} (looked at {})", entry.path, src.display()));
            }
            fs::copy(&src, &dest).map_err(|e| e.to_string())?;
            println!("  {} (local locator)", entry.path);
        } else if let Some(loc) = entry.locators.iter().find(|l| l.kind == "bittorrent") {
            return Err(format!(
                "only a bittorrent locator for {} ({}); Freeharbour exports magnets but                  bundles no torrent client — fetch it with a torrent client, or ask the                  publisher for an iroh/https locator",
                entry.path, loc.ref_
            ));
        } else {
            return Err(format!("no usable locator for {}", entry.path));
        }
        check_file(&dest, entry)?;
    }
    println!("pulled {} rev {} -> {}", listing.repo_id, listing.latest_rev, out_dir.display());
    println!("verified: manifest signature, tree_root, {} file sha256", listing.manifest.files.len());
    // Store pulled bytes in the local blob store so this box can serve
    // them (serve-registry / future pulls) without re-downloading.
    for entry in &listing.manifest.files {
        if entry.sha256.len() == 64 {
            let _ = store_blob(&out_dir.join(&entry.path), &entry.sha256);
        }
    }
    match reseed_secs {
        Some(secs) => {
            // G-13: become a seeder for exactly the bytes just verified.
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            let node = rt.block_on(spawn_iroh()).map_err(|e| format!("iroh reseed node: {e}"))?;
            for entry in &listing.manifest.files {
                let (_info, ticket) = rt.block_on(node.add_path(&out_dir.join(&entry.path)))
                    .map_err(|e| format!("iroh reseed {}: {e}", entry.path))?;
                println!("reseeding {} ticket: {}", entry.path, ticket.encode());
            }
            println!("reseeding {} via iroh (Ctrl-C to stop)...", listing.repo_id);
            rt.block_on(async {
                if secs == u64::MAX {
                    let _ = tokio::signal::ctrl_c().await;
                } else {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = tokio::time::sleep(std::time::Duration::from_secs(secs)) => {}
                    }
                }
            });
        }
        None => {
            println!(
                "note: not reseeding. Run `freeharbour pull {} --reseed` or                  `freeharbour seed {}` to serve these bytes to other pullers.",
                listing.repo_id,
                out_dir.display()
            );
        }
    }
    Ok(())
}

fn cmd_verify(args: &[String]) -> Res<()> {
    let mut dir: Option<PathBuf> = None;
    let mut repo: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" => { i += 1; repo = Some(args.get(i).ok_or("--repo needs a value")?.clone()); }
            flag if flag.starts_with("--") => return Err(format!("verify: unknown flag {flag}")),
            positional => {
                if dir.is_some() { return Err(format!("verify: unexpected argument {positional}")); }
                dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }
    let dir = dir.ok_or("usage: freeharbour verify <dir> --repo <repo_id|slug>")?;
    let repo = repo.ok_or("verify: --repo is required")?;
    let state = load_registry()?;
    let listing = resolve(&state, &repo)?;
    let mut failures = 0;
    if listing.verify() {
        println!("OK   manifest signature + tree_root ({})", listing.repo_id);
    } else {
        println!("FAIL manifest signature / tree_root ({})", listing.repo_id);
        failures += 1;
    }
    for entry in &listing.manifest.files {
        let path = safe_join(&dir, &entry.path)?;
        if !path.is_file() {
            println!("FAIL {} missing", entry.path);
            failures += 1;
            continue;
        }
        match check_file(&path, entry) {
            Ok(()) => println!("OK   {}", entry.path),
            Err(e) => { println!("FAIL {e}"); failures += 1; }
        }
    }
    if failures > 0 {
        return Err(format!("verify FAILED: {failures} problem(s) in {}", dir.display()));
    }
    println!("verify OK: {} matches {} rev {}", dir.display(), listing.repo_id, listing.latest_rev);
    Ok(())
}

// ---------------------------------------------------------------- import hf:

/// Permissive licences Freeharbour will mirror without a human decision.
pub fn permissive_licence(licence: &str) -> bool {
    matches!(
        licence.trim().to_lowercase().as_str(),
        "apache-2.0" | "mit" | "bsd" | "bsd-2-clause" | "bsd-3-clause" | "cc0" | "cc0-1.0"
    )
}

fn licence_from_hf(api: &serde_json::Value) -> Option<String> {
    if let Some(l) = api.pointer("/cardData/license").and_then(|v| v.as_str()) {
        return Some(l.to_string());
    }
    if let Some(l) = api.get("license").and_then(|v| v.as_str()) {
        return Some(l.to_string());
    }
    api.get("tags")?.as_array()?.iter().filter_map(|t| t.as_str())
        .find_map(|t| t.strip_prefix("license:").map(|s| s.to_string()))
}

fn slugify(s: &str) -> String {
    let mut out: String = s.to_lowercase().chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '-' })
        .collect();
    while out.starts_with(['.', '-']) { out.remove(0); }
    if out.is_empty() { out = "imported".into(); }
    out
}

/// Pinned upstream revision from HF API JSON (`sha`), if well-formed.
pub fn import_revision(api: &serde_json::Value) -> Option<String> {
    let sha = api.get("sha").and_then(|v| v.as_str())?;
    (sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())).then(|| sha.to_string())
}

fn hf_path_escape(path: &str) -> String {
    path.replace('%', "%25").replace(' ', "%20").replace('#', "%23").replace('?', "%3F")
}

/// Does fetched LICENSE text match the declared licence family?
/// Conservative keyword check; a mismatch fails the import loudly.
pub fn licence_text_matches(licence: &str, text: &str) -> bool {
    let t = text.to_lowercase();
    match licence.trim().to_lowercase().as_str() {
        "apache-2.0" => t.contains("apache license"),
        "mit" => t.contains("mit license") || t.contains("permission is hereby granted"),
        "bsd" | "bsd-2-clause" | "bsd-3-clause" => t.contains("redistribution and use"),
        "cc0" | "cc0-1.0" => t.contains("cc0") || t.contains("public domain"),
        _ => false,
    }
}

/// Pure import builder (no network): HF API JSON -> signed-ready manifest.
/// Hardened (G-7):
/// - refuses non-permissive / unknown licences and gated repos;
/// - requires the pinned revision `sha` and puts it in every locator
///   (`resolve/<sha>/...`, never `resolve/main`);
/// - slug keeps the owner (`owner-model`, dots -> `-`, matching the
///   seed catalogue) so same-named models from different owners cannot
///   collide under one importer identity;
/// - LFS sha256 recorded when present and well-formed; files without a
///   hash are left empty here and MUST be hashed (capped download) or
///   the import fails in `cmd_import` — never silently unhashed.
/// Weights are NOT downloaded by the builder; locators point at HF.
pub fn build_import_manifest(
    id: &Identity,
    owner_model: &str,
    api: &serde_json::Value,
    created_unix: u64,
) -> Res<Manifest> {
    let (owner, model) = owner_model.split_once('/')
        .filter(|(o, m)| !o.is_empty() && !m.is_empty() && !m.contains('/'))
        .ok_or_else(|| format!("import expects hf:<owner/model>, got {owner_model:?}"))?;
    match api.get("gated") {
        Some(serde_json::Value::Bool(true)) => {
            return Err(format!("refusing to import {owner_model}: repo is gated"));
        }
        Some(serde_json::Value::String(g)) if g != "false" && !g.is_empty() => {
            return Err(format!("refusing to import {owner_model}: repo is gated ({g})"));
        }
        _ => {}
    }
    if api.get("private").and_then(|v| v.as_bool()) == Some(true) {
        return Err(format!("refusing to import {owner_model}: repo is private"));
    }
    let licence = licence_from_hf(api).unwrap_or_else(|| "unknown".into());
    if !permissive_licence(&licence) {
        return Err(format!(
            "refusing to import {owner_model}: licence {licence:?} is not in the permissive set \
             (apache-2.0, mit, bsd, bsd-2-clause, bsd-3-clause, cc0). \
             Mirroring it needs a human licence decision, not an import."
        ));
    }
    let revision = import_revision(api).ok_or_else(|| format!(
        "refusing to import {owner_model}: HF API gave no pinned revision sha; \
         importing at a moving branch would break hash/licence pinning"
    ))?;
    let siblings = api.get("siblings").and_then(|v| v.as_array())
        .ok_or_else(|| format!("HF API response for {owner_model} has no siblings list"))?;
    if siblings.is_empty() {
        return Err(format!("HF API response for {owner_model} lists no files"));
    }
    let mut files = Vec::new();
    for sib in siblings {
        let Some(path) = sib.get("rfilename").and_then(|v| v.as_str()) else { continue };
        let sha = sib.pointer("/lfs/oid").and_then(|v| v.as_str())
            .or_else(|| sib.pointer("/lfs/sha256").and_then(|v| v.as_str()))
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or("")
            .to_string();
        let size = sib.get("size").and_then(|v| v.as_u64())
            .or_else(|| sib.pointer("/lfs/size").and_then(|v| v.as_u64()))
            .unwrap_or(0);
        files.push(FileEntry {
            path: path.to_string(),
            size,
            sha256: sha,
            chunks: vec![],
            locators: vec![Locator {
                kind: "https".into(),
                ref_: format!(
                    "https://huggingface.co/{owner}/{model}/resolve/{revision}/{}",
                    hf_path_escape(path)
                ),
            }],
        });
    }
    if files.is_empty() {
        return Err(format!("HF API response for {owner_model} lists no usable files"));
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let tags: Vec<String> = api.get("tags").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|t| t.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    let slug = format!("{}-{}", slugify(owner), slugify(model)).replace('.', "-");
    let manifest: Manifest = serde_json::from_value(serde_json::json!({
        "v": 1,
        "kind": "model",
        "repo_id": format!("{}/{}", id.owner_id, slug),
        "slug": slug,
        "owner_id": id.owner_id.clone(),
        "public_key": id.public_key.clone(),
        "parent": null,
        "created_unix": created_unix,
        "message": format!(
            "import hf:{owner_model}@{revision} (licence {licence}, unmodified, pinned revision, https locators only)"
        ),
        "card": {
            "licence": licence.clone(),
            "pipeline_tag": api.get("pipeline_tag").and_then(|v| v.as_str()),
            "tags": tags,
            "base_model": null,
            "language": [],
        },
        "card_markdown": format!(
            "# {owner}/{model}\n\nMirrored (metadata + https locators only, weights not re-hosted) \
             from https://huggingface.co/{owner}/{model} at pinned revision {revision} \
             under licence {licence}. Original publisher: {owner}. \
             Attribution and licence of the original publisher apply; not affiliated.\n"
        ),
        "tree_root": "",
        "files": files,
        "signature": "",
    })).map_err(|e| format!("building import manifest: {e}"))?;
    Ok(manifest)
}

pub struct ImportOpts {
    pub max_hash_bytes: u64,
    pub allow_unhashed: bool,
}
impl Default for ImportOpts {
    fn default() -> Self {
        ImportOpts { max_hash_bytes: 10_000_000, allow_unhashed: false }
    }
}

/// Import one HF model: metadata + pinned locators, hash small non-LFS
/// files (capped), fetch README/LICENSE and check the licence text.
/// Fails loudly on any unhashed file unless explicitly allowed.
fn import_one(
    id: &Identity,
    owner_model: &str,
    opts: &ImportOpts,
    expect_revision: Option<&str>,
    expect_licence: Option<&str>,
) -> Res<Listing> {
    let url = format!("https://huggingface.co/api/models/{owner_model}?blobs=true");
    let raw = curl_fetch(&url).map_err(|e| {
        format!("could not fetch HF metadata for {owner_model} (network?): {e}")
    })?;
    let api: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("HF API returned non-JSON for {owner_model}: {e}"))?;
    if let Some(err) = api.get("error").and_then(|v| v.as_str()) {
        return Err(format!("HF API error for {owner_model}: {err}"));
    }
    if let Some(want) = expect_revision {
        match import_revision(&api) {
            Some(got) if got == want => {}
            Some(got) => return Err(format!(
                "{owner_model}: upstream revision moved (catalogue pins {want}, HF now {got}); \
                 re-verify licence/hashes and update the catalogue pin before importing"
            )),
            None => return Err(format!("{owner_model}: HF API gave no revision sha")),
        }
    }
    if let Some(want) = expect_licence {
        let got = licence_from_hf(&api).unwrap_or_else(|| "unknown".into());
        if !got.eq_ignore_ascii_case(want) {
            return Err(format!(
                "{owner_model}: licence mismatch (catalogue says {want}, HF metadata says {got}); \
                 refusing until a human resolves it"
            ));
        }
    }
    let mut manifest = build_import_manifest(id, owner_model, &api, now())?;
    let licence = manifest.card.licence.clone();

    // Fetch README + LICENSE at the pinned revision (they are manifest
    // files; a failed fetch of a listed file fails the import).
    fn find_file(manifest: &Manifest, names: &[&str]) -> Option<FileEntry> {
        manifest.files.iter()
            .find(|f| names.iter().any(|n| f.path.eq_ignore_ascii_case(n)))
            .cloned()
    }
    if let Some(readme) = find_file(&manifest, &["README.md"]) {
        let loc = readme.locators[0].ref_.clone();
        let tmp = blobs_dir().join(".hf-readme-tmp");
        fs::create_dir_all(blobs_dir()).map_err(|e| e.to_string())?;
        curl_download_capped(&loc, &tmp, 1_000_000)
            .map_err(|e| format!("fetching README for {owner_model}: {e}"))?;
        let text = fs::read_to_string(&tmp)
            .map_err(|e| format!("README for {owner_model} is not UTF-8: {e}"))?;
        let _ = fs::remove_file(&tmp);
        let header = manifest.card_markdown.clone();
        manifest.card_markdown = cap_card_markdown(&format!("{header}\n---\n\n{text}"));
    }
    match find_file(&manifest, &["LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md"]) {
        Some(lic) => {
            let loc = lic.locators[0].ref_.clone();
            let tmp = blobs_dir().join(".hf-license-tmp");
            fs::create_dir_all(blobs_dir()).map_err(|e| e.to_string())?;
            curl_download_capped(&loc, &tmp, 1_000_000)
                .map_err(|e| format!("fetching LICENSE for {owner_model}: {e}"))?;
            let text = fs::read_to_string(&tmp).unwrap_or_default();
            let _ = fs::remove_file(&tmp);
            if !licence_text_matches(&licence, &text) {
                return Err(format!(
                    "{owner_model}: LICENSE file text does not match declared licence \
                     {licence:?}; refusing until a human reads it"
                ));
            }
            println!("  licence {licence} verified against LICENSE file text");
        }
        None => {
            println!(
                "  warning: {owner_model} has no LICENSE file; licence {licence} rests on \
                 HF card metadata only"
            );
        }
    }

    // Hash every file that lacks an LFS sha256, with a hard download cap.
    // Unknown size (0) is NOT trusted: the cap is enforced by curl.
    let mut unhashed: Vec<String> = Vec::new();
    for f in manifest.files.iter_mut() {
        if !f.sha256.is_empty() {
            continue;
        }
        if f.size > opts.max_hash_bytes {
            unhashed.push(format!("{} ({} bytes, no LFS hash, over {}-byte hash cap)",
                f.path, f.size, opts.max_hash_bytes));
            continue;
        }
        let loc = f.locators.iter().find(|l| l.kind == "https")
            .ok_or_else(|| format!("{} has no https locator to hash from", f.path))?
            .ref_.clone();
        fs::create_dir_all(blobs_dir()).map_err(|e| e.to_string())?;
        let tmp = blobs_dir().join(format!(".hf-tmp-{}", std::process::id()));
        curl_download_capped(&loc, &tmp, opts.max_hash_bytes)
            .map_err(|e| format!("hashing {} of {owner_model}: {e}", f.path))?;
        let (sha, size, chunks) = hash_file(&tmp)?;
        if f.size != 0 && size != f.size {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "{} of {owner_model}: size mismatch (HF said {}, downloaded {}) — \
                 upstream moved or truncated; refusing",
                f.path, f.size, size
            ));
        }
        f.sha256 = sha.clone();
        f.size = size;
        f.chunks = chunks;
        let dest = blobs_dir().join(&sha);
        if dest.exists() {
            let _ = fs::remove_file(&tmp);
        } else {
            fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
        }
    }
    if !unhashed.is_empty() && !opts.allow_unhashed {
        return Err(format!(
            "refusing to import {owner_model}: {} file(s) would be unhashed: {}. \
             Raise --max-hash-bytes, or pass --allow-unhashed to accept unverified \
             files explicitly (they will not publish to registry contracts).",
            unhashed.len(),
            unhashed.join(", ")
        ));
    }
    if !unhashed.is_empty() {
        eprintln!("warning: importing {owner_model} with UNHASHED files (--allow-unhashed): {}",
            unhashed.join(", "));
    }
    register(id, manifest)
}

fn cmd_import(args: &[String]) -> Res<()> {
    let mut spec: Option<String> = None;
    let mut catalogue: Option<PathBuf> = None;
    let mut tier: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut dry_run = false;
    let mut opts = ImportOpts::default();
    let mut net = NetOpts::default();
    let mut i = 0;
    while i < args.len() {
        if take_net_flag(&mut net, args, &mut i)? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--catalogue" => { i += 1; catalogue = Some(PathBuf::from(args.get(i).ok_or("--catalogue needs a value")?)); }
            "--tier" => { i += 1; tier = Some(args.get(i).ok_or("--tier needs a value")?.clone()); }
            "--limit" => { i += 1; limit = Some(args.get(i).ok_or("--limit needs a value")?.parse()
                .map_err(|_| "--limit must be a number".to_string())?); }
            "--dry-run" => dry_run = true,
            "--allow-unhashed" => opts.allow_unhashed = true,
            "--max-hash-bytes" => { i += 1; opts.max_hash_bytes = args.get(i)
                .ok_or("--max-hash-bytes needs a value")?.parse()
                .map_err(|_| "--max-hash-bytes must be a number".to_string())?; }
            flag if flag.starts_with("--") => return Err(format!("import: unknown flag {flag}")),
            positional => {
                if spec.is_some() { return Err(format!("import: unexpected argument {positional}")); }
                spec = Some(positional.to_string());
            }
        }
        i += 1;
    }
    let id = load_identity()?;

    if let Some(cat_path) = catalogue {
        return import_catalogue(&id, &cat_path, tier.as_deref(), limit, dry_run, &opts, &net);
    }

    let spec = spec.ok_or(
        "usage: freeharbour import hf:<owner/model> | freeharbour import --catalogue seed/catalogue.json [--tier core]")?;
    let owner_model = spec.strip_prefix("hf:")
        .ok_or_else(|| format!("only hf:<owner/model> imports are supported, got {spec:?}"))?;
    let listing = import_one(&id, owner_model, &opts, None, None)?;
    println!("imported hf:{owner_model} (metadata + pinned https locators; weights not downloaded)");
    println!("repo_id: {}", listing.repo_id);
    println!("rev_id: {}", listing.latest_rev);
    println!("licence: {}  files: {}", listing.card.licence, listing.manifest.files.len());
    if net.network {
        publish_listing_network(&id, &listing, &net)?;
    }
    Ok(())
}

/// G-6: batch-import the seed catalogue. Licence-verified entries only;
/// unverified entries (the Whisper four) are flagged and skipped until a
/// human resolves them. Metadata/listings only — model weights are
/// never downloaded here (small config/readme/licence files are hashed
/// under the cap). Pinned revisions/licences in the catalogue are
/// checked against live HF metadata for every entry imported.
fn import_catalogue(
    id: &Identity,
    cat_path: &Path,
    tier: Option<&str>,
    limit: Option<usize>,
    dry_run: bool,
    opts: &ImportOpts,
    net: &NetOpts,
) -> Res<()> {
    let raw = fs::read_to_string(cat_path)
        .map_err(|e| format!("{}: {e}", cat_path.display()))?;
    let cat: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("{} is not valid JSON: {e}", cat_path.display()))?;
    let models = cat.get("models").and_then(|v| v.as_array())
        .ok_or_else(|| format!("{} has no models array", cat_path.display()))?;
    let (mut imported, mut skipped_unverified, mut skipped_tier, mut failed) = (0, 0, 0, 0);
    let mut failures: Vec<String> = Vec::new();
    for m in models {
        let hf_id = m.get("hf_id").and_then(|v| v.as_str()).unwrap_or("?");
        if let Some(t) = tier {
            if t != "all" && m.get("tier").and_then(|v| v.as_str()) != Some(t) {
                skipped_tier += 1;
                continue;
            }
        }
        if m.get("licence_verified").and_then(|v| v.as_bool()) != Some(true) {
            skipped_unverified += 1;
            println!(
                "SKIP (licence unverified, flagged): {hf_id} — {}",
                m.get("licence_note").and_then(|v| v.as_str()).unwrap_or("resolve licence first")
            );
            continue;
        }
        let licence = m.get("licence").and_then(|v| v.as_str()).unwrap_or("");
        if !permissive_licence(licence) {
            failed += 1;
            failures.push(format!("{hf_id}: catalogue licence {licence:?} not permissive"));
            continue;
        }
        if let Some(l) = limit {
            if imported >= l {
                println!("limit {l} reached; stopping");
                break;
            }
        }
        let revision = m.get("revision").and_then(|v| v.as_str());
        if dry_run {
            println!("would import {hf_id} licence={licence} revision={}",
                revision.unwrap_or("(unpinned in catalogue)"));
            imported += 1;
            continue;
        }
        println!("importing {hf_id} ...");
        match import_one(id, hf_id, opts, revision, Some(licence)) {
            Ok(listing) => {
                imported += 1;
                println!("  ok {} rev {}", listing.repo_id, listing.latest_rev);
                if net.network {
                    if let Err(e) = publish_listing_network(id, &listing, net) {
                        failed += 1;
                        failures.push(format!("{hf_id}: network publish: {e}"));
                    }
                }
            }
            Err(e) => {
                failed += 1;
                failures.push(format!("{hf_id}: {e}"));
                eprintln!("  FAILED {hf_id}: {e}");
            }
        }
    }
    println!(
        "catalogue import{}: {imported} imported, {skipped_unverified} skipped (licence unverified), \
         {skipped_tier} skipped (tier), {failed} failed. Weights were NOT downloaded; \
         listings carry pinned https locators only until seeded.",
        if dry_run { " (dry-run)" } else { "" }
    );
    if failed > 0 {
        return Err(format!("catalogue import had {failed} failure(s):\n  {}",
            failures.join("\n  ")));
    }
    Ok(())
}

// ---------------------------------------------------------------- serve-registry

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn landing_page() -> String {
    let state = load_registry().unwrap_or_default();
    let mut rows = String::new();
    for l in state.listings.values() {
        rows.push_str(&format!(
            "<li><strong>{}</strong> ({}, {}) tags: {}<br><small>rev {}</small></li>\n",
            html_escape(&l.repo_id),
            kind_str(&l.kind),
            html_escape(&l.card.licence),
            html_escape(&l.card.tags.join(", ")),
            html_escape(&l.latest_rev),
        ));
    }
    if rows.is_empty() { rows = "<li>No listings yet — <code>freeharbour push</code> one.</li>".into(); }
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Freeharbour registry</title></head>\
         <body><h1>Freeharbour registry</h1><p>{} listing(s). \
         Machine-readable: <a href=\"/registry.json\">/registry.json</a>; \
         blobs at <code>/blobs/&lt;sha256&gt;</code>.</p><ul>{rows}</ul></body></html>",
        state.listings.len()
    )
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// serve-registry write protection (G-22): POST endpoints require a
/// bearer token (`X-Freeharbour-Token` or `Authorization: Bearer ...`)
/// and, when a browser sends an Origin, it must be loopback or
/// explicitly allow-listed — a random web page POSTing to 127.0.0.1
/// gets 403, a local process without the token gets 401.
#[derive(Clone)]
pub struct ServeConfig {
    pub token: Option<String>,
    pub allowed_origins: Vec<String>,
}

fn origin_allowed(origin: &str, cfg: &ServeConfig) -> bool {
    if cfg.allowed_origins.iter().any(|o| o == origin) {
        return true;
    }
    // Loopback origins on any port (local UI dev servers).
    let host = origin
        .split("://").nth(1).unwrap_or("")
        .split('/').next().unwrap_or("")
        .rsplit('@').next().unwrap_or("");
    let host = host.strip_prefix('[')
        .map(|r| r.split(']').next().unwrap_or(""))
        .unwrap_or_else(|| host.split(':').next().unwrap_or(""));
    matches!(host, "127.0.0.1" | "::1" | "localhost")
}

fn token_matches(given: &str, want: &str) -> bool {
    // Constant-time-ish compare; tokens are local-only, this is belt+braces.
    let (a, b) = (given.as_bytes(), want.as_bytes());
    if a.len() != b.len() { return false; }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Returns Some((status, body)) if the POST must be rejected.
fn check_post_auth(headers: &std::collections::HashMap<String, String>, cfg: &ServeConfig)
    -> Option<(&'static str, &'static str)>
{
    if let Some(origin) = headers.get("origin") {
        if !origin_allowed(origin, cfg) {
            return Some(("403 Forbidden",
                "{\"ok\":false,\"error\":\"origin not allowed\"}\n"));
        }
    }
    if let Some(want) = &cfg.token {
        let given = headers.get("x-freeharbour-token").cloned()
            .or_else(|| headers.get("authorization")
                .and_then(|a| a.to_lowercase().strip_prefix("bearer ").map(|_| a[7..].trim().to_string())));
        match given {
            Some(g) if token_matches(&g, want) => None,
            _ => Some(("401 Unauthorized",
                "{\"ok\":false,\"error\":\"missing or wrong X-Freeharbour-Token\"}\n")),
        }
    } else {
        None
    }
}

fn handle_conn(mut stream: TcpStream, cfg: ServeConfig) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 65536 { break; }
            }
            Err(_) => break,
        }
    }
    // read body per Content-Length
    let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..head_end]).to_lowercase();
    let clen: usize = head.lines().find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok()).unwrap_or(0).min(1_000_000);
    while buf.len() < head_end + clen {
        match stream.read(&mut chunk) { Ok(0) => break, Ok(n) => buf.extend_from_slice(&chunk[..n]), Err(_) => break }
    }
    if buf.is_empty() { return; }
    let body: Vec<u8> = buf.get(head_end..head_end + clen).unwrap_or(&[]).to_vec();
    // Parse headers (names lowercased) for the POST auth check.
    let headers: std::collections::HashMap<String, String> =
        String::from_utf8_lossy(&buf[..head_end]).lines().skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
        .collect();
    let req = String::from_utf8_lossy(&buf);
    let mut parts = req.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");
    if method == "POST" {
        if let Some((status, msg)) = check_post_auth(&headers, &cfg) {
            respond(&mut stream, status, "application/json", msg.as_bytes());
            return;
        }
    }
    if method == "POST" && path == "/api/publish" {
        // Accept a UI publish draft; signing/publishing stays a CLI/delegate step.
        let v: Result<serde_json::Value, _> = serde_json::from_slice(&body);
        match v {
            Ok(v) => {
                let f = home().join("pending-publish.json");
                let _ = fs::create_dir_all(home());
                match fs::write(&f, serde_json::to_vec_pretty(&v).unwrap_or_default()) {
                    Ok(()) => respond(&mut stream, "202 Accepted", "application/json",
                        b"{\"ok\":true,\"status\":\"draft stored; sign+publish via freeharbour push or delegate\"}\n"),
                    Err(e) => respond(&mut stream, "500 Internal Server Error", "application/json",
                        format!("{{\"ok\":false,\"error\":{e:?}}}\n").as_bytes()),
                }
            }
            Err(e) => respond(&mut stream, "400 Bad Request", "application/json",
                format!("{{\"ok\":false,\"error\":\"invalid JSON: {e}\"}}\n").as_bytes()),
        }
        return;
    }
    if path.starts_with("/api/social/") {
        let repo = path["/api/social/".len()..].replace(['/', '\\'], "_");
        let f = home().join(format!("social-{repo}.json"));
        if method == "GET" {
            let b = fs::read(&f).unwrap_or_else(|_| b"{\"likes\":0,\"comments\":[]}".to_vec());
            respond(&mut stream, "200 OK", "application/json", &b);
        } else if method == "POST" {
            if serde_json::from_slice::<serde_json::Value>(&body).is_err() {
                respond(&mut stream, "400 Bad Request", "application/json", b"{\"ok\":false}\n");
            } else {
                let _ = fs::create_dir_all(home());
                let _ = fs::write(&f, &body);
                respond(&mut stream, "200 OK", "application/json", b"{\"ok\":true}\n");
            }
        } else {
            respond(&mut stream, "405 Method Not Allowed", "text/plain", b"GET/POST only\n");
        }
        return;
    }
    if method != "GET" {
        respond(&mut stream, "405 Method Not Allowed", "text/plain", b"GET only\n");
        return;
    }
    match path {
        "/" => respond(&mut stream, "200 OK", "text/html; charset=utf-8", landing_page().as_bytes()),
        "/healthz" => respond(&mut stream, "200 OK", "text/plain", b"ok\n"),
        "/registry.json" => {
            let body = fs::read(registry_path())
                .unwrap_or_else(|_| serde_json::to_vec(&RegistryState::default()).unwrap());
            respond(&mut stream, "200 OK", "application/json", &body);
        }
        p if p.starts_with("/blobs/") => {
            let sha = &p["/blobs/".len()..];
            let valid = sha.len() == 64 && sha.chars().all(|c| c.is_ascii_hexdigit());
            if !valid {
                respond(&mut stream, "400 Bad Request", "text/plain", b"blob id must be a sha256 hex\n");
                return;
            }
            match fs::read(blobs_dir().join(sha)) {
                Ok(bytes) => respond(&mut stream, "200 OK", "application/octet-stream", &bytes),
                Err(_) => respond(&mut stream, "404 Not Found", "text/plain", b"no such blob\n"),
            }
        }
        _ => respond(&mut stream, "404 Not Found", "text/plain", b"not found\n"),
    }
}

fn cmd_serve(args: &[String]) -> Res<()> {
    let mut port: u16 = 8787;
    let mut token: Option<String> = std::env::var("FREEHARBOUR_SERVE_TOKEN").ok()
        .filter(|t| !t.is_empty());
    let mut no_token = false;
    let mut allowed_origins: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                port = args.get(i).ok_or("--port needs a value")?
                    .parse().map_err(|_| "--port must be a number 0-65535".to_string())?;
            }
            "--token" => {
                i += 1;
                token = Some(args.get(i).ok_or("--token needs a value")?.clone());
            }
            "--no-token" => no_token = true,
            "--allow-origin" => {
                i += 1;
                allowed_origins.push(args.get(i).ok_or("--allow-origin needs a value")?.clone());
            }
            other => return Err(format!("serve-registry: unknown argument {other}")),
        }
        i += 1;
    }
    let token = if no_token {
        eprintln!("warning: --no-token: POST endpoints accept any local writer (origin check still applies)");
        None
    } else {
        Some(token.unwrap_or_else(|| {
            use rand::RngCore;
            let mut b = [0u8; 24];
            rand::rngs::OsRng.fill_bytes(&mut b);
            hex::encode(b)
        }))
    };
    let cfg = ServeConfig { token: token.clone(), allowed_origins };
    fs::create_dir_all(blobs_dir()).map_err(|e| e.to_string())?;
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("could not bind 127.0.0.1:{port}: {e}"))?;
    let actual = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    println!("freeharbour registry serving http://127.0.0.1:{actual}/ (registry.json, blobs/<sha256>)");
    println!("home: {}", home().display());
    match &token {
        Some(t) => println!(
            "POST token (send as X-Freeharbour-Token header): {t}\n\
             Browser origins must be loopback or --allow-origin listed."
        ),
        None => println!("POST auth: DISABLED (--no-token)"),
    }
    let _ = std::io::stdout().flush();
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let cfg = cfg.clone();
                std::thread::spawn(move || handle_conn(stream, cfg));
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- transport cmds

/// Spawn the seeding iroh node (persistent store + endpoint identity).
/// FREEHARBOUR_IROH_LOCAL=1 = local-only (no relays/discovery; LAN/tests).
async fn spawn_iroh() -> Res<freeharbour_transport::IrohNode> {
    let store = home().join("iroh-store");
    if std::env::var("FREEHARBOUR_IROH_LOCAL").map(|v| v == "1").unwrap_or(false) {
        freeharbour_transport::IrohNode::spawn_local(Some(&store)).await
    } else {
        freeharbour_transport::IrohNode::spawn(Some(&store)).await
    }
    .map_err(|e| e.to_string())
}

fn cmd_seed(args: &[String]) -> Res<()> {
    let path = PathBuf::from(args.first().ok_or("usage: freeharbour seed <file|dir>")?);
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let node = spawn_iroh().await?;
        let (info, ticket) = node.add_path(&path).await.map_err(|e| e.to_string())?;
        println!("seeding {} ({} bytes, sha256 {})", info.name, info.size, info.sha256);
        println!("ticket: {}", ticket.encode());
        println!("locator: {{\"type\":\"iroh\",\"ref\":\"{}\"}}", ticket.encode());
        println!("Ctrl-C to stop.");
        tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
        Ok::<(), String>(())
    })
}

fn cmd_fetch(args: &[String]) -> Res<()> {
    let ticket = args.first().ok_or("usage: freeharbour fetch <ticket> [--out path]")?.clone();
    let mut out = PathBuf::from("fetched");
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--out" { i += 1; out = PathBuf::from(args.get(i).ok_or("--out needs a value")?); }
        i += 1;
    }
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let info = rt.block_on(freeharbour_transport::fetch_ticket_str(&ticket, &out))
        .map_err(|e| e.to_string())?;
    println!("fetched {} ({} bytes, sha256 {}) -> {}", info.name, info.size, info.sha256, out.display());
    Ok(())
}

fn cmd_torrent(args: &[String]) -> Res<()> {
    let path = PathBuf::from(args.first().ok_or("usage: freeharbour torrent <file|dir> [--out x.torrent]")?);
    let mut out: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--out" { i += 1; out = Some(PathBuf::from(args.get(i).ok_or("--out needs a value")?)); }
        i += 1;
    }
    let total: u64 = if path.is_file() { fs::metadata(&path).map(|m| m.len()).unwrap_or(0) } else { 0 };
    let opts = freeharbour_transport::torrent::TorrentOptions {
        piece_length: freeharbour_transport::torrent::suggested_piece_length(total),
        ..Default::default()
    };
    let exp = freeharbour_transport::torrent::create_torrent(&path, &opts).map_err(|e| e.to_string())?;
    if let Some(o) = &out { fs::write(o, &exp.metainfo).map_err(|e| e.to_string())?; println!("wrote {}", o.display()); }
    println!("infohash: {}", exp.info_hash_hex);
    println!("magnet: {}", exp.magnet);
    println!("locator: {{\"type\":\"bittorrent\",\"ref\":\"{}\"}}", exp.magnet);
    Ok(())
}


// ------------------------------------------------- signed state minting
// Secret key never leaves this process; outputs are signed JSON states
// for publish-live.sh / fdev. Used for profile, curator, branch, pointer.

fn write_out(args: &[String], json: &str) -> Res<()> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--out" {
            let p = args.get(i + 1).ok_or("--out needs a value")?;
            fs::write(p, json).map_err(|e| e.to_string())?;
            return Ok(());
        }
        i += 1;
    }
    println!("{json}");
    Ok(())
}
fn opt(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}
fn opts(args: &[String], flag: &str) -> Vec<String> {
    args.windows(2).filter(|w| w[0] == flag).map(|w| w[1].clone()).collect()
}

fn cmd_sign_profile(args: &[String]) -> Res<()> {
    let id = load_identity()?;
    let mut p: freeharbour_common::ProfileState = serde_json::from_value(serde_json::json!({
        "owner_id": id.owner_id.clone(),
        "public_key": id.public_key.clone(),
        "display_name": opt(args, "--name").or_else(display_name).unwrap_or_default(),
        "bio": opt(args, "--bio").unwrap_or_default(),
        "version": opt(args, "--version").and_then(|v| v.parse::<u64>().ok()).unwrap_or(1),
        "tombstone": false,
        "signature": "",
    })).map_err(|e| format!("building profile state: {e}"))?;
    p.signature = id.sign(&p.unsigned_bytes());
    write_out(args, &serde_json::to_string(&p).unwrap())
}

fn cmd_sign_curator(args: &[String]) -> Res<()> {
    let id = load_identity()?;
    let mut state: freeharbour_common::CuratorState =
        serde_json::from_value(serde_json::json!({
            "curator_id": id.owner_id.clone(),
            "public_key": id.public_key.clone(),
            "verdicts": {},
        })).map_err(|e| format!("building curator state: {e}"))?;
    if let (Some(repo), Some(action)) = (opt(args, "--repo"), opt(args, "--action")) {
        let v = freeharbour_contract_curator::sign_verdict(
            &id, &repo, &action, &opt(args, "--reason").unwrap_or_default(), now());
        state.verdicts.insert(repo, v);
    }
    write_out(args, &serde_json::to_string(&state).unwrap())
}

fn cmd_sign_branch(args: &[String]) -> Res<()> {
    let id = load_identity()?;
    let repo = opt(args, "--repo").ok_or("sign-branch needs --repo")?;
    let rev = opt(args, "--rev").ok_or("sign-branch needs --rev")?;
    let branch = opt(args, "--branch").unwrap_or_else(|| "main".into());
    let counter: u64 = opt(args, "--counter").and_then(|v| v.parse().ok()).unwrap_or_else(now);
    let p = freeharbour_contract_repo::sign_branch_pointer(&id, &repo, &branch, &rev, counter);
    write_out(args, &serde_json::to_string(&p).unwrap())
}

/// freeharbour pointer sign --sequence N --version V --shard 5=KEY ...
///   [--curator KEY] [--social KEY] [--ui KEY] [--legacy KEY]... [--note T] [--out f]
/// freeharbour pointer params [--out f]
/// freeharbour pointer show <state.json>
fn cmd_pointer(args: &[String]) -> Res<()> {
    use freeharbour_contract_pointer::{sign_pointer, PointerParams, PointerUpdate};
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let rest = &args[1.min(args.len())..];
    match sub {
        "params" => {
            let id = load_identity()?;
            write_out(rest, &String::from_utf8(PointerParams::from_identity(&id).to_bytes()).unwrap())
        }
        "sign" => {
            let id = load_identity()?;
            let mut shards = std::collections::BTreeMap::new();
            for kv in opts(rest, "--shard") {
                let (k, v) = kv.split_once('=').ok_or("--shard needs N=KEY")?;
                shards.insert(k.to_string(), v.to_string());
            }
            let state = sign_pointer(&id, PointerUpdate {
                sequence: opt(rest, "--sequence").and_then(|v| v.parse().ok()).unwrap_or(1),
                version: opt(rest, "--version").unwrap_or_else(|| "0.3.0".into()),
                registry_shards: shards,
                curator_address: opt(rest, "--curator").unwrap_or_default(),
                social_address: opt(rest, "--social"),
                ui_address: opt(rest, "--ui").unwrap_or_default(),
                legacy_addresses: opts(rest, "--legacy"),
                note: opt(rest, "--note").unwrap_or_default(),
            });
            write_out(rest, &String::from_utf8(freeharbour_contract_pointer::encode_state(&state)).unwrap())
        }
        "show" => {
            let path = rest.first().ok_or("pointer show needs a state file")?;
            let raw = fs::read(path).map_err(|e| e.to_string())?;
            let state = freeharbour_contract_pointer::parse_state(&raw)
                .ok_or("invalid pointer state")?;
            match &state.record {
                Some(r) => {
                    println!("sequence: {}", r.sequence);
                    println!("version: {}", r.version);
                    for (s, k) in &r.registry_shards { println!("registry shard {s}: {k}"); }
                    println!("curator: {}", r.curator_address);
                    if let Some(s) = &r.social_address { println!("social: {s}"); }
                    println!("ui: {}", r.ui_address);
                    println!("note: {}", r.note);
                }
                None => println!("uninitialized pointer"),
            }
            for a in state.legacy_addresses() { println!("legacy: {a}"); }
            Ok(())
        }
        _ => Err("usage: freeharbour pointer sign|params|show ...".into()),
    }
}

// ---------------------------------------------------------------- key export/import (G-12)

fn read_passphrase(confirm: bool) -> Res<String> {
    if let Ok(p) = std::env::var("FREEHARBOUR_PASSPHRASE") {
        if !p.is_empty() {
            return Ok(p);
        }
    }
    eprint!("passphrase: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    let pass = line.trim_end_matches(['\n', '\r']).to_string();
    if pass.is_empty() {
        return Err("passphrase must not be empty (set FREEHARBOUR_PASSPHRASE or type one)".into());
    }
    if confirm {
        eprint!("confirm passphrase: ");
        let _ = std::io::stderr().flush();
        let mut line2 = String::new();
        std::io::stdin().read_line(&mut line2).map_err(|e| e.to_string())?;
        if line2.trim_end_matches(['\n', '\r']) != pass {
            return Err("passphrases do not match".into());
        }
    }
    Ok(pass)
}

fn cmd_export_key(args: &[String]) -> Res<()> {
    let id = load_identity()?;
    let label = opt(args, "--label").unwrap_or_else(|| "default".into());
    let passphrase = read_passphrase(true)?;
    let export = keyexport::export_identity(&id, &label, &passphrase)?;
    match opt(args, "--out") {
        Some(path) => {
            fs::write(&path, &export).map_err(|e| e.to_string())?;
            chmod_600(Path::new(&path));
            println!("encrypted key export written to {path}");
        }
        None => println!("{export}"),
    }
    println!("owner_id: {}", id.owner_id);
    println!("Back this up offline with its passphrase. Losing both loses the catalogue/site identity; there is no recovery.");
    Ok(())
}

fn cmd_import_key(args: &[String]) -> Res<()> {
    let force = args.iter().any(|a| a == "--force");
    let path = args.iter().find(|a| !a.starts_with("--"))
        .ok_or("usage: freeharbour import-key <export.json> [--force]")?;
    let raw = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let passphrase = read_passphrase(false)?;
    let (label, id) = keyexport::import_identity(&raw, &passphrase)?;
    let dest = identity_path();
    if dest.exists() {
        let existing = load_identity()?;
        if existing.owner_id != id.owner_id && !force {
            return Err(format!(
                "existing identity {} would be replaced by {}; re-run with --force \
                 (the old identity.json is backed up first)",
                existing.owner_id, id.owner_id
            ));
        }
        if existing.owner_id != id.owner_id {
            let backup = home().join(format!("identity.json.bak-{}", now()));
            fs::copy(&dest, &backup).map_err(|e| e.to_string())?;
            chmod_600(&backup);
            println!("previous identity backed up to {}", backup.display());
        }
    }
    fs::create_dir_all(blobs_dir()).map_err(|e| e.to_string())?;
    let mut v = serde_json::to_value(&id).map_err(|e| e.to_string())?;
    if let Some(name) = display_name() {
        v["display_name"] = serde_json::Value::String(name);
    }
    fs::write(&dest, serde_json::to_string_pretty(&v).unwrap()).map_err(|e| e.to_string())?;
    chmod_600(&dest);
    // Self-test: sign + verify with the restored key.
    let sig = id.sign(b"freeharbour import-key self-test");
    if !freeharbour_common::verify(&id.public_key, b"freeharbour import-key self-test", &sig) {
        return Err("imported key failed sign/verify self-test".into());
    }
    println!("identity restored from {path} (label {label})");
    println!("owner_id: {}", id.owner_id);
    println!("public_key: {}", id.public_key);
    Ok(())
}

fn cmd_key(args: &[String]) -> Res<()> {
    match args.first().map(|s| s.as_str()) {
        Some("export") => cmd_export_key(&args[1..]),
        Some("import") => cmd_import_key(&args[1..]),
        _ => Err("usage: freeharbour key export [--out file] | freeharbour key import <file> [--force]".into()),
    }
}

// ---------------------------------------------------------------- dispatch

const USAGE: &str = "\
freeharbour — local-first model/dataset/space hub (Freenet-ready signed manifests)

USAGE:
  freeharbour init [--name X]
  freeharbour whoami
  freeharbour push <dir> --slug <slug> [--kind model|dataset|space]
                     --licence <spdx-id> (or README frontmatter; required, never guessed)
                     [--tag t]... [--message m] [--mirror-url https://host/base]
                     [--seed [--seed-serve]] [--network]
  freeharbour search [query] [--network [--shard N]...]
  freeharbour pull <repo_id|slug> [--out dir] [--network] [--reseed]
  freeharbour verify <dir> --repo <repo_id|slug>
  freeharbour import hf:<owner/model> [--network]
  freeharbour import --catalogue seed/catalogue.json [--tier core] [--dry-run] [--limit N]
  freeharbour export-key [--out file]   encrypted identity backup (passphrase)
  freeharbour import-key <file> [--force]  restore identity (also: key export|import)
  freeharbour serve-registry [--port 8787] [--token T] [--allow-origin O]...
                     POSTs need X-Freeharbour-Token; token printed at startup
  freeharbour seed <file|dir>          seed via iroh-blobs, prints ticket
  freeharbour fetch <ticket> [--out p] fetch+verify by iroh/TCP ticket
  freeharbour torrent <file|dir> [--out x.torrent]  magnet + .torrent export
  freeharbour pointer sign|params|show  signed pointer state (upgrade signpost)
  freeharbour sign-profile|sign-curator|sign-branch  mint signed states

State: $FREEHARBOUR_HOME or ~/.freeharbour/ (identity.json, registry.json, blobs/)
push reads README.md YAML frontmatter (licence/pipeline_tag/tags) as defaults;
--mirror-url adds https locators at <mirror-url>/<path> beside the local blob.
--network talks to a LOCAL Freenet node (default ws://127.0.0.1:7509,
--node-url / $FREEHARBOUR_NODE_URL to override; non-loopback refused
without --allow-remote-node). push --network PUTs repo + registry-shard
contracts and verifies by readback; search --network merges all shards;
pull --network resolves from registry state.
import mirrors metadata + pinned-revision https locators only (no weights),
refuses gated/non-permissive licences (allowed: apache-2.0, mit, bsd, cc0),
and fails on unhashed files. Catalogue import skips licence-unverified
entries (Whisper) until resolved.";

pub fn run(args: &[String]) -> i32 {
    let Some(cmd) = args.first() else {
        println!("{USAGE}");
        return 0;
    };
    let rest = &args[1..];
    let result = match cmd.as_str() {
        "init" => cmd_init(rest),
        "whoami" => cmd_whoami(),
        "push" => cmd_push(rest),
        "search" => cmd_search(rest),
        "pull" => cmd_pull(rest),
        "verify" => cmd_verify(rest),
        "import" => cmd_import(rest),
        "export-key" => cmd_export_key(rest),
        "import-key" => cmd_import_key(rest),
        "key" => cmd_key(rest),
        "serve-registry" => cmd_serve(rest),
        "seed" => cmd_seed(rest),
        "fetch" => cmd_fetch(rest),
        "torrent" => cmd_torrent(rest),
        "pointer" => cmd_pointer(rest),
        "sign-profile" => cmd_sign_profile(rest),
        "sign-curator" => cmd_sign_curator(rest),
        "sign-branch" => cmd_sign_branch(rest),
        "help" | "--help" | "-h" => { println!("{USAGE}"); return 0; }
        other => {
            eprintln!("unknown command {other:?}\n\n{USAGE}");
            return 2;
        }
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}
