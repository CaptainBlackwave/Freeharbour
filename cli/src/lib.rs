//! Freeharbour CLI: local-first publish / search / pull / verify / import.
//!
//! Works fully offline against a local registry at
//! `$FREEHARBOUR_HOME` (default `~/.freeharbour/`):
//!   identity.json  (0600 keyring, includes secret key — never published)
//!   registry.json  (freeharbour_common::RegistryState)
//!   blobs/<sha256> (content-addressed file bytes)
//!
//! Freenet publication is a later layer; manifests/listings produced here are
//! already signed with the shared types, so they can be lifted into contracts
//! unchanged. HTTPS transfer shells out to `curl` when present.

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
    if let Some(prev) = state.listings.get(&manifest.repo_id) {
        if manifest.parent.is_none() {
            manifest.parent = Some(prev.latest_rev.clone());
        }
    }
    manifest.tree_root = Manifest::compute_tree_root(&manifest.files);
    manifest.sign_with(id);
    let rev = manifest.rev_id();
    let mut listing = Listing {
        repo_id: manifest.repo_id.clone(),
        slug: manifest.slug.clone(),
        owner_id: id.owner_id.clone(),
        public_key: id.public_key.clone(),
        kind: manifest.kind.clone(),
        card: manifest.card.clone(),
        latest_rev: rev,
        updated_unix: now(),
        manifest,
        signature: String::new(),
    };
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
    let mut i = 0;
    let next = |i: &mut usize, flag: &str| -> Res<String> {
        *i += 1;
        args.get(*i).cloned().ok_or_else(|| format!("{flag} needs a value"))
    };
    while i < args.len() {
        match args[i].as_str() {
            "--slug" => slug = Some(next(&mut i, "--slug")?),
            "--kind" => kind = parse_kind(&next(&mut i, "--kind")?)?,
            "--licence" | "--license" => licence = Some(next(&mut i, "--licence")?),
            "--tag" => tags.push(next(&mut i, "--tag")?),
            "--message" | "-m" => message = Some(next(&mut i, "--message")?),
            "--mirror-url" => mirror_url = Some(next(&mut i, "--mirror-url")?),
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
    let card = CardMeta {
        licence: opts.licence.clone().or(fm.licence.clone()).unwrap_or_else(|| "apache-2.0".into()),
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

    let repo_id = format!("{}/{}", id.owner_id, opts.slug);
    let manifest = Manifest {
        v: 1,
        kind: opts.kind.clone(),
        repo_id: repo_id.clone(),
        slug: opts.slug.clone(),
        owner_id: id.owner_id.clone(),
        public_key: id.public_key.clone(),
        parent: None,
        created_unix: now(),
        message: opts.message.clone().unwrap_or_else(|| format!("push {}", opts.slug)),
        card,
        card_markdown,
        tree_root: String::new(), // filled by register()
        files,
        signature: String::new(),
    };
    let listing = register(&id, manifest)?;
    println!("pushed {} ({})", listing.repo_id, kind_str(&listing.kind));
    println!("repo_id: {}", listing.repo_id);
    println!("rev_id: {}", listing.latest_rev);
    println!("tree_root: {}", listing.manifest.tree_root);
    println!("files: {}  total_bytes: {total}", listing.manifest.files.len());
    println!("registry: {}", registry_path().display());
    Ok(())
}

// ---------------------------------------------------------------- search

fn cmd_search(args: &[String]) -> Res<()> {
    let query = args.join(" ").to_lowercase();
    let state = load_registry()?;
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
        println!("no listings match {:?}", args.join(" "));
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

fn curl_fetch(url: &str) -> Res<String> {
    let out = Command::new("curl")
        .args(["-fsSL", "--connect-timeout", "10", "--max-time", "30", url])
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
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => { i += 1; out = Some(PathBuf::from(args.get(i).ok_or("--out needs a value")?)); }
            flag if flag.starts_with("--") => return Err(format!("pull: unknown flag {flag}")),
            positional => {
                if needle.is_some() { return Err(format!("pull: unexpected argument {positional}")); }
                needle = Some(positional.to_string());
            }
        }
        i += 1;
    }
    let needle = needle.ok_or("usage: freeharbour pull <repo_id|slug> [--out dir]")?;
    let state = load_registry()?;
    let listing = resolve(&state, &needle)?.clone();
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
        } else {
            return Err(format!("no usable locator for {}", entry.path));
        }
        check_file(&dest, entry)?;
    }
    println!("pulled {} rev {} -> {}", listing.repo_id, listing.latest_rev, out_dir.display());
    println!("verified: manifest signature, tree_root, {} file sha256", listing.manifest.files.len());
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

/// Pure import builder (no network): HF API JSON -> signed-ready manifest.
/// Refuses non-permissive / unknown licences. Weights are NOT downloaded;
/// each sibling gets an https locator to HF resolve/main, with the LFS
/// sha256 recorded when the API provides it (empty = unverified on pull).
pub fn build_import_manifest(
    id: &Identity,
    owner_model: &str,
    api: &serde_json::Value,
    created_unix: u64,
) -> Res<Manifest> {
    let (owner, model) = owner_model.split_once('/')
        .filter(|(o, m)| !o.is_empty() && !m.is_empty() && !m.contains('/'))
        .ok_or_else(|| format!("import expects hf:<owner/model>, got {owner_model:?}"))?;
    let licence = licence_from_hf(api).unwrap_or_else(|| "unknown".into());
    if !permissive_licence(&licence) {
        return Err(format!(
            "refusing to import {owner_model}: licence {licence:?} is not in the permissive set \
             (apache-2.0, mit, bsd, bsd-2-clause, bsd-3-clause, cc0). \
             Mirroring it needs a human licence decision, not an import."
        ));
    }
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
                ref_: format!("https://huggingface.co/{owner}/{model}/resolve/main/{path}"),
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
    let slug = slugify(model);
    Ok(Manifest {
        v: 1,
        kind: RepoKind::Model,
        repo_id: format!("{}/{}", id.owner_id, slug),
        slug,
        owner_id: id.owner_id.clone(),
        public_key: id.public_key.clone(),
        parent: None,
        created_unix,
        message: format!("import hf:{owner_model} (licence {licence}, unmodified, https locators only)"),
        card: CardMeta {
            licence: licence.clone(),
            pipeline_tag: api.get("pipeline_tag").and_then(|v| v.as_str()).map(|s| s.to_string()),
            tags,
            base_model: None,
            language: vec![],
        },
        card_markdown: format!(
            "# {model}\n\nImported (metadata + https locators only, weights not re-hosted) \
             from https://huggingface.co/{owner}/{model} under licence {licence}. \
             Attribution and licence of the original publisher apply.\n"
        ),
        tree_root: String::new(),
        files,
        signature: String::new(),
    })
}

fn cmd_import(args: &[String]) -> Res<()> {
    let spec = args.first().ok_or("usage: freeharbour import hf:<owner/model>")?;
    let owner_model = spec.strip_prefix("hf:")
        .ok_or_else(|| format!("only hf:<owner/model> imports are supported, got {spec:?}"))?;
    let id = load_identity()?;
    let url = format!("https://huggingface.co/api/models/{owner_model}?blobs=true");
    let raw = curl_fetch(&url).map_err(|e| {
        format!("could not fetch HF metadata for {owner_model} (network?): {e}")
    })?;
    let api: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("HF API returned non-JSON for {owner_model}: {e}"))?;
    if let Some(err) = api.get("error").and_then(|v| v.as_str()) {
        return Err(format!("HF API error for {owner_model}: {err}"));
    }
    let mut manifest = build_import_manifest(&id, owner_model, &api, now())?;
    // Hash small non-LFS files so listings are contract-publishable (hex64 sha256).
    for f in manifest.files.iter_mut() {
        if f.sha256.is_empty() && f.size <= 10_000_000 {
            if let Some(loc) = f.locators.iter().find(|l| l.kind == "https").cloned() {
                let tmp = blobs_dir().join(".hf-tmp");
                let _ = fs::create_dir_all(blobs_dir());
                if curl_download(&loc.ref_, &tmp).is_ok() {
                    if let Ok(bytes) = fs::read(&tmp) {
                        f.sha256 = sha256_hex(&bytes);
                        f.size = bytes.len() as u64;
                        let _ = fs::rename(&tmp, blobs_dir().join(&f.sha256));
                    }
                }
            }
        }
    }
    let n = manifest.files.len();
    let listing = register(&id, manifest)?;
    println!("imported hf:{owner_model} (metadata only, weights not downloaded)");
    println!("repo_id: {}", listing.repo_id);
    println!("rev_id: {}", listing.latest_rev);
    println!("licence: {}  files: {n}", listing.card.licence);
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

fn handle_conn(mut stream: TcpStream) {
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
    let req = String::from_utf8_lossy(&buf);
    let mut parts = req.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");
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
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                port = args.get(i).ok_or("--port needs a value")?
                    .parse().map_err(|_| "--port must be a number 0-65535".to_string())?;
            }
            other => return Err(format!("serve-registry: unknown argument {other}")),
        }
        i += 1;
    }
    fs::create_dir_all(blobs_dir()).map_err(|e| e.to_string())?;
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("could not bind 127.0.0.1:{port}: {e}"))?;
    let actual = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    println!("freeharbour registry serving http://127.0.0.1:{actual}/ (registry.json, blobs/<sha256>)");
    println!("home: {}", home().display());
    let _ = std::io::stdout().flush();
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => { std::thread::spawn(move || handle_conn(stream)); }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- transport cmds

fn cmd_seed(args: &[String]) -> Res<()> {
    let path = PathBuf::from(args.first().ok_or("usage: freeharbour seed <file|dir>")?);
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let node = freeharbour_transport::IrohNode::spawn(Some(&home().join("iroh-store"))).await
            .map_err(|e| e.to_string())?;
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
    let mut p = freeharbour_common::ProfileState {
        owner_id: id.owner_id.clone(),
        public_key: id.public_key.clone(),
        display_name: opt(args, "--name").or_else(display_name).unwrap_or_default(),
        bio: opt(args, "--bio").unwrap_or_default(),
        version: opt(args, "--version").and_then(|v| v.parse().ok()).unwrap_or(1),
        tombstone: false,
        signature: String::new(),
    };
    p.signature = id.sign(&p.unsigned_bytes());
    write_out(args, &serde_json::to_string(&p).unwrap())
}

fn cmd_sign_curator(args: &[String]) -> Res<()> {
    let id = load_identity()?;
    let mut state = freeharbour_common::CuratorState {
        curator_id: id.owner_id.clone(),
        public_key: id.public_key.clone(),
        verdicts: Default::default(),
    };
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

// ---------------------------------------------------------------- dispatch

const USAGE: &str = "\
freeharbour — local-first model/dataset/space hub (Freenet-ready signed manifests)

USAGE:
  freeharbour init [--name X]
  freeharbour whoami
  freeharbour push <dir> --slug <slug> [--kind model|dataset|space]
                     [--licence apache-2.0] [--tag t]... [--message m]
                     [--mirror-url https://host/base]
  freeharbour search [query]
  freeharbour pull <repo_id|slug> [--out dir]
  freeharbour verify <dir> --repo <repo_id|slug>
  freeharbour import hf:<owner/model>
  freeharbour serve-registry [--port 8787]
  freeharbour seed <file|dir>          seed via iroh-blobs, prints ticket
  freeharbour fetch <ticket> [--out p] fetch+verify by iroh/TCP ticket
  freeharbour torrent <file|dir> [--out x.torrent]  magnet + .torrent export
  freeharbour pointer sign|params|show  signed pointer state (upgrade signpost)
  freeharbour sign-profile|sign-curator|sign-branch  mint signed states

State: $FREEHARBOUR_HOME or ~/.freeharbour/ (identity.json, registry.json, blobs/)
push reads README.md YAML frontmatter (licence/pipeline_tag/tags) as defaults;
--mirror-url adds https locators at <mirror-url>/<path> beside the local blob.
import mirrors metadata + https locators only (no weights) and refuses
non-permissive licences (allowed: apache-2.0, mit, bsd, cc0).";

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
