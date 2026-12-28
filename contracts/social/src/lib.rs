//! Freeharbour social contract (Freenet 1.0, freenet-stdlib 0.12.4):
//! discussions + likes for one repo.
//!
//! One instance per repo; parameters bind it to `repo_id`
//! (`owner_id/slug`). Unlike the repo contract this is multi-author:
//! every entry is self-signed by its author and `author_id` must be
//! `sha256(public_key)[..16]` hex (the common identity scheme), so no
//! one can post or like as someone else. Every entry also carries the
//! `repo_id` inside its signed payload, so entries cannot be replayed
//! into another repo's social contract.
//!
//! State ([`SocialState`], serde_json bytes):
//! - threads + comments: immutable, content-addressed
//!   (`id = sha256(canonical(entry with id/signature blanked))`),
//!   merge = set union — associative/commutative/idempotent.
//! - likes: one record per `(target, author)`, signed
//!   last-writer-wins by `(counter, liked, signature, hash)`;
//!   unliking is `liked=false` at a higher counter (tombstone retained
//!   so a stale like cannot resurrect it).
//!
//! Comments/likes whose thread/comment target is not in the merged set
//! are dropped by update (same treatment as repo branch pointers
//! arriving before their manifest); the summary/delta exchange resends
//! them together with their target. Empty state bytes are the
//! uninitialized state and validate as Valid. State capped well under
//! 4 MiB. v1 is append-only: no edit/delete/close (needs signed
//! tombstone records; recorded for the coordinator).
//!
//! Pure byte-level core first (unit-tested natively), thin `#[contract]`
//! wrapper at the bottom. Client constructors ([`new_thread`],
//! [`new_comment`], [`new_like`]) sign entries ready for a delta.

use freeharbour_common::{canonical, sha256_hex, verify, Identity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "contract")]
use freenet_stdlib::prelude::*;

/// Hard cap on serialized state (guidance: well under 4 MiB per instance).
pub const MAX_STATE_BYTES: usize = 3 * 1024 * 1024;
pub const MAX_TITLE_CHARS: usize = 256;
pub const MAX_BODY_BYTES: usize = 16 * 1024;
pub const MAX_THREADS: usize = 4096;
pub const MAX_COMMENTS: usize = 16_384;
pub const MAX_LIKES: usize = 65_536;

pub const TARGET_REPO: &str = "repo";
pub const TARGET_THREAD: &str = "thread";
pub const TARGET_COMMENT: &str = "comment";

/// Contract parameters: the repo this discussion/like instance belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialParams {
    pub repo_id: String,
}

impl SocialParams {
    pub fn new(repo_id: &str) -> Self {
        SocialParams { repo_id: repo_id.to_string() }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        let p: SocialParams = serde_json::from_slice(bytes).ok()?;
        let (owner, slug) = p.repo_id.split_once('/')?;
        (!owner.is_empty() && !slug.is_empty() && !slug.contains('/')).then_some(p)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Thread {
    pub thread_id: String, // content hash, see content_id()
    pub repo_id: String,
    pub author_id: String,
    pub public_key: String,
    pub title: String,
    #[serde(default)]
    pub body: String,
    pub created_unix: u64,
    #[serde(default)]
    pub signature: String, // over canonical(thread with signature="")
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Comment {
    pub comment_id: String, // content hash, see content_id()
    pub thread_id: String,
    pub repo_id: String,
    pub author_id: String,
    pub public_key: String,
    pub body: String,
    pub created_unix: u64,
    #[serde(default)]
    pub signature: String,
}

/// One author's current stance on one target. `counter` is per
/// (target, author), incremented by the author's client on each toggle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Like {
    pub repo_id: String,
    pub target_kind: String, // repo | thread | comment
    pub target_id: String,   // repo_id / thread_id / comment_id
    pub author_id: String,
    pub public_key: String,
    pub liked: bool,
    pub counter: u64,
    #[serde(default)]
    pub signature: String,
}

macro_rules! signed_entry {
    ($t:ty, $id_field:ident) => {
        impl $t {
            pub fn unsigned_bytes(&self) -> Vec<u8> {
                let mut e = self.clone();
                e.signature = String::new();
                canonical(&e)
            }
            pub fn content_id(&self) -> String {
                let mut e = self.clone();
                e.$id_field = String::new();
                e.signature = String::new();
                sha256_hex(&canonical(&e))
            }
            pub fn verify_signature(&self) -> bool {
                !self.signature.is_empty()
                    && verify(&self.public_key, &self.unsigned_bytes(), &self.signature)
            }
        }
    };
}
signed_entry!(Thread, thread_id);
signed_entry!(Comment, comment_id);

impl Like {
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        let mut e = self.clone();
        e.signature = String::new();
        canonical(&e)
    }
    pub fn verify_signature(&self) -> bool {
        !self.signature.is_empty()
            && verify(&self.public_key, &self.unsigned_bytes(), &self.signature)
    }
    pub fn key(&self) -> String {
        like_key(&self.target_kind, &self.target_id, &self.author_id)
    }
}

pub fn like_key(target_kind: &str, target_id: &str, author_id: &str) -> String {
    format!("{target_kind}:{target_id}:{author_id}")
}

// ---- client constructors (sign ready-to-send entries) ----

pub fn new_thread(
    id: &Identity,
    repo_id: &str,
    title: &str,
    body: &str,
    created_unix: u64,
) -> Thread {
    let mut t = Thread {
        thread_id: String::new(),
        repo_id: repo_id.to_string(),
        author_id: id.owner_id.clone(),
        public_key: id.public_key.clone(),
        title: title.to_string(),
        body: body.to_string(),
        created_unix,
        signature: String::new(),
    };
    t.thread_id = t.content_id();
    t.signature = id.sign(&t.unsigned_bytes());
    t
}

pub fn new_comment(
    id: &Identity,
    repo_id: &str,
    thread_id: &str,
    body: &str,
    created_unix: u64,
) -> Comment {
    let mut c = Comment {
        comment_id: String::new(),
        thread_id: thread_id.to_string(),
        repo_id: repo_id.to_string(),
        author_id: id.owner_id.clone(),
        public_key: id.public_key.clone(),
        body: body.to_string(),
        created_unix,
        signature: String::new(),
    };
    c.comment_id = c.content_id();
    c.signature = id.sign(&c.unsigned_bytes());
    c
}

pub fn new_like(
    id: &Identity,
    repo_id: &str,
    target_kind: &str,
    target_id: &str,
    liked: bool,
    counter: u64,
) -> Like {
    let mut l = Like {
        repo_id: repo_id.to_string(),
        target_kind: target_kind.to_string(),
        target_id: target_id.to_string(),
        author_id: id.owner_id.clone(),
        public_key: id.public_key.clone(),
        liked,
        counter,
        signature: String::new(),
    };
    l.signature = id.sign(&l.unsigned_bytes());
    l
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SocialState {
    pub repo_id: String,
    #[serde(default)]
    pub threads: BTreeMap<String, Thread>, // thread_id -> thread
    #[serde(default)]
    pub comments: BTreeMap<String, Comment>, // comment_id -> comment
    #[serde(default)]
    pub likes: BTreeMap<String, Like>, // like_key -> like
}

impl SocialState {
    /// Current like count for a target (unlike tombstones excluded).
    pub fn like_count(&self, target_kind: &str, target_id: &str) -> usize {
        self.likes
            .values()
            .filter(|l| l.liked && l.target_kind == target_kind && l.target_id == target_id)
            .count()
    }
}

/// Summary sent to peers: entry ids held + like merge keys.
/// Much smaller than state (no bodies).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialSummary {
    pub threads: BTreeSet<String>,
    pub comments: BTreeSet<String>,
    pub likes: BTreeMap<String, LikeSummary>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LikeSummary {
    pub counter: u64,
    pub liked: bool,
    pub signature: String,
    /// sha256 of the canonical like bytes (final merge tie-break).
    pub hash: String,
}

pub fn encode_state(state: &SocialState) -> Vec<u8> {
    serde_json::to_vec(state).expect("serializable")
}

fn like_merge_key(l: &Like) -> (u64, bool, String, String) {
    (l.counter, l.liked, l.signature.clone(), sha256_hex(&canonical(l)))
}

fn author_matches(public_key_hex: &str, author_id: &str) -> bool {
    match hex_decode(public_key_hex) {
        Some(pk) if pk.len() == 32 => &sha256_hex(&pk)[..16] == author_id,
        _ => false,
    }
}

fn thread_valid(params: &SocialParams, key: &str, t: &Thread) -> bool {
    key == t.thread_id
        && t.thread_id == t.content_id()
        && t.repo_id == params.repo_id
        && author_matches(&t.public_key, &t.author_id)
        && !t.title.is_empty()
        && t.title.chars().count() <= MAX_TITLE_CHARS
        && t.body.len() <= MAX_BODY_BYTES
        && t.verify_signature()
}

fn comment_valid(params: &SocialParams, key: &str, c: &Comment) -> bool {
    key == c.comment_id
        && c.comment_id == c.content_id()
        && c.repo_id == params.repo_id
        && author_matches(&c.public_key, &c.author_id)
        && !c.body.is_empty()
        && c.body.len() <= MAX_BODY_BYTES
        && c.verify_signature()
}

/// Signature/shape validity only; target existence is checked in
/// `assemble`/`validate` against the merged thread/comment sets.
fn like_valid(params: &SocialParams, key: &str, l: &Like) -> bool {
    key == l.key()
        && l.repo_id == params.repo_id
        && author_matches(&l.public_key, &l.author_id)
        && match l.target_kind.as_str() {
            TARGET_REPO => l.target_id == params.repo_id,
            TARGET_THREAD | TARGET_COMMENT => is_hex64(&l.target_id),
            _ => false,
        }
        && l.verify_signature()
}

fn like_target_present(
    l: &Like,
    threads: &BTreeMap<String, Thread>,
    comments: &BTreeMap<String, Comment>,
) -> bool {
    match l.target_kind.as_str() {
        TARGET_REPO => true,
        TARGET_THREAD => threads.contains_key(&l.target_id),
        TARGET_COMMENT => comments.contains_key(&l.target_id),
        _ => false,
    }
}

fn decode(state: &[u8]) -> Option<SocialState> {
    if state.len() > MAX_STATE_BYTES {
        return None;
    }
    if state.is_empty() {
        return Some(SocialState::default());
    }
    serde_json::from_slice(state).ok()
}

/// Valid entries from a state. Comments/likes are returned unfiltered
/// w.r.t. target presence (filtered in `assemble` against the merged
/// set, so an entry arriving before its target in a delta is not lost
/// when the target is in the other half of the merge).
fn sanitize_parts(
    params: &SocialParams,
    state: &[u8],
) -> (Vec<Thread>, Vec<Comment>, Vec<Like>) {
    let mut threads = Vec::new();
    let mut comments = Vec::new();
    let mut likes = Vec::new();
    if let Some(s) = decode(state) {
        if s.repo_id.is_empty() || s.repo_id == params.repo_id {
            for (k, t) in s.threads {
                if thread_valid(params, &k, &t) {
                    threads.push(t);
                }
            }
            for (k, c) in s.comments {
                if comment_valid(params, &k, &c) {
                    comments.push(c);
                }
            }
            for (k, l) in s.likes {
                if like_valid(params, &k, &l) {
                    likes.push(l);
                }
            }
        }
    }
    (threads, comments, likes)
}

fn assemble(
    params: &SocialParams,
    thread_candidates: Vec<Thread>,
    comment_candidates: Vec<Comment>,
    like_candidates: Vec<Like>,
) -> SocialState {
    // Same id = same content hash; keep the deterministic winner if
    // contents somehow differ. Caps keep the first ids (sorted), so
    // trimming is identical regardless of merge order.
    let mut threads: BTreeMap<String, Thread> = BTreeMap::new();
    for t in thread_candidates {
        match threads.get(&t.thread_id) {
            Some(cur) if sha256_hex(&canonical(cur)) >= sha256_hex(&canonical(&t)) => {}
            _ => {
                threads.insert(t.thread_id.clone(), t);
            }
        }
    }
    while threads.len() > MAX_THREADS {
        let last = threads.keys().next_back().unwrap().clone();
        threads.remove(&last);
    }
    let mut comments: BTreeMap<String, Comment> = BTreeMap::new();
    for c in comment_candidates {
        if !threads.contains_key(&c.thread_id) {
            continue; // orphan: target not in merged set (yet)
        }
        match comments.get(&c.comment_id) {
            Some(cur) if sha256_hex(&canonical(cur)) >= sha256_hex(&canonical(&c)) => {}
            _ => {
                comments.insert(c.comment_id.clone(), c);
            }
        }
    }
    while comments.len() > MAX_COMMENTS {
        let last = comments.keys().next_back().unwrap().clone();
        comments.remove(&last);
    }
    // Filter invalid/orphan likes BEFORE the per-key max, so an
    // unsigned high-counter like cannot evict a valid one.
    let mut likes: BTreeMap<String, Like> = BTreeMap::new();
    for l in like_candidates {
        if !like_target_present(&l, &threads, &comments) {
            continue;
        }
        let key = l.key();
        match likes.get(&key) {
            Some(cur) if like_merge_key(cur) >= like_merge_key(&l) => {}
            _ => {
                likes.insert(key, l);
            }
        }
    }
    while likes.len() > MAX_LIKES {
        let last = likes.keys().next_back().unwrap().clone();
        likes.remove(&last);
    }
    SocialState {
        repo_id: params.repo_id.clone(),
        threads,
        comments,
        likes,
    }
}

fn sanitize(params: &SocialParams, state: &[u8]) -> SocialState {
    let (threads, comments, likes) = sanitize_parts(params, state);
    assemble(params, threads, comments, likes)
}

pub fn validate_state_bytes(params: &[u8], state: &[u8]) -> bool {
    let Some(params) = SocialParams::parse(params) else { return false };
    if state.is_empty() {
        return true; // uninitialized
    }
    let Some(s) = decode(state) else { return false };
    if s.threads.is_empty() && s.comments.is_empty() && s.likes.is_empty() {
        return s.repo_id.is_empty() || s.repo_id == params.repo_id;
    }
    s.repo_id == params.repo_id
        && s.threads.len() <= MAX_THREADS
        && s.comments.len() <= MAX_COMMENTS
        && s.likes.len() <= MAX_LIKES
        && s.threads.iter().all(|(k, t)| thread_valid(&params, k, t))
        && s.comments.iter().all(|(k, c)| {
            comment_valid(&params, k, c) && s.threads.contains_key(&c.thread_id)
        })
        && s.likes.iter().all(|(k, l)| {
            like_valid(&params, k, l) && like_target_present(l, &s.threads, &s.comments)
        })
}

/// Merge `delta` (partial/full [`SocialState`], or empty) into `state`.
/// Invalid, unsigned, cross-repo and orphan entries are dropped.
pub fn update_state_bytes(params: &[u8], state: &[u8], delta: &[u8]) -> Vec<u8> {
    let Some(params) = SocialParams::parse(params) else { return Vec::new() };
    let (mut threads, mut comments, mut likes) = sanitize_parts(&params, state);
    let (d_threads, d_comments, d_likes) = sanitize_parts(&params, delta);
    threads.extend(d_threads);
    comments.extend(d_comments);
    likes.extend(d_likes);
    let merged = assemble(&params, threads, comments, likes);
    if merged.threads.is_empty() && merged.comments.is_empty() && merged.likes.is_empty() {
        Vec::new()
    } else {
        encode_state(&merged)
    }
}

pub fn summarize_state_bytes(params: &[u8], state: &[u8]) -> Vec<u8> {
    let summary = match SocialParams::parse(params) {
        Some(params) => {
            let s = sanitize(&params, state);
            SocialSummary {
                threads: s.threads.keys().cloned().collect(),
                comments: s.comments.keys().cloned().collect(),
                likes: s
                    .likes
                    .iter()
                    .map(|(k, l)| {
                        let (counter, liked, signature, hash) = like_merge_key(l);
                        (k.clone(), LikeSummary { counter, liked, signature, hash })
                    })
                    .collect(),
            }
        }
        None => SocialSummary::default(),
    };
    serde_json::to_vec(&summary).expect("serializable")
}

/// Delta for a peer holding `summary`: entries they lack + likes that
/// would win against theirs; empty when up to date.
pub fn get_state_delta_bytes(params: &[u8], state: &[u8], summary: &[u8]) -> Vec<u8> {
    let Some(params) = SocialParams::parse(params) else { return Vec::new() };
    let peer: SocialSummary = serde_json::from_slice(summary).unwrap_or_default();
    let ours = sanitize(&params, state);
    let mut delta = SocialState {
        repo_id: params.repo_id.clone(),
        ..Default::default()
    };
    for (id, t) in ours.threads {
        if !peer.threads.contains(&id) {
            delta.threads.insert(id, t);
        }
    }
    for (id, c) in ours.comments {
        if !peer.comments.contains(&id) {
            delta.comments.insert(id, c);
        }
    }
    for (key, l) in ours.likes {
        let needed = match peer.likes.get(&key) {
            None => true,
            Some(p) => {
                like_merge_key(&l) > (p.counter, p.liked, p.signature.clone(), p.hash.clone())
            }
        };
        if needed {
            delta.likes.insert(key, l);
        }
    }
    if delta.threads.is_empty() && delta.comments.is_empty() && delta.likes.is_empty() {
        Vec::new()
    } else {
        encode_state(&delta)
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub struct Contract;

#[cfg(feature = "contract")]
#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        Ok(if validate_state_bytes(parameters.as_ref(), state.as_ref()) {
            ValidateResult::Valid
        } else {
            ValidateResult::Invalid
        })
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let mut current: Vec<u8> = state.to_vec();
        for item in data {
            match item {
                UpdateData::State(s) => {
                    current = update_state_bytes(parameters.as_ref(), &current, s.as_ref());
                }
                UpdateData::Delta(d) => {
                    current = update_state_bytes(parameters.as_ref(), &current, d.as_ref());
                }
                UpdateData::StateAndDelta { state, delta } => {
                    current = update_state_bytes(parameters.as_ref(), &current, state.as_ref());
                    current = update_state_bytes(parameters.as_ref(), &current, delta.as_ref());
                }
                _ => {} // related-contract updates: none expected
            }
        }
        Ok(UpdateModification::valid(current.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        Ok(StateSummary::from(summarize_state_bytes(parameters.as_ref(), state.as_ref())))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        Ok(StateDelta::from(get_state_delta_bytes(
            parameters.as_ref(),
            state.as_ref(),
            summary.as_ref(),
        )))
    }
}

/// Deterministic-contract guard: no randomness source exists in the Freenet
/// WASM host, and merge/validate must never depend on one. Key generation
/// happens client-side (CLI/delegate), never inside a contract.
#[cfg(target_arch = "wasm32")]
mod no_randomness {
    fn unsupported(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
        Err(getrandom::Error::UNSUPPORTED)
    }
    getrandom::register_custom_getrandom!(unsupported);
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO: &str = "0123456789abcdef/tiny";

    fn params() -> Vec<u8> {
        SocialParams::new(REPO).to_bytes()
    }

    fn state_with(threads: Vec<Thread>, comments: Vec<Comment>, likes: Vec<Like>) -> Vec<u8> {
        let mut s = SocialState { repo_id: REPO.to_string(), ..Default::default() };
        for t in threads {
            s.threads.insert(t.thread_id.clone(), t);
        }
        for c in comments {
            s.comments.insert(c.comment_id.clone(), c);
        }
        for l in likes {
            s.likes.insert(l.key(), l);
        }
        encode_state(&s)
    }

    #[test]
    fn empty_state_validates_and_adopts_delta() {
        let alice = Identity::generate();
        let t = new_thread(&alice, REPO, "Hello", "first post", 1);
        let c = new_comment(&alice, REPO, &t.thread_id, "self reply", 2);
        let like = new_like(&alice, REPO, TARGET_REPO, REPO, true, 1);
        let s = state_with(vec![t], vec![c], vec![like]);
        assert!(validate_state_bytes(&params(), b""));
        assert!(validate_state_bytes(&params(), &s));
        assert_eq!(update_state_bytes(&params(), b"", &s), s);
    }

    #[test]
    fn merge_idempotent_and_commutative_multi_author() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let t = new_thread(&alice, REPO, "Roadmap", "", 1);
        let c1 = new_comment(&bob, REPO, &t.thread_id, "nice", 2);
        let c2 = new_comment(&alice, REPO, &t.thread_id, "thanks", 3);
        let like_a = new_like(&alice, REPO, TARGET_THREAD, &t.thread_id, true, 1);
        let like_b = new_like(&bob, REPO, TARGET_THREAD, &t.thread_id, true, 1);
        let s1 = state_with(vec![t.clone()], vec![c1], vec![like_a]);
        let s2 = state_with(vec![t], vec![c2], vec![like_b]);
        assert_eq!(update_state_bytes(&params(), &s1, &s1), s1);
        let ab = update_state_bytes(&params(), &s1, &s2);
        let ba = update_state_bytes(&params(), &s2, &s1);
        assert_eq!(ab, ba);
        assert!(validate_state_bytes(&params(), &ab));
        let merged: SocialState = serde_json::from_slice(&ab).unwrap();
        assert_eq!(merged.comments.len(), 2);
        assert_eq!(merged.like_count(TARGET_THREAD, &merged.threads.keys().next().unwrap().clone()), 2);
        assert_eq!(update_state_bytes(&params(), &ab, &s1), ab);
    }

    #[test]
    fn like_toggle_lww_and_stale_like_cannot_resurrect() {
        let alice = Identity::generate();
        let liked = new_like(&alice, REPO, TARGET_REPO, REPO, true, 1);
        let unliked = new_like(&alice, REPO, TARGET_REPO, REPO, false, 2);
        let s_liked = state_with(vec![], vec![], vec![liked]);
        let s_unliked = state_with(vec![], vec![], vec![unliked]);
        let merged = update_state_bytes(&params(), &s_liked, &s_unliked);
        assert_eq!(merged, s_unliked);
        // Stale like arriving later does not revert the unlike.
        assert_eq!(update_state_bytes(&params(), &merged, &s_liked), s_unliked);
        assert_eq!(update_state_bytes(&params(), &s_unliked, &s_liked), s_unliked);
        let state: SocialState = serde_json::from_slice(&merged).unwrap();
        assert_eq!(state.like_count(TARGET_REPO, REPO), 0);
    }

    #[test]
    fn tampered_unsigned_cross_repo_and_impersonation_rejected() {
        let alice = Identity::generate();
        let mallory = Identity::generate();
        let t = new_thread(&alice, REPO, "Hello", "body", 1);
        let good = state_with(vec![t.clone()], vec![], vec![]);

        // Tampered body after signing (id + signature both break).
        let mut bad_t = t.clone();
        bad_t.body = "evil".into();
        let bad = state_with(vec![bad_t], vec![], vec![]);
        assert!(!validate_state_bytes(&params(), &bad));
        assert_eq!(update_state_bytes(&params(), &good, &bad), good);

        // Impersonation: mallory signs but claims alice's author_id.
        let mut forged = new_thread(&mallory, REPO, "Hello", "body", 1);
        forged.author_id = alice.owner_id.clone();
        forged.thread_id = forged.content_id();
        forged.signature = mallory.sign(&forged.unsigned_bytes());
        let bad = state_with(vec![forged], vec![], vec![]);
        assert!(!validate_state_bytes(&params(), &bad));
        assert_eq!(update_state_bytes(&params(), &good, &bad), good);

        // Cross-repo replay: validly signed for another repo.
        let foreign = new_thread(&alice, "0123456789abcdef/other", "Hello", "body", 1);
        let bad = state_with(vec![foreign], vec![], vec![]);
        assert!(!validate_state_bytes(&params(), &bad));
        assert_eq!(update_state_bytes(&params(), &good, &bad), good);

        // Unsigned high-counter like cannot evict a valid like.
        let like = new_like(&alice, REPO, TARGET_REPO, REPO, true, 1);
        let with_like = state_with(vec![t.clone()], vec![], vec![like]);
        let mut unsigned = new_like(&alice, REPO, TARGET_REPO, REPO, false, 99);
        unsigned.signature = String::new();
        let bad = state_with(vec![t], vec![], vec![unsigned]);
        assert!(!validate_state_bytes(&params(), &bad));
        assert_eq!(update_state_bytes(&params(), &with_like, &bad), with_like);
    }

    #[test]
    fn orphan_comment_dropped_until_thread_arrives() {
        let alice = Identity::generate();
        let t = new_thread(&alice, REPO, "Hello", "", 1);
        let c = new_comment(&alice, REPO, &t.thread_id, "reply", 2);
        let orphan_only = state_with(vec![], vec![c.clone()], vec![]);
        assert!(!validate_state_bytes(&params(), &orphan_only));
        assert!(update_state_bytes(&params(), b"", &orphan_only).is_empty());
        let both = state_with(vec![t], vec![c], vec![]);
        assert_eq!(update_state_bytes(&params(), b"", &both), both);
    }

    #[test]
    fn delta_roundtrip_and_empty_when_current() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let t = new_thread(&alice, REPO, "Hello", "", 1);
        let c = new_comment(&bob, REPO, &t.thread_id, "hi", 2);
        let like1 = new_like(&alice, REPO, TARGET_REPO, REPO, true, 1);
        let like2 = new_like(&alice, REPO, TARGET_REPO, REPO, false, 2);
        let peer = state_with(vec![t.clone()], vec![], vec![like1]);
        let ours = state_with(vec![t], vec![c], vec![like2]);
        let delta = get_state_delta_bytes(&params(), &ours, &summarize_state_bytes(&params(), &peer));
        assert!(!delta.is_empty() && delta.len() < ours.len());
        assert_eq!(update_state_bytes(&params(), &peer, &delta), ours);
        assert!(get_state_delta_bytes(&params(), &ours, &summarize_state_bytes(&params(), &ours)).is_empty());
        let delta = get_state_delta_bytes(&params(), &ours, &summarize_state_bytes(&params(), b""));
        assert_eq!(update_state_bytes(&params(), b"", &delta), ours);
    }
}
