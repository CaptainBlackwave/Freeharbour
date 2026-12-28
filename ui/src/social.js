// Discussions + likes — pure local-state model (no DOM, no storage here).
// The app persists this to localStorage and, when a registry proxy answers
// (/api/social/<repo_id>), merges the server copy in. Local state is the
// fallback so the UI works fully offline / on seed data.

export const SOCIAL_STORAGE_KEY = 'freeharbour:social:v1';
const MAX_POSTS_PER_REPO = 200;
const MAX_BODY = 2000;
const MAX_AUTHOR = 60;

export function emptySocialState() {
  return { version: 1, likes: {}, discussions: {} };
}

function cleanPost(p) {
  if (!p || typeof p !== 'object') return null;
  const body = String(p.body ?? '').trim().slice(0, MAX_BODY);
  if (!body) return null;
  return {
    id: String(p.id ?? '').slice(0, 80) || `local-${Number(p.ts) || 0}`,
    author: String(p.author ?? 'anonymous').trim().slice(0, MAX_AUTHOR) || 'anonymous',
    body,
    ts: Number(p.ts) || 0,
    pending: Boolean(p.pending), // true until a registry proxy accepts it
  };
}

/** Coerce untrusted parsed JSON (localStorage / proxy response) to a safe state. */
export function sanitizeSocialState(raw) {
  const state = emptySocialState();
  if (!raw || typeof raw !== 'object') return state;
  for (const [repoId, like] of Object.entries(raw.likes ?? {})) {
    if (like && typeof like === 'object') {
      state.likes[repoId] = {
        liked: Boolean(like.liked),
        count: Math.max(0, Math.floor(Number(like.count) || 0)),
      };
    }
  }
  for (const [repoId, posts] of Object.entries(raw.discussions ?? {})) {
    if (!Array.isArray(posts)) continue;
    const cleaned = posts.map(cleanPost).filter(Boolean)
      .sort((a, b) => a.ts - b.ts).slice(-MAX_POSTS_PER_REPO);
    if (cleaned.length) state.discussions[repoId] = cleaned;
  }
  return state;
}

export function likeInfo(state, repoId) {
  return state?.likes?.[repoId] ?? { liked: false, count: 0 };
}

/** Toggle my like; returns a NEW state (input untouched). */
export function toggleLike(state, repoId) {
  const next = sanitizeSocialState(state);
  const cur = likeInfo(next, repoId);
  next.likes[repoId] = {
    liked: !cur.liked,
    count: Math.max(0, cur.count + (cur.liked ? -1 : 1)),
  };
  return next;
}

/** Validate + append a discussion post. Returns { ok, error?, state, post? }. */
export function addDiscussion(state, repoId, { author = '', body = '', ts = Date.now(), id } = {}) {
  const cleanBody = String(body ?? '').trim();
  if (!cleanBody) return { ok: false, error: 'Write something first.', state };
  if (cleanBody.length > MAX_BODY) return { ok: false, error: `Posts are capped at ${MAX_BODY} characters.`, state };
  const post = cleanPost({
    id: id ?? `local-${ts}-${Math.random().toString(36).slice(2, 8)}`,
    author: String(author ?? '').trim() || 'anonymous',
    body: cleanBody, ts, pending: true,
  });
  const next = sanitizeSocialState(state);
  next.discussions[repoId] = [...(next.discussions[repoId] ?? []), post].slice(-MAX_POSTS_PER_REPO);
  return { ok: true, state: next, post };
}

export function discussionsFor(state, repoId) {
  return [...(state?.discussions?.[repoId] ?? [])].sort((a, b) => a.ts - b.ts);
}

/**
 * Merge a registry-proxy copy for one repo into local state: posts union by
 * id (server copy wins, clearing `pending`), like count takes the max seen,
 * my own liked flag stays local (the proxy cannot know it anonymously).
 */
export function mergeRemoteSocial(state, repoId, remote) {
  const next = sanitizeSocialState(state);
  if (!remote || typeof remote !== 'object') return next;
  const byId = new Map(discussionsFor(next, repoId).map((p) => [p.id, p]));
  for (const p of (Array.isArray(remote.discussions) ? remote.discussions : []).map(cleanPost).filter(Boolean)) {
    byId.set(p.id, { ...p, pending: false });
  }
  const merged = [...byId.values()].sort((a, b) => a.ts - b.ts).slice(-MAX_POSTS_PER_REPO);
  if (merged.length) next.discussions[repoId] = merged;
  const remoteCount = Math.max(0, Math.floor(Number(remote.likes?.count ?? remote.like_count) || 0));
  const cur = likeInfo(next, repoId);
  next.likes[repoId] = { liked: cur.liked, count: Math.max(cur.count, remoteCount) };
  return next;
}

export function serializeSocial(state) {
  return JSON.stringify(sanitizeSocialState(state));
}

export function deserializeSocial(text) {
  try { return sanitizeSocialState(JSON.parse(text)); }
  catch { return emptySocialState(); }
}
