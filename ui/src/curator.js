// Curator enforcement in the UI (G-8/G-19 client side) — pure, no DOM.
//
// A curator state (contracts/curator) is:
//   { curator_id, public_key, verdicts: { [repo_id]: {action, reason,
//     updated_unix, signature} } }
// action is endorse | hide | flag. Newer contract fields are tolerated
// when present: blocklist / blocked_hashes (sha256 list) and tombstones
// (repo ids or {repo_id} objects) — both hide matching listings.
//
// Rules, plainly: hiding is a *view*, not a global delete. A listing
// hidden by any curator you follow disappears from browse/search and is
// labelled on its detail page; it still exists on the network, and
// unfollowing that curator brings it back. Endorse adds a badge. Flag
// adds a warning badge but keeps the listing visible. Hide beats
// endorse when curators disagree — the cautious reading wins.

export const CURATOR_STORAGE_KEY = 'freeharbour:curators:v1';

/** Normalise one curator entry {id,label,address,state} for enforcement. */
export function normalizeCurator(entry) {
  const state = entry?.state ?? {};
  const verdicts = (state && typeof state.verdicts === 'object' && state.verdicts) || {};
  const blocklist = new Set([
    ...(Array.isArray(state.blocklist) ? state.blocklist : []),
    ...(Array.isArray(state.blocked_hashes) ? state.blocked_hashes : []),
  ].map((h) => String(h).toLowerCase()));
  const tombstones = new Set(
    (Array.isArray(state.tombstones) ? state.tombstones : [])
      .map((t) => (typeof t === 'string' ? t : t?.repo_id))
      .filter(Boolean),
  );
  return {
    id: entry?.id || state.curator_id || entry?.address || 'curator',
    label: entry?.label || state.curator_id || 'Curator',
    address: entry?.address || '',
    verdicts, blocklist, tombstones,
    loaded: Boolean(entry?.state),
  };
}

function listingHashes(listing) {
  const hashes = [listing?.latest_rev];
  for (const f of listing?.manifest?.files ?? []) hashes.push(f.sha256);
  return hashes.filter(Boolean).map((h) => String(h).toLowerCase());
}

/**
 * Verdict of the followed curators on one listing:
 * { action: 'hide'|'endorse'|'flag'|null, reasons: [{curator, action, reason}] }
 */
export function curatorVerdict(listing, curators) {
  const reasons = [];
  for (const curator of curators ?? []) {
    const v = curator.verdicts?.[listing?.repo_id];
    if (v && ['endorse', 'hide', 'flag'].includes(v.action)) {
      reasons.push({ curator: curator.label, action: v.action, reason: v.reason || '' });
    }
    if (curator.tombstones?.has(listing?.repo_id)) {
      reasons.push({ curator: curator.label, action: 'hide', reason: 'tombstoned by curator' });
    }
    if (curator.blocklist?.size && listingHashes(listing).some((h) => curator.blocklist.has(h))) {
      reasons.push({ curator: curator.label, action: 'hide', reason: 'file hash on curator blocklist' });
    }
  }
  const action = reasons.some((r) => r.action === 'hide') ? 'hide'
    : reasons.some((r) => r.action === 'endorse') ? 'endorse'
    : reasons.some((r) => r.action === 'flag') ? 'flag'
    : null;
  return { action, reasons };
}

/**
 * Apply followed curators to a listing array.
 * Returns { visible, hidden, verdicts: Map repo_id -> curatorVerdict }.
 * Hidden listings are excluded from `visible`; endorsed ones sort first
 * (stable within each group) so endorsement means something in browse.
 */
export function applyCurators(listings, curators) {
  const verdicts = new Map();
  const visible = [];
  const hidden = [];
  for (const listing of listings ?? []) {
    const verdict = curatorVerdict(listing, curators);
    verdicts.set(listing.repo_id, verdict);
    (verdict.action === 'hide' ? hidden : visible).push(listing);
  }
  const endorsed = visible.filter((l) => verdicts.get(l.repo_id).action === 'endorse');
  const rest = visible.filter((l) => verdicts.get(l.repo_id).action !== 'endorse');
  return { visible: [...endorsed, ...rest], hidden, verdicts };
}

/** Which curators are followed: stored ids, default = all known. */
export function selectedCurators(curators, storedIds) {
  if (!Array.isArray(storedIds)) return [...(curators ?? [])];
  const wanted = new Set(storedIds);
  return (curators ?? []).filter((c) => wanted.has(c.id));
}

export function parseStoredSelection(raw) {
  try {
    const v = JSON.parse(raw ?? '');
    return Array.isArray(v) ? v.filter((x) => typeof x === 'string') : null;
  } catch { return null; }
}
