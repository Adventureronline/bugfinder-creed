// Shared in-memory state for Phase 3B lab fixtures. Per-instance and
// ephemeral by design (serverless instances don't share it) — the
// fixtures prove check behaviour, not durable storage. Fake data only.
export const labComments = []; // { text, safe } capped FIFO
export const labCommentsSafe = [];
export const labRevokedUsers = new Set(); // logout-safe fixture

export function pushLabComment(list, text) {
  // Only canary-shaped test entries are stored: the public lab must
  // not become a real stored-XSS board for arbitrary payloads.
  if (!/bfc[0-9a-f]{6,}/i.test(text)) return false;
  list.push(String(text).slice(0, 200));
  while (list.length > 10) list.shift();
  return true;
}
