// Phase 7A lab authorization-matrix fixtures: fake objects only.
// Object 1 belongs to alice, object 2 to bob (x-lab-user header).
// Vulnerable: anyone (even unauthenticated) reads any object.
// Safe: owner only (401 unauthenticated, 403 cross-account).
export const LAB_AUTHZ_OWNERS = { "1": "alice", "2": "bob" };
export function labAuthzObject(id) {
  const owner = LAB_AUTHZ_OWNERS[String(id)];
  if (!owner) return null;
  return { id: String(id), owner,
    note: `Fake private lab object for ${owner}. No real data.` };
}
