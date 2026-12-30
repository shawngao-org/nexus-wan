/**
 * Proxmox VE Style Atomic Privileges & Path Permission Helpers
 * Shared 1:1 with packages/go-pkg/rbac/rbac.go
 */

export const Privileges = {
  // System domain
  SysAudit: 'Sys.Audit',
  SysModify: 'Sys.Modify',

  // Access & Identity domain
  AccessUserAudit: 'Access.User.Audit',
  AccessUserModify: 'Access.User.Modify',
  AccessPermModify: 'Access.Permissions.Modify',

  // Edge Node domain
  NodeAudit: 'Node.Audit',
  NodeAllocate: 'Node.Allocate',
  NodeConfig: 'Node.Config',

  // Network domain
  NetworkAudit: 'Network.Audit',
  NetworkAllocate: 'Network.Allocate',
  NetworkConfig: 'Network.Config',
  NetworkRoute: 'Network.Route',
  NetworkFirewall: 'Network.Firewall',
  NetworkReconcile: 'Network.Reconcile',

  // Peer / Device domain
  PeerAudit: 'Peer.Audit',
  PeerAllocateSelf: 'Peer.AllocateSelf',
  PeerAllocate: 'Peer.Allocate',
  PeerConfigRateLimit: 'Peer.Config.RateLimit',
  PeerPowerMgmt: 'Peer.PowerMgmt',
} as const;

export type Privilege = (typeof Privileges)[keyof typeof Privileges];

export const BuiltinRoles = {
  Administrator: 'Administrator',
  NoAccess: 'NoAccess',
  Auditor: 'Auditor',
  NodeAdmin: 'NodeAdmin',
  NetworkAdmin: 'NetworkAdmin',
  NetworkMember: 'NetworkMember',
} as const;

export type BuiltinRole = (typeof BuiltinRoles)[keyof typeof BuiltinRoles];

/**
 * PermissionTree maps normalized resource paths (e.g. "/", "/networks/abc") to granted Privilege arrays,
 * returned directly by GET /api/v1/me/permissions.
 */
export type PermissionTree = Record<string, Privilege[]>;

export function normalizeResourcePath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed === '/') return '/';
  const prefixed = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  const cleaned = prefixed.replace(/\/+/g, '/').replace(/\/$/, '');
  return cleaned || '/';
}

export function getAncestorPaths(targetPath: string): string[] {
  const norm = normalizeResourcePath(targetPath);
  if (norm === '/') return ['/'];
  const parts = norm.slice(1).split('/');
  const chain: string[] = ['/'];
  let current = '';
  for (const part of parts) {
    current += `/${part}`;
    chain.push(current);
  }
  return chain;
}

/**
 * Evaluates whether the compiled PermissionTree grants `required` on `targetPath`.
 * Checks the most-specific matching path entry in the compiled tree down from targetPath to "/".
 */
export function hasPathPrivilege(
  tree: PermissionTree | null | undefined,
  targetPath: string,
  required: Privilege,
): boolean {
  if (!tree) return false;
  const chain = getAncestorPaths(targetPath);
  for (let i = chain.length - 1; i >= 0; i--) {
    const levelPrivs = tree[chain[i]];
    if (levelPrivs) {
      return levelPrivs.includes(required);
    }
  }
  return false;
}

/**
 * Checks whether the user holds `required` on ANY path matching `pathPrefix` (e.g. "/networks" or "/networks/<id>").
 * Useful for dynamically showing/hiding top-level sidebar navigation entries.
 */
export function hasAnyPrivilegeUnderPrefix(
  tree: PermissionTree | null | undefined,
  pathPrefix: string,
  required: Privilege,
): boolean {
  if (!tree) return false;
  if (hasPathPrivilege(tree, pathPrefix, required)) return true;
  const normPrefix = normalizeResourcePath(pathPrefix);
  const childPrefix = normPrefix === '/' ? '/' : `${normPrefix}/`;
  for (const [p, privs] of Object.entries(tree)) {
    if ((p === normPrefix || p.startsWith(childPrefix)) && privs.includes(required)) {
      return true;
    }
  }
  return false;
}
