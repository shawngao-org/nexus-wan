import React, { createContext, useContext, useMemo } from 'react';
import {
  type Capabilities,
  type CapabilityKey,
  type PermissionTree,
  type Privilege,
  hasAnyPrivilegeUnderPrefix,
  hasPathPrivilege,
} from '@nexuswan/shared';

// --- Driver Capability Guard ---

export interface CapabilityGuardProps {
  capabilities: Capabilities | null | undefined;
  require: CapabilityKey | CapabilityKey[];
  fallback?: React.ReactNode;
  children: React.ReactNode;
}

/**
 * Dynamically renders protocol-specific UI controls based purely on driver Capabilities
 * rather than hardcoding `if (driver === 'wireguard')` across pages.
 */
export function CapabilityGuard({ capabilities, require, fallback = null, children }: CapabilityGuardProps) {
  if (!capabilities) return <>{fallback}</>;
  const keys = Array.isArray(require) ? require : [require];
  const supported = keys.every((k) => Boolean(capabilities[k]));
  return <>{supported ? children : fallback}</>;
}

// --- Proxmox VE Style Path Permission Guard ---

interface PermissionContextValue {
  tree: PermissionTree | null;
  can: (path: string, privilege: Privilege) => boolean;
  canAnyUnder: (pathPrefix: string, privilege: Privilege) => boolean;
}

const PermissionContext = createContext<PermissionContextValue>({
  tree: null,
  can: () => false,
  canAnyUnder: () => false,
});

export function PermissionProvider({
  tree,
  children,
}: {
  tree: PermissionTree | null;
  children: React.ReactNode;
}) {
  const value = useMemo<PermissionContextValue>(
    () => ({
      tree,
      can: (path, privilege) => hasPathPrivilege(tree, path, privilege),
      canAnyUnder: (prefix, privilege) => hasAnyPrivilegeUnderPrefix(tree, prefix, privilege),
    }),
    [tree],
  );
  return <PermissionContext.Provider value={value}>{children}</PermissionContext.Provider>;
}

export function usePermission(): PermissionContextValue {
  return useContext(PermissionContext);
}

export interface PermissionGuardProps {
  path: string;
  require: Privilege | Privilege[];
  mode?: 'all' | 'any';
  matchDescendants?: boolean;
  fallback?: React.ReactNode;
  children: React.ReactNode;
}

export function PermissionGuard({
  path,
  require,
  mode = 'all',
  matchDescendants = false,
  fallback = null,
  children,
}: PermissionGuardProps) {
  const { can, canAnyUnder } = usePermission();
  const privs = Array.isArray(require) ? require : [require];
  const checkFn = (p: Privilege) => (matchDescendants ? canAnyUnder(path, p) : can(path, p));

  const permitted = mode === 'any' ? privs.some(checkFn) : privs.every(checkFn);
  return <>{permitted ? children : fallback}</>;
}
