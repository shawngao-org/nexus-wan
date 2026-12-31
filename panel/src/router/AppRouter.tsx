import React, { Suspense, lazy } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { Privileges } from '@nexuswan/shared';
import { EmptyState, usePermission } from '@nexuswan/ui';
import { useAuth } from '../context/AuthContext';
import { AccessPage } from '../features/access/AccessPage';
import { AccountPage } from '../features/account/AccountPage';
import { LoginPage } from '../features/auth/LoginPage';

const ApiDocsPage = lazy(() =>
  import('../features/apidocs/ApiDocsPage').then((m) => ({ default: m.ApiDocsPage })),
);
const DownloadsPage = lazy(() =>
  import('../features/downloads/DownloadsPage').then((m) => ({ default: m.DownloadsPage })),
);
import { OverviewPage } from '../features/dashboard/OverviewPage';
import { NetworkDetailPage } from '../features/networks/NetworkDetailPage';
import { NetworksPage } from '../features/networks/NetworksPage';
import { TailscaleAuthPage } from '../features/networks/TailscaleAuthPage';
import { NodesPage } from '../features/nodes/NodesPage';
import { RedeemPage } from '../features/redeem/RedeemPage';
import { SystemPage } from '../features/system/SystemPage';
import { ConsoleLayout } from '../layouts/ConsoleLayout';

function RoutePermissionGate({
  allowed,
  children,
}: {
  allowed: boolean;
  children: React.ReactNode;
}) {
  if (!allowed) {
    return <EmptyState title="无权访问当前页面" description="请联系管理员开通对应权限。" />;
  }
  return <>{children}</>;
}

function AuthenticatedRoutes() {
  const { user, initializing } = useAuth();
  const { can, canAnyUnder, tree } = usePermission();
  const location = useLocation();

  if (initializing) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-zinc-50 dark:bg-zinc-950">
        <div className="flex items-center gap-3 text-sm text-zinc-500">
          <span className="h-4 w-4 animate-spin rounded-full border-2 border-indigo-500 border-t-transparent" />
          <span>加载中...</span>
        </div>
      </div>
    );
  }

  if (!user) {
    const requestedPath = `${location.pathname}${location.search}`;
    const loginTarget =
      location.pathname !== '/login' && location.pathname !== '/'
        ? `/login?redirect=${encodeURIComponent(requestedPath)}`
        : '/login';
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<Navigate to={loginTarget} replace />} />
      </Routes>
    );
  }

  const rawRedirect = new URLSearchParams(location.search).get('redirect') || '';
  const postLoginTarget =
    rawRedirect.startsWith('/') && !rawRedirect.startsWith('//') ? rawRedirect : '/';

  const hasAnyPermModify = tree
    ? Object.values(tree).some((privs) => privs.includes(Privileges.AccessPermModify))
    : false;

  return (
    <Routes>
      <Route path="/login" element={<Navigate to={postLoginTarget} replace />} />
      <Route element={<ConsoleLayout />}>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/tailscale/auth/:ticket" element={<TailscaleAuthPage />} />

        <Route
          path="/nodes"
          element={
            <RoutePermissionGate
              allowed={canAnyUnder('/nodes', Privileges.NodeAudit) || can('/nodes', Privileges.NodeAllocate)}
            >
              <NodesPage />
            </RoutePermissionGate>
          }
        />

        <Route
          path="/networks"
          element={
            <RoutePermissionGate
              allowed={
                canAnyUnder('/networks', Privileges.NetworkAudit) || can('/networks', Privileges.NetworkAllocate)
              }
            >
              <NetworksPage />
            </RoutePermissionGate>
          }
        />

        <Route path="/networks/:networkId" element={<NetworkDetailPage />} />

        <Route
          path="/access"
          element={
            <RoutePermissionGate allowed={can('/access', Privileges.AccessUserAudit) || hasAnyPermModify}>
              <AccessPage />
            </RoutePermissionGate>
          }
        />

        <Route
          path="/redeem"
          element={
            <RoutePermissionGate allowed={can('/access', Privileges.AccessUserAudit)}>
              <RedeemPage />
            </RoutePermissionGate>
          }
        />

        <Route
          path="/system"
          element={
            <RoutePermissionGate allowed={can('/system', Privileges.SysAudit)}>
              <SystemPage />
            </RoutePermissionGate>
          }
        />

        <Route
          path="/downloads"
          element={
            <Suspense
              fallback={
                <div className="flex items-center justify-center py-20 text-xs text-zinc-500">
                  加载中...
                </div>
              }
            >
              <DownloadsPage />
            </Suspense>
          }
        />
        <Route path="/account" element={<AccountPage />} />
        <Route
          path="/api-docs"
          element={
            <Suspense
              fallback={
                <div className="flex items-center justify-center py-20 text-xs text-zinc-500">
                  加载 API 文档中...
                </div>
              }
            >
              <ApiDocsPage />
            </Suspense>
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

export function AppRouter() {
  return (
    <BrowserRouter>
      <AuthenticatedRoutes />
    </BrowserRouter>
  );
}
