import React, { useMemo, useState } from 'react';
import { NavLink, Outlet, Link, useLocation } from 'react-router-dom';
import {
  Activity,
  BookOpen,
  Download,
  Gift,
  KeyRound,
  LogOut,
  Menu,
  Network as NetworkIcon,
  Palette,
  Server,
  ShieldCheck,
  UserCircle2,
  X,
} from 'lucide-react';
import { Privileges } from '@nexuswan/shared';
import { Badge, StatusDot, ThemeSwitcher, cn, usePermission, useTheme } from '@nexuswan/ui';
import { BrandLogo, SiteAnnouncementBar, SiteFooter } from '../components/SiteBrandingBar';
import { useAuth } from '../context/AuthContext';
import { useBranding } from '../context/BrandingContext';

interface NavEntry {
  to: string;
  label: string;
  icon: React.ReactNode;
  visible: boolean;
}

export function ConsoleLayout() {
  const { user, sseConnected, logout } = useAuth();
  const { effectiveSiteName, effectiveLogoUrl } = useBranding();
  const { layoutWidth } = useTheme();
  const { can, canAnyUnder, tree } = usePermission();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);

  const hasAnyPermModify = useMemo(() => {
    if (!tree) return false;
    return Object.values(tree).some((privs) => privs.includes(Privileges.AccessPermModify));
  }, [tree]);

  const navEntries = useMemo<NavEntry[]>(
    () => [
      {
        to: '/',
        label: '总览',
        icon: <Activity className="h-4 w-4" />,
        visible: true,
      },
      {
        to: '/nodes',
        label: '边缘节点',
        icon: <Server className="h-4 w-4" />,
        visible: canAnyUnder('/nodes', Privileges.NodeAudit) || can('/nodes', Privileges.NodeAllocate),
      },
      {
        to: '/networks',
        label: '虚拟专网',
        icon: <NetworkIcon className="h-4 w-4" />,
        visible: canAnyUnder('/networks', Privileges.NetworkAudit) || can('/networks', Privileges.NetworkAllocate),
      },
      {
        to: '/access',
        label: '用户与权限',
        icon: <ShieldCheck className="h-4 w-4" />,
        visible: can('/access', Privileges.AccessUserAudit) || hasAnyPermModify,
      },
      {
        to: '/redeem',
        label: '兑换码',
        icon: <Gift className="h-4 w-4" />,
        visible: can('/access', Privileges.AccessUserAudit),
      },
      {
        to: '/system',
        label: '系统与审计',
        icon: <KeyRound className="h-4 w-4" />,
        visible: can('/system', Privileges.SysAudit),
      },
      {
        to: '/downloads',
        label: '客户端下载',
        icon: <Download className="h-4 w-4" />,
        visible: true,
      },
      {
        to: '/account',
        label: '个人设置',
        icon: <UserCircle2 className="h-4 w-4" />,
        visible: true,
      },
      {
        to: '/api-docs',
        label: 'API 文档',
        icon: <BookOpen className="h-4 w-4" />,
        visible: true,
      },
    ],
    [can, canAnyUnder, hasAnyPermModify],
  );

  const visibleNav = navEntries.filter((n) => n.visible);

  const activeNavLabel = useMemo(() => {
    const matched = visibleNav.find((item) =>
      item.to === '/'
        ? location.pathname === '/'
        : location.pathname === item.to || location.pathname.startsWith(`${item.to}/`),
    );
    return matched?.label || '控制台';
  }, [location.pathname, visibleNav]);

  const renderSidebarContent = () => (
    <div className="flex h-full flex-col">
      {/* Brand Header */}
      <div className="flex h-16 shrink-0 items-center justify-between gap-2 border-b border-zinc-200/80 px-5 dark:border-zinc-800/80">
        <div className="flex min-w-0 items-center gap-2.5">
          <BrandLogo src={effectiveLogoUrl} alt={effectiveSiteName} className="h-8 w-8 rounded-lg" />
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold tracking-tight text-zinc-900 dark:text-zinc-50">
              {effectiveSiteName}
            </div>
            <div className="flex items-center gap-1.5 text-[11px] text-zinc-500 dark:text-zinc-400">
              <StatusDot state={sseConnected ? 'online' : 'warning'} />
              <span>{sseConnected ? '已连接' : '连接中'}</span>
            </div>
          </div>
        </div>
        <button
          type="button"
          aria-label="关闭导航菜单"
          onClick={() => setMobileOpen(false)}
          className="inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-lg text-zinc-400 hover:bg-zinc-100 hover:text-zinc-700 lg:hidden dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Scrollable Navigation Links */}
      <nav className="min-h-0 flex-1 space-y-1 overflow-y-auto p-3">
        {visibleNav.map((item) => {
          const isActive =
            item.to === '/'
              ? location.pathname === '/'
              : location.pathname === item.to || location.pathname.startsWith(`${item.to}/`);

          return (
            <NavLink
              key={item.to}
              to={item.to}
              onClick={() => setMobileOpen(false)}
              className={cn(
                'flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition-colors',
                isActive
                  ? 'bg-indigo-600/10 text-indigo-600 dark:bg-indigo-500/15 dark:text-indigo-300'
                  : 'text-zinc-600 hover:bg-zinc-100 hover:text-zinc-900 dark:text-zinc-400 dark:hover:bg-zinc-800/60 dark:hover:text-zinc-100',
              )}
            >
              {item.icon}
              <span>{item.label}</span>
            </NavLink>
          );
        })}
      </nav>

      {/* User & Theme Footer */}
      <div className="shrink-0 space-y-3 border-t border-zinc-200/80 p-4 dark:border-zinc-800/80">
        <div className="flex items-center justify-between gap-2">
          <Link
            to={can('/system', Privileges.SysAudit) ? '/system?tab=branding' : '/account'}
            onClick={() => setMobileOpen(false)}
            title="主题色与个性化设置"
            className="inline-flex items-center gap-1.5 text-xs text-zinc-500 transition hover:text-indigo-500 dark:text-zinc-400 dark:hover:text-indigo-400"
          >
            <Palette className="h-3.5 w-3.5 text-indigo-500" />
            <span>主题与个性化</span>
          </Link>
          <ThemeSwitcher />
        </div>

        <div className="flex items-center justify-between gap-2 rounded-xl border border-zinc-200/70 bg-zinc-50/80 px-3 py-2.5 dark:border-zinc-800 dark:bg-zinc-900/80">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="truncate text-sm font-medium text-zinc-900 dark:text-zinc-100">
                {user?.username}
              </span>
              {user?.is_superadmin ? (
                <Badge tone="accent">Root</Badge>
              ) : (
                <Badge tone="neutral">{user?.groups?.length || 0} 组</Badge>
              )}
            </div>
            <div className="mt-0.5 text-[11px] text-zinc-500 tabular-nums dark:text-zinc-400">
              设备 {user?.device_count || 0} / {user?.quota?.max_devices || '∞'}
            </div>
          </div>

          <button
            type="button"
            title="退出登录"
            aria-label="退出登录"
            onClick={() => logout()}
            className="inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-lg text-zinc-500 transition hover:bg-rose-500/10 hover:text-rose-500 dark:text-zinc-400"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-zinc-50 text-zinc-900 dark:bg-zinc-950 dark:text-zinc-100">
      {/* Desktop Static Sidebar */}
      <aside className="hidden w-64 shrink-0 border-r border-zinc-200/80 bg-white lg:block dark:border-zinc-800/80 dark:bg-zinc-900/40">
        <div className="sticky top-0 h-screen">{renderSidebarContent()}</div>
      </aside>

      {/* Mobile Slide-Over Sidebar */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-xs" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-10 h-[100dvh] w-72 max-w-[82vw] bg-white shadow-2xl dark:bg-zinc-900">
            {renderSidebarContent()}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile Sticky Topbar */}
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-zinc-200/80 bg-white/85 px-4 backdrop-blur-md lg:hidden dark:border-zinc-800/80 dark:bg-zinc-900/80">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              aria-label="打开导航菜单"
              onClick={() => setMobileOpen(true)}
              className="inline-flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center rounded-lg border border-zinc-200/80 bg-white text-zinc-700 shadow-2xs transition hover:bg-zinc-50 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-200 dark:hover:bg-zinc-800"
            >
              <Menu className="h-4.5 w-4.5" />
            </button>
            <BrandLogo src={effectiveLogoUrl} alt={effectiveSiteName} className="h-6 w-6 rounded-md" />
            <div className="flex min-w-0 items-center gap-1.5">
              <span className="truncate text-sm font-semibold tracking-tight">{effectiveSiteName}</span>
              <span className="text-zinc-300 dark:text-zinc-700">/</span>
              <span className="truncate text-xs font-medium text-zinc-500 dark:text-zinc-400">
                {activeNavLabel}
              </span>
            </div>
          </div>

          <div className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-zinc-200/80 bg-zinc-50 px-2.5 py-1 text-[11px] font-medium text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300">
            <StatusDot state={sseConnected ? 'online' : 'warning'} />
            <span>{sseConnected ? '在线' : '连接中'}</span>
          </div>
        </header>

        <SiteAnnouncementBar />

        <main
          className={cn(
            'mx-auto flex w-full min-w-0 flex-1 flex-col justify-between p-4 sm:p-6 lg:p-8',
            layoutWidth === 'fluid' ? 'max-w-full' : 'max-w-7xl',
          )}
        >
          <div>
            <Outlet />
          </div>
          <SiteFooter className="mt-10 border-t border-zinc-200/60 pt-5 dark:border-zinc-800/70" />
        </main>
      </div>
    </div>
  );
}
