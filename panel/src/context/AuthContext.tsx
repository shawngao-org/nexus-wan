import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import {
  NexusAPIClient,
  Privileges,
  getBrowserPasskeyAssertion,
  hasPathPrivilege,
  type AuthTokensResult,
  type ClusterOverview,
  type PermissionTree,
  type UserSummary,
} from '@nexuswan/shared';
import { PermissionProvider, type DualSeriesPoint } from '@nexuswan/ui';

const ACCESS_TOKEN_KEY = 'nexuswan_access_token';
const REFRESH_TOKEN_KEY = 'nexuswan_refresh_token';

export interface RealtimeSSEMessage {
  type: string;
  timestamp: string;
  data: Record<string, unknown>;
}

type SSEListener = (msg: RealtimeSSEMessage) => void;

interface AuthContextValue {
  api: NexusAPIClient;
  user: UserSummary | null;
  permissionTree: PermissionTree | null;
  initializing: boolean;
  sseConnected: boolean;
  latestOverview: ClusterOverview | null;
  throughputSeries: DualSeriesPoint[];
  pushThroughputSample: (rxBps: number, txBps: number) => void;
  subscribeSSE: (listener: SSEListener) => () => void;
  login: (username: string, password: string, mfaCode?: string) => Promise<void>;
  completeMFALogin: (mfaTicket: string, code: string) => Promise<void>;
  loginWithPasskey: (username?: string) => Promise<void>;
  logout: () => Promise<void>;
  reloadIdentity: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function nowTimeLabel(): string {
  const d = new Date();
  return d.toLocaleTimeString('zh-CN', { hour12: false, minute: '2-digit', second: '2-digit' });
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<UserSummary | null>(null);
  const [permissionTree, setPermissionTree] = useState<PermissionTree | null>(null);
  const [initializing, setInitializing] = useState<boolean>(true);
  const [sseConnected, setSseConnected] = useState<boolean>(false);
  const [latestOverview, setLatestOverview] = useState<ClusterOverview | null>(null);
  const [throughputSeries, setThroughputSeries] = useState<DualSeriesPoint[]>(() =>
    Array.from({ length: 20 }, () => ({ label: '--:--', rx: 0, tx: 0 })),
  );

  const listenersRef = useRef<Set<SSEListener>>(new Set());

  const clearStoredTokens = useCallback(() => {
    window.localStorage.removeItem(ACCESS_TOKEN_KEY);
    window.localStorage.removeItem(REFRESH_TOKEN_KEY);
    setUser(null);
    setPermissionTree(null);
    setSseConnected(false);
  }, []);

  const saveTokens = useCallback((tokens: AuthTokensResult) => {
    window.localStorage.setItem(ACCESS_TOKEN_KEY, tokens.access_token);
    if (tokens.refresh_token) {
      window.localStorage.setItem(REFRESH_TOKEN_KEY, tokens.refresh_token);
    }
  }, []);

  const api = useMemo(
    () =>
      new NexusAPIClient({
        baseUrl: '',
        getAccessToken: () => window.localStorage.getItem(ACCESS_TOKEN_KEY),
        getRefreshToken: () => window.localStorage.getItem(REFRESH_TOKEN_KEY),
        onTokensUpdated: (tokens) => {
          saveTokens(tokens);
          setUser(tokens.user);
        },
        onSessionExpired: () => {
          clearStoredTokens();
        },
      }),
    [clearStoredTokens, saveTokens],
  );

  const pushThroughputSample = useCallback((rxBps: number, txBps: number) => {
    setThroughputSeries((prev) => {
      const next = [...prev.slice(-23), { label: nowTimeLabel(), rx: Math.max(0, rxBps), tx: Math.max(0, txBps) }];
      return next;
    });
  }, []);

  const reloadIdentity = useCallback(async () => {
    const [me, perms] = await Promise.all([api.getMe(), api.getMyPermissions()]);
    setUser(me);
    setPermissionTree(perms);
  }, [api]);

  useEffect(() => {
    const existingAccess = window.localStorage.getItem(ACCESS_TOKEN_KEY);
    const existingRefresh = window.localStorage.getItem(REFRESH_TOKEN_KEY);
    if (!existingAccess && !existingRefresh) {
      setInitializing(false);
      return;
    }
    reloadIdentity()
      .catch(() => {
        clearStoredTokens();
      })
      .finally(() => {
        setInitializing(false);
      });
  }, [clearStoredTokens, reloadIdentity]);

  // Connect to Proxmox VE permission-filtered SSE stream when authenticated
  useEffect(() => {
    if (!user) {
      setSseConnected(false);
      return;
    }

    let es: EventSource | null = null;
    let retryTimer: number | undefined;
    let retryDelayMs = 2000;
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      const streamUrl = api.buildEventsStreamUrl();
      es = new EventSource(streamUrl, { withCredentials: true });

      const dispatch = (eventType: string, rawData: string) => {
        try {
          const parsed = JSON.parse(rawData) as { timestamp?: string; data?: Record<string, unknown> };
          const msg: RealtimeSSEMessage = {
            type: eventType,
            timestamp: parsed.timestamp || new Date().toISOString(),
            data: (parsed.data as Record<string, unknown>) || {},
          };
          for (const fn of listenersRef.current) {
            fn(msg);
          }
        } catch {
          // Ignore malformed event frames
        }
      };

      es.addEventListener('stream.ready', () => {
        retryDelayMs = 2000;
        setSseConnected(true);
      });

      const trackedEvents = [
        'node.online',
        'node.offline',
        'node.metrics',
        'node.sync_ack',
        'peer.telemetry',
        'peer.online',
        'peer.offline',
        'quota.exhausted',
        'account.expired',
        'system.branding_updated',
      ];
      const canPollOverview = hasPathPrivilege(permissionTree, '/system', Privileges.SysAudit);
      const refreshOverviewNow = () => {
        if (!canPollOverview) return;
        api
          .getSystemOverview()
          .then((ov) => {
            setLatestOverview(ov);
            pushThroughputSample(ov.cluster_rx_bps, ov.cluster_tx_bps);
          })
          .catch(() => undefined);
      };

      for (const evtName of trackedEvents) {
        es.addEventListener(evtName, (e) => {
          dispatch(evtName, (e as MessageEvent).data);
          if (
            evtName === 'peer.offline' ||
            evtName === 'peer.online' ||
            evtName === 'node.online' ||
            evtName === 'node.offline'
          ) {
            refreshOverviewNow();
          }
        });
      }

      es.onerror = () => {
        setSseConnected(false);
        es?.close();
        if (disposed) return;
        const delay = retryDelayMs;
        retryDelayMs = Math.min(retryDelayMs * 2, 16000);
        retryTimer = window.setTimeout(() => {
          if (disposed) return;
          void api.refreshAccessToken().then((refreshed) => {
            if (disposed) return;
            const hasToken =
              Boolean(refreshed) || Boolean(window.localStorage.getItem(ACCESS_TOKEN_KEY));
            if (hasToken) {
              connect();
            } else {
              clearStoredTokens();
            }
          });
        }, delay);
      };
    };

    connect();

    // Background 5s cluster overview & throughput sampler if user holds Sys.Audit
    let overviewTimer: number | undefined;
    if (hasPathPrivilege(permissionTree, '/system', Privileges.SysAudit)) {
      overviewTimer = window.setInterval(() => {
        api
          .getSystemOverview()
          .then((ov) => {
            setLatestOverview(ov);
            pushThroughputSample(ov.cluster_rx_bps, ov.cluster_tx_bps);
          })
          .catch(() => undefined);
      }, 5000);
    }

    return () => {
      disposed = true;
      es?.close();
      if (retryTimer) window.clearTimeout(retryTimer);
      if (overviewTimer) window.clearInterval(overviewTimer);
    };
  }, [api, clearStoredTokens, permissionTree, pushThroughputSample, user]);

  const subscribeSSE = useCallback((listener: SSEListener) => {
    listenersRef.current.add(listener);
    return () => {
      listenersRef.current.delete(listener);
    };
  }, []);

  const applyAuthenticatedTokens = useCallback(
    async (res: AuthTokensResult) => {
      saveTokens(res);
      setUser(res.user);
      const perms = await api.getMyPermissions();
      setPermissionTree(perms);
    },
    [api, saveTokens],
  );

  const login = useCallback(
    async (username: string, password: string, mfaCode?: string) => {
      const res = await api.login(username, password, mfaCode);
      await applyAuthenticatedTokens(res);
    },
    [api, applyAuthenticatedTokens],
  );

  const completeMFALogin = useCallback(
    async (mfaTicket: string, code: string) => {
      const res = await api.verifyLoginMFA(mfaTicket, code);
      await applyAuthenticatedTokens(res);
    },
    [api, applyAuthenticatedTokens],
  );

  const loginWithPasskey = useCallback(
    async (username?: string) => {
      const begin = await api.beginPasskeyLogin(username?.trim() || undefined);
      const assertion = await getBrowserPasskeyAssertion(begin.public_key);
      const res = await api.finishPasskeyLogin(begin.ceremony_id, assertion);
      await applyAuthenticatedTokens(res);
    },
    [api, applyAuthenticatedTokens],
  );

  const logout = useCallback(async () => {
    const refresh = window.localStorage.getItem(REFRESH_TOKEN_KEY) || undefined;
    try {
      await api.logout(refresh);
    } catch {
      // Ignore network errors during logout
    } finally {
      clearStoredTokens();
    }
  }, [api, clearStoredTokens]);

  const ctxValue = useMemo<AuthContextValue>(
    () => ({
      api,
      user,
      permissionTree,
      initializing,
      sseConnected,
      latestOverview,
      throughputSeries,
      pushThroughputSample,
      subscribeSSE,
      login,
      completeMFALogin,
      loginWithPasskey,
      logout,
      reloadIdentity,
    }),
    [
      api,
      completeMFALogin,
      initializing,
      latestOverview,
      login,
      loginWithPasskey,
      logout,
      permissionTree,
      pushThroughputSample,
      reloadIdentity,
      sseConnected,
      subscribeSSE,
      throughputSeries,
      user,
    ],
  );

  return (
    <AuthContext.Provider value={ctxValue}>
      <PermissionProvider tree={permissionTree}>{children}</PermissionProvider>
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
