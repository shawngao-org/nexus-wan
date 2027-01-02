import type { PermissionTree } from './privileges';
import type {
  ACLGrant,
  APIToken,
  AccountSecurityStatus,
  ApiEnvelope,
  AuditLog,
  AuthTokensResult,
  BatchRedeemResult,
  ClientDownloadsConfig,
  ClientDownloadsUpdatePayload,
  ClientEnrollResult,
  ClientSyncResult,
  ClusterOverview,
  CreateNodeResult,
  CreatedAPITokenResult,
  DriverDescriptor,
  EnrollTokenCreatedResult,
  ErrorCode,
  FirewallRule,
  GatewayNode,
  LoginAttemptResult,
  Network,
  NodeDeployCommands,
  PageResult,
  PasskeyCeremonyBeginResult,
  PasskeyCredentialItem,
  Peer,
  PrivilegeDescriptor,
  RedeemCode,
  Role,
  Route,
  SiteBrandingConfig,
  SiteBrandingUpdatePayload,
  StandardPeerCreatedResult,
  SystemSettings,
  TOTPSetupPayload,
  TailscaleAuthApproveResult,
  TailscaleAuthTicketView,
  TailscalePreAuthKeyResult,
  TrafficHourlyPoint,
  UserGroup,
  UserQuota,
  UserSummary,
  WebhookEndpoint,
} from './types';

export class NexusAPIError extends Error {
  public readonly code: ErrorCode;
  public readonly status: number;
  public readonly requestId: string;
  public readonly details?: Record<string, unknown>;

  constructor(code: ErrorCode, message: string, status: number, requestId = '', details?: Record<string, unknown>) {
    super(message);
    this.name = 'NexusAPIError';
    this.code = code;
    this.status = status;
    this.requestId = requestId;
    this.details = details;
  }
}

export interface NexusClientOptions {
  baseUrl?: string;
  credentials?: 'omit' | 'same-origin' | 'include';
  getAccessToken: () => string | null;
  getRefreshToken?: () => string | null;
  onTokensUpdated?: (tokens: AuthTokensResult) => void;
  onSessionExpired?: () => void;
}

/**
 * Reusable typed HTTP & SSE client shared across both React Web Panel and Tauri Desktop Client.
 * Includes single-flight 401 refresh rotation so concurrent expired requests refresh only once.
 */
export class NexusAPIClient {
  private baseUrl: string;
  private readonly opts: NexusClientOptions;
  private refreshInFlight: Promise<string | null> | null = null;

  constructor(opts: NexusClientOptions) {
    this.opts = opts;
    this.baseUrl = (opts.baseUrl || '').replace(/\/$/, '');
  }

  public setBaseUrl(url: string): void {
    this.baseUrl = url.replace(/\/$/, '');
  }

  public getBaseUrl(): string {
    return this.baseUrl;
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    extraHeaders?: Record<string, string>,
    skipAuthRefresh = false,
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...extraHeaders,
    };

    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    const token = this.opts.getAccessToken();
    if (token && !headers['Authorization'] && !headers['X-Device-Token']) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      credentials: this.opts.credentials ?? 'include',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });

    const isPublicLoginEndpoint =
      path.startsWith('/api/v1/auth/login') || path.startsWith('/api/v1/auth/passkey/login');
    if (res.status === 401 && !skipAuthRefresh && !headers['X-Device-Token'] && !isPublicLoginEndpoint) {
      const newAccess = await this.tryRefreshOnce();
      if (newAccess) {
        return this.request<T>(method, path, body, extraHeaders, true);
      }
      this.opts.onSessionExpired?.();
    }

    let envelope: ApiEnvelope<T>;
    try {
      envelope = (await res.json()) as ApiEnvelope<T>;
    } catch {
      throw new NexusAPIError('INTERNAL_ERROR', `网络请求失败 (HTTP ${res.status})`, res.status);
    }

    if (!res.ok || !envelope.success) {
      const err = envelope.error;
      throw new NexusAPIError(
        err?.code || 'INTERNAL_ERROR',
        err?.message || `请求处理失败 (HTTP ${res.status})`,
        res.status,
        envelope.request_id,
        err?.details,
      );
    }

    return envelope.data as T;
  }

  public refreshAccessToken(): Promise<string | null> {
    return this.tryRefreshOnce();
  }

  private async tryRefreshOnce(): Promise<string | null> {
    if (this.refreshInFlight) {
      return this.refreshInFlight;
    }
    this.refreshInFlight = (async () => {
      try {
        const refreshToken = this.opts.getRefreshToken?.() || undefined;
        const result = await this.request<AuthTokensResult>(
          'POST',
          '/api/v1/auth/refresh',
          refreshToken ? { refresh_token: refreshToken } : {},
          undefined,
          true,
        );
        this.opts.onTokensUpdated?.(result);
        return result.access_token;
      } catch {
        return null;
      } finally {
        this.refreshInFlight = null;
      }
    })();
    return this.refreshInFlight;
  }

  // --- Auth & Self-Service ---
  public async login(username: string, password: string, mfaCode?: string): Promise<AuthTokensResult> {
    const res = await this.request<LoginAttemptResult>(
      'POST',
      '/api/v1/auth/login',
      { username, password, mfa_code: mfaCode || undefined },
      undefined,
      true,
    );
    if (res.mfa_required) {
      throw new NexusAPIError('MFA_REQUIRED', '请输入两步验证码或恢复码', 401, '', {
        mfa_ticket: res.mfa_ticket || '',
      });
    }
    return {
      access_token: res.access_token || '',
      refresh_token: res.refresh_token,
      expires_in_sec: res.expires_in_sec,
      user: res.user!,
    };
  }

  public verifyLoginMFA(mfaTicket: string, code: string) {
    return this.request<AuthTokensResult>(
      'POST',
      '/api/v1/auth/login/mfa',
      { mfa_ticket: mfaTicket, code },
      undefined,
      true,
    );
  }

  public beginPasskeyLogin(username?: string) {
    return this.request<PasskeyCeremonyBeginResult>(
      'POST',
      '/api/v1/auth/passkey/login/begin',
      username ? { username } : {},
      undefined,
      true,
    );
  }

  public finishPasskeyLogin(ceremonyId: string, credential: unknown) {
    return this.request<AuthTokensResult>(
      'POST',
      '/api/v1/auth/passkey/login/finish',
      { ceremony_id: ceremonyId, credential },
      undefined,
      true,
    );
  }

  public getMySecurityStatus() {
    return this.request<AccountSecurityStatus>('GET', '/api/v1/me/security');
  }

  public setupMyTOTP() {
    return this.request<TOTPSetupPayload>('POST', '/api/v1/me/mfa/totp/setup', {});
  }

  public enableMyTOTP(code: string) {
    return this.request<{ recovery_codes: string[] }>('POST', '/api/v1/me/mfa/totp/enable', { code });
  }

  public regenerateMyRecoveryCodes(payload: { password?: string; code?: string }) {
    return this.request<{ recovery_codes: string[] }>('POST', '/api/v1/me/mfa/recovery-codes', payload);
  }

  public disableMyMFA(payload: { password?: string; code?: string }) {
    return this.request<{ disabled: boolean }>('POST', '/api/v1/me/mfa/disable', payload);
  }

  public listMyPasskeys() {
    return this.request<PasskeyCredentialItem[]>('GET', '/api/v1/me/passkeys');
  }

  public beginPasskeyRegistration() {
    return this.request<PasskeyCeremonyBeginResult>('POST', '/api/v1/me/passkeys/register/begin', {});
  }

  public finishPasskeyRegistration(payload: { ceremony_id: string; name?: string; credential: unknown }) {
    return this.request<PasskeyCredentialItem>('POST', '/api/v1/me/passkeys/register/finish', payload);
  }

  public renameMyPasskey(passkeyId: string, name: string) {
    return this.request<{ updated: boolean }>('PATCH', `/api/v1/me/passkeys/${encodeURIComponent(passkeyId)}`, { name });
  }

  public deleteMyPasskey(passkeyId: string) {
    return this.request<{ deleted: boolean }>('DELETE', `/api/v1/me/passkeys/${encodeURIComponent(passkeyId)}`);
  }

  public logout(refreshToken?: string) {
    return this.request<{ logged_out: boolean }>('POST', '/api/v1/auth/logout', { refresh_token: refreshToken });
  }

  public getMe() {
    return this.request<UserSummary>('GET', '/api/v1/me');
  }

  public getMyPermissions() {
    return this.request<PermissionTree>('GET', '/api/v1/me/permissions');
  }

  public changeMyPassword(currentPassword: string, newPassword: string, revokeOtherSessions = true) {
    return this.request<{ updated: boolean }>('PUT', '/api/v1/me/password', {
      current_password: currentPassword,
      new_password: newPassword,
      revoke_other_sessions: revokeOtherSessions,
    });
  }

  public listMyAPITokens() {
    return this.request<APIToken[]>('GET', '/api/v1/me/api-tokens');
  }

  public createMyAPIToken(payload: { name: string; priv_sep?: boolean; expires_in_days?: number }) {
    return this.request<CreatedAPITokenResult>('POST', '/api/v1/me/api-tokens', payload);
  }

  public deleteMyAPIToken(tokenId: string) {
    return this.request<{ deleted: boolean }>('DELETE', `/api/v1/me/api-tokens/${encodeURIComponent(tokenId)}`);
  }

  public redeemCode(code: string) {
    return this.request<UserQuota>('POST', '/api/v1/me/redeem', { code });
  }

  // --- Drivers & Edge Nodes ---
  public listDrivers() {
    return this.request<DriverDescriptor[]>('GET', '/api/v1/drivers');
  }

  public listNodes() {
    return this.request<GatewayNode[]>('GET', '/api/v1/nodes');
  }

  public getNode(nodeId: string) {
    return this.request<GatewayNode>('GET', `/api/v1/nodes/${encodeURIComponent(nodeId)}`);
  }

  public createNode(payload: { name: string; region?: string; public_host: string; traffic_multiplier?: number }) {
    return this.request<CreateNodeResult>('POST', '/api/v1/nodes', payload);
  }

  public updateNode(nodeId: string, payload: Partial<{ name: string; region: string; public_host: string; traffic_multiplier: number; status: string }>) {
    return this.request<GatewayNode>('PATCH', `/api/v1/nodes/${encodeURIComponent(nodeId)}`, payload);
  }

  public rotateNodeToken(nodeId: string) {
    return this.request<NodeDeployCommands>('POST', `/api/v1/nodes/${encodeURIComponent(nodeId)}/rotate-token`);
  }

  public deleteNode(nodeId: string) {
    return this.request<{ deleted: boolean }>('DELETE', `/api/v1/nodes/${encodeURIComponent(nodeId)}`);
  }

  // --- Networks & Peers ---
  public listNetworks() {
    return this.request<Network[]>('GET', '/api/v1/networks');
  }

  public getNetwork(networkId: string) {
    return this.request<Network>('GET', `/api/v1/networks/${encodeURIComponent(networkId)}`);
  }

  public createNetwork(payload: {
    name: string;
    node_id: string;
    driver_type?: string;
    interface_name: string;
    cidr_v4: string;
    cidr_v6?: string;
    listen_port: number;
    public_endpoint?: string;
    dns_servers?: string[];
    mtu?: number;
    isolation_mode?: 'mesh' | 'isolated';
    enable_nat_exit?: boolean;
    driver_meta?: Record<string, unknown>;
  }) {
    return this.request<Network>('POST', '/api/v1/networks', payload);
  }

  public updateNetwork(networkId: string, payload: Record<string, unknown>) {
    return this.request<Network>('PATCH', `/api/v1/networks/${encodeURIComponent(networkId)}`, payload);
  }

  public reconcileNetwork(networkId: string) {
    return this.request<{ dispatched_to_online_agent: boolean }>('POST', `/api/v1/networks/${encodeURIComponent(networkId)}/reconcile`);
  }

  public deleteNetwork(networkId: string) {
    return this.request<{ deleted: boolean }>('DELETE', `/api/v1/networks/${encodeURIComponent(networkId)}`);
  }

  public listPeers(networkId: string, params?: { page?: number; page_size?: number; q?: string }) {
    const qs = new URLSearchParams();
    if (params?.page) qs.set('page', String(params.page));
    if (params?.page_size) qs.set('page_size', String(params.page_size));
    if (params?.q) qs.set('q', params.q);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<PageResult<Peer>>('GET', `/api/v1/networks/${encodeURIComponent(networkId)}/peers${suffix}`);
  }

  public createStandardPeer(networkId: string, payload: {
    name: string;
    device_os?: string;
    public_key: string;
    use_preshared_key?: boolean;
    owner_user_id?: string;
    requested_ip_v4?: string;
  }) {
    return this.request<StandardPeerCreatedResult>('POST', `/api/v1/networks/${encodeURIComponent(networkId)}/peers`, payload);
  }

  public createEnrollToken(networkId: string, payload?: { suggested_name?: string; owner_user_id?: string; ttl_minutes?: number }) {
    return this.request<EnrollTokenCreatedResult>('POST', `/api/v1/networks/${encodeURIComponent(networkId)}/peers/enroll-token`, payload || {});
  }

  public createTailscalePreAuthKey(
    networkId: string,
    payload?: { suggested_name?: string; owner_user_id?: string; ttl_minutes?: number; reusable?: boolean },
  ) {
    return this.request<TailscalePreAuthKeyResult>(
      'POST',
      `/api/v1/networks/${encodeURIComponent(networkId)}/tailscale/preauth-keys`,
      payload || {},
    );
  }

  public getTailscaleAuthTicket(ticketId: string) {
    return this.request<TailscaleAuthTicketView>('GET', `/api/v1/tailscale/auth/${encodeURIComponent(ticketId)}`);
  }

  public approveTailscaleAuthTicket(ticketId: string, payload: { network_id: string; device_name?: string }) {
    return this.request<TailscaleAuthApproveResult>(
      'POST',
      `/api/v1/tailscale/auth/${encodeURIComponent(ticketId)}/approve`,
      payload,
    );
  }

  public updatePeer(peerId: string, payload: {
    name?: string;
    status?: 'active' | 'disabled';
    rate_up_kbps?: number;
    rate_down_kbps?: number;
    clear_rate_overrides?: boolean;
  }) {
    return this.request<Peer>('PATCH', `/api/v1/peers/${encodeURIComponent(peerId)}`, payload);
  }

  public deletePeer(peerId: string) {
    return this.request<{ deleted: boolean }>('DELETE', `/api/v1/peers/${encodeURIComponent(peerId)}`);
  }

  public getPeerTraffic(peerId: string, range: '24h' | '7d' | '30d' = '24h') {
    return this.request<TrafficHourlyPoint[]>('GET', `/api/v1/peers/${encodeURIComponent(peerId)}/traffic?range=${encodeURIComponent(range)}`);
  }

  // --- Routes & Firewall ---
  public listRoutes(networkId: string) {
    return this.request<Route[]>('GET', `/api/v1/networks/${encodeURIComponent(networkId)}/routes`);
  }

  public createRoute(networkId: string, payload: { destination_cidr: string; via_peer_id?: string | null; description?: string; enabled?: boolean }) {
    return this.request<Route>('POST', `/api/v1/networks/${encodeURIComponent(networkId)}/routes`, payload);
  }

  public updateRoute(networkId: string, routeId: string, payload: Partial<Route>) {
    return this.request<Route>('PATCH', `/api/v1/networks/${encodeURIComponent(networkId)}/routes/${encodeURIComponent(routeId)}`, payload);
  }

  public deleteRoute(networkId: string, routeId: string) {
    return this.request<{ deleted: boolean }>('DELETE', `/api/v1/networks/${encodeURIComponent(networkId)}/routes/${encodeURIComponent(routeId)}`);
  }

  public listFirewallRules(networkId: string) {
    return this.request<FirewallRule[]>('GET', `/api/v1/networks/${encodeURIComponent(networkId)}/firewall-rules`);
  }

  public replaceFirewallRules(networkId: string, rules: Omit<FirewallRule, 'id' | 'network_id'>[]) {
    return this.request<FirewallRule[]>('PUT', `/api/v1/networks/${encodeURIComponent(networkId)}/firewall-rules`, { rules });
  }

  // --- PVE Access Control, Users, Quotas & Redeem ---
  public listPrivileges() {
    return this.request<PrivilegeDescriptor[]>('GET', '/api/v1/access/privileges');
  }

  public listRoles() {
    return this.request<Role[]>('GET', '/api/v1/access/roles');
  }

  public createRole(payload: { id: string; comment?: string; privileges: string[] }) {
    return this.request<Role>('POST', '/api/v1/access/roles', payload);
  }

  public updateRole(roleId: string, payload: { comment?: string; privileges: string[] }) {
    return this.request<Role>('PUT', `/api/v1/access/roles/${encodeURIComponent(roleId)}`, payload);
  }

  public deleteRole(roleId: string) {
    return this.request<{ deleted: boolean }>('DELETE', `/api/v1/access/roles/${encodeURIComponent(roleId)}`);
  }

  public listGroups() {
    return this.request<UserGroup[]>('GET', '/api/v1/access/groups');
  }

  public createGroup(payload: Record<string, unknown>) {
    return this.request<UserGroup>('POST', '/api/v1/access/groups', payload);
  }

  public updateGroup(groupId: string, payload: Record<string, unknown>) {
    return this.request<UserGroup>('PATCH', `/api/v1/access/groups/${encodeURIComponent(groupId)}`, payload);
  }

  public deleteGroup(groupId: string) {
    return this.request<{ deleted: boolean }>('DELETE', `/api/v1/access/groups/${encodeURIComponent(groupId)}`);
  }

  public listACLs(params?: { path?: string; subject_type?: string; subject_id?: string }) {
    const qs = new URLSearchParams();
    if (params?.path) qs.set('path', params.path);
    if (params?.subject_type) qs.set('subject_type', params.subject_type);
    if (params?.subject_id) qs.set('subject_id', params.subject_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<ACLGrant[]>('GET', `/api/v1/access/acls${suffix}`);
  }

  public upsertACL(payload: { path: string; subject_type: string; subject_id: string; role_id: string; propagate?: boolean }) {
    return this.request<ACLGrant>('PUT', '/api/v1/access/acls', payload);
  }

  public deleteACL(aclId: string) {
    return this.request<{ deleted: boolean }>('DELETE', `/api/v1/access/acls/${encodeURIComponent(aclId)}`);
  }

  public listUsers(params?: { page?: number; page_size?: number; q?: string }) {
    const qs = new URLSearchParams();
    if (params?.page) qs.set('page', String(params.page));
    if (params?.page_size) qs.set('page_size', String(params.page_size));
    if (params?.q) qs.set('q', params.q);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<PageResult<UserSummary>>('GET', `/api/v1/access/users${suffix}`);
  }

  public async listAllUsers(maxPages = 25): Promise<UserSummary[]> {
    const collected: UserSummary[] = [];
    for (let page = 1; page <= maxPages; page += 1) {
      const res = await this.listUsers({ page, page_size: 100 });
      collected.push(...res.items);
      if (page >= (res.pagination?.total_pages || 1) || res.items.length === 0) {
        break;
      }
    }
    return collected;
  }

  public createUser(payload: Record<string, unknown>) {
    return this.request<UserSummary>('POST', '/api/v1/access/users', payload);
  }

  public updateUser(userId: string, payload: Record<string, unknown>) {
    return this.request<UserSummary>('PATCH', `/api/v1/access/users/${encodeURIComponent(userId)}`, payload);
  }

  public updateUserQuota(userId: string, payload: Record<string, unknown>) {
    return this.request<UserQuota>('PATCH', `/api/v1/access/users/${encodeURIComponent(userId)}/quota`, payload);
  }

  public resetUserTraffic(userId: string) {
    return this.request<UserQuota>('POST', `/api/v1/access/users/${encodeURIComponent(userId)}/reset-traffic`);
  }

  public listRedeemCodes(page = 1, pageSize = 20) {
    return this.request<PageResult<RedeemCode>>('GET', `/api/v1/access/redeem-codes?page=${page}&page_size=${pageSize}`);
  }

  public createRedeemCodesBatch(payload: Record<string, unknown>) {
    return this.request<BatchRedeemResult>('POST', '/api/v1/access/redeem-codes/batch', payload);
  }

  public deleteRedeemCode(codeId: string) {
    return this.request<{ deleted: boolean }>('DELETE', `/api/v1/access/redeem-codes/${encodeURIComponent(codeId)}`);
  }

  // --- System Overview, Settings, Webhooks & Audit ---
  public getSystemOverview() {
    return this.request<ClusterOverview>('GET', '/api/v1/system/overview');
  }

  public getSystemSettings() {
    return this.request<SystemSettings>('GET', '/api/v1/system/settings');
  }

  public updateSystemSettings(payload: Partial<SystemSettings>) {
    return this.request<SystemSettings>('PUT', '/api/v1/system/settings', payload);
  }

  public getClientDownloads() {
    return this.request<ClientDownloadsConfig>('GET', '/api/v1/client-downloads');
  }

  public updateClientDownloads(payload: ClientDownloadsUpdatePayload) {
    return this.request<ClientDownloadsConfig>('PUT', '/api/v1/system/client-downloads', payload);
  }

  public getSiteBranding() {
    return this.request<SiteBrandingConfig>('GET', '/api/v1/branding');
  }

  public updateSiteBranding(payload: SiteBrandingUpdatePayload) {
    return this.request<SiteBrandingConfig>('PUT', '/api/v1/system/branding', payload);
  }

  public listWebhooks() {
    return this.request<WebhookEndpoint[]>('GET', '/api/v1/system/webhooks');
  }

  public createWebhook(payload: { name: string; url: string; secret?: string; events: string[]; enabled?: boolean }) {
    return this.request<WebhookEndpoint>('POST', '/api/v1/system/webhooks', payload);
  }

  public updateWebhook(id: string, payload: Partial<{ name: string; url: string; secret: string; events: string[]; enabled: boolean }>) {
    return this.request<WebhookEndpoint>('PATCH', `/api/v1/system/webhooks/${encodeURIComponent(id)}`, payload);
  }

  public deleteWebhook(id: string) {
    return this.request<{ deleted: boolean }>('DELETE', `/api/v1/system/webhooks/${encodeURIComponent(id)}`);
  }

  public testWebhook(id: string) {
    return this.request<{ delivered: boolean; remote_status_code: number }>('POST', `/api/v1/system/webhooks/${encodeURIComponent(id)}/test`);
  }

  public listAuditLogs(params?: { page?: number; page_size?: number; actor?: string; action?: string; resource_path?: string }) {
    const qs = new URLSearchParams();
    if (params?.page) qs.set('page', String(params.page));
    if (params?.page_size) qs.set('page_size', String(params.page_size));
    if (params?.actor) qs.set('actor', params.actor);
    if (params?.action) qs.set('action', params.action);
    if (params?.resource_path) qs.set('resource_path', params.resource_path);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<PageResult<AuditLog>>('GET', `/api/v1/system/audit-logs${suffix}`);
  }

  // --- Tauri Desktop Client Zero-Config Protocol ---
  public enrollClientWithToken(payload: { enroll_token: string; device_name: string; device_os: string; public_key: string }) {
    return this.request<ClientEnrollResult>('POST', '/api/v1/client/enroll', payload, undefined, true);
  }

  public registerClientByLogin(networkId: string, payload: { device_name: string; device_os: string; public_key: string }) {
    return this.request<ClientEnrollResult>('POST', `/api/v1/client/networks/${encodeURIComponent(networkId)}/register`, payload);
  }

  public syncClientTunnel(
    deviceToken: string,
    currentVersion: number,
    tunnelActive?: boolean,
    meshSync?: { topologyHash?: string; discoKey?: string; endpoints?: string[] },
  ) {
    const qs = new URLSearchParams({ current_version: String(currentVersion) });
    if (typeof tunnelActive === 'boolean') {
      qs.set('tunnel_active', tunnelActive ? 'true' : 'false');
    }
    if (meshSync?.topologyHash) {
      qs.set('topology_hash', meshSync.topologyHash);
    }
    if (meshSync?.discoKey) {
      qs.set('disco_key', meshSync.discoKey);
    }
    if (meshSync?.endpoints && meshSync.endpoints.length > 0) {
      qs.set('endpoints', meshSync.endpoints.join(','));
    }
    return this.request<ClientSyncResult>(
      'GET',
      `/api/v1/client/tunnel/sync?${qs.toString()}`,
      undefined,
      { 'X-Device-Token': deviceToken },
      true,
    );
  }

  public disconnectClientTunnel(deviceToken: string) {
    return this.request<{ disconnected: boolean }>(
      'POST',
      '/api/v1/client/tunnel/disconnect',
      {},
      { 'X-Device-Token': deviceToken },
      true,
    );
  }

  public buildEventsStreamUrl(): string {
    const token = this.opts.getAccessToken() || '';
    return `${this.baseUrl}/api/v1/events/stream?access_token=${encodeURIComponent(token)}`;
  }
}
