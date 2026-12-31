import type { Privilege } from './privileges';

export type ErrorCode =
  | 'INVALID_ARGUMENT'
  | 'AUTH_UNAUTHORIZED'
  | 'AUTH_INVALID_CREDENTIALS'
  | 'MFA_REQUIRED'
  | 'CLIENT_TOKEN_REVOKED'
  | 'AUTH_FORBIDDEN'
  | 'ACCOUNT_EXPIRED'
  | 'QUOTA_DEVICE_LIMIT_REACHED'
  | 'QUOTA_TRAFFIC_EXHAUSTED'
  | 'CAPABILITY_UNSUPPORTED'
  | 'RESOURCE_NOT_FOUND'
  | 'RESOURCE_CONFLICT'
  | 'IPAM_POOL_EXHAUSTED'
  | 'REDEEM_CODE_INVALID'
  | 'RATE_LIMITED'
  | 'DRIVER_SYNC_FAILED'
  | 'INTERNAL_ERROR';

export interface ApiErrorPayload {
  code: ErrorCode;
  message: string;
  details?: Record<string, unknown>;
}

export interface ApiEnvelope<T> {
  success: boolean;
  data?: T;
  error?: ApiErrorPayload;
  request_id: string;
}

export interface PaginationMeta {
  page: number;
  page_size: number;
  total: number;
  total_pages: number;
}

export interface PageResult<T> {
  items: T[];
  pagination: PaginationMeta;
}

// --- Drivers & Capabilities ---

export type DriverType = 'wireguard' | 'headscale';

export interface Capabilities {
  rate_limit: boolean;
  traffic_quota: boolean;
  device_quota: boolean;
  route_management: boolean;
  relay_management: boolean;
  firewall_policy: boolean;
  config_export: boolean;
  subscription_sync: boolean;
}

export type CapabilityKey = keyof Capabilities;

export interface DriverDescriptor {
  type: DriverType;
  display_name: string;
  enabled: boolean;
  roadmap?: boolean;
  runtime_backend?: string;
  qos_backend?: string;
  capabilities: Capabilities;
}

// --- Identity, RBAC & Quotas ---

export interface QuotaTemplate {
  max_devices: number;
  traffic_limit_bytes: number;
  default_up_kbps: number;
  default_down_kbps: number;
  valid_days?: number;
}

export interface UserQuota {
  user_id: string;
  max_devices: number;
  traffic_limit_bytes: number;
  traffic_used_bytes: number;
  default_up_kbps: number;
  default_down_kbps: number;
  quota_reset_at?: string | null;
  expires_at?: string | null;
  updated_at: string;
}

export interface UserGroup {
  id: string;
  name: string;
  comment: string;
  default_quota_template?: QuotaTemplate | null;
  member_count?: number;
  created_at: string;
  updated_at: string;
}

export interface UserSummary {
  id: string;
  username: string;
  is_superadmin: boolean;
  status: 'active' | 'disabled';
  mfa_enabled?: boolean;
  passkey_count?: number;
  device_count: number;
  quota?: UserQuota;
  groups: UserGroup[];
  last_login_at?: string | null;
  created_at: string;
}

export interface AuthTokensResult {
  access_token: string;
  refresh_token?: string;
  expires_in_sec: number;
  user: UserSummary;
}

export interface LoginAttemptResult {
  mfa_required: boolean;
  mfa_ticket?: string;
  access_token?: string;
  refresh_token?: string;
  expires_in_sec: number;
  user?: UserSummary;
}

export interface PasskeyCredentialItem {
  id: string;
  user_id: string;
  name: string;
  credential_id: string;
  algorithm: number;
  rp_id: string;
  sign_count: number;
  transports: string[];
  backup_eligible: boolean;
  backup_state: boolean;
  last_used_at?: string | null;
  created_at: string;
}

export interface AccountSecurityStatus {
  mfa_enabled: boolean;
  recovery_codes_remaining: number;
  passkeys: PasskeyCredentialItem[];
}

export interface TOTPSetupPayload {
  secret: string;
  otpauth_uri: string;
  issuer: string;
  account: string;
}

export interface PasskeyCeremonyBeginResult {
  ceremony_id: string;
  public_key: Record<string, unknown>;
}

export interface PrivilegeDescriptor {
  code: Privilege;
  domain: string;
  label: string;
  description: string;
}

export interface Role {
  id: string;
  comment: string;
  privileges: Privilege[];
  is_builtin: boolean;
  created_at: string;
  updated_at: string;
}

export type SubjectType = 'user' | 'group' | 'token';

export interface ACLGrant {
  id: string;
  path: string;
  subject_type: SubjectType;
  subject_id: string;
  role_id: string;
  propagate: boolean;
  created_at: string;
  updated_at: string;
}

export interface APIToken {
  id: string;
  user_id: string;
  name: string;
  token_prefix: string;
  priv_sep: boolean;
  expires_at?: string | null;
  last_used_at?: string | null;
  created_at: string;
}

export interface CreatedAPITokenResult {
  token: APIToken;
  full_secret: string;
}

// --- Distributed Edge Nodes ---

export interface NodeRuntimeCapabilities {
  agent_version: string;
  os: string;
  arch: string;
  kernel_release: string;
  supported_drivers: DriverType[];
  wg_runtime_backend: string;
  qos_backend: string;
  nftables_ready: boolean;
}

export interface NodeSystemMetrics {
  cpu_percent: number;
  mem_used_bytes: number;
  mem_total_bytes: number;
  uptime_sec: number;
  active_tunnels: number;
  active_peers: number;
  total_rx_bps: number;
  total_tx_bps: number;
  applied_revision: number;
}

export interface GatewayNode {
  id: string;
  name: string;
  region: string;
  public_host: string;
  traffic_multiplier: number;
  runtime_capabilities: NodeRuntimeCapabilities;
  system_metrics: NodeSystemMetrics;
  status: 'pending' | 'online' | 'offline' | 'draining';
  desired_revision: number;
  applied_revision: number;
  last_sync_error?: string;
  last_heartbeat_at?: string | null;
  connected: boolean;
  network_count: number;
  created_at: string;
  updated_at: string;
}

export interface NodeDeployCommands {
  server_base_url?: string;
  server_stream_url: string;
  node_token: string;
  agent_image?: string;
  udp_port_range?: string;
  docker_run: string;
  docker_compose: string;
}

export interface CreateNodeResult {
  node: GatewayNode;
  deploy: NodeDeployCommands;
}

// --- Virtual Networks, Peers, Routes & Firewall ---

export interface Network {
  id: string;
  node_id: string;
  name: string;
  driver_type: DriverType;
  interface_name: string;
  cidr_v4: string;
  cidr_v6?: string;
  gateway_ip_v4: string;
  listen_port: number;
  public_endpoint: string;
  dns_servers: string[];
  mtu: number;
  isolation_mode: 'mesh' | 'isolated';
  enable_nat_exit: boolean;
  server_public_key: string;
  driver_meta?: Record<string, unknown>;
  status: 'active' | 'stopped';
  capabilities: Capabilities;
  effective_privileges: Privilege[];
  peer_count: number;
  online_peer_count: number;
  node_connected: boolean;
  node?: GatewayNode;
  created_at: string;
  updated_at: string;
}

export type PeerStatus = 'active' | 'suspended_quota' | 'suspended_expired' | 'disabled';

export type PeerClientMode = 'tauri_managed' | 'standard_wg' | 'tailscale';

export interface Peer {
  id: string;
  network_id: string;
  user_id: string;
  name: string;
  client_mode: PeerClientMode;
  device_os: string;
  public_key: string;
  assigned_ip_v4: string;
  tc_class_minor: number;
  rate_up_kbps?: number | null;
  rate_down_kbps?: number | null;
  effective_rate_up_kbps: number;
  effective_rate_down_kbps: number;
  total_rx_bytes: number;
  total_tx_bytes: number;
  rx_bps: number;
  tx_bps: number;
  online: boolean;
  last_endpoint?: string;
  last_handshake_at?: string | null;
  peer_meta?: Record<string, unknown>;
  status: PeerStatus;
  config_version: number;
  created_at: string;
  updated_at: string;
}

export interface TunnelTemplate {
  address: string[];
  dns: string[];
  mtu: number;
  server_public_key: string;
  preshared_key?: string | null;
  endpoint: string;
  allowed_ips: string[];
  routed_subnets?: string[];
  persistent_keepalive: number;
}

export interface StandardPeerCreatedResult {
  peer: Peer;
  tunnel_template: TunnelTemplate;
}

export interface EnrollTokenCreatedResult {
  enroll_token: string;
  enroll_uri: string;
  server_url: string;
  network_id: string;
  network_name: string;
  expires_at: string;
}

export interface TailscalePreAuthKeyResult {
  auth_key: string;
  enroll_uri: string;
  login_server_url: string;
  cli_command: string;
  interactive_cmd: string;
  network_id: string;
  network_name: string;
  reusable: boolean;
  expires_at: string;
}

export interface TailscaleEligibleNetwork {
  id: string;
  name: string;
  cidr_v4: string;
  public_endpoint: string;
  isolation_mode: string;
}

export interface TailscaleAuthTicketView {
  ticket_id: string;
  hostname: string;
  device_os: string;
  os_version: string;
  public_key: string;
  client_ip: string;
  approved: boolean;
  approved_network_name?: string;
  approved_ip_v4?: string;
  expires_at: string;
  eligible_networks: TailscaleEligibleNetwork[];
}

export interface TailscaleAuthApproveResult {
  peer_id: string;
  network_id: string;
  network_name: string;
  assigned_ip_v4: string;
  device_name: string;
}

export interface TrafficHourlyPoint {
  peer_id: string;
  bucket_hour: string;
  network_id: string;
  user_id: string;
  rx_bytes: number;
  tx_bytes: number;
}

export interface Route {
  id: string;
  network_id: string;
  destination_cidr: string;
  via_peer_id?: string | null;
  description: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface FirewallRule {
  id: string;
  network_id: string;
  priority: number;
  action: 'allow' | 'drop';
  src_selector: string;
  dst_selector: string;
  protocol: 'all' | 'tcp' | 'udp' | 'icmp';
  port_range?: string;
  description?: string;
  enabled: boolean;
  created_at?: string;
  updated_at?: string;
}

// --- Redeem, Webhooks, Audit & Overview ---

export interface RedeemCode {
  id: string;
  batch_note: string;
  code_masked: string;
  add_days: number;
  set_max_devices: number;
  add_traffic_bytes: number;
  join_group_id?: string | null;
  max_uses: number;
  used_count: number;
  expires_at?: string | null;
  created_by: string;
  created_at: string;
}

export interface BatchRedeemResult {
  plain_codes: string[];
  records: RedeemCode[];
}

export interface WebhookEndpoint {
  id: string;
  name: string;
  url: string;
  events: string[];
  enabled: boolean;
  last_status_code?: number;
  last_error?: string;
  last_triggered_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface AuditLog {
  id: string;
  actor_user_id: string;
  actor_username: string;
  actor_ip: string;
  action: string;
  resource_path: string;
  target_id?: string;
  summary: string;
  metadata?: Record<string, unknown>;
  created_at: string;
}

export interface ClusterOverview {
  total_nodes: number;
  online_nodes: number;
  total_networks: number;
  active_networks: number;
  total_peers: number;
  online_peers: number;
  suspended_peers: number;
  total_users: number;
  cluster_rx_bps: number;
  cluster_tx_bps: number;
}

export interface SystemSettings {
  public_server_url: string;
  agent_server_url: string;
  agent_docker_image: string;
  agent_udp_port_range: string;
}

export type AccentPresetKey =
  | 'indigo'
  | 'blue'
  | 'cyan'
  | 'emerald'
  | 'violet'
  | 'rose'
  | 'amber'
  | 'slate';

export type AnnouncementTone = 'info' | 'warning' | 'success';

export interface SiteBrandingConfig {
  site_name: string;
  site_subtitle: string;
  logo_url: string;
  favicon_url: string;
  accent_color: string;
  default_theme_mode: 'dark' | 'light' | 'system';
  announcement_enabled: boolean;
  announcement_text: string;
  announcement_tone: AnnouncementTone;
  footer_text: string;
  icp_number: string;
  icp_url: string;
  police_number: string;
  police_url: string;
}

export type SiteBrandingUpdatePayload = Partial<SiteBrandingConfig>;

export type ClientDownloadPlatform = 'linux' | 'windows' | 'macos' | 'android';

export interface ClientDownloadItem {
  id: string;
  platform: ClientDownloadPlatform;
  variant: string;
  arch: string;
  label: string;
  format: string;
  version: string;
  url: string;
  sha256?: string;
}

export interface ClientDownloadsConfig {
  version: string;
  docker_client_image: string;
  items: ClientDownloadItem[];
}

export interface ClientDownloadItemUpdate {
  id: string;
  version?: string;
  url: string;
  sha256?: string;
}

export interface ClientDownloadsUpdatePayload {
  version?: string;
  docker_client_image?: string;
  items?: ClientDownloadItemUpdate[];
}

// --- Tauri Desktop Client Protocol ---

export interface ClientDERPRelaySpec {
  endpoint: string;
  cert_sha256?: string;
  server_public_key: string;
}

export interface ClientMeshPeerSpec {
  peer_id: string;
  name: string;
  public_key: string;
  disco_key?: string;
  assigned_ip_v4: string;
  allowed_ips: string[];
  endpoints?: string[];
  online: boolean;
}

export interface ClientCompiledFirewallRule {
  rule_id: string;
  priority: number;
  action: 'allow' | 'drop';
  src_cidrs: string[];
  dst_cidrs: string[];
  protocol: 'all' | 'tcp' | 'udp' | 'icmp';
  port_range?: string;
}

export interface ClientTunnelConfig {
  config_version: number;
  topology_hash?: string;
  driver_type?: DriverType;
  isolation_mode?: 'mesh' | 'isolated';
  network_id: string;
  network_name: string;
  routed_subnets?: string[];
  derp_relay?: ClientDERPRelaySpec;
  mesh_peers?: ClientMeshPeerSpec[];
  firewall_rules?: ClientCompiledFirewallRule[];
  interface: {
    addresses: string[];
    dns: string[];
    mtu: number;
  };
  gateway: {
    public_key: string;
    preshared_key?: string | null;
    endpoint: string;
    allowed_ips: string[];
    persistent_keepalive: number;
  };
}

export interface ClientQuotaSnapshot {
  status: PeerStatus;
  rate_up_kbps: number;
  rate_down_kbps: number;
  traffic_used_bytes: number;
  traffic_limit_bytes: number;
  expires_at?: string | null;
}

export interface LANPeerDirectoryEntry {
  peer_id: string;
  name: string;
  assigned_ip_v4: string;
  device_os: string;
  online: boolean;
}

export interface ClientEnrollResult {
  peer_id: string;
  device_token: string;
  sync_interval_sec: number;
  config: ClientTunnelConfig;
  quota_snapshot: ClientQuotaSnapshot;
}

export interface ClientSyncResult {
  up_to_date: boolean;
  config_version: number;
  topology_hash?: string;
  config?: ClientTunnelConfig;
  quota_snapshot: ClientQuotaSnapshot;
  lan_peers: LANPeerDirectoryEntry[];
}
