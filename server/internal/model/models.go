package model

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"gorm.io/gorm"
)

// JSONB is a reusable generic PostgreSQL JSONB column wrapper eliminating boilerplate Scanner/Valuer implementations.
type JSONB[T any] struct {
	Data T
}

func NewJSONB[T any](v T) JSONB[T] {
	return JSONB[T]{Data: v}
}

func (j JSONB[T]) GormDataType() string {
	return "jsonb"
}

func (j JSONB[T]) Value() (driver.Value, error) {
	b, err := json.Marshal(j.Data)
	if err != nil {
		return nil, err
	}
	return string(b), nil
}

func (j *JSONB[T]) Scan(src any) error {
	if src == nil {
		var zero T
		j.Data = zero
		return nil
	}
	var bytes []byte
	switch v := src.(type) {
	case []byte:
		bytes = v
	case string:
		bytes = []byte(v)
	default:
		return fmt.Errorf("unsupported jsonb scan source type %T", src)
	}
	if len(bytes) == 0 {
		var zero T
		j.Data = zero
		return nil
	}
	return json.Unmarshal(bytes, &j.Data)
}

func (j JSONB[T]) MarshalJSON() ([]byte, error) {
	return json.Marshal(j.Data)
}

func (j *JSONB[T]) UnmarshalJSON(b []byte) error {
	return json.Unmarshal(b, &j.Data)
}

// BaseUUIDModel centralizes UUIDv4 primary key generation and standard timestamps.
type BaseUUIDModel struct {
	ID        string    `gorm:"type:uuid;primaryKey" json:"id"`
	CreatedAt time.Time `gorm:"not null" json:"created_at"`
	UpdatedAt time.Time `gorm:"not null" json:"updated_at"`
}

func (m *BaseUUIDModel) BeforeCreate(_ *gorm.DB) error {
	if m.ID == "" {
		m.ID = uuid.NewString()
	}
	return nil
}

// ============================================================================
// Identity, Proxmox VE RBAC & Quotas
// ============================================================================

const (
	UserStatusActive   = "active"
	UserStatusDisabled = "disabled"
)

type User struct {
	BaseUUIDModel
	Username            string          `gorm:"size:64;not null;uniqueIndex" json:"username"`
	PasswordHash        string          `gorm:"size:255;not null" json:"-"`
	IsSuperadmin        bool            `gorm:"not null;default:false" json:"is_superadmin"`
	Status              string          `gorm:"size:24;not null;default:'active';index" json:"status"`
	LastLoginAt         *time.Time      `json:"last_login_at,omitempty"`
	MFAEnabled          bool            `gorm:"column:mfa_enabled;not null;default:false" json:"mfa_enabled"`
	MFATOTPSecretEnc    string          `gorm:"column:mfa_totp_secret_enc;type:text" json:"-"`
	MFAPendingSecretEnc string          `gorm:"column:mfa_pending_secret_enc;type:text" json:"-"`
	MFARecoveryHashes   JSONB[[]string] `gorm:"column:mfa_recovery_hashes;type:jsonb" json:"-"`
	MFALastStepUsed     int64           `gorm:"column:mfa_last_step_used;not null;default:0" json:"-"`

	Quota  *UserQuota  `gorm:"foreignKey:UserID;constraint:OnDelete:CASCADE" json:"quota,omitempty"`
	Groups []UserGroup `gorm:"many2many:user_group_members;" json:"groups,omitempty"`
}

type PasskeyCredential struct {
	BaseUUIDModel
	UserID         string          `gorm:"type:uuid;not null;index" json:"user_id"`
	Name           string          `gorm:"size:128;not null" json:"name"`
	CredentialID   string          `gorm:"column:credential_id;size:512;not null;uniqueIndex" json:"credential_id"`
	PublicKeyCOSE  string          `gorm:"column:public_key_cose;type:text;not null" json:"-"`
	Algorithm      int             `gorm:"not null" json:"algorithm"`
	RPID           string          `gorm:"column:rp_id;size:255;not null;index" json:"rp_id"`
	SignCount      uint32          `gorm:"not null;default:0" json:"sign_count"`
	Transports     JSONB[[]string] `gorm:"type:jsonb" json:"transports"`
	BackupEligible bool            `gorm:"not null;default:false" json:"backup_eligible"`
	BackupState    bool            `gorm:"not null;default:false" json:"backup_state"`
	LastUsedAt     *time.Time      `json:"last_used_at,omitempty"`
}

type QuotaTemplate struct {
	MaxDevices        int   `json:"max_devices"`
	TrafficLimitBytes int64 `json:"traffic_limit_bytes"`
	DefaultUpKbps     int   `json:"default_up_kbps"`
	DefaultDownKbps   int   `json:"default_down_kbps"`
	ValidDays         int   `json:"valid_days,omitempty"`
}

type UserQuota struct {
	UserID            string     `gorm:"type:uuid;primaryKey" json:"user_id"`
	MaxDevices        int        `gorm:"not null;default:3" json:"max_devices"`
	TrafficLimitBytes int64      `gorm:"not null;default:0" json:"traffic_limit_bytes"` // 0 = unlimited
	TrafficUsedBytes  int64      `gorm:"not null;default:0" json:"traffic_used_bytes"`
	DefaultUpKbps     int        `gorm:"not null;default:0" json:"default_up_kbps"`   // 0 = unlimited
	DefaultDownKbps   int        `gorm:"not null;default:0" json:"default_down_kbps"` // 0 = unlimited
	QuotaResetAt      *time.Time `gorm:"index" json:"quota_reset_at,omitempty"`
	ExpiresAt         *time.Time `gorm:"index" json:"expires_at,omitempty"`
	UpdatedAt         time.Time  `gorm:"not null" json:"updated_at"`
}

type RefreshSession struct {
	BaseUUIDModel
	UserID    string     `gorm:"type:uuid;not null;index" json:"user_id"`
	TokenHash string     `gorm:"size:64;not null;uniqueIndex" json:"-"`
	UserAgent string     `gorm:"size:255" json:"user_agent"`
	ClientIP  string     `gorm:"size:64" json:"client_ip"`
	ExpiresAt time.Time  `gorm:"not null;index" json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

type UserGroup struct {
	BaseUUIDModel
	Name                 string                `gorm:"size:64;not null;uniqueIndex" json:"name"`
	Comment              string                `gorm:"size:255" json:"comment"`
	DefaultQuotaTemplate JSONB[*QuotaTemplate] `gorm:"type:jsonb" json:"default_quota_template"`
}

type UserGroupMember struct {
	GroupID   string    `gorm:"type:uuid;primaryKey" json:"group_id"`
	UserID    string    `gorm:"type:uuid;primaryKey;index" json:"user_id"`
	CreatedAt time.Time `gorm:"not null" json:"created_at"`
}

type Role struct {
	ID         string                 `gorm:"size:64;primaryKey" json:"id"`
	Comment    string                 `gorm:"size:255" json:"comment"`
	Privileges JSONB[[]rbac.Privilege] `gorm:"type:jsonb;not null" json:"privileges"`
	IsBuiltin  bool                   `gorm:"not null;default:false" json:"is_builtin"`
	CreatedAt  time.Time              `gorm:"not null" json:"created_at"`
	UpdatedAt  time.Time              `gorm:"not null" json:"updated_at"`
}

type ACLGrant struct {
	BaseUUIDModel
	Path        string           `gorm:"size:255;not null;uniqueIndex:idx_acl_path_subject" json:"path"`
	SubjectType rbac.SubjectType `gorm:"size:16;not null;uniqueIndex:idx_acl_path_subject" json:"subject_type"`
	SubjectID   string           `gorm:"size:64;not null;uniqueIndex:idx_acl_path_subject;index" json:"subject_id"`
	RoleID      string           `gorm:"size:64;not null;index" json:"role_id"`
	Propagate   bool             `gorm:"not null;default:true" json:"propagate"`
}

type APIToken struct {
	BaseUUIDModel
	UserID      string     `gorm:"type:uuid;not null;uniqueIndex:idx_user_token_name" json:"user_id"`
	Name        string     `gorm:"size:64;not null;uniqueIndex:idx_user_token_name" json:"name"`
	TokenPrefix string     `gorm:"size:24;not null" json:"token_prefix"`
	TokenHash   string     `gorm:"size:64;not null;uniqueIndex" json:"-"`
	PrivSep     bool       `gorm:"not null;default:true" json:"priv_sep"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
}

// ============================================================================
// Edge Gateway Nodes & Virtual Networks
// ============================================================================

const (
	NodeStatusPending  = "pending"
	NodeStatusOnline   = "online"
	NodeStatusOffline  = "offline"
	NodeStatusDraining = "draining"
)

type GatewayNode struct {
	BaseUUIDModel
	Name                string                                  `gorm:"size:64;not null;uniqueIndex" json:"name"`
	Region              string                                  `gorm:"size:64;not null;default:'default'" json:"region"`
	PublicHost          string                                  `gorm:"size:255;not null" json:"public_host"`
	AgentTokenHash      string                                  `gorm:"size:64;not null;uniqueIndex" json:"-"`
	AgentAuthKeyEnc     string                                  `gorm:"type:text;not null;default:''" json:"-"`
	TrafficMultiplier   float64                                 `gorm:"not null;default:1.0" json:"traffic_multiplier"`
	RuntimeCapabilities JSONB[protocol.NodeRuntimeCapabilities] `gorm:"type:jsonb" json:"runtime_capabilities"`
	SystemMetrics       JSONB[protocol.NodeSystemMetrics]       `gorm:"type:jsonb" json:"system_metrics"`
	Status              string                                 `gorm:"size:24;not null;default:'pending';index" json:"status"`
	DesiredRevision     int64                                  `gorm:"not null;default:1" json:"desired_revision"`
	AppliedRevision     int64                                  `gorm:"not null;default:0" json:"applied_revision"`
	LastSyncError       string                                 `gorm:"type:text" json:"last_sync_error,omitempty"`
	LastHeartbeatAt     *time.Time                             `json:"last_heartbeat_at,omitempty"`
}

const (
	NetworkStatusActive  = "active"
	NetworkStatusStopped = "stopped"

	IsolationMesh     = "mesh"
	IsolationIsolated = "isolated"
)

type Network struct {
	BaseUUIDModel
	NodeID               string              `gorm:"type:uuid;not null;uniqueIndex:idx_node_iface;uniqueIndex:idx_node_port;index" json:"node_id"`
	Name                 string              `gorm:"size:128;not null" json:"name"`
	DriverType           protocol.DriverType `gorm:"size:32;not null;default:'wireguard'" json:"driver_type"`
	InterfaceName        string              `gorm:"size:32;not null;uniqueIndex:idx_node_iface" json:"interface_name"`
	CIDRv4               string              `gorm:"size:32;not null" json:"cidr_v4"`
	CIDRv6               string              `gorm:"size:64" json:"cidr_v6,omitempty"`
	ListenPort           int                 `gorm:"not null;uniqueIndex:idx_node_port" json:"listen_port"`
	PublicEndpoint       string              `gorm:"size:255;not null" json:"public_endpoint"`
	DNSServers           JSONB[[]string]     `gorm:"type:jsonb;not null" json:"dns_servers"`
	MTU                  int                 `gorm:"not null;default:1420" json:"mtu"`
	IsolationMode        string              `gorm:"size:24;not null;default:'mesh'" json:"isolation_mode"`
	EnableNATExit        bool                `gorm:"not null;default:false" json:"enable_nat_exit"`
	ServerPublicKey      string              `gorm:"size:64;not null" json:"server_public_key"`
	ServerPrivateKeyEnc  string              `gorm:"type:text;not null" json:"-"`
	DriverMeta           JSONB[map[string]any] `gorm:"type:jsonb" json:"driver_meta"`
	Status               string              `gorm:"size:24;not null;default:'active';index" json:"status"`

	Node *GatewayNode `gorm:"foreignKey:NodeID" json:"node,omitempty"`
}

// ============================================================================
// Peers (Devices), Enrollment, Traffic, Routes & Data-Plane Firewall
// ============================================================================

const (
	ClientModeTauriManaged = "tauri_managed"
	ClientModeStandardWG   = "standard_wg"
	ClientModeTailscale    = "tailscale"

	PeerStatusActive           = "active"
	PeerStatusSuspendedQuota   = "suspended_quota"
	PeerStatusSuspendedExpired = "suspended_expired"
	PeerStatusDisabled         = "disabled"
)

type Peer struct {
	BaseUUIDModel
	NetworkID       string     `gorm:"type:uuid;not null;uniqueIndex:idx_net_pubkey;uniqueIndex:idx_net_ipv4;uniqueIndex:idx_net_tcminor;index" json:"network_id"`
	UserID          string     `gorm:"type:uuid;not null;index" json:"user_id"`
	Name            string     `gorm:"size:128;not null" json:"name"`
	ClientMode      string     `gorm:"size:24;not null;default:'standard_wg'" json:"client_mode"`
	DeviceOS        string     `gorm:"size:32;not null;default:'unknown'" json:"device_os"`
	PublicKey       string                `gorm:"size:64;not null;uniqueIndex:idx_net_pubkey;index" json:"public_key"`
	PresharedKeyEnc string                `gorm:"type:text" json:"-"`
	AssignedIPv4    string                `gorm:"column:assigned_ipv4;size:32;not null;uniqueIndex:idx_net_ipv4" json:"assigned_ip_v4"`
	TCClassMinor    int                   `gorm:"not null;uniqueIndex:idx_net_tcminor" json:"tc_class_minor"`
	RateUpKbps      *int                  `json:"rate_up_kbps,omitempty"`   // nil = inherit UserQuota.DefaultUpKbps
	RateDownKbps    *int                  `json:"rate_down_kbps,omitempty"` // nil = inherit UserQuota.DefaultDownKbps
	DeviceTokenHash *string               `gorm:"size:64;uniqueIndex" json:"-"`
	TotalRxBytes    int64                 `gorm:"not null;default:0" json:"total_rx_bytes"`
	TotalTxBytes    int64                 `gorm:"not null;default:0" json:"total_tx_bytes"`
	LastEndpoint    string                `gorm:"size:128" json:"last_endpoint,omitempty"`
	LastHandshakeAt *time.Time            `json:"last_handshake_at,omitempty"`
	DisconnectedAt  *time.Time            `gorm:"column:disconnected_at" json:"disconnected_at,omitempty"`
	PeerMeta        JSONB[map[string]any] `gorm:"column:peer_meta;type:jsonb" json:"peer_meta,omitempty"`
	Status          string                `gorm:"size:32;not null;default:'active';index" json:"status"`
	ConfigVersion   int                   `gorm:"not null;default:1" json:"config_version"`
}

const PeerHandshakeOnlineWindow = 3 * time.Minute

// EffectivePeerRates computes the effective upstream and downstream bandwidth limits (in Kbps) for a peer,
// inheriting from UserQuota defaults whenever per-peer overrides are nil.
func EffectivePeerRates(peer *Peer, quota *UserQuota) (upKbps, downKbps int) {
	if quota != nil {
		upKbps = quota.DefaultUpKbps
		downKbps = quota.DefaultDownKbps
	}
	if peer != nil {
		if peer.RateUpKbps != nil {
			upKbps = *peer.RateUpKbps
		}
		if peer.RateDownKbps != nil {
			downKbps = *peer.RateDownKbps
		}
	}
	return upKbps, downKbps
}

// IsPeerOnline determines whether a peer currently has an active WireGuard tunnel session,
// accounting for both cryptographic handshake freshness and explicit client disconnect signals.
func IsPeerOnline(p *Peer) bool {
	if p == nil || p.Status != PeerStatusActive {
		return false
	}
	if p.LastHandshakeAt == nil || p.LastHandshakeAt.IsZero() {
		return false
	}
	if p.DisconnectedAt != nil && !p.LastHandshakeAt.After(p.DisconnectedAt.Add(time.Second)) {
		return false
	}
	return time.Since(*p.LastHandshakeAt) <= PeerHandshakeOnlineWindow
}

type EnrollToken struct {
	BaseUUIDModel
	NetworkID     string     `gorm:"type:uuid;not null;index" json:"network_id"`
	UserID        string     `gorm:"type:uuid;not null;index" json:"user_id"`
	TokenHash     string     `gorm:"size:64;not null;uniqueIndex" json:"-"`
	SuggestedName string     `gorm:"size:128" json:"suggested_name,omitempty"`
	Reusable      bool       `gorm:"not null;default:false" json:"reusable"`
	UsedCount     int        `gorm:"not null;default:0" json:"used_count"`
	ExpiresAt     time.Time  `gorm:"not null;index" json:"expires_at"`
	UsedPeerID    *string    `gorm:"type:uuid" json:"used_peer_id,omitempty"`
	UsedAt        *time.Time `json:"used_at,omitempty"`
}

type TrafficHourly struct {
	PeerID     string    `gorm:"type:uuid;primaryKey" json:"peer_id"`
	BucketHour time.Time `gorm:"primaryKey;index" json:"bucket_hour"`
	NetworkID  string    `gorm:"type:uuid;not null;index" json:"network_id"`
	UserID     string    `gorm:"type:uuid;not null;index" json:"user_id"`
	RxBytes    int64     `gorm:"not null;default:0" json:"rx_bytes"`
	TxBytes    int64     `gorm:"not null;default:0" json:"tx_bytes"`
}

func (TrafficHourly) TableName() string {
	return "traffic_hourly"
}

type Route struct {
	BaseUUIDModel
	NetworkID       string  `gorm:"type:uuid;not null;uniqueIndex:idx_net_route_cidr;index" json:"network_id"`
	DestinationCIDR string  `gorm:"size:64;not null;uniqueIndex:idx_net_route_cidr" json:"destination_cidr"`
	ViaPeerID       *string `gorm:"type:uuid" json:"via_peer_id,omitempty"`
	Description     string  `gorm:"size:255" json:"description"`
	Enabled         bool    `gorm:"not null;default:true" json:"enabled"`
}

type FirewallRule struct {
	BaseUUIDModel
	NetworkID   string `gorm:"type:uuid;not null;index" json:"network_id"`
	Priority    int    `gorm:"not null;default:100;index" json:"priority"`
	Action      string `gorm:"size:16;not null" json:"action"` // allow | drop
	SrcSelector string `gorm:"size:128;not null" json:"src_selector"`
	DstSelector string `gorm:"size:128;not null" json:"dst_selector"`
	Protocol    string `gorm:"size:16;not null;default:'all'" json:"protocol"`
	PortRange   string `gorm:"size:64" json:"port_range,omitempty"`
	Description string `gorm:"size:255" json:"description,omitempty"`
	Enabled     bool   `gorm:"not null;default:true" json:"enabled"`
}

// ============================================================================
// Redeem Codes, Webhooks & Audit Logs
// ============================================================================

type RedeemCode struct {
	BaseUUIDModel
	BatchNote       string     `gorm:"size:128" json:"batch_note"`
	CodeMasked      string     `gorm:"size:32;not null" json:"code_masked"`
	CodeHash        string     `gorm:"size:64;not null;uniqueIndex" json:"-"`
	AddDays         int        `gorm:"not null;default:0" json:"add_days"`
	SetMaxDevices   int        `gorm:"not null;default:0" json:"set_max_devices"` // >0 updates max_devices if higher
	AddTrafficBytes int64      `gorm:"not null;default:0" json:"add_traffic_bytes"`
	JoinGroupID     *string    `gorm:"type:uuid" json:"join_group_id,omitempty"`
	MaxUses         int        `gorm:"not null;default:1" json:"max_uses"`
	UsedCount       int        `gorm:"not null;default:0" json:"used_count"`
	ExpiresAt       *time.Time `gorm:"index" json:"expires_at,omitempty"`
	CreatedBy       string     `gorm:"type:uuid;not null" json:"created_by"`
}

type RedeemRecord struct {
	BaseUUIDModel
	RedeemCodeID string    `gorm:"type:uuid;not null;uniqueIndex:idx_redeem_code_user;index" json:"redeem_code_id"`
	UserID       string    `gorm:"type:uuid;not null;uniqueIndex:idx_redeem_code_user;index" json:"user_id"`
	RedeemedAt   time.Time `gorm:"not null" json:"redeemed_at"`
}

type WebhookEndpoint struct {
	BaseUUIDModel
	Name            string          `gorm:"size:128;not null" json:"name"`
	URL             string          `gorm:"size:512;not null" json:"url"`
	SecretEnc       string          `gorm:"type:text;not null" json:"-"`
	Events          JSONB[[]string] `gorm:"type:jsonb;not null" json:"events"`
	Enabled         bool            `gorm:"not null;default:true" json:"enabled"`
	LastStatusCode  int             `json:"last_status_code,omitempty"`
	LastError       string          `gorm:"size:512" json:"last_error,omitempty"`
	LastTriggeredAt *time.Time      `json:"last_triggered_at,omitempty"`
}

type AuditLog struct {
	BaseUUIDModel
	ActorUserID   string                `gorm:"size:64;index" json:"actor_user_id"`
	ActorUsername string                `gorm:"size:64;index" json:"actor_username"`
	ActorIP       string                `gorm:"size:64" json:"actor_ip"`
	Action        string                `gorm:"size:64;not null;index" json:"action"`
	ResourcePath  string                `gorm:"size:255;not null;index" json:"resource_path"`
	TargetID      string                `gorm:"size:64;index" json:"target_id,omitempty"`
	Summary       string                `gorm:"size:512;not null" json:"summary"`
	Metadata      JSONB[map[string]any] `gorm:"type:jsonb" json:"metadata,omitempty"`
}

type SystemSetting struct {
	Key       string    `gorm:"size:64;primaryKey" json:"key"`
	Value     string    `gorm:"type:text;not null" json:"value"`
	UpdatedAt time.Time `gorm:"not null" json:"updated_at"`
}

func AllModels() []any {
	return []any{
		&User{},
		&PasskeyCredential{},
		&UserQuota{},
		&RefreshSession{},
		&UserGroup{},
		&UserGroupMember{},
		&Role{},
		&ACLGrant{},
		&APIToken{},
		&GatewayNode{},
		&Network{},
		&Peer{},
		&EnrollToken{},
		&TrafficHourly{},
		&Route{},
		&FirewallRule{},
		&RedeemCode{},
		&RedeemRecord{},
		&WebhookEndpoint{},
		&AuditLog{},
		&SystemSetting{},
	}
}
