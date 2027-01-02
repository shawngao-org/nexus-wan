package protocol

import (
	"encoding/json"
	"time"
)

// DriverType identifies the underlying SDN/VPN data-plane implementation.
type DriverType string

const (
	DriverWireGuard DriverType = "wireguard"
	DriverHeadscale DriverType = "headscale"

	DefaultAgentUDPPortRange = "51820-51830"
)

// BuildVersion is the canonical monorepo version shared by Control Plane and Edge Agent (overridable via -ldflags -X).
var BuildVersion = "0.2.0"

// Capabilities declares which features a driver supports, driving both backend validation and frontend <CapabilityGuard>.
type Capabilities struct {
	RateLimit        bool `json:"rate_limit"`
	TrafficQuota     bool `json:"traffic_quota"`
	DeviceQuota      bool `json:"device_quota"`
	RouteManagement  bool `json:"route_management"`
	RelayManagement  bool `json:"relay_management"`
	FirewallPolicy   bool `json:"firewall_policy"`
	ConfigExport     bool `json:"config_export"`
	SubscriptionSync bool `json:"subscription_sync"`
}

type DriverDescriptor struct {
	Type           DriverType   `json:"type"`
	DisplayName    string       `json:"display_name"`
	Enabled        bool         `json:"enabled"`
	Roadmap        bool         `json:"roadmap,omitempty"`
	RuntimeBackend string       `json:"runtime_backend,omitempty"`
	QoSBackend     string       `json:"qos_backend,omitempty"`
	Capabilities   Capabilities `json:"capabilities"`
}

func WireGuardCapabilities() Capabilities {
	return Capabilities{
		RateLimit:        true,
		TrafficQuota:     true,
		DeviceQuota:      true,
		RouteManagement:  true,
		RelayManagement:  false,
		FirewallPolicy:   true,
		ConfigExport:     true,
		SubscriptionSync: true,
	}
}

func HeadscaleCapabilities() Capabilities {
	return Capabilities{
		RateLimit:        false,
		TrafficQuota:     true,
		DeviceQuota:      true,
		RouteManagement:  true,
		RelayManagement:  true,
		FirewallPolicy:   true,
		ConfigExport:     false,
		SubscriptionSync: false,
	}
}

func CapabilitiesForDriver(dt DriverType) (Capabilities, bool) {
	switch dt {
	case DriverWireGuard:
		return WireGuardCapabilities(), true
	case DriverHeadscale:
		return HeadscaleCapabilities(), true
	default:
		return Capabilities{}, false
	}
}

func DefaultDriverDescriptors() []DriverDescriptor {
	return []DriverDescriptor{
		{
			Type:           DriverWireGuard,
			DisplayName:    "WireGuard (网关星型转发 + 带宽限速)",
			Enabled:        true,
			RuntimeBackend: "kernel_or_userspace_auto",
			QoSBackend:     "tc_htb_ifb_or_police",
			Capabilities:   WireGuardCapabilities(),
		},
		{
			Type:           DriverHeadscale,
			DisplayName:    "Tailscale (P2P 异地直连 + 自建 DERP 中继)",
			Enabled:        true,
			Roadmap:        false,
			RuntimeBackend: "ts2021_noise_derp",
			QoSBackend:     "none",
			Capabilities:   HeadscaleCapabilities(),
		},
	}
}

// ============================================================================
// Server <-> Edge Agent Bidirectional Stream Wire Protocol
// ============================================================================

type StreamMessageType string

const (
	// Agent -> Server messages
	MsgAgentHandshake    StreamMessageType = "agent.handshake"
	MsgAgentHeartbeat    StreamMessageType = "agent.heartbeat"
	MsgAgentTrafficBatch StreamMessageType = "agent.traffic_batch"
	MsgAgentApplyAck     StreamMessageType = "agent.apply_ack"

	// Server -> Agent messages
	MsgServerWelcome     StreamMessageType = "server.welcome"
	MsgServerDesiredSync StreamMessageType = "server.desired_sync"
	MsgServerForceSync   StreamMessageType = "server.force_reconcile"
	MsgServerPing        StreamMessageType = "server.ping"
)

type StreamEnvelope struct {
	Type      StreamMessageType `json:"type"`
	RequestID string            `json:"request_id,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
	Payload   json.RawMessage   `json:"payload,omitempty"`
}

func NewStreamEnvelope(msgType StreamMessageType, requestID string, payload any) (StreamEnvelope, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return StreamEnvelope{}, err
		}
		raw = b
	}
	return StreamEnvelope{
		Type:      msgType,
		RequestID: requestID,
		Timestamp: time.Now().UTC(),
		Payload:   raw,
	}, nil
}

// NodeRuntimeCapabilities is reported by Edge Agent upon startup handshake after probing kernel & container tools.
type NodeRuntimeCapabilities struct {
	AgentVersion     string       `json:"agent_version"`
	OS               string       `json:"os"`
	Arch             string       `json:"arch"`
	KernelRelease    string       `json:"kernel_release"`
	SupportedDrivers []DriverType `json:"supported_drivers"`
	WGRuntimeBackend string       `json:"wg_runtime_backend"` // kernel_netlink | userspace_wireguard_go
	QoSBackend       string       `json:"qos_backend"`        // tc_htb_ifb | tc_ingress_police | disabled
	NftablesReady    bool         `json:"nftables_ready"`
}

// NodeSystemMetrics is sent periodically in MsgAgentHeartbeat.
type NodeSystemMetrics struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemUsedBytes  uint64  `json:"mem_used_bytes"`
	MemTotalBytes uint64  `json:"mem_total_bytes"`
	UptimeSec     uint64  `json:"uptime_sec"`
	ActiveTunnels int     `json:"active_tunnels"`
	ActivePeers   int     `json:"active_peers"`
	TotalRxBps    int64   `json:"total_rx_bps"`
	TotalTxBps    int64   `json:"total_tx_bps"`
	AppliedRev    int64   `json:"applied_revision"`
}

type AgentHandshakePayload struct {
	Capabilities NodeRuntimeCapabilities `json:"capabilities"`
	Metrics      NodeSystemMetrics       `json:"metrics"`
}

type ServerWelcomePayload struct {
	NodeID              string `json:"node_id"`
	NodeName            string `json:"node_name"`
	HeartbeatIntervalS  int    `json:"heartbeat_interval_sec"`
	TrafficReportEveryS int    `json:"traffic_report_interval_sec"`
}

type PeerTrafficDelta struct {
	PeerID          string     `json:"peer_id"`
	NetworkID       string     `json:"network_id"`
	PublicKey       string     `json:"public_key"`
	RxDeltaBytes    int64      `json:"rx_delta_bytes"`
	TxDeltaBytes    int64      `json:"tx_delta_bytes"`
	RxBps           int64      `json:"rx_bps"`
	TxBps           int64      `json:"tx_bps"`
	LastEndpoint    string     `json:"last_endpoint,omitempty"`
	LastHandshakeAt *time.Time `json:"last_handshake_at,omitempty"`
}

type AgentTrafficBatchPayload struct {
	BatchID   string             `json:"batch_id"`
	SampledAt time.Time          `json:"sampled_at"`
	Items     []PeerTrafficDelta `json:"items"`
}

type AgentApplyAckPayload struct {
	Revision  int64  `json:"revision"`
	Success   bool   `json:"success"`
	ErrorMsg  string `json:"error_msg,omitempty"`
	AppliedAt time.Time `json:"applied_at"`
}

// DesiredNodeState represents the declarative configuration pushed from Server AgentHub to an Edge Agent.
type DesiredNodeState struct {
	Revision  int64                `json:"revision"`
	NodeID    string               `json:"node_id"`
	UpdatedAt time.Time            `json:"updated_at"`
	Networks  []DesiredNetworkSpec `json:"networks"`
}

type DesiredNetworkSpec struct {
	NetworkID        string                    `json:"network_id"`
	Name             string                    `json:"name"`
	DriverType       DriverType                `json:"driver_type"`
	InterfaceName    string                    `json:"interface_name"`
	CIDRv4           string                    `json:"cidr_v4"`
	CIDRv6           string                    `json:"cidr_v6,omitempty"`
	GatewayIPv4      string                    `json:"gateway_ip_v4"`
	ListenPort       int                       `json:"listen_port"`
	MTU              int                       `json:"mtu"`
	IsolationMode    string                    `json:"isolation_mode"` // mesh | isolated
	EnableNATExit    bool                      `json:"enable_nat_exit"`
	ServerPublicKey  string                    `json:"server_public_key"`
	ServerPrivateKey string                    `json:"server_private_key"`
	DERPTLSCertPEM   string                    `json:"derp_tls_cert_pem,omitempty"`
	DERPTLSKeyPEM    string                    `json:"derp_tls_key_pem,omitempty"`
	Peers            []DesiredPeerSpec         `json:"peers"`
	Routes           []DesiredRouteSpec        `json:"routes"`
	FirewallRules    []DesiredFirewallRuleSpec `json:"firewall_rules"`
}

type DesiredPeerSpec struct {
	PeerID              string   `json:"peer_id"`
	PublicKey           string   `json:"public_key"`
	PresharedKey        string   `json:"preshared_key,omitempty"`
	AssignedIPv4        string   `json:"assigned_ip_v4"`
	AllowedIPs          []string `json:"allowed_ips"`
	TCClassMinor        int      `json:"tc_class_minor"`
	EffectiveRateUpKbps int      `json:"effective_rate_up_kbps"`
	EffectiveRateDnKbps int      `json:"effective_rate_down_kbps"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
}

type DesiredRouteSpec struct {
	RouteID         string `json:"route_id"`
	DestinationCIDR string `json:"destination_cidr"`
	ViaPeerID       string `json:"via_peer_id,omitempty"`
	ViaPeerIPv4     string `json:"via_peer_ip_v4,omitempty"`
}

type DesiredFirewallRuleSpec struct {
	RuleID    string   `json:"rule_id"`
	Priority  int      `json:"priority"`
	Action    string   `json:"action"`   // allow | drop
	SrcCIDRs  []string `json:"src_cidrs"` // pre-resolved CIDRs/IPs from user/group/peer selectors by Server!
	DstCIDRs  []string `json:"dst_cidrs"`
	Protocol  string   `json:"protocol"` // all | tcp | udp | icmp
	PortRange string   `json:"port_range,omitempty"`
}
