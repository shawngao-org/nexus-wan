package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/ipam"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/agenthub"
	"github.com/nexuswan/nexuswan/server/internal/config"
	"github.com/nexuswan/nexuswan/server/internal/engine"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"github.com/nexuswan/nexuswan/server/internal/repo"
	"github.com/nexuswan/nexuswan/server/internal/ssehub"
)

var ifaceNameRegex = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{1,14}$`)

type NetworkView struct {
	model.Network
	GatewayIPv4         string                `json:"gateway_ip_v4"`
	Capabilities        protocol.Capabilities `json:"capabilities"`
	EffectivePrivileges []rbac.Privilege      `json:"effective_privileges"`
	PeerCount           int                   `json:"peer_count"`
	OnlinePeerCount     int                   `json:"online_peer_count"`
	NodeConnected       bool                  `json:"node_connected"`
}

type PeerView struct {
	model.Peer
	EffectiveRateUpKbps   int   `json:"effective_rate_up_kbps"`
	EffectiveRateDownKbps int   `json:"effective_rate_down_kbps"`
	RxBps                 int64 `json:"rx_bps"`
	TxBps                 int64 `json:"tx_bps"`
	Online                bool  `json:"online"`
}

type TunnelTemplate struct {
	Address             []string `json:"address"`
	DNS                 []string `json:"dns"`
	MTU                 int      `json:"mtu"`
	ServerPublicKey     string   `json:"server_public_key"`
	PresharedKey        *string  `json:"preshared_key"`
	Endpoint            string   `json:"endpoint"`
	AllowedIPs          []string `json:"allowed_ips"`
	RoutedSubnets       []string `json:"routed_subnets,omitempty"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
}

type StandardPeerCreatedResult struct {
	Peer           PeerView       `json:"peer"`
	TunnelTemplate TunnelTemplate `json:"tunnel_template"`
}

type EnrollTokenCreatedResult struct {
	EnrollToken string    `json:"enroll_token"`
	EnrollURI   string    `json:"enroll_uri"`
	ServerURL   string    `json:"server_url"`
	NetworkID   string    `json:"network_id"`
	NetworkName string    `json:"network_name"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type TailscalePreAuthKeyResult struct {
	AuthKey        string    `json:"auth_key"`
	EnrollURI      string    `json:"enroll_uri"`
	LoginServerURL string    `json:"login_server_url"`
	CLICommand     string    `json:"cli_command"`
	InteractiveCmd string    `json:"interactive_cmd"`
	NetworkID      string    `json:"network_id"`
	NetworkName    string    `json:"network_name"`
	Reusable       bool      `json:"reusable"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// --- Client Zero-Config Protocol DTOs ---

type ClientDERPRelaySpec struct {
	Endpoint        string `json:"endpoint"`
	CertSHA256      string `json:"cert_sha256,omitempty"`
	ServerPublicKey string `json:"server_public_key"`
}

type ClientMeshPeerSpec struct {
	PeerID       string   `json:"peer_id"`
	Name         string   `json:"name"`
	PublicKey    string   `json:"public_key"`
	DiscoKey     string   `json:"disco_key,omitempty"`
	AssignedIPv4 string   `json:"assigned_ip_v4"`
	AllowedIPs   []string `json:"allowed_ips"`
	Endpoints    []string `json:"endpoints,omitempty"`
	Online       bool     `json:"online"`
}

type ClientTunnelConfig struct {
	ConfigVersion int                                `json:"config_version"`
	TopologyHash  string                             `json:"topology_hash,omitempty"`
	DriverType    string                             `json:"driver_type"`
	IsolationMode string                             `json:"isolation_mode,omitempty"`
	NetworkID     string                             `json:"network_id"`
	NetworkName   string                             `json:"network_name"`
	RoutedSubnets []string                           `json:"routed_subnets"`
	DERPRelay     *ClientDERPRelaySpec               `json:"derp_relay,omitempty"`
	MeshPeers     []ClientMeshPeerSpec               `json:"mesh_peers,omitempty"`
	FirewallRules []protocol.DesiredFirewallRuleSpec `json:"firewall_rules,omitempty"`
	Interface     struct {
		Addresses []string `json:"addresses"`
		DNS       []string `json:"dns"`
		MTU       int      `json:"mtu"`
	} `json:"interface"`
	Gateway struct {
		PublicKey           string   `json:"public_key"`
		PresharedKey        *string  `json:"preshared_key"`
		Endpoint            string   `json:"endpoint"`
		AllowedIPs          []string `json:"allowed_ips"`
		PersistentKeepalive int      `json:"persistent_keepalive"`
	} `json:"gateway"`
}

type ClientQuotaSnapshot struct {
	Status            string     `json:"status"`
	RateUpKbps        int        `json:"rate_up_kbps"`
	RateDownKbps      int        `json:"rate_down_kbps"`
	TrafficUsedBytes  int64      `json:"traffic_used_bytes"`
	TrafficLimitBytes int64      `json:"traffic_limit_bytes"`
	ExpiresAt         *time.Time `json:"expires_at"`
}

type LANPeerDirectoryEntry struct {
	PeerID       string `json:"peer_id"`
	Name         string `json:"name"`
	AssignedIPv4 string `json:"assigned_ip_v4"`
	DeviceOS     string `json:"device_os"`
	Online       bool   `json:"online"`
}

type ClientEnrollResult struct {
	PeerID          string              `json:"peer_id"`
	DeviceToken     string              `json:"device_token"`
	SyncIntervalSec int                 `json:"sync_interval_sec"`
	Config          ClientTunnelConfig  `json:"config"`
	QuotaSnapshot   ClientQuotaSnapshot `json:"quota_snapshot"`
}

type ClientSyncResult struct {
	UpToDate      bool                    `json:"up_to_date"`
	ConfigVersion int                     `json:"config_version"`
	TopologyHash  string                  `json:"topology_hash,omitempty"`
	Config        *ClientTunnelConfig     `json:"config,omitempty"`
	QuotaSnapshot ClientQuotaSnapshot     `json:"quota_snapshot"`
	LANPeers      []LANPeerDirectoryEntry `json:"lan_peers"`
}

type NetworkService struct {
	cfg         *config.Config
	store       *repo.Store
	nodeRepo    *repo.NodeRepo
	networkRepo *repo.NetworkRepo
	peerRepo    *repo.PeerRepo
	userRepo    *repo.UserRepo
	rbacRepo    *repo.RBACRepo
	rbacEngine  *rbac.Engine
	authSvc     *AuthService
	systemSvc   *SystemService
	vault       *crypto.Vault
	agentHub    *agenthub.Hub
	sse         *ssehub.Hub
	webhooks    *engine.WebhookDispatcher
	audit       *AuditRecorder
	tsCoord     *TailscaleCoordinator
}

func NewNetworkService(
	cfg *config.Config,
	store *repo.Store,
	nodeRepo *repo.NodeRepo,
	networkRepo *repo.NetworkRepo,
	peerRepo *repo.PeerRepo,
	userRepo *repo.UserRepo,
	rbacRepo *repo.RBACRepo,
	rbacEngine *rbac.Engine,
	authSvc *AuthService,
	systemSvc *SystemService,
	vault *crypto.Vault,
	agentHub *agenthub.Hub,
	sse *ssehub.Hub,
	webhooks *engine.WebhookDispatcher,
	audit *AuditRecorder,
) *NetworkService {
	return &NetworkService{
		cfg:         cfg,
		store:       store,
		nodeRepo:    nodeRepo,
		networkRepo: networkRepo,
		peerRepo:    peerRepo,
		userRepo:    userRepo,
		rbacRepo:    rbacRepo,
		rbacEngine:  rbacEngine,
		authSvc:     authSvc,
		systemSvc:   systemSvc,
		vault:       vault,
		agentHub:    agentHub,
		sse:         sse,
		webhooks:    webhooks,
		audit:       audit,
	}
}

func (s *NetworkService) ListDrivers() []protocol.DriverDescriptor {
	return protocol.DefaultDriverDescriptors()
}

// --- Network Lifecycle ---

type CreateNetworkInput struct {
	Name           string              `json:"name" binding:"required"`
	NodeID         string              `json:"node_id" binding:"required"`
	DriverType     protocol.DriverType `json:"driver_type"`
	InterfaceName  string              `json:"interface_name" binding:"required"`
	CIDRv4         string              `json:"cidr_v4" binding:"required"`
	CIDRv6         string              `json:"cidr_v6"`
	ListenPort     int                 `json:"listen_port" binding:"required"`
	PublicEndpoint string              `json:"public_endpoint"`
	DNSServers     []string            `json:"dns_servers"`
	MTU            int                 `json:"mtu"`
	IsolationMode  string              `json:"isolation_mode"`
	EnableNATExit  bool                `json:"enable_nat_exit"`
	DriverMeta     map[string]any      `json:"driver_meta"`
}

type UpdateNetworkInput struct {
	Name           *string        `json:"name"`
	PublicEndpoint *string        `json:"public_endpoint"`
	DNSServers     *[]string      `json:"dns_servers"`
	MTU            *int           `json:"mtu"`
	IsolationMode  *string        `json:"isolation_mode"`
	EnableNATExit  *bool          `json:"enable_nat_exit"`
	Status         *string        `json:"status"`
	DriverMeta     map[string]any `json:"driver_meta,omitempty"`
}

func (s *NetworkService) ListNetworks(ctx context.Context, subject rbac.Subject) ([]NetworkView, error) {
	nets, err := s.networkRepo.ListAll(ctx)
	if err != nil {
		return nil, apperr.Internal("查询网络列表失败", err)
	}
	visible := make([]*model.Network, 0, len(nets))
	netIDs := make([]string, 0, len(nets))
	for i := range nets {
		net := &nets[i]
		if !s.rbacEngine.Has(subject, "/networks/"+net.ID, rbac.PrivNetworkAudit) {
			continue
		}
		visible = append(visible, net)
		netIDs = append(netIDs, net.ID)
	}

	type netPeerStats struct {
		total  int
		online int
	}
	statsByNet := make(map[string]netPeerStats, len(netIDs))
	if len(netIDs) > 0 {
		if lightPeers, pErr := s.peerRepo.ListAllLightForStats(ctx, netIDs); pErr == nil {
			for i := range lightPeers {
				p := &lightPeers[i]
				st := statsByNet[p.NetworkID]
				st.total++
				if model.IsPeerOnline(p) {
					st.online++
				}
				statsByNet[p.NetworkID] = st
			}
		}
	}

	views := make([]NetworkView, 0, len(visible))
	for _, net := range visible {
		st := statsByNet[net.ID]
		views = append(views, *s.buildNetworkViewWithCounts(subject, net, st.total, st.online))
	}
	return views, nil
}

func (s *NetworkService) GetNetwork(ctx context.Context, subject rbac.Subject, networkID string) (*NetworkView, error) {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return nil, apperr.NotFound("网络")
	}
	return s.buildNetworkView(ctx, subject, net)
}

func (s *NetworkService) CreateNetwork(ctx context.Context, actor Actor, in CreateNetworkInput) (*NetworkView, error) {
	node, err := s.nodeRepo.FindByID(ctx, in.NodeID)
	if err != nil || node == nil {
		return nil, apperr.NotFound("目标边缘节点")
	}
	if node.Status == model.NodeStatusDraining {
		return nil, apperr.Conflict("目标边缘节点正处于维护排水状态，无法新建网络")
	}

	driverType := in.DriverType
	if driverType == "" {
		driverType = protocol.DriverWireGuard
	}
	if _, enabled := protocol.CapabilitiesForDriver(driverType); !enabled {
		return nil, apperr.CapabilityUnsupported(string(driverType))
	}

	iface := strings.TrimSpace(in.InterfaceName)
	if !ifaceNameRegex.MatchString(iface) {
		return nil, apperr.BadRequest("网卡名称需以字母开头，仅含字母数字下划线横杠且长度 2-15 字符（如 wg0）")
	}
	prefixV4, err := ipam.ValidateCIDRv4(in.CIDRv4)
	if err != nil {
		return nil, err
	}
	cidrV6, err := ipam.ValidateOptionalCIDRv6(in.CIDRv6)
	if err != nil {
		return nil, err
	}
	if in.ListenPort < 1024 || in.ListenPort > 65535 {
		return nil, apperr.BadRequest("监听端口需在 1024 到 65535 之间")
	}

	mtu := in.MTU
	if mtu == 0 {
		mtu = 1420
	}
	if mtu < 1280 || mtu > 1500 {
		return nil, apperr.BadRequest("MTU 需在 1280 到 1500 之间")
	}

	isoMode := in.IsolationMode
	if isoMode == "" {
		isoMode = model.IsolationMesh
	}
	if isoMode != model.IsolationMesh && isoMode != model.IsolationIsolated {
		return nil, apperr.BadRequest("isolation_mode 必须为 mesh 或 isolated")
	}

	endpoint := strings.TrimSpace(in.PublicEndpoint)
	if endpoint == "" {
		endpoint = fmt.Sprintf("%s:%d", node.PublicHost, in.ListenPort)
	}

	netID := uuid.NewString()
	dnsList := cleanDNSList(in.DNSServers)
	privKey, pubKey, err := crypto.GenerateWireGuardKeyPair()
	if err != nil {
		return nil, apperr.Internal("生成网关密钥对失败", err)
	}
	privEnc, err := s.vault.EncryptWithAAD(privKey, "network:"+netID)
	if err != nil {
		return nil, apperr.Internal("加密网关私钥失败", err)
	}

	driverMeta := make(map[string]any)
	for k, v := range in.DriverMeta {
		if k != "derp_key_enc" && k != "derp_cert_pem" && k != "derp_cert_sha256" {
			driverMeta[k] = v
		}
	}
	if driverType == protocol.DriverHeadscale {
		if _, ok := driverMeta["enable_public_derp"]; !ok {
			driverMeta["enable_public_derp"] = false
		}
		if _, ok := driverMeta["enable_magic_dns"]; !ok {
			driverMeta["enable_magic_dns"] = true
		}
		certPEM, keyPEM, shaHex, _, certErr := crypto.GenerateSelfSignedDERPCert(endpoint)
		if certErr != nil {
			return nil, apperr.Internal("生成 DERP 中继 TLS 证书失败", certErr)
		}
		keyEnc, encErr := s.vault.EncryptWithAAD(keyPEM, "derp:"+netID)
		if encErr != nil {
			return nil, apperr.Internal("加密 DERP 中继私钥失败", encErr)
		}
		driverMeta["derp_cert_pem"] = certPEM
		driverMeta["derp_key_enc"] = keyEnc
		driverMeta["derp_cert_sha256"] = shaHex
	}

	net := &model.Network{
		BaseUUIDModel:       model.BaseUUIDModel{ID: netID},
		NodeID:              node.ID,
		Name:                strings.TrimSpace(in.Name),
		DriverType:          driverType,
		InterfaceName:       iface,
		CIDRv4:              prefixV4.String(),
		CIDRv6:              cidrV6,
		ListenPort:          in.ListenPort,
		PublicEndpoint:      endpoint,
		DNSServers:          model.NewJSONB(dnsList),
		MTU:                 mtu,
		IsolationMode:       isoMode,
		EnableNATExit:       in.EnableNATExit,
		ServerPublicKey:     pubKey,
		ServerPrivateKeyEnc: privEnc,
		DriverMeta:          model.NewJSONB(driverMeta),
		Status:              model.NetworkStatusActive,
	}

	if err := s.networkRepo.Create(ctx, net); err != nil {
		return nil, apperr.Conflict("创建网络失败：同一边缘节点上的接口名称或监听端口不能重复")
	}

	net.Node = node
	s.agentHub.NotifyNodeConfigChanged(ctx, net.NodeID)
	s.audit.Record(ctx, actor, "network.create", "/networks/"+net.ID, net.ID, "创建组网实例 "+net.Name, nil)
	return s.buildNetworkView(ctx, actor.Subject, net)
}

func (s *NetworkService) UpdateNetwork(ctx context.Context, actor Actor, networkID string, in UpdateNetworkInput) (*NetworkView, error) {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return nil, apperr.NotFound("网络")
	}

	clientConfigAffected := false
	if in.Name != nil && strings.TrimSpace(*in.Name) != "" {
		net.Name = strings.TrimSpace(*in.Name)
		clientConfigAffected = true
	}
	endpointChanged := false
	if in.PublicEndpoint != nil && strings.TrimSpace(*in.PublicEndpoint) != "" {
		nextEP := strings.TrimSpace(*in.PublicEndpoint)
		if nextEP != net.PublicEndpoint {
			net.PublicEndpoint = nextEP
			endpointChanged = true
			clientConfigAffected = true
		}
	}
	if in.DNSServers != nil {
		net.DNSServers = model.NewJSONB(cleanDNSList(*in.DNSServers))
		clientConfigAffected = true
	}
	if in.MTU != nil {
		if *in.MTU < 1280 || *in.MTU > 1500 {
			return nil, apperr.BadRequest("MTU 需在 1280 到 1500 之间")
		}
		net.MTU = *in.MTU
		clientConfigAffected = true
	}
	if in.IsolationMode != nil {
		if *in.IsolationMode != model.IsolationMesh && *in.IsolationMode != model.IsolationIsolated {
			return nil, apperr.BadRequest("isolation_mode 必须为 mesh 或 isolated")
		}
		net.IsolationMode = *in.IsolationMode
	}
	if in.EnableNATExit != nil {
		net.EnableNATExit = *in.EnableNATExit
		clientConfigAffected = true
	}
	if in.Status != nil {
		if *in.Status != model.NetworkStatusActive && *in.Status != model.NetworkStatusStopped {
			return nil, apperr.BadRequest("status 必须为 active 或 stopped")
		}
		net.Status = *in.Status
	}
	if net.DriverType == protocol.DriverHeadscale && (len(in.DriverMeta) > 0 || endpointChanged) {
		meta := make(map[string]any)
		for k, v := range net.DriverMeta.Data {
			meta[k] = v
		}
		if v, ok := in.DriverMeta["enable_public_derp"]; ok {
			if b, isBool := v.(bool); isBool {
				meta["enable_public_derp"] = b
			}
		}
		if v, ok := in.DriverMeta["enable_magic_dns"]; ok {
			if b, isBool := v.(bool); isBool {
				meta["enable_magic_dns"] = b
			}
		}
		if endpointChanged {
			if certPEM, keyPEM, shaHex, _, certErr := crypto.GenerateSelfSignedDERPCert(net.PublicEndpoint); certErr == nil {
				if keyEnc, encErr := s.vault.EncryptWithAAD(keyPEM, "derp:"+net.ID); encErr == nil {
					meta["derp_cert_pem"] = certPEM
					meta["derp_key_enc"] = keyEnc
					meta["derp_cert_sha256"] = shaHex
				}
			}
		}
		net.DriverMeta = model.NewJSONB(meta)
	}

	err = s.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := s.networkRepo.Save(txCtx, net); err != nil {
			return err
		}
		if clientConfigAffected {
			return s.peerRepo.BumpNetworkConfigVersion(txCtx, net.ID)
		}
		return nil
	})
	if err != nil {
		return nil, apperr.Internal("更新网络配置失败", err)
	}

	s.agentHub.NotifyNodeConfigChanged(ctx, net.NodeID)
	s.audit.Record(ctx, actor, "network.update", "/networks/"+net.ID, net.ID, "更新网络配置 "+net.Name, nil)
	return s.buildNetworkView(ctx, actor.Subject, net)
}

func (s *NetworkService) TriggerReconcile(ctx context.Context, actor Actor, networkID string) (bool, error) {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return false, apperr.NotFound("网络")
	}
	dispatched := s.agentHub.ForceReconcileNode(ctx, net.NodeID)
	s.audit.Record(ctx, actor, "network.reconcile", "/networks/"+net.ID, net.ID, "手动触发内核状态自愈调谐", map[string]any{
		"agent_online": dispatched,
	})
	return dispatched, nil
}

func (s *NetworkService) DeleteNetwork(ctx context.Context, actor Actor, networkID string) error {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return apperr.NotFound("网络")
	}
	nodeID := net.NodeID
	err = s.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := s.rbacRepo.DeleteACLGrantsByPathPrefix(txCtx, "/networks/"+networkID); err != nil {
			return err
		}
		return s.networkRepo.DeleteCascade(txCtx, networkID)
	})
	if err != nil {
		return apperr.Internal("销毁网络失败", err)
	}
	_ = s.authSvc.ReloadRBACEngine(ctx)
	s.agentHub.NotifyNodeConfigChanged(ctx, nodeID)
	s.audit.Record(ctx, actor, "network.delete", "/networks", networkID, "停用并销毁组网实例 "+net.Name, nil)
	return nil
}

// --- Peers (Devices) ---

type CreateStandardPeerInput struct {
	Name            string  `json:"name" binding:"required"`
	DeviceOS        string  `json:"device_os"`
	PublicKey       string  `json:"public_key" binding:"required"`
	UsePresharedKey bool    `json:"use_preshared_key"`
	OwnerUserID     *string `json:"owner_user_id,omitempty"`
	RequestedIPv4   string  `json:"requested_ip_v4,omitempty"`
}

type CreateEnrollTokenInput struct {
	SuggestedName string  `json:"suggested_name"`
	OwnerUserID   *string `json:"owner_user_id,omitempty"`
	TTLMinutes    int     `json:"ttl_minutes"`
	Reusable      bool    `json:"reusable"`
}

type UpdatePeerInput struct {
	Name         *string `json:"name"`
	Status       *string `json:"status"` // active | disabled
	RateUpKbps   *int    `json:"rate_up_kbps"`
	RateDownKbps *int    `json:"rate_down_kbps"`
	ClearRates   bool    `json:"clear_rate_overrides"`
}

func (s *NetworkService) ListPeers(
	ctx context.Context,
	subject rbac.Subject,
	networkID string,
	keyword string,
	pageReq repo.PageRequest,
) (*repo.PageResult[PeerView], error) {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return nil, apperr.NotFound("网络")
	}

	netPath := "/networks/" + networkID
	canAuditAll := s.rbacEngine.Has(subject, netPath, rbac.PrivPeerAudit)
	canSelf := s.rbacEngine.Has(subject, netPath, rbac.PrivPeerAllocateSelf)
	if !canAuditAll && !canSelf {
		return nil, apperr.Forbidden("无权查看该网络下的设备列表")
	}

	ownerFilter := ""
	if !canAuditAll {
		ownerFilter = subject.UserID
	}

	rawPage, err := s.peerRepo.ListByNetworkPaginated(ctx, networkID, ownerFilter, keyword, pageReq)
	if err != nil {
		return nil, apperr.Internal("查询设备列表失败", err)
	}

	quotaCache := make(map[string]*model.UserQuota)
	items := make([]PeerView, len(rawPage.Items))
	for i := range rawPage.Items {
		p := &rawPage.Items[i]
		q, ok := quotaCache[p.UserID]
		if !ok {
			q, _ = s.userRepo.GetQuota(ctx, p.UserID)
			quotaCache[p.UserID] = q
		}
		items[i] = s.buildPeerView(p, q)
	}

	return &repo.PageResult[PeerView]{
		Items:      items,
		Pagination: rawPage.Pagination,
	}, nil
}

func (s *NetworkService) CreateStandardPeer(
	ctx context.Context,
	actor Actor,
	networkID string,
	in CreateStandardPeerInput,
) (*StandardPeerCreatedResult, error) {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return nil, apperr.NotFound("网络")
	}
	caps, _ := protocol.CapabilitiesForDriver(net.DriverType)
	if !caps.ConfigExport {
		return nil, apperr.CapabilityUnsupported("config_export")
	}

	netPath := "/networks/" + networkID
	targetOwnerID := actor.UserID
	if in.OwnerUserID != nil && *in.OwnerUserID != "" && *in.OwnerUserID != actor.UserID {
		if !s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocate) {
			return nil, apperr.Forbidden("缺少为其他用户分配设备的权限 (Peer.Allocate)")
		}
		targetOwnerID = strings.TrimSpace(*in.OwnerUserID)
	} else {
		if !s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocateSelf) &&
			!s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocate) {
			return nil, apperr.Forbidden("缺少在此网络注册设备的权限")
		}
	}

	if in.RequestedIPv4 != "" && !s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocate) {
		return nil, apperr.Forbidden("指定静态内网 IP 需要具备 Peer.Allocate 权限")
	}

	peer, quota, plainPSK, _, err := s.allocateAndCreatePeer(ctx, peerAllocParams{
		NetworkID:       networkID,
		OwnerUserID:     targetOwnerID,
		Name:            in.Name,
		DeviceOS:        in.DeviceOS,
		ClientMode:      model.ClientModeStandardWG,
		PublicKey:       in.PublicKey,
		UsePresharedKey: in.UsePresharedKey,
		IssueDeviceTok:  false,
		RequestedIPv4:   in.RequestedIPv4,
	})
	if err != nil {
		return nil, err
	}

	s.agentHub.NotifyNodeConfigChanged(ctx, net.NodeID)
	s.audit.Record(ctx, actor, "peer.create", netPath+"/peers/"+peer.ID, peer.ID, "添加标准兼容设备 "+peer.Name, nil)

	tpl, err := s.buildTunnelTemplate(ctx, net, peer, plainPSK)
	if err != nil {
		return nil, err
	}
	return &StandardPeerCreatedResult{
		Peer:           s.buildPeerView(peer, quota),
		TunnelTemplate: *tpl,
	}, nil
}

func (s *NetworkService) CreateEnrollToken(
	ctx context.Context,
	actor Actor,
	networkID string,
	in CreateEnrollTokenInput,
) (*EnrollTokenCreatedResult, error) {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return nil, apperr.NotFound("网络")
	}
	caps, _ := protocol.CapabilitiesForDriver(net.DriverType)
	if !caps.SubscriptionSync {
		return nil, apperr.CapabilityUnsupported("subscription_sync")
	}

	netPath := "/networks/" + networkID
	targetOwnerID := actor.UserID
	if in.OwnerUserID != nil && *in.OwnerUserID != "" && *in.OwnerUserID != actor.UserID {
		if !s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocate) {
			return nil, apperr.Forbidden("无权为其他用户签发客户端接入码")
		}
		targetOwnerID = strings.TrimSpace(*in.OwnerUserID)
	} else if !s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocateSelf) &&
		!s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocate) {
		return nil, apperr.Forbidden("无权在此网络生成客户端接入码")
	}

	if err := s.checkOwnerQuotaEligible(ctx, targetOwnerID); err != nil {
		return nil, err
	}

	ttlMin := in.TTLMinutes
	if ttlMin <= 0 || ttlMin > 1440 {
		ttlMin = 15
	}
	plainTok, err := crypto.GeneratePlainRandomToken("nxwe_", 20)
	if err != nil {
		return nil, apperr.Internal("生成接入码失败", err)
	}
	tokHash := s.vault.HashToken(plainTok)
	exp := time.Now().UTC().Add(time.Duration(ttlMin) * time.Minute)

	rec := &model.EnrollToken{
		NetworkID:     net.ID,
		UserID:        targetOwnerID,
		TokenHash:     tokHash,
		SuggestedName: strings.TrimSpace(in.SuggestedName),
		ExpiresAt:     exp,
	}
	if err := s.peerRepo.CreateEnrollToken(ctx, rec); err != nil {
		return nil, apperr.Internal("保存接入码失败", err)
	}

	publicServerURL := s.cfg.PublicServerURL
	if s.systemSvc != nil {
		if settings, sErr := s.systemSvc.GetSettings(ctx); sErr == nil && settings != nil && settings.PublicServerURL != "" {
			publicServerURL = settings.PublicServerURL
		}
	}

	enrollURI := fmt.Sprintf("nexuswan://enroll?server=%s&token=%s",
		url.QueryEscape(publicServerURL), url.QueryEscape(plainTok))

	s.audit.Record(ctx, actor, "peer.enroll_token", netPath, rec.ID, "生成一次性客户端接入码", nil)
	return &EnrollTokenCreatedResult{
		EnrollToken: plainTok,
		EnrollURI:   enrollURI,
		ServerURL:   publicServerURL,
		NetworkID:   net.ID,
		NetworkName: net.Name,
		ExpiresAt:   exp,
	}, nil
}

func (s *NetworkService) CreateTailscalePreAuthKey(
	ctx context.Context,
	actor Actor,
	networkID string,
	in CreateEnrollTokenInput,
) (*TailscalePreAuthKeyResult, error) {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return nil, apperr.NotFound("网络")
	}
	if net.DriverType != protocol.DriverHeadscale {
		return nil, apperr.CapabilityUnsupported("relay_management")
	}

	netPath := "/networks/" + networkID
	targetOwnerID := actor.UserID
	if in.OwnerUserID != nil && *in.OwnerUserID != "" && *in.OwnerUserID != actor.UserID {
		if !s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocate) {
			return nil, apperr.Forbidden("无权为其他用户签发 Tailscale 预授权密钥")
		}
		targetOwnerID = strings.TrimSpace(*in.OwnerUserID)
	} else if !s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocateSelf) &&
		!s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocate) {
		return nil, apperr.Forbidden("无权在此网络生成 Tailscale 预授权密钥")
	}

	if err := s.checkOwnerQuotaEligible(ctx, targetOwnerID); err != nil {
		return nil, err
	}

	ttlMin := in.TTLMinutes
	if ttlMin <= 0 {
		ttlMin = 60
	}
	if ttlMin > 129600 { // max 90 days
		ttlMin = 129600
	}

	plainKey, err := crypto.GeneratePlainRandomToken("nxwts_", 20)
	if err != nil {
		return nil, apperr.Internal("生成 Tailscale 预授权密钥失败", err)
	}
	tokHash := s.vault.HashToken(plainKey)
	exp := time.Now().UTC().Add(time.Duration(ttlMin) * time.Minute)

	rec := &model.EnrollToken{
		NetworkID:     net.ID,
		UserID:        targetOwnerID,
		TokenHash:     tokHash,
		SuggestedName: strings.TrimSpace(in.SuggestedName),
		Reusable:      in.Reusable,
		ExpiresAt:     exp,
	}
	if err := s.peerRepo.CreateEnrollToken(ctx, rec); err != nil {
		return nil, apperr.Internal("保存预授权密钥失败", err)
	}

	loginServerURL := s.resolvePublicServerURL(ctx)
	enrollURI := fmt.Sprintf("nexuswan://enroll?server=%s&token=%s",
		url.QueryEscape(loginServerURL), url.QueryEscape(plainKey))
	cliCmd := fmt.Sprintf("tailscale up --login-server=%s --authkey=%s --accept-routes", loginServerURL, plainKey)
	interactiveCmd := fmt.Sprintf("tailscale up --login-server=%s --accept-routes", loginServerURL)

	s.audit.Record(ctx, actor, "tailscale.preauth_key", netPath, rec.ID, "生成 Tailscale 预授权密钥", map[string]any{
		"reusable":    in.Reusable,
		"ttl_minutes": ttlMin,
	})
	return &TailscalePreAuthKeyResult{
		AuthKey:        plainKey,
		EnrollURI:      enrollURI,
		LoginServerURL: loginServerURL,
		CLICommand:     cliCmd,
		InteractiveCmd: interactiveCmd,
		NetworkID:      net.ID,
		NetworkName:    net.Name,
		Reusable:       in.Reusable,
		ExpiresAt:      exp,
	}, nil
}

func (s *NetworkService) resolvePublicServerURL(ctx context.Context) string {
	publicServerURL := strings.TrimRight(strings.TrimSpace(s.cfg.PublicServerURL), "/")
	if s.systemSvc != nil {
		if settings, sErr := s.systemSvc.GetSettings(ctx); sErr == nil && settings != nil && strings.TrimSpace(settings.PublicServerURL) != "" {
			publicServerURL = strings.TrimRight(strings.TrimSpace(settings.PublicServerURL), "/")
		}
	}
	return publicServerURL
}

func (s *NetworkService) UpdatePeer(ctx context.Context, actor Actor, peerID string, in UpdatePeerInput) (*PeerView, error) {
	peer, err := s.peerRepo.FindByID(ctx, peerID)
	if err != nil || peer == nil {
		return nil, apperr.NotFound("设备")
	}
	net, err := s.networkRepo.FindByID(ctx, peer.NetworkID)
	if err != nil || net == nil {
		return nil, apperr.NotFound("所属网络")
	}

	peerPath := fmt.Sprintf("/networks/%s/peers/%s", net.ID, peer.ID)
	isOwner := peer.UserID == actor.UserID

	if in.Name != nil {
		if !(isOwner && s.rbacEngine.Has(actor.Subject, peerPath, rbac.PrivPeerAllocateSelf)) &&
			!s.rbacEngine.Has(actor.Subject, peerPath, rbac.PrivPeerAllocate) {
			return nil, apperr.Forbidden("无权修改该设备名称")
		}
		trimmedName := strings.TrimSpace(*in.Name)
		if len(trimmedName) < 1 || len(trimmedName) > 100 {
			return nil, apperr.BadRequest("设备名称长度需在 1-100 字符之间")
		}
		peer.Name = trimmedName
	}

	needNodeSync := false
	if in.RateUpKbps != nil || in.RateDownKbps != nil || in.ClearRates {
		if !s.rbacEngine.Has(actor.Subject, peerPath, rbac.PrivPeerConfigRateLim) {
			return nil, apperr.Forbidden("修改单设备上下行限速需要 Peer.Config.RateLimit 权限")
		}
		caps, _ := protocol.CapabilitiesForDriver(net.DriverType)
		if !caps.RateLimit {
			return nil, apperr.CapabilityUnsupported("rate_limit")
		}
		if in.ClearRates {
			peer.RateUpKbps = nil
			peer.RateDownKbps = nil
		} else {
			if in.RateUpKbps != nil {
				if *in.RateUpKbps < 0 {
					return nil, apperr.BadRequest("上行限速不能为负数")
				}
				peer.RateUpKbps = in.RateUpKbps
			}
			if in.RateDownKbps != nil {
				if *in.RateDownKbps < 0 {
					return nil, apperr.BadRequest("下行限速不能为负数")
				}
				peer.RateDownKbps = in.RateDownKbps
			}
		}
		needNodeSync = true
	}

	if in.Status != nil {
		if !(isOwner && s.rbacEngine.Has(actor.Subject, peerPath, rbac.PrivPeerAllocateSelf)) &&
			!s.rbacEngine.Has(actor.Subject, peerPath, rbac.PrivPeerPowerMgmt) {
			return nil, apperr.Forbidden("启用或停用设备需要 Peer.PowerMgmt 或本人自服务权限")
		}
		switch *in.Status {
		case model.PeerStatusActive:
			if err := s.checkOwnerTrafficAndExpiryOnly(ctx, peer.UserID); err != nil {
				return nil, err
			}
			peer.Status = model.PeerStatusActive
		case model.PeerStatusDisabled:
			peer.Status = model.PeerStatusDisabled
		default:
			return nil, apperr.BadRequest("仅允许将设备状态设为 active 或 disabled")
		}
		needNodeSync = true
	}

	peer.ConfigVersion++
	if err := s.peerRepo.Save(ctx, peer); err != nil {
		return nil, apperr.Internal("保存设备信息失败", err)
	}
	if needNodeSync {
		s.agentHub.NotifyNodeConfigChanged(ctx, net.NodeID)
	} else if net.DriverType == protocol.DriverHeadscale && s.tsCoord != nil {
		s.tsCoord.NotifyNetworkChanged(net.ID)
	}
	s.audit.Record(ctx, actor, "peer.update", peerPath, peer.ID, "更新设备 "+peer.Name, nil)

	quota, _ := s.userRepo.GetQuota(ctx, peer.UserID)
	view := s.buildPeerView(peer, quota)
	return &view, nil
}

func (s *NetworkService) DeletePeer(ctx context.Context, actor Actor, peerID string) error {
	peer, err := s.peerRepo.FindByID(ctx, peerID)
	if err != nil || peer == nil {
		return apperr.NotFound("设备")
	}
	net, _ := s.networkRepo.FindByID(ctx, peer.NetworkID)
	peerPath := fmt.Sprintf("/networks/%s/peers/%s", peer.NetworkID, peer.ID)

	isOwner := peer.UserID == actor.UserID
	if !(isOwner && s.rbacEngine.Has(actor.Subject, peerPath, rbac.PrivPeerAllocateSelf)) &&
		!s.rbacEngine.Has(actor.Subject, peerPath, rbac.PrivPeerAllocate) {
		return apperr.Forbidden("无权删除该设备")
	}

	err = s.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := s.rbacRepo.DeleteACLGrantsByPathPrefix(txCtx, peerPath); err != nil {
			return err
		}
		return s.peerRepo.Delete(txCtx, peer.ID)
	})
	if err != nil {
		return apperr.Internal("删除设备失败", err)
	}
	s.sse.ClearPeerRate(peer.ID)
	_ = s.authSvc.ReloadRBACEngine(ctx)
	if net != nil {
		s.agentHub.NotifyNodeConfigChanged(ctx, net.NodeID)
	}
	s.audit.Record(ctx, actor, "peer.delete", "/networks/"+peer.NetworkID, peer.ID, "删除设备 "+peer.Name, nil)
	return nil
}

func (s *NetworkService) GetPeerTrafficSeries(ctx context.Context, subject rbac.Subject, peerID string, rangeParam string) ([]model.TrafficHourly, error) {
	peer, err := s.peerRepo.FindByID(ctx, peerID)
	if err != nil || peer == nil {
		return nil, apperr.NotFound("设备")
	}
	peerPath := fmt.Sprintf("/networks/%s/peers/%s", peer.NetworkID, peer.ID)
	if peer.UserID != subject.UserID && !s.rbacEngine.Has(subject, peerPath, rbac.PrivPeerAudit) {
		return nil, apperr.Forbidden("无权查看该设备的流量趋势")
	}

	now := time.Now().UTC()
	var since time.Time
	switch strings.ToLower(strings.TrimSpace(rangeParam)) {
	case "7d":
		since = now.Add(-7 * 24 * time.Hour)
	case "30d":
		since = now.Add(-30 * 24 * time.Hour)
	default:
		since = now.Add(-24 * time.Hour)
	}
	return s.peerRepo.ListHourlyTraffic(ctx, peer.ID, since)
}

// --- Routes & Data-Plane Firewall Rules ---

type RouteInput struct {
	DestinationCIDR string  `json:"destination_cidr"`
	ViaPeerID       *string `json:"via_peer_id"`
	Description     string  `json:"description"`
	Enabled         *bool   `json:"enabled"`
}

func (s *NetworkService) ListRoutes(ctx context.Context, networkID string) ([]model.Route, error) {
	if net, _ := s.networkRepo.FindByID(ctx, networkID); net == nil {
		return nil, apperr.NotFound("网络")
	}
	return s.networkRepo.ListRoutes(ctx, networkID)
}

func (s *NetworkService) CreateRoute(ctx context.Context, actor Actor, networkID string, in RouteInput) (*model.Route, error) {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return nil, apperr.NotFound("网络")
	}
	caps, _ := protocol.CapabilitiesForDriver(net.DriverType)
	if !caps.RouteManagement {
		return nil, apperr.CapabilityUnsupported("route_management")
	}

	prefix, parseErr := ipam.ValidateRoutableSubnetCIDR(in.DestinationCIDR, net.CIDRv4)
	if parseErr != nil {
		return nil, parseErr
	}

	var viaID *string
	if in.ViaPeerID != nil && strings.TrimSpace(*in.ViaPeerID) != "" {
		pid := strings.TrimSpace(*in.ViaPeerID)
		viaPeer, pErr := s.peerRepo.FindByID(ctx, pid)
		if pErr != nil || viaPeer == nil || viaPeer.NetworkID != networkID {
			return nil, apperr.BadRequest("指定的网关设备不存在或不属于当前网络")
		}
		viaID = &pid
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	rt := &model.Route{
		NetworkID:       networkID,
		DestinationCIDR: prefix.Masked().String(),
		ViaPeerID:       viaID,
		Description:     strings.TrimSpace(in.Description),
		Enabled:         enabled,
	}
	err = s.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := s.networkRepo.CreateRoute(txCtx, rt); err != nil {
			if repo.IsUniqueViolation(err) {
				return apperr.Conflict("该目标网段的路由规则已存在")
			}
			return apperr.Internal("创建子网路由失败", err)
		}
		return s.peerRepo.BumpNetworkConfigVersion(txCtx, networkID)
	})
	if err != nil {
		return nil, apperr.From(err)
	}

	s.agentHub.NotifyNodeConfigChanged(ctx, net.NodeID)
	s.audit.Record(ctx, actor, "route.create", "/networks/"+networkID, rt.ID, "新增子网路由 "+rt.DestinationCIDR, nil)
	return rt, nil
}

func (s *NetworkService) UpdateRoute(ctx context.Context, actor Actor, networkID, routeID string, in RouteInput) (*model.Route, error) {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return nil, apperr.NotFound("网络")
	}
	rt, err := s.networkRepo.FindRouteByID(ctx, networkID, routeID)
	if err != nil || rt == nil {
		return nil, apperr.NotFound("子网路由")
	}

	if strings.TrimSpace(in.DestinationCIDR) != "" {
		prefix, pErr := ipam.ValidateRoutableSubnetCIDR(in.DestinationCIDR, net.CIDRv4)
		if pErr != nil {
			return nil, pErr
		}
		rt.DestinationCIDR = prefix.String()
	}
	if in.Description != "" {
		rt.Description = strings.TrimSpace(in.Description)
	}
	if in.Enabled != nil {
		rt.Enabled = *in.Enabled
	}
	if in.ViaPeerID != nil {
		if strings.TrimSpace(*in.ViaPeerID) == "" {
			rt.ViaPeerID = nil
		} else {
			pid := strings.TrimSpace(*in.ViaPeerID)
			viaPeer, _ := s.peerRepo.FindByID(ctx, pid)
			if viaPeer == nil || viaPeer.NetworkID != networkID {
				return nil, apperr.BadRequest("指定的网关设备不存在或不属于当前网络")
			}
			rt.ViaPeerID = &pid
		}
	}

	err = s.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := s.networkRepo.SaveRoute(txCtx, rt); err != nil {
			return err
		}
		return s.peerRepo.BumpNetworkConfigVersion(txCtx, networkID)
	})
	if err != nil {
		return nil, apperr.Internal("更新子网路由失败", err)
	}

	s.agentHub.NotifyNodeConfigChanged(ctx, net.NodeID)
	s.audit.Record(ctx, actor, "route.update", "/networks/"+networkID, rt.ID, "更新子网路由 "+rt.DestinationCIDR, nil)
	return rt, nil
}

func (s *NetworkService) DeleteRoute(ctx context.Context, actor Actor, networkID, routeID string) error {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return apperr.NotFound("网络")
	}
	err = s.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := s.networkRepo.DeleteRoute(txCtx, networkID, routeID); err != nil {
			return err
		}
		return s.peerRepo.BumpNetworkConfigVersion(txCtx, networkID)
	})
	if err != nil {
		return apperr.Internal("删除子网路由失败", err)
	}
	s.agentHub.NotifyNodeConfigChanged(ctx, net.NodeID)
	s.audit.Record(ctx, actor, "route.delete", "/networks/"+networkID, routeID, "删除子网路由", nil)
	return nil
}

type FirewallRuleInput struct {
	Priority    int    `json:"priority"`
	Action      string `json:"action" binding:"required"`
	SrcSelector string `json:"src_selector" binding:"required"`
	DstSelector string `json:"dst_selector" binding:"required"`
	Protocol    string `json:"protocol"`
	PortRange   string `json:"port_range"`
	Description string `json:"description"`
	Enabled     *bool  `json:"enabled"`
}

func (s *NetworkService) ListFirewallRules(ctx context.Context, networkID string) ([]model.FirewallRule, error) {
	if net, _ := s.networkRepo.FindByID(ctx, networkID); net == nil {
		return nil, apperr.NotFound("网络")
	}
	return s.networkRepo.ListFirewallRules(ctx, networkID)
}

func (s *NetworkService) ReplaceFirewallRules(ctx context.Context, actor Actor, networkID string, inputs []FirewallRuleInput) ([]model.FirewallRule, error) {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil {
		return nil, apperr.NotFound("网络")
	}
	caps, _ := protocol.CapabilitiesForDriver(net.DriverType)
	if !caps.FirewallPolicy {
		return nil, apperr.CapabilityUnsupported("firewall_policy")
	}
	if len(inputs) > 200 {
		return nil, apperr.BadRequest("单个网络最多支持配置 200 条流量防火墙规则")
	}

	rules := make([]model.FirewallRule, len(inputs))
	for i, in := range inputs {
		action := strings.ToLower(strings.TrimSpace(in.Action))
		if action != "allow" && action != "drop" {
			return nil, apperr.BadRequest("防火墙动作必须为 allow 或 drop")
		}
		proto := strings.ToLower(strings.TrimSpace(in.Protocol))
		if proto == "" {
			proto = "all"
		}
		switch proto {
		case "all", "tcp", "udp", "icmp":
		default:
			return nil, apperr.BadRequest("防火墙协议必须为 all、tcp、udp 或 icmp")
		}
		srcSel := strings.TrimSpace(in.SrcSelector)
		dstSel := strings.TrimSpace(in.DstSelector)
		if err := validateFirewallSelector(srcSel); err != nil {
			return nil, apperr.BadRequest(fmt.Sprintf("第 %d 条防火墙规则源匹配对象无效: %v", i+1, err))
		}
		if err := validateFirewallSelector(dstSel); err != nil {
			return nil, apperr.BadRequest(fmt.Sprintf("第 %d 条防火墙规则目标匹配对象无效: %v", i+1, err))
		}
		portRange := strings.TrimSpace(in.PortRange)
		if portRange != "" && portRange != "*" {
			if proto == "all" || proto == "icmp" {
				return nil, apperr.BadRequest(fmt.Sprintf("第 %d 条防火墙规则：协议为 %s 时不可填写端口范围 (请改为 tcp 或 udp)", i+1, proto))
			}
			if _, ok := parseFirewallPortSpan(portRange); !ok {
				return nil, apperr.BadRequest(fmt.Sprintf("第 %d 条防火墙规则端口格式无效 (%s)，支持单端口如 443 或区间如 8000-8080", i+1, portRange))
			}
		}
		enabled := true
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		prio := in.Priority
		if prio == 0 {
			prio = (i + 1) * 10
		}
		rules[i] = model.FirewallRule{
			NetworkID:   networkID,
			Priority:    prio,
			Action:      action,
			SrcSelector: srcSel,
			DstSelector: dstSel,
			Protocol:    proto,
			PortRange:   portRange,
			Description: strings.TrimSpace(in.Description),
			Enabled:     enabled,
		}
	}

	if err := s.networkRepo.ReplaceFirewallRules(ctx, networkID, rules); err != nil {
		return nil, apperr.Internal("保存流量防火墙规则失败", err)
	}
	s.agentHub.NotifyNodeConfigChanged(ctx, net.NodeID)
	s.audit.Record(ctx, actor, "firewall.replace", "/networks/"+networkID, networkID, fmt.Sprintf("批量更新 %d 条流量防火墙规则", len(rules)), nil)
	return s.networkRepo.ListFirewallRules(ctx, networkID)
}

// --- Tauri Desktop Client Zero-Config Protocol ---

type ClientEnrollInput struct {
	EnrollToken string `json:"enroll_token" binding:"required"`
	DeviceName  string `json:"device_name" binding:"required"`
	DeviceOS    string `json:"device_os"`
	PublicKey   string `json:"public_key" binding:"required"`
}

type ClientDirectRegisterInput struct {
	DeviceName string `json:"device_name" binding:"required"`
	DeviceOS   string `json:"device_os"`
	PublicKey  string `json:"public_key" binding:"required"`
}

func (s *NetworkService) EnrollClientWithToken(ctx context.Context, in ClientEnrollInput, clientIP string) (*ClientEnrollResult, error) {
	tokHash := s.vault.HashToken(strings.TrimSpace(in.EnrollToken))
	now := time.Now().UTC()

	var peer *model.Peer
	var quota *model.UserQuota
	var plainPSK string
	var plainDevTok string
	var net *model.Network

	err := s.store.WithinTx(ctx, func(txCtx context.Context) error {
		enrollRec, err := s.peerRepo.LockEnrollTokenByHash(txCtx, tokHash)
		if err != nil {
			return apperr.Internal("校验接入码失败", err)
		}
		if enrollRec == nil || (!enrollRec.Reusable && enrollRec.UsedAt != nil) || !enrollRec.ExpiresAt.After(now) {
			return apperr.Unauthorized("客户端接入码无效、已使用或已过期")
		}

		net, err = s.networkRepo.FindByID(txCtx, enrollRec.NetworkID)
		if err != nil || net == nil || net.Status != model.NetworkStatusActive {
			return apperr.NotFound("目标网络不存在或已停用")
		}
		if _, enabled := protocol.CapabilitiesForDriver(net.DriverType); !enabled {
			return apperr.CapabilityUnsupported(string(net.DriverType))
		}

		devName := strings.TrimSpace(in.DeviceName)
		if devName == "" && enrollRec.SuggestedName != "" {
			devName = enrollRec.SuggestedName
		}

		peer, quota, plainPSK, plainDevTok, err = s.allocateAndCreatePeer(txCtx, peerAllocParams{
			NetworkID:       net.ID,
			OwnerUserID:     enrollRec.UserID,
			Name:            devName,
			DeviceOS:        in.DeviceOS,
			ClientMode:      model.ClientModeTauriManaged,
			PublicKey:       in.PublicKey,
			UsePresharedKey: false,
			IssueDeviceTok:  true,
		})
		if err != nil {
			return err
		}
		return s.peerRepo.MarkEnrollTokenUsed(txCtx, enrollRec.ID, peer.ID)
	})
	if err != nil {
		return nil, apperr.From(err)
	}

	s.agentHub.NotifyNodeConfigChanged(ctx, net.NodeID)
	s.webhooks.Emit("peer.enrolled", map[string]any{"peer_id": peer.ID, "user_id": peer.UserID, "network_id": net.ID})
	s.audit.Record(ctx, Actor{UserID: peer.UserID, Username: "tauri-client", ClientIP: clientIP},
		"client.enroll", "/networks/"+net.ID+"/peers/"+peer.ID, peer.ID, "Tauri 客户端凭接入码自动注册 "+peer.Name, nil)

	return s.buildClientEnrollResult(ctx, net, peer, quota, plainPSK, plainDevTok)
}

func (s *NetworkService) RegisterClientByLogin(ctx context.Context, actor Actor, networkID string, in ClientDirectRegisterInput) (*ClientEnrollResult, error) {
	net, err := s.networkRepo.FindByID(ctx, networkID)
	if err != nil || net == nil || net.Status != model.NetworkStatusActive {
		return nil, apperr.NotFound("目标网络不存在或已停用")
	}
	if _, enabled := protocol.CapabilitiesForDriver(net.DriverType); !enabled {
		return nil, apperr.CapabilityUnsupported(string(net.DriverType))
	}
	netPath := "/networks/" + networkID
	if !s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocateSelf) &&
		!s.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocate) {
		return nil, apperr.Forbidden("当前账号无权接入该网络")
	}

	peer, quota, plainPSK, plainDevTok, err := s.allocateAndCreatePeer(ctx, peerAllocParams{
		NetworkID:       net.ID,
		OwnerUserID:     actor.UserID,
		Name:            in.DeviceName,
		DeviceOS:        in.DeviceOS,
		ClientMode:      model.ClientModeTauriManaged,
		PublicKey:       in.PublicKey,
		UsePresharedKey: false,
		IssueDeviceTok:  true,
	})
	if err != nil {
		return nil, err
	}

	s.agentHub.NotifyNodeConfigChanged(ctx, net.NodeID)
	s.webhooks.Emit("peer.enrolled", map[string]any{"peer_id": peer.ID, "user_id": peer.UserID, "network_id": net.ID})
	s.audit.Record(ctx, actor, "client.register", netPath+"/peers/"+peer.ID, peer.ID, "Tauri 客户端账号直登注册 "+peer.Name, nil)

	return s.buildClientEnrollResult(ctx, net, peer, quota, plainPSK, plainDevTok)
}

func (s *NetworkService) ReportClientTunnelDisconnect(ctx context.Context, rawDeviceToken string) error {
	trimmed := strings.TrimSpace(rawDeviceToken)
	if trimmed == "" {
		return apperr.ClientTokenRevoked()
	}
	tokHash := s.vault.HashToken(trimmed)
	peer, err := s.peerRepo.FindByDeviceTokenHash(ctx, tokHash)
	if err != nil || peer == nil {
		return apperr.ClientTokenRevoked()
	}

	s.markPeerDisconnectedAndBroadcast(ctx, peer)
	return nil
}

func (s *NetworkService) markPeerDisconnectedAndBroadcast(ctx context.Context, peer *model.Peer) {
	discAt := time.Now().UTC()
	// Guard against cross-host NTP clock skew where Edge Agent handshake timestamp is slightly ahead of Server clock
	if peer.LastHandshakeAt != nil && peer.LastHandshakeAt.After(discAt) {
		discAt = *peer.LastHandshakeAt
	}
	_ = s.peerRepo.MarkPeerDisconnected(ctx, peer.ID, discAt)
	peer.DisconnectedAt = &discAt
	s.sse.ClearPeerRate(peer.ID)

	payload := map[string]any{
		"peer_id":    peer.ID,
		"network_id": peer.NetworkID,
		"online":     false,
		"rx_bps":     0,
		"tx_bps":     0,
	}
	s.sse.Publish("peer.offline", "/networks/"+peer.NetworkID, rbac.PrivPeerAudit, peer.UserID, payload)
	s.sse.Publish("peer.offline", "/system", rbac.PrivSysAudit, "", payload)
	if s.tsCoord != nil {
		s.tsCoord.NotifyNetworkChanged(peer.NetworkID)
	}
}

type ClientSyncOptions struct {
	CurrentVersion int
	TopologyHash   string
	TunnelActive   *bool
	DiscoKey       string
	Endpoints      []string
	ClientIP       string
}

func (s *NetworkService) SyncClientTunnel(
	ctx context.Context,
	rawDeviceToken string,
	opts ClientSyncOptions,
) (*ClientSyncResult, error) {
	trimmed := strings.TrimSpace(rawDeviceToken)
	if trimmed == "" {
		return nil, apperr.ClientTokenRevoked()
	}
	tokHash := s.vault.HashToken(trimmed)
	peer, err := s.peerRepo.FindByDeviceTokenHash(ctx, tokHash)
	if err != nil || peer == nil {
		return nil, apperr.ClientTokenRevoked()
	}

	net, err := s.networkRepo.FindByID(ctx, peer.NetworkID)
	if err != nil || net == nil {
		return nil, apperr.ClientTokenRevoked()
	}

	// Update Tailscale P2P metadata (DiscoKey, direct UDP endpoints, and live presence heartbeat) for NexusWAN clients.
	if net.DriverType == protocol.DriverHeadscale {
		meta := cloneMetaMap(peer.PeerMeta.Data)
		metaChanged := false

		if dk := strings.TrimSpace(opts.DiscoKey); dk != "" {
			if prevDK, _ := meta["disco_key"].(string); prevDK != dk {
				meta["disco_key"] = dk
				metaChanged = true
			}
		}

		routes, _ := s.networkRepo.ListRoutes(ctx, net.ID)
		excludedEndpointPfxs := collectOverlayExcludedPrefixes(net, routes)

		cleanEPs := make([]string, 0, len(opts.Endpoints))
		for _, rawEP := range opts.Endpoints {
			if ap, apErr := netip.ParseAddrPort(strings.TrimSpace(rawEP)); apErr == nil && isAllowedUnderlayEndpointAddr(ap, excludedEndpointPfxs) {
				cleanEPs = append(cleanEPs, ap.String())
			}
		}
		if len(cleanEPs) > 0 {
			prevEPs := extractPeerEndpointStrings(meta)
			if strings.Join(prevEPs, ",") != strings.Join(cleanEPs, ",") {
				meta["endpoints"] = cleanEPs
				peer.LastEndpoint = cleanEPs[0]
				metaChanged = true
			}
		} else if opts.ClientIP != "" && peer.LastEndpoint == "" {
			peer.LastEndpoint = opts.ClientIP
			metaChanged = true
		}

		isActive := opts.TunnelActive == nil || *opts.TunnelActive
		if isActive && peer.Status == model.PeerStatusActive {
			now := time.Now().UTC()
			needHandshakeRefresh := peer.LastHandshakeAt == nil || time.Since(*peer.LastHandshakeAt) > 25*time.Second || peer.DisconnectedAt != nil
			if metaChanged || needHandshakeRefresh {
				wasOnline := model.IsPeerOnline(peer)
				peer.LastHandshakeAt = &now
				peer.DisconnectedAt = nil
				peer.PeerMeta = model.NewJSONB(meta)
				_ = s.peerRepo.Save(ctx, peer)
				if !wasOnline {
					payload := map[string]any{
						"peer_id":           peer.ID,
						"network_id":        peer.NetworkID,
						"online":            true,
						"rx_bps":            0,
						"tx_bps":            0,
						"total_rx_bytes":    peer.TotalRxBytes,
						"total_tx_bytes":    peer.TotalTxBytes,
						"last_handshake_at": peer.LastHandshakeAt,
					}
					s.sse.Publish("peer.telemetry", "/networks/"+peer.NetworkID, rbac.PrivPeerAudit, peer.UserID, payload)
					s.sse.Publish("peer.online", "/system", rbac.PrivSysAudit, "", payload)
				}
				if metaChanged && s.tsCoord != nil {
					s.tsCoord.NotifyNetworkChangedExcept(net.ID, peer.ID)
				}
			}
		}
	}

	if opts.TunnelActive != nil {
		if !*opts.TunnelActive {
			if model.IsPeerOnline(peer) {
				s.markPeerDisconnectedAndBroadcast(ctx, peer)
				if net.DriverType == protocol.DriverHeadscale && s.tsCoord != nil {
					s.tsCoord.NotifyNetworkChangedExcept(net.ID, peer.ID)
				}
			}
		} else if peer.DisconnectedAt != nil {
			wasOnline := model.IsPeerOnline(peer)
			_ = s.peerRepo.ClearPeerDisconnected(ctx, peer.ID)
			peer.DisconnectedAt = nil
			if !wasOnline && model.IsPeerOnline(peer) {
				payload := map[string]any{
					"peer_id":           peer.ID,
					"network_id":        peer.NetworkID,
					"online":            true,
					"rx_bps":            0,
					"tx_bps":            0,
					"total_rx_bytes":    peer.TotalRxBytes,
					"total_tx_bytes":    peer.TotalTxBytes,
					"last_handshake_at": peer.LastHandshakeAt,
				}
				s.sse.Publish("peer.telemetry", "/networks/"+peer.NetworkID, rbac.PrivPeerAudit, peer.UserID, payload)
				s.sse.Publish("peer.online", "/system", rbac.PrivSysAudit, "", payload)
			}
		}
	}

	quota, _ := s.userRepo.GetQuota(ctx, peer.UserID)
	snapshot := s.buildClientQuotaSnapshot(peer, quota)

	// Do not disclose active mesh topology, real underlay peer endpoints, or decrypted PSK to
	// disabled/suspended devices or inactive networks/accounts.
	ownerInactive := s.checkOwnerTrafficAndExpiryOnly(ctx, peer.UserID) != nil
	if net.Status != model.NetworkStatusActive || peer.Status != model.PeerStatusActive || ownerInactive {
		if snapshot.Status == model.PeerStatusActive {
			snapshot.Status = model.PeerStatusDisabled
		}
		return &ClientSyncResult{
			UpToDate:      false,
			ConfigVersion: peer.ConfigVersion,
			Config:        nil,
			QuotaSnapshot: snapshot,
			LANPeers:      []LANPeerDirectoryEntry{},
		}, nil
	}

	// Build LAN peer directory when network is in mesh mode so friends can see online peers & ping IPs.
	lanPeers := make([]LANPeerDirectoryEntry, 0)
	if net.IsolationMode == model.IsolationMesh && peer.Status == model.PeerStatusActive {
		allPeers, _ := s.peerRepo.ListActiveByNetwork(ctx, net.ID)
		for i := range allPeers {
			p := &allPeers[i]
			online := model.IsPeerOnline(p)
			if !online && net.DriverType == protocol.DriverHeadscale && s.tsCoord != nil {
				online = s.tsCoord.isPeerStreamConnected(p.ID)
			}
			lanPeers = append(lanPeers, LANPeerDirectoryEntry{
				PeerID:       p.ID,
				Name:         p.Name,
				AssignedIPv4: p.AssignedIPv4,
				DeviceOS:     p.DeviceOS,
				Online:       online,
			})
		}
	}

	if net.DriverType != protocol.DriverHeadscale && opts.CurrentVersion >= peer.ConfigVersion {
		return &ClientSyncResult{
			UpToDate:      true,
			ConfigVersion: peer.ConfigVersion,
			QuotaSnapshot: snapshot,
			LANPeers:      lanPeers,
		}, nil
	}

	plainPSK := ""
	if peer.PresharedKeyEnc != "" {
		plainPSK, _ = s.vault.DecryptWithAAD(peer.PresharedKeyEnc, "peer:"+peer.ID)
	}
	cfg, err := s.buildClientTunnelConfig(ctx, net, peer, plainPSK)
	if err != nil {
		return nil, err
	}

	if net.DriverType == protocol.DriverHeadscale &&
		opts.CurrentVersion >= peer.ConfigVersion &&
		opts.TopologyHash != "" &&
		opts.TopologyHash == cfg.TopologyHash {
		return &ClientSyncResult{
			UpToDate:      true,
			ConfigVersion: peer.ConfigVersion,
			TopologyHash:  cfg.TopologyHash,
			QuotaSnapshot: snapshot,
			LANPeers:      lanPeers,
		}, nil
	}

	return &ClientSyncResult{
		UpToDate:      false,
		ConfigVersion: peer.ConfigVersion,
		TopologyHash:  cfg.TopologyHash,
		Config:        cfg,
		QuotaSnapshot: snapshot,
		LANPeers:      lanPeers,
	}, nil
}

// ============================================================================
// Internal Shared DRY Helpers (Single Source of Truth for IPAM, Quota & Tunnel Config)
// ============================================================================

type peerAllocParams struct {
	NetworkID       string
	OwnerUserID     string
	Name            string
	DeviceOS        string
	ClientMode      string
	PublicKey       string
	UsePresharedKey bool
	IssueDeviceTok  bool
	RequestedIPv4   string
}

func (s *NetworkService) allocateAndCreatePeer(
	ctx context.Context,
	params peerAllocParams,
) (*model.Peer, *model.UserQuota, string, string, error) {
	pubKey := strings.TrimSpace(params.PublicKey)
	if err := crypto.ValidateWireGuardKey(pubKey); err != nil {
		return nil, nil, "", "", apperr.BadRequest(err.Error())
	}
	name := strings.TrimSpace(params.Name)
	if len(name) < 1 || len(name) > 100 {
		return nil, nil, "", "", apperr.BadRequest("设备名称长度需在 1-100 字符之间")
	}

	var createdPeer *model.Peer
	var ownerQuota *model.UserQuota
	var plainPSK string
	var plainDeviceTok string

	err := s.store.WithinTx(ctx, func(txCtx context.Context) error {
		user, err := s.userRepo.FindByID(txCtx, params.OwnerUserID)
		if err != nil || user == nil {
			return apperr.NotFound("归属用户")
		}
		if user.Status != model.UserStatusActive {
			return apperr.Forbidden("归属用户账号已被停用")
		}

		quota, err := s.userRepo.GetQuotaForUpdate(txCtx, user.ID)
		if err != nil || quota == nil {
			return apperr.NotFound("用户配额")
		}
		now := time.Now().UTC()
		if quota.ExpiresAt != nil && !quota.ExpiresAt.After(now) {
			return apperr.AccountExpired()
		}
		if quota.TrafficLimitBytes > 0 && quota.TrafficUsedBytes >= quota.TrafficLimitBytes {
			return apperr.QuotaTrafficExhausted(quota.TrafficUsedBytes, quota.TrafficLimitBytes)
		}

		currentCount, err := s.peerRepo.CountByUserID(txCtx, user.ID)
		if err != nil {
			return err
		}
		if quota.MaxDevices > 0 && int(currentCount) >= quota.MaxDevices {
			return apperr.QuotaDeviceLimit(int(currentCount), quota.MaxDevices)
		}

		// Row-lock the parent Network to serialize concurrent IPAM and TC class allocations.
		lockedNet, err := s.networkRepo.LockByID(txCtx, params.NetworkID)
		if err != nil || lockedNet == nil {
			return apperr.NotFound("网络")
		}

		usedIPs, usedMinors, err := s.peerRepo.ListUsedAllocations(txCtx, lockedNet.ID)
		if err != nil {
			return err
		}
		assignedIP, err := ipam.AllocateIPv4(lockedNet.CIDRv4, usedIPs, params.RequestedIPv4)
		if err != nil {
			return err
		}
		tcMinor, err := ipam.AllocateTCClassMinor(usedMinors)
		if err != nil {
			return err
		}

		peerID := uuid.NewString()
		pskEnc := ""
		if params.UsePresharedKey {
			psk, pErr := crypto.GeneratePresharedKey()
			if pErr != nil {
				return pErr
			}
			plainPSK = psk
			pskEnc, err = s.vault.EncryptWithAAD(psk, "peer:"+peerID)
			if err != nil {
				return err
			}
		}

		var devTokHashPtr *string
		if params.IssueDeviceTok {
			dtPlain, dtErr := crypto.GeneratePlainRandomToken("nxwd_live_", 24)
			if dtErr != nil {
				return dtErr
			}
			dtHash := s.vault.HashToken(dtPlain)
			plainDeviceTok = dtPlain
			devTokHashPtr = &dtHash
		}

		devOS := strings.ToLower(strings.TrimSpace(params.DeviceOS))
		if devOS == "" {
			devOS = "unknown"
		}

		peer := &model.Peer{
			BaseUUIDModel:   model.BaseUUIDModel{ID: peerID},
			NetworkID:       lockedNet.ID,
			UserID:          user.ID,
			Name:            name,
			ClientMode:      params.ClientMode,
			DeviceOS:        devOS,
			PublicKey:       pubKey,
			PresharedKeyEnc: pskEnc,
			AssignedIPv4:    assignedIP,
			TCClassMinor:    tcMinor,
			DeviceTokenHash: devTokHashPtr,
			Status:          model.PeerStatusActive,
			ConfigVersion:   1,
		}
		if err := s.peerRepo.Create(txCtx, peer); err != nil {
			if repo.IsUniqueViolation(err) {
				return apperr.Conflict("注册设备失败：WireGuard 公钥或分配地址在该网络中已存在")
			}
			return apperr.Internal("创建设备记录失败", err)
		}

		createdPeer = peer
		ownerQuota = quota
		return nil
	})
	if err != nil {
		return nil, nil, "", "", apperr.From(err)
	}
	return createdPeer, ownerQuota, plainPSK, plainDeviceTok, nil
}

func (s *NetworkService) checkOwnerQuotaEligible(ctx context.Context, userID string) error {
	if err := s.checkOwnerTrafficAndExpiryOnly(ctx, userID); err != nil {
		return err
	}
	quota, _ := s.userRepo.GetQuota(ctx, userID)
	if quota == nil {
		return apperr.NotFound("用户配额")
	}
	cnt, _ := s.peerRepo.CountByUserID(ctx, userID)
	if quota.MaxDevices > 0 && int(cnt) >= quota.MaxDevices {
		return apperr.QuotaDeviceLimit(int(cnt), quota.MaxDevices)
	}
	return nil
}

func (s *NetworkService) checkOwnerTrafficAndExpiryOnly(ctx context.Context, userID string) error {
	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil || user == nil || user.Status != model.UserStatusActive {
		return apperr.Forbidden("账号不存在或已被禁用")
	}
	quota := user.Quota
	if quota == nil {
		return apperr.NotFound("用户配额")
	}
	if quota.ExpiresAt != nil && !quota.ExpiresAt.After(time.Now().UTC()) {
		return apperr.AccountExpired()
	}
	if quota.TrafficLimitBytes > 0 && quota.TrafficUsedBytes >= quota.TrafficLimitBytes {
		return apperr.QuotaTrafficExhausted(quota.TrafficUsedBytes, quota.TrafficLimitBytes)
	}
	return nil
}

func (s *NetworkService) buildTunnelTemplate(ctx context.Context, net *model.Network, peer *model.Peer, plainPSK string) (*TunnelTemplate, error) {
	_, maskBits, err := ipam.GatewayIPv4(net.CIDRv4)
	if err != nil {
		return nil, err
	}
	allowedIPs := []string{net.CIDRv4}
	if net.EnableNATExit {
		allowedIPs = []string{"0.0.0.0/0"}
	}
	routedSubnets := make([]string, 0)
	routes, _ := s.networkRepo.ListRoutes(ctx, net.ID)
	for _, rt := range routes {
		if rt.Enabled {
			// Record subnets for which this peer is designated as the LAN Subnet Router,
			// avoiding routing its own local LAN back into the tunnel while instructing its daemon to enable forwarding & NAT.
			if rt.ViaPeerID != nil && *rt.ViaPeerID == peer.ID {
				routedSubnets = append(routedSubnets, rt.DestinationCIDR)
				continue
			}
			if !net.EnableNATExit {
				allowedIPs = append(allowedIPs, rt.DestinationCIDR)
			}
		}
	}

	var pskPtr *string
	if plainPSK != "" {
		pskCopy := plainPSK
		pskPtr = &pskCopy
	}

	dns := net.DNSServers.Data
	if dns == nil {
		dns = []string{}
	}

	return &TunnelTemplate{
		Address:             []string{fmt.Sprintf("%s/%d", peer.AssignedIPv4, maskBits)},
		DNS:                 dns,
		MTU:                 net.MTU,
		ServerPublicKey:     net.ServerPublicKey,
		PresharedKey:        pskPtr,
		Endpoint:            net.PublicEndpoint,
		AllowedIPs:          allowedIPs,
		RoutedSubnets:       routedSubnets,
		PersistentKeepalive: 25,
	}, nil
}

func (s *NetworkService) buildClientTunnelConfig(ctx context.Context, net *model.Network, peer *model.Peer, plainPSK string) (*ClientTunnelConfig, error) {
	tpl, err := s.buildTunnelTemplate(ctx, net, peer, plainPSK)
	if err != nil {
		return nil, err
	}
	var cfg ClientTunnelConfig
	cfg.ConfigVersion = peer.ConfigVersion
	cfg.DriverType = string(net.DriverType)
	cfg.IsolationMode = net.IsolationMode
	cfg.NetworkID = net.ID
	cfg.NetworkName = net.Name
	if tpl.RoutedSubnets != nil {
		cfg.RoutedSubnets = tpl.RoutedSubnets
	} else {
		cfg.RoutedSubnets = []string{}
	}
	cfg.Interface.Addresses = tpl.Address
	cfg.Interface.DNS = tpl.DNS
	cfg.Interface.MTU = tpl.MTU
	cfg.Gateway.PublicKey = tpl.ServerPublicKey
	cfg.Gateway.PresharedKey = tpl.PresharedKey
	cfg.Gateway.Endpoint = tpl.Endpoint
	cfg.Gateway.AllowedIPs = tpl.AllowedIPs
	cfg.Gateway.PersistentKeepalive = tpl.PersistentKeepalive

	if net.DriverType == protocol.DriverHeadscale {
		node, _ := s.nodeRepo.FindByID(ctx, net.NodeID)
		fallbackHost := ""
		if node != nil {
			fallbackHost = node.PublicHost
		}
		host, port := parseEndpointHostPort(net.PublicEndpoint, fallbackHost, net.ListenPort)
		derpEndpoint := fmt.Sprintf("%s:%d", host, port)

		certSHA := ""
		if net.DriverMeta.Data != nil {
			certSHA, _ = net.DriverMeta.Data["derp_cert_sha256"].(string)
		}
		if certSHA == "" && s.tsCoord != nil {
			_ = s.tsCoord.buildNetworkDERPMap(ctx, net)
			if net.DriverMeta.Data != nil {
				certSHA, _ = net.DriverMeta.Data["derp_cert_sha256"].(string)
			}
		}

		cfg.DERPRelay = &ClientDERPRelaySpec{
			Endpoint:        derpEndpoint,
			CertSHA256:      certSHA,
			ServerPublicKey: net.ServerPublicKey,
		}

		activePeers, _ := s.peerRepo.ListActiveByNetwork(ctx, net.ID)
		routes, _ := s.networkRepo.ListRoutes(ctx, net.ID)
		fwRules, _ := s.networkRepo.ListFirewallRules(ctx, net.ID)

		routesByPeer := make(map[string][]string)
		for _, rt := range routes {
			if rt.Enabled && rt.ViaPeerID != nil && *rt.ViaPeerID != "" {
				routesByPeer[*rt.ViaPeerID] = append(routesByPeer[*rt.ViaPeerID], rt.DestinationCIDR)
			}
		}
		excludedEndpointPfxs := collectOverlayExcludedPrefixes(net, routes)

		meshPeers := make([]ClientMeshPeerSpec, 0, len(activePeers))
		type hashablePeer struct {
			PeerID     string   `json:"i"`
			PublicKey  string   `json:"k"`
			DiscoKey   string   `json:"d"`
			AssignedIP string   `json:"a"`
			AllowedIPs []string `json:"r"`
			Endpoints  []string `json:"e"`
		}
		hashPeers := make([]hashablePeer, 0, len(activePeers))

		for i := range activePeers {
			p := &activePeers[i]
			if p.ID == peer.ID {
				continue
			}
			allowed := []string{p.AssignedIPv4 + "/32"}
			if extra := routesByPeer[p.ID]; len(extra) > 0 {
				allowed = append(allowed, extra...)
			}
			dk, _ := p.PeerMeta.Data["disco_key"].(string)
			eps := filterUnderlayEndpointStrings(extractPeerEndpointStrings(p.PeerMeta.Data), excludedEndpointPfxs)
			online := model.IsPeerOnline(p)
			if !online && s.tsCoord != nil {
				online = s.tsCoord.isPeerStreamConnected(p.ID)
			}
			meshPeers = append(meshPeers, ClientMeshPeerSpec{
				PeerID:       p.ID,
				Name:         p.Name,
				PublicKey:    p.PublicKey,
				DiscoKey:     dk,
				AssignedIPv4: p.AssignedIPv4,
				AllowedIPs:   allowed,
				Endpoints:    eps,
				Online:       online,
			})
			hashPeers = append(hashPeers, hashablePeer{
				PeerID:     p.ID,
				PublicKey:  p.PublicKey,
				DiscoKey:   dk,
				AssignedIP: p.AssignedIPv4,
				AllowedIPs: allowed,
				Endpoints:  eps,
			})
		}
		cfg.MeshPeers = meshPeers
		cfg.FirewallRules = s.agentHub.CompileFirewallRuleSpecs(ctx, net.CIDRv4, activePeers, fwRules)

		hashPayload, _ := json.Marshal(struct {
			Ver       int                                `json:"v"`
			Iso       string                             `json:"iso"`
			Addrs     []string                           `json:"addr"`
			DNS       []string                           `json:"dns"`
			MTU       int                                `json:"mtu"`
			Allowed   []string                           `json:"allow"`
			Routed    []string                           `json:"routed"`
			DERP      *ClientDERPRelaySpec               `json:"derp"`
			Peers     []hashablePeer                     `json:"peers"`
			Firewall  []protocol.DesiredFirewallRuleSpec `json:"fw"`
		}{
			Ver:      cfg.ConfigVersion,
			Iso:      cfg.IsolationMode,
			Addrs:    cfg.Interface.Addresses,
			DNS:      cfg.Interface.DNS,
			MTU:      cfg.Interface.MTU,
			Allowed:  cfg.Gateway.AllowedIPs,
			Routed:   cfg.RoutedSubnets,
			DERP:     cfg.DERPRelay,
			Peers:    hashPeers,
			Firewall: cfg.FirewallRules,
		})
		sum := sha256.Sum256(hashPayload)
		cfg.TopologyHash = hex.EncodeToString(sum[:12])
	}

	return &cfg, nil
}

func extractPeerEndpointStrings(meta map[string]any) []string {
	if meta == nil {
		return nil
	}
	var out []string
	if rawSlice, ok := meta["endpoints"].([]any); ok {
		for _, item := range rawSlice {
			if s, isStr := item.(string); isStr && s != "" {
				out = append(out, s)
			}
		}
	} else if strSlice, ok := meta["endpoints"].([]string); ok {
		for _, s := range strSlice {
			if s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// collectOverlayExcludedPrefixes gathers virtual/non-routable IPv4 prefixes (the overlay CIDR itself,
// CGNAT 100.64/10, link-local 169.254/16, Fake-IP 198.18/15, and loopback 127/8) that must never be
// advertised as outer P2P Disco endpoints. Physical LAN subnet routes (e.g. 192.168.100.0/24) are
// intentionally NOT excluded here so single-NIC Subnet Routers remain directly reachable over P2P UDP
// (clients protect outer UDP sockets via IP_BOUND_IF / SO_BINDTODEVICE / VpnService.protect + loop guard).
func collectOverlayExcludedPrefixes(netModel *model.Network, _ []model.Route) []netip.Prefix {
	pfxs := []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("127.0.0.0/8"),
	}
	if netModel != nil {
		if overlayPfx, err := netip.ParsePrefix(strings.TrimSpace(netModel.CIDRv4)); err == nil && overlayPfx.Bits() > 0 {
			pfxs = append(pfxs, overlayPfx.Masked())
		}
	}
	return pfxs
}

func isAllowedUnderlayEndpointAddr(ap netip.AddrPort, excluded []netip.Prefix) bool {
	if !ap.IsValid() || ap.Port() == 0 {
		return false
	}
	addr := ap.Addr().Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return false
	}
	if addr.Is4() {
		for _, pfx := range excluded {
			if pfx.Contains(addr) {
				return false
			}
		}
	}
	return true
}

func filterUnderlayEndpointStrings(raw []string, excluded []netip.Prefix) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if ap, err := netip.ParseAddrPort(strings.TrimSpace(s)); err == nil && isAllowedUnderlayEndpointAddr(ap, excluded) {
			out = append(out, ap.String())
		}
	}
	return out
}

func (s *NetworkService) buildClientEnrollResult(
	ctx context.Context,
	net *model.Network,
	peer *model.Peer,
	quota *model.UserQuota,
	plainPSK string,
	plainDevTok string,
) (*ClientEnrollResult, error) {
	cfg, err := s.buildClientTunnelConfig(ctx, net, peer, plainPSK)
	if err != nil {
		return nil, err
	}
	return &ClientEnrollResult{
		PeerID:          peer.ID,
		DeviceToken:     plainDevTok,
		SyncIntervalSec: 10,
		Config:          *cfg,
		QuotaSnapshot:   s.buildClientQuotaSnapshot(peer, quota),
	}, nil
}

func (s *NetworkService) buildClientQuotaSnapshot(peer *model.Peer, quota *model.UserQuota) ClientQuotaSnapshot {
	up, down := model.EffectivePeerRates(peer, quota)
	var used, limit int64
	var exp *time.Time
	if quota != nil {
		used = quota.TrafficUsedBytes
		limit = quota.TrafficLimitBytes
		exp = quota.ExpiresAt
	}
	return ClientQuotaSnapshot{
		Status:            peer.Status,
		RateUpKbps:        up,
		RateDownKbps:      down,
		TrafficUsedBytes:  used,
		TrafficLimitBytes: limit,
		ExpiresAt:         exp,
	}
}

func (s *NetworkService) buildNetworkView(ctx context.Context, subject rbac.Subject, net *model.Network) (*NetworkView, error) {
	peers, _ := s.peerRepo.ListAllLightForStats(ctx, []string{net.ID})
	onlineCnt := 0
	for i := range peers {
		if model.IsPeerOnline(&peers[i]) {
			onlineCnt++
		}
	}
	return s.buildNetworkViewWithCounts(subject, net, len(peers), onlineCnt), nil
}

func (s *NetworkService) buildNetworkViewWithCounts(subject rbac.Subject, net *model.Network, peerCnt, onlineCnt int) *NetworkView {
	gwIP, _, _ := ipam.GatewayIPv4(net.CIDRv4)
	caps, _ := protocol.CapabilitiesForDriver(net.DriverType)
	effPrivs := s.rbacEngine.Resolve(subject, "/networks/"+net.ID).SortedSlice()

	netCopy := *net
	if netCopy.DriverMeta.Data != nil {
		cleanMeta := make(map[string]any, len(netCopy.DriverMeta.Data))
		for k, v := range netCopy.DriverMeta.Data {
			if k == "derp_key_enc" || k == "derp_cert_pem" {
				continue
			}
			cleanMeta[k] = v
		}
		netCopy.DriverMeta = model.NewJSONB(cleanMeta)
	}

	return &NetworkView{
		Network:             netCopy,
		GatewayIPv4:         gwIP,
		Capabilities:        caps,
		EffectivePrivileges: effPrivs,
		PeerCount:           peerCnt,
		OnlinePeerCount:     onlineCnt,
		NodeConnected:       s.agentHub.IsNodeConnected(net.NodeID),
	}
}

func (s *NetworkService) buildPeerView(peer *model.Peer, quota *model.UserQuota) PeerView {
	up, down := model.EffectivePeerRates(peer, quota)
	online := model.IsPeerOnline(peer)
	var rxBps, txBps int64
	if online {
		rxBps, txBps = s.sse.GetPeerRate(peer.ID)
	}
	return PeerView{
		Peer:                  *peer,
		EffectiveRateUpKbps:   up,
		EffectiveRateDownKbps: down,
		RxBps:                 rxBps,
		TxBps:                 txBps,
		Online:                online,
	}
}

// EnsureNetworkDERPCert loads or atomically generates/renews (<30d remaining) the self-signed DERP TLS
// certificate for a Tailscale network under a row-level FOR UPDATE lock to prevent concurrent cert desync.
func (s *NetworkService) EnsureNetworkDERPCert(ctx context.Context, netModel *model.Network, host string) (sha256Hex string, rotated bool) {
	if netModel == nil {
		return "", false
	}
	if meta := netModel.DriverMeta.Data; meta != nil {
		existingCert, _ := meta["derp_cert_pem"].(string)
		existingKeyEnc, _ := meta["derp_key_enc"].(string)
		if existingCert != "" && existingKeyEnc != "" {
			if shaHex, expAt, err := crypto.ParseDERPCertInfo(existingCert); err == nil && time.Until(expAt) > 30*24*time.Hour {
				if decKey, decErr := s.vault.DecryptWithAAD(existingKeyEnc, "derp:"+netModel.ID); decErr == nil && decKey != "" {
					return shaHex, false
				}
			}
		}
	}

	var outSHA string
	var didRotate bool
	_ = s.store.WithinTx(ctx, func(txCtx context.Context) error {
		lockedNet, err := s.networkRepo.LockByID(txCtx, netModel.ID)
		if err != nil || lockedNet == nil {
			return err
		}
		meta := cloneMetaMap(lockedNet.DriverMeta.Data)
		existingCert, _ := meta["derp_cert_pem"].(string)
		existingKeyEnc, _ := meta["derp_key_enc"].(string)
		if existingCert != "" && existingKeyEnc != "" {
			if shaHex, expAt, err := crypto.ParseDERPCertInfo(existingCert); err == nil && time.Until(expAt) > 30*24*time.Hour {
				if decKey, decErr := s.vault.DecryptWithAAD(existingKeyEnc, "derp:"+lockedNet.ID); decErr == nil && decKey != "" {
					outSHA = shaHex
					netModel.DriverMeta = lockedNet.DriverMeta
					return nil
				}
			}
		}

		certPEM, keyPEM, shaHex, _, genErr := crypto.GenerateSelfSignedDERPCert(host)
		if genErr != nil {
			return genErr
		}
		keyEnc, encErr := s.vault.EncryptWithAAD(keyPEM, "derp:"+lockedNet.ID)
		if encErr != nil {
			return encErr
		}
		meta["derp_cert_pem"] = certPEM
		meta["derp_key_enc"] = keyEnc
		meta["derp_cert_sha256"] = shaHex
		lockedNet.DriverMeta = model.NewJSONB(meta)
		if err := s.networkRepo.Save(txCtx, lockedNet); err != nil {
			return err
		}
		netModel.DriverMeta = lockedNet.DriverMeta
		outSHA = shaHex
		didRotate = true
		return nil
	})
	return outSHA, didRotate
}

func validateFirewallSelector(sel string) error {
	s := strings.TrimSpace(sel)
	switch {
	case strings.EqualFold(s, "all") || s == "*" || strings.EqualFold(s, "network"):
		return nil
	case strings.HasPrefix(s, "peer:"):
		if _, err := uuid.Parse(strings.TrimSpace(strings.TrimPrefix(s, "peer:"))); err != nil {
			return fmt.Errorf("peer:<uuid> 格式错误")
		}
		return nil
	case strings.HasPrefix(s, "user:"):
		if _, err := uuid.Parse(strings.TrimSpace(strings.TrimPrefix(s, "user:"))); err != nil {
			return fmt.Errorf("user:<uuid> 格式错误")
		}
		return nil
	case strings.HasPrefix(s, "group:"):
		if _, err := uuid.Parse(strings.TrimSpace(strings.TrimPrefix(s, "group:"))); err != nil {
			return fmt.Errorf("group:<uuid> 格式错误")
		}
		return nil
	default:
		if pfx, err := netip.ParsePrefix(s); err == nil && pfx.Addr().Is4() {
			return nil
		}
		if addr, err := netip.ParseAddr(s); err == nil && addr.Is4() {
			return nil
		}
		return fmt.Errorf("仅支持 all、network、peer:<id>、user:<id>、group:<id> 或有效 IPv4 地址/网段 (%s)", s)
	}
}

func cleanDNSList(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			out = append(out, addr.String())
		}
	}
	if len(out) == 0 {
		return []string{"223.5.5.5", "1.1.1.1"}
	}
	return out
}
