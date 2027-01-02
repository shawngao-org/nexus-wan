package service

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/agenthub"
	"github.com/nexuswan/nexuswan/server/internal/config"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"github.com/nexuswan/nexuswan/server/internal/repo"
)

type NodeDeployCommands struct {
	ServerBaseURL   string `json:"server_base_url"`
	ServerStreamURL string `json:"server_stream_url"`
	NodeToken       string `json:"node_token"`
	AgentImage      string `json:"agent_image"`
	UDPPortRange    string `json:"udp_port_range"`
	DockerRun       string `json:"docker_run"`
	DockerCompose   string `json:"docker_compose"`
}

type NodeView struct {
	model.GatewayNode
	Connected    bool  `json:"connected"`
	NetworkCount int64 `json:"network_count"`
}

type CreateNodeResult struct {
	Node   NodeView           `json:"node"`
	Deploy NodeDeployCommands `json:"deploy"`
}

type CreateNodeInput struct {
	Name              string   `json:"name" binding:"required"`
	Region            string   `json:"region"`
	PublicHost        string   `json:"public_host" binding:"required"`
	TrafficMultiplier *float64 `json:"traffic_multiplier"`
}

type UpdateNodeInput struct {
	Name              *string  `json:"name"`
	Region            *string  `json:"region"`
	PublicHost        *string  `json:"public_host"`
	TrafficMultiplier *float64 `json:"traffic_multiplier"`
	Status            *string  `json:"status"` // online | offline | draining
}

type NodeService struct {
	cfg         *config.Config
	nodeRepo    *repo.NodeRepo
	networkRepo *repo.NetworkRepo
	rbacRepo    *repo.RBACRepo
	rbacEngine  *rbac.Engine
	vault       *crypto.Vault
	authSvc     *AuthService
	systemSvc   *SystemService
	agentHub    *agenthub.Hub
	audit       *AuditRecorder
}

func NewNodeService(
	cfg *config.Config,
	nodeRepo *repo.NodeRepo,
	networkRepo *repo.NetworkRepo,
	rbacRepo *repo.RBACRepo,
	rbacEngine *rbac.Engine,
	vault *crypto.Vault,
	authSvc *AuthService,
	systemSvc *SystemService,
	agentHub *agenthub.Hub,
	audit *AuditRecorder,
) *NodeService {
	return &NodeService{
		cfg:         cfg,
		nodeRepo:    nodeRepo,
		networkRepo: networkRepo,
		rbacRepo:    rbacRepo,
		rbacEngine:  rbacEngine,
		vault:       vault,
		authSvc:     authSvc,
		systemSvc:   systemSvc,
		agentHub:    agentHub,
		audit:       audit,
	}
}

func (s *NodeService) ListNodes(ctx context.Context, subject rbac.Subject) ([]NodeView, error) {
	nodes, err := s.nodeRepo.ListNodes(ctx)
	if err != nil {
		return nil, apperr.Internal("查询边缘节点列表失败", err)
	}
	visible := make([]model.GatewayNode, 0, len(nodes))
	nodeIDs := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if !s.rbacEngine.Has(subject, "/nodes/"+n.ID, rbac.PrivNodeAudit) {
			continue
		}
		visible = append(visible, n)
		nodeIDs = append(nodeIDs, n.ID)
	}
	netCounts, _ := s.networkRepo.CountByNodeIDs(ctx, nodeIDs)
	views := make([]NodeView, len(visible))
	for i, n := range visible {
		views[i] = NodeView{
			GatewayNode:  n,
			Connected:    s.agentHub.IsNodeConnected(n.ID),
			NetworkCount: netCounts[n.ID],
		}
	}
	return views, nil
}

func (s *NodeService) GetNode(ctx context.Context, nodeID string) (*NodeView, error) {
	node, err := s.nodeRepo.FindByID(ctx, nodeID)
	if err != nil || node == nil {
		return nil, apperr.NotFound("边缘节点")
	}
	netCnt, _ := s.networkRepo.CountByNodeID(ctx, node.ID)
	return &NodeView{
		GatewayNode:  *node,
		Connected:    s.agentHub.IsNodeConnected(node.ID),
		NetworkCount: netCnt,
	}, nil
}

func (s *NodeService) CreateNode(ctx context.Context, actor Actor, in CreateNodeInput) (*CreateNodeResult, error) {
	name := strings.TrimSpace(in.Name)
	host := strings.TrimSpace(in.PublicHost)
	if len(name) < 2 || len(name) > 64 || strings.ContainsAny(name, "\r\n\t") {
		return nil, apperr.BadRequest("节点名称长度需在 2-64 字符之间且不含控制字符")
	}
	if host == "" || strings.ContainsAny(host, " \r\n\t\"'`\\;$&|<>") {
		return nil, apperr.BadRequest("必须填写合法的节点公网连接域名或 IP")
	}

	mult := 1.0
	if in.TrafficMultiplier != nil {
		if *in.TrafficMultiplier < 0 || *in.TrafficMultiplier > 100 {
			return nil, apperr.BadRequest("流量计费倍率需在 0 到 100 之间")
		}
		mult = *in.TrafficMultiplier
	}
	region := strings.TrimSpace(in.Region)
	if strings.ContainsAny(region, "\r\n\t") {
		return nil, apperr.BadRequest("地域标识不能包含控制字符")
	}
	if region == "" {
		region = "default"
	}

	nodeID := uuid.NewString()
	plainToken, tokenHash, authKeyEnc, err := s.generateProtectedNodeCredentials(nodeID)
	if err != nil {
		return nil, err
	}

	node := &model.GatewayNode{
		BaseUUIDModel:     model.BaseUUIDModel{ID: nodeID},
		Name:              name,
		Region:            region,
		PublicHost:        host,
		AgentTokenHash:    tokenHash,
		AgentAuthKeyEnc:   authKeyEnc,
		TrafficMultiplier: mult,
		Status:            model.NodeStatusPending,
		DesiredRevision:   1,
	}
	if err := s.nodeRepo.CreateNode(ctx, node); err != nil {
		if repo.IsUniqueViolation(err) {
			return nil, apperr.Conflict("同名边缘节点已存在")
		}
		return nil, apperr.Internal("创建边缘节点失败", err)
	}

	s.audit.Record(ctx, actor, "node.create", "/nodes/"+node.ID, node.ID, "注册新边缘网关节点 "+node.Name, nil)
	return &CreateNodeResult{
		Node: NodeView{
			GatewayNode: *node,
			Connected:   false,
		},
		Deploy: s.buildDeployCommands(ctx, node.Name, plainToken),
	}, nil
}

func (s *NodeService) UpdateNode(ctx context.Context, actor Actor, nodeID string, in UpdateNodeInput) (*NodeView, error) {
	node, err := s.nodeRepo.FindByID(ctx, nodeID)
	if err != nil || node == nil {
		return nil, apperr.NotFound("边缘节点")
	}

	if in.Name != nil && strings.TrimSpace(*in.Name) != "" {
		cleanName := strings.TrimSpace(*in.Name)
		if len(cleanName) < 2 || len(cleanName) > 64 || strings.ContainsAny(cleanName, "\r\n\t") {
			return nil, apperr.BadRequest("节点名称长度需在 2-64 字符之间且不含控制字符")
		}
		node.Name = cleanName
	}
	if in.Region != nil && strings.TrimSpace(*in.Region) != "" {
		cleanRegion := strings.TrimSpace(*in.Region)
		if strings.ContainsAny(cleanRegion, "\r\n\t") {
			return nil, apperr.BadRequest("地域标识不能包含控制字符")
		}
		node.Region = cleanRegion
	}
	if in.PublicHost != nil && strings.TrimSpace(*in.PublicHost) != "" {
		cleanHost := strings.TrimSpace(*in.PublicHost)
		if strings.ContainsAny(cleanHost, " \r\n\t\"'`\\;$&|<>") {
			return nil, apperr.BadRequest("节点公网连接域名或 IP 包含非法字符")
		}
		node.PublicHost = cleanHost
	}
	if in.TrafficMultiplier != nil {
		if *in.TrafficMultiplier < 0 || *in.TrafficMultiplier > 100 {
			return nil, apperr.BadRequest("流量计费倍率需在 0 到 100 之间")
		}
		node.TrafficMultiplier = *in.TrafficMultiplier
	}
	if in.Status != nil {
		switch *in.Status {
		case model.NodeStatusDraining:
			node.Status = model.NodeStatusDraining
		case model.NodeStatusOnline, model.NodeStatusOffline:
			if s.agentHub.IsNodeConnected(node.ID) {
				node.Status = model.NodeStatusOnline
			} else {
				node.Status = model.NodeStatusOffline
			}
		default:
			return nil, apperr.BadRequest("无效的节点状态")
		}
	}

	if err := s.nodeRepo.SaveNode(ctx, node); err != nil {
		if repo.IsUniqueViolation(err) {
			return nil, apperr.Conflict("更新边缘节点失败，名称可能冲突")
		}
		return nil, apperr.Internal("更新边缘节点失败", err)
	}
	s.audit.Record(ctx, actor, "node.update", "/nodes/"+node.ID, node.ID, "更新边缘节点配置 "+node.Name, nil)
	return s.GetNode(ctx, node.ID)
}

func (s *NodeService) RotateNodeToken(ctx context.Context, actor Actor, nodeID string) (*NodeDeployCommands, error) {
	node, err := s.nodeRepo.FindByID(ctx, nodeID)
	if err != nil || node == nil {
		return nil, apperr.NotFound("边缘节点")
	}
	plainToken, tokenHash, authKeyEnc, err := s.generateProtectedNodeCredentials(node.ID)
	if err != nil {
		return nil, err
	}
	node.AgentTokenHash = tokenHash
	node.AgentAuthKeyEnc = authKeyEnc
	if err := s.nodeRepo.SaveNode(ctx, node); err != nil {
		return nil, apperr.Internal("保存新节点凭证失败", err)
	}

	s.agentHub.DisconnectNode(node.ID)
	s.audit.Record(ctx, actor, "node.rotate_token", "/nodes/"+node.ID, node.ID, "轮换边缘节点接入 Token", nil)
	cmds := s.buildDeployCommands(ctx, node.Name, plainToken)
	return &cmds, nil
}

func (s *NodeService) DeleteNode(ctx context.Context, actor Actor, nodeID string) error {
	node, err := s.nodeRepo.FindByID(ctx, nodeID)
	if err != nil || node == nil {
		return apperr.NotFound("边缘节点")
	}
	netCount, err := s.networkRepo.CountByNodeID(ctx, nodeID)
	if err != nil {
		return apperr.Internal("检查节点挂载网络失败", err)
	}
	if netCount > 0 {
		return apperr.Conflict(fmt.Sprintf("节点 %s 下仍挂载有 %d 个网络实例，请先迁移或删除关联网络", node.Name, netCount))
	}

	s.agentHub.DisconnectNode(nodeID)
	_ = s.rbacRepo.DeleteACLGrantsByPathPrefix(ctx, "/nodes/"+nodeID)
	if err := s.nodeRepo.DeleteNode(ctx, nodeID); err != nil {
		return apperr.Internal("删除边缘节点失败", err)
	}
	_ = s.authSvc.ReloadRBACEngine(ctx)
	s.audit.Record(ctx, actor, "node.delete", "/nodes", nodeID, "移除边缘网关节点 "+node.Name, nil)
	return nil
}

// ResolveAgentForHandshake looks up a GatewayNode by its public HKDF lookupID (X-Node-ID)
// and decrypts its AAD-bound 32-byte authPSK for mutual X25519 ECDH challenge-response.
func (s *NodeService) ResolveAgentForHandshake(ctx context.Context, lookupID string) (*model.GatewayNode, []byte, error) {
	trimmed := strings.TrimSpace(lookupID)
	if trimmed == "" {
		return nil, nil, apperr.Unauthorized("缺少 X-Node-ID 节点标识")
	}
	hash := s.vault.HashToken(trimmed)
	node, err := s.nodeRepo.FindByTokenHash(ctx, hash)
	if err != nil || node == nil {
		return nil, nil, apperr.Unauthorized("节点凭证无效或已被轮换")
	}
	pskHex, err := s.vault.DecryptWithAAD(node.AgentAuthKeyEnc, "node:"+node.ID)
	if err != nil {
		return nil, nil, apperr.Unauthorized("节点认证密钥校验失败")
	}
	authPSK, err := hex.DecodeString(pskHex)
	if err != nil || len(authPSK) != 32 {
		return nil, nil, apperr.Unauthorized("节点认证密钥损坏")
	}
	return node, authPSK, nil
}

func (s *NodeService) generateProtectedNodeCredentials(nodeID string) (plainToken, lookupHash, authKeyEnc string, err error) {
	plainToken, err = crypto.GeneratePlainRandomToken("nxwn_", 24)
	if err != nil {
		return "", "", "", apperr.Internal("生成节点凭证失败", err)
	}
	lookupID, authPSK, err := crypto.DeriveNodeTokenKeys(plainToken)
	if err != nil {
		return "", "", "", apperr.Internal("派生节点认证密钥失败", err)
	}
	lookupHash = s.vault.HashToken(lookupID)
	authKeyEnc, err = s.vault.EncryptWithAAD(hex.EncodeToString(authPSK), "node:"+nodeID)
	if err != nil {
		return "", "", "", apperr.Internal("加密节点认证密钥失败", err)
	}
	return plainToken, lookupHash, authKeyEnc, nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func (s *NodeService) buildDeployCommands(ctx context.Context, nodeName, plainToken string) NodeDeployCommands {
	baseURL := s.cfg.PublicServerURL
	agentImage := s.cfg.AgentDockerImage
	portRange := protocol.DefaultAgentUDPPortRange

	if s.systemSvc != nil {
		if settings, err := s.systemSvc.GetSettings(ctx); err == nil && settings != nil {
			if settings.AgentServerURL != "" {
				baseURL = settings.AgentServerURL
			} else if settings.PublicServerURL != "" {
				baseURL = settings.PublicServerURL
			}
			if settings.AgentDockerImage != "" {
				agentImage = settings.AgentDockerImage
			}
			if settings.AgentUDPPortRange != "" {
				portRange = settings.AgentUDPPortRange
			}
		}
	}

	streamURL := BuildAgentStreamURL(baseURL)
	safeCommentName := strings.NewReplacer("\r", " ", "\n", " ").Replace(nodeName)

	dockerRun := fmt.Sprintf(
		"docker run -d --name nexuswan-agent --restart unless-stopped \\\n"+
			"  --cap-add NET_ADMIN --cap-add NET_RAW \\\n"+
			"  --device /dev/net/tun:/dev/net/tun \\\n"+
			"  --sysctl net.ipv4.ip_forward=1 \\\n"+
			"  --sysctl net.ipv4.conf.all.src_valid_mark=1 \\\n"+
			"  -p %s:%s/udp \\\n"+
			"  -p %s:%s/tcp \\\n"+
			"  -v nexuswan_agent_state:/var/lib/nexuswan-agent \\\n"+
			"  -e NEXUS_SERVER_URL=%s \\\n"+
			"  -e NEXUS_NODE_TOKEN=%s \\\n"+
			"  %s",
		portRange, portRange, portRange, portRange,
		shellSingleQuote(streamURL),
		shellSingleQuote(plainToken),
		shellSingleQuote(agentImage),
	)

	dockerCompose := fmt.Sprintf(
		"# NexusWAN Edge Agent (%s)\n"+
			"services:\n"+
			"  nexuswan-agent:\n"+
			"    image: %q\n"+
			"    container_name: nexuswan-agent\n"+
			"    restart: unless-stopped\n"+
			"    cap_add: [NET_ADMIN, NET_RAW]\n"+
			"    devices:\n"+
			"      - /dev/net/tun:/dev/net/tun\n"+
			"    sysctls:\n"+
			"      - net.ipv4.ip_forward=1\n"+
			"      - net.ipv4.conf.all.src_valid_mark=1\n"+
			"    ports:\n"+
			"      - \"%s:%s/udp\"\n"+
			"      - \"%s:%s/tcp\"\n"+
			"    volumes:\n"+
			"      - agent_state:/var/lib/nexuswan-agent\n"+
			"    environment:\n"+
			"      NEXUS_SERVER_URL: %q\n"+
			"      NEXUS_NODE_TOKEN: %q\n"+
			"volumes:\n"+
			"  agent_state:\n",
		safeCommentName, agentImage, portRange, portRange, portRange, portRange, streamURL, plainToken,
	)

	return NodeDeployCommands{
		ServerBaseURL:   baseURL,
		ServerStreamURL: streamURL,
		NodeToken:       plainToken,
		AgentImage:      agentImage,
		UDPPortRange:    portRange,
		DockerRun:       dockerRun,
		DockerCompose:   dockerCompose,
	}
}
