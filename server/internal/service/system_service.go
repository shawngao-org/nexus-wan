package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
	"github.com/nexuswan/nexuswan/server/internal/agenthub"
	"github.com/nexuswan/nexuswan/server/internal/config"
	"github.com/nexuswan/nexuswan/server/internal/engine"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"github.com/nexuswan/nexuswan/server/internal/repo"
	"github.com/nexuswan/nexuswan/server/internal/ssehub"
)

const (
	settingKeyPublicServerURL   = "public_server_url"
	settingKeyAgentServerURL    = "agent_server_url"
	settingKeyAgentDockerImage  = "agent_docker_image"
	settingKeyAgentUDPPortRange = "agent_udp_port_range"
	settingKeyClientDownloads   = "client_downloads_config"
	settingKeySiteBranding      = "site_branding_config"
)

type ClientDownloadItem struct {
	ID       string `json:"id"`
	Platform string `json:"platform"` // linux | windows | macos | android
	Variant  string `json:"variant"`  // debian_ubuntu | openwrt | installer
	Arch     string `json:"arch"`
	Label    string `json:"label"`
	Format   string `json:"format"`
	Version  string `json:"version"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256,omitempty"`
}

type ClientDownloadsConfig struct {
	Version           string               `json:"version"`
	DockerClientImage string               `json:"docker_client_image"`
	Items             []ClientDownloadItem `json:"items"`
}

type ClientDownloadItemUpdate struct {
	ID      string `json:"id" binding:"required"`
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

type ClientDownloadsUpdateInput struct {
	Version           *string                    `json:"version"`
	DockerClientImage *string                    `json:"docker_client_image"`
	Items             []ClientDownloadItemUpdate `json:"items"`
}

var (
	udpPortRangeRegex       = regexp.MustCompile(`^\d{2,5}(-\d{2,5})?$`)
	validContainerImageRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/@:-]{0,254}$`)
)

type SystemSettings struct {
	PublicServerURL   string `json:"public_server_url"`
	AgentServerURL    string `json:"agent_server_url"`
	AgentDockerImage  string `json:"agent_docker_image"`
	AgentUDPPortRange string `json:"agent_udp_port_range"`
}

type SystemSettingsUpdateInput struct {
	PublicServerURL   *string `json:"public_server_url"`
	AgentServerURL    *string `json:"agent_server_url"`
	AgentDockerImage  *string `json:"agent_docker_image"`
	AgentUDPPortRange *string `json:"agent_udp_port_range"`
}

type ClusterOverview struct {
	TotalNodes      int   `json:"total_nodes"`
	OnlineNodes     int   `json:"online_nodes"`
	TotalNetworks   int   `json:"total_networks"`
	ActiveNetworks  int   `json:"active_networks"`
	TotalPeers      int   `json:"total_peers"`
	OnlinePeers     int   `json:"online_peers"`
	SuspendedPeers  int   `json:"suspended_peers"`
	TotalUsers      int64 `json:"total_users"`
	ClusterRxBps    int64 `json:"cluster_rx_bps"`
	ClusterTxBps    int64 `json:"cluster_tx_bps"`
}

type WebhookUpsertInput struct {
	Name    string   `json:"name" binding:"required"`
	URL     string   `json:"url" binding:"required"`
	Secret  string   `json:"secret"`
	Events  []string `json:"events" binding:"required"`
	Enabled *bool    `json:"enabled"`
}

type SystemService struct {
	cfg         *config.Config
	nodeRepo    *repo.NodeRepo
	networkRepo *repo.NetworkRepo
	peerRepo    *repo.PeerRepo
	userRepo    *repo.UserRepo
	sysRepo     *repo.SystemRepo
	vault       *crypto.Vault
	agentHub    *agenthub.Hub
	sse         *ssehub.Hub
	webhooks    *engine.WebhookDispatcher
	audit       *AuditRecorder
}

func NewSystemService(
	cfg *config.Config,
	nodeRepo *repo.NodeRepo,
	networkRepo *repo.NetworkRepo,
	peerRepo *repo.PeerRepo,
	userRepo *repo.UserRepo,
	sysRepo *repo.SystemRepo,
	vault *crypto.Vault,
	agentHub *agenthub.Hub,
	sse *ssehub.Hub,
	webhooks *engine.WebhookDispatcher,
	audit *AuditRecorder,
) *SystemService {
	return &SystemService{
		cfg:         cfg,
		nodeRepo:    nodeRepo,
		networkRepo: networkRepo,
		peerRepo:    peerRepo,
		userRepo:    userRepo,
		sysRepo:     sysRepo,
		vault:       vault,
		agentHub:    agentHub,
		sse:         sse,
		webhooks:    webhooks,
		audit:       audit,
	}
}

func (s *SystemService) GetSettings(ctx context.Context) (*SystemSettings, error) {
	stored, err := s.sysRepo.GetSettingsMap(ctx)
	if err != nil {
		return nil, apperr.Internal("读取系统配置失败", err)
	}

	pubURL := strings.TrimSpace(stored[settingKeyPublicServerURL])
	if pubURL == "" {
		pubURL = s.cfg.PublicServerURL
	}
	agentURL := strings.TrimSpace(stored[settingKeyAgentServerURL])
	img := strings.TrimSpace(stored[settingKeyAgentDockerImage])
	if img == "" {
		img = s.cfg.AgentDockerImage
	}
	portRange := strings.TrimSpace(stored[settingKeyAgentUDPPortRange])
	if portRange == "" {
		portRange = protocol.DefaultAgentUDPPortRange
	}

	return &SystemSettings{
		PublicServerURL:   pubURL,
		AgentServerURL:    agentURL,
		AgentDockerImage:  img,
		AgentUDPPortRange: portRange,
	}, nil
}

func (s *SystemService) UpdateSettings(ctx context.Context, actor Actor, in SystemSettingsUpdateInput) (*SystemSettings, error) {
	current, err := s.GetSettings(ctx)
	if err != nil {
		return nil, err
	}

	updates := make(map[string]string)

	if in.PublicServerURL != nil {
		norm, err := normalizeBaseEndpoint(*in.PublicServerURL, false)
		if err != nil {
			return nil, apperr.BadRequest("控制端对外地址无效: " + err.Error())
		}
		if norm == "" {
			return nil, apperr.BadRequest("控制端对外地址不能为空")
		}
		updates[settingKeyPublicServerURL] = norm
		current.PublicServerURL = norm
	}

	if in.AgentServerURL != nil {
		trimmed := strings.TrimSpace(*in.AgentServerURL)
		if trimmed == "" {
			updates[settingKeyAgentServerURL] = ""
			current.AgentServerURL = ""
		} else {
			norm, err := normalizeBaseEndpoint(trimmed, true)
			if err != nil {
				return nil, apperr.BadRequest("节点回连地址无效: " + err.Error())
			}
			updates[settingKeyAgentServerURL] = norm
			current.AgentServerURL = norm
		}
	}

	if in.AgentDockerImage != nil {
		img := strings.TrimSpace(*in.AgentDockerImage)
		if !validContainerImageRe.MatchString(img) {
			return nil, apperr.BadRequest("节点容器镜像名称不合法")
		}
		updates[settingKeyAgentDockerImage] = img
		current.AgentDockerImage = img
	}

	if in.AgentUDPPortRange != nil {
		pr := strings.TrimSpace(*in.AgentUDPPortRange)
		if !udpPortRangeRegex.MatchString(pr) {
			return nil, apperr.BadRequest("UDP 端口段格式需类似 51820-51830 或 51820")
		}
		updates[settingKeyAgentUDPPortRange] = pr
		current.AgentUDPPortRange = pr
	}

	if err := s.sysRepo.UpsertSettings(ctx, updates); err != nil {
		return nil, apperr.Internal("保存系统设置失败", err)
	}

	s.audit.Record(ctx, actor, "system.settings.update", "/system", "settings", "更新控制端全局接入地址与节点部署设置", map[string]any{
		"public_server_url": current.PublicServerURL,
		"agent_server_url":  current.AgentServerURL,
	})
	return current, nil
}

// BuildAgentStreamURL normalizes an HTTP(S)/WS(S) base URL into `ws(s)://<host>/api/v1/agent/stream`.
func BuildAgentStreamURL(base string) string {
	cleaned := strings.TrimSpace(base)
	cleaned = strings.TrimRight(cleaned, "/")
	cleaned = strings.TrimSuffix(cleaned, "/api/v1/agent/stream")
	cleaned = strings.TrimRight(cleaned, "/")
	if cleaned == "" {
		return "ws://localhost:8080/api/v1/agent/stream"
	}

	if strings.HasPrefix(cleaned, "https://") {
		cleaned = "wss://" + strings.TrimPrefix(cleaned, "https://")
	} else if strings.HasPrefix(cleaned, "http://") {
		cleaned = "ws://" + strings.TrimPrefix(cleaned, "http://")
	} else if !strings.HasPrefix(cleaned, "ws://") && !strings.HasPrefix(cleaned, "wss://") {
		if shouldDefaultEndpointToHTTP(cleaned) {
			cleaned = "ws://" + cleaned
		} else {
			cleaned = "wss://" + cleaned
		}
	}
	return cleaned + "/api/v1/agent/stream"
}

func shouldDefaultEndpointToHTTP(rawHostPort string) bool {
	authority := rawHostPort
	if idx := strings.IndexByte(authority, '/'); idx >= 0 {
		authority = authority[:idx]
	}
	host := authority
	port := ""
	if strings.HasPrefix(authority, "[") {
		if end := strings.IndexByte(authority, ']'); end >= 0 {
			host = authority[1:end]
			rest := authority[end+1:]
			port = strings.TrimPrefix(rest, ":")
		}
	} else if strings.Count(authority, ":") == 1 {
		if h, p, ok := strings.Cut(authority, ":"); ok {
			host = h
			port = p
		}
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if port == "443" {
		return false
	}
	if port == "80" || port == "8080" || port == "8090" {
		return true
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return false
}

func normalizeBaseEndpoint(raw string, allowWS bool) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", nil
	}
	if strings.ContainsAny(cleaned, " \t\r\n\"'`\\$;|&<>()") {
		return "", apperr.BadRequest("地址包含非法控制或命令字符")
	}
	cleaned = strings.TrimRight(cleaned, "/")
	cleaned = strings.TrimSuffix(cleaned, "/api/v1/agent/stream")
	cleaned = strings.TrimRight(cleaned, "/")

	if !strings.Contains(cleaned, "://") {
		if shouldDefaultEndpointToHTTP(cleaned) {
			cleaned = "http://" + cleaned
		} else {
			cleaned = "https://" + cleaned
		}
	}

	parsed, err := url.Parse(cleaned)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return "", apperr.BadRequest("请填写有效的域名或 IP 地址（如 https://wan.example.com）")
	}
	parsed.RawQuery = ""
	parsed.Fragment = ""

	switch parsed.Scheme {
	case "http", "https":
	case "ws", "wss":
		if !allowWS {
			if parsed.Scheme == "wss" {
				parsed.Scheme = "https"
			} else {
				parsed.Scheme = "http"
			}
		}
	default:
		return "", apperr.BadRequest("协议仅支持 http / https" + map[bool]string{true: " / ws / wss", false: ""}[allowWS])
	}

	return strings.TrimRight(parsed.String(), "/"), nil
}

func (s *SystemService) GetClusterOverview(ctx context.Context) (*ClusterOverview, error) {
	nodes, err := s.nodeRepo.ListNodes(ctx)
	if err != nil {
		return nil, apperr.Internal("查询集群节点指标失败", err)
	}
	onlineNodes := 0
	for _, n := range nodes {
		if s.agentHub.IsNodeConnected(n.ID) {
			onlineNodes++
		}
	}

	nets, err := s.networkRepo.ListAll(ctx)
	if err != nil {
		return nil, apperr.Internal("查询网络指标失败", err)
	}
	activeNets := 0
	for _, net := range nets {
		if net.Status == model.NetworkStatusActive {
			activeNets++
		}
	}

	allPeers, _ := s.peerRepo.ListAllLightForStats(ctx, nil)
	totalPeers := len(allPeers)
	onlinePeers := 0
	suspendedPeers := 0
	for i := range allPeers {
		p := &allPeers[i]
		if model.IsPeerOnline(p) {
			onlinePeers++
		}
		if p.Status == model.PeerStatusSuspendedQuota || p.Status == model.PeerStatusSuspendedExpired {
			suspendedPeers++
		}
	}

	totalUsers, _ := s.userRepo.CountUsers(ctx)
	rxBps, txBps := s.sse.AggregateClusterRates()

	return &ClusterOverview{
		TotalNodes:     len(nodes),
		OnlineNodes:    onlineNodes,
		TotalNetworks:  len(nets),
		ActiveNetworks: activeNets,
		TotalPeers:     totalPeers,
		OnlinePeers:    onlinePeers,
		SuspendedPeers: suspendedPeers,
		TotalUsers:     totalUsers,
		ClusterRxBps:   rxBps,
		ClusterTxBps:   txBps,
	}, nil
}

func (s *SystemService) ListWebhooks(ctx context.Context) ([]model.WebhookEndpoint, error) {
	return s.sysRepo.ListWebhooks(ctx, false)
}

func (s *SystemService) CreateWebhook(ctx context.Context, actor Actor, in WebhookUpsertInput) (*model.WebhookEndpoint, error) {
	parsedURL, err := url.ParseRequestURI(strings.TrimSpace(in.URL))
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		return nil, apperr.BadRequest("Webhook 地址必须为有效的 http 或 https URL")
	}
	if len(in.Events) == 0 {
		return nil, apperr.BadRequest("至少需要订阅一个事件类型")
	}

	whID := uuid.NewString()
	secret := strings.TrimSpace(in.Secret)
	if secret == "" {
		secret, _ = crypto.GeneratePlainRandomToken("nxwhsec_", 16)
	}
	secEnc, err := s.vault.EncryptWithAAD(secret, "webhook:"+whID)
	if err != nil {
		return nil, apperr.Internal("加密 Webhook 密钥失败", err)
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	wh := &model.WebhookEndpoint{
		BaseUUIDModel: model.BaseUUIDModel{ID: whID},
		Name:          strings.TrimSpace(in.Name),
		URL:           parsedURL.String(),
		SecretEnc:     secEnc,
		Events:        model.NewJSONB(in.Events),
		Enabled:       enabled,
	}
	if err := s.sysRepo.CreateWebhook(ctx, wh); err != nil {
		return nil, apperr.Internal("创建 Webhook 失败", err)
	}
	s.audit.Record(ctx, actor, "webhook.create", "/system", wh.ID, "创建扩展插件 Webhook "+wh.Name, nil)
	return wh, nil
}

func (s *SystemService) UpdateWebhook(ctx context.Context, actor Actor, webhookID string, in WebhookUpsertInput) (*model.WebhookEndpoint, error) {
	wh, err := s.sysRepo.FindWebhookByID(ctx, webhookID)
	if err != nil || wh == nil {
		return nil, apperr.NotFound("Webhook")
	}
	if strings.TrimSpace(in.Name) != "" {
		wh.Name = strings.TrimSpace(in.Name)
	}
	if strings.TrimSpace(in.URL) != "" {
		parsedURL, pErr := url.ParseRequestURI(strings.TrimSpace(in.URL))
		if pErr != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
			return nil, apperr.BadRequest("Webhook 地址必须为有效的 http 或 https URL")
		}
		wh.URL = parsedURL.String()
	}
	if strings.TrimSpace(in.Secret) != "" {
		secEnc, eErr := s.vault.EncryptWithAAD(strings.TrimSpace(in.Secret), "webhook:"+wh.ID)
		if eErr != nil {
			return nil, apperr.Internal("加密 Webhook 密钥失败", eErr)
		}
		wh.SecretEnc = secEnc
	}
	if len(in.Events) > 0 {
		wh.Events = model.NewJSONB(in.Events)
	}
	if in.Enabled != nil {
		wh.Enabled = *in.Enabled
	}

	if err := s.sysRepo.SaveWebhook(ctx, wh); err != nil {
		return nil, apperr.Internal("保存 Webhook 失败", err)
	}
	s.audit.Record(ctx, actor, "webhook.update", "/system", wh.ID, "更新扩展插件 Webhook "+wh.Name, nil)
	return wh, nil
}

func (s *SystemService) DeleteWebhook(ctx context.Context, actor Actor, webhookID string) error {
	if err := s.sysRepo.DeleteWebhook(ctx, webhookID); err != nil {
		return apperr.Internal("删除 Webhook 失败", err)
	}
	s.audit.Record(ctx, actor, "webhook.delete", "/system", webhookID, "删除扩展插件 Webhook", nil)
	return nil
}

func (s *SystemService) TestWebhook(ctx context.Context, webhookID string) (int, error) {
	return s.webhooks.SendTest(ctx, webhookID)
}

func (s *SystemService) ListAuditLogs(
	ctx context.Context,
	actorUsername, action, resourcePath string,
	since, until *time.Time,
	pageReq repo.PageRequest,
) (*repo.PageResult[model.AuditLog], error) {
	return s.sysRepo.ListAuditLogs(ctx, repo.AuditFilter{
		ActorUsername: actorUsername,
		Action:        action,
		ResourcePath:  resourcePath,
		Since:         since,
		Until:         until,
	}, pageReq)
}

func defaultClientDownloadsCatalog() ClientDownloadsConfig {
	ver := protocol.BuildVersion
	return ClientDownloadsConfig{
		Version:           ver,
		DockerClientImage: "ghcr.io/nexuswan/nexuswan-client:latest",
		Items: []ClientDownloadItem{
			{
				ID:       "linux-deb-cli-x64",
				Platform: "linux",
				Variant:  "debian_ubuntu",
				Arch:     "x64 (amd64)",
				Label:    "Debian / Ubuntu 命令行与服务端版",
				Format:   ".deb",
				Version:  ver,
				URL:      fmt.Sprintf("/downloads/linux-amd64/nexuswan-cli_%s_amd64.deb", ver),
			},
			{
				ID:       "linux-deb-gui-x64",
				Platform: "linux",
				Variant:  "debian_ubuntu",
				Arch:     "x64 (amd64)",
				Label:    "Debian / Ubuntu 桌面图形客户端",
				Format:   ".deb",
				Version:  ver,
				URL:      fmt.Sprintf("/downloads/linux-amd64/nexuswan-client_%s_amd64.deb", ver),
			},
			{
				ID:       "linux-deb-cli-arm64",
				Platform: "linux",
				Variant:  "debian_ubuntu",
				Arch:     "ARM / aarch64",
				Label:    "Debian / Ubuntu 命令行与服务端版",
				Format:   ".deb",
				Version:  ver,
				URL:      "",
			},
			{
				ID:       "linux-deb-gui-arm64",
				Platform: "linux",
				Variant:  "debian_ubuntu",
				Arch:     "ARM / aarch64",
				Label:    "Debian / Ubuntu 桌面图形客户端",
				Format:   ".deb",
				Version:  ver,
				URL:      "",
			},
			{
				ID:       "linux-openwrt-x64",
				Platform: "linux",
				Variant:  "openwrt",
				Arch:     "x64 (x86_64)",
				Label:    "OpenWrt 软路由客户端归档",
				Format:   ".ipk / .tar.gz",
				Version:  ver,
				URL:      fmt.Sprintf("/downloads/linux-amd64/nexuswan-cli-%s-linux-amd64.tar.gz", ver),
			},
			{
				ID:       "linux-openwrt-arm64",
				Platform: "linux",
				Variant:  "openwrt",
				Arch:     "ARM / aarch64",
				Label:    "OpenWrt 软路由客户端归档",
				Format:   ".ipk / .tar.gz",
				Version:  ver,
				URL:      "",
			},
			{
				ID:       "windows-installer-x64",
				Platform: "windows",
				Variant:  "installer",
				Arch:     "x64",
				Label:    "Windows 桌面客户端安装包",
				Format:   ".exe / .msi",
				Version:  ver,
				URL:      "",
			},
			{
				ID:       "macos-dmg-arm64",
				Platform: "macos",
				Variant:  "installer",
				Arch:     "Apple Silicon (ARM64)",
				Label:    "macOS 桌面客户端磁盘镜像",
				Format:   ".dmg",
				Version:  ver,
				URL:      fmt.Sprintf("/downloads/macos-arm64/NexusWAN-%s-macos-arm64.dmg", ver),
			},
			{
				ID:       "macos-pkg-arm64",
				Platform: "macos",
				Variant:  "installer",
				Arch:     "Apple Silicon (ARM64)",
				Label:    "macOS 安装包（含命令行与后台服务）",
				Format:   ".pkg",
				Version:  ver,
				URL:      fmt.Sprintf("/downloads/macos-arm64/NexusWAN-%s-macos-arm64.pkg", ver),
			},
			{
				ID:       "macos-dmg-intel",
				Platform: "macos",
				Variant:  "installer",
				Arch:     "Intel (x86_64)",
				Label:    "macOS 桌面客户端磁盘镜像",
				Format:   ".dmg",
				Version:  ver,
				URL:      fmt.Sprintf("/downloads/macos-x86_64/NexusWAN-%s-macos-x86_64.dmg", ver),
			},
			{
				ID:       "macos-pkg-intel",
				Platform: "macos",
				Variant:  "installer",
				Arch:     "Intel (x86_64)",
				Label:    "macOS 安装包（含命令行与后台服务）",
				Format:   ".pkg",
				Version:  ver,
				URL:      fmt.Sprintf("/downloads/macos-x86_64/NexusWAN-%s-macos-x86_64.pkg", ver),
			},
			{
				ID:       "android-apk-arm64",
				Platform: "android",
				Variant:  "installer",
				Arch:     "arm64-v8a",
				Label:    "Android 移动端安装包",
				Format:   ".apk",
				Version:  ver,
				URL:      fmt.Sprintf("/downloads/android/NexusWAN-%s-android.apk", ver),
			},
		},
	}
}

func validateClientDownloadURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		if strings.ContainsAny(trimmed, " \t\r\n\"'<>") {
			return "", apperr.BadRequest("本地下载路径包含非法字符")
		}
		return trimmed, nil
	}
	parsed, err := url.ParseRequestURI(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", apperr.BadRequest("下载链接必须为 / 开头的站内路径或 http(s):// 完整地址: " + trimmed)
	}
	return trimmed, nil
}

func (s *SystemService) GetClientDownloadsConfig(ctx context.Context) (*ClientDownloadsConfig, error) {
	stored, err := s.sysRepo.GetSettingsMap(ctx)
	if err != nil {
		return nil, apperr.Internal("读取客户端下载配置失败", err)
	}

	cfg := defaultClientDownloadsCatalog()
	rawJSON := strings.TrimSpace(stored[settingKeyClientDownloads])
	if rawJSON == "" {
		return &cfg, nil
	}

	var saved ClientDownloadsConfig
	if err := json.Unmarshal([]byte(rawJSON), &saved); err != nil {
		return &cfg, nil
	}

	if v := strings.TrimSpace(saved.Version); v != "" {
		cfg.Version = v
	}
	if img := strings.TrimSpace(saved.DockerClientImage); img != "" {
		cfg.DockerClientImage = img
	}

	overrideByID := make(map[string]ClientDownloadItem, len(saved.Items))
	for _, item := range saved.Items {
		overrideByID[item.ID] = item
	}
	for i := range cfg.Items {
		if ov, ok := overrideByID[cfg.Items[i].ID]; ok {
			cfg.Items[i].URL = strings.TrimSpace(ov.URL)
			cfg.Items[i].SHA256 = strings.TrimSpace(ov.SHA256)
			if v := strings.TrimSpace(ov.Version); v != "" {
				cfg.Items[i].Version = v
			} else {
				cfg.Items[i].Version = cfg.Version
			}
		} else if strings.TrimSpace(saved.Version) != "" {
			cfg.Items[i].Version = cfg.Version
		}
	}

	return &cfg, nil
}

func (s *SystemService) UpdateClientDownloadsConfig(
	ctx context.Context,
	actor Actor,
	in ClientDownloadsUpdateInput,
) (*ClientDownloadsConfig, error) {
	current, err := s.GetClientDownloadsConfig(ctx)
	if err != nil {
		return nil, err
	}

	if in.Version != nil {
		ver := strings.TrimSpace(*in.Version)
		if ver == "" || len(ver) > 32 {
			return nil, apperr.BadRequest("默认版本号长度需在 1-32 字符之间")
		}
		current.Version = ver
	}

	if in.DockerClientImage != nil {
		img := strings.TrimSpace(*in.DockerClientImage)
		if !validContainerImageRe.MatchString(img) {
			return nil, apperr.BadRequest("Docker 客户端镜像地址不合法")
		}
		current.DockerClientImage = img
	}

	if len(in.Items) > 0 {
		updatesByID := make(map[string]ClientDownloadItemUpdate, len(in.Items))
		for _, u := range in.Items {
			cleanURL, uErr := validateClientDownloadURL(u.URL)
			if uErr != nil {
				return nil, uErr
			}
			u.URL = cleanURL
			u.Version = strings.TrimSpace(u.Version)
			u.SHA256 = strings.TrimSpace(u.SHA256)
			updatesByID[u.ID] = u
		}
		for i := range current.Items {
			if u, ok := updatesByID[current.Items[i].ID]; ok {
				current.Items[i].URL = u.URL
				current.Items[i].SHA256 = u.SHA256
				if u.Version != "" {
					current.Items[i].Version = u.Version
				} else {
					current.Items[i].Version = current.Version
				}
			}
		}
	}

	encoded, err := json.Marshal(current)
	if err != nil {
		return nil, apperr.Internal("序列化客户端下载配置失败", err)
	}
	if err := s.sysRepo.UpsertSettings(ctx, map[string]string{
		settingKeyClientDownloads: string(encoded),
	}); err != nil {
		return nil, apperr.Internal("保存客户端下载配置失败", err)
	}

	s.audit.Record(ctx, actor, "system.downloads.update", "/system", "client_downloads", "更新客户端多平台下载链接配置", nil)
	return current, nil
}

// ============================================================================
// Public Site Branding & Personalization Configuration
// ============================================================================

type SiteBrandingConfig struct {
	SiteName            string `json:"site_name"`
	SiteSubtitle        string `json:"site_subtitle"`
	LogoURL             string `json:"logo_url"`
	FaviconURL          string `json:"favicon_url"`
	AccentColor         string `json:"accent_color"`
	DefaultThemeMode    string `json:"default_theme_mode"` // dark | light | system
	AnnouncementEnabled bool   `json:"announcement_enabled"`
	AnnouncementText    string `json:"announcement_text"`
	AnnouncementTone    string `json:"announcement_tone"` // info | warning | success
	FooterText          string `json:"footer_text"`
	ICPNumber           string `json:"icp_number"`
	ICPURL              string `json:"icp_url"`
	PoliceNumber        string `json:"police_number"`
	PoliceURL           string `json:"police_url"`
}

type SiteBrandingUpdateInput struct {
	SiteName            *string `json:"site_name"`
	SiteSubtitle        *string `json:"site_subtitle"`
	LogoURL             *string `json:"logo_url"`
	FaviconURL          *string `json:"favicon_url"`
	AccentColor         *string `json:"accent_color"`
	DefaultThemeMode    *string `json:"default_theme_mode"`
	AnnouncementEnabled *bool   `json:"announcement_enabled"`
	AnnouncementText    *string `json:"announcement_text"`
	AnnouncementTone    *string `json:"announcement_tone"`
	FooterText          *string `json:"footer_text"`
	ICPNumber           *string `json:"icp_number"`
	ICPURL              *string `json:"icp_url"`
	PoliceNumber        *string `json:"police_number"`
	PoliceURL           *string `json:"police_url"`
}

var (
	hexColorRegex     = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	safeImageDataURI  = regexp.MustCompile(`^data:image/(png|jpeg|jpg|webp|gif|x-icon|vnd\.microsoft\.icon);base64,[A-Za-z0-9+/=]+$`)
	validAccentPreset = map[string]struct{}{
		"indigo":  {},
		"blue":    {},
		"cyan":    {},
		"emerald": {},
		"violet":  {},
		"rose":    {},
		"amber":   {},
		"slate":   {},
	}
)

func defaultSiteBrandingConfig() SiteBrandingConfig {
	return SiteBrandingConfig{
		SiteName:            "NexusWAN",
		SiteSubtitle:        "",
		LogoURL:             "",
		FaviconURL:          "",
		AccentColor:         "indigo",
		DefaultThemeMode:    "dark",
		AnnouncementEnabled: false,
		AnnouncementText:    "",
		AnnouncementTone:    "info",
		FooterText:          "",
		ICPNumber:           "",
		ICPURL:              "",
		PoliceNumber:        "",
		PoliceURL:           "",
	}
}

func validateBrandAssetURL(raw string, label string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.HasPrefix(trimmed, "data:") {
		if len(trimmed) > 720000 {
			return "", apperr.BadRequest(label + "图片体积过大（请控制在 512KB 以内）")
		}
		if !safeImageDataURI.MatchString(trimmed) {
			return "", apperr.BadRequest(label + "仅支持 PNG / JPEG / WebP / GIF / ICO 格式图片")
		}
		return trimmed, nil
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		if strings.ContainsAny(trimmed, " \t\r\n\"'<>") {
			return "", apperr.BadRequest(label + "路径包含非法字符")
		}
		return trimmed, nil
	}
	parsed, err := url.ParseRequestURI(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", apperr.BadRequest(label + "必须为上传的图片、/ 开头的站内路径或 http(s):// 地址")
	}
	return trimmed, nil
}

func validateOptionalHTTPURL(raw string, label string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.ParseRequestURI(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", apperr.BadRequest(label + "必须为 http:// 或 https:// 开头的有效网址")
	}
	return trimmed, nil
}

func (s *SystemService) GetSiteBranding(ctx context.Context) (*SiteBrandingConfig, error) {
	stored, err := s.sysRepo.GetSettingsMap(ctx)
	if err != nil {
		return nil, apperr.Internal("读取站点个性化配置失败", err)
	}

	cfg := defaultSiteBrandingConfig()
	rawJSON := strings.TrimSpace(stored[settingKeySiteBranding])
	if rawJSON == "" {
		return &cfg, nil
	}

	var saved SiteBrandingConfig
	if err := json.Unmarshal([]byte(rawJSON), &saved); err != nil {
		return &cfg, nil
	}

	if v := strings.TrimSpace(saved.SiteName); v != "" {
		cfg.SiteName = v
	}
	cfg.SiteSubtitle = strings.TrimSpace(saved.SiteSubtitle)
	cfg.LogoURL = strings.TrimSpace(saved.LogoURL)
	cfg.FaviconURL = strings.TrimSpace(saved.FaviconURL)

	acc := strings.ToLower(strings.TrimSpace(saved.AccentColor))
	if _, ok := validAccentPreset[acc]; ok || hexColorRegex.MatchString(acc) {
		cfg.AccentColor = acc
	}

	switch saved.DefaultThemeMode {
	case "dark", "light", "system":
		cfg.DefaultThemeMode = saved.DefaultThemeMode
	}

	cfg.AnnouncementEnabled = saved.AnnouncementEnabled
	cfg.AnnouncementText = strings.TrimSpace(saved.AnnouncementText)
	switch saved.AnnouncementTone {
	case "info", "warning", "success":
		cfg.AnnouncementTone = saved.AnnouncementTone
	}

	cfg.FooterText = strings.TrimSpace(saved.FooterText)
	cfg.ICPNumber = strings.TrimSpace(saved.ICPNumber)
	cfg.ICPURL = strings.TrimSpace(saved.ICPURL)
	cfg.PoliceNumber = strings.TrimSpace(saved.PoliceNumber)
	cfg.PoliceURL = strings.TrimSpace(saved.PoliceURL)

	return &cfg, nil
}

func (s *SystemService) UpdateSiteBranding(
	ctx context.Context,
	actor Actor,
	in SiteBrandingUpdateInput,
) (*SiteBrandingConfig, error) {
	current, err := s.GetSiteBranding(ctx)
	if err != nil {
		return nil, err
	}

	if in.SiteName != nil {
		name := strings.TrimSpace(*in.SiteName)
		if name == "" {
			name = "NexusWAN"
		}
		if utf8.RuneCountInString(name) > 64 {
			return nil, apperr.BadRequest("站点名称不能超过 64 个字符")
		}
		current.SiteName = name
	}

	if in.SiteSubtitle != nil {
		sub := strings.TrimSpace(*in.SiteSubtitle)
		if utf8.RuneCountInString(sub) > 120 {
			return nil, apperr.BadRequest("站点副标题不能超过 120 个字符")
		}
		current.SiteSubtitle = sub
	}

	if in.LogoURL != nil {
		cleanLogo, lErr := validateBrandAssetURL(*in.LogoURL, "站点 Logo ")
		if lErr != nil {
			return nil, lErr
		}
		current.LogoURL = cleanLogo
	}

	if in.FaviconURL != nil {
		cleanFav, fErr := validateBrandAssetURL(*in.FaviconURL, "浏览器图标 ")
		if fErr != nil {
			return nil, fErr
		}
		current.FaviconURL = cleanFav
	}

	if in.AccentColor != nil {
		acc := strings.ToLower(strings.TrimSpace(*in.AccentColor))
		if acc == "" {
			acc = "indigo"
		}
		if _, ok := validAccentPreset[acc]; !ok && !hexColorRegex.MatchString(acc) {
			return nil, apperr.BadRequest("主题色需选择预设色板或填写 #RRGGBB 十六进制色值")
		}
		current.AccentColor = acc
	}

	if in.DefaultThemeMode != nil {
		mode := strings.TrimSpace(*in.DefaultThemeMode)
		switch mode {
		case "dark", "light", "system":
			current.DefaultThemeMode = mode
		default:
			return nil, apperr.BadRequest("默认外观模式仅支持 dark / light / system")
		}
	}

	if in.AnnouncementEnabled != nil {
		current.AnnouncementEnabled = *in.AnnouncementEnabled
	}

	if in.AnnouncementText != nil {
		txt := strings.TrimSpace(*in.AnnouncementText)
		if utf8.RuneCountInString(txt) > 280 {
			return nil, apperr.BadRequest("顶部公告内容不能超过 280 个字符")
		}
		current.AnnouncementText = txt
	}

	if in.AnnouncementTone != nil {
		tone := strings.TrimSpace(*in.AnnouncementTone)
		switch tone {
		case "info", "warning", "success":
			current.AnnouncementTone = tone
		default:
			return nil, apperr.BadRequest("公告色调仅支持 info / warning / success")
		}
	}

	if in.FooterText != nil {
		ft := strings.TrimSpace(*in.FooterText)
		if utf8.RuneCountInString(ft) > 160 {
			return nil, apperr.BadRequest("页脚说明不能超过 160 个字符")
		}
		current.FooterText = ft
	}

	if in.ICPNumber != nil {
		icp := strings.TrimSpace(*in.ICPNumber)
		if utf8.RuneCountInString(icp) > 80 {
			return nil, apperr.BadRequest("ICP 备案号不能超过 80 个字符")
		}
		current.ICPNumber = icp
	}

	if in.ICPURL != nil {
		u, uErr := validateOptionalHTTPURL(*in.ICPURL, "ICP 备案跳转链接")
		if uErr != nil {
			return nil, uErr
		}
		current.ICPURL = u
	}

	if in.PoliceNumber != nil {
		pn := strings.TrimSpace(*in.PoliceNumber)
		if utf8.RuneCountInString(pn) > 80 {
			return nil, apperr.BadRequest("公安备案号不能超过 80 个字符")
		}
		current.PoliceNumber = pn
	}

	if in.PoliceURL != nil {
		u, uErr := validateOptionalHTTPURL(*in.PoliceURL, "公安备案跳转链接")
		if uErr != nil {
			return nil, uErr
		}
		current.PoliceURL = u
	}

	encoded, err := json.Marshal(current)
	if err != nil {
		return nil, apperr.Internal("序列化站点个性化配置失败", err)
	}
	if err := s.sysRepo.UpsertSettings(ctx, map[string]string{
		settingKeySiteBranding: string(encoded),
	}); err != nil {
		return nil, apperr.Internal("保存站点个性化配置失败", err)
	}

	s.audit.Record(ctx, actor, "system.branding.update", "/system", "site_branding", "更新站点品牌名称、主题色与页脚备案配置", map[string]any{
		"site_name":    current.SiteName,
		"accent_color": current.AccentColor,
		"icp_number":   current.ICPNumber,
	})
	s.sse.Publish("system.branding_updated", "", "", "", current)
	return current, nil
}
