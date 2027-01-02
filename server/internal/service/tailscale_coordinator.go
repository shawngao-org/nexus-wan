package service

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/ipam"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"github.com/nexuswan/nexuswan/server/internal/repo"
	"golang.org/x/net/http2"
	"tailscale.com/control/controlhttp/controlhttpserver"
	"tailscale.com/net/dnsfallback"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
	"tailscale.com/types/opt"
	"tailscale.com/util/zstdframe"
)

const (
	tsControlMsgLimit       = 1 << 20 // 1 MiB max RegisterRequest / MapRequest
	tsNoiseSettingKey       = "ts2021_noise_private_key_enc"
	tsLegacySettingKey      = "ts2021_legacy_private_key_enc"
	tsPrimaryDERPRegionID   = 901
	tsAuthTicketTTL         = 15 * time.Minute
)

var nonDNSLabelChars = regexp.MustCompile(`[^a-z0-9-]+`)

type tsMachineKeyCtxKey struct{}
type tsClientIPCtxKey struct{}

type tsMapStreamSession struct {
	peerID    string
	networkID string
	wakeCh    chan struct{}
	closeOnce sync.Once
	closed    bool
}

func (ms *tsMapStreamSession) notify() {
	select {
	case ms.wakeCh <- struct{}{}:
	default:
	}
}

func (ms *tsMapStreamSession) close() {
	ms.closeOnce.Do(func() {
		ms.closed = true
		close(ms.wakeCh)
	})
}

type pendingTailscaleAuthTicket struct {
	ID                  string
	NodeKey             key.NodePublic
	PubKeyB64           string
	OldPubKeyB64        string
	MachineKey          string
	Hostname            string
	DeviceOS            string
	OSVersion           string
	ClientIP            string
	CapVer              int
	CreatedAt           time.Time
	ExpiresAt           time.Time

	mu                  sync.Mutex
	doneCh              chan struct{}
	completed           bool
	approvedPeerID      string
	approvedNetworkID   string
	approvedNetworkName string
	approvedIPv4        string
	errMsg              string
}

func (t *pendingTailscaleAuthTicket) complete(peerID, netID, netName, ipv4, errMsg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.completed {
		return
	}
	t.completed = true
	t.approvedPeerID = peerID
	t.approvedNetworkID = netID
	t.approvedNetworkName = netName
	t.approvedIPv4 = ipv4
	t.errMsg = errMsg
	close(t.doneCh)
}

type TailscaleEligibleNetwork struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	CIDRv4         string `json:"cidr_v4"`
	PublicEndpoint string `json:"public_endpoint"`
	IsolationMode  string `json:"isolation_mode"`
}

type TailscaleAuthTicketView struct {
	TicketID            string                     `json:"ticket_id"`
	Hostname            string                     `json:"hostname"`
	DeviceOS            string                     `json:"device_os"`
	OSVersion           string                     `json:"os_version"`
	PublicKey           string                     `json:"public_key"`
	ClientIP            string                     `json:"client_ip"`
	Approved            bool                       `json:"approved"`
	ApprovedNetworkName string                     `json:"approved_network_name,omitempty"`
	ApprovedIPv4        string                     `json:"approved_ip_v4,omitempty"`
	ExpiresAt           time.Time                  `json:"expires_at"`
	EligibleNetworks    []TailscaleEligibleNetwork `json:"eligible_networks"`
}

type ApproveTailscaleTicketInput struct {
	NetworkID  string `json:"network_id" binding:"required"`
	DeviceName string `json:"device_name"`
}

type TailscaleAuthApproveResult struct {
	PeerID       string `json:"peer_id"`
	NetworkID    string `json:"network_id"`
	NetworkName  string `json:"network_name"`
	AssignedIPv4 string `json:"assigned_ip_v4"`
	DeviceName   string `json:"device_name"`
}

// TailscaleCoordinator embeds an official ts2021 Noise-over-HTTP/2 coordination server directly inside
// nexuswan-server, bridging official Tailscale clients across all OS platforms with NexusWAN's IPAM,
// RBAC, quotas, subnet routes, data-plane firewall rules, and distributed Edge Agent DERP relays.
type TailscaleCoordinator struct {
	svc     *NetworkService
	sysRepo *repo.SystemRepo
	log     *slog.Logger

	noisePrivKey  key.MachinePrivate
	noisePubKey   key.MachinePublic
	legacyPrivKey key.MachinePrivate
	legacyPubKey  key.MachinePublic

	internalMux *http.ServeMux

	streamMu sync.RWMutex
	streams  map[string]*tsMapStreamSession // peerID -> active map stream

	ticketMu sync.Mutex
	tickets  map[string]*pendingTailscaleAuthTicket // ticketID -> pending interactive auth
}

func (s *NetworkService) InitTailscaleCoordinator(ctx context.Context, sysRepo *repo.SystemRepo, log *slog.Logger) error {
	coord := &TailscaleCoordinator{
		svc:         s,
		sysRepo:     sysRepo,
		log:         log.With(slog.String("module", "tailscale-ts2021")),
		internalMux: http.NewServeMux(),
		streams:     make(map[string]*tsMapStreamSession),
		tickets:     make(map[string]*pendingTailscaleAuthTicket),
	}
	if err := coord.loadOrCreateControlKeys(ctx); err != nil {
		return err
	}

	coord.internalMux.HandleFunc("/generate_204", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	coord.internalMux.HandleFunc("/machine/update-health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64<<10))
		_ = r.Body.Close()
		w.WriteHeader(http.StatusNoContent)
	})
	coord.internalMux.HandleFunc("/machine/register", coord.handleMachineRegister)
	coord.internalMux.HandleFunc("/machine/map", coord.handleMachineMap)

	s.tsCoord = coord
	s.agentHub.AddNodeConfigChangeListener(func(changeCtx context.Context, nodeID string) {
		coord.notifyNodeNetworks(changeCtx, nodeID)
	})

	go coord.gcTicketsLoop(ctx)

	coord.log.Info("initialized embedded Tailscale ts2021 control plane",
		slog.String("noise_pubkey", coord.noisePubKey.ShortString()),
	)
	return nil
}

func (s *NetworkService) TailscaleCoordinator() *TailscaleCoordinator {
	return s.tsCoord
}

func (c *TailscaleCoordinator) loadOrCreateControlKeys(ctx context.Context) error {
	settingsMap, err := c.sysRepo.GetSettingsMap(ctx)
	if err != nil {
		return fmt.Errorf("load ts2021 control keys: %w", err)
	}

	toUpsert := make(map[string]string)

	loadKey := func(settingKey, aad string) (key.MachinePrivate, error) {
		if enc := strings.TrimSpace(settingsMap[settingKey]); enc != "" {
			if plain, decErr := c.svc.vault.DecryptWithAAD(enc, aad); decErr == nil && plain != "" {
				var k key.MachinePrivate
				if unmarshalErr := k.UnmarshalText([]byte(plain)); unmarshalErr == nil && !k.IsZero() {
					return k, nil
				}
			}
		}
		k := key.NewMachine()
		txt, mErr := k.MarshalText()
		if mErr != nil {
			return key.MachinePrivate{}, mErr
		}
		enc, encErr := c.svc.vault.EncryptWithAAD(string(txt), aad)
		if encErr != nil {
			return key.MachinePrivate{}, encErr
		}
		toUpsert[settingKey] = enc
		return k, nil
	}

	noisePriv, err := loadKey(tsNoiseSettingKey, "system:ts2021_noise")
	if err != nil {
		return err
	}
	legacyPriv, err := loadKey(tsLegacySettingKey, "system:ts2021_legacy")
	if err != nil {
		return err
	}
	if len(toUpsert) > 0 {
		if err := c.sysRepo.UpsertSettings(ctx, toUpsert); err != nil {
			return fmt.Errorf("persist ts2021 control keys: %w", err)
		}
	}

	c.noisePrivKey = noisePriv
	c.noisePubKey = noisePriv.Public()
	c.legacyPrivKey = legacyPriv
	c.legacyPubKey = legacyPriv.Public()
	return nil
}

func (c *TailscaleCoordinator) gcTicketsLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now().UTC()
			c.ticketMu.Lock()
			for id, t := range c.tickets {
				if now.After(t.ExpiresAt.Add(5 * time.Minute)) {
					t.complete("", "", "", "", "授权链接已超时失效")
					delete(c.tickets, id)
				}
			}
			c.ticketMu.Unlock()
		}
	}
}

// NotifyNetworkChanged wakes all active /machine/map streams belonging to networkID so connected
// Tailscale clients converge routes, peers, DERP maps, and firewall rules in <100ms.
func (c *TailscaleCoordinator) NotifyNetworkChanged(networkID string) {
	c.NotifyNetworkChangedExcept(networkID, "")
}

func (c *TailscaleCoordinator) NotifyNetworkChangedExcept(networkID, skipPeerID string) {
	if c == nil || networkID == "" {
		return
	}
	c.streamMu.RLock()
	for peerID, sess := range c.streams {
		if sess.networkID == networkID && peerID != skipPeerID {
			sess.notify()
		}
	}
	c.streamMu.RUnlock()
}

func (c *TailscaleCoordinator) notifyNodeNetworks(ctx context.Context, nodeID string) {
	nets, err := c.svc.networkRepo.ListByNodeID(ctx, nodeID, false)
	if err != nil {
		return
	}
	for i := range nets {
		if nets[i].DriverType == protocol.DriverHeadscale {
			c.NotifyNetworkChanged(nets[i].ID)
		}
	}
}

func (c *TailscaleCoordinator) isPeerStreamConnected(peerID string) bool {
	c.streamMu.RLock()
	_, ok := c.streams[peerID]
	c.streamMu.RUnlock()
	return ok
}

// --- Public ts2021 HTTP Endpoints (/key & /ts2021) ---

func (c *TailscaleCoordinator) ServeKey(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("v") == "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, c.legacyPubKey.UntypedHexString())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(&tailcfg.OverTLSPublicKeyResponse{
		LegacyPublicKey: c.legacyPubKey,
		PublicKey:       c.noisePubKey,
	})
}

func (c *TailscaleCoordinator) ServeNoiseUpgrade(w http.ResponseWriter, r *http.Request, clientIP string) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	conn, err := controlhttpserver.AcceptHTTP(r.Context(), w, r, c.noisePrivKey, nil)
	if err != nil {
		c.log.Debug("ts2021 noise upgrade failed", slog.String("client_ip", clientIP), slog.Any("error", err))
		return
	}
	defer conn.Close()

	peerMachinePub := conn.Peer()
	reqCtx := context.WithValue(r.Context(), tsMachineKeyCtxKey{}, peerMachinePub)
	reqCtx = context.WithValue(reqCtx, tsClientIPCtxKey{}, clientIP)

	var h2Srv http2.Server
	h2Srv.ServeConn(conn, &http2.ServeConnOpts{
		Context: reqCtx,
		BaseConfig: &http.Server{
			Handler: c.internalMux,
		},
	})
}

// --- Interactive Browser Auth Ticket Management (/api/v1/tailscale/auth/:ticket) ---

func (s *NetworkService) GetTailscaleAuthTicket(ctx context.Context, actor Actor, ticketID string) (*TailscaleAuthTicketView, error) {
	if s.tsCoord == nil {
		return nil, apperr.CapabilityUnsupported("headscale")
	}
	return s.tsCoord.getAuthTicketView(ctx, actor, ticketID)
}

func (s *NetworkService) ApproveTailscaleAuthTicket(
	ctx context.Context,
	actor Actor,
	ticketID string,
	in ApproveTailscaleTicketInput,
) (*TailscaleAuthApproveResult, error) {
	if s.tsCoord == nil {
		return nil, apperr.CapabilityUnsupported("headscale")
	}
	return s.tsCoord.approveAuthTicket(ctx, actor, ticketID, in)
}

func (c *TailscaleCoordinator) getAuthTicketView(ctx context.Context, actor Actor, ticketID string) (*TailscaleAuthTicketView, error) {
	trimmed := strings.TrimSpace(ticketID)
	c.ticketMu.Lock()
	ticket := c.tickets[trimmed]
	c.ticketMu.Unlock()

	now := time.Now().UTC()
	if ticket == nil || (!ticket.completed && !ticket.ExpiresAt.After(now)) {
		return nil, apperr.NotFound("Tailscale 设备授权请求不存在或已过期，请在终端重新执行 tailscale up")
	}

	allNets, err := c.svc.networkRepo.ListAll(ctx)
	if err != nil {
		return nil, apperr.Internal("读取可用 Tailscale 网络失败", err)
	}
	eligible := make([]TailscaleEligibleNetwork, 0)
	for i := range allNets {
		n := &allNets[i]
		if n.DriverType != protocol.DriverHeadscale || n.Status != model.NetworkStatusActive {
			continue
		}
		netPath := "/networks/" + n.ID
		if c.svc.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocateSelf) ||
			c.svc.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocate) {
			eligible = append(eligible, TailscaleEligibleNetwork{
				ID:             n.ID,
				Name:           n.Name,
				CIDRv4:         n.CIDRv4,
				PublicEndpoint: n.PublicEndpoint,
				IsolationMode:  n.IsolationMode,
			})
		}
	}

	ticket.mu.Lock()
	approved := ticket.approvedPeerID != ""
	approvedNetName := ticket.approvedNetworkName
	approvedIP := ticket.approvedIPv4
	ticket.mu.Unlock()

	return &TailscaleAuthTicketView{
		TicketID:            ticket.ID,
		Hostname:            ticket.Hostname,
		DeviceOS:            ticket.DeviceOS,
		OSVersion:           ticket.OSVersion,
		PublicKey:           ticket.PubKeyB64,
		ClientIP:            ticket.ClientIP,
		Approved:            approved,
		ApprovedNetworkName: approvedNetName,
		ApprovedIPv4:        approvedIP,
		ExpiresAt:           ticket.ExpiresAt,
		EligibleNetworks:    eligible,
	}, nil
}

func (c *TailscaleCoordinator) approveAuthTicket(
	ctx context.Context,
	actor Actor,
	ticketID string,
	in ApproveTailscaleTicketInput,
) (*TailscaleAuthApproveResult, error) {
	trimmed := strings.TrimSpace(ticketID)
	c.ticketMu.Lock()
	ticket := c.tickets[trimmed]
	c.ticketMu.Unlock()

	now := time.Now().UTC()
	if ticket == nil || !ticket.ExpiresAt.After(now) {
		return nil, apperr.NotFound("Tailscale 设备授权请求已过期，请在终端重新执行 tailscale up")
	}

	ticket.mu.Lock()
	if ticket.approvedPeerID != "" {
		res := &TailscaleAuthApproveResult{
			PeerID:       ticket.approvedPeerID,
			NetworkID:    ticket.approvedNetworkID,
			NetworkName:  ticket.approvedNetworkName,
			AssignedIPv4: ticket.approvedIPv4,
			DeviceName:   ticket.Hostname,
		}
		ticket.mu.Unlock()
		return res, nil
	}
	ticket.mu.Unlock()

	netModel, err := c.svc.networkRepo.FindByID(ctx, strings.TrimSpace(in.NetworkID))
	if err != nil || netModel == nil || netModel.Status != model.NetworkStatusActive {
		return nil, apperr.NotFound("目标 Tailscale 专网不存在或已停用")
	}
	if netModel.DriverType != protocol.DriverHeadscale {
		return nil, apperr.BadRequest("所选专网不是 Tailscale 驱动类型")
	}

	netPath := "/networks/" + netModel.ID
	if !c.svc.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocateSelf) &&
		!c.svc.rbacEngine.Has(actor.Subject, netPath, rbac.PrivPeerAllocate) {
		return nil, apperr.Forbidden("当前账号无权接入该 Tailscale 专网")
	}

	devName := strings.TrimSpace(in.DeviceName)
	if devName == "" {
		devName = ticket.Hostname
	}
	if devName == "" {
		devName = "tailscale-device"
	}

	peer, oldNodeToSync, err := c.upsertTailscalePeer(ctx, upsertTSPeerParams{
		TargetNetwork: netModel,
		OwnerUserID:   actor.UserID,
		DeviceName:    devName,
		DeviceOS:      ticket.DeviceOS,
		OSVersion:     ticket.OSVersion,
		PubKeyB64:     ticket.PubKeyB64,
		OldPubKeyB64:  ticket.OldPubKeyB64,
		MachineKey:    ticket.MachineKey,
		CapVer:        ticket.CapVer,
	})
	if err != nil {
		return nil, err
	}

	if oldNodeToSync != "" && oldNodeToSync != netModel.NodeID {
		c.svc.agentHub.NotifyNodeConfigChanged(ctx, oldNodeToSync)
	}
	c.svc.agentHub.NotifyNodeConfigChanged(ctx, netModel.NodeID)
	c.svc.webhooks.Emit("peer.enrolled", map[string]any{
		"peer_id":    peer.ID,
		"user_id":    peer.UserID,
		"network_id": netModel.ID,
		"driver":     "tailscale",
	})
	c.svc.audit.Record(ctx, actor, "tailscale.approve_device", netPath+"/peers/"+peer.ID, peer.ID,
		"批准 Tailscale 设备接入 "+peer.Name, nil)

	ticket.complete(peer.ID, netModel.ID, netModel.Name, peer.AssignedIPv4, "")

	return &TailscaleAuthApproveResult{
		PeerID:       peer.ID,
		NetworkID:    netModel.ID,
		NetworkName:  netModel.Name,
		AssignedIPv4: peer.AssignedIPv4,
		DeviceName:   peer.Name,
	}, nil
}

// --- Internal /machine/register & /machine/map Implementation ---

func (c *TailscaleCoordinator) handleMachineRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	mkey, _ := ctx.Value(tsMachineKeyCtxKey{}).(key.MachinePublic)
	clientIP, _ := ctx.Value(tsClientIPCtxKey{}).(string)

	body, err := io.ReadAll(io.LimitReader(r.Body, tsControlMsgLimit+1))
	_ = r.Body.Close()
	if err != nil || len(body) > tsControlMsgLimit {
		http.Error(w, "invalid register payload", http.StatusBadRequest)
		return
	}

	var req tailcfg.RegisterRequest
	if err := json.Unmarshal(body, &req); err != nil || req.NodeKey.IsZero() {
		http.Error(w, "malformed register request", http.StatusBadRequest)
		return
	}

	pubKeyB64 := crypto.NodePublicToBase64(req.NodeKey)
	oldPubKeyB64 := ""
	if !req.OldNodeKey.IsZero() && req.OldNodeKey != req.NodeKey {
		oldPubKeyB64 = crypto.NodePublicToBase64(req.OldNodeKey)
	}

	hostname := "tailscale-node"
	deviceOS := "unknown"
	osVersion := ""
	if req.Hostinfo != nil {
		if h := strings.TrimSpace(req.Hostinfo.Hostname); h != "" {
			hostname = h
		}
		if osName := strings.TrimSpace(req.Hostinfo.OS); osName != "" {
			deviceOS = strings.ToLower(osName)
		}
		osVersion = strings.TrimSpace(req.Hostinfo.OSVersion)
	}

	// 1. Explicit client logout (`tailscale logout` sends Expiry in the past)
	if !req.Expiry.IsZero() && req.Expiry.Before(time.Now().Add(-5*time.Second)) {
		if !mkey.IsZero() {
			if existing, _ := c.svc.peerRepo.FindByPublicKey(ctx, pubKeyB64); existing != nil && peerMatchesTailscaleMachineKey(existing, mkey) {
				c.svc.markPeerDisconnectedAndBroadcast(ctx, existing)
				c.NotifyNetworkChanged(existing.NetworkID)
			}
		}
		c.writeRegisterJSON(w, tailcfg.RegisterResponse{
			NodeKeyExpired:    true,
			MachineAuthorized: false,
		})
		return
	}

	// 2. Follow-up long-poll waiting for browser approval
	if strings.TrimSpace(req.Followup) != "" {
		ticketID := extractTicketIDFromFollowup(req.Followup)
		c.ticketMu.Lock()
		ticket := c.tickets[ticketID]
		c.ticketMu.Unlock()
		if ticket == nil {
			c.writeRegisterJSON(w, tailcfg.RegisterResponse{
				Error: "授权链接已失效，请重新执行 tailscale up",
			})
			return
		}

		select {
		case <-ctx.Done():
			return
		case <-ticket.doneCh:
		}

		ticket.mu.Lock()
		approvedPeerID := ticket.approvedPeerID
		errMsg := ticket.errMsg
		ticket.mu.Unlock()

		if errMsg != "" || approvedPeerID == "" {
			if errMsg == "" {
				errMsg = "设备授权未完成"
			}
			c.writeRegisterJSON(w, tailcfg.RegisterResponse{Error: errMsg})
			return
		}

		peer, _ := c.svc.peerRepo.FindByID(ctx, approvedPeerID)
		if peer == nil {
			c.writeRegisterJSON(w, tailcfg.RegisterResponse{Error: "设备记录不存在"})
			return
		}
		tsUser, tsLogin := c.buildTailscaleUserIdentity(ctx, peer.UserID)
		c.writeRegisterJSON(w, tailcfg.RegisterResponse{
			User:              tsUser,
			Login:             tsLogin,
			MachineAuthorized: true,
		})
		return
	}

	if mkey.IsZero() {
		http.Error(w, "missing noise machine key", http.StatusUnauthorized)
		return
	}

	// 3. Pre-Auth Key registration (`--authkey=nxwts_...`)
	if req.Auth != nil && strings.TrimSpace(req.Auth.AuthKey) != "" {
		resp := c.registerWithPreAuthKey(ctx, &req, pubKeyB64, oldPubKeyB64, mkey.String(), hostname, deviceOS, osVersion, clientIP)
		c.writeRegisterJSON(w, resp)
		return
	}

	// 4. Reconnecting existing registered device (or OldNodeKey key rotation) — strictly verified against Noise MachineKey!
	existingPeer, _ := c.svc.peerRepo.FindByPublicKey(ctx, pubKeyB64)
	if existingPeer != nil && !peerMatchesTailscaleMachineKey(existingPeer, mkey) {
		c.writeRegisterJSON(w, tailcfg.RegisterResponse{
			Error: "该节点公钥已绑定其他设备机器密钥 (MachineKey mismatch)",
		})
		return
	}
	if existingPeer == nil && oldPubKeyB64 != "" {
		if prevPeer, _ := c.svc.peerRepo.FindByPublicKey(ctx, oldPubKeyB64); prevPeer != nil {
			if peerMatchesTailscaleMachineKey(prevPeer, mkey) {
				prevPeer.PublicKey = pubKeyB64
				_ = c.svc.peerRepo.Save(ctx, prevPeer)
				existingPeer = prevPeer
				if netModel, _ := c.svc.networkRepo.FindByID(ctx, prevPeer.NetworkID); netModel != nil {
					c.svc.agentHub.NotifyNodeConfigChanged(ctx, netModel.NodeID)
				}
			}
		}
	}

	if existingPeer != nil {
		netModel, _ := c.svc.networkRepo.FindByID(ctx, existingPeer.NetworkID)
		if netModel != nil && netModel.DriverType == protocol.DriverHeadscale {
			if netModel.Status != model.NetworkStatusActive ||
				existingPeer.Status != model.PeerStatusActive ||
				c.svc.checkOwnerTrafficAndExpiryOnly(ctx, existingPeer.UserID) != nil {
				c.writeRegisterJSON(w, tailcfg.RegisterResponse{
					NodeKeyExpired:    true,
					MachineAuthorized: false,
				})
				return
			}

			meta := cloneMetaMap(existingPeer.PeerMeta.Data)
			meta["machine_key"] = mkey.String()
			meta["hostname"] = hostname
			meta["os_version"] = osVersion
			meta["cap_ver"] = int(req.Version)
			existingPeer.PeerMeta = model.NewJSONB(meta)
			if deviceOS != "unknown" {
				existingPeer.DeviceOS = deviceOS
			}
			_ = c.svc.peerRepo.Save(ctx, existingPeer)

			tsUser, tsLogin := c.buildTailscaleUserIdentity(ctx, existingPeer.UserID)
			c.writeRegisterJSON(w, tailcfg.RegisterResponse{
				User:              tsUser,
				Login:             tsLogin,
				MachineAuthorized: true,
			})
			return
		}
	}

	// 5. Interactive Browser Login flow: issue pending ticket & AuthURL
	ticket := c.getOrCreatePendingTicket(req.NodeKey, pubKeyB64, oldPubKeyB64, mkey.String(), hostname, deviceOS, osVersion, clientIP, int(req.Version))
	authURL := fmt.Sprintf("%s/tailscale/auth/%s", c.svc.resolvePublicServerURL(ctx), ticket.ID)
	c.writeRegisterJSON(w, tailcfg.RegisterResponse{
		AuthURL: authURL,
	})
}

func (c *TailscaleCoordinator) getOrCreatePendingTicket(
	nodeKey key.NodePublic,
	pubKeyB64, oldPubKeyB64, machineKey, hostname, deviceOS, osVersion, clientIP string,
	capVer int,
) *pendingTailscaleAuthTicket {
	now := time.Now().UTC()
	c.ticketMu.Lock()
	defer c.ticketMu.Unlock()

	for id, existing := range c.tickets {
		if !existing.ExpiresAt.After(now) {
			delete(c.tickets, id)
			continue
		}
		if existing.PubKeyB64 == pubKeyB64 && existing.MachineKey == machineKey && !existing.completed && existing.ExpiresAt.After(now.Add(2*time.Minute)) {
			return existing
		}
	}
	if len(c.tickets) >= 4096 {
		for id := range c.tickets {
			delete(c.tickets, id)
			break
		}
	}

	rawTok, _ := crypto.GeneratePlainRandomToken("", 16)
	t := &pendingTailscaleAuthTicket{
		ID:           rawTok,
		NodeKey:      nodeKey,
		PubKeyB64:    pubKeyB64,
		OldPubKeyB64: oldPubKeyB64,
		MachineKey:   machineKey,
		Hostname:     hostname,
		DeviceOS:     deviceOS,
		OSVersion:    osVersion,
		ClientIP:     clientIP,
		CapVer:       capVer,
		CreatedAt:    now,
		ExpiresAt:    now.Add(tsAuthTicketTTL),
		doneCh:       make(chan struct{}),
	}
	c.tickets[t.ID] = t
	return t
}

type upsertTSPeerParams struct {
	TargetNetwork *model.Network
	OwnerUserID   string
	DeviceName    string
	DeviceOS      string
	OSVersion     string
	PubKeyB64     string
	OldPubKeyB64  string
	MachineKey    string
	CapVer        int
}

func peerMatchesTailscaleMachineKey(peer *model.Peer, mkey key.MachinePublic) bool {
	if peer == nil || mkey.IsZero() {
		return false
	}
	return peerMatchesTailscaleMachineKeyStr(peer, mkey.String())
}

func peerMatchesTailscaleMachineKeyStr(peer *model.Peer, machineKey string) bool {
	if peer == nil || strings.TrimSpace(machineKey) == "" || peer.ClientMode != model.ClientModeTailscale {
		return false
	}
	if peer.PeerMeta.Data == nil {
		// Trust-On-First-Use for pre-existing Tailscale peers registered before machine_key binding
		return true
	}
	storedMK, _ := peer.PeerMeta.Data["machine_key"].(string)
	storedMK = strings.TrimSpace(storedMK)
	return storedMK == "" || storedMK == machineKey
}

func (c *TailscaleCoordinator) upsertTailscalePeer(ctx context.Context, p upsertTSPeerParams) (*model.Peer, string, error) {
	var oldNodeIDToSync string

	existing, _ := c.svc.peerRepo.FindByPublicKey(ctx, p.PubKeyB64)
	if existing != nil && (!peerMatchesTailscaleMachineKeyStr(existing, p.MachineKey) || existing.UserID != p.OwnerUserID) {
		if existing.NetworkID == p.TargetNetwork.ID {
			return nil, "", apperr.Conflict("该节点公钥已被其他设备占用")
		}
		existing = nil
	}
	if existing == nil && p.OldPubKeyB64 != "" {
		if cand, _ := c.svc.peerRepo.FindByPublicKey(ctx, p.OldPubKeyB64); cand != nil {
			if peerMatchesTailscaleMachineKeyStr(cand, p.MachineKey) && cand.UserID == p.OwnerUserID {
				existing = cand
			}
		}
	}

	if existing != nil {
		if existing.NetworkID == p.TargetNetwork.ID {
			if err := c.svc.checkOwnerTrafficAndExpiryOnly(ctx, p.OwnerUserID); err != nil {
				return nil, "", err
			}
			existing.UserID = p.OwnerUserID
			existing.PublicKey = p.PubKeyB64
			existing.ClientMode = model.ClientModeTailscale
			existing.Status = model.PeerStatusActive
			if p.DeviceName != "" {
				existing.Name = truncateRunes(p.DeviceName, 100)
			}
			if p.DeviceOS != "" && p.DeviceOS != "unknown" {
				existing.DeviceOS = p.DeviceOS
			}
			meta := cloneMetaMap(existing.PeerMeta.Data)
			meta["machine_key"] = p.MachineKey
			meta["hostname"] = p.DeviceName
			meta["os_version"] = p.OSVersion
			meta["cap_ver"] = p.CapVer
			existing.PeerMeta = model.NewJSONB(meta)
			if err := c.svc.peerRepo.Save(ctx, existing); err != nil {
				return nil, "", apperr.Internal("更新 Tailscale 设备失败", err)
			}
			return existing, "", nil
		}

		// Switching the same machine from a previous Tailscale network to TargetNetwork
		oldNetID := existing.NetworkID
		if oldNet, _ := c.svc.networkRepo.FindByID(ctx, oldNetID); oldNet != nil {
			oldNodeIDToSync = oldNet.NodeID
		}
		_ = c.svc.peerRepo.Delete(ctx, existing.ID)
		c.NotifyNetworkChanged(oldNetID)
	}

	peerName := truncateRunes(strings.TrimSpace(p.DeviceName), 100)
	if peerName == "" {
		peerName = "tailscale-node"
	}

	peer, _, _, _, err := c.svc.allocateAndCreatePeer(ctx, peerAllocParams{
		NetworkID:       p.TargetNetwork.ID,
		OwnerUserID:     p.OwnerUserID,
		Name:            peerName,
		DeviceOS:        p.DeviceOS,
		ClientMode:      model.ClientModeTailscale,
		PublicKey:       p.PubKeyB64,
		UsePresharedKey: false,
		IssueDeviceTok:  false,
	})
	if err != nil {
		return nil, oldNodeIDToSync, err
	}

	meta := map[string]any{
		"machine_key": p.MachineKey,
		"hostname":    p.DeviceName,
		"os_version":  p.OSVersion,
		"cap_ver":     p.CapVer,
	}
	peer.PeerMeta = model.NewJSONB(meta)
	_ = c.svc.peerRepo.Save(ctx, peer)

	return peer, oldNodeIDToSync, nil
}

func (c *TailscaleCoordinator) registerWithPreAuthKey(
	ctx context.Context,
	req *tailcfg.RegisterRequest,
	pubKeyB64, oldPubKeyB64, machineKey, hostname, deviceOS, osVersion, clientIP string,
) tailcfg.RegisterResponse {
	authKey := strings.TrimSpace(req.Auth.AuthKey)
	tokHash := c.svc.vault.HashToken(authKey)
	now := time.Now().UTC()

	var peer *model.Peer
	var netModel *model.Network
	var oldNodeToSync string

	err := c.svc.store.WithinTx(ctx, func(txCtx context.Context) error {
		tok, err := c.svc.peerRepo.LockEnrollTokenByHash(txCtx, tokHash)
		if err != nil {
			return apperr.Internal("读取预授权密钥失败", err)
		}
		if tok == nil || !tok.ExpiresAt.After(now) || (!tok.Reusable && tok.UsedAt != nil) {
			return apperr.Unauthorized("预授权密钥无效、已被使用或已过期")
		}

		netModel, err = c.svc.networkRepo.FindByID(txCtx, tok.NetworkID)
		if err != nil || netModel == nil || netModel.Status != model.NetworkStatusActive {
			return apperr.NotFound("目标 Tailscale 专网不存在或已停用")
		}
		if netModel.DriverType != protocol.DriverHeadscale {
			return apperr.BadRequest("该密钥不属于 Tailscale 专网")
		}

		devName := hostname
		if tok.SuggestedName != "" && (!tok.Reusable || devName == "" || devName == "tailscale-node") {
			devName = tok.SuggestedName
		}

		peer, oldNodeToSync, err = c.upsertTailscalePeer(txCtx, upsertTSPeerParams{
			TargetNetwork: netModel,
			OwnerUserID:   tok.UserID,
			DeviceName:    devName,
			DeviceOS:      deviceOS,
			OSVersion:     osVersion,
			PubKeyB64:     pubKeyB64,
			OldPubKeyB64:  oldPubKeyB64,
			MachineKey:    machineKey,
			CapVer:        int(req.Version),
		})
		if err != nil {
			return err
		}
		return c.svc.peerRepo.MarkEnrollTokenUsed(txCtx, tok.ID, peer.ID)
	})
	if err != nil {
		appErr := apperr.From(err)
		return tailcfg.RegisterResponse{
			Error: appErr.Message,
		}
	}

	if oldNodeToSync != "" && oldNodeToSync != netModel.NodeID {
		c.svc.agentHub.NotifyNodeConfigChanged(ctx, oldNodeToSync)
	}
	c.svc.agentHub.NotifyNodeConfigChanged(ctx, netModel.NodeID)
	c.svc.webhooks.Emit("peer.enrolled", map[string]any{
		"peer_id":    peer.ID,
		"user_id":    peer.UserID,
		"network_id": netModel.ID,
		"driver":     "tailscale",
	})
	c.svc.audit.Record(ctx, Actor{UserID: peer.UserID, Username: "tailscale-client", ClientIP: clientIP},
		"tailscale.enroll", "/networks/"+netModel.ID+"/peers/"+peer.ID, peer.ID,
		"Tailscale 客户端凭预授权密钥注册 "+peer.Name, nil)

	tsUser, tsLogin := c.buildTailscaleUserIdentity(ctx, peer.UserID)
	return tailcfg.RegisterResponse{
		User:              tsUser,
		Login:             tsLogin,
		MachineAuthorized: true,
	}
}

func (c *TailscaleCoordinator) handleMachineMap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	mkey, _ := ctx.Value(tsMachineKeyCtxKey{}).(key.MachinePublic)
	clientIP, _ := ctx.Value(tsClientIPCtxKey{}).(string)

	body, err := io.ReadAll(io.LimitReader(r.Body, tsControlMsgLimit+1))
	_ = r.Body.Close()
	if err != nil || len(body) > tsControlMsgLimit {
		http.Error(w, "invalid map request payload", http.StatusBadRequest)
		return
	}

	var req tailcfg.MapRequest
	if err := json.Unmarshal(body, &req); err != nil || req.NodeKey.IsZero() {
		http.Error(w, "malformed map request", http.StatusBadRequest)
		return
	}

	pubKeyB64 := crypto.NodePublicToBase64(req.NodeKey)
	peer, err := c.svc.peerRepo.FindByPublicKey(ctx, pubKeyB64)
	if err != nil || peer == nil || !peerMatchesTailscaleMachineKey(peer, mkey) {
		http.Error(w, "unknown or unauthorized node key", http.StatusUnauthorized)
		return
	}
	if !mkey.IsZero() {
		var storedMK string
		if peer.PeerMeta.Data != nil {
			storedMK, _ = peer.PeerMeta.Data["machine_key"].(string)
		}
		if strings.TrimSpace(storedMK) == "" {
			meta := cloneMetaMap(peer.PeerMeta.Data)
			meta["machine_key"] = mkey.String()
			peer.PeerMeta = model.NewJSONB(meta)
			_ = c.svc.peerRepo.Save(ctx, peer)
		}
	}

	netModel, err := c.svc.networkRepo.FindByID(ctx, peer.NetworkID)
	if err != nil || netModel == nil || netModel.DriverType != protocol.DriverHeadscale {
		http.Error(w, "network unavailable", http.StatusNotFound)
		return
	}

	compress := req.Compress == "zstd"

	// Check if peer or owner account is disabled / quota-exhausted / expired
	if c.isPeerSuspendedOrExpired(ctx, netModel, peer) {
		w.WriteHeader(http.StatusOK)
		expiredRes := c.buildExpiredMapResponse(peer, req.NodeKey)
		_ = c.writeMapFrame(w, compress, expiredRes)
		return
	}

	if !req.ReadOnly {
		c.updatePeerRuntimeFromMapRequest(ctx, netModel, peer, &req, mkey.String(), clientIP)
	}

	// Lite endpoint update (`OmitPeers && !Stream && !ReadOnly`): update DB & notify peers without breaking active stream.
	if !req.Stream && req.OmitPeers && !req.ReadOnly {
		c.NotifyNetworkChangedExcept(netModel.ID, peer.ID)
		w.WriteHeader(http.StatusOK)
		return
	}

	streaming := req.Stream && !req.ReadOnly
	var sess *tsMapStreamSession
	if streaming {
		sess = &tsMapStreamSession{
			peerID:    peer.ID,
			networkID: netModel.ID,
			wakeCh:    make(chan struct{}, 1),
		}
		c.streamMu.Lock()
		prev := c.streams[peer.ID]
		c.streams[peer.ID] = sess
		c.streamMu.Unlock()
		if prev != nil {
			prev.close()
		}

		// Broadcast real-time online status to Web Panel SSE & sibling Tailscale peers
		c.publishPeerOnlineSSE(peer)
		c.NotifyNetworkChangedExcept(netModel.ID, peer.ID)

		defer func() {
			sess.close()
			stillCurrent := false
			c.streamMu.Lock()
			if cur, ok := c.streams[peer.ID]; ok && cur == sess {
				delete(c.streams, peer.ID)
				stillCurrent = true
			}
			c.streamMu.Unlock()

			if stillCurrent {
				bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if latestPeer, _ := c.svc.peerRepo.FindByID(bgCtx, peer.ID); latestPeer != nil {
					c.svc.markPeerDisconnectedAndBroadcast(bgCtx, latestPeer)
				}
				c.NotifyNetworkChangedExcept(netModel.ID, peer.ID)
			}
		}()
	}

	w.WriteHeader(http.StatusOK)

	keepAliveBase := 50 * time.Second
	for {
		latestPeer, pErr := c.svc.peerRepo.FindByID(ctx, peer.ID)
		latestNet, nErr := c.svc.networkRepo.FindByID(ctx, netModel.ID)
		if pErr != nil || nErr != nil || latestPeer == nil || latestNet == nil || c.isPeerSuspendedOrExpired(ctx, latestNet, latestPeer) {
			expiredRes := c.buildExpiredMapResponse(peer, req.NodeKey)
			_ = c.writeMapFrame(w, compress, expiredRes)
			return
		}

		mapResp, buildErr := c.buildMapResponse(ctx, latestNet, latestPeer, &req)
		if buildErr != nil {
			c.log.Warn("build tailscale MapResponse failed", slog.String("peer_id", peer.ID), slog.Any("error", buildErr))
			return
		}
		if err := c.writeMapFrame(w, compress, mapResp); err != nil {
			return
		}

		if !streaming {
			return
		}

		for {
			waitDur := keepAliveBase + rand.N(8*time.Second)
			timer := time.NewTimer(waitDur)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case _, ok := <-sess.wakeCh:
				timer.Stop()
				if !ok {
					return
				}
				goto sendNextMap
			case <-timer.C:
				if req.KeepAlive {
					if err := c.writeMapFrame(w, compress, map[string]bool{"KeepAlive": true}); err != nil {
						return
					}
				}
				// Refresh LastHandshakeAt so IsPeerOnline stays true even during pure P2P Direct traffic (0 DERP bytes).
				now := time.Now().UTC()
				_ = c.svc.peerRepo.AccumulatePeerTraffic(ctx, latestPeer, 0, 0, "", &now, now)
			}
		}
	sendNextMap:
	}
}

func (c *TailscaleCoordinator) isPeerSuspendedOrExpired(ctx context.Context, netModel *model.Network, peer *model.Peer) bool {
	if netModel == nil || netModel.Status != model.NetworkStatusActive {
		return true
	}
	if peer == nil || peer.Status != model.PeerStatusActive {
		return true
	}
	return c.svc.checkOwnerTrafficAndExpiryOnly(ctx, peer.UserID) != nil
}

func (c *TailscaleCoordinator) updatePeerRuntimeFromMapRequest(
	ctx context.Context,
	netModel *model.Network,
	peer *model.Peer,
	req *tailcfg.MapRequest,
	machineKey string,
	clientIP string,
) {
	meta := cloneMetaMap(peer.PeerMeta.Data)
	if machineKey != "" {
		meta["machine_key"] = machineKey
	}
	if !req.DiscoKey.IsZero() {
		if txt, err := req.DiscoKey.MarshalText(); err == nil {
			meta["disco_key"] = string(txt)
		}
	}
	if req.Version > 0 {
		meta["cap_ver"] = int(req.Version)
	}

	routes, _ := c.svc.networkRepo.ListRoutes(ctx, netModel.ID)
	excludedEndpointPfxs := collectOverlayExcludedPrefixes(netModel, routes)
	cleanedEPs := cleanTailscaleEndpoints(req.Endpoints)
	filteredEPs := make([]netip.AddrPort, 0, len(cleanedEPs))
	for _, ep := range cleanedEPs {
		if isAllowedUnderlayEndpointAddr(ep, excludedEndpointPfxs) {
			filteredEPs = append(filteredEPs, ep)
		}
	}
	if len(filteredEPs) > 0 {
		epStrings := make([]string, len(filteredEPs))
		for i, ep := range filteredEPs {
			epStrings[i] = ep.String()
		}
		meta["endpoints"] = epStrings
		peer.LastEndpoint = filteredEPs[0].String()
	} else if clientIP != "" && peer.LastEndpoint == "" {
		peer.LastEndpoint = clientIP
	}

	if req.Hostinfo != nil {
		if h := strings.TrimSpace(req.Hostinfo.Hostname); h != "" {
			meta["hostname"] = h
		}
		if osName := strings.TrimSpace(req.Hostinfo.OS); osName != "" {
			peer.DeviceOS = strings.ToLower(osName)
		}
		if osVer := strings.TrimSpace(req.Hostinfo.OSVersion); osVer != "" {
			meta["os_version"] = osVer
		}
		if ipnVer := strings.TrimSpace(req.Hostinfo.IPNVersion); ipnVer != "" {
			meta["ipn_version"] = ipnVer
		}
		if req.Hostinfo.NetInfo != nil && req.Hostinfo.NetInfo.PreferredDERP > 0 {
			meta["home_derp"] = req.Hostinfo.NetInfo.PreferredDERP
		}

		// Auto-discover advertised subnet routes (`--advertise-routes` / `--advertise-exit-node`) as disabled pending routes in RoutesPanel!
		if len(req.Hostinfo.RoutableIPs) > 0 {
			const maxAdvertisedPerPeer = 32
			const maxTotalRoutesPerNet = 200
			advList := make([]string, 0, min(len(req.Hostinfo.RoutableIPs), maxAdvertisedPerPeer))
			existingRoutes, _ := c.svc.networkRepo.ListRoutes(ctx, netModel.ID)
			existingCIDRs := make(map[string]struct{}, len(existingRoutes))
			for _, rt := range existingRoutes {
				existingCIDRs[rt.DestinationCIDR] = struct{}{}
			}

			for _, pfx := range req.Hostinfo.RoutableIPs {
				if len(advList) >= maxAdvertisedPerPeer {
					break
				}
				if !pfx.Addr().Is4() {
					continue
				}
				validPfx, vErr := ipam.ValidateRoutableSubnetCIDR(pfx.Masked().String(), netModel.CIDRv4)
				if vErr != nil {
					continue
				}
				masked := validPfx.String()
				advList = append(advList, masked)
				if _, exists := existingCIDRs[masked]; !exists && len(existingCIDRs) < maxTotalRoutesPerNet {
					peerIDCopy := peer.ID
					desc := fmt.Sprintf("Tailscale 终端上报路由 (%s)", peer.Name)
					if masked == "0.0.0.0/0" {
						desc = fmt.Sprintf("Tailscale 出口节点 Exit Node (%s)", peer.Name)
					}
					_ = c.svc.networkRepo.CreateRoute(ctx, &model.Route{
						NetworkID:       netModel.ID,
						DestinationCIDR: masked,
						ViaPeerID:       &peerIDCopy,
						Description:     desc,
						Enabled:         false, // Admin approves with one toggle in RoutesPanel
					})
					existingCIDRs[masked] = struct{}{}
				}
			}
			meta["advertised_routes"] = advList
		}
	}

	now := time.Now().UTC()
	peer.LastHandshakeAt = &now
	peer.DisconnectedAt = nil
	peer.PeerMeta = model.NewJSONB(meta)
	_ = c.svc.peerRepo.Save(ctx, peer)
}

func (c *TailscaleCoordinator) publishPeerOnlineSSE(peer *model.Peer) {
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
	c.svc.sse.Publish("peer.telemetry", "/networks/"+peer.NetworkID, rbac.PrivPeerAudit, peer.UserID, payload)
	c.svc.sse.Publish("peer.online", "/system", rbac.PrivSysAudit, "", payload)
}

func (c *TailscaleCoordinator) buildExpiredMapResponse(peer *model.Peer, nodeKey key.NodePublic) *tailcfg.MapResponse {
	now := time.Now().UTC()
	past := now.Add(-1 * time.Minute)
	var addrs []netip.Prefix
	if ip, err := netip.ParseAddr(peer.AssignedIPv4); err == nil {
		addrs = []netip.Prefix{netip.PrefixFrom(ip, 32)}
	}
	return &tailcfg.MapResponse{
		ControlTime: &now,
		Node: &tailcfg.Node{
			ID:         uuidToTailscaleNodeID(peer.ID),
			StableID:   tailcfg.StableNodeID(peer.ID),
			Key:        nodeKey,
			KeyExpiry:  past,
			Expired:    true,
			Addresses:  addrs,
			AllowedIPs: addrs,
		},
		Peers: []*tailcfg.Node{},
	}
}

func (c *TailscaleCoordinator) buildMapResponse(
	ctx context.Context,
	netModel *model.Network,
	selfPeer *model.Peer,
	req *tailcfg.MapRequest,
) (*tailcfg.MapResponse, error) {
	activePeers, err := c.svc.peerRepo.ListActiveByNetwork(ctx, netModel.ID)
	if err != nil {
		return nil, err
	}
	routes, err := c.svc.networkRepo.ListRoutes(ctx, netModel.ID)
	if err != nil {
		return nil, err
	}
	fwRules, err := c.svc.networkRepo.ListFirewallRules(ctx, netModel.ID)
	if err != nil {
		return nil, err
	}

	derpMap := c.buildNetworkDERPMap(ctx, netModel)
	magicDomain := fmt.Sprintf("%s.nxw.internal", sanitizeDNSLabel(netModel.InterfaceName))
	enableMagicDNS := true
	if netModel.DriverMeta.Data != nil {
		if b, ok := netModel.DriverMeta.Data["enable_magic_dns"].(bool); ok {
			enableMagicDNS = b
		}
	}

	// Group enabled subnet routes and exit-node routes by ViaPeerID
	primaryRoutesByPeer := make(map[string][]netip.Prefix)
	exitNodeByPeer := make(map[string]bool)
	for _, rt := range routes {
		if !rt.Enabled || rt.ViaPeerID == nil || *rt.ViaPeerID == "" {
			continue
		}
		pfx, parseErr := netip.ParsePrefix(rt.DestinationCIDR)
		if parseErr != nil || !pfx.Addr().Is4() {
			continue
		}
		pfx = pfx.Masked()
		if pfx.Bits() == 0 {
			exitNodeByPeer[*rt.ViaPeerID] = true
		} else {
			primaryRoutesByPeer[*rt.ViaPeerID] = append(primaryRoutesByPeer[*rt.ViaPeerID], pfx)
		}
	}
	excludedEndpointPfxs := collectOverlayExcludedPrefixes(netModel, routes)

	// Assign unique DNS labels per peer in the network
	usedLabels := make(map[string]int, len(activePeers))
	peerLabels := make(map[string]string, len(activePeers))
	for i := range activePeers {
		p := &activePeers[i]
		base := sanitizeDNSLabel(p.Name)
		usedLabels[base]++
		if usedLabels[base] > 1 {
			base = fmt.Sprintf("%s-%d", base, p.TCClassMinor)
		}
		peerLabels[p.ID] = base
	}

	userProfileMap := make(map[tailcfg.UserID]tailcfg.UserProfile)
	ensureUserProfile := func(userID string) tailcfg.UserID {
		tsUID := uuidToTailscaleUserID(userID)
		if _, exists := userProfileMap[tsUID]; !exists {
			u, l := c.buildTailscaleUserIdentity(ctx, userID)
			userProfileMap[tsUID] = tailcfg.UserProfile{
				ID:          u.ID,
				LoginName:   l.LoginName,
				DisplayName: u.DisplayName,
			}
		}
		return tsUID
	}

	buildTSNode := func(p *model.Peer, isSelf bool) (*tailcfg.Node, bool) {
		np, keyErr := crypto.NodePublicFromBase64(p.PublicKey)
		if keyErr != nil {
			return nil, false
		}
		ip, ipErr := netip.ParseAddr(p.AssignedIPv4)
		if ipErr != nil || !ip.Is4() {
			return nil, false
		}
		selfPfx := netip.PrefixFrom(ip, 32)
		addrs := []netip.Prefix{selfPfx}
		allowed := []netip.Prefix{selfPfx}

		primRoutes := primaryRoutesByPeer[p.ID]
		if len(primRoutes) > 0 {
			allowed = append(allowed, primRoutes...)
		}
		if exitNodeByPeer[p.ID] || (netModel.EnableNATExit && len(primRoutes) > 0) {
			if exitNodeByPeer[p.ID] {
				allowed = append(allowed, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
			}
		}

		meta := p.PeerMeta.Data
		var machinePub key.MachinePublic
		if mkStr, _ := meta["machine_key"].(string); mkStr != "" {
			_ = machinePub.UnmarshalText([]byte(mkStr))
		}
		var discoPub key.DiscoPublic
		if dkStr, _ := meta["disco_key"].(string); dkStr != "" {
			_ = discoPub.UnmarshalText([]byte(dkStr))
		}

		var endpoints []netip.AddrPort
		if rawEPs, ok := meta["endpoints"].([]any); ok {
			for _, item := range rawEPs {
				if s, isStr := item.(string); isStr {
					if ap, apErr := netip.ParseAddrPort(s); apErr == nil && isAllowedUnderlayEndpointAddr(ap, excludedEndpointPfxs) {
						endpoints = append(endpoints, ap)
					}
				}
			}
		} else if strEPs, ok := meta["endpoints"].([]string); ok {
			for _, s := range strEPs {
				if ap, apErr := netip.ParseAddrPort(s); apErr == nil && isAllowedUnderlayEndpointAddr(ap, excludedEndpointPfxs) {
					endpoints = append(endpoints, ap)
				}
			}
		}

		homeDERP := tsPrimaryDERPRegionID
		if hdFloat, ok := meta["home_derp"].(float64); ok && int(hdFloat) > 0 {
			if _, regionExists := derpMap.Regions[int(hdFloat)]; regionExists {
				homeDERP = int(hdFloat)
			}
		} else if hdInt, ok := meta["home_derp"].(int); ok && hdInt > 0 {
			if _, regionExists := derpMap.Regions[hdInt]; regionExists {
				homeDERP = hdInt
			}
		}

		// Default non-ts2021 peers (NexusWAN native BoringTun clients) to standard RFC WireGuard CapabilityVersion (90),
		// so official Tailscale v1.106+ negotiates standard Noise_IKpsk2 instead of proprietary PQ-hybrid handshakes,
		// while two official Tailscale v1.106+ peers keep their advertised `meta["cap_ver"]` for PQ-hybrid between themselves!
		capVer := tailcfg.CapabilityVersion(90)
		if isSelf && req.Version > 0 {
			capVer = req.Version
		}
		if cvFloat, ok := meta["cap_ver"].(float64); ok && int(cvFloat) > 0 {
			capVer = tailcfg.CapabilityVersion(int(cvFloat))
		} else if cvInt, ok := meta["cap_ver"].(int); ok && cvInt > 0 {
			capVer = tailcfg.CapabilityVersion(cvInt)
		}

		label := peerLabels[p.ID]
		if label == "" {
			label = sanitizeDNSLabel(p.Name)
		}
		fqdn := label + "." + magicDomain + "."

		hi := &tailcfg.Hostinfo{
			Hostname: label,
			OS:       p.DeviceOS,
		}
		if osVer, _ := meta["os_version"].(string); osVer != "" {
			hi.OSVersion = osVer
		}

		online := isSelf || c.isPeerStreamConnected(p.ID) || model.IsPeerOnline(p)
		var lastSeen *time.Time
		if !online && p.LastHandshakeAt != nil {
			hsCopy := *p.LastHandshakeAt
			lastSeen = &hsCopy
		}

		tsUID := ensureUserProfile(p.UserID)
		tsNode := &tailcfg.Node{
			ID:                   uuidToTailscaleNodeID(p.ID),
			StableID:             tailcfg.StableNodeID(p.ID),
			Name:                 fqdn,
			ComputedName:         label,
			ComputedNameWithHost: label,
			User:                 tsUID,
			Key:                  np,
			Machine:              machinePub,
			DiscoKey:             discoPub,
			Addresses:            addrs,
			AllowedIPs:           allowed,
			PrimaryRoutes:        primRoutes,
			Endpoints:            endpoints,
			HomeDERP:             homeDERP,
			Hostinfo:             hi.View(),
			Created:              p.CreatedAt.UTC(),
			Cap:                  capVer,
			Online:               &online,
			LastSeen:             lastSeen,
			MachineAuthorized:    true,
			Capabilities:         []tailcfg.NodeCapability{tailcfg.NodeAttrDisableUPnP},
		}
		if req.Version < 111 {
			tsNode.LegacyDERPString = fmt.Sprintf("127.3.3.40:%d", homeDERP)
		}
		return tsNode, true
	}

	selfNode, ok := buildTSNode(selfPeer, true)
	if !ok {
		return nil, errors.New("invalid self tailscale node record")
	}

	peerNodes := make([]*tailcfg.Node, 0, len(activePeers))
	if !req.OmitPeers {
		for i := range activePeers {
			p := &activePeers[i]
			if p.ID == selfPeer.ID {
				continue
			}
			if n, valid := buildTSNode(p, false); valid {
				peerNodes = append(peerNodes, n)
			}
		}
		sort.Slice(peerNodes, func(i, j int) bool {
			return peerNodes[i].ID < peerNodes[j].ID
		})
	}

	compiledFWRules := c.svc.agentHub.CompileFirewallRuleSpecs(ctx, netModel.CIDRv4, activePeers, fwRules)
	packetFilter := compileTailscalePacketFilter(
		netModel,
		selfPeer,
		primaryRoutesByPeer[selfPeer.ID],
		exitNodeByPeer[selfPeer.ID],
		activePeers,
		compiledFWRules,
	)

	dnsCfg := c.buildDNSConfig(netModel, magicDomain, enableMagicDNS)
	profiles := make([]tailcfg.UserProfile, 0, len(userProfileMap))
	for _, up := range userProfileMap {
		profiles = append(profiles, up)
	}
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].ID < profiles[j].ID })

	now := time.Now().UTC()
	return &tailcfg.MapResponse{
		Node:            selfNode,
		Peers:           peerNodes,
		DERPMap:         derpMap,
		DNSConfig:       dnsCfg,
		Domain:          magicDomain,
		CollectServices: opt.False,
		PacketFilter:    packetFilter,
		UserProfiles:    profiles,
		ControlTime:     &now,
	}, nil
}

func (c *TailscaleCoordinator) buildNetworkDERPMap(ctx context.Context, netModel *model.Network) *tailcfg.DERPMap {
	node, _ := c.svc.nodeRepo.FindByID(ctx, netModel.NodeID)

	fallbackHost := ""
	regionCode := "nxw"
	regionName := "NexusWAN Edge DERP"
	if node != nil {
		fallbackHost = node.PublicHost
		if rc := sanitizeDNSLabel(node.Region); rc != "" {
			regionCode = rc
		}
		regionName = "NexusWAN · " + node.Name
	}

	host, port := parseEndpointHostPort(netModel.PublicEndpoint, fallbackHost, netModel.ListenPort)

	// Ensure self-signed DERP cert SHA-256 is ready and unexpired (<30d renewal) under a transactional lock
	certSHA256, certChanged := c.svc.EnsureNetworkDERPCert(ctx, netModel, host)
	if certChanged {
		c.svc.agentHub.NotifyNodeConfigChanged(ctx, netModel.NodeID)
	}

	derpNode := &tailcfg.DERPNode{
		Name:     "901a",
		RegionID: tsPrimaryDERPRegionID,
		HostName: host,
		DERPPort: port,
		STUNPort: port,
	}
	if certSHA256 != "" {
		derpNode.CertName = "sha256-raw:" + certSHA256
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			derpNode.IPv4 = ip.String()
			derpNode.IPv6 = "none"
		} else if ip.Is6() {
			derpNode.IPv6 = ip.String()
			derpNode.IPv4 = "none"
		}
	}

	enablePublicDERP := false
	if netModel.DriverMeta.Data != nil {
		if b, ok := netModel.DriverMeta.Data["enable_public_derp"].(bool); ok {
			enablePublicDERP = b
		}
	}

	dm := &tailcfg.DERPMap{
		OmitDefaultRegions: !enablePublicDERP,
		Regions: map[int]*tailcfg.DERPRegion{
			tsPrimaryDERPRegionID: {
				RegionID:   tsPrimaryDERPRegionID,
				RegionCode: regionCode,
				RegionName: regionName,
				Nodes:      []*tailcfg.DERPNode{derpNode},
			},
		},
	}

	if enablePublicDERP {
		pubMap := dnsfallback.GetDERPMap()
		if pubMap != nil {
			for id, reg := range pubMap.Regions {
				if id < 900 && reg != nil {
					dm.Regions[id] = reg.Clone()
				}
			}
		}
	}
	return dm
}

func (c *TailscaleCoordinator) buildDNSConfig(netModel *model.Network, magicDomain string, enableMagicDNS bool) *tailcfg.DNSConfig {
	var resolvers []*dnstype.Resolver
	var nameservers []netip.Addr
	for _, s := range netModel.DNSServers.Data {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		resolvers = append(resolvers, &dnstype.Resolver{Addr: trimmed})
		if ip, err := netip.ParseAddr(trimmed); err == nil {
			nameservers = append(nameservers, ip)
		}
	}

	cfg := &tailcfg.DNSConfig{
		Resolvers:   resolvers,
		Nameservers: nameservers,
		Proxied:     enableMagicDNS,
	}
	if enableMagicDNS && magicDomain != "" {
		cfg.Domains = []string{magicDomain}
	}
	return cfg
}

func (c *TailscaleCoordinator) buildTailscaleUserIdentity(ctx context.Context, userID string) (tailcfg.User, tailcfg.Login) {
	tsUID := uuidToTailscaleUserID(userID)
	username := "user"
	if u, err := c.svc.userRepo.FindByID(ctx, userID); err == nil && u != nil && u.Username != "" {
		username = u.Username
	}
	loginName := username + "@nexuswan.local"
	return tailcfg.User{
			ID:          tsUID,
			DisplayName: username,
		}, tailcfg.Login{
			ID:          tailcfg.LoginID(tsUID),
			Provider:    "nexuswan",
			LoginName:   loginName,
			DisplayName: username,
		}
}

func (c *TailscaleCoordinator) writeRegisterJSON(w http.ResponseWriter, resp tailcfg.RegisterResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func (c *TailscaleCoordinator) writeMapFrame(w http.ResponseWriter, compress bool, payload any) error {
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	wire := rawJSON
	if compress {
		wire = zstdframe.AppendEncode(nil, rawJSON, zstdframe.FastestCompression)
	}
	if len(wire) > 16<<20 {
		return fmt.Errorf("tailscale map response frame exceeds 16 MiB (%d)", len(wire))
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(wire)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := w.Write(wire); err != nil {
		return err
	}
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	return nil
}

// --- Pure Utility Helpers ---

func uuidToTailscaleNodeID(rawUUID string) tailcfg.NodeID {
	u, err := uuid.Parse(rawUUID)
	if err != nil {
		return 1
	}
	v := int64(binary.BigEndian.Uint64(u[:8]) & 0x001fffffffffffff) // Fits safely inside JS 53-bit integer & positive int64
	if v <= 0 {
		v = 1
	}
	return tailcfg.NodeID(v)
}

func uuidToTailscaleUserID(rawUUID string) tailcfg.UserID {
	return tailcfg.UserID(uuidToTailscaleNodeID(rawUUID))
}

func sanitizeDNSLabel(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	cleaned := nonDNSLabelChars.ReplaceAllString(lower, "-")
	cleaned = strings.Trim(cleaned, "-")
	if len(cleaned) > 48 {
		cleaned = strings.Trim(cleaned[:48], "-")
	}
	if cleaned == "" {
		return "device"
	}
	return cleaned
}

func parseEndpointHostPort(endpoint, fallbackHost string, fallbackPort int) (host string, port int) {
	port = fallbackPort
	if port <= 0 {
		port = 51820
	}
	ep := strings.TrimSpace(endpoint)
	if ep != "" {
		if h, pStr, err := net.SplitHostPort(ep); err == nil && h != "" {
			host = strings.Trim(h, "[]")
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
				port = p
			}
			return host, port
		}
		host = strings.Trim(ep, "[]")
		return host, port
	}
	return strings.Trim(strings.TrimSpace(fallbackHost), "[]"), port
}

func cleanTailscaleEndpoints(eps []netip.AddrPort) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(eps))
	for _, ep := range eps {
		ip := ep.Addr()
		if !ip.IsValid() || ip.Zone() != "" {
			continue
		}
		if ip.Is6() && ip.IsLinkLocalUnicast() {
			continue
		}
		out = append(out, ep)
	}
	return out
}

func extractTicketIDFromFollowup(followup string) string {
	u, err := url.Parse(strings.TrimSpace(followup))
	pathStr := followup
	if err == nil && u.Path != "" {
		pathStr = u.Path
	}
	idx := strings.LastIndex(pathStr, "/")
	if idx >= 0 && idx+1 < len(pathStr) {
		return pathStr[idx+1:]
	}
	return strings.TrimSpace(pathStr)
}

func cloneMetaMap(src map[string]any) map[string]any {
	out := make(map[string]any, len(src)+4)
	for k, v := range src {
		out[k] = v
	}
	return out
}

func truncateRunes(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}
