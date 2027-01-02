package agenthub

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/ipam"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/engine"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"github.com/nexuswan/nexuswan/server/internal/repo"
	"github.com/nexuswan/nexuswan/server/internal/ssehub"
)

type agentSession struct {
	nodeID  string
	conn    *websocket.Conn
	cipher  *crypto.SessionCipher
	writeMu sync.Mutex
	done    chan struct{}
}

func (s *agentSession) send(env protocol.StreamEnvelope) error {
	rawPlain, err := json.Marshal(env)
	if err != nil {
		return err
	}
	frame, err := s.cipher.Seal(rawPlain)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return s.conn.WriteJSON(frame)
}

func (s *agentSession) close() {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	_ = s.conn.Close()
}

// Hub orchestrates live bidirectional WebSocket sessions with distributed Edge Agents,
// compiling declarative DesiredNodeState snapshots and accounting multiplied peer traffic deltas.
type Hub struct {
	nodeRepo    *repo.NodeRepo
	networkRepo *repo.NetworkRepo
	peerRepo    *repo.PeerRepo
	userRepo    *repo.UserRepo
	rbacRepo    *repo.RBACRepo
	vault       *crypto.Vault
	sse         *ssehub.Hub
	webhooks    *engine.WebhookDispatcher
	log         *slog.Logger

	mu              sync.RWMutex
	sessions        map[string]*agentSession
	changeListeners []func(ctx context.Context, nodeID string)
	batchMu         sync.Mutex
	seenBatches     map[string]map[string]time.Time // nodeID -> batchID -> seenAt
}

func NewHub(
	nodeRepo *repo.NodeRepo,
	networkRepo *repo.NetworkRepo,
	peerRepo *repo.PeerRepo,
	userRepo *repo.UserRepo,
	rbacRepo *repo.RBACRepo,
	vault *crypto.Vault,
	sse *ssehub.Hub,
	webhooks *engine.WebhookDispatcher,
	log *slog.Logger,
) *Hub {
	return &Hub{
		nodeRepo:    nodeRepo,
		networkRepo: networkRepo,
		peerRepo:    peerRepo,
		userRepo:    userRepo,
		rbacRepo:    rbacRepo,
		vault:       vault,
		sse:         sse,
		webhooks:    webhooks,
		log:         log.With(slog.String("module", "agenthub")),
		sessions:    make(map[string]*agentSession),
		seenBatches: make(map[string]map[string]time.Time),
	}
}

func (h *Hub) IsNodeConnected(nodeID string) bool {
	h.mu.RLock()
	_, ok := h.sessions[nodeID]
	h.mu.RUnlock()
	return ok
}

// DisconnectNode forcibly terminates an active Edge Agent stream (e.g., on token rotation or node deletion).
func (h *Hub) DisconnectNode(nodeID string) {
	h.mu.Lock()
	sess, ok := h.sessions[nodeID]
	if ok {
		delete(h.sessions, nodeID)
	}
	h.mu.Unlock()
	if ok {
		sess.close()
	}
}

// AddNodeConfigChangeListener registers a hook invoked whenever a node's networks, peers, routes,
// firewall policies, or user quotas change (used by the embedded Tailscale ts2021 coordinator).
func (h *Hub) AddNodeConfigChangeListener(fn func(ctx context.Context, nodeID string)) {
	if fn == nil {
		return
	}
	h.mu.Lock()
	h.changeListeners = append(h.changeListeners, fn)
	h.mu.Unlock()
}

// NotifyNodeConfigChanged increments the node's desired revision and pushes the updated DesiredNodeState in <1s if online.
func (h *Hub) NotifyNodeConfigChanged(ctx context.Context, nodeID string) {
	if nodeID == "" {
		return
	}
	if _, err := h.nodeRepo.BumpDesiredRevision(ctx, nodeID); err != nil {
		h.log.Error("failed to bump node desired revision", slog.String("node_id", nodeID), slog.Any("error", err))
		return
	}
	h.pushDesiredStateToConnectedAgent(ctx, nodeID, protocol.MsgServerDesiredSync)

	h.mu.RLock()
	listeners := make([]func(context.Context, string), len(h.changeListeners))
	copy(listeners, h.changeListeners)
	h.mu.RUnlock()
	for _, fn := range listeners {
		fn(ctx, nodeID)
	}
}

// ForceReconcileNode pushes an immediate full reconciliation command to the connected Edge Agent.
func (h *Hub) ForceReconcileNode(ctx context.Context, nodeID string) bool {
	if !h.IsNodeConnected(nodeID) {
		return false
	}
	_, _ = h.nodeRepo.BumpDesiredRevision(ctx, nodeID)
	h.pushDesiredStateToConnectedAgent(ctx, nodeID, protocol.MsgServerForceSync)
	return true
}

func (h *Hub) pushDesiredStateToConnectedAgent(ctx context.Context, nodeID string, msgType protocol.StreamMessageType) {
	h.mu.RLock()
	sess, ok := h.sessions[nodeID]
	h.mu.RUnlock()
	if !ok {
		return
	}

	state, err := h.CompileDesiredNodeState(ctx, nodeID)
	if err != nil {
		h.log.Error("compile desired node state failed", slog.String("node_id", nodeID), slog.Any("error", err))
		return
	}
	env, err := protocol.NewStreamEnvelope(msgType, "", state)
	if err != nil {
		return
	}
	if err := sess.send(env); err != nil {
		h.log.Warn("push desired state to agent failed", slog.String("node_id", nodeID), slog.Any("error", err))
	}
}

// HandleAgentStream manages the lifecycle of a mutually E2EE-authenticated Edge Agent WebSocket connection.
func (h *Hub) HandleAgentStream(ctx context.Context, node *model.GatewayNode, conn *websocket.Conn, sessionCipher *crypto.SessionCipher) {
	sess := &agentSession{
		nodeID: node.ID,
		conn:   conn,
		cipher: sessionCipher,
		done:   make(chan struct{}),
	}

	// Replace any stale connection for the same node cleanly.
	h.mu.Lock()
	if prev, exists := h.sessions[node.ID]; exists {
		prev.close()
	}
	h.sessions[node.ID] = sess
	h.mu.Unlock()

	h.log.Info("edge agent connected", slog.String("node_id", node.ID), slog.String("node_name", node.Name))

	defer func() {
		wasCurrent := false
		h.mu.Lock()
		if current, ok := h.sessions[node.ID]; ok && current == sess {
			delete(h.sessions, node.ID)
			wasCurrent = true
		}
		h.mu.Unlock()
		sess.close()

		if wasCurrent {
			bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = h.nodeRepo.MarkNodeOffline(bgCtx, node.ID)
			h.sse.Publish("node.offline", "/nodes/"+node.ID, rbac.PrivNodeAudit, "", map[string]any{
				"node_id":   node.ID,
				"node_name": node.Name,
			})
			h.webhooks.Emit("node.offline", map[string]any{
				"node_id":   node.ID,
				"node_name": node.Name,
			})
			h.log.Info("edge agent disconnected", slog.String("node_id", node.ID))
		}
	}()

	// Send initial welcome frame + desired state snapshot immediately.
	welcomeEnv, err := protocol.NewStreamEnvelope(protocol.MsgServerWelcome, "", protocol.ServerWelcomePayload{
		NodeID:              node.ID,
		NodeName:            node.Name,
		HeartbeatIntervalS:  15,
		TrafficReportEveryS: 5,
	})
	if err == nil {
		_ = sess.send(welcomeEnv)
	}
	h.pushDesiredStateToConnectedAgent(ctx, node.ID, protocol.MsgServerDesiredSync)

	// Keepalive server ping loop
	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sess.done:
				return
			case <-ctx.Done():
				sess.close()
				return
			case <-ticker.C:
				pingEnv, _ := protocol.NewStreamEnvelope(protocol.MsgServerPing, "", nil)
				if err := sess.send(pingEnv); err != nil {
					sess.close()
					return
				}
			}
		}
	}()

	conn.SetReadLimit(6 * 1024 * 1024) // 6 MiB max encrypted frame
	for {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		var encFrame crypto.EncryptedFrame
		if err := conn.ReadJSON(&encFrame); err != nil {
			return
		}
		plainBytes, err := sess.cipher.Open(encFrame)
		if err != nil {
			h.log.Warn("agent e2ee frame verification failed, closing session",
				slog.String("node_id", node.ID),
				slog.Any("error", err),
			)
			return
		}
		var env protocol.StreamEnvelope
		if err := json.Unmarshal(plainBytes, &env); err != nil {
			return
		}
		h.handleInboundEnvelope(ctx, node.ID, env)
	}
}

func (h *Hub) handleInboundEnvelope(ctx context.Context, nodeID string, env protocol.StreamEnvelope) {
	switch env.Type {
	case protocol.MsgAgentHandshake:
		var payload protocol.AgentHandshakePayload
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			h.log.Warn("invalid agent handshake payload", slog.String("node_id", nodeID), slog.Any("error", err))
			return
		}
		if err := h.nodeRepo.UpdateAgentHandshake(ctx, nodeID, payload.Capabilities, payload.Metrics); err != nil {
			h.log.Error("save agent handshake failed", slog.String("node_id", nodeID), slog.Any("error", err))
			return
		}
		h.sse.Publish("node.online", "/nodes/"+nodeID, rbac.PrivNodeAudit, "", map[string]any{
			"node_id":      nodeID,
			"capabilities": payload.Capabilities,
			"metrics":      payload.Metrics,
		})
		h.webhooks.Emit("node.online", map[string]any{"node_id": nodeID})
		h.pushDesiredStateToConnectedAgent(ctx, nodeID, protocol.MsgServerDesiredSync)

	case protocol.MsgAgentHeartbeat:
		var metrics protocol.NodeSystemMetrics
		if err := json.Unmarshal(env.Payload, &metrics); err != nil {
			return
		}
		_ = h.nodeRepo.UpdateHeartbeat(ctx, nodeID, metrics)
		h.sse.Publish("node.metrics", "/nodes/"+nodeID, rbac.PrivNodeAudit, "", map[string]any{
			"node_id": nodeID,
			"metrics": metrics,
		})

	case protocol.MsgAgentApplyAck:
		var ack protocol.AgentApplyAckPayload
		if err := json.Unmarshal(env.Payload, &ack); err != nil {
			return
		}
		errMsg := ""
		if !ack.Success {
			errMsg = ack.ErrorMsg
			h.log.Warn("agent reported reconcile error",
				slog.String("node_id", nodeID),
				slog.Int64("revision", ack.Revision),
				slog.String("error", errMsg),
			)
		}
		_ = h.nodeRepo.RecordApplyAck(ctx, nodeID, ack.Revision, errMsg)
		h.sse.Publish("node.sync_ack", "/nodes/"+nodeID, rbac.PrivNodeAudit, "", map[string]any{
			"node_id":  nodeID,
			"revision": ack.Revision,
			"success":  ack.Success,
			"error":    errMsg,
		})

	case protocol.MsgAgentTrafficBatch:
		var batch protocol.AgentTrafficBatchPayload
		if err := json.Unmarshal(env.Payload, &batch); err != nil {
			return
		}
		h.processTrafficBatch(ctx, nodeID, batch)
	}
}

const maxBatchPeerDeltaBytes int64 = 1 << 42 // 4 TiB sanity ceiling per sampling batch

func (h *Hub) isDuplicateTrafficBatch(nodeID, batchID string) bool {
	trimmed := strings.TrimSpace(batchID)
	if trimmed == "" {
		return false
	}
	now := time.Now().UTC()
	h.batchMu.Lock()
	defer h.batchMu.Unlock()

	nodeMap, ok := h.seenBatches[nodeID]
	if !ok {
		nodeMap = make(map[string]time.Time)
		h.seenBatches[nodeID] = nodeMap
	}
	if seenAt, exists := nodeMap[trimmed]; exists && now.Sub(seenAt) < 30*time.Minute {
		return true
	}
	if len(nodeMap) >= 256 {
		cutoff := now.Add(-15 * time.Minute)
		for k, ts := range nodeMap {
			if ts.Before(cutoff) {
				delete(nodeMap, k)
			}
		}
		if len(nodeMap) >= 256 {
			for k := range nodeMap {
				delete(nodeMap, k)
				break
			}
		}
	}
	nodeMap[trimmed] = now
	return false
}

func (h *Hub) processTrafficBatch(ctx context.Context, nodeID string, batch protocol.AgentTrafficBatchPayload) {
	if len(batch.Items) == 0 {
		return
	}
	if h.isDuplicateTrafficBatch(nodeID, batch.BatchID) {
		return
	}
	node, err := h.nodeRepo.FindByID(ctx, nodeID)
	if err != nil || node == nil {
		return
	}
	nodeNets, netErr := h.networkRepo.ListByNodeID(ctx, nodeID, false)
	if netErr != nil {
		return
	}
	allowedNetIDs := make(map[string]struct{}, len(nodeNets))
	for i := range nodeNets {
		allowedNetIDs[nodeNets[i].ID] = struct{}{}
	}

	multiplier := node.TrafficMultiplier
	if multiplier < 0 {
		multiplier = 1.0
	}

	sampledAt := batch.SampledAt
	if sampledAt.IsZero() {
		sampledAt = time.Now().UTC()
	}

	userMultipliedDeltas := make(map[string]int64)
	for _, item := range batch.Items {
		if item.PeerID == "" {
			continue
		}
		rxDelta := clampInt64(item.RxDeltaBytes, 0, maxBatchPeerDeltaBytes)
		txDelta := clampInt64(item.TxDeltaBytes, 0, maxBatchPeerDeltaBytes)

		peer, findErr := h.peerRepo.FindByID(ctx, item.PeerID)
		if findErr != nil || peer == nil {
			continue
		}
		// Prevent cross-node peer spoofing: only accept traffic for networks hosted on this nodeID.
		if _, hostedHere := allowedNetIDs[peer.NetworkID]; !hostedHere {
			h.log.Warn("rejected cross-node traffic report for foreign peer",
				slog.String("node_id", nodeID),
				slog.String("peer_id", peer.ID),
				slog.String("peer_network_id", peer.NetworkID),
			)
			continue
		}
		if item.PublicKey != "" && item.PublicKey != peer.PublicKey {
			continue
		}

		if rxDelta > 0 || txDelta > 0 || item.LastHandshakeAt != nil || item.LastEndpoint != "" {
			if accErr := h.peerRepo.AccumulatePeerTraffic(ctx, peer, rxDelta, txDelta, item.LastEndpoint, item.LastHandshakeAt, sampledAt); accErr != nil {
				h.log.Error("accumulate peer traffic failed", slog.String("peer_id", peer.ID), slog.Any("error", accErr))
				continue
			}
		}

		if item.LastHandshakeAt != nil && !item.LastHandshakeAt.IsZero() {
			if peer.DisconnectedAt != nil {
				if item.LastHandshakeAt.After(peer.DisconnectedAt.Add(time.Second)) {
					hsCopy := *item.LastHandshakeAt
					peer.LastHandshakeAt = &hsCopy
					peer.DisconnectedAt = nil
				}
			} else {
				hsCopy := *item.LastHandshakeAt
				peer.LastHandshakeAt = &hsCopy
			}
		}

		peerOnline := model.IsPeerOnline(peer)
		liveRxBps := maxInt64(0, item.RxBps)
		liveTxBps := maxInt64(0, item.TxBps)
		if peerOnline {
			h.sse.UpdatePeerRate(peer.ID, liveRxBps, liveTxBps)
		} else {
			h.sse.ClearPeerRate(peer.ID)
			liveRxBps = 0
			liveTxBps = 0
		}

		// Always bill verified positive kernel/DERP traffic deltas regardless of client-reported disconnect flags.
		rawSum := rxDelta + txDelta
		if rawSum > 0 && multiplier > 0 {
			billedFloat := math.Round(float64(rawSum) * multiplier)
			if billedFloat > 0 && billedFloat < float64(maxBatchPeerDeltaBytes*200) {
				userMultipliedDeltas[peer.UserID] += int64(billedFloat)
			}
		}

		h.sse.Publish("peer.telemetry", "/networks/"+peer.NetworkID, rbac.PrivPeerAudit, peer.UserID, map[string]any{
			"peer_id":           peer.ID,
			"network_id":        peer.NetworkID,
			"online":            peerOnline,
			"rx_bps":            liveRxBps,
			"tx_bps":            liveTxBps,
			"total_rx_bytes":    peer.TotalRxBytes + rxDelta,
			"total_tx_bytes":    peer.TotalTxBytes + txDelta,
			"last_handshake_at": peer.LastHandshakeAt,
		})
	}

	// Apply multiplied quota usage per user and immediately suspend if traffic cap is crossed.
	nodesToResync := make(map[string]struct{})
	for userID, delta := range userMultipliedDeltas {
		quota, qErr := h.userRepo.AddUserTrafficUsed(ctx, userID, delta)
		if qErr != nil || quota == nil {
			continue
		}
		if quota.TrafficLimitBytes > 0 && quota.TrafficUsedBytes >= quota.TrafficLimitBytes {
			suspendedPeers, sErr := h.peerRepo.TransitionUserPeersStatus(ctx, userID, model.PeerStatusActive, model.PeerStatusSuspendedQuota)
			if sErr == nil && len(suspendedPeers) > 0 {
				for _, sp := range suspendedPeers {
					if net, _ := h.networkRepo.FindByID(ctx, sp.NetworkID); net != nil {
						nodesToResync[net.NodeID] = struct{}{}
					}
				}
				h.sse.Publish("quota.exhausted", "/access", rbac.PrivAccessUserAudit, userID, map[string]any{
					"user_id":            userID,
					"traffic_used_bytes": quota.TrafficUsedBytes,
					"traffic_limit":      quota.TrafficLimitBytes,
				})
				h.webhooks.Emit("quota.exhausted", map[string]any{
					"user_id":            userID,
					"traffic_used_bytes": quota.TrafficUsedBytes,
					"traffic_limit":      quota.TrafficLimitBytes,
				})
			}
		}
	}

	for nid := range nodesToResync {
		h.NotifyNodeConfigChanged(ctx, nid)
	}
}

// CompileDesiredNodeState constructs the complete, pre-resolved declarative configuration for an Edge Agent.
func (h *Hub) CompileDesiredNodeState(ctx context.Context, nodeID string) (*protocol.DesiredNodeState, error) {
	node, err := h.nodeRepo.FindByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	if node == nil {
		return nil, fmt.Errorf("node %s not found", nodeID)
	}

	networks, err := h.networkRepo.ListByNodeID(ctx, nodeID, true)
	if err != nil {
		return nil, err
	}

	netSpecs := make([]protocol.DesiredNetworkSpec, 0, len(networks))
	for i := range networks {
		net := &networks[i]
		gwIP, _, gwErr := ipam.GatewayIPv4(net.CIDRv4)
		if gwErr != nil {
			continue
		}
		serverPrivKey, decErr := h.vault.DecryptWithAAD(net.ServerPrivateKeyEnc, "network:"+net.ID)
		if decErr != nil {
			h.log.Error("decrypt network private key failed", slog.String("network_id", net.ID), slog.Any("error", decErr))
			continue
		}

		activePeers, err := h.peerRepo.ListActiveByNetwork(ctx, net.ID)
		if err != nil {
			return nil, err
		}
		routes, err := h.networkRepo.ListRoutes(ctx, net.ID)
		if err != nil {
			return nil, err
		}
		fwRules, err := h.networkRepo.ListFirewallRules(ctx, net.ID)
		if err != nil {
			return nil, err
		}

		// Map peer IDs & user IDs for route resolution, quota rate inheritance, and group firewall selectors.
		peerByID := make(map[string]*model.Peer, len(activePeers))
		routesByViaPeer := make(map[string][]string)
		quotaCache := make(map[string]*model.UserQuota)

		for idx := range activePeers {
			p := &activePeers[idx]
			peerByID[p.ID] = p
		}

		routeSpecs := make([]protocol.DesiredRouteSpec, 0, len(routes))
		for _, rt := range routes {
			if !rt.Enabled {
				continue
			}
			spec := protocol.DesiredRouteSpec{
				RouteID:         rt.ID,
				DestinationCIDR: rt.DestinationCIDR,
			}
			if rt.ViaPeerID != nil && *rt.ViaPeerID != "" {
				viaPeer, ok := peerByID[*rt.ViaPeerID]
				if !ok {
					// Skip routes pointing to offline/suspended/deleted gateway peers.
					continue
				}
				spec.ViaPeerID = viaPeer.ID
				spec.ViaPeerIPv4 = viaPeer.AssignedIPv4
				routesByViaPeer[viaPeer.ID] = append(routesByViaPeer[viaPeer.ID], rt.DestinationCIDR)
			}
			routeSpecs = append(routeSpecs, spec)
		}

		peerSpecs := make([]protocol.DesiredPeerSpec, 0, len(activePeers))
		for idx := range activePeers {
			p := &activePeers[idx]
			quota, cached := quotaCache[p.UserID]
			if !cached {
				quota, _ = h.userRepo.GetQuota(ctx, p.UserID)
				quotaCache[p.UserID] = quota
			}

			upKbps, downKbps := model.EffectivePeerRates(p, quota)

			psk := ""
			if p.PresharedKeyEnc != "" {
				psk, _ = h.vault.DecryptWithAAD(p.PresharedKeyEnc, "peer:"+p.ID)
			}

			allowed := []string{p.AssignedIPv4 + "/32"}
			if extraCIDRs := routesByViaPeer[p.ID]; len(extraCIDRs) > 0 {
				allowed = append(allowed, extraCIDRs...)
			}

			peerSpecs = append(peerSpecs, protocol.DesiredPeerSpec{
				PeerID:              p.ID,
				PublicKey:           p.PublicKey,
				PresharedKey:        psk,
				AssignedIPv4:        p.AssignedIPv4,
				AllowedIPs:          allowed,
				TCClassMinor:        p.TCClassMinor,
				EffectiveRateUpKbps: upKbps,
				EffectiveRateDnKbps: downKbps,
				PersistentKeepalive: 0,
			})
		}

		fwSpecs := h.CompileFirewallRuleSpecs(ctx, net.CIDRv4, activePeers, fwRules)

		var derpCertPEM, derpKeyPEM string
		if net.DriverType == protocol.DriverHeadscale {
			derpCertPEM, derpKeyPEM = h.ensureNetworkDERPCert(ctx, net, node.PublicHost)
		}

		netSpecs = append(netSpecs, protocol.DesiredNetworkSpec{
			NetworkID:        net.ID,
			Name:             net.Name,
			DriverType:       net.DriverType,
			InterfaceName:    net.InterfaceName,
			CIDRv4:           net.CIDRv4,
			CIDRv6:           net.CIDRv6,
			GatewayIPv4:      gwIP,
			ListenPort:       net.ListenPort,
			MTU:              net.MTU,
			IsolationMode:    net.IsolationMode,
			EnableNATExit:    net.EnableNATExit,
			ServerPublicKey:  net.ServerPublicKey,
			ServerPrivateKey: serverPrivKey,
			DERPTLSCertPEM:   derpCertPEM,
			DERPTLSKeyPEM:    derpKeyPEM,
			Peers:            peerSpecs,
			Routes:           routeSpecs,
			FirewallRules:    fwSpecs,
		})
	}

	return &protocol.DesiredNodeState{
		Revision:  node.DesiredRevision,
		NodeID:    node.ID,
		UpdatedAt: time.Now().UTC(),
		Networks:  netSpecs,
	}, nil
}

// CompileFirewallRuleSpecs translates high-level selectors (all, group:<id>, user:<id>, peer:<id>, CIDR) into concrete IPv4 CIDRs.
func (h *Hub) CompileFirewallRuleSpecs(
	ctx context.Context,
	networkCIDR string,
	activePeers []model.Peer,
	rules []model.FirewallRule,
) []protocol.DesiredFirewallRuleSpec {
	groupMemberCache := make(map[string]map[string]struct{})

	resolveSelector := func(sel string) []string {
		s := strings.TrimSpace(sel)
		switch {
		case s == "" || strings.EqualFold(s, "all") || s == "*":
			return []string{"0.0.0.0/0"}
		case strings.EqualFold(s, "network"):
			return []string{networkCIDR}
		case strings.HasPrefix(s, "peer:"):
			pid := strings.TrimPrefix(s, "peer:")
			for _, p := range activePeers {
				if p.ID == pid {
					return []string{p.AssignedIPv4 + "/32"}
				}
			}
			return nil
		case strings.HasPrefix(s, "user:"):
			uid := strings.TrimPrefix(s, "user:")
			var ips []string
			for _, p := range activePeers {
				if p.UserID == uid {
					ips = append(ips, p.AssignedIPv4+"/32")
				}
			}
			return ips
		case strings.HasPrefix(s, "group:"):
			gid := strings.TrimPrefix(s, "group:")
			memberSet, ok := groupMemberCache[gid]
			if !ok {
				memberSet = make(map[string]struct{})
				if uids, err := h.rbacRepo.ListGroupMemberIDs(ctx, gid); err == nil {
					for _, uid := range uids {
						memberSet[uid] = struct{}{}
					}
				}
				groupMemberCache[gid] = memberSet
			}
			var ips []string
			for _, p := range activePeers {
				if _, inGroup := memberSet[p.UserID]; inGroup {
					ips = append(ips, p.AssignedIPv4+"/32")
				}
			}
			return ips
		default:
			if prefix, err := netip.ParsePrefix(s); err == nil && prefix.Addr().Is4() {
				return []string{prefix.Masked().String()}
			}
			if addr, err := netip.ParseAddr(s); err == nil && addr.Is4() {
				return []string{addr.String() + "/32"}
			}
			return nil
		}
	}

	out := make([]protocol.DesiredFirewallRuleSpec, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		srcs := resolveSelector(r.SrcSelector)
		dsts := resolveSelector(r.DstSelector)
		if len(srcs) == 0 || len(dsts) == 0 {
			continue
		}
		out = append(out, protocol.DesiredFirewallRuleSpec{
			RuleID:    r.ID,
			Priority:  r.Priority,
			Action:    r.Action,
			SrcCIDRs:  srcs,
			DstCIDRs:  dsts,
			Protocol:  r.Protocol,
			PortRange: r.PortRange,
		})
	}
	return out
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func clampInt64(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// ensureNetworkDERPCert loads (or lazily generates/renews) the self-signed DERP TLS keypair for a Tailscale network.
func (h *Hub) ensureNetworkDERPCert(ctx context.Context, netModel *model.Network, fallbackHost string) (certPEM, keyPEM string) {
	meta := netModel.DriverMeta.Data
	if meta == nil {
		meta = make(map[string]any)
	}
	endpoint := strings.TrimSpace(netModel.PublicEndpoint)
	if endpoint == "" {
		endpoint = fallbackHost
	}

	existingCert, _ := meta["derp_cert_pem"].(string)
	existingKeyEnc, _ := meta["derp_key_enc"].(string)
	if existingCert != "" && existingKeyEnc != "" {
		if shaHex, expAt, err := crypto.ParseDERPCertInfo(existingCert); err == nil && time.Until(expAt) > 30*24*time.Hour {
			if decKey, decErr := h.vault.DecryptWithAAD(existingKeyEnc, "derp:"+netModel.ID); decErr == nil && decKey != "" {
				if meta["derp_cert_sha256"] != shaHex {
					meta["derp_cert_sha256"] = shaHex
					netModel.DriverMeta = model.NewJSONB(meta)
					_ = h.networkRepo.Save(ctx, netModel)
				}
				return existingCert, decKey
			}
		}
	}

	newCert, newKey, shaHex, _, err := crypto.GenerateSelfSignedDERPCert(endpoint)
	if err != nil {
		h.log.Error("generate network DERP TLS cert failed", slog.String("network_id", netModel.ID), slog.Any("error", err))
		return "", ""
	}
	keyEnc, err := h.vault.EncryptWithAAD(newKey, "derp:"+netModel.ID)
	if err != nil {
		h.log.Error("encrypt network DERP TLS key failed", slog.String("network_id", netModel.ID), slog.Any("error", err))
		return "", ""
	}
	meta["derp_cert_pem"] = newCert
	meta["derp_key_enc"] = keyEnc
	meta["derp_cert_sha256"] = shaHex
	netModel.DriverMeta = model.NewJSONB(meta)
	_ = h.networkRepo.Save(ctx, netModel)
	return newCert, newKey
}
