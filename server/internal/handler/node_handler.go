package handler

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/server/internal/agenthub"
	"github.com/nexuswan/nexuswan/server/internal/middleware"
	"github.com/nexuswan/nexuswan/server/internal/response"
	"github.com/nexuswan/nexuswan/server/internal/service"
)

var agentWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  16 * 1024,
	WriteBufferSize: 16 * 1024,
	CheckOrigin: func(_ *http.Request) bool {
		// Edge Agents authenticate via cryptographic X-Node-Token header rather than browser Origin cookies.
		return true
	},
}

type NodeHandler struct {
	nodeSvc    *service.NodeService
	networkSvc *service.NetworkService
	agentHub   *agenthub.Hub
	log        *slog.Logger
}

func NewNodeHandler(
	nodeSvc *service.NodeService,
	networkSvc *service.NetworkService,
	agentHub *agenthub.Hub,
	log *slog.Logger,
) *NodeHandler {
	return &NodeHandler{
		nodeSvc:    nodeSvc,
		networkSvc: networkSvc,
		agentHub:   agentHub,
		log:        log,
	}
}

func (h *NodeHandler) ListDrivers(c *gin.Context) {
	response.OK(c, h.networkSvc.ListDrivers())
}

func (h *NodeHandler) ListNodes(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	nodes, err := h.nodeSvc.ListNodes(c.Request.Context(), actor.Subject)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, nodes)
}

func (h *NodeHandler) GetNode(c *gin.Context) {
	node, err := h.nodeSvc.GetNode(c.Request.Context(), c.Param("node_id"))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, node)
}

func (h *NodeHandler) CreateNode(c *gin.Context) {
	var req service.CreateNodeInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	res, err := h.nodeSvc.CreateNode(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, res)
}

func (h *NodeHandler) UpdateNode(c *gin.Context) {
	var req service.UpdateNodeInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	res, err := h.nodeSvc.UpdateNode(c.Request.Context(), actor, c.Param("node_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, res)
}

func (h *NodeHandler) RotateNodeToken(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	cmds, err := h.nodeSvc.RotateNodeToken(c.Request.Context(), actor, c.Param("node_id"))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, cmds)
}

func (h *NodeHandler) DeleteNode(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	if err := h.nodeSvc.DeleteNode(c.Request.Context(), actor, c.Param("node_id")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}

// AgentStream routes an outbound Edge Agent connection by X-Node-ID (zero secret in HTTP headers),
// upgrades to WebSocket, and executes a 1-RTT mutual X25519 ECDH + PSK E2EE handshake before entering AgentHub.
func (h *NodeHandler) AgentStream(c *gin.Context) {
	lookupID := strings.TrimSpace(c.GetHeader("X-Node-ID"))
	node, authPSK, err := h.nodeSvc.ResolveAgentForHandshake(c.Request.Context(), lookupID)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}

	conn, upgradeErr := agentWSUpgrader.Upgrade(c.Writer, c.Request, nil)
	if upgradeErr != nil {
		h.log.Warn("agent websocket upgrade failed", slog.String("node_id", node.ID), slog.Any("error", upgradeErr))
		return
	}

	conn.SetReadLimit(64 * 1024) // Bound pre-auth handshake frame size against OOM DoS
	_ = conn.SetReadDeadline(time.Now().Add(12 * time.Second))
	_ = conn.SetWriteDeadline(time.Now().Add(12 * time.Second))
	sessionCipher, hsErr := crypto.ServerAcceptE2EEHandshake(conn, lookupID, authPSK)
	if hsErr != nil {
		h.log.Warn("agent mutual X25519 E2EE handshake rejected",
			slog.String("node_id", node.ID),
			slog.String("client_ip", c.ClientIP()),
			slog.Any("error", hsErr),
		)
		_ = conn.Close()
		return
	}

	h.agentHub.HandleAgentStream(c.Request.Context(), node, conn, sessionCipher)
}
