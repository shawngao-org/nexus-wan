package handler

import (
	"log/slog"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/nexuswan/nexuswan/server/internal/middleware"
	"github.com/nexuswan/nexuswan/server/internal/response"
	"github.com/nexuswan/nexuswan/server/internal/service"
)

type NetworkHandler struct {
	networkSvc *service.NetworkService
	log        *slog.Logger
}

func NewNetworkHandler(networkSvc *service.NetworkService, log *slog.Logger) *NetworkHandler {
	return &NetworkHandler{
		networkSvc: networkSvc,
		log:        log,
	}
}

// --- Networks ---

func (h *NetworkHandler) ListNetworks(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	list, err := h.networkSvc.ListNetworks(c.Request.Context(), actor.Subject)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, list)
}

func (h *NetworkHandler) GetNetwork(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	net, err := h.networkSvc.GetNetwork(c.Request.Context(), actor.Subject, c.Param("network_id"))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, net)
}

func (h *NetworkHandler) CreateNetwork(c *gin.Context) {
	var req service.CreateNetworkInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	net, err := h.networkSvc.CreateNetwork(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, net)
}

func (h *NetworkHandler) UpdateNetwork(c *gin.Context) {
	var req service.UpdateNetworkInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	net, err := h.networkSvc.UpdateNetwork(c.Request.Context(), actor, c.Param("network_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, net)
}

func (h *NetworkHandler) ReconcileNetwork(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	dispatched, err := h.networkSvc.TriggerReconcile(c.Request.Context(), actor, c.Param("network_id"))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"dispatched_to_online_agent": dispatched})
}

func (h *NetworkHandler) DeleteNetwork(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	if err := h.networkSvc.DeleteNetwork(c.Request.Context(), actor, c.Param("network_id")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}

// --- Peers ---

func (h *NetworkHandler) ListPeers(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	page, err := h.networkSvc.ListPeers(
		c.Request.Context(),
		actor.Subject,
		c.Param("network_id"),
		c.Query("q"),
		response.ParsePageRequest(c),
	)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, page)
}

func (h *NetworkHandler) CreateStandardPeer(c *gin.Context) {
	var req service.CreateStandardPeerInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	res, err := h.networkSvc.CreateStandardPeer(c.Request.Context(), actor, c.Param("network_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, res)
}

func (h *NetworkHandler) CreateEnrollToken(c *gin.Context) {
	var req service.CreateEnrollTokenInput
	_ = c.ShouldBindJSON(&req)
	actor := middleware.CurrentActor(c)
	res, err := h.networkSvc.CreateEnrollToken(c.Request.Context(), actor, c.Param("network_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, res)
}

func (h *NetworkHandler) UpdatePeer(c *gin.Context) {
	var req service.UpdatePeerInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	res, err := h.networkSvc.UpdatePeer(c.Request.Context(), actor, c.Param("peer_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, res)
}

func (h *NetworkHandler) DeletePeer(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	if err := h.networkSvc.DeletePeer(c.Request.Context(), actor, c.Param("peer_id")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}

func (h *NetworkHandler) GetPeerTraffic(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	series, err := h.networkSvc.GetPeerTrafficSeries(c.Request.Context(), actor.Subject, c.Param("peer_id"), c.DefaultQuery("range", "24h"))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, series)
}

// --- Routes & Firewall Rules ---

func (h *NetworkHandler) ListRoutes(c *gin.Context) {
	routes, err := h.networkSvc.ListRoutes(c.Request.Context(), c.Param("network_id"))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, routes)
}

func (h *NetworkHandler) CreateRoute(c *gin.Context) {
	var req service.RouteInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	rt, err := h.networkSvc.CreateRoute(c.Request.Context(), actor, c.Param("network_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, rt)
}

func (h *NetworkHandler) UpdateRoute(c *gin.Context) {
	var req service.RouteInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	rt, err := h.networkSvc.UpdateRoute(c.Request.Context(), actor, c.Param("network_id"), c.Param("route_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, rt)
}

func (h *NetworkHandler) DeleteRoute(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	if err := h.networkSvc.DeleteRoute(c.Request.Context(), actor, c.Param("network_id"), c.Param("route_id")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}

func (h *NetworkHandler) ListFirewallRules(c *gin.Context) {
	rules, err := h.networkSvc.ListFirewallRules(c.Request.Context(), c.Param("network_id"))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, rules)
}

type replaceFirewallRulesRequest struct {
	Rules []service.FirewallRuleInput `json:"rules" binding:"required"`
}

func (h *NetworkHandler) ReplaceFirewallRules(c *gin.Context) {
	var req replaceFirewallRulesRequest
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	rules, err := h.networkSvc.ReplaceFirewallRules(c.Request.Context(), actor, c.Param("network_id"), req.Rules)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, rules)
}

// --- Tauri Desktop Client Zero-Config Protocol ---

func (h *NetworkHandler) ClientEnroll(c *gin.Context) {
	var req service.ClientEnrollInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	res, err := h.networkSvc.EnrollClientWithToken(c.Request.Context(), req, c.ClientIP())
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, res)
}

func (h *NetworkHandler) ClientDirectRegister(c *gin.Context) {
	var req service.ClientDirectRegisterInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	res, err := h.networkSvc.RegisterClientByLogin(c.Request.Context(), actor, c.Param("network_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, res)
}

func (h *NetworkHandler) ClientTunnelSync(c *gin.Context) {
	currVer, _ := strconv.Atoi(c.DefaultQuery("current_version", "0"))
	var tunnelActive *bool
	if rawActive, exists := c.GetQuery("tunnel_active"); exists && rawActive != "" {
		if parsed, err := strconv.ParseBool(rawActive); err == nil {
			tunnelActive = &parsed
		}
	}
	var endpoints []string
	if rawEPs := strings.TrimSpace(c.Query("endpoints")); rawEPs != "" {
		for _, part := range strings.Split(rawEPs, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				endpoints = append(endpoints, trimmed)
			}
		}
	}
	res, err := h.networkSvc.SyncClientTunnel(c.Request.Context(), c.GetHeader("X-Device-Token"), service.ClientSyncOptions{
		CurrentVersion: currVer,
		TopologyHash:   strings.TrimSpace(c.Query("topology_hash")),
		TunnelActive:   tunnelActive,
		DiscoKey:       strings.TrimSpace(c.Query("disco_key")),
		Endpoints:      endpoints,
		ClientIP:       c.ClientIP(),
	})
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, res)
}

func (h *NetworkHandler) ClientTunnelDisconnect(c *gin.Context) {
	if err := h.networkSvc.ReportClientTunnelDisconnect(c.Request.Context(), c.GetHeader("X-Device-Token")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"disconnected": true})
}

// --- Official Tailscale ts2021 Control Protocol & Interactive Auth ---

func (h *NetworkHandler) TailscaleKey(c *gin.Context) {
	coord := h.networkSvc.TailscaleCoordinator()
	if coord == nil {
		c.String(503, "tailscale control plane not initialized")
		return
	}
	coord.ServeKey(c.Writer, c.Request)
}

type immediateWriteHeaderResponseWriter struct {
	gin.ResponseWriter
}

func (w immediateWriteHeaderResponseWriter) WriteHeader(code int) {
	w.ResponseWriter.WriteHeader(code)
	w.ResponseWriter.WriteHeaderNow()
}

func (h *NetworkHandler) TailscaleNoiseUpgrade(c *gin.Context) {
	coord := h.networkSvc.TailscaleCoordinator()
	if coord == nil {
		c.String(503, "tailscale control plane not initialized")
		return
	}
	coord.ServeNoiseUpgrade(immediateWriteHeaderResponseWriter{c.Writer}, c.Request, c.ClientIP())
}

func (h *NetworkHandler) CreateTailscalePreAuthKey(c *gin.Context) {
	var req service.CreateEnrollTokenInput
	_ = c.ShouldBindJSON(&req)
	actor := middleware.CurrentActor(c)
	res, err := h.networkSvc.CreateTailscalePreAuthKey(c.Request.Context(), actor, c.Param("network_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, res)
}

func (h *NetworkHandler) GetTailscaleAuthTicket(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	res, err := h.networkSvc.GetTailscaleAuthTicket(c.Request.Context(), actor, c.Param("ticket"))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, res)
}

func (h *NetworkHandler) ApproveTailscaleAuthTicket(c *gin.Context) {
	var req service.ApproveTailscaleTicketInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	res, err := h.networkSvc.ApproveTailscaleAuthTicket(c.Request.Context(), actor, c.Param("ticket"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, res)
}
