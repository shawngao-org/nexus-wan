package handler

import (
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
	"github.com/nexuswan/nexuswan/server/internal/middleware"
	"github.com/nexuswan/nexuswan/server/internal/repo"
	"github.com/nexuswan/nexuswan/server/internal/response"
	"github.com/nexuswan/nexuswan/server/internal/service"
	"github.com/nexuswan/nexuswan/server/internal/ssehub"
)

type AccessSystemHandler struct {
	store     *repo.Store
	accessSvc *service.AccessService
	systemSvc *service.SystemService
	sse       *ssehub.Hub
	log       *slog.Logger
}

func NewAccessSystemHandler(
	store *repo.Store,
	accessSvc *service.AccessService,
	systemSvc *service.SystemService,
	sse *ssehub.Hub,
	log *slog.Logger,
) *AccessSystemHandler {
	return &AccessSystemHandler{
		store:     store,
		accessSvc: accessSvc,
		systemSvc: systemSvc,
		sse:       sse,
		log:       log,
	}
}

// --- Proxmox VE Roles, Groups & Path ACLs ---

func (h *AccessSystemHandler) ListPrivileges(c *gin.Context) {
	response.OK(c, h.accessSvc.ListPrivileges())
}

func (h *AccessSystemHandler) ListRoles(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	roles, err := h.accessSvc.ListRoles(c.Request.Context(), actor.Subject)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, roles)
}

func (h *AccessSystemHandler) CreateRole(c *gin.Context) {
	var req service.RoleUpsertInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	role, err := h.accessSvc.CreateRole(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, role)
}

func (h *AccessSystemHandler) UpdateRole(c *gin.Context) {
	var req service.RoleUpsertInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	role, err := h.accessSvc.UpdateRole(c.Request.Context(), actor, c.Param("role_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, role)
}

func (h *AccessSystemHandler) DeleteRole(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	if err := h.accessSvc.DeleteRole(c.Request.Context(), actor, c.Param("role_id")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}

func (h *AccessSystemHandler) ListGroups(c *gin.Context) {
	groups, err := h.accessSvc.ListGroups(c.Request.Context())
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, groups)
}

func (h *AccessSystemHandler) CreateGroup(c *gin.Context) {
	var req service.GroupUpsertInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	grp, err := h.accessSvc.CreateGroup(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, grp)
}

func (h *AccessSystemHandler) UpdateGroup(c *gin.Context) {
	var req service.GroupUpsertInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	grp, err := h.accessSvc.UpdateGroup(c.Request.Context(), actor, c.Param("group_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, grp)
}

func (h *AccessSystemHandler) DeleteGroup(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	if err := h.accessSvc.DeleteGroup(c.Request.Context(), actor, c.Param("group_id")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}

func (h *AccessSystemHandler) ListACLs(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	grants, err := h.accessSvc.ListACLGrants(
		c.Request.Context(),
		actor.Subject,
		c.Query("path"),
		c.Query("subject_type"),
		c.Query("subject_id"),
	)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, grants)
}

func (h *AccessSystemHandler) UpsertACL(c *gin.Context) {
	var req service.ACLGrantInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	grant, err := h.accessSvc.UpsertACLGrant(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, grant)
}

func (h *AccessSystemHandler) DeleteACL(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	if err := h.accessSvc.DeleteACLGrant(c.Request.Context(), actor, c.Param("acl_id")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}

// --- Users, Quotas & Redeem Codes ---

func (h *AccessSystemHandler) ListUsers(c *gin.Context) {
	page, err := h.accessSvc.ListUsers(c.Request.Context(), c.Query("q"), response.ParsePageRequest(c))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, page)
}

func (h *AccessSystemHandler) CreateUser(c *gin.Context) {
	var req service.CreateUserInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	user, err := h.accessSvc.CreateUser(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, user)
}

func (h *AccessSystemHandler) UpdateUser(c *gin.Context) {
	var req service.UpdateUserInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	user, err := h.accessSvc.UpdateUser(c.Request.Context(), actor, c.Param("user_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, user)
}

func (h *AccessSystemHandler) UpdateUserQuota(c *gin.Context) {
	var req service.UpdateQuotaInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	quota, err := h.accessSvc.UpdateUserQuota(c.Request.Context(), actor, c.Param("user_id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, quota)
}

func (h *AccessSystemHandler) ResetUserTraffic(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	quota, err := h.accessSvc.ResetUserTraffic(c.Request.Context(), actor, c.Param("user_id"))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, quota)
}

func (h *AccessSystemHandler) ListRedeemCodes(c *gin.Context) {
	page, err := h.accessSvc.ListRedeemCodes(c.Request.Context(), response.ParsePageRequest(c))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, page)
}

func (h *AccessSystemHandler) CreateRedeemCodesBatch(c *gin.Context) {
	var req service.BatchRedeemInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	res, err := h.accessSvc.CreateRedeemCodesBatch(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, res)
}

func (h *AccessSystemHandler) DeleteRedeemCode(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	if err := h.accessSvc.DeleteRedeemCode(c.Request.Context(), actor, c.Param("code_id")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}

// --- System Overview, Webhooks, Audit Logs, SSE & Health ---

func (h *AccessSystemHandler) GetOverview(c *gin.Context) {
	overview, err := h.systemSvc.GetClusterOverview(c.Request.Context())
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, overview)
}

func (h *AccessSystemHandler) GetSettings(c *gin.Context) {
	settings, err := h.systemSvc.GetSettings(c.Request.Context())
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, settings)
}

func (h *AccessSystemHandler) UpdateSettings(c *gin.Context) {
	var req service.SystemSettingsUpdateInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	settings, err := h.systemSvc.UpdateSettings(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, settings)
}

func (h *AccessSystemHandler) GetClientDownloads(c *gin.Context) {
	cfg, err := h.systemSvc.GetClientDownloadsConfig(c.Request.Context())
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, cfg)
}

func (h *AccessSystemHandler) UpdateClientDownloads(c *gin.Context) {
	var req service.ClientDownloadsUpdateInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	cfg, err := h.systemSvc.UpdateClientDownloadsConfig(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, cfg)
}

func (h *AccessSystemHandler) GetSiteBranding(c *gin.Context) {
	cfg, err := h.systemSvc.GetSiteBranding(c.Request.Context())
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, cfg)
}

func (h *AccessSystemHandler) UpdateSiteBranding(c *gin.Context) {
	var req service.SiteBrandingUpdateInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	cfg, err := h.systemSvc.UpdateSiteBranding(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, cfg)
}

func (h *AccessSystemHandler) ListWebhooks(c *gin.Context) {
	hooks, err := h.systemSvc.ListWebhooks(c.Request.Context())
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, hooks)
}

func (h *AccessSystemHandler) CreateWebhook(c *gin.Context) {
	var req service.WebhookUpsertInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	wh, err := h.systemSvc.CreateWebhook(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, wh)
}

func (h *AccessSystemHandler) UpdateWebhook(c *gin.Context) {
	var req service.WebhookUpsertInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	wh, err := h.systemSvc.UpdateWebhook(c.Request.Context(), actor, c.Param("id"), req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, wh)
}

func (h *AccessSystemHandler) DeleteWebhook(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	if err := h.systemSvc.DeleteWebhook(c.Request.Context(), actor, c.Param("id")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}

func (h *AccessSystemHandler) TestWebhook(c *gin.Context) {
	statusCode, err := h.systemSvc.TestWebhook(c.Request.Context(), c.Param("id"))
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"delivered": true, "remote_status_code": statusCode})
}

func (h *AccessSystemHandler) ListAuditLogs(c *gin.Context) {
	var sincePtr, untilPtr *time.Time
	if s := c.Query("since"); s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			sincePtr = &t
		}
	}
	if u := c.Query("until"); u != "" {
		if t, err := time.Parse(time.RFC3339, u); err == nil {
			untilPtr = &t
		}
	}
	page, err := h.systemSvc.ListAuditLogs(
		c.Request.Context(),
		c.Query("actor"),
		c.Query("action"),
		c.Query("resource_path"),
		sincePtr,
		untilPtr,
		response.ParsePageRequest(c),
	)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, page)
}

// EventsStream serves Proxmox VE permission-filtered Server-Sent Events (SSE) for realtime Web Panel updates.
func (h *AccessSystemHandler) EventsStream(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	sub := h.sse.Subscribe(actor.Subject)
	defer h.sse.Unsubscribe(sub.ID)

	c.Header("Content-Type", "text/event-stream; charset=utf-8")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	initialEvt := ssehub.Event{
		Type:      "stream.ready",
		Timestamp: time.Now().UTC(),
		Data:      gin.H{"user_id": actor.UserID},
	}
	_, _ = fmt.Fprintf(c.Writer, "event: %s\ndata: %s\n\n", initialEvt.Type, initialEvt.EncodeJSON())
	c.Writer.Flush()

	c.Stream(func(w io.Writer) bool {
		select {
		case <-c.Request.Context().Done():
			return false
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			return true
		case evt, ok := <-sub.Ch:
			if !ok {
				return false
			}
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", evt.Type, evt.EncodeJSON())
			return true
		}
	})
}

func (h *AccessSystemHandler) Healthz(c *gin.Context) {
	if err := h.store.Ping(c.Request.Context()); err != nil {
		response.Fail(c, apperr.Internal("数据库连接不可用", err), h.log)
		return
	}
	response.OK(c, gin.H{
		"status":  "healthy",
		"service": "nexuswan-server",
		"version": protocol.BuildVersion,
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}
