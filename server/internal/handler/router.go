package handler

import (
	"log/slog"

	"github.com/gin-gonic/gin"
	"github.com/nexuswan/nexuswan/packages/go-pkg/ratelimit"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/config"
	"github.com/nexuswan/nexuswan/server/internal/middleware"
	"github.com/nexuswan/nexuswan/server/internal/service"
)

type RouterDeps struct {
	Cfg            *config.Config
	Log            *slog.Logger
	RBACEngine     *rbac.Engine
	AuthService    *service.AuthService
	AuthHandler    *AuthHandler
	NodeHandler    *NodeHandler
	NetworkHandler *NetworkHandler
	AccessHandler  *AccessSystemHandler
	LoginLimiter   *ratelimit.Limiter
	RedeemLimiter  *ratelimit.Limiter
	EnrollLimiter  *ratelimit.Limiter
}

func NewRouter(d RouterDeps) *gin.Engine {
	if d.Cfg.IsProduction() {
		gin.SetMode(gin.ReleaseMode)
	}
	r := gin.New()
	if err := r.SetTrustedProxies(d.Cfg.TrustedProxies); err != nil && d.Log != nil {
		d.Log.Warn("failed to configure Gin trusted proxies; defaulting to no trusted proxies", slog.Any("error", err))
		_ = r.SetTrustedProxies(nil)
	}
	r.Use(
		middleware.RequestID(),
		middleware.SecurityHeaders(),
		middleware.PanicRecovery(d.Log),
		middleware.AccessLog(d.Log),
		middleware.CORS(d.Cfg.CORSOrigins),
	)

	requirePriv := func(priv rbac.Privilege, pathFn func(*gin.Context) string) gin.HandlerFunc {
		return middleware.RequirePriv(d.RBACEngine, priv, pathFn, d.Log)
	}
	staticPath := func(p string) func(*gin.Context) string {
		return func(_ *gin.Context) string { return p }
	}
	nodePath := func(c *gin.Context) string {
		return "/nodes/" + c.Param("node_id")
	}
	networkPath := func(c *gin.Context) string {
		return "/networks/" + c.Param("network_id")
	}

	// --- Official Tailscale ts2021 Coordination Endpoints (Root Paths Required by Tailscale Clients) ---
	r.GET("/key", d.NetworkHandler.TailscaleKey)
	r.POST("/ts2021", d.NetworkHandler.TailscaleNoiseUpgrade)

	v1 := r.Group("/api/v1")

	// --- Public & Agent/Client Special Auth Endpoints ---
	v1.GET("/healthz", d.AccessHandler.Healthz)
	v1.GET("/branding", d.AccessHandler.GetSiteBranding)
	v1.GET("/agent/stream", d.NodeHandler.AgentStream)

	v1.POST("/auth/login", middleware.RateLimit(d.LoginLimiter, "login", d.Log), d.AuthHandler.Login)
	v1.POST("/auth/login/mfa", middleware.RateLimit(d.LoginLimiter, "login_mfa", d.Log), d.AuthHandler.LoginMFA)
	v1.POST("/auth/passkey/login/begin", middleware.RateLimit(d.LoginLimiter, "pk_begin", d.Log), d.AuthHandler.PasskeyLoginBegin)
	v1.POST("/auth/passkey/login/finish", middleware.RateLimit(d.LoginLimiter, "pk_finish", d.Log), d.AuthHandler.PasskeyLoginFinish)
	v1.POST("/auth/refresh", middleware.RateLimit(d.LoginLimiter, "refresh", d.Log), d.AuthHandler.Refresh)

	v1.POST("/client/enroll", middleware.RateLimit(d.EnrollLimiter, "enroll", d.Log), d.NetworkHandler.ClientEnroll)
	v1.GET("/client/tunnel/sync", d.NetworkHandler.ClientTunnelSync)
	v1.POST("/client/tunnel/disconnect", d.NetworkHandler.ClientTunnelDisconnect)

	// --- Realtime SSE Stream (Allows query token fallback for browser EventSource) ---
	v1.GET("/events/stream", middleware.Authenticate(d.AuthService, true, d.Log), d.AccessHandler.EventsStream)

	// --- Standard Authenticated Control-Plane Endpoints (JWT or NexusWANAPIToken) ---
	authed := v1.Group("")
	authed.Use(middleware.Authenticate(d.AuthService, false, d.Log))
	{
		// Self-service & Personal Tokens
		authed.POST("/auth/logout", d.AuthHandler.Logout)
		authed.GET("/me", d.AuthHandler.GetMe)
		authed.GET("/me/permissions", d.AuthHandler.GetMyPermissions)
		authed.PUT("/me/password", d.AuthHandler.ChangeMyPassword)
		authed.GET("/me/security", d.AuthHandler.GetMySecurityStatus)
		authed.POST("/me/mfa/totp/setup", d.AuthHandler.SetupMyTOTP)
		authed.POST("/me/mfa/totp/enable", d.AuthHandler.EnableMyTOTP)
		authed.POST("/me/mfa/recovery-codes", d.AuthHandler.RegenerateMyRecoveryCodes)
		authed.POST("/me/mfa/disable", d.AuthHandler.DisableMyMFA)
		authed.GET("/me/passkeys", d.AuthHandler.ListMyPasskeys)
		authed.POST("/me/passkeys/register/begin", d.AuthHandler.PasskeyRegisterBegin)
		authed.POST("/me/passkeys/register/finish", d.AuthHandler.PasskeyRegisterFinish)
		authed.PATCH("/me/passkeys/:passkey_id", d.AuthHandler.RenameMyPasskey)
		authed.DELETE("/me/passkeys/:passkey_id", d.AuthHandler.DeleteMyPasskey)
		authed.GET("/me/api-tokens", d.AuthHandler.ListMyAPITokens)
		authed.POST("/me/api-tokens", d.AuthHandler.CreateMyAPIToken)
		authed.DELETE("/me/api-tokens/:token_id", d.AuthHandler.DeleteMyAPIToken)
		authed.POST("/me/redeem", middleware.RateLimit(d.RedeemLimiter, "redeem", d.Log), d.AuthHandler.RedeemForSelf)
		authed.GET("/client-downloads", d.AccessHandler.GetClientDownloads)

		// Drivers & Edge Gateway Nodes
		authed.GET("/drivers", d.NodeHandler.ListDrivers)
		authed.GET("/nodes", d.NodeHandler.ListNodes)
		authed.POST("/nodes", requirePriv(rbac.PrivNodeAllocate, staticPath("/nodes")), d.NodeHandler.CreateNode)
		authed.GET("/nodes/:node_id", requirePriv(rbac.PrivNodeAudit, nodePath), d.NodeHandler.GetNode)
		authed.PATCH("/nodes/:node_id", requirePriv(rbac.PrivNodeConfig, nodePath), d.NodeHandler.UpdateNode)
		authed.POST("/nodes/:node_id/rotate-token", requirePriv(rbac.PrivNodeAllocate, nodePath), d.NodeHandler.RotateNodeToken)
		authed.DELETE("/nodes/:node_id", requirePriv(rbac.PrivNodeAllocate, nodePath), d.NodeHandler.DeleteNode)

		// Virtual Networks
		authed.GET("/networks", d.NetworkHandler.ListNetworks)
		authed.POST("/networks", requirePriv(rbac.PrivNetworkAllocate, staticPath("/networks")), d.NetworkHandler.CreateNetwork)
		authed.GET("/networks/:network_id", requirePriv(rbac.PrivNetworkAudit, networkPath), d.NetworkHandler.GetNetwork)
		authed.PATCH("/networks/:network_id", requirePriv(rbac.PrivNetworkConfig, networkPath), d.NetworkHandler.UpdateNetwork)
		authed.POST("/networks/:network_id/reconcile", requirePriv(rbac.PrivNetworkReconcile, networkPath), d.NetworkHandler.ReconcileNetwork)
		authed.DELETE("/networks/:network_id", requirePriv(rbac.PrivNetworkAllocate, networkPath), d.NetworkHandler.DeleteNetwork)

		// Peers (Fine-grained self-vs-admin checks enforced inside NetworkService)
		authed.GET("/networks/:network_id/peers", d.NetworkHandler.ListPeers)
		authed.POST("/networks/:network_id/peers", d.NetworkHandler.CreateStandardPeer)
		authed.POST("/networks/:network_id/peers/enroll-token", d.NetworkHandler.CreateEnrollToken)
		authed.POST("/networks/:network_id/tailscale/preauth-keys", d.NetworkHandler.CreateTailscalePreAuthKey)
		authed.GET("/tailscale/auth/:ticket", d.NetworkHandler.GetTailscaleAuthTicket)
		authed.POST("/tailscale/auth/:ticket/approve", d.NetworkHandler.ApproveTailscaleAuthTicket)
		authed.PATCH("/peers/:peer_id", d.NetworkHandler.UpdatePeer)
		authed.DELETE("/peers/:peer_id", d.NetworkHandler.DeletePeer)
		authed.GET("/peers/:peer_id/traffic", d.NetworkHandler.GetPeerTraffic)

		// Logged-in Tauri Client Direct Registration
		authed.POST("/client/networks/:network_id/register", d.NetworkHandler.ClientDirectRegister)

		// Subnet Routes & Data-Plane Firewall Rules
		authed.GET("/networks/:network_id/routes", requirePriv(rbac.PrivNetworkAudit, networkPath), d.NetworkHandler.ListRoutes)
		authed.POST("/networks/:network_id/routes", requirePriv(rbac.PrivNetworkRoute, networkPath), d.NetworkHandler.CreateRoute)
		authed.PATCH("/networks/:network_id/routes/:route_id", requirePriv(rbac.PrivNetworkRoute, networkPath), d.NetworkHandler.UpdateRoute)
		authed.DELETE("/networks/:network_id/routes/:route_id", requirePriv(rbac.PrivNetworkRoute, networkPath), d.NetworkHandler.DeleteRoute)

		authed.GET("/networks/:network_id/firewall-rules", requirePriv(rbac.PrivNetworkAudit, networkPath), d.NetworkHandler.ListFirewallRules)
		authed.PUT("/networks/:network_id/firewall-rules", requirePriv(rbac.PrivNetworkFirewall, networkPath), d.NetworkHandler.ReplaceFirewallRules)

		// Proxmox VE Style Access Control Center (/access/*)
		authed.GET("/access/privileges", d.AccessHandler.ListPrivileges)
		authed.GET("/access/roles", d.AccessHandler.ListRoles)
		authed.POST("/access/roles", requirePriv(rbac.PrivAccessPermModify, staticPath("/access")), d.AccessHandler.CreateRole)
		authed.PUT("/access/roles/:role_id", requirePriv(rbac.PrivAccessPermModify, staticPath("/access")), d.AccessHandler.UpdateRole)
		authed.DELETE("/access/roles/:role_id", requirePriv(rbac.PrivAccessPermModify, staticPath("/access")), d.AccessHandler.DeleteRole)

		authed.GET("/access/groups", requirePriv(rbac.PrivAccessUserAudit, staticPath("/access")), d.AccessHandler.ListGroups)
		authed.POST("/access/groups", requirePriv(rbac.PrivAccessUserModify, staticPath("/access")), d.AccessHandler.CreateGroup)
		authed.PATCH("/access/groups/:group_id", requirePriv(rbac.PrivAccessUserModify, func(c *gin.Context) string {
			return "/access/groups/" + c.Param("group_id")
		}), d.AccessHandler.UpdateGroup)
		authed.DELETE("/access/groups/:group_id", requirePriv(rbac.PrivAccessUserModify, staticPath("/access")), d.AccessHandler.DeleteGroup)

		authed.GET("/access/acls", d.AccessHandler.ListACLs)
		authed.PUT("/access/acls", d.AccessHandler.UpsertACL)
		authed.DELETE("/access/acls/:acl_id", d.AccessHandler.DeleteACL)

		authed.GET("/access/users", requirePriv(rbac.PrivAccessUserAudit, staticPath("/access")), d.AccessHandler.ListUsers)
		authed.POST("/access/users", requirePriv(rbac.PrivAccessUserModify, staticPath("/access")), d.AccessHandler.CreateUser)
		authed.PATCH("/access/users/:user_id", requirePriv(rbac.PrivAccessUserModify, staticPath("/access")), d.AccessHandler.UpdateUser)
		authed.PATCH("/access/users/:user_id/quota", requirePriv(rbac.PrivAccessUserModify, staticPath("/access")), d.AccessHandler.UpdateUserQuota)
		authed.POST("/access/users/:user_id/reset-traffic", requirePriv(rbac.PrivAccessUserModify, staticPath("/access")), d.AccessHandler.ResetUserTraffic)

		authed.GET("/access/redeem-codes", requirePriv(rbac.PrivAccessUserAudit, staticPath("/access")), d.AccessHandler.ListRedeemCodes)
		authed.POST("/access/redeem-codes/batch", requirePriv(rbac.PrivAccessUserModify, staticPath("/access")), d.AccessHandler.CreateRedeemCodesBatch)
		authed.DELETE("/access/redeem-codes/:code_id", requirePriv(rbac.PrivAccessUserModify, staticPath("/access")), d.AccessHandler.DeleteRedeemCode)

		// System Overview, Settings, Webhooks & Audit Logs (/system/*)
		authed.GET("/system/overview", requirePriv(rbac.PrivSysAudit, staticPath("/system")), d.AccessHandler.GetOverview)
		authed.GET("/system/settings", requirePriv(rbac.PrivSysAudit, staticPath("/system")), d.AccessHandler.GetSettings)
		authed.PUT("/system/settings", requirePriv(rbac.PrivSysModify, staticPath("/system")), d.AccessHandler.UpdateSettings)
		authed.PUT("/system/branding", requirePriv(rbac.PrivSysModify, staticPath("/system")), d.AccessHandler.UpdateSiteBranding)
		authed.PUT("/system/client-downloads", requirePriv(rbac.PrivSysModify, staticPath("/system")), d.AccessHandler.UpdateClientDownloads)
		authed.GET("/system/webhooks", requirePriv(rbac.PrivSysAudit, staticPath("/system")), d.AccessHandler.ListWebhooks)
		authed.POST("/system/webhooks", requirePriv(rbac.PrivSysModify, staticPath("/system")), d.AccessHandler.CreateWebhook)
		authed.PATCH("/system/webhooks/:id", requirePriv(rbac.PrivSysModify, staticPath("/system")), d.AccessHandler.UpdateWebhook)
		authed.DELETE("/system/webhooks/:id", requirePriv(rbac.PrivSysModify, staticPath("/system")), d.AccessHandler.DeleteWebhook)
		authed.POST("/system/webhooks/:id/test", requirePriv(rbac.PrivSysModify, staticPath("/system")), d.AccessHandler.TestWebhook)
		authed.GET("/system/audit-logs", requirePriv(rbac.PrivSysAudit, staticPath("/system")), d.AccessHandler.ListAuditLogs)
	}

	return r
}
