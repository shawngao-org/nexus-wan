package middleware

import (
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
	"github.com/nexuswan/nexuswan/packages/go-pkg/logger"
	"github.com/nexuswan/nexuswan/packages/go-pkg/ratelimit"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/response"
	"github.com/nexuswan/nexuswan/server/internal/service"
)

const actorContextKey = "nexuswan_actor"

// RequestID ensures every request carries a traceable X-Request-ID header and context attribute.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		reqID := strings.TrimSpace(c.GetHeader("X-Request-ID"))
		if reqID == "" {
			reqID = "req_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:20]
		}
		ctx := logger.ContextWithRequestID(c.Request.Context(), reqID)
		c.Request = c.Request.WithContext(ctx)
		c.Header("X-Request-ID", reqID)
		c.Next()
	}
}

// PanicRecovery catches unexpected panics, logs full stack traces safely, and returns a clean 500 JSON envelope.
func PanicRecovery(log *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if rec := recover(); rec != nil {
				logger.FromContext(c.Request.Context(), log).Error("unhandled panic recovered",
					slog.Any("panic", rec),
					slog.String("path", c.Request.URL.Path),
					slog.String("stack", string(debug.Stack())),
				)
				response.Fail(c, apperr.Internal("", fmt.Errorf("panic: %v", rec)), log)
			}
		}()
		c.Next()
	}
}

// AccessLog records structured HTTP request telemetry.
func AccessLog(log *slog.Logger) gin.HandlerFunc {
	httpLog := log.With(slog.String("module", "http"))
	return func(c *gin.Context) {
		start := time.Now()
		path := c.Request.URL.Path
		c.Next()

		if path == "/api/v1/healthz" && c.Writer.Status() < 400 {
			return
		}
		latencyMs := float64(time.Since(start).Microseconds()) / 1000.0
		logger.FromContext(c.Request.Context(), httpLog).Info("http request",
			slog.String("method", c.Request.Method),
			slog.String("path", path),
			slog.Int("status", c.Writer.Status()),
			slog.Float64("latency_ms", latencyMs),
			slog.String("client_ip", c.ClientIP()),
		)
	}
}

// CORS enforces allowed cross-origin headers for Web Panel and Tauri Webview clients.
func CORS(allowedOrigins []string) gin.HandlerFunc {
	allowAll := false
	originMap := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		if o == "*" {
			allowAll = true
		}
		originMap[strings.TrimRight(o, "/")] = struct{}{}
	}

	return func(c *gin.Context) {
		origin := strings.TrimRight(c.GetHeader("Origin"), "/")
		if origin != "" {
			_, explicitlyAllowed := originMap[origin]
			isTauriOrigin := strings.HasPrefix(origin, "tauri://") || strings.HasPrefix(origin, "http://tauri.localhost") || strings.HasPrefix(origin, "https://tauri.localhost")
			if allowAll || explicitlyAllowed || isTauriOrigin {
				c.Header("Access-Control-Allow-Origin", origin)
				c.Header("Access-Control-Allow-Credentials", "true")
				c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				c.Header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-ID, X-Device-Token, X-Node-ID")
				c.Header("Access-Control-Expose-Headers", "X-Request-ID")
				c.Header("Vary", "Origin")
			}
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

// RateLimit applies a Token Bucket check keyed dynamically per request (e.g., client IP or user ID).
func RateLimit(lim *ratelimit.Limiter, keyPrefix string, log *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		key := keyPrefix + ":" + c.ClientIP()
		if !lim.Allow(key) {
			response.Fail(c, apperr.RateLimited(""), log)
			return
		}
		c.Next()
	}
}

// Authenticate validates either "Bearer <jwt>" or "NexusWANAPIToken=<user>!<name>=<secret>".
func Authenticate(authSvc *service.AuthService, allowQueryToken bool, log *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
		var actor *service.Actor
		var err error

		switch {
		case strings.HasPrefix(authHeader, "Bearer "):
			rawJWT := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
			actor, err = authSvc.VerifyAccessJWT(c.Request.Context(), rawJWT)

		case strings.HasPrefix(authHeader, "NexusWANAPIToken="):
			rawTok := strings.TrimSpace(strings.TrimPrefix(authHeader, "NexusWANAPIToken="))
			actor, err = authSvc.VerifyAPIToken(c.Request.Context(), rawTok)

		case strings.HasPrefix(authHeader, "NexusWANAPIToken "):
			rawTok := strings.TrimSpace(strings.TrimPrefix(authHeader, "NexusWANAPIToken "))
			actor, err = authSvc.VerifyAPIToken(c.Request.Context(), rawTok)

		case allowQueryToken && c.Query("access_token") != "":
			actor, err = authSvc.VerifyAccessJWT(c.Request.Context(), c.Query("access_token"))

		default:
			err = apperr.Unauthorized("")
		}

		if err != nil || actor == nil {
			response.Fail(c, err, log)
			return
		}

		actor.ClientIP = c.ClientIP()
		c.Set(actorContextKey, *actor)
		ctx := logger.ContextWithSubject(c.Request.Context(), actor.Username)
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

// RequirePriv enforces a Proxmox VE style atomic privilege on a dynamically resolved resource path.
func RequirePriv(
	rbacEngine *rbac.Engine,
	priv rbac.Privilege,
	pathResolver func(*gin.Context) string,
	log *slog.Logger,
) gin.HandlerFunc {
	return func(c *gin.Context) {
		actor := CurrentActor(c)
		targetPath := rbac.NormalizePath(pathResolver(c))
		if !rbacEngine.Has(actor.Subject, targetPath, priv) {
			response.Fail(
				c,
				apperr.Forbidden(fmt.Sprintf("缺少在资源路径 %s 执行此操作的权限 (%s)", targetPath, priv)),
				log,
			)
			return
		}
		c.Next()
	}
}

func CurrentActor(c *gin.Context) service.Actor {
	if val, ok := c.Get(actorContextKey); ok {
		if actor, castOK := val.(service.Actor); castOK {
			return actor
		}
	}
	return service.Actor{}
}
