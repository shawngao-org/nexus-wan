package handler

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/nexuswan/nexuswan/server/internal/config"
	"github.com/nexuswan/nexuswan/server/internal/middleware"
	"github.com/nexuswan/nexuswan/server/internal/response"
	"github.com/nexuswan/nexuswan/server/internal/service"
)

const refreshCookieName = "nxw_refresh_token"

type AuthHandler struct {
	cfg       *config.Config
	authSvc   *service.AuthService
	accessSvc *service.AccessService
	log       *slog.Logger
}

func NewAuthHandler(cfg *config.Config, authSvc *service.AuthService, accessSvc *service.AccessService, log *slog.Logger) *AuthHandler {
	return &AuthHandler{
		cfg:       cfg,
		authSvc:   authSvc,
		accessSvc: accessSvc,
		log:       log,
	}
}

type loginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
	MFACode  string `json:"mfa_code"`
}

func (h *AuthHandler) Login(c *gin.Context) {
	var req loginRequest
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	res, err := h.authSvc.LoginAttempt(c.Request.Context(), req.Username, req.Password, req.MFACode, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	if !res.MFARequired && res.RefreshToken != "" {
		h.setRefreshCookie(c, res.RefreshToken, int(h.cfg.RefreshTokenTTL.Seconds()))
	}
	response.OK(c, res)
}

type loginMFARequest struct {
	MFATicket string `json:"mfa_ticket" binding:"required"`
	Code      string `json:"code" binding:"required"`
}

func (h *AuthHandler) LoginMFA(c *gin.Context) {
	var req loginMFARequest
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	res, err := h.authSvc.CompleteMFALogin(c.Request.Context(), req.MFATicket, req.Code, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	h.setRefreshCookie(c, res.RefreshToken, int(h.cfg.RefreshTokenTTL.Seconds()))
	response.OK(c, res)
}

type passkeyLoginBeginRequest struct {
	Username string `json:"username"`
}

func (h *AuthHandler) PasskeyLoginBegin(c *gin.Context) {
	var req passkeyLoginBeginRequest
	_ = c.ShouldBindJSON(&req)
	rpID, origin, err := h.resolveWebAuthnRP(c)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	res, err := h.authSvc.BeginPasskeyLogin(c.Request.Context(), req.Username, rpID, origin)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, res)
}

func (h *AuthHandler) PasskeyLoginFinish(c *gin.Context) {
	var req service.FinishPasskeyLoginInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	res, err := h.authSvc.FinishPasskeyLogin(c.Request.Context(), req, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	h.setRefreshCookie(c, res.RefreshToken, int(h.cfg.RefreshTokenTTL.Seconds()))
	response.OK(c, res)
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func (h *AuthHandler) Refresh(c *gin.Context) {
	var req refreshRequest
	_ = c.ShouldBindJSON(&req)
	rawToken := strings.TrimSpace(req.RefreshToken)
	if rawToken == "" {
		if cookieVal, err := c.Cookie(refreshCookieName); err == nil {
			rawToken = cookieVal
		}
	}

	res, err := h.authSvc.RefreshSession(c.Request.Context(), rawToken, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		h.setRefreshCookie(c, "", -1)
		response.Fail(c, err, h.log)
		return
	}
	h.setRefreshCookie(c, res.RefreshToken, int(h.cfg.RefreshTokenTTL.Seconds()))
	response.OK(c, res)
}

func (h *AuthHandler) Logout(c *gin.Context) {
	var req refreshRequest
	_ = c.ShouldBindJSON(&req)
	rawToken := strings.TrimSpace(req.RefreshToken)
	if rawToken == "" {
		if cookieVal, err := c.Cookie(refreshCookieName); err == nil {
			rawToken = cookieVal
		}
	}
	_ = h.authSvc.Logout(c.Request.Context(), rawToken)
	h.setRefreshCookie(c, "", -1)
	response.OK(c, gin.H{"logged_out": true})
}

func (h *AuthHandler) GetMe(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	profile, err := h.authSvc.GetOwnProfile(c.Request.Context(), actor.UserID)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, profile)
}

func (h *AuthHandler) GetMyPermissions(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	tree, err := h.authSvc.CompileEffectivePermissions(c.Request.Context(), actor.Subject)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, tree)
}

type changePasswordRequest struct {
	CurrentPassword     string `json:"current_password" binding:"required"`
	NewPassword         string `json:"new_password" binding:"required"`
	RevokeOtherSessions bool   `json:"revoke_other_sessions"`
}

func (h *AuthHandler) ChangeMyPassword(c *gin.Context) {
	var req changePasswordRequest
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	if err := h.authSvc.ChangeOwnPassword(c.Request.Context(), actor, req.CurrentPassword, req.NewPassword, req.RevokeOtherSessions); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"updated": true})
}

func (h *AuthHandler) ListMyAPITokens(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	tokens, err := h.authSvc.ListOwnAPITokens(c.Request.Context(), actor.UserID)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, tokens)
}

func (h *AuthHandler) CreateMyAPIToken(c *gin.Context) {
	var req service.CreateAPITokenInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	res, err := h.authSvc.CreateOwnAPIToken(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, res)
}

func (h *AuthHandler) DeleteMyAPIToken(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	if err := h.authSvc.DeleteOwnAPIToken(c.Request.Context(), actor, c.Param("token_id")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}

type redeemRequest struct {
	Code string `json:"code" binding:"required"`
}

func (h *AuthHandler) RedeemForSelf(c *gin.Context) {
	var req redeemRequest
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	quota, err := h.accessSvc.RedeemCodeForSelf(c.Request.Context(), actor, req.Code)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, quota)
}

func (h *AuthHandler) GetMySecurityStatus(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	res, err := h.authSvc.GetOwnSecurityStatus(c.Request.Context(), actor.UserID)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, res)
}

func (h *AuthHandler) SetupMyTOTP(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	res, err := h.authSvc.BeginTOTPSetup(c.Request.Context(), actor)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, res)
}

type enableTOTPRequest struct {
	Code string `json:"code" binding:"required"`
}

func (h *AuthHandler) EnableMyTOTP(c *gin.Context) {
	var req enableTOTPRequest
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	codes, err := h.authSvc.EnableTOTP(c.Request.Context(), actor, req.Code)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"recovery_codes": codes})
}

type mfaReauthRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (h *AuthHandler) RegenerateMyRecoveryCodes(c *gin.Context) {
	var req mfaReauthRequest
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	codes, err := h.authSvc.RegenerateRecoveryCodes(c.Request.Context(), actor, req.Password, req.Code)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"recovery_codes": codes})
}

func (h *AuthHandler) DisableMyMFA(c *gin.Context) {
	var req mfaReauthRequest
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	if err := h.authSvc.DisableOwnMFA(c.Request.Context(), actor, req.Password, req.Code); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"disabled": true})
}

func (h *AuthHandler) ListMyPasskeys(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	list, err := h.authSvc.ListOwnPasskeys(c.Request.Context(), actor.UserID)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, list)
}

func (h *AuthHandler) PasskeyRegisterBegin(c *gin.Context) {
	rpID, origin, err := h.resolveWebAuthnRP(c)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	actor := middleware.CurrentActor(c)
	res, err := h.authSvc.BeginPasskeyRegistration(c.Request.Context(), actor, rpID, origin)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, res)
}

func (h *AuthHandler) PasskeyRegisterFinish(c *gin.Context) {
	var req service.FinishPasskeyRegistrationInput
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	cred, err := h.authSvc.FinishPasskeyRegistration(c.Request.Context(), actor, req)
	if err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.Created(c, cred)
}

type renamePasskeyRequest struct {
	Name string `json:"name" binding:"required"`
}

func (h *AuthHandler) RenameMyPasskey(c *gin.Context) {
	var req renamePasskeyRequest
	if !response.BindJSON(c, &req, h.log) {
		return
	}
	actor := middleware.CurrentActor(c)
	if err := h.authSvc.RenameOwnPasskey(c.Request.Context(), actor, c.Param("passkey_id"), req.Name); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"updated": true})
}

func (h *AuthHandler) DeleteMyPasskey(c *gin.Context) {
	actor := middleware.CurrentActor(c)
	if err := h.authSvc.DeleteOwnPasskey(c.Request.Context(), actor, c.Param("passkey_id")); err != nil {
		response.Fail(c, err, h.log)
		return
	}
	response.OK(c, gin.H{"deleted": true})
}

func (h *AuthHandler) resolveWebAuthnRP(c *gin.Context) (string, string, error) {
	isTLS := c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
	host := c.GetHeader("X-Forwarded-Host")
	if strings.TrimSpace(host) == "" {
		host = c.Request.Host
	}
	return service.ResolveWebAuthnRelyingParty(c.GetHeader("Origin"), host, isTLS)
}

func (h *AuthHandler) setRefreshCookie(c *gin.Context, value string, maxAge int) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(refreshCookieName, value, maxAge, "/api/v1/auth", "", h.cfg.IsProduction(), true)
}
