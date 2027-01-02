package service

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/model"
)

const (
	mfaTicketTTL        = 5 * time.Minute
	mfaMaxAttempts      = 5
	webauthnCeremonyTTL = 5 * time.Minute
	maxEphemeralTickets = 4096
)

// ============================================================================
// Ephemeral MFA & WebAuthn Ceremony Stores (Bounded TTL + Anti-Brute-Force)
// ============================================================================

type mfaTicketEntry struct {
	UserID       string
	ExpiresAt    time.Time
	AttemptsLeft int
}

type mfaTicketStore struct {
	mu      sync.Mutex
	tickets map[string]*mfaTicketEntry
}

func newMFATicketStore() *mfaTicketStore {
	return &mfaTicketStore{tickets: make(map[string]*mfaTicketEntry)}
}

func (st *mfaTicketStore) Issue(userID string) (string, error) {
	tok, err := crypto.GeneratePlainRandomToken("nxwmfa_", 24)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	st.mu.Lock()
	defer st.mu.Unlock()
	for k, v := range st.tickets {
		if !v.ExpiresAt.After(now) {
			delete(st.tickets, k)
		}
	}
	if len(st.tickets) >= maxEphemeralTickets {
		for k := range st.tickets {
			delete(st.tickets, k)
			break
		}
	}
	st.tickets[tok] = &mfaTicketEntry{
		UserID:       userID,
		ExpiresAt:    now.Add(mfaTicketTTL),
		AttemptsLeft: mfaMaxAttempts,
	}
	return tok, nil
}

func (st *mfaTicketStore) Peek(ticket string) (string, bool) {
	now := time.Now().UTC()
	st.mu.Lock()
	defer st.mu.Unlock()
	entry, ok := st.tickets[ticket]
	if !ok || !entry.ExpiresAt.After(now) || entry.AttemptsLeft <= 0 {
		delete(st.tickets, ticket)
		return "", false
	}
	return entry.UserID, true
}

func (st *mfaTicketStore) RecordFailure(ticket string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if entry, ok := st.tickets[ticket]; ok {
		entry.AttemptsLeft--
		if entry.AttemptsLeft <= 0 {
			delete(st.tickets, ticket)
		}
	}
}

func (st *mfaTicketStore) Delete(ticket string) {
	st.mu.Lock()
	delete(st.tickets, ticket)
	st.mu.Unlock()
}

type webauthnCeremony struct {
	Purpose   string // "register" | "login"
	UserID    string // required for register; optional for discoverable login
	Challenge string
	RPID      string
	Origin    string
	ExpiresAt time.Time
}

type webauthnCeremonyStore struct {
	mu    sync.Mutex
	items map[string]webauthnCeremony
}

func newWebAuthnCeremonyStore() *webauthnCeremonyStore {
	return &webauthnCeremonyStore{items: make(map[string]webauthnCeremony)}
}

func (ws *webauthnCeremonyStore) Create(purpose, userID, challenge, rpID, origin string) (string, error) {
	id, err := crypto.GeneratePlainRandomToken("nxwwa_", 20)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	ws.mu.Lock()
	defer ws.mu.Unlock()
	for k, v := range ws.items {
		if !v.ExpiresAt.After(now) {
			delete(ws.items, k)
		}
	}
	if len(ws.items) >= maxEphemeralTickets {
		for k := range ws.items {
			delete(ws.items, k)
			break
		}
	}
	ws.items[id] = webauthnCeremony{
		Purpose:   purpose,
		UserID:    userID,
		Challenge: challenge,
		RPID:      rpID,
		Origin:    origin,
		ExpiresAt: now.Add(webauthnCeremonyTTL),
	}
	return id, nil
}

func (ws *webauthnCeremonyStore) Consume(id, expectedPurpose string) (*webauthnCeremony, bool) {
	now := time.Now().UTC()
	ws.mu.Lock()
	defer ws.mu.Unlock()
	item, ok := ws.items[id]
	delete(ws.items, id)
	if !ok || item.Purpose != expectedPurpose || !item.ExpiresAt.After(now) {
		return nil, false
	}
	return &item, true
}

// ============================================================================
// MFA-Aware Password Login & Two-Step Challenge Completion
// ============================================================================

type LoginAttemptResult struct {
	MFARequired  bool         `json:"mfa_required"`
	MFATicket    string       `json:"mfa_ticket,omitempty"`
	AccessToken  string       `json:"access_token,omitempty"`
	RefreshToken string       `json:"refresh_token,omitempty"`
	ExpiresInSec int          `json:"expires_in_sec"`
	User         *UserSummary `json:"user,omitempty"`
}

func (s *AuthService) LoginAttempt(
	ctx context.Context,
	username, password, inlineMFACode, clientIP, userAgent string,
) (*LoginAttemptResult, error) {
	user, err := s.userRepo.FindByUsername(ctx, username)
	if err != nil {
		return nil, apperr.Internal("查询用户失败", err)
	}
	if user == nil {
		crypto.DummyVerifyPassword(password)
		return nil, apperr.InvalidCredentials()
	}
	ok, err := crypto.VerifyPassword(password, user.PasswordHash)
	if err != nil || !ok {
		return nil, apperr.InvalidCredentials()
	}
	if user.Status != model.UserStatusActive {
		return nil, apperr.Forbidden("该账号已被管理员停用")
	}

	if user.MFAEnabled {
		trimmedCode := strings.TrimSpace(inlineMFACode)
		if trimmedCode == "" {
			ticket, tErr := s.mfaChallenges.Issue(user.ID)
			if tErr != nil {
				return nil, apperr.Internal("创建两步验证会话失败", tErr)
			}
			return &LoginAttemptResult{
				MFARequired:  true,
				MFATicket:    ticket,
				ExpiresInSec: int(mfaTicketTTL.Seconds()),
			}, nil
		}
		if err := s.verifyAndConsumeUserMFA(ctx, user.ID, trimmedCode); err != nil {
			return nil, err
		}
	}

	tokens, err := s.finalizeAuthenticatedLogin(ctx, user, clientIP, userAgent, "auth.login", "用户密码登录成功")
	if err != nil {
		return nil, err
	}
	return &LoginAttemptResult{
		MFARequired:  false,
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
		ExpiresInSec: tokens.ExpiresInSec,
		User:         &tokens.User,
	}, nil
}

func (s *AuthService) CompleteMFALogin(
	ctx context.Context,
	mfaTicket, code, clientIP, userAgent string,
) (*AuthTokensResult, error) {
	ticket := strings.TrimSpace(mfaTicket)
	userID, ok := s.mfaChallenges.Peek(ticket)
	if !ok {
		return nil, apperr.Unauthorized("两步验证会话已过期或失效，请重新输入账号密码")
	}

	if err := s.verifyAndConsumeUserMFA(ctx, userID, code); err != nil {
		s.mfaChallenges.RecordFailure(ticket)
		return nil, err
	}
	s.mfaChallenges.Delete(ticket)

	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil || user == nil || user.Status != model.UserStatusActive {
		return nil, apperr.Unauthorized("账号不存在或已被停用")
	}
	return s.finalizeAuthenticatedLogin(ctx, user, clientIP, userAgent, "auth.login.mfa", "用户完成两步验证登录")
}

func (s *AuthService) finalizeAuthenticatedLogin(
	ctx context.Context,
	user *model.User,
	clientIP, userAgent, auditAction, auditSummary string,
) (*AuthTokensResult, error) {
	now := time.Now().UTC()
	_ = s.userRepo.UpdateLastLogin(ctx, user.ID, now)
	user.LastLoginAt = &now

	tokens, err := s.issueSessionTokens(ctx, user, clientIP, userAgent)
	if err != nil {
		return nil, err
	}
	actor := Actor{
		UserID:   user.ID,
		Username: user.Username,
		ClientIP: clientIP,
		Subject:  rbac.Subject{UserID: user.ID, IsSuperadmin: user.IsSuperadmin},
	}
	s.audit.Record(ctx, actor, auditAction, "/access", user.ID, auditSummary, nil)
	return tokens, nil
}

// verifyAndConsumeUserMFA validates either a 6-digit TOTP code (with replay protection)
// or a one-time recovery code atomically under a PostgreSQL/SQLite row lock.
func (s *AuthService) verifyAndConsumeUserMFA(ctx context.Context, userID, rawCode string) error {
	cleanInput := strings.TrimSpace(rawCode)
	if cleanInput == "" {
		return apperr.BadRequest("请输入 6 位动态验证码或恢复码")
	}

	return s.store.WithinTx(ctx, func(txCtx context.Context) error {
		lockedUser, err := s.userRepo.LockByID(txCtx, userID)
		if err != nil || lockedUser == nil {
			return apperr.Unauthorized("账号不存在")
		}
		if !lockedUser.MFAEnabled || lockedUser.MFATOTPSecretEnc == "" {
			return nil
		}

		// 1) Try 6-digit RFC 6238 TOTP code first
		secret, decErr := s.vault.DecryptWithAAD(lockedUser.MFATOTPSecretEnc, "mfa:"+lockedUser.ID)
		if decErr == nil {
			if matchedStep, valid := crypto.VerifyTOTPCode(secret, cleanInput, time.Now().UTC()); valid {
				if matchedStep <= lockedUser.MFALastStepUsed {
					return apperr.Unauthorized("该动态验证码已使用过，请等待下一个 30 秒周期的新验证码")
				}
				lockedUser.MFALastStepUsed = matchedStep
				return s.userRepo.UpdateUser(txCtx, lockedUser)
			}
		}

		// 2) Try one-time 8-char recovery code
		normRec := crypto.NormalizeRecoveryCode(cleanInput)
		if len(normRec) >= 8 {
			candHash := s.vault.HashToken(normRec)
			hashes := lockedUser.MFARecoveryHashes.Data
			matchedIdx := -1
			for idx, h := range hashes {
				if h == candHash {
					matchedIdx = idx
					break
				}
			}
			if matchedIdx >= 0 {
				remaining := make([]string, 0, len(hashes)-1)
				remaining = append(remaining, hashes[:matchedIdx]...)
				remaining = append(remaining, hashes[matchedIdx+1:]...)
				lockedUser.MFARecoveryHashes = model.NewJSONB(remaining)
				return s.userRepo.UpdateUser(txCtx, lockedUser)
			}
		}

		return apperr.Unauthorized("两步验证码或恢复码不正确")
	})
}

// ============================================================================
// Self-Service Security Overview, TOTP Enrollment & Recovery Codes
// ============================================================================

type AccountSecurityStatus struct {
	MFAEnabled             bool                      `json:"mfa_enabled"`
	RecoveryCodesRemaining int                       `json:"recovery_codes_remaining"`
	Passkeys               []model.PasskeyCredential `json:"passkeys"`
}

type TOTPSetupPayload struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
	Issuer     string `json:"issuer"`
	Account    string `json:"account"`
}

func (s *AuthService) GetOwnSecurityStatus(ctx context.Context, userID string) (*AccountSecurityStatus, error) {
	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil || user == nil {
		return nil, apperr.NotFound("用户")
	}
	passkeys, err := s.userRepo.ListPasskeysByUser(ctx, userID)
	if err != nil {
		return nil, apperr.Internal("查询通行密钥列表失败", err)
	}
	if passkeys == nil {
		passkeys = []model.PasskeyCredential{}
	}
	recCount := 0
	if user.MFAEnabled {
		recCount = len(user.MFARecoveryHashes.Data)
	}
	return &AccountSecurityStatus{
		MFAEnabled:             user.MFAEnabled,
		RecoveryCodesRemaining: recCount,
		Passkeys:               passkeys,
	}, nil
}

func (s *AuthService) BeginTOTPSetup(ctx context.Context, actor Actor) (*TOTPSetupPayload, error) {
	if actor.Subject.APITokenID != "" {
		return nil, apperr.Forbidden("不允许使用 API 令牌配置两步验证")
	}
	user, err := s.userRepo.FindByID(ctx, actor.UserID)
	if err != nil || user == nil {
		return nil, apperr.NotFound("用户")
	}

	secret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		return nil, apperr.Internal("生成两步验证密钥失败", err)
	}
	enc, err := s.vault.EncryptWithAAD(secret, "mfa:"+user.ID)
	if err != nil {
		return nil, apperr.Internal("加密两步验证密钥失败", err)
	}
	user.MFAPendingSecretEnc = enc
	if err := s.userRepo.UpdateUser(ctx, user); err != nil {
		return nil, apperr.Internal("保存待激活密钥失败", err)
	}

	return &TOTPSetupPayload{
		Secret:     secret,
		OTPAuthURI: crypto.BuildOTPAuthURI("NexusWAN", user.Username, secret),
		Issuer:     "NexusWAN",
		Account:    user.Username,
	}, nil
}

func (s *AuthService) EnableTOTP(ctx context.Context, actor Actor, code string) ([]string, error) {
	if actor.Subject.APITokenID != "" {
		return nil, apperr.Forbidden("不允许使用 API 令牌激活两步验证")
	}
	user, err := s.userRepo.FindByID(ctx, actor.UserID)
	if err != nil || user == nil {
		return nil, apperr.NotFound("用户")
	}
	if user.MFAPendingSecretEnc == "" {
		return nil, apperr.BadRequest("请先获取两步验证二维码后再提交验证码")
	}
	secret, err := s.vault.DecryptWithAAD(user.MFAPendingSecretEnc, "mfa:"+user.ID)
	if err != nil {
		return nil, apperr.Internal("解密待激活密钥失败", err)
	}

	matchedStep, valid := crypto.VerifyTOTPCode(secret, code, time.Now().UTC())
	if !valid {
		return nil, apperr.BadRequest("动态验证码校验失败，请检查手机系统时间是否准确")
	}

	plainCodes, hashes, err := s.generateHashedRecoveryCodes(8)
	if err != nil {
		return nil, err
	}

	user.MFATOTPSecretEnc = user.MFAPendingSecretEnc
	user.MFAPendingSecretEnc = ""
	user.MFAEnabled = true
	user.MFALastStepUsed = matchedStep
	user.MFARecoveryHashes = model.NewJSONB(hashes)

	if err := s.userRepo.UpdateUser(ctx, user); err != nil {
		return nil, apperr.Internal("启用两步验证失败", err)
	}
	s.audit.Record(ctx, actor, "user.mfa_enabled", "/access", user.ID, "启用两步验证 (TOTP)", nil)
	return plainCodes, nil
}

func (s *AuthService) RegenerateRecoveryCodes(ctx context.Context, actor Actor, password, code string) ([]string, error) {
	if actor.Subject.APITokenID != "" {
		return nil, apperr.Forbidden("不允许使用 API 令牌重置恢复码")
	}
	user, err := s.userRepo.FindByID(ctx, actor.UserID)
	if err != nil || user == nil {
		return nil, apperr.NotFound("用户")
	}
	if !user.MFAEnabled {
		return nil, apperr.BadRequest("当前账号尚未启用两步验证")
	}
	if err := s.verifyRecentReauth(ctx, user, password, code); err != nil {
		return nil, err
	}

	plainCodes, hashes, err := s.generateHashedRecoveryCodes(8)
	if err != nil {
		return nil, err
	}
	user.MFARecoveryHashes = model.NewJSONB(hashes)
	if err := s.userRepo.UpdateUser(ctx, user); err != nil {
		return nil, apperr.Internal("更新恢复码失败", err)
	}
	s.audit.Record(ctx, actor, "user.mfa_recovery_regen", "/access", user.ID, "重新生成两步验证恢复码", nil)
	return plainCodes, nil
}

func (s *AuthService) DisableOwnMFA(ctx context.Context, actor Actor, password, code string) error {
	if actor.Subject.APITokenID != "" {
		return apperr.Forbidden("不允许使用 API 令牌关闭两步验证")
	}
	user, err := s.userRepo.FindByID(ctx, actor.UserID)
	if err != nil || user == nil {
		return apperr.NotFound("用户")
	}
	if !user.MFAEnabled {
		return nil
	}
	if err := s.verifyRecentReauth(ctx, user, password, code); err != nil {
		return err
	}

	user.MFAEnabled = false
	user.MFATOTPSecretEnc = ""
	user.MFAPendingSecretEnc = ""
	user.MFARecoveryHashes = model.NewJSONB([]string{})
	user.MFALastStepUsed = 0
	if err := s.userRepo.UpdateUser(ctx, user); err != nil {
		return apperr.Internal("关闭两步验证失败", err)
	}
	s.audit.Record(ctx, actor, "user.mfa_disabled", "/access", user.ID, "关闭两步验证", nil)
	return nil
}

func (s *AuthService) verifyRecentReauth(ctx context.Context, user *model.User, password, code string) error {
	if strings.TrimSpace(password) != "" {
		if ok, err := crypto.VerifyPassword(password, user.PasswordHash); err == nil && ok {
			return nil
		}
	}
	if strings.TrimSpace(code) != "" {
		if err := s.verifyAndConsumeUserMFA(ctx, user.ID, code); err == nil {
			return nil
		}
	}
	return apperr.Unauthorized("安全校验未通过，请输入正确的登录密码或当前动态验证码")
}

func (s *AuthService) generateHashedRecoveryCodes(count int) ([]string, []string, error) {
	plain, err := crypto.GenerateRecoveryCodes(count)
	if err != nil {
		return nil, nil, apperr.Internal("生成恢复码失败", err)
	}
	hashes := make([]string, len(plain))
	for i, c := range plain {
		hashes[i] = s.vault.HashToken(crypto.NormalizeRecoveryCode(c))
	}
	return plain, hashes, nil
}

// ============================================================================
// WebAuthn / Passkey Registration & Passwordless Authentication
// ============================================================================

// ResolveWebAuthnRelyingParty extracts and validates the WebAuthn Relying Party ID and Origin
// from the browser's HTTP headers, rejecting raw IP addresses per W3C WebAuthn specification.
func ResolveWebAuthnRelyingParty(originHeader, hostHeader string, isTLS bool) (rpID string, origin string, err error) {
	rawOrigin := strings.TrimSpace(originHeader)
	if rawOrigin != "" {
		parsed, pErr := url.Parse(rawOrigin)
		if pErr != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
			return "", "", apperr.BadRequest("无效的浏览器 Origin 请求头")
		}
		hostname := strings.ToLower(parsed.Hostname())
		if err := validateWebAuthnHostname(hostname, parsed.Scheme); err != nil {
			return "", "", err
		}
		return hostname, fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host), nil
	}

	rawHost := strings.TrimSpace(hostHeader)
	if rawHost == "" {
		return "", "", apperr.BadRequest("缺少 Origin 或 Host 请求头，无法确定通行密钥域名")
	}
	hostname := rawHost
	if h, _, splitErr := net.SplitHostPort(rawHost); splitErr == nil {
		hostname = h
	}
	hostname = strings.ToLower(strings.Trim(hostname, "[]"))
	scheme := "http"
	if isTLS {
		scheme = "https"
	}
	if err := validateWebAuthnHostname(hostname, scheme); err != nil {
		return "", "", err
	}
	return hostname, fmt.Sprintf("%s://%s", scheme, rawHost), nil
}

func validateWebAuthnHostname(hostname, scheme string) error {
	if hostname == "" {
		return apperr.BadRequest("无效的面板访问域名")
	}
	if _, err := netip.ParseAddr(hostname); err == nil {
		return apperr.BadRequest("浏览器标准要求通过域名或 localhost 访问面板时方可使用通行密钥（不支持纯 IP 地址）")
	}
	if scheme != "https" && hostname != "localhost" && !strings.HasSuffix(hostname, ".localhost") {
		return apperr.BadRequest("非 localhost 环境下使用通行密钥需通过 HTTPS 访问管理面板")
	}
	return nil
}

type WebAuthnCredentialDescriptor struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitempty"`
}

type PasskeyRegisterBeginResult struct {
	CeremonyID string         `json:"ceremony_id"`
	PublicKey  map[string]any `json:"public_key"`
}

type FinishPasskeyRegistrationInput struct {
	CeremonyID string `json:"ceremony_id" binding:"required"`
	Name       string `json:"name"`
	Credential struct {
		ID       string `json:"id" binding:"required"`
		RawID    string `json:"rawId"`
		Type     string `json:"type"`
		Response struct {
			ClientDataJSON    string   `json:"clientDataJSON" binding:"required"`
			AttestationObject string   `json:"attestationObject" binding:"required"`
			Transports        []string `json:"transports"`
		} `json:"response" binding:"required"`
	} `json:"credential" binding:"required"`
}

func (s *AuthService) BeginPasskeyRegistration(ctx context.Context, actor Actor, rpID, origin string) (*PasskeyRegisterBeginResult, error) {
	if actor.Subject.APITokenID != "" {
		return nil, apperr.Forbidden("不允许使用 API 令牌注册通行密钥")
	}
	user, err := s.userRepo.FindByID(ctx, actor.UserID)
	if err != nil || user == nil {
		return nil, apperr.NotFound("用户")
	}

	challenge, err := crypto.GenerateWebAuthnChallenge()
	if err != nil {
		return nil, apperr.Internal("生成通行密钥挑战随机数失败", err)
	}
	ceremonyID, err := s.webauthnCerem.Create("register", user.ID, challenge, rpID, origin)
	if err != nil {
		return nil, apperr.Internal("创建通行密钥注册会话失败", err)
	}

	existing, _ := s.userRepo.ListPasskeysByUser(ctx, user.ID)
	exclude := make([]WebAuthnCredentialDescriptor, 0, len(existing))
	for _, cred := range existing {
		if strings.EqualFold(cred.RPID, rpID) {
			exclude = append(exclude, WebAuthnCredentialDescriptor{
				Type:       "public-key",
				ID:         cred.CredentialID,
				Transports: cred.Transports.Data,
			})
		}
	}

	userHandleB64 := crypto.EncodeBase64URL([]byte(user.ID))

	pubKeyOpts := map[string]any{
		"challenge": challenge,
		"rp": map[string]any{
			"name": "NexusWAN",
			"id":   rpID,
		},
		"user": map[string]any{
			"id":          userHandleB64,
			"name":        user.Username,
			"displayName": user.Username,
		},
		"pubKeyCredParams": []map[string]any{
			{"type": "public-key", "alg": crypto.COSEAlgES256},
			{"type": "public-key", "alg": crypto.COSEAlgEdDSA},
			{"type": "public-key", "alg": crypto.COSEAlgRS256},
		},
		"timeout":     60000,
		"attestation": "none",
		"authenticatorSelection": map[string]any{
			"residentKey":      "preferred",
			"userVerification": "preferred",
		},
		"excludeCredentials": exclude,
	}

	return &PasskeyRegisterBeginResult{
		CeremonyID: ceremonyID,
		PublicKey:  pubKeyOpts,
	}, nil
}

func (s *AuthService) FinishPasskeyRegistration(
	ctx context.Context,
	actor Actor,
	in FinishPasskeyRegistrationInput,
) (*model.PasskeyCredential, error) {
	if actor.Subject.APITokenID != "" {
		return nil, apperr.Forbidden("不允许使用 API 令牌注册通行密钥")
	}
	ceremony, ok := s.webauthnCerem.Consume(strings.TrimSpace(in.CeremonyID), "register")
	if !ok || ceremony.UserID != actor.UserID {
		return nil, apperr.BadRequest("通行密钥注册会话已过期，请重试")
	}

	clientDataBytes, err := crypto.DecodeBase64URL(in.Credential.Response.ClientDataJSON)
	if err != nil {
		return nil, apperr.BadRequest("无法解码 clientDataJSON")
	}
	attestationBytes, err := crypto.DecodeBase64URL(in.Credential.Response.AttestationObject)
	if err != nil {
		return nil, apperr.BadRequest("无法解码 attestationObject")
	}

	verified, err := crypto.VerifyRegistrationAttestation(
		clientDataBytes,
		attestationBytes,
		ceremony.Challenge,
		ceremony.Origin,
		ceremony.RPID,
	)
	if err != nil {
		return nil, apperr.BadRequest("通行密钥签名或来源校验未通过: " + err.Error())
	}

	if existing, _ := s.userRepo.FindPasskeyByCredentialID(ctx, verified.CredentialIDB64URL); existing != nil {
		return nil, apperr.Conflict("该通行密钥已绑定在当前或其他账号下")
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		cnt, _ := s.userRepo.CountPasskeysByUser(ctx, actor.UserID)
		name = fmt.Sprintf("通行密钥 #%d", cnt+1)
	}
	if len(name) > 80 {
		name = name[:80]
	}

	transports := cleanTransports(in.Credential.Response.Transports)
	cred := &model.PasskeyCredential{
		UserID:         actor.UserID,
		Name:           name,
		CredentialID:   verified.CredentialIDB64URL,
		PublicKeyCOSE:  verified.PublicKeyCOSEB64,
		Algorithm:      verified.Algorithm,
		RPID:           ceremony.RPID,
		SignCount:      verified.SignCount,
		Transports:     model.NewJSONB(transports),
		BackupEligible: verified.BackupEligible,
		BackupState:    verified.BackupState,
	}
	if err := s.userRepo.CreatePasskey(ctx, cred); err != nil {
		return nil, apperr.Internal("保存通行密钥失败", err)
	}

	s.audit.Record(ctx, actor, "passkey.register", "/access", cred.ID, "绑定通行密钥 "+cred.Name, map[string]any{
		"rp_id": ceremony.RPID,
	})
	return cred, nil
}

func (s *AuthService) ListOwnPasskeys(ctx context.Context, userID string) ([]model.PasskeyCredential, error) {
	list, err := s.userRepo.ListPasskeysByUser(ctx, userID)
	if err != nil {
		return nil, apperr.Internal("查询通行密钥列表失败", err)
	}
	if list == nil {
		return []model.PasskeyCredential{}, nil
	}
	return list, nil
}

func (s *AuthService) RenameOwnPasskey(ctx context.Context, actor Actor, passkeyID, name string) error {
	if actor.Subject.APITokenID != "" {
		return apperr.Forbidden("不允许使用 API 令牌修改通行密钥")
	}
	cleanName := strings.TrimSpace(name)
	if len(cleanName) < 1 || len(cleanName) > 80 {
		return apperr.BadRequest("通行密钥名称长度需在 1-80 字符之间")
	}
	updated, err := s.userRepo.RenamePasskey(ctx, actor.UserID, passkeyID, cleanName)
	if err != nil {
		return apperr.Internal("重命名通行密钥失败", err)
	}
	if !updated {
		return apperr.NotFound("通行密钥")
	}
	return nil
}

func (s *AuthService) DeleteOwnPasskey(ctx context.Context, actor Actor, passkeyID string) error {
	if actor.Subject.APITokenID != "" {
		return apperr.Forbidden("不允许使用 API 令牌移除通行密钥")
	}
	deleted, err := s.userRepo.DeletePasskey(ctx, actor.UserID, passkeyID)
	if err != nil {
		return apperr.Internal("移除通行密钥失败", err)
	}
	if !deleted {
		return apperr.NotFound("通行密钥")
	}
	s.audit.Record(ctx, actor, "passkey.delete", "/access", passkeyID, "移除个人通行密钥", nil)
	return nil
}

type PasskeyLoginBeginResult struct {
	CeremonyID string         `json:"ceremony_id"`
	PublicKey  map[string]any `json:"public_key"`
}

type FinishPasskeyLoginInput struct {
	CeremonyID string `json:"ceremony_id" binding:"required"`
	Credential struct {
		ID       string `json:"id" binding:"required"`
		RawID    string `json:"rawId"`
		Type     string `json:"type"`
		Response struct {
			ClientDataJSON    string `json:"clientDataJSON" binding:"required"`
			AuthenticatorData string `json:"authenticatorData" binding:"required"`
			Signature         string `json:"signature" binding:"required"`
			UserHandle        string `json:"userHandle"`
		} `json:"response" binding:"required"`
	} `json:"credential" binding:"required"`
}

func (s *AuthService) BeginPasskeyLogin(ctx context.Context, username, rpID, origin string) (*PasskeyLoginBeginResult, error) {
	challenge, err := crypto.GenerateWebAuthnChallenge()
	if err != nil {
		return nil, apperr.Internal("生成通行密钥挑战失败", err)
	}

	var targetUserID string
	var allowCreds []WebAuthnCredentialDescriptor
	userVerification := "preferred"

	if trimmedUser := strings.TrimSpace(username); trimmedUser != "" {
		if user, _ := s.userRepo.FindByUsername(ctx, trimmedUser); user != nil && user.Status == model.UserStatusActive {
			targetUserID = user.ID
			if user.MFAEnabled {
				userVerification = "required"
			}
			creds, _ := s.userRepo.ListPasskeysByUser(ctx, user.ID)
			for _, c := range creds {
				if strings.EqualFold(c.RPID, rpID) {
					allowCreds = append(allowCreds, WebAuthnCredentialDescriptor{
						Type:       "public-key",
						ID:         c.CredentialID,
						Transports: c.Transports.Data,
					})
				}
			}
		}
	}

	ceremonyID, err := s.webauthnCerem.Create("login", targetUserID, challenge, rpID, origin)
	if err != nil {
		return nil, apperr.Internal("创建通行密钥登录会话失败", err)
	}

	pubKeyOpts := map[string]any{
		"challenge":        challenge,
		"rpId":             rpID,
		"timeout":          60000,
		"userVerification": userVerification,
	}
	if len(allowCreds) > 0 {
		pubKeyOpts["allowCredentials"] = allowCreds
	}

	return &PasskeyLoginBeginResult{
		CeremonyID: ceremonyID,
		PublicKey:  pubKeyOpts,
	}, nil
}

func (s *AuthService) FinishPasskeyLogin(
	ctx context.Context,
	in FinishPasskeyLoginInput,
	clientIP, userAgent string,
) (*AuthTokensResult, error) {
	ceremony, ok := s.webauthnCerem.Consume(strings.TrimSpace(in.CeremonyID), "login")
	if !ok {
		return nil, apperr.Unauthorized("通行密钥登录挑战已过期，请重新点击登录")
	}

	rawCredID := strings.TrimSpace(in.Credential.RawID)
	if rawCredID == "" {
		rawCredID = strings.TrimSpace(in.Credential.ID)
	}
	credBytes, err := crypto.DecodeBase64URL(rawCredID)
	if err != nil {
		return nil, apperr.BadRequest("无效的通行密钥标识")
	}
	canonicalCredID := crypto.EncodeBase64URL(credBytes)

	cred, err := s.userRepo.FindPasskeyByCredentialID(ctx, canonicalCredID)
	if err != nil || cred == nil || !strings.EqualFold(cred.RPID, ceremony.RPID) {
		return nil, apperr.Unauthorized("未找到匹配该域名的已绑定通行密钥")
	}
	if ceremony.UserID != "" && cred.UserID != ceremony.UserID {
		return nil, apperr.Unauthorized("所选通行密钥不属于当前输入的用户名")
	}

	if uh := strings.TrimSpace(in.Credential.Response.UserHandle); uh != "" {
		uhBytes, uhErr := crypto.DecodeBase64URL(uh)
		if uhErr != nil || string(uhBytes) != cred.UserID {
			return nil, apperr.Unauthorized("通行密钥用户标识校验不匹配")
		}
	}

	user, err := s.userRepo.FindByID(ctx, cred.UserID)
	if err != nil || user == nil {
		return nil, apperr.Unauthorized("通行密钥关联账号不存在")
	}
	if user.Status != model.UserStatusActive {
		return nil, apperr.Forbidden("该账号已被管理员停用")
	}

	clientDataBytes, err := crypto.DecodeBase64URL(in.Credential.Response.ClientDataJSON)
	if err != nil {
		return nil, apperr.BadRequest("无效的 clientDataJSON")
	}
	authDataBytes, err := crypto.DecodeBase64URL(in.Credential.Response.AuthenticatorData)
	if err != nil {
		return nil, apperr.BadRequest("无效的 authenticatorData")
	}
	sigBytes, err := crypto.DecodeBase64URL(in.Credential.Response.Signature)
	if err != nil {
		return nil, apperr.BadRequest("无效的签名数据")
	}

	assertion, err := crypto.VerifyLoginAssertion(
		clientDataBytes,
		authDataBytes,
		sigBytes,
		cred.PublicKeyCOSE,
		ceremony.Challenge,
		ceremony.Origin,
		cred.RPID,
	)
	if err != nil {
		return nil, apperr.Unauthorized("通行密钥加密签名校验失败")
	}
	if user.MFAEnabled && !assertion.UserVerified {
		return nil, apperr.Unauthorized("当前账号已启用两步验证，通行密钥登录必须完成生物识别或 PIN 验证 (UV)")
	}

	// Hardware authenticator clone detection per WebAuthn §7.2 Step 21
	if cred.SignCount > 0 && assertion.SignCount > 0 && assertion.SignCount <= cred.SignCount {
		return nil, apperr.Unauthorized("检测到通行密钥签名计数器异常，拒绝登录")
	}

	nextCount := cred.SignCount
	if assertion.SignCount > nextCount {
		nextCount = assertion.SignCount
	}
	_ = s.userRepo.UpdatePasskeyUsage(ctx, cred.ID, nextCount, assertion.BackupState, time.Now().UTC())

	return s.finalizeAuthenticatedLogin(ctx, user, clientIP, userAgent, "auth.login.passkey", "通过通行密钥登录 ("+cred.Name+")")
}

func cleanTransports(raw []string) []string {
	allowed := map[string]bool{
		"internal": true,
		"hybrid":   true,
		"usb":      true,
		"nfc":      true,
		"ble":      true,
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool)
	for _, t := range raw {
		norm := strings.ToLower(strings.TrimSpace(t))
		if allowed[norm] && !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out
}
