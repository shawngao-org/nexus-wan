package service

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/config"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"github.com/nexuswan/nexuswan/server/internal/repo"
)

type accessJWTClaims struct {
	Username string `json:"username"`
	jwt.RegisteredClaims
}

type AuthTokensResult struct {
	AccessToken  string      `json:"access_token"`
	RefreshToken string      `json:"refresh_token,omitempty"`
	ExpiresInSec int         `json:"expires_in_sec"`
	User         UserSummary `json:"user"`
}

type UserSummary struct {
	ID           string             `json:"id"`
	Username     string             `json:"username"`
	IsSuperadmin bool               `json:"is_superadmin"`
	Status       string             `json:"status"`
	MFAEnabled   bool               `json:"mfa_enabled"`
	PasskeyCount int64              `json:"passkey_count"`
	DeviceCount  int64              `json:"device_count"`
	Quota        *model.UserQuota   `json:"quota,omitempty"`
	Groups       []model.UserGroup  `json:"groups"`
	LastLoginAt  *time.Time         `json:"last_login_at,omitempty"`
	CreatedAt    time.Time          `json:"created_at"`
}

type AuthService struct {
	cfg           *config.Config
	store         *repo.Store
	userRepo      *repo.UserRepo
	rbacRepo      *repo.RBACRepo
	nodeRepo      *repo.NodeRepo
	networkRepo   *repo.NetworkRepo
	peerRepo      *repo.PeerRepo
	rbacEngine    *rbac.Engine
	vault         *crypto.Vault
	audit         *AuditRecorder
	log           *slog.Logger
	mfaChallenges *mfaTicketStore
	webauthnCerem *webauthnCeremonyStore
}

func NewAuthService(
	cfg *config.Config,
	store *repo.Store,
	userRepo *repo.UserRepo,
	rbacRepo *repo.RBACRepo,
	nodeRepo *repo.NodeRepo,
	networkRepo *repo.NetworkRepo,
	peerRepo *repo.PeerRepo,
	rbacEngine *rbac.Engine,
	vault *crypto.Vault,
	audit *AuditRecorder,
	log *slog.Logger,
) *AuthService {
	return &AuthService{
		cfg:           cfg,
		store:         store,
		userRepo:      userRepo,
		rbacRepo:      rbacRepo,
		nodeRepo:      nodeRepo,
		networkRepo:   networkRepo,
		peerRepo:      peerRepo,
		rbacEngine:    rbacEngine,
		vault:         vault,
		audit:         audit,
		log:           log.With(slog.String("module", "auth")),
		mfaChallenges: newMFATicketStore(),
		webauthnCerem: newWebAuthnCeremonyStore(),
	}
}

// Bootstrap seeds built-in Proxmox VE roles, creates initial superadmin if DB is empty, and warms up the RBAC engine.
func (s *AuthService) Bootstrap(ctx context.Context) error {
	if s.cfg.IsProduction() {
		if strings.HasPrefix(strings.ToLower(s.cfg.MasterKey), "change_me") {
			s.log.Warn("SECURITY NOTICE: APP_MASTER_KEY is using the default placeholder value; customize APP_MASTER_KEY in .env before storing sensitive keys in new production deployments")
		}
		if strings.HasPrefix(strings.ToLower(s.cfg.JWTSecret), "change_me") {
			s.log.Warn("SECURITY NOTICE: JWT_SECRET is using the default placeholder value; customize JWT_SECRET in .env for production deployments")
		}
	}

	if err := s.rbacRepo.UpsertBuiltinRoles(ctx, rbac.BuiltinRoleDefinitions()); err != nil {
		return fmt.Errorf("seed builtin roles: %w", err)
	}

	userCount, err := s.userRepo.CountUsers(ctx)
	if err != nil {
		return fmt.Errorf("count users: %w", err)
	}

	if userCount == 0 {
		rawBootPass := strings.TrimSpace(s.cfg.BootstrapAdminPass)
		generatedRandom := false
		if rawBootPass == "" {
			rndTok, genErr := crypto.GeneratePlainRandomToken("NxwAdmin!", 16)
			if genErr != nil {
				return fmt.Errorf("generate bootstrap admin password: %w", genErr)
			}
			rawBootPass = rndTok
			generatedRandom = true
		}
		passHash, err := crypto.HashPassword(rawBootPass)
		if err != nil {
			return fmt.Errorf("hash bootstrap admin password: %w", err)
		}
		admin := &model.User{
			Username:     strings.TrimSpace(s.cfg.BootstrapAdminUser),
			PasswordHash: passHash,
			IsSuperadmin: true,
			Status:       model.UserStatusActive,
		}
		quota := &model.UserQuota{
			MaxDevices:        100,
			TrafficLimitBytes: 0,
			DefaultUpKbps:     0,
			DefaultDownKbps:   0,
		}
		err = s.store.WithinTx(ctx, func(txCtx context.Context) error {
			if err := s.userRepo.CreateUser(txCtx, admin, quota); err != nil {
				return err
			}
			return s.rbacRepo.UpsertACLGrant(txCtx, &model.ACLGrant{
				Path:        "/",
				SubjectType: rbac.SubjectUser,
				SubjectID:   admin.ID,
				RoleID:      rbac.RoleAdministrator,
				Propagate:   true,
			})
		})
		if err != nil {
			return fmt.Errorf("create bootstrap superadmin: %w", err)
		}
		if generatedRandom {
			s.log.Warn("BOOTSTRAP_ADMIN_PASS was empty; generated one-time initial superadmin password",
				slog.String("username", admin.Username),
				slog.String("initial_password", rawBootPass),
			)
		} else {
			if s.cfg.IsProduction() && rawBootPass == "NexusWAN@2026!" {
				s.log.Warn("bootstrapped initial superadmin with default password; please change it immediately after signing in",
					slog.String("username", admin.Username),
				)
			} else {
				s.log.Info("bootstrapped initial superadmin account", slog.String("username", admin.Username))
			}
		}
	}

	return s.ReloadRBACEngine(ctx)
}

func (s *AuthService) ReloadRBACEngine(ctx context.Context) error {
	roles, userGroups, grants, err := s.rbacRepo.LoadEngineSnapshot(ctx)
	if err != nil {
		return err
	}
	s.rbacEngine.Reload(roles, userGroups, grants)
	return nil
}

func (s *AuthService) RefreshSession(ctx context.Context, rawRefreshToken, clientIP, userAgent string) (*AuthTokensResult, error) {
	trimmed := strings.TrimSpace(rawRefreshToken)
	if trimmed == "" {
		return nil, apperr.Unauthorized("缺少刷新凭证，请重新登录")
	}
	hash := s.vault.HashToken(trimmed)
	now := time.Now().UTC()

	var result *AuthTokensResult
	err := s.store.WithinTx(ctx, func(txCtx context.Context) error {
		sess, cErr := s.userRepo.ConsumeRefreshSessionAtomically(txCtx, hash, now)
		if cErr != nil {
			return apperr.Internal("校验会话失败", cErr)
		}
		if sess == nil {
			return apperr.Unauthorized("刷新凭证已失效或已过期，请重新登录")
		}
		user, uErr := s.userRepo.FindByID(txCtx, sess.UserID)
		if uErr != nil || user == nil || user.Status != model.UserStatusActive {
			return apperr.Unauthorized("账号不存在或已被停用")
		}
		tokens, issErr := s.issueSessionTokens(txCtx, user, clientIP, userAgent)
		if issErr != nil {
			return issErr
		}
		result = tokens
		return nil
	})
	if err != nil {
		return nil, apperr.From(err)
	}
	return result, nil
}

func (s *AuthService) Logout(ctx context.Context, rawRefreshToken string) error {
	trimmed := strings.TrimSpace(rawRefreshToken)
	if trimmed == "" {
		return nil
	}
	hash := s.vault.HashToken(trimmed)
	sess, err := s.userRepo.FindRefreshSessionByHash(ctx, hash)
	if err != nil || sess == nil {
		return nil
	}
	return s.userRepo.RevokeRefreshSession(ctx, sess.ID)
}

func (s *AuthService) VerifyAccessJWT(ctx context.Context, rawToken string) (*Actor, error) {
	parsed, err := jwt.ParseWithClaims(rawToken, &accessJWTClaims{}, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method %v", token.Header["alg"])
		}
		return []byte(s.cfg.JWTSecret), nil
	})
	if err != nil || !parsed.Valid {
		return nil, apperr.Unauthorized("")
	}
	claims, ok := parsed.Claims.(*accessJWTClaims)
	if !ok || claims.Subject == "" {
		return nil, apperr.Unauthorized("")
	}

	user, err := s.userRepo.FindByID(ctx, claims.Subject)
	if err != nil || user == nil || user.Status != model.UserStatusActive {
		return nil, apperr.Unauthorized("账号不存在或已被禁用")
	}

	return &Actor{
		UserID:   user.ID,
		Username: user.Username,
		Subject: rbac.Subject{
			UserID:       user.ID,
			IsSuperadmin: user.IsSuperadmin,
		},
	}, nil
}

// VerifyAPIToken parses "username!token_name=secret" in Proxmox VE style and resolves privilege separation.
func (s *AuthService) VerifyAPIToken(ctx context.Context, rawCredential string) (*Actor, error) {
	eqIdx := strings.IndexByte(rawCredential, '=')
	if eqIdx <= 0 {
		return nil, apperr.Unauthorized("API Token 格式不合法")
	}
	idPart := rawCredential[:eqIdx]
	secretPart := strings.TrimSpace(rawCredential[eqIdx+1:])
	bangIdx := strings.IndexByte(idPart, '!')
	if bangIdx <= 0 || secretPart == "" {
		return nil, apperr.Unauthorized("API Token 格式不合法")
	}
	username := strings.TrimSpace(idPart[:bangIdx])
	tokenName := strings.TrimSpace(idPart[bangIdx+1:])

	hash := s.vault.HashToken(secretPart)
	tok, err := s.userRepo.FindAPITokenByHash(ctx, hash)
	if err != nil || tok == nil || !strings.EqualFold(tok.Name, tokenName) {
		return nil, apperr.Unauthorized("API Token 无效或已被吊销")
	}
	if tok.ExpiresAt != nil && !tok.ExpiresAt.After(time.Now().UTC()) {
		return nil, apperr.Unauthorized("API Token 已过期")
	}

	user, err := s.userRepo.FindByID(ctx, tok.UserID)
	if err != nil || user == nil || !strings.EqualFold(user.Username, username) || user.Status != model.UserStatusActive {
		return nil, apperr.Unauthorized("API Token 所属用户已被禁用")
	}

	_ = s.userRepo.TouchAPITokenUsage(ctx, tok.ID)
	return &Actor{
		UserID:   user.ID,
		Username: user.Username + "!" + tok.Name,
		Subject: rbac.Subject{
			UserID:         user.ID,
			IsSuperadmin:   user.IsSuperadmin,
			APITokenID:     tok.ID,
			IsPrivSepToken: tok.PrivSep,
		},
	}, nil
}

func (s *AuthService) GetOwnProfile(ctx context.Context, userID string) (*UserSummary, error) {
	user, err := s.userRepo.FindByID(ctx, userID)
	if err != nil || user == nil {
		return nil, apperr.NotFound("用户")
	}
	return s.buildUserSummary(ctx, user)
}

func (s *AuthService) CompileEffectivePermissions(ctx context.Context, subject rbac.Subject) (map[string][]rbac.Privilege, error) {
	var dynamicPaths []string
	if nodes, err := s.nodeRepo.ListNodes(ctx); err == nil {
		for _, n := range nodes {
			dynamicPaths = append(dynamicPaths, "/nodes/"+n.ID)
		}
	}
	if nets, err := s.networkRepo.ListAll(ctx); err == nil {
		for _, net := range nets {
			dynamicPaths = append(dynamicPaths, "/networks/"+net.ID)
		}
	}
	return s.rbacEngine.CompileTree(subject, dynamicPaths...), nil
}

func (s *AuthService) ChangeOwnPassword(ctx context.Context, actor Actor, currentPassword, newPassword string, revokeOtherSessions bool) error {
	if actor.Subject.APITokenID != "" {
		return apperr.Forbidden("不允许使用 API 令牌修改账号登录密码")
	}
	if len(newPassword) < 8 {
		return apperr.BadRequest("新密码长度至少需要 8 位字符")
	}
	user, err := s.userRepo.FindByID(ctx, actor.UserID)
	if err != nil || user == nil {
		return apperr.NotFound("用户")
	}
	ok, err := crypto.VerifyPassword(currentPassword, user.PasswordHash)
	if err != nil || !ok {
		return apperr.BadRequest("当前原密码校验不通过")
	}
	newHash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return apperr.Internal("密码哈希失败", err)
	}
	user.PasswordHash = newHash
	if err := s.userRepo.UpdateUser(ctx, user); err != nil {
		return apperr.Internal("更新密码失败", err)
	}
	if revokeOtherSessions {
		_ = s.userRepo.RevokeAllUserSessions(ctx, user.ID)
	}
	s.audit.Record(ctx, actor, "user.password_changed", "/access", user.ID, "修改本人登录密码", nil)
	return nil
}

// --- Personal API Tokens ---

type CreateAPITokenInput struct {
	Name          string `json:"name" binding:"required"`
	PrivSep       *bool  `json:"priv_sep"`
	ExpiresInDays int    `json:"expires_in_days"`
}

type CreatedAPITokenResult struct {
	Token      model.APIToken `json:"token"`
	FullSecret string         `json:"full_secret"` // "username!name=nxwt_..." returned once!
}

func (s *AuthService) ListOwnAPITokens(ctx context.Context, actor Actor) ([]model.APIToken, error) {
	if actor.Subject.APITokenID != "" {
		return nil, apperr.Forbidden("不允许使用 API Token 枚举账号下的其他令牌")
	}
	return s.userRepo.ListAPITokensByUser(ctx, actor.UserID)
}

func (s *AuthService) CreateOwnAPIToken(ctx context.Context, actor Actor, in CreateAPITokenInput) (*CreatedAPITokenResult, error) {
	if actor.Subject.APITokenID != "" {
		return nil, apperr.Forbidden("不允许使用 API Token 套娃签发新的 API Token")
	}
	name := strings.TrimSpace(in.Name)
	if len(name) < 2 || len(name) > 48 || strings.ContainsAny(name, " !=\t\n") {
		return nil, apperr.BadRequest("Token 名称长度需在 2-48 之间且不能包含空格或 ! =")
	}
	user, err := s.userRepo.FindByID(ctx, actor.UserID)
	if err != nil || user == nil {
		return nil, apperr.NotFound("用户")
	}

	plainSecret, err := crypto.GeneratePlainRandomToken("nxwt_", 24)
	if err != nil {
		return nil, apperr.Internal("生成 API Token 失败", err)
	}
	secretHash := s.vault.HashToken(plainSecret)
	privSep := true
	if in.PrivSep != nil {
		privSep = *in.PrivSep
	}
	var expiresAt *time.Time
	if in.ExpiresInDays > 0 {
		exp := time.Now().UTC().AddDate(0, 0, in.ExpiresInDays)
		expiresAt = &exp
	}

	tok := &model.APIToken{
		UserID:      user.ID,
		Name:        name,
		TokenPrefix: plainSecret[:12],
		TokenHash:   secretHash,
		PrivSep:     privSep,
		ExpiresAt:   expiresAt,
	}
	if err := s.userRepo.CreateAPIToken(ctx, tok); err != nil {
		return nil, apperr.Conflict("同名 API Token 已存在")
	}

	s.audit.Record(ctx, actor, "apitoken.create", "/access", tok.ID, fmt.Sprintf("创建 API Token %s!%s", user.Username, tok.Name), nil)
	return &CreatedAPITokenResult{
		Token:      *tok,
		FullSecret: fmt.Sprintf("%s!%s=%s", user.Username, tok.Name, plainSecret),
	}, nil
}

func (s *AuthService) DeleteOwnAPIToken(ctx context.Context, actor Actor, tokenID string) error {
	if actor.Subject.APITokenID != "" {
		return apperr.Forbidden("不允许使用 API Token 吊销令牌")
	}
	err := s.store.WithinTx(ctx, func(txCtx context.Context) error {
		deleted, dErr := s.userRepo.DeleteAPIToken(txCtx, actor.UserID, tokenID)
		if dErr != nil {
			return apperr.Internal("吊销 API Token 失败", dErr)
		}
		if !deleted {
			return apperr.NotFound("API Token")
		}
		return s.rbacRepo.DeleteACLGrantsBySubject(txCtx, rbac.SubjectToken, tokenID)
	})
	if err != nil {
		return apperr.From(err)
	}
	_ = s.ReloadRBACEngine(ctx)
	s.audit.Record(ctx, actor, "apitoken.delete", "/access", tokenID, "吊销个人 API Token", nil)
	return nil
}

func (s *AuthService) issueSessionTokens(ctx context.Context, user *model.User, clientIP, userAgent string) (*AuthTokensResult, error) {
	now := time.Now().UTC()
	accessExp := now.Add(s.cfg.AccessTokenTTL)

	claims := accessJWTClaims{
		Username: user.Username,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "nexuswan",
			Subject:   user.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(accessExp),
		},
	}
	jwtTok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signedAccess, err := jwtTok.SignedString([]byte(s.cfg.JWTSecret))
	if err != nil {
		return nil, apperr.Internal("签发访问令牌失败", err)
	}

	plainRefresh, err := crypto.GeneratePlainRandomToken("nxwr_", 32)
	if err != nil {
		return nil, apperr.Internal("生成刷新令牌失败", err)
	}
	refreshHash := s.vault.HashToken(plainRefresh)

	sess := &model.RefreshSession{
		UserID:    user.ID,
		TokenHash: refreshHash,
		UserAgent: truncateStr(userAgent, 250),
		ClientIP:  truncateStr(clientIP, 60),
		ExpiresAt: now.Add(s.cfg.RefreshTokenTTL),
	}
	if err := s.userRepo.CreateRefreshSession(ctx, sess); err != nil {
		return nil, apperr.Internal("创建会话记录失败", err)
	}

	summary, err := s.buildUserSummary(ctx, user)
	if err != nil {
		return nil, err
	}

	return &AuthTokensResult{
		AccessToken:  signedAccess,
		RefreshToken: plainRefresh,
		ExpiresInSec: int(s.cfg.AccessTokenTTL.Seconds()),
		User:         *summary,
	}, nil
}

func (s *AuthService) buildUserSummary(ctx context.Context, user *model.User) (*UserSummary, error) {
	devCount, _ := s.peerRepo.CountByUserID(ctx, user.ID)
	passkeyCount, _ := s.userRepo.CountPasskeysByUser(ctx, user.ID)
	groups := user.Groups
	if groups == nil {
		groups = []model.UserGroup{}
	}
	return &UserSummary{
		ID:           user.ID,
		Username:     user.Username,
		IsSuperadmin: user.IsSuperadmin,
		Status:       user.Status,
		MFAEnabled:   user.MFAEnabled,
		PasskeyCount: passkeyCount,
		DeviceCount:  devCount,
		Quota:        user.Quota,
		Groups:       groups,
		LastLoginAt:  user.LastLoginAt,
		CreatedAt:    user.CreatedAt,
	}, nil
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
