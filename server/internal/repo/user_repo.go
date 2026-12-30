package repo

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/nexuswan/nexuswan/server/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type UserRepo struct {
	store *Store
}

func NewUserRepo(store *Store) *UserRepo {
	return &UserRepo{store: store}
}

func (r *UserRepo) CountUsers(ctx context.Context) (int64, error) {
	var count int64
	err := r.store.DB(ctx).Model(&model.User{}).Count(&count).Error
	return count, err
}

func (r *UserRepo) FindByID(ctx context.Context, id string) (*model.User, error) {
	var u model.User
	err := r.store.DB(ctx).Preload("Quota").Preload("Groups").First(&u, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &u, err
}

func (r *UserRepo) LockByID(ctx context.Context, id string) (*model.User, error) {
	var u model.User
	err := r.store.DB(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).First(&u, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &u, err
}

func (r *UserRepo) FindByUsername(ctx context.Context, username string) (*model.User, error) {
	var u model.User
	err := r.store.DB(ctx).
		Preload("Quota").
		Preload("Groups").
		Where("LOWER(username) = LOWER(?)", strings.TrimSpace(username)).
		First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &u, err
}

func (r *UserRepo) ListUsers(ctx context.Context, keyword string, req PageRequest) (*PageResult[model.User], error) {
	q := r.store.DB(ctx).Model(&model.User{}).Preload("Quota").Preload("Groups")
	if kw := strings.TrimSpace(keyword); kw != "" {
		q = q.Where("LOWER(username) LIKE ?", "%"+strings.ToLower(kw)+"%")
	}
	return Paginate[model.User](q, req, "created_at DESC")
}

func (r *UserRepo) CreateUser(ctx context.Context, u *model.User, quota *model.UserQuota) error {
	return r.store.WithinTx(ctx, func(txCtx context.Context) error {
		if err := r.store.DB(txCtx).Create(u).Error; err != nil {
			return err
		}
		quota.UserID = u.ID
		return r.store.DB(txCtx).Create(quota).Error
	})
}

func (r *UserRepo) UpdateUser(ctx context.Context, u *model.User) error {
	return r.store.DB(ctx).Save(u).Error
}

func (r *UserRepo) UpdateLastLogin(ctx context.Context, userID string, ts time.Time) error {
	return r.store.DB(ctx).Model(&model.User{}).Where("id = ?", userID).Update("last_login_at", ts).Error
}

func (r *UserRepo) GetQuotaForUpdate(ctx context.Context, userID string) (*model.UserQuota, error) {
	var q model.UserQuota
	err := r.store.DB(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).First(&q, "user_id = ?", userID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &q, err
}

func (r *UserRepo) GetQuota(ctx context.Context, userID string) (*model.UserQuota, error) {
	var q model.UserQuota
	err := r.store.DB(ctx).First(&q, "user_id = ?", userID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &q, err
}

func (r *UserRepo) SaveQuota(ctx context.Context, q *model.UserQuota) error {
	return r.store.DB(ctx).Save(q).Error
}

func (r *UserRepo) AddUserTrafficUsed(ctx context.Context, userID string, deltaBytes int64) (*model.UserQuota, error) {
	if deltaBytes <= 0 {
		return r.GetQuota(ctx, userID)
	}
	err := r.store.DB(ctx).
		Model(&model.UserQuota{}).
		Where("user_id = ?", userID).
		Updates(map[string]any{
			"traffic_used_bytes": gorm.Expr("traffic_used_bytes + ?", deltaBytes),
			"updated_at":         time.Now().UTC(),
		}).Error
	if err != nil {
		return nil, err
	}
	return r.GetQuota(ctx, userID)
}

func (r *UserRepo) ListQuotasExceedingOrExpired(ctx context.Context, now time.Time) ([]model.UserQuota, error) {
	var quotas []model.UserQuota
	err := r.store.DB(ctx).
		Where("(expires_at IS NOT NULL AND expires_at <= ?) OR (traffic_limit_bytes > 0 AND traffic_used_bytes >= traffic_limit_bytes) OR (quota_reset_at IS NOT NULL AND quota_reset_at <= ?)", now, now).
		Find(&quotas).Error
	return quotas, err
}

// --- Refresh Sessions ---

func (r *UserRepo) CreateRefreshSession(ctx context.Context, sess *model.RefreshSession) error {
	return r.store.DB(ctx).Create(sess).Error
}

func (r *UserRepo) FindRefreshSessionByHash(ctx context.Context, tokenHash string) (*model.RefreshSession, error) {
	var sess model.RefreshSession
	err := r.store.DB(ctx).First(&sess, "token_hash = ?", tokenHash).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &sess, err
}

func (r *UserRepo) RevokeRefreshSession(ctx context.Context, sessionID string) error {
	now := time.Now().UTC()
	return r.store.DB(ctx).Model(&model.RefreshSession{}).Where("id = ?", sessionID).Update("revoked_at", now).Error
}

func (r *UserRepo) RevokeAllUserSessions(ctx context.Context, userID string) error {
	now := time.Now().UTC()
	return r.store.DB(ctx).Model(&model.RefreshSession{}).Where("user_id = ? AND revoked_at IS NULL", userID).Update("revoked_at", now).Error
}

func (r *UserRepo) DeleteExpiredSessions(ctx context.Context, now time.Time) error {
	return r.store.DB(ctx).Where("expires_at < ? OR revoked_at IS NOT NULL", now.Add(-24*time.Hour)).Delete(&model.RefreshSession{}).Error
}

// --- API Tokens ---

func (r *UserRepo) ListAPITokensByUser(ctx context.Context, userID string) ([]model.APIToken, error) {
	var list []model.APIToken
	err := r.store.DB(ctx).Where("user_id = ?", userID).Order("created_at DESC").Find(&list).Error
	return list, err
}

func (r *UserRepo) CreateAPIToken(ctx context.Context, tok *model.APIToken) error {
	return r.store.DB(ctx).Create(tok).Error
}

func (r *UserRepo) FindAPITokenByHash(ctx context.Context, tokenHash string) (*model.APIToken, error) {
	var tok model.APIToken
	err := r.store.DB(ctx).First(&tok, "token_hash = ?", tokenHash).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &tok, err
}

func (r *UserRepo) TouchAPITokenUsage(ctx context.Context, tokenID string) error {
	now := time.Now().UTC()
	return r.store.DB(ctx).Model(&model.APIToken{}).Where("id = ?", tokenID).Update("last_used_at", now).Error
}

func (r *UserRepo) DeleteAPIToken(ctx context.Context, userID, tokenID string) (bool, error) {
	res := r.store.DB(ctx).Where("id = ? AND user_id = ?", tokenID, userID).Delete(&model.APIToken{})
	return res.RowsAffected > 0, res.Error
}

// --- WebAuthn Passkeys ---

func (r *UserRepo) CountPasskeysByUser(ctx context.Context, userID string) (int64, error) {
	var count int64
	err := r.store.DB(ctx).Model(&model.PasskeyCredential{}).Where("user_id = ?", userID).Count(&count).Error
	return count, err
}

func (r *UserRepo) ListPasskeysByUser(ctx context.Context, userID string) ([]model.PasskeyCredential, error) {
	var list []model.PasskeyCredential
	err := r.store.DB(ctx).Where("user_id = ?", userID).Order("created_at DESC").Find(&list).Error
	return list, err
}

func (r *UserRepo) FindPasskeyByCredentialID(ctx context.Context, credentialID string) (*model.PasskeyCredential, error) {
	var cred model.PasskeyCredential
	err := r.store.DB(ctx).First(&cred, "credential_id = ?", credentialID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &cred, err
}

func (r *UserRepo) CreatePasskey(ctx context.Context, cred *model.PasskeyCredential) error {
	return r.store.DB(ctx).Create(cred).Error
}

func (r *UserRepo) UpdatePasskeyUsage(ctx context.Context, id string, signCount uint32, backupState bool, usedAt time.Time) error {
	return r.store.DB(ctx).Model(&model.PasskeyCredential{}).Where("id = ?", id).Updates(map[string]any{
		"sign_count":   signCount,
		"backup_state": backupState,
		"last_used_at": usedAt,
		"updated_at":   usedAt,
	}).Error
}

func (r *UserRepo) RenamePasskey(ctx context.Context, userID, passkeyID, name string) (bool, error) {
	res := r.store.DB(ctx).
		Model(&model.PasskeyCredential{}).
		Where("id = ? AND user_id = ?", passkeyID, userID).
		Updates(map[string]any{
			"name":       name,
			"updated_at": time.Now().UTC(),
		})
	return res.RowsAffected > 0, res.Error
}

func (r *UserRepo) DeletePasskey(ctx context.Context, userID, passkeyID string) (bool, error) {
	res := r.store.DB(ctx).Where("id = ? AND user_id = ?", passkeyID, userID).Delete(&model.PasskeyCredential{})
	return res.RowsAffected > 0, res.Error
}
