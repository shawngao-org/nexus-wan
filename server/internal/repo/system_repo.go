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

type SystemRepo struct {
	store *Store
}

func NewSystemRepo(store *Store) *SystemRepo {
	return &SystemRepo{store: store}
}

// --- Redeem Codes ---

func (r *SystemRepo) CreateRedeemCodesBatch(ctx context.Context, codes []model.RedeemCode) error {
	if len(codes) == 0 {
		return nil
	}
	return r.store.DB(ctx).Create(&codes).Error
}

func (r *SystemRepo) ListRedeemCodes(ctx context.Context, req PageRequest) (*PageResult[model.RedeemCode], error) {
	q := r.store.DB(ctx).Model(&model.RedeemCode{})
	return Paginate[model.RedeemCode](q, req, "created_at DESC")
}

func (r *SystemRepo) LockRedeemCodeByHash(ctx context.Context, codeHash string) (*model.RedeemCode, error) {
	var rc model.RedeemCode
	err := r.store.DB(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).First(&rc, "code_hash = ?", codeHash).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &rc, err
}

func (r *SystemRepo) HasUserRedeemed(ctx context.Context, codeID, userID string) (bool, error) {
	var count int64
	err := r.store.DB(ctx).Model(&model.RedeemRecord{}).
		Where("redeem_code_id = ? AND user_id = ?", codeID, userID).
		Count(&count).Error
	return count > 0, err
}

func (r *SystemRepo) RecordRedemption(ctx context.Context, code *model.RedeemCode, userID string) error {
	now := time.Now().UTC()
	rec := model.RedeemRecord{
		RedeemCodeID: code.ID,
		UserID:       userID,
		RedeemedAt:   now,
	}
	if err := r.store.DB(ctx).Create(&rec).Error; err != nil {
		return err
	}
	return r.store.DB(ctx).Model(&model.RedeemCode{}).Where("id = ?", code.ID).Updates(map[string]any{
		"used_count": gorm.Expr("used_count + 1"),
		"updated_at": now,
	}).Error
}

func (r *SystemRepo) DeleteRedeemCode(ctx context.Context, id string) error {
	return r.store.DB(ctx).Where("id = ?", id).Delete(&model.RedeemCode{}).Error
}

// --- Webhooks ---

func (r *SystemRepo) ListWebhooks(ctx context.Context, onlyEnabled bool) ([]model.WebhookEndpoint, error) {
	q := r.store.DB(ctx)
	if onlyEnabled {
		q = q.Where("enabled = true")
	}
	var hooks []model.WebhookEndpoint
	err := q.Order("created_at DESC").Find(&hooks).Error
	return hooks, err
}

func (r *SystemRepo) FindWebhookByID(ctx context.Context, id string) (*model.WebhookEndpoint, error) {
	var wh model.WebhookEndpoint
	err := r.store.DB(ctx).First(&wh, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &wh, err
}

func (r *SystemRepo) CreateWebhook(ctx context.Context, wh *model.WebhookEndpoint) error {
	return r.store.DB(ctx).Create(wh).Error
}

func (r *SystemRepo) SaveWebhook(ctx context.Context, wh *model.WebhookEndpoint) error {
	return r.store.DB(ctx).Save(wh).Error
}

func (r *SystemRepo) UpdateWebhookDeliveryStatus(ctx context.Context, id string, statusCode int, errMsg string) error {
	now := time.Now().UTC()
	return r.store.DB(ctx).Model(&model.WebhookEndpoint{}).Where("id = ?", id).Updates(map[string]any{
		"last_status_code":  statusCode,
		"last_error":        errMsg,
		"last_triggered_at": now,
		"updated_at":        now,
	}).Error
}

func (r *SystemRepo) DeleteWebhook(ctx context.Context, id string) error {
	return r.store.DB(ctx).Where("id = ?", id).Delete(&model.WebhookEndpoint{}).Error
}

// --- Audit Logs ---

type AuditFilter struct {
	ActorUsername string
	Action        string
	ResourcePath  string
	Since         *time.Time
	Until         *time.Time
}

func (r *SystemRepo) CreateAuditLog(ctx context.Context, entry *model.AuditLog) error {
	return r.store.DB(ctx).Create(entry).Error
}

func (r *SystemRepo) ListAuditLogs(ctx context.Context, filter AuditFilter, req PageRequest) (*PageResult[model.AuditLog], error) {
	q := r.store.DB(ctx).Model(&model.AuditLog{})
	if actor := strings.TrimSpace(filter.ActorUsername); actor != "" {
		q = q.Where("LOWER(actor_username) LIKE ? ESCAPE '\\'", "%"+EscapeLikePattern(strings.ToLower(actor))+"%")
	}
	if act := strings.TrimSpace(filter.Action); act != "" {
		q = q.Where("action = ?", act)
	}
	if rp := strings.TrimSpace(filter.ResourcePath); rp != "" {
		q = q.Where("resource_path LIKE ? ESCAPE '\\'", EscapeLikePattern(rp)+"%")
	}
	if filter.Since != nil {
		q = q.Where("created_at >= ?", *filter.Since)
	}
	if filter.Until != nil {
		q = q.Where("created_at <= ?", *filter.Until)
	}
	return Paginate[model.AuditLog](q, req, "created_at DESC")
}

// --- Dynamic System Settings ---

func (r *SystemRepo) GetSettingsMap(ctx context.Context) (map[string]string, error) {
	var rows []model.SystemSetting
	if err := r.store.DB(ctx).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make(map[string]string, len(rows))
	for _, row := range rows {
		out[row.Key] = row.Value
	}
	return out, nil
}

func (r *SystemRepo) UpsertSettings(ctx context.Context, kvs map[string]string) error {
	if len(kvs) == 0 {
		return nil
	}
	now := time.Now().UTC()
	return r.store.WithinTx(ctx, func(txCtx context.Context) error {
		db := r.store.DB(txCtx)
		for k, v := range kvs {
			row := model.SystemSetting{
				Key:       k,
				Value:     v,
				UpdatedAt: now,
			}
			err := db.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "key"}},
				DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"}),
			}).Create(&row).Error
			if err != nil {
				return err
			}
		}
		return nil
	})
}
