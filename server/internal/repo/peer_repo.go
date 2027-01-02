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

type PeerRepo struct {
	store *Store
}

func NewPeerRepo(store *Store) *PeerRepo {
	return &PeerRepo{store: store}
}

func (r *PeerRepo) FindByID(ctx context.Context, id string) (*model.Peer, error) {
	var p model.Peer
	err := r.store.DB(ctx).First(&p, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &p, err
}

func (r *PeerRepo) FindByDeviceTokenHash(ctx context.Context, tokenHash string) (*model.Peer, error) {
	var p model.Peer
	err := r.store.DB(ctx).First(&p, "device_token_hash = ?", tokenHash).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &p, err
}

func (r *PeerRepo) FindByPublicKey(ctx context.Context, pubKey string) (*model.Peer, error) {
	var p model.Peer
	err := r.store.DB(ctx).Order("updated_at DESC").First(&p, "public_key = ?", pubKey).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &p, err
}

func (r *PeerRepo) FindByNetworkAndPublicKey(ctx context.Context, networkID, pubKey string) (*model.Peer, error) {
	var p model.Peer
	err := r.store.DB(ctx).First(&p, "network_id = ? AND public_key = ?", networkID, pubKey).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &p, err
}

func (r *PeerRepo) ListByNetworkPaginated(ctx context.Context, networkID string, ownerUserID string, keyword string, req PageRequest) (*PageResult[model.Peer], error) {
	q := r.store.DB(ctx).Model(&model.Peer{}).Where("network_id = ?", networkID)
	if ownerUserID != "" {
		q = q.Where("user_id = ?", ownerUserID)
	}
	if kw := strings.TrimSpace(keyword); kw != "" {
		pattern := "%" + EscapeLikePattern(strings.ToLower(kw)) + "%"
		q = q.Where("LOWER(name) LIKE ? ESCAPE '\\' OR LOWER(assigned_ipv4) LIKE ? ESCAPE '\\'", pattern, pattern)
	}
	return Paginate[model.Peer](q, req, "created_at DESC")
}

func (r *PeerRepo) ListAllByNetwork(ctx context.Context, networkID string) ([]model.Peer, error) {
	var peers []model.Peer
	err := r.store.DB(ctx).Where("network_id = ?", networkID).Order("created_at ASC").Find(&peers).Error
	return peers, err
}

func (r *PeerRepo) ListActiveByNetwork(ctx context.Context, networkID string) ([]model.Peer, error) {
	var peers []model.Peer
	err := r.store.DB(ctx).
		Where("network_id = ? AND status = ?", networkID, model.PeerStatusActive).
		Order("created_at ASC").
		Find(&peers).Error
	return peers, err
}

func (r *PeerRepo) ListByUserID(ctx context.Context, userID string) ([]model.Peer, error) {
	var peers []model.Peer
	err := r.store.DB(ctx).Where("user_id = ?", userID).Find(&peers).Error
	return peers, err
}

func (r *PeerRepo) CountByUserID(ctx context.Context, userID string) (int64, error) {
	var count int64
	err := r.store.DB(ctx).Model(&model.Peer{}).Where("user_id = ?", userID).Count(&count).Error
	return count, err
}

func (r *PeerRepo) CountByUserIDs(ctx context.Context, userIDs []string) (map[string]int64, error) {
	out := make(map[string]int64, len(userIDs))
	if len(userIDs) == 0 {
		return out, nil
	}
	type row struct {
		UserID string
		Cnt    int64
	}
	var rows []row
	err := r.store.DB(ctx).
		Model(&model.Peer{}).
		Select("user_id, COUNT(*) AS cnt").
		Where("user_id IN ?", userIDs).
		Group("user_id").
		Scan(&rows).Error
	for _, item := range rows {
		out[item.UserID] = item.Cnt
	}
	return out, err
}

func (r *PeerRepo) ListAllLightForStats(ctx context.Context, networkIDs []string) ([]model.Peer, error) {
	q := r.store.DB(ctx).Select("id", "network_id", "status", "last_handshake_at", "disconnected_at")
	if len(networkIDs) > 0 {
		q = q.Where("network_id IN ?", networkIDs)
	}
	var peers []model.Peer
	err := q.Find(&peers).Error
	return peers, err
}

func (r *PeerRepo) ListUsedAllocations(ctx context.Context, networkID string) (usedIPs []string, usedMinors []int, err error) {
	var peers []model.Peer
	if err := r.store.DB(ctx).
		Select("assigned_ipv4", "tc_class_minor").
		Where("network_id = ?", networkID).
		Find(&peers).Error; err != nil {
		return nil, nil, err
	}
	usedIPs = make([]string, len(peers))
	usedMinors = make([]int, len(peers))
	for i, p := range peers {
		usedIPs[i] = p.AssignedIPv4
		usedMinors[i] = p.TCClassMinor
	}
	return usedIPs, usedMinors, nil
}

func (r *PeerRepo) Create(ctx context.Context, peer *model.Peer) error {
	return r.store.DB(ctx).Create(peer).Error
}

func (r *PeerRepo) Save(ctx context.Context, peer *model.Peer) error {
	return r.store.DB(ctx).Save(peer).Error
}

func (r *PeerRepo) Delete(ctx context.Context, peerID string) error {
	return r.store.WithinTx(ctx, func(txCtx context.Context) error {
		db := r.store.DB(txCtx)
		if err := db.Model(&model.Route{}).Where("via_peer_id = ?", peerID).Update("enabled", false).Error; err != nil {
			return err
		}
		if err := db.Where("peer_id = ?", peerID).Delete(&model.TrafficHourly{}).Error; err != nil {
			return err
		}
		return db.Where("id = ?", peerID).Delete(&model.Peer{}).Error
	})
}

func (r *PeerRepo) BumpNetworkConfigVersion(ctx context.Context, networkID string) error {
	return r.store.DB(ctx).
		Model(&model.Peer{}).
		Where("network_id = ?", networkID).
		Updates(map[string]any{
			"config_version": gorm.Expr("config_version + 1"),
			"updated_at":     time.Now().UTC(),
		}).Error
}

func (r *PeerRepo) TransitionUserPeersStatus(ctx context.Context, userID string, fromStatus, toStatus string) ([]model.Peer, error) {
	var affected []model.Peer
	if err := r.store.DB(ctx).Where("user_id = ? AND status = ?", userID, fromStatus).Find(&affected).Error; err != nil {
		return nil, err
	}
	if len(affected) == 0 {
		return nil, nil
	}
	err := r.store.DB(ctx).
		Model(&model.Peer{}).
		Where("user_id = ? AND status = ?", userID, fromStatus).
		Updates(map[string]any{
			"status":         toStatus,
			"config_version": gorm.Expr("config_version + 1"),
			"updated_at":     time.Now().UTC(),
		}).Error
	return affected, err
}

// DisableAllUserPeers transitions every non-disabled peer owned by userID (including active, suspended_quota,
// and suspended_expired) into PeerStatusDisabled so monthly quota resets never resurrect disabled users' peers.
func (r *PeerRepo) DisableAllUserPeers(ctx context.Context, userID string) ([]model.Peer, error) {
	var affected []model.Peer
	if err := r.store.DB(ctx).Where("user_id = ? AND status <> ?", userID, model.PeerStatusDisabled).Find(&affected).Error; err != nil {
		return nil, err
	}
	if len(affected) == 0 {
		return nil, nil
	}
	err := r.store.DB(ctx).
		Model(&model.Peer{}).
		Where("user_id = ? AND status <> ?", userID, model.PeerStatusDisabled).
		Updates(map[string]any{
			"status":         model.PeerStatusDisabled,
			"config_version": gorm.Expr("config_version + 1"),
			"updated_at":     time.Now().UTC(),
		}).Error
	return affected, err
}

// AccumulatePeerTraffic atomically increments cumulative peer rx/tx counters, handshake metadata, and hourly rollup bucket.
func (r *PeerRepo) AccumulatePeerTraffic(
	ctx context.Context,
	peer *model.Peer,
	rxDelta, txDelta int64,
	lastEndpoint string,
	lastHandshake *time.Time,
	sampledAt time.Time,
) error {
	return r.store.WithinTx(ctx, func(txCtx context.Context) error {
		db := r.store.DB(txCtx)
		updates := map[string]any{
			"total_rx_bytes": gorm.Expr("total_rx_bytes + ?", rxDelta),
			"total_tx_bytes": gorm.Expr("total_tx_bytes + ?", txDelta),
			"updated_at":     time.Now().UTC(),
		}
		if lastEndpoint != "" {
			updates["last_endpoint"] = lastEndpoint
		}
		if lastHandshake != nil && !lastHandshake.IsZero() {
			if peer.DisconnectedAt != nil {
				// Only clear explicit disconnect state when a genuinely newer WireGuard handshake arrives
				if lastHandshake.After(peer.DisconnectedAt.Add(time.Second)) {
					updates["last_handshake_at"] = *lastHandshake
					updates["disconnected_at"] = nil
				}
			} else {
				updates["last_handshake_at"] = *lastHandshake
			}
		}
		if err := db.Model(&model.Peer{}).Where("id = ?", peer.ID).Updates(updates).Error; err != nil {
			return err
		}

		if rxDelta > 0 || txDelta > 0 {
			bucket := sampledAt.UTC().Truncate(time.Hour)
			row := model.TrafficHourly{
				PeerID:     peer.ID,
				BucketHour: bucket,
				NetworkID:  peer.NetworkID,
				UserID:     peer.UserID,
				RxBytes:    rxDelta,
				TxBytes:    txDelta,
			}
			err := db.Clauses(clause.OnConflict{
				Columns: []clause.Column{{Name: "peer_id"}, {Name: "bucket_hour"}},
				DoUpdates: clause.Assignments(map[string]any{
					"rx_bytes": gorm.Expr("traffic_hourly.rx_bytes + EXCLUDED.rx_bytes"),
					"tx_bytes": gorm.Expr("traffic_hourly.tx_bytes + EXCLUDED.tx_bytes"),
				}),
			}).Create(&row).Error
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *PeerRepo) MarkPeerDisconnected(ctx context.Context, peerID string, disconnectedAt time.Time) error {
	return r.store.DB(ctx).Model(&model.Peer{}).Where("id = ?", peerID).Updates(map[string]any{
		"disconnected_at": disconnectedAt.UTC(),
		"updated_at":      time.Now().UTC(),
	}).Error
}

func (r *PeerRepo) ClearPeerDisconnected(ctx context.Context, peerID string) error {
	return r.store.DB(ctx).Model(&model.Peer{}).Where("id = ?", peerID).Updates(map[string]any{
		"disconnected_at": nil,
		"updated_at":      time.Now().UTC(),
	}).Error
}

func (r *PeerRepo) ListHourlyTraffic(ctx context.Context, peerID string, since time.Time) ([]model.TrafficHourly, error) {
	var rows []model.TrafficHourly
	err := r.store.DB(ctx).
		Where("peer_id = ? AND bucket_hour >= ?", peerID, since.UTC().Truncate(time.Hour)).
		Order("bucket_hour ASC").
		Find(&rows).Error
	return rows, err
}

// --- Enroll Tokens ---

func (r *PeerRepo) CreateEnrollToken(ctx context.Context, tok *model.EnrollToken) error {
	return r.store.DB(ctx).Create(tok).Error
}

func (r *PeerRepo) LockEnrollTokenByHash(ctx context.Context, tokenHash string) (*model.EnrollToken, error) {
	var tok model.EnrollToken
	err := r.store.DB(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).First(&tok, "token_hash = ?", tokenHash).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &tok, err
}

func (r *PeerRepo) MarkEnrollTokenUsed(ctx context.Context, id string, peerID string) error {
	now := time.Now().UTC()
	return r.store.DB(ctx).Model(&model.EnrollToken{}).Where("id = ?", id).Updates(map[string]any{
		"used_peer_id": peerID,
		"used_count":   gorm.Expr("used_count + 1"),
		"used_at":      now,
		"updated_at":   now,
	}).Error
}

func (r *PeerRepo) DeleteExpiredEnrollTokens(ctx context.Context, now time.Time) error {
	return r.store.DB(ctx).Where("expires_at < ?", now.Add(-1*time.Hour)).Delete(&model.EnrollToken{}).Error
}
