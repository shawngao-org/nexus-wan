package repo

import (
	"context"
	"errors"
	"time"

	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"gorm.io/gorm"
)

type NodeRepo struct {
	store *Store
}

func NewNodeRepo(store *Store) *NodeRepo {
	return &NodeRepo{store: store}
}

func (r *NodeRepo) ListNodes(ctx context.Context) ([]model.GatewayNode, error) {
	var nodes []model.GatewayNode
	err := r.store.DB(ctx).Order("created_at ASC").Find(&nodes).Error
	return nodes, err
}

func (r *NodeRepo) FindByID(ctx context.Context, id string) (*model.GatewayNode, error) {
	var node model.GatewayNode
	err := r.store.DB(ctx).First(&node, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &node, err
}

func (r *NodeRepo) FindByTokenHash(ctx context.Context, tokenHash string) (*model.GatewayNode, error) {
	var node model.GatewayNode
	err := r.store.DB(ctx).First(&node, "agent_token_hash = ?", tokenHash).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &node, err
}

func (r *NodeRepo) CreateNode(ctx context.Context, node *model.GatewayNode) error {
	return r.store.DB(ctx).Create(node).Error
}

func (r *NodeRepo) SaveNode(ctx context.Context, node *model.GatewayNode) error {
	return r.store.DB(ctx).Save(node).Error
}

func (r *NodeRepo) DeleteNode(ctx context.Context, nodeID string) error {
	return r.store.DB(ctx).Where("id = ?", nodeID).Delete(&model.GatewayNode{}).Error
}

func (r *NodeRepo) BumpDesiredRevision(ctx context.Context, nodeID string) (int64, error) {
	err := r.store.DB(ctx).
		Model(&model.GatewayNode{}).
		Where("id = ?", nodeID).
		Updates(map[string]any{
			"desired_revision": gorm.Expr("desired_revision + 1"),
			"updated_at":       time.Now().UTC(),
		}).Error
	if err != nil {
		return 0, err
	}
	node, err := r.FindByID(ctx, nodeID)
	if err != nil || node == nil {
		return 0, err
	}
	return node.DesiredRevision, nil
}

func (r *NodeRepo) UpdateAgentHandshake(ctx context.Context, nodeID string, caps protocol.NodeRuntimeCapabilities, metrics protocol.NodeSystemMetrics) error {
	now := time.Now().UTC()
	return r.store.DB(ctx).
		Model(&model.GatewayNode{}).
		Where("id = ?", nodeID).
		Updates(map[string]any{
			"runtime_capabilities": model.NewJSONB(caps),
			"system_metrics":       model.NewJSONB(metrics),
			"status":               gorm.Expr("CASE WHEN status = 'draining' THEN 'draining' ELSE 'online' END"),
			"last_heartbeat_at":    now,
			"updated_at":           now,
		}).Error
}

func (r *NodeRepo) UpdateHeartbeat(ctx context.Context, nodeID string, metrics protocol.NodeSystemMetrics) error {
	now := time.Now().UTC()
	return r.store.DB(ctx).
		Model(&model.GatewayNode{}).
		Where("id = ?", nodeID).
		Updates(map[string]any{
			"system_metrics":    model.NewJSONB(metrics),
			"last_heartbeat_at": now,
			"updated_at":        now,
		}).Error
}

func (r *NodeRepo) RecordApplyAck(ctx context.Context, nodeID string, revision int64, errMsg string) error {
	updates := map[string]any{
		"last_sync_error": errMsg,
		"updated_at":      time.Now().UTC(),
	}
	if errMsg == "" {
		updates["applied_revision"] = revision
	}
	return r.store.DB(ctx).Model(&model.GatewayNode{}).Where("id = ?", nodeID).Updates(updates).Error
}

func (r *NodeRepo) MarkNodeOffline(ctx context.Context, nodeID string) error {
	return r.store.DB(ctx).
		Model(&model.GatewayNode{}).
		Where("id = ? AND status = ?", nodeID, model.NodeStatusOnline).
		Updates(map[string]any{
			"status":     model.NodeStatusOffline,
			"updated_at": time.Now().UTC(),
		}).Error
}
