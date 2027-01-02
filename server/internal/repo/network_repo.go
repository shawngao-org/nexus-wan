package repo

import (
	"context"
	"errors"

	"github.com/nexuswan/nexuswan/server/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type NetworkRepo struct {
	store *Store
}

func NewNetworkRepo(store *Store) *NetworkRepo {
	return &NetworkRepo{store: store}
}

func (r *NetworkRepo) ListAll(ctx context.Context) ([]model.Network, error) {
	var nets []model.Network
	err := r.store.DB(ctx).Preload("Node").Order("created_at DESC").Find(&nets).Error
	return nets, err
}

func (r *NetworkRepo) ListByNodeID(ctx context.Context, nodeID string, onlyActive bool) ([]model.Network, error) {
	q := r.store.DB(ctx).Where("node_id = ?", nodeID)
	if onlyActive {
		q = q.Where("status = ?", model.NetworkStatusActive)
	}
	var nets []model.Network
	err := q.Order("created_at ASC").Find(&nets).Error
	return nets, err
}

func (r *NetworkRepo) CountByNodeID(ctx context.Context, nodeID string) (int64, error) {
	var count int64
	err := r.store.DB(ctx).Model(&model.Network{}).Where("node_id = ?", nodeID).Count(&count).Error
	return count, err
}

func (r *NetworkRepo) CountByNodeIDs(ctx context.Context, nodeIDs []string) (map[string]int64, error) {
	out := make(map[string]int64, len(nodeIDs))
	if len(nodeIDs) == 0 {
		return out, nil
	}
	type row struct {
		NodeID string
		Cnt    int64
	}
	var rows []row
	err := r.store.DB(ctx).
		Model(&model.Network{}).
		Select("node_id, COUNT(*) AS cnt").
		Where("node_id IN ?", nodeIDs).
		Group("node_id").
		Scan(&rows).Error
	for _, item := range rows {
		out[item.NodeID] = item.Cnt
	}
	return out, err
}

func (r *NetworkRepo) FindByID(ctx context.Context, id string) (*model.Network, error) {
	var net model.Network
	err := r.store.DB(ctx).Preload("Node").First(&net, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &net, err
}

// LockByID locks a single Network row using PostgreSQL FOR UPDATE to serialize concurrent IPAM & TC class allocations.
func (r *NetworkRepo) LockByID(ctx context.Context, id string) (*model.Network, error) {
	var net model.Network
	err := r.store.DB(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).First(&net, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &net, err
}

func (r *NetworkRepo) Create(ctx context.Context, net *model.Network) error {
	return r.store.DB(ctx).Create(net).Error
}

func (r *NetworkRepo) Save(ctx context.Context, net *model.Network) error {
	return r.store.DB(ctx).Save(net).Error
}

func (r *NetworkRepo) DeleteCascade(ctx context.Context, networkID string) error {
	return r.store.WithinTx(ctx, func(txCtx context.Context) error {
		db := r.store.DB(txCtx)
		if err := db.Where("network_id = ?", networkID).Delete(&model.TrafficHourly{}).Error; err != nil {
			return err
		}
		if err := db.Where("network_id = ?", networkID).Delete(&model.EnrollToken{}).Error; err != nil {
			return err
		}
		if err := db.Where("network_id = ?", networkID).Delete(&model.Route{}).Error; err != nil {
			return err
		}
		if err := db.Where("network_id = ?", networkID).Delete(&model.FirewallRule{}).Error; err != nil {
			return err
		}
		if err := db.Where("network_id = ?", networkID).Delete(&model.Peer{}).Error; err != nil {
			return err
		}
		return db.Where("id = ?", networkID).Delete(&model.Network{}).Error
	})
}

// --- Routes ---

func (r *NetworkRepo) ListRoutes(ctx context.Context, networkID string) ([]model.Route, error) {
	var routes []model.Route
	err := r.store.DB(ctx).Where("network_id = ?", networkID).Order("created_at ASC").Find(&routes).Error
	return routes, err
}

func (r *NetworkRepo) FindRouteByID(ctx context.Context, networkID, routeID string) (*model.Route, error) {
	var rt model.Route
	err := r.store.DB(ctx).First(&rt, "id = ? AND network_id = ?", routeID, networkID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	return &rt, err
}

func (r *NetworkRepo) CreateRoute(ctx context.Context, rt *model.Route) error {
	wantEnabled := rt.Enabled
	return r.store.WithinTx(ctx, func(txCtx context.Context) error {
		db := r.store.DB(txCtx)
		if err := db.Create(rt).Error; err != nil {
			return err
		}
		if !wantEnabled {
			rt.Enabled = false
			return db.Model(rt).UpdateColumn("enabled", false).Error
		}
		return nil
	})
}

func (r *NetworkRepo) SaveRoute(ctx context.Context, rt *model.Route) error {
	return r.store.DB(ctx).Save(rt).Error
}

func (r *NetworkRepo) DeleteRoute(ctx context.Context, networkID, routeID string) error {
	return r.store.DB(ctx).Where("id = ? AND network_id = ?", routeID, networkID).Delete(&model.Route{}).Error
}

// --- Data-Plane Firewall Rules ---

func (r *NetworkRepo) ListFirewallRules(ctx context.Context, networkID string) ([]model.FirewallRule, error) {
	var rules []model.FirewallRule
	err := r.store.DB(ctx).Where("network_id = ?", networkID).Order("priority ASC, created_at ASC").Find(&rules).Error
	return rules, err
}

func (r *NetworkRepo) ReplaceFirewallRules(ctx context.Context, networkID string, rules []model.FirewallRule) error {
	return r.store.WithinTx(ctx, func(txCtx context.Context) error {
		db := r.store.DB(txCtx)
		if err := db.Where("network_id = ?", networkID).Delete(&model.FirewallRule{}).Error; err != nil {
			return err
		}
		if len(rules) == 0 {
			return nil
		}
		for i := range rules {
			rules[i].NetworkID = networkID
		}
		return db.Create(&rules).Error
	})
}
