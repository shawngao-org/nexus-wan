package engine

import (
	"context"
	"log/slog"
	"time"

	"github.com/nexuswan/nexuswan/packages/go-pkg/ratelimit"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"github.com/nexuswan/nexuswan/server/internal/repo"
	"github.com/nexuswan/nexuswan/server/internal/ssehub"
)

// NodeConfigNotifier decouples LifecycleEnforcer from agenthub package import cycles.
type NodeConfigNotifier interface {
	NotifyNodeConfigChanged(ctx context.Context, nodeID string)
}

// LifecycleEnforcer runs periodic quota resets, expiration sweeps, and token/limiter garbage collection.
type LifecycleEnforcer struct {
	userRepo    *repo.UserRepo
	peerRepo    *repo.PeerRepo
	networkRepo *repo.NetworkRepo
	notifier    NodeConfigNotifier
	sse         *ssehub.Hub
	webhooks    *WebhookDispatcher
	limiters    []*ratelimit.Limiter
	log         *slog.Logger
}

func NewLifecycleEnforcer(
	userRepo *repo.UserRepo,
	peerRepo *repo.PeerRepo,
	networkRepo *repo.NetworkRepo,
	notifier NodeConfigNotifier,
	sse *ssehub.Hub,
	webhooks *WebhookDispatcher,
	limiters []*ratelimit.Limiter,
	log *slog.Logger,
) *LifecycleEnforcer {
	return &LifecycleEnforcer{
		userRepo:    userRepo,
		peerRepo:    peerRepo,
		networkRepo: networkRepo,
		notifier:    notifier,
		sse:         sse,
		webhooks:    webhooks,
		limiters:    limiters,
		log:         log.With(slog.String("module", "enforcer")),
	}
}

func (e *LifecycleEnforcer) Start(ctx context.Context) {
	go func() {
		sweepTicker := time.NewTicker(30 * time.Second)
		gcTicker := time.NewTicker(5 * time.Minute)
		defer sweepTicker.Stop()
		defer gcTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-sweepTicker.C:
				e.runQuotaAndExpirySweep(ctx)
			case <-gcTicker.C:
				e.runMaintenanceGC(ctx)
			}
		}
	}()
}

func (e *LifecycleEnforcer) runQuotaAndExpirySweep(ctx context.Context) {
	now := time.Now().UTC()
	quotas, err := e.userRepo.ListQuotasExceedingOrExpired(ctx, now)
	if err != nil || len(quotas) == 0 {
		return
	}

	nodesToSync := make(map[string]struct{})
	collectNodes := func(peers []model.Peer) {
		for _, p := range peers {
			if net, err := e.networkRepo.FindByID(ctx, p.NetworkID); err == nil && net != nil {
				nodesToSync[net.NodeID] = struct{}{}
			}
		}
	}

	for i := range quotas {
		q := &quotas[i]
		isExpired := q.ExpiresAt != nil && !q.ExpiresAt.After(now)

		// 1. Monthly / Periodic Traffic Reset Check (atomic column update to avoid clobbering concurrent traffic)
		if q.QuotaResetAt != nil && !q.QuotaResetAt.After(now) {
			nextReset := q.QuotaResetAt.AddDate(0, 1, 0)
			for !nextReset.After(now) {
				nextReset = nextReset.AddDate(0, 1, 0)
			}
			didReset, resetErr := e.userRepo.ResetPeriodicQuotaAtomically(ctx, q.UserID, nextReset, now)
			if resetErr != nil {
				e.log.Error("failed to reset periodic quota", slog.String("user_id", q.UserID), slog.Any("error", resetErr))
				continue
			}
			if didReset {
				q.TrafficUsedBytes = 0
				q.QuotaResetAt = &nextReset
				if !isExpired {
					if owner, uErr := e.userRepo.FindByID(ctx, q.UserID); uErr == nil && owner != nil && owner.Status == model.UserStatusActive {
						if restored, rErr := e.peerRepo.TransitionUserPeersStatus(ctx, q.UserID, model.PeerStatusSuspendedQuota, model.PeerStatusActive); rErr == nil && len(restored) > 0 {
							collectNodes(restored)
							e.webhooks.Emit("peer.restored", map[string]any{"user_id": q.UserID, "reason": "periodic_quota_reset"})
						}
					}
				}
			}
		}

		// 2. Account Expiration Check
		if isExpired {
			suspended, sErr := e.peerRepo.TransitionUserPeersStatus(ctx, q.UserID, model.PeerStatusActive, model.PeerStatusSuspendedExpired)
			if sErr == nil && len(suspended) > 0 {
				collectNodes(suspended)
				e.sse.Publish("account.expired", "/access", rbac.PrivAccessUserAudit, q.UserID, map[string]any{
					"user_id":    q.UserID,
					"expires_at": q.ExpiresAt,
				})
				e.webhooks.Emit("account.expired", map[string]any{"user_id": q.UserID, "expires_at": q.ExpiresAt})
			}
			continue
		}

		// 3. Traffic Cap Check
		if q.TrafficLimitBytes > 0 && q.TrafficUsedBytes >= q.TrafficLimitBytes {
			suspended, sErr := e.peerRepo.TransitionUserPeersStatus(ctx, q.UserID, model.PeerStatusActive, model.PeerStatusSuspendedQuota)
			if sErr == nil && len(suspended) > 0 {
				collectNodes(suspended)
				e.sse.Publish("quota.exhausted", "/access", rbac.PrivAccessUserAudit, q.UserID, map[string]any{
					"user_id":            q.UserID,
					"traffic_used_bytes": q.TrafficUsedBytes,
					"traffic_limit":      q.TrafficLimitBytes,
				})
				e.webhooks.Emit("quota.exhausted", map[string]any{"user_id": q.UserID})
			}
		}
	}

	for nodeID := range nodesToSync {
		e.notifier.NotifyNodeConfigChanged(ctx, nodeID)
	}
}

func (e *LifecycleEnforcer) runMaintenanceGC(ctx context.Context) {
	now := time.Now().UTC()
	_ = e.peerRepo.DeleteExpiredEnrollTokens(ctx, now)
	_ = e.userRepo.DeleteExpiredSessions(ctx, now)
	if e.sse != nil {
		e.sse.PruneStalePeerRates(90 * time.Second)
	}
	for _, lim := range e.limiters {
		lim.Prune()
	}
}
