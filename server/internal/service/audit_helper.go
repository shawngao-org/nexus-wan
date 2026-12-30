package service

import (
	"context"
	"log/slog"

	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"github.com/nexuswan/nexuswan/server/internal/repo"
)

// Actor represents the authenticated caller executing a control-plane operation.
type Actor struct {
	UserID   string
	Username string
	ClientIP string
	Subject  rbac.Subject
}

type AuditRecorder struct {
	sysRepo *repo.SystemRepo
	log     *slog.Logger
}

func NewAuditRecorder(sysRepo *repo.SystemRepo, log *slog.Logger) *AuditRecorder {
	return &AuditRecorder{
		sysRepo: sysRepo,
		log:     log.With(slog.String("module", "audit")),
	}
}

func (a *AuditRecorder) Record(
	ctx context.Context,
	actor Actor,
	action string,
	resourcePath string,
	targetID string,
	summary string,
	meta map[string]any,
) {
	entry := &model.AuditLog{
		ActorUserID:   actor.UserID,
		ActorUsername: actor.Username,
		ActorIP:       actor.ClientIP,
		Action:        action,
		ResourcePath:  rbac.NormalizePath(resourcePath),
		TargetID:      targetID,
		Summary:       summary,
		Metadata:      model.NewJSONB(meta),
	}
	if err := a.sysRepo.CreateAuditLog(ctx, entry); err != nil {
		a.log.Error("write audit log failed", slog.String("action", action), slog.Any("error", err))
	}
}
