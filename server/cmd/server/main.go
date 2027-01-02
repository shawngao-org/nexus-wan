package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/logger"
	"github.com/nexuswan/nexuswan/packages/go-pkg/ratelimit"
	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
	"github.com/nexuswan/nexuswan/server/internal/agenthub"
	"github.com/nexuswan/nexuswan/server/internal/config"
	"github.com/nexuswan/nexuswan/server/internal/engine"
	"github.com/nexuswan/nexuswan/server/internal/handler"
	"github.com/nexuswan/nexuswan/server/internal/repo"
	"github.com/nexuswan/nexuswan/server/internal/service"
	"github.com/nexuswan/nexuswan/server/internal/ssehub"
)

func main() {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		slog.Error("failed to load server configuration", slog.Any("error", err))
		os.Exit(1)
	}

	log := logger.New(logger.Options{
		Level:  cfg.LogLevel,
		Format: cfg.LogFormat,
		Output: os.Stdout,
	})
	slog.SetDefault(log)

	vault, err := crypto.NewVault(cfg.MasterKey)
	if err != nil {
		log.Error("failed to initialize AES-256-GCM vault", slog.Any("error", err))
		os.Exit(1)
	}

	store, err := repo.OpenPostgres(cfg.DatabaseDSN)
	if err != nil {
		log.Error("failed to connect PostgreSQL 17", slog.Any("error", err))
		os.Exit(1)
	}
	defer func() {
		_ = store.Close()
	}()

	if err := store.AutoMigrate(); err != nil {
		log.Error("database schema migration failed", slog.Any("error", err))
		os.Exit(1)
	}

	// Repositories
	userRepo := repo.NewUserRepo(store)
	rbacRepo := repo.NewRBACRepo(store)
	nodeRepo := repo.NewNodeRepo(store)
	networkRepo := repo.NewNetworkRepo(store)
	peerRepo := repo.NewPeerRepo(store)
	sysRepo := repo.NewSystemRepo(store)

	// Engines & Hubs
	rbacEngine := rbac.NewEngine()
	sseHub := ssehub.NewHub(rbacEngine)
	webhookDispatcher := engine.NewWebhookDispatcher(sysRepo, vault, log)
	agentHub := agenthub.NewHub(nodeRepo, networkRepo, peerRepo, userRepo, rbacRepo, vault, sseHub, webhookDispatcher, log)

	// Services
	auditRecorder := service.NewAuditRecorder(sysRepo, log)
	authSvc := service.NewAuthService(cfg, store, userRepo, rbacRepo, nodeRepo, networkRepo, peerRepo, rbacEngine, vault, auditRecorder, log)
	accessSvc := service.NewAccessService(store, userRepo, rbacRepo, networkRepo, peerRepo, sysRepo, rbacEngine, vault, authSvc, agentHub, webhookDispatcher, auditRecorder)
	systemSvc := service.NewSystemService(cfg, nodeRepo, networkRepo, peerRepo, userRepo, sysRepo, vault, agentHub, sseHub, webhookDispatcher, auditRecorder)
	nodeSvc := service.NewNodeService(cfg, nodeRepo, networkRepo, rbacRepo, rbacEngine, vault, authSvc, systemSvc, agentHub, auditRecorder)
	networkSvc := service.NewNetworkService(cfg, store, nodeRepo, networkRepo, peerRepo, userRepo, rbacRepo, rbacEngine, authSvc, systemSvc, vault, agentHub, sseHub, webhookDispatcher, auditRecorder)

	rootCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	if err := authSvc.Bootstrap(rootCtx); err != nil {
		log.Error("system bootstrap failed", slog.Any("error", err))
		os.Exit(1)
	}
	if err := networkSvc.InitTailscaleCoordinator(rootCtx, sysRepo, log); err != nil {
		log.Error("tailscale ts2021 coordinator bootstrap failed", slog.Any("error", err))
		os.Exit(1)
	}

	loginLimiter := ratelimit.NewLimiter(0.2, 8, 15*time.Minute)   // Burst 8, ~12 attempts/min per IP
	redeemLimiter := ratelimit.NewLimiter(0.2, 6, 15*time.Minute)  // Burst 6, ~12 attempts/min per IP
	enrollLimiter := ratelimit.NewLimiter(0.5, 10, 15*time.Minute) // Burst 10, ~30 attempts/min per IP

	webhookDispatcher.Start(rootCtx)
	lifecycleEnforcer := engine.NewLifecycleEnforcer(
		userRepo,
		peerRepo,
		networkRepo,
		agentHub,
		sseHub,
		webhookDispatcher,
		[]*ratelimit.Limiter{loginLimiter, redeemLimiter, enrollLimiter},
		log,
	)
	lifecycleEnforcer.Start(rootCtx)

	router := handler.NewRouter(handler.RouterDeps{
		Cfg:            cfg,
		Log:            log,
		RBACEngine:     rbacEngine,
		AuthService:    authSvc,
		AuthHandler:    handler.NewAuthHandler(cfg, authSvc, accessSvc, log),
		NodeHandler:    handler.NewNodeHandler(nodeSvc, networkSvc, agentHub, log),
		NetworkHandler: handler.NewNetworkHandler(networkSvc, log),
		AccessHandler:  handler.NewAccessSystemHandler(store, accessSvc, systemSvc, sseHub, log),
		LoginLimiter:   loginLimiter,
		RedeemLimiter:  redeemLimiter,
		EnrollLimiter:  enrollLimiter,
	})

	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		log.Info("NexusWAN control-plane server listening",
			slog.String("addr", cfg.HTTPAddr),
			slog.String("env", cfg.AppEnv),
		)
		if serveErr := httpServer.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Error("HTTP server exited unexpectedly", slog.Any("error", serveErr))
			stopSignals()
		}
	}()

	<-rootCtx.Done()
	log.Info("shutting down NexusWAN control-plane server gracefully...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Error("graceful HTTP shutdown error", slog.Any("error", err))
	}
	log.Info("NexusWAN control-plane server stopped cleanly")
}
