package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/nexuswan/nexuswan/agent/internal/collector"
	"github.com/nexuswan/nexuswan/agent/internal/config"
	"github.com/nexuswan/nexuswan/agent/internal/driver"
	"github.com/nexuswan/nexuswan/agent/internal/driver/tailscale"
	"github.com/nexuswan/nexuswan/agent/internal/driver/wireguard"
	"github.com/nexuswan/nexuswan/agent/internal/reconciler"
	"github.com/nexuswan/nexuswan/agent/internal/state"
	"github.com/nexuswan/nexuswan/agent/internal/stream"
	"github.com/nexuswan/nexuswan/packages/go-pkg/logger"
)

func main() {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		slog.Error("failed to load NexusWAN Edge Agent configuration", slog.Any("error", err))
		os.Exit(1)
	}

	log := logger.New(logger.Options{
		Level:  cfg.LogLevel,
		Format: cfg.LogFormat,
		Output: os.Stdout,
	})
	slog.SetDefault(log)

	stateStore, err := state.NewStore(cfg.StateDir, cfg.NodeToken)
	if err != nil {
		log.Error("failed to initialize encrypted local state store", slog.Any("error", err))
		os.Exit(1)
	}

	wgDriver, runtimeCaps, err := wireguard.NewDriver(cfg.PreferUserspaceWG, cfg.DryRun, log)
	if err != nil {
		log.Error("failed to initialize WireGuard data-plane driver", slog.Any("error", err))
		os.Exit(1)
	}
	tsDriver, err := tailscale.NewDriver(cfg.DryRun, log)
	if err != nil {
		log.Error("failed to initialize Tailscale DERP/STUN driver", slog.Any("error", err))
		os.Exit(1)
	}

	registry := driver.NewRegistry(runtimeCaps)
	registry.Register(wgDriver)
	registry.Register(tsDriver)
	defer registry.CloseAll()

	log.Info("probed Edge Agent data-plane capabilities",
		slog.String("wg_backend", runtimeCaps.WGRuntimeBackend),
		slog.String("qos_backend", runtimeCaps.QoSBackend),
		slog.Bool("nftables_ready", runtimeCaps.NftablesReady),
		slog.String("kernel", runtimeCaps.KernelRelease),
	)

	rec := reconciler.NewReconciler(registry, log)
	trafficCol := collector.NewTrafficCollector(registry, rec, log)
	hostSampler := collector.NewHostMetricsSampler(rec, trafficCol)
	streamClient, err := stream.NewClient(cfg, registry, rec, trafficCol, hostSampler, stateStore, log)
	if err != nil {
		log.Error("failed to initialize E2EE stream client", slog.Any("error", err))
		os.Exit(1)
	}

	rootCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	// 1. Restore cached tunnels immediately before waiting for network handshake (Offline Autonomy)
	streamClient.RestoreOfflineSnapshot(rootCtx)

	// 2. Start 100ms debounced reconciler & 45s self-healing loop
	rec.StartWorker(rootCtx, streamClient.SendApplyAck)

	// 3. Run resilient outbound bidirectional stream to Control-Plane Server until SIGINT/SIGTERM
	streamClient.Run(rootCtx)

	log.Info("shutting down NexusWAN Edge Agent gracefully...")
	rec.Wait()
	streamClient.FlushBeforeShutdown()
	log.Info("NexusWAN Edge Agent stopped cleanly")
}
