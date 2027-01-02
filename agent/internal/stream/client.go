package stream

import (
	"context"
	"encoding/json"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/nexuswan/nexuswan/agent/internal/collector"
	"github.com/nexuswan/nexuswan/agent/internal/config"
	"github.com/nexuswan/nexuswan/agent/internal/driver"
	"github.com/nexuswan/nexuswan/agent/internal/reconciler"
	"github.com/nexuswan/nexuswan/agent/internal/state"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
)

type activeConn struct {
	ws      *websocket.Conn
	cipher  *crypto.SessionCipher
	writeMu sync.Mutex
}

func (c *activeConn) send(env protocol.StreamEnvelope) error {
	rawPlain, err := json.Marshal(env)
	if err != nil {
		return err
	}
	frame, err := c.cipher.Seal(rawPlain)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return c.ws.WriteJSON(frame)
}

func (c *activeConn) close() {
	_ = c.ws.Close()
}

// Client maintains a resilient outbound bidirectional WebSocket connection to the NexusWAN Control-Plane Server,
// protected by 1-RTT mutual X25519 ECDH + AES-256-GCM E2EE (opaque even across TLS-terminating CDNs like Cloudflare).
type Client struct {
	cfg         *config.Config
	lookupID    string
	authPSK     []byte
	registry    *driver.Registry
	reconciler  *reconciler.Reconciler
	traffic     *collector.TrafficCollector
	hostMetrics *collector.HostMetricsSampler
	stateStore  *state.Store
	log         *slog.Logger

	connMu    sync.RWMutex
	current   *activeConn
	trafficWG sync.WaitGroup

	heartbeatIntervalSec atomic.Int32
	trafficIntervalSec   atomic.Int32
	maxDesiredRev        atomic.Int64
}

func NewClient(
	cfg *config.Config,
	registry *driver.Registry,
	rec *reconciler.Reconciler,
	traffic *collector.TrafficCollector,
	hostMetrics *collector.HostMetricsSampler,
	stateStore *state.Store,
	log *slog.Logger,
) (*Client, error) {
	lookupID, authPSK, err := crypto.DeriveNodeTokenKeys(cfg.NodeToken)
	if err != nil {
		return nil, err
	}
	c := &Client{
		cfg:         cfg,
		lookupID:    lookupID,
		authPSK:     authPSK,
		registry:    registry,
		reconciler:  rec,
		traffic:     traffic,
		hostMetrics: hostMetrics,
		stateStore:  stateStore,
		log:         log.With(slog.String("module", "stream")),
	}
	c.heartbeatIntervalSec.Store(15)
	c.trafficIntervalSec.Store(10)
	return c, nil
}

// RestoreOfflineSnapshot applies the last AES-256-GCM encrypted DesiredNodeState cached on disk
// so existing tunnels come online immediately on reboot even if the central panel is temporarily unreachable.
func (c *Client) RestoreOfflineSnapshot(ctx context.Context) {
	cached, err := c.stateStore.LoadDesiredState()
	if err != nil {
		c.log.Warn("load cached desired state skipped", slog.Any("error", err))
		return
	}
	if cached == nil || len(cached.Networks) == 0 {
		return
	}
	c.log.Info("restoring cached desired state for cold-start offline autonomy",
		slog.Int64("revision", cached.Revision),
		slog.Int("networks", len(cached.Networks)),
	)
	_ = c.reconciler.ApplyNow(ctx, cached, false)
}

// SendApplyAck transmits an asynchronous reconciliation acknowledgement whenever connected.
func (c *Client) SendApplyAck(ack protocol.AgentApplyAckPayload) {
	env, err := protocol.NewStreamEnvelope(protocol.MsgAgentApplyAck, "", ack)
	if err != nil {
		return
	}
	_ = c.trySendEnvelope(env)
}

// Run starts the continuous 24/7 local traffic sampling loop and the auto-reconnecting outbound stream loop.
func (c *Client) Run(ctx context.Context) {
	c.trafficWG.Add(1)
	go func() {
		defer c.trafficWG.Done()
		c.continuousTrafficLoop(ctx)
	}()

	backoff := time.Second
	const maxBackoff = 30 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}

		connectedAt := time.Now()
		err := c.connectAndServeOnce(ctx)
		if ctx.Err() != nil {
			return
		}

		if time.Since(connectedAt) > 30*time.Second {
			backoff = time.Second
		}

		jitter := time.Duration(rand.Int64N(int64(500 * time.Millisecond)))
		wait := backoff + jitter
		c.log.Warn("control-plane stream disconnected, retrying with backoff",
			slog.Any("error", err),
			slog.Duration("retry_in", wait),
		)

		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// FlushBeforeShutdown waits for background sampling to stop, captures final traffic deltas, and encrypts any unsent residue to disk.
func (c *Client) FlushBeforeShutdown() {
	c.trafficWG.Wait()

	sampleCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if deltas := c.traffic.CollectDeltas(sampleCtx); len(deltas) > 0 {
		c.stateStore.BufferTrafficDeltas(deltas)
	}
	c.flushBufferedTraffic()

	if err := c.stateStore.PersistPendingTraffic(); err != nil {
		c.log.Warn("persist pending traffic on shutdown failed", slog.Any("error", err))
	}

	c.connMu.Lock()
	conn := c.current
	c.current = nil
	c.connMu.Unlock()
	if conn != nil {
		conn.close()
	}
}

func (c *Client) connectAndServeOnce(ctx context.Context) error {
	dialer := websocket.Dialer{
		HandshakeTimeout: 12 * time.Second,
		Proxy:            http.ProxyFromEnvironment,
	}
	headers := http.Header{}
	// Only the HKDF-derived public lookup identifier travels in HTTP headers — never NEXUS_NODE_TOKEN!
	headers.Set("X-Node-ID", c.lookupID)
	headers.Set("User-Agent", "NexusWAN-EdgeAgent/"+protocol.BuildVersion)

	ws, _, err := dialer.DialContext(ctx, c.cfg.ServerStreamURL, headers)
	if err != nil {
		return err
	}

	// Bound pre-auth handshake frame size against OOM DoS before mutual X25519 ECDH + PSK E2EE handshake
	ws.SetReadLimit(64 * 1024)
	_ = ws.SetReadDeadline(time.Now().Add(12 * time.Second))
	_ = ws.SetWriteDeadline(time.Now().Add(12 * time.Second))
	sessionCipher, hsErr := crypto.ClientPerformE2EEHandshake(ws, c.lookupID, c.authPSK)
	if hsErr != nil {
		_ = ws.Close()
		return hsErr
	}

	ac := &activeConn{
		ws:     ws,
		cipher: sessionCipher,
	}
	c.connMu.Lock()
	c.current = ac
	c.connMu.Unlock()

	sessionCtx, cancelSession := context.WithCancel(ctx)
	defer func() {
		cancelSession()
		c.connMu.Lock()
		if c.current == ac {
			c.current = nil
		}
		c.connMu.Unlock()
		ac.close()
	}()

	c.log.Info("established forward-secret X25519 E2EE stream to NexusWAN AgentHub", slog.String("url", c.cfg.ServerStreamURL))

	// 1. Transmit encrypted Agent Handshake with runtime kernel/QoS/driver capabilities and initial host metrics
	handshakeEnv, err := protocol.NewStreamEnvelope(protocol.MsgAgentHandshake, "", protocol.AgentHandshakePayload{
		Capabilities: c.registry.RuntimeCapabilities(),
		Metrics:      c.hostMetrics.Sample(),
	})
	if err == nil {
		if sendErr := ac.send(handshakeEnv); sendErr != nil {
			return sendErr
		}
	}

	// 2. Immediately flush any traffic deltas buffered while offline
	c.flushBufferedTraffic()

	// 3. Periodic heartbeat sender & immediate SIGINT/SIGTERM shutdown unblocker for ws.ReadJSON
	go c.sessionHeartbeatLoop(sessionCtx, ac)
	go func() {
		<-sessionCtx.Done()
		if ctx.Err() != nil {
			sampleCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if deltas := c.traffic.CollectDeltas(sampleCtx); len(deltas) > 0 {
				c.stateStore.BufferTrafficDeltas(deltas)
			}
			cancel()
			c.flushBufferedTraffic()
			_ = ac.ws.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseGoingAway, "agent shutting down"),
				time.Now().Add(time.Second),
			)
			ac.close()
		}
	}()

	// 4. Read and authenticate AEAD-encrypted frames from Control-Plane Server
	ws.SetReadLimit(10 * 1024 * 1024)
	for {
		_ = ws.SetReadDeadline(time.Now().Add(75 * time.Second))
		var encFrame crypto.EncryptedFrame
		if readErr := ws.ReadJSON(&encFrame); readErr != nil {
			return readErr
		}
		plainBytes, openErr := ac.cipher.Open(encFrame)
		if openErr != nil {
			c.log.Error("e2ee frame authentication failed, dropping connection", slog.Any("error", openErr))
			return openErr
		}
		var env protocol.StreamEnvelope
		if unmarshalErr := json.Unmarshal(plainBytes, &env); unmarshalErr != nil {
			return unmarshalErr
		}
		c.handleServerMessage(env)
	}
}

func (c *Client) handleServerMessage(env protocol.StreamEnvelope) {
	switch env.Type {
	case protocol.MsgServerWelcome:
		var welcome protocol.ServerWelcomePayload
		if err := json.Unmarshal(env.Payload, &welcome); err == nil {
			if welcome.HeartbeatIntervalS >= 5 {
				c.heartbeatIntervalSec.Store(int32(welcome.HeartbeatIntervalS))
			}
			if welcome.TrafficReportEveryS >= 3 {
				c.trafficIntervalSec.Store(int32(welcome.TrafficReportEveryS))
			}
			c.log.Info("authenticated with control-plane",
				slog.String("node_id", welcome.NodeID),
				slog.String("node_name", welcome.NodeName),
			)
		}

	case protocol.MsgServerDesiredSync, protocol.MsgServerForceSync:
		var desired protocol.DesiredNodeState
		if err := json.Unmarshal(env.Payload, &desired); err != nil {
			c.log.Error("invalid desired state payload from server", slog.Any("error", err))
			return
		}
		isForce := env.Type == protocol.MsgServerForceSync
		for {
			curMax := c.maxDesiredRev.Load()
			if !isForce && desired.Revision > 0 && desired.Revision < curMax {
				return
			}
			if desired.Revision <= curMax || c.maxDesiredRev.CompareAndSwap(curMax, desired.Revision) {
				break
			}
		}
		if err := c.stateStore.SaveDesiredState(&desired); err != nil {
			c.log.Warn("save encrypted desired state snapshot warning", slog.Any("error", err))
		}
		c.reconciler.Schedule(&desired, isForce)

	case protocol.MsgServerPing:
		// Read deadline refreshed automatically on every inbound frame
	}
}

func (c *Client) sessionHeartbeatLoop(ctx context.Context, ac *activeConn) {
	for {
		interval := time.Duration(c.heartbeatIntervalSec.Load()) * time.Second
		if interval < 5*time.Second {
			interval = 15 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
			metrics := c.hostMetrics.Sample()
			env, err := protocol.NewStreamEnvelope(protocol.MsgAgentHeartbeat, "", metrics)
			if err != nil {
				continue
			}
			if sendErr := ac.send(env); sendErr != nil {
				ac.close()
				return
			}
		}
	}
}

func (c *Client) continuousTrafficLoop(ctx context.Context) {
	for {
		interval := time.Duration(c.trafficIntervalSec.Load()) * time.Second
		if interval < 3*time.Second {
			interval = 10 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
			deltas := c.traffic.CollectDeltas(ctx)
			if len(deltas) > 0 {
				c.stateStore.BufferTrafficDeltas(deltas)
			}
			c.flushBufferedTraffic()
		}
	}
}

func (c *Client) flushBufferedTraffic() {
	c.connMu.RLock()
	ac := c.current
	c.connMu.RUnlock()
	if ac == nil {
		return
	}

	batch := c.stateStore.PopTrafficBatch()
	if batch == nil {
		return
	}

	env, err := protocol.NewStreamEnvelope(protocol.MsgAgentTrafficBatch, "", batch)
	if err != nil {
		c.stateStore.RequeueFailedBatch(batch)
		return
	}
	if sendErr := ac.send(env); sendErr != nil {
		c.stateStore.RequeueFailedBatch(batch)
		ac.close()
		return
	}
	c.stateStore.ClearPersistedTrafficFile()
}

func (c *Client) trySendEnvelope(env protocol.StreamEnvelope) error {
	c.connMu.RLock()
	ac := c.current
	c.connMu.RUnlock()
	if ac == nil {
		return websocket.ErrCloseSent
	}
	return ac.send(env)
}
