package tailscale

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/nexuswan/nexuswan/agent/internal/driver"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
	"github.com/nexuswan/nexuswan/packages/go-pkg/ratelimit"
	"tailscale.com/derp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun"
	"tailscale.com/net/wsconn"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
)

var nextRelayEpoch atomic.Uint64

// peerTrafficCounter tracks monotonic DERP relay byte counters and last client frame activity for one peer.
type peerTrafficCounter struct {
	rxBytes            atomic.Int64
	txBytes            atomic.Int64
	lastActiveUnixNano atomic.Int64

	epMu         sync.RWMutex
	lastEndpoint string
}

func (p *peerTrafficCounter) setEndpoint(ep string) {
	if ep == "" {
		return
	}
	p.epMu.Lock()
	p.lastEndpoint = ep
	p.epMu.Unlock()
}

func (p *peerTrafficCounter) getEndpoint() string {
	p.epMu.RLock()
	defer p.epMu.RUnlock()
	return p.lastEndpoint
}

type relayInstance struct {
	ifaceName        string
	networkID        string
	listenPort       int
	serverPrivateKey string
	certPEM          string
	keyPEM           string
	epoch            uint64
	createdAt        time.Time

	derpSrv     *derpserver.Server
	httpSrv     *http.Server
	tcpLn       net.Listener
	udpConn     net.PacketConn
	stunLimiter *ratelimit.Limiter
	healthy     atomic.Bool
	stopOnce    sync.Once
	stopCh      chan struct{}

	mu           sync.RWMutex
	allowedPeers map[string]struct{}            // 44-char base64 NodePublic -> allowed
	peerStats    map[string]*peerTrafficCounter // 44-char base64 NodePublic -> counters
	activeConns  map[*meteredDerpConn]struct{}
}

func (inst *relayInstance) isPeerAllowed(pubKeyB64 string) bool {
	inst.mu.RLock()
	_, ok := inst.allowedPeers[pubKeyB64]
	inst.mu.RUnlock()
	return ok
}

func (inst *relayInstance) getStatsIfAllowed(pubKeyB64 string) *peerTrafficCounter {
	inst.mu.RLock()
	_, allowed := inst.allowedPeers[pubKeyB64]
	st := inst.peerStats[pubKeyB64]
	inst.mu.RUnlock()
	if !allowed {
		return nil
	}
	if st != nil {
		return st
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if _, stillAllowed := inst.allowedPeers[pubKeyB64]; !stillAllowed {
		return nil
	}
	if st = inst.peerStats[pubKeyB64]; st != nil {
		return st
	}
	st = &peerTrafficCounter{}
	inst.peerStats[pubKeyB64] = st
	return st
}

// promoteVerifiedClientConn binds traffic accounting ONLY after derpserver has completed
// NaCl crypto_box client-key verification and invoked /admit/<secret>/<iface>.
func (inst *relayInstance) promoteVerifiedClientConn(pubKeyB64 string) *peerTrafficCounter {
	st := inst.getStatsIfAllowed(pubKeyB64)
	if st == nil {
		return nil
	}
	var matched []*meteredDerpConn
	inst.mu.RLock()
	for conn := range inst.activeConns {
		if conn.statsPtr.Load() == nil && conn.CandidatePublicKey() == pubKeyB64 {
			matched = append(matched, conn)
		}
	}
	inst.mu.RUnlock()

	for _, conn := range matched {
		conn.activateVerifiedStats(pubKeyB64, st)
	}
	return st
}

func (inst *relayInstance) updateAllowedPeers(peers []protocol.DesiredPeerSpec) {
	nextAllowed := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		k := strings.TrimSpace(p.PublicKey)
		if k != "" {
			nextAllowed[k] = struct{}{}
		}
	}

	var toDisconnect []*meteredDerpConn
	inst.mu.Lock()
	inst.allowedPeers = nextAllowed
	for conn := range inst.activeConns {
		if pub := conn.PeerPublicKey(); pub != "" {
			if _, ok := nextAllowed[pub]; !ok {
				toDisconnect = append(toDisconnect, conn)
			}
		}
	}
	// Prune stale peerStats for deleted peers so memory stays bounded.
	for pub := range inst.peerStats {
		if _, ok := nextAllowed[pub]; !ok {
			delete(inst.peerStats, pub)
		}
	}
	inst.mu.Unlock()

	for _, conn := range toDisconnect {
		_ = conn.Close()
	}
}

func (inst *relayInstance) trackConn(c *meteredDerpConn) {
	inst.mu.Lock()
	inst.activeConns[c] = struct{}{}
	inst.mu.Unlock()
}

func (inst *relayInstance) untrackConn(c *meteredDerpConn) {
	inst.mu.Lock()
	delete(inst.activeConns, c)
	inst.mu.Unlock()
}

func (inst *relayInstance) shutdown() {
	inst.stopOnce.Do(func() {
		inst.healthy.Store(false)
		close(inst.stopCh)
		if inst.udpConn != nil {
			_ = inst.udpConn.Close()
		}
		if inst.httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = inst.httpSrv.Shutdown(ctx)
			cancel()
		}
		if inst.tcpLn != nil {
			_ = inst.tcpLn.Close()
		}
		if inst.derpSrv != nil {
			_ = inst.derpSrv.Close()
		}
		inst.mu.Lock()
		conns := make([]*meteredDerpConn, 0, len(inst.activeConns))
		for c := range inst.activeConns {
			conns = append(conns, c)
		}
		inst.activeConns = make(map[*meteredDerpConn]struct{})
		inst.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
}

// meteredDerpConn wraps an accepted DERP client net.Conn to extract the client's 32-byte NodePublic key
// from the initial FrameClientInfo header (1B type + 4B len + 32B pubkey) and meter relayed Rx/Tx bytes.
type meteredDerpConn struct {
	net.Conn
	inst       *relayInstance
	remoteAddr string

	hdrMu          sync.Mutex
	hdrBuf         [37]byte
	hdrCaptured    int
	identified     bool
	candidatePub   string
	preAuthRxBytes int64

	pubKeyVal atomic.Value // string (44-char base64, set ONLY after NaCl box + /admit/ verification)
	statsPtr  atomic.Pointer[peerTrafficCounter]
}

func newMeteredDerpConn(raw net.Conn, inst *relayInstance, remoteAddr string) *meteredDerpConn {
	c := &meteredDerpConn{
		Conn:       raw,
		inst:       inst,
		remoteAddr: remoteAddr,
	}
	inst.trackConn(c)
	return c
}

func (c *meteredDerpConn) PeerPublicKey() string {
	if v := c.pubKeyVal.Load(); v != nil {
		return v.(string)
	}
	return ""
}

func (c *meteredDerpConn) CandidatePublicKey() string {
	c.hdrMu.Lock()
	pub := c.candidatePub
	c.hdrMu.Unlock()
	return pub
}

func (c *meteredDerpConn) activateVerifiedStats(pubB64 string, st *peerTrafficCounter) {
	c.hdrMu.Lock()
	pendingRx := c.preAuthRxBytes
	c.preAuthRxBytes = 0
	c.hdrMu.Unlock()

	c.pubKeyVal.Store(pubB64)
	if c.statsPtr.CompareAndSwap(nil, st) {
		st.setEndpoint(c.remoteAddr)
		if pendingRx > 0 {
			st.rxBytes.Add(pendingRx)
		}
		st.lastActiveUnixNano.Store(time.Now().UTC().UnixNano())
	}
}

func (c *meteredDerpConn) observeReadBytes(p []byte) {
	if len(p) == 0 {
		return
	}
	nowNano := time.Now().UTC().UnixNano()

	if st := c.statsPtr.Load(); st != nil {
		st.rxBytes.Add(int64(len(p)))
		st.lastActiveUnixNano.Store(nowNano)
		return
	}

	c.hdrMu.Lock()
	if c.preAuthRxBytes < 65536 {
		c.preAuthRxBytes += int64(len(p))
	}
	if !c.identified && c.hdrCaptured < len(c.hdrBuf) {
		need := len(c.hdrBuf) - c.hdrCaptured
		if need > len(p) {
			need = len(p)
		}
		copy(c.hdrBuf[c.hdrCaptured:], p[:need])
		c.hdrCaptured += need
		if c.hdrCaptured == len(c.hdrBuf) {
			c.identified = true
			if c.hdrBuf[0] == byte(derp.FrameClientInfo) {
				c.candidatePub = base64.StdEncoding.EncodeToString(c.hdrBuf[5:37])
			}
		}
	}
	c.hdrMu.Unlock()
}

func (c *meteredDerpConn) Read(p []byte) (int, error) {
	if c.statsPtr.Load() != nil {
		// Prevent half-open NAT connections from lingering forever (DERP keepalive is 60s)
		_ = c.Conn.SetReadDeadline(time.Now().Add(180 * time.Second))
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.observeReadBytes(p[:n])
	}
	return n, err
}

func (c *meteredDerpConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		if st := c.statsPtr.Load(); st != nil {
			st.txBytes.Add(int64(n))
		}
	}
	return n, err
}

func (c *meteredDerpConn) Close() error {
	c.inst.untrackConn(c)
	return c.Conn.Close()
}

// Driver implements driver.NetworkDriver for protocol.DriverHeadscale on the Edge Agent,
// providing per-network self-hosted TLS DERP packet relaying, UDP STUN NAT discovery,
// strict NodePublic admission enforcement, and per-peer DERP traffic telemetry.
type Driver struct {
	dryRun bool
	log    *slog.Logger

	admitLn      net.Listener
	admitSrv     *http.Server
	admitBaseURL string
	admitSecret  string

	mu        sync.RWMutex
	instances map[string]*relayInstance // ifaceName -> relayInstance
}

func NewDriver(dryRun bool, slogger *slog.Logger) (*Driver, error) {
	drvLog := slogger.With(slog.String("driver", "tailscale-derp"))
	admitTok, tokErr := crypto.GeneratePlainRandomToken("", 16)
	if tokErr != nil {
		return nil, fmt.Errorf("generate derp admission secret: %w", tokErr)
	}
	d := &Driver{
		dryRun:      dryRun,
		log:         drvLog,
		admitSecret: admitTok,
		instances:   make(map[string]*relayInstance),
	}

	if !dryRun {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("listen local derp admission loopback: %w", err)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/admit/", d.handleAdmitClient)
		srv := &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		d.admitLn = ln
		d.admitSrv = srv
		d.admitBaseURL = "http://" + ln.Addr().String()
		go func() {
			if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				drvLog.Warn("local derp admission server exited", slog.Any("error", serveErr))
			}
		}()
	}

	return d, nil
}

func (d *Driver) Type() protocol.DriverType {
	return protocol.DriverHeadscale
}

func (d *Driver) Capabilities() protocol.Capabilities {
	return protocol.HeadscaleCapabilities()
}

func (d *Driver) InterfaceHealthy(_ context.Context, ifaceName string) bool {
	d.mu.RLock()
	inst, ok := d.instances[ifaceName]
	d.mu.RUnlock()
	if !ok || inst == nil {
		return false
	}
	if d.dryRun {
		return true
	}
	return inst.healthy.Load()
}

func (d *Driver) ReconcileNetwork(_ context.Context, spec *protocol.DesiredNetworkSpec) error {
	if spec == nil {
		return errors.New("nil desired network spec")
	}
	if spec.ListenPort < 1024 || spec.ListenPort > 65535 {
		return fmt.Errorf("invalid DERP/STUN listen port %d", spec.ListenPort)
	}

	if d.dryRun {
		d.mu.Lock()
		inst, ok := d.instances[spec.InterfaceName]
		if !ok {
			inst = &relayInstance{
				ifaceName:    spec.InterfaceName,
				networkID:    spec.NetworkID,
				listenPort:   spec.ListenPort,
				epoch:        nextRelayEpoch.Add(1),
				createdAt:    time.Now(),
				stopCh:       make(chan struct{}),
				allowedPeers: make(map[string]struct{}),
				peerStats:    make(map[string]*peerTrafficCounter),
				activeConns:  make(map[*meteredDerpConn]struct{}),
			}
			inst.healthy.Store(true)
			d.instances[spec.InterfaceName] = inst
		} else {
			inst.listenPort = spec.ListenPort
		}
		d.mu.Unlock()
		inst.updateAllowedPeers(spec.Peers)
		return nil
	}

	certPEM := strings.TrimSpace(spec.DERPTLSCertPEM)
	keyPEM := strings.TrimSpace(spec.DERPTLSKeyPEM)
	if certPEM == "" || keyPEM == "" {
		var genErr error
		certPEM, keyPEM, _, _, genErr = crypto.GenerateSelfSignedDERPCert("")
		if genErr != nil {
			return fmt.Errorf("generate fallback derp cert: %w", genErr)
		}
	}

	d.mu.RLock()
	existing := d.instances[spec.InterfaceName]
	d.mu.RUnlock()

	if existing != nil &&
		existing.healthy.Load() &&
		time.Since(existing.createdAt) < 24*24*time.Hour &&
		existing.listenPort == spec.ListenPort &&
		existing.serverPrivateKey == spec.ServerPrivateKey &&
		existing.certPEM == certPEM &&
		existing.keyPEM == keyPEM {
		existing.updateAllowedPeers(spec.Peers)
		return nil
	}

	if existing != nil {
		d.mu.Lock()
		delete(d.instances, spec.InterfaceName)
		d.mu.Unlock()
		existing.shutdown()
	}

	derpPrivKey, err := crypto.NodePrivateFromBase64(spec.ServerPrivateKey)
	if err != nil {
		return fmt.Errorf("parse derp server private key: %w", err)
	}
	tlsCert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return fmt.Errorf("load derp tls certificate: %w", err)
	}

	listenAddr := fmt.Sprintf(":%d", spec.ListenPort)
	tcpLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("bind DERP TCP %s: %w", listenAddr, err)
	}
	udpConn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		_ = tcpLn.Close()
		return fmt.Errorf("bind STUN UDP %s: %w", listenAddr, err)
	}

	derpLogf := func(format string, args ...any) {
		d.log.Debug(fmt.Sprintf(format, args...), slog.String("iface", spec.InterfaceName))
	}
	derpSrv := derpserver.New(derpPrivKey, derpLogf)
	derpSrv.SetVerifyClientURL(d.admitBaseURL + "/admit/" + d.admitSecret + "/" + url.PathEscape(spec.InterfaceName))
	derpSrv.SetVerifyClientURLFailOpen(false)

	inst := &relayInstance{
		ifaceName:        spec.InterfaceName,
		networkID:        spec.NetworkID,
		listenPort:       spec.ListenPort,
		serverPrivateKey: spec.ServerPrivateKey,
		certPEM:          certPEM,
		keyPEM:           keyPEM,
		epoch:            nextRelayEpoch.Add(1),
		createdAt:        time.Now(),
		derpSrv:          derpSrv,
		tcpLn:            tcpLn,
		udpConn:          udpConn,
		stunLimiter:      ratelimit.NewLimiter(30, 60, 5*time.Minute),
		stopCh:           make(chan struct{}),
		allowedPeers:     make(map[string]struct{}),
		peerStats:        make(map[string]*peerTrafficCounter),
		activeConns:      make(map[*meteredDerpConn]struct{}),
	}
	inst.updateAllowedPeers(spec.Peers)

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			// Return a shallow copy with its own slice header because ModifyTLSConfigToAddMetaCert appends MetaCert.
			cp := tlsCert
			cp.Certificate = append([][]byte(nil), tlsCert.Certificate...)
			return &cp, nil
		},
	}
	derpSrv.ModifyTLSConfigToAddMetaCert(tlsCfg)

	httpHandler := d.buildDERPHTTPHandler(inst)
	quietErrLog := log.New(logger.HTTPServerLogFilter{Inner: func(format string, args ...any) {
		d.log.Debug(fmt.Sprintf(format, args...), slog.String("iface", spec.InterfaceName))
	}}, "", 0)

	httpSrv := &http.Server{
		Handler:           httpHandler,
		TLSConfig:         tlsCfg,
		ErrorLog:          quietErrLog,
		ReadHeaderTimeout: 20 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	inst.httpSrv = httpSrv
	inst.healthy.Store(true)

	d.mu.Lock()
	d.instances[spec.InterfaceName] = inst
	d.mu.Unlock()

	go d.serveSTUNLoop(inst)
	go func() {
		tlsLn := tls.NewListener(tcpLn, tlsCfg)
		if serveErr := httpSrv.Serve(tlsLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			inst.healthy.Store(false)
			select {
			case <-inst.stopCh:
			default:
				d.log.Error("DERP TLS listener exited unexpectedly",
					slog.String("iface", inst.ifaceName),
					slog.Int("port", inst.listenPort),
					slog.Any("error", serveErr),
				)
			}
		}
	}()

	d.log.Info("started Tailscale DERP/STUN edge relay",
		slog.String("iface", spec.InterfaceName),
		slog.Int("port", spec.ListenPort),
		slog.Int("admitted_peers", len(spec.Peers)),
	)
	return nil
}

func (d *Driver) TeardownNetwork(_ context.Context, ifaceName string) error {
	d.mu.Lock()
	inst, ok := d.instances[ifaceName]
	if ok {
		delete(d.instances, ifaceName)
	}
	d.mu.Unlock()

	if ok && inst != nil {
		inst.shutdown()
		d.log.Info("stopped Tailscale DERP/STUN edge relay", slog.String("iface", ifaceName))
	}
	return nil
}

func (d *Driver) CollectMetrics(_ context.Context, ifaceName string) (map[string]driver.PeerRuntimeMetrics, error) {
	d.mu.RLock()
	inst, ok := d.instances[ifaceName]
	d.mu.RUnlock()
	if !ok || inst == nil {
		return nil, fmt.Errorf("tailscale relay %q not active", ifaceName)
	}

	out := make(map[string]driver.PeerRuntimeMetrics)
	inst.mu.RLock()
	for pubKeyB64, st := range inst.peerStats {
		if _, allowed := inst.allowedPeers[pubKeyB64]; !allowed {
			continue
		}
		var lastHS *time.Time
		if nano := st.lastActiveUnixNano.Load(); nano > 0 {
			ts := time.Unix(0, nano).UTC()
			lastHS = &ts
		}
		out[pubKeyB64] = driver.PeerRuntimeMetrics{
			PublicKey:        pubKeyB64,
			RxBytes:          st.rxBytes.Load(),
			TxBytes:          st.txBytes.Load(),
			LastEndpoint:     st.getEndpoint(),
			LastHandshakeAt:  lastHS,
			CreatedInSession: true,
			InstanceEpoch:    inst.epoch,
		}
	}
	inst.mu.RUnlock()
	return out, nil
}

func (d *Driver) Close() error {
	d.mu.Lock()
	all := make([]*relayInstance, 0, len(d.instances))
	for _, inst := range d.instances {
		all = append(all, inst)
	}
	d.instances = make(map[string]*relayInstance)
	d.mu.Unlock()

	for _, inst := range all {
		inst.shutdown()
	}
	if d.admitSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = d.admitSrv.Shutdown(ctx)
		cancel()
	}
	if d.admitLn != nil {
		_ = d.admitLn.Close()
	}
	return nil
}

func (d *Driver) handleAdmitClient(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/admit/")
	slashIdx := strings.IndexByte(rest, '/')
	if slashIdx <= 0 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	gotSecret := rest[:slashIdx]
	if subtle.ConstantTimeCompare([]byte(gotSecret), []byte(d.admitSecret)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	rawIface := rest[slashIdx+1:]
	ifaceName, err := url.PathUnescape(rawIface)
	if err != nil || ifaceName == "" {
		http.Error(w, "invalid relay interface", http.StatusBadRequest)
		return
	}

	var req tailcfg.DERPAdmitClientRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		http.Error(w, "bad admit request", http.StatusBadRequest)
		return
	}

	d.mu.RLock()
	inst := d.instances[ifaceName]
	d.mu.RUnlock()
	if inst == nil {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tailcfg.DERPAdmitClientResponse{Allow: false})
		return
	}

	pubB64 := crypto.NodePublicToBase64(req.NodePublic)
	allowed := inst.isPeerAllowed(pubB64)
	if !allowed {
		// Wait briefly in case this peer registered on nexuswan-server <150ms ago and the Edge Agent's
		// 100ms debounced DesiredNodeState reconciler is in the middle of applying the peer list.
		for attempt := 0; attempt < 2 && !allowed; attempt++ {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(140 * time.Millisecond):
				allowed = inst.isPeerAllowed(pubB64)
			}
		}
	}

	if allowed {
		if st := inst.promoteVerifiedClientConn(pubB64); st != nil {
			if req.Source.IsValid() && st.getEndpoint() == "" {
				st.setEndpoint(req.Source.String())
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tailcfg.DERPAdmitClientResponse{Allow: allowed})
}

func (d *Driver) buildDERPHTTPHandler(inst *relayInstance) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/derp/probe", derpserver.ProbeHandler)
	mux.HandleFunc("/derp/latency-check", derpserver.ProbeHandler)
	mux.HandleFunc("/generate_204", derpserver.ServeNoContent)
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "User-agent: *\nDisallow: /\n")
	})
	mux.HandleFunc("/derp", func(w http.ResponseWriter, r *http.Request) {
		up := strings.ToLower(r.Header.Get("Upgrade"))

		// Browser / strict HTTP proxy WebSocket transport speaking explicit "derp" subprotocol
		if up == "websocket" && hasWebSocketSubprotocol(r.Header, "derp") {
			wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
				Subprotocols:    []string{"derp"},
				OriginPatterns:  []string{"*"},
				CompressionMode: websocket.CompressionDisabled,
			})
			if err != nil {
				return
			}
			wsConn.SetReadLimit(1 << 20) // 1 MiB max DERP frame over WebSocket (prevents 32 KiB default truncation)
			defer wsConn.Close(websocket.StatusInternalError, "closing")
			if wsConn.Subprotocol() != "derp" {
				_ = wsConn.Close(websocket.StatusPolicyViolation, "derp subprotocol required")
				return
			}
			rawNetConn := wsconn.NetConn(r.Context(), wsConn, websocket.MessageBinary, r.RemoteAddr)
			metered := newMeteredDerpConn(rawNetConn, inst, r.RemoteAddr)
			brw := bufio.NewReadWriter(bufio.NewReader(metered), bufio.NewWriter(metered))
			inst.derpSrv.Accept(r.Context(), metered, brw, r.RemoteAddr)
			return
		}

		if up != "websocket" && up != "derp" {
			http.Error(w, "DERP requires connection upgrade", http.StatusUpgradeRequired)
			return
		}

		fastStart := r.Header.Get(derp.FastStartHeader) == "1"
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "HTTP hijacking unsupported", http.StatusInternalServerError)
			return
		}
		netConn, hijackedBRW, err := hj.Hijack()
		if err != nil {
			return
		}
		_ = netConn.SetDeadline(time.Time{})

		remoteAddr := netConn.RemoteAddr().String()
		metered := newMeteredDerpConn(netConn, inst, remoteAddr)

		// Preserve any already-buffered client bytes (important for 0-RTT DERP FastStart).
		var reader io.Reader = metered
		if hijackedBRW != nil && hijackedBRW.Reader.Buffered() > 0 {
			buffered := make([]byte, hijackedBRW.Reader.Buffered())
			n, _ := io.ReadFull(hijackedBRW.Reader, buffered)
			if n > 0 {
				metered.observeReadBytes(buffered[:n])
				reader = io.MultiReader(strings.NewReader(string(buffered[:n])), metered)
			}
		}
		brw := bufio.NewReadWriter(bufio.NewReader(reader), bufio.NewWriter(metered))

		if !fastStart {
			pubKey := inst.derpSrv.PublicKey()
			_, _ = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\n"+
				"Upgrade: DERP\r\n"+
				"Connection: Upgrade\r\n"+
				"Derp-Version: %v\r\n"+
				"Derp-Public-Key: %s\r\n\r\n",
				derp.ProtocolVersion,
				pubKey.UntypedHexString())
			_ = brw.Flush()
		}

		ctx := r.Context()
		if v := r.Header.Get(derp.IdealNodeHeader); v != "" {
			ctx = derpserver.IdealNodeContextKey.WithValue(ctx, v)
		}
		inst.derpSrv.Accept(ctx, metered, brw, remoteAddr)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "NexusWAN DERP Relay\n")
	})

	return mux
}

func hasWebSocketSubprotocol(h http.Header, want string) bool {
	for _, line := range h.Values("Sec-WebSocket-Protocol") {
		for _, tok := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), want) {
				return true
			}
		}
	}
	return false
}

func (d *Driver) serveSTUNLoop(inst *relayInstance) {
	var buf [2048]byte
	for {
		n, addr, err := inst.udpConn.ReadFrom(buf[:])
		if err != nil {
			select {
			case <-inst.stopCh:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			d.log.Debug("transient STUN UDP socket read warning; continuing",
				slog.String("iface", inst.ifaceName),
				slog.Int("port", inst.listenPort),
				slog.Any("error", err),
			)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		pkt := buf[:n]
		if !stun.Is(pkt) {
			continue
		}
		txID, err := stun.ParseBindingRequest(pkt)
		if err != nil {
			continue
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		addrIP, ok := netip.AddrFromSlice(udpAddr.IP)
		if !ok {
			continue
		}
		unmapped := addrIP.Unmap()
		if inst.stunLimiter != nil && !inst.stunLimiter.Allow(unmapped.String()) {
			continue
		}
		resp := stun.Response(txID, netip.AddrPortFrom(unmapped, uint16(udpAddr.Port)))
		_, _ = inst.udpConn.WriteTo(resp, addr)
	}
}
