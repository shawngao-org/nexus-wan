package ssehub

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexuswan/nexuswan/packages/go-pkg/rbac"
)

// Event represents a Server-Sent Event pushed to authorized Web Panel clients.
type Event struct {
	Type      string    `json:"type"`
	Timestamp time.Time `json:"timestamp"`
	Data      any       `json:"data"`
}

func (e Event) EncodeJSON() string {
	b, err := json.Marshal(e)
	if err != nil {
		return "{}"
	}
	return string(b)
}

type Subscriber struct {
	ID      uint64
	Subject rbac.Subject
	Ch      chan Event
}

// PeerLiveRate stores ephemeral in-memory real-time bitrate metrics reported by Edge Agents.
type PeerLiveRate struct {
	RxBps     int64     `json:"rx_bps"`
	TxBps     int64     `json:"tx_bps"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Hub manages SSE client subscriptions (filtered by Proxmox VE style path privileges) and live telemetry snapshots.
type Hub struct {
	rbacEngine *rbac.Engine

	subMu       sync.RWMutex
	nextSubID   atomic.Uint64
	subscribers map[uint64]*Subscriber

	rateMu    sync.RWMutex
	peerRates map[string]PeerLiveRate
}

func NewHub(rbacEngine *rbac.Engine) *Hub {
	return &Hub{
		rbacEngine:  rbacEngine,
		subscribers: make(map[uint64]*Subscriber),
		peerRates:   make(map[string]PeerLiveRate),
	}
}

func (h *Hub) Subscribe(subject rbac.Subject) *Subscriber {
	id := h.nextSubID.Add(1)
	sub := &Subscriber{
		ID:      id,
		Subject: subject,
		Ch:      make(chan Event, 64),
	}
	h.subMu.Lock()
	h.subscribers[id] = sub
	h.subMu.Unlock()
	return sub
}

func (h *Hub) Unsubscribe(id uint64) {
	h.subMu.Lock()
	if sub, ok := h.subscribers[id]; ok {
		delete(h.subscribers, id)
		close(sub.Ch)
	}
	h.subMu.Unlock()
}

// Publish dispatches an event only to subscribers authorized on resourcePath with requiredPriv (or matching ownerUserID).
func (h *Hub) Publish(eventType string, resourcePath string, requiredPriv rbac.Privilege, ownerUserID string, data any) {
	evt := Event{
		Type:      eventType,
		Timestamp: time.Now().UTC(),
		Data:      data,
	}

	h.subMu.RLock()
	defer h.subMu.RUnlock()

	for _, sub := range h.subscribers {
		allowed := false
		if resourcePath == "" {
			allowed = true
		} else if ownerUserID != "" && sub.Subject.UserID == ownerUserID {
			allowed = true
		} else if h.rbacEngine.Has(sub.Subject, resourcePath, requiredPriv) {
			allowed = true
		}
		if !allowed {
			continue
		}
		select {
		case sub.Ch <- evt:
		default:
			// Drop frame for stalled browser connection rather than blocking control-plane producers.
		}
	}
}

// UpdatePeerRate updates the ephemeral live throughput cache for a peer.
func (h *Hub) UpdatePeerRate(peerID string, rxBps, txBps int64) {
	h.rateMu.Lock()
	h.peerRates[peerID] = PeerLiveRate{
		RxBps:     rxBps,
		TxBps:     txBps,
		UpdatedAt: time.Now().UTC(),
	}
	h.rateMu.Unlock()
}

// ClearPeerRate zeroes out a disconnected peer's cached live throughput immediately.
func (h *Hub) ClearPeerRate(peerID string) {
	h.rateMu.Lock()
	delete(h.peerRates, peerID)
	h.rateMu.Unlock()
}

// GetPeerRate returns the live bitrate if updated within the last 45 seconds, otherwise zero.
func (h *Hub) GetPeerRate(peerID string) (rxBps, txBps int64) {
	h.rateMu.RLock()
	rate, ok := h.peerRates[peerID]
	h.rateMu.RUnlock()
	if !ok || time.Since(rate.UpdatedAt) > 45*time.Second {
		return 0, 0
	}
	return rate.RxBps, rate.TxBps
}

// AggregateClusterRates sums active live Rx/Tx bitrates across all fresh peer reports.
func (h *Hub) AggregateClusterRates() (totalRxBps, totalTxBps int64) {
	cutoff := time.Now().UTC().Add(-45 * time.Second)
	h.rateMu.RLock()
	defer h.rateMu.RUnlock()
	for _, r := range h.peerRates {
		if r.UpdatedAt.After(cutoff) {
			totalRxBps += r.RxBps
			totalTxBps += r.TxBps
		}
	}
	return totalRxBps, totalTxBps
}

// PruneStalePeerRates garbage-collects idle peer bitrate entries older than maxAge.
func (h *Hub) PruneStalePeerRates(maxAge time.Duration) {
	if maxAge <= 0 {
		maxAge = 90 * time.Second
	}
	cutoff := time.Now().UTC().Add(-maxAge)
	h.rateMu.Lock()
	for id, r := range h.peerRates {
		if r.UpdatedAt.Before(cutoff) {
			delete(h.peerRates, id)
		}
	}
	h.rateMu.Unlock()
}
