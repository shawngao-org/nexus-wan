package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/nexuswan/nexuswan/packages/go-pkg/crypto"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
)

const (
	desiredSnapshotFilename = "desired_state.enc"
	pendingTrafficFilename  = "pending_traffic.enc"
	aadDesiredSnapshot      = "agent:desired_state:v2"
	aadPendingTraffic       = "agent:pending_traffic:v2"
	maxBufferedPeers        = 10000
)

// Store manages local AES-256-GCM encrypted persistence for offline autonomy and unacknowledged traffic deltas.
type Store struct {
	dir   string
	vault *crypto.Vault

	snapshotMu sync.Mutex

	trafficMu      sync.Mutex
	pendingTraffic map[string]protocol.PeerTrafficDelta
}

func NewStore(dir string, nodeToken string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create agent state directory %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)
	vault, err := crypto.NewVault(nodeToken)
	if err != nil {
		return nil, fmt.Errorf("init local snapshot vault: %w", err)
	}
	s := &Store{
		dir:            dir,
		vault:          vault,
		pendingTraffic: make(map[string]protocol.PeerTrafficDelta),
	}
	if err := s.loadPersistedTraffic(); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Corrupted or stale pending_traffic.enc should not block agent boot
		_ = os.Remove(filepath.Join(dir, pendingTrafficFilename))
	}
	return s, nil
}

// SaveDesiredState atomically encrypts and persists DesiredNodeState (protecting gateway private keys & PSKs at rest).
func (s *Store) SaveDesiredState(state *protocol.DesiredNodeState) error {
	if state == nil {
		return nil
	}
	s.snapshotMu.Lock()
	defer s.snapshotMu.Unlock()

	rawJSON, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("marshal desired state: %w", err)
	}
	return s.writeEncryptedFileAtomic(filepath.Join(s.dir, desiredSnapshotFilename), aadDesiredSnapshot, rawJSON)
}

// LoadDesiredState decrypts and restores the last cached DesiredNodeState for cold-start offline autonomy.
func (s *Store) LoadDesiredState() (*protocol.DesiredNodeState, error) {
	s.snapshotMu.Lock()
	defer s.snapshotMu.Unlock()

	plain, err := s.readEncryptedFile(filepath.Join(s.dir, desiredSnapshotFilename), aadDesiredSnapshot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var state protocol.DesiredNodeState
	if err := json.Unmarshal(plain, &state); err != nil {
		return nil, fmt.Errorf("unmarshal cached desired state: %w", err)
	}
	return &state, nil
}

// BufferTrafficDeltas merges newly sampled monotonic peer byte deltas into the pending buffer.
func (s *Store) BufferTrafficDeltas(items []protocol.PeerTrafficDelta) {
	if len(items) == 0 {
		return
	}
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()

	for _, item := range items {
		if item.PeerID == "" {
			continue
		}
		existing, ok := s.pendingTraffic[item.PeerID]
		if !ok {
			if len(s.pendingTraffic) >= maxBufferedPeers {
				continue
			}
			s.pendingTraffic[item.PeerID] = item
			continue
		}

		existing.RxDeltaBytes += item.RxDeltaBytes
		existing.TxDeltaBytes += item.TxDeltaBytes
		existing.RxBps = item.RxBps
		existing.TxBps = item.TxBps
		if item.LastEndpoint != "" {
			existing.LastEndpoint = item.LastEndpoint
		}
		if item.LastHandshakeAt != nil && (existing.LastHandshakeAt == nil || item.LastHandshakeAt.After(*existing.LastHandshakeAt)) {
			existing.LastHandshakeAt = item.LastHandshakeAt
		}
		s.pendingTraffic[item.PeerID] = existing
	}
}

// PopTrafficBatch atomically extracts all buffered peer traffic deltas as a single batch for transmission.
// If transmission fails, caller calls RequeueFailedBatch to merge them back without losing a single byte.
func (s *Store) PopTrafficBatch() *protocol.AgentTrafficBatchPayload {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()

	if len(s.pendingTraffic) == 0 {
		return nil
	}
	items := make([]protocol.PeerTrafficDelta, 0, len(s.pendingTraffic))
	for _, v := range s.pendingTraffic {
		items = append(items, v)
	}
	s.pendingTraffic = make(map[string]protocol.PeerTrafficDelta)

	return &protocol.AgentTrafficBatchPayload{
		BatchID:   "batch_" + uuid.NewString(),
		SampledAt: time.Now().UTC(),
		Items:     items,
	}
}

// RequeueFailedBatch restores an unsent batch back into the pending buffer when WebSocket write drops mid-flight.
func (s *Store) RequeueFailedBatch(batch *protocol.AgentTrafficBatchPayload) {
	if batch == nil || len(batch.Items) == 0 {
		return
	}
	s.BufferTrafficDeltas(batch.Items)
}

// PersistPendingTraffic writes any unacknowledged traffic deltas encrypted to disk before shutdown.
func (s *Store) PersistPendingTraffic() error {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()

	targetPath := filepath.Join(s.dir, pendingTrafficFilename)
	if len(s.pendingTraffic) == 0 {
		_ = os.Remove(targetPath)
		return nil
	}
	items := make([]protocol.PeerTrafficDelta, 0, len(s.pendingTraffic))
	for _, item := range s.pendingTraffic {
		items = append(items, item)
	}
	rawJSON, err := json.Marshal(items)
	if err != nil {
		return err
	}
	return s.writeEncryptedFileAtomic(targetPath, aadPendingTraffic, rawJSON)
}

// ClearPersistedTrafficFile removes pending_traffic.enc once buffered deltas have been delivered to Control Plane.
func (s *Store) ClearPersistedTrafficFile() {
	s.trafficMu.Lock()
	empty := len(s.pendingTraffic) == 0
	s.trafficMu.Unlock()
	if empty {
		_ = os.Remove(filepath.Join(s.dir, pendingTrafficFilename))
	}
}

func (s *Store) loadPersistedTraffic() error {
	targetPath := filepath.Join(s.dir, pendingTrafficFilename)
	plain, err := s.readEncryptedFile(targetPath, aadPendingTraffic)
	if err != nil {
		return err
	}
	var items []protocol.PeerTrafficDelta
	if err := json.Unmarshal(plain, &items); err != nil {
		return err
	}
	s.BufferTrafficDeltas(items)
	return nil
}

func (s *Store) writeEncryptedFileAtomic(destPath string, aad string, plaintext []byte) error {
	ciphertext, err := s.vault.EncryptWithAAD(string(plaintext), aad)
	if err != nil {
		return err
	}
	tmpPath := destPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	if _, err := f.Write([]byte(ciphertext)); err != nil {
		_ = f.Close()
		return err
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, destPath)
}

func (s *Store) readEncryptedFile(srcPath string, aad string) ([]byte, error) {
	encBytes, err := os.ReadFile(srcPath)
	if err != nil {
		return nil, err
	}
	opened, err := s.vault.DecryptWithAAD(string(encBytes), aad)
	if err != nil {
		return nil, err
	}
	return []byte(opened), nil
}
