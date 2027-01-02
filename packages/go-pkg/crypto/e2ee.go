package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
)

const (
	handshakeTimestampSkewSec = 300
	handshakeReplayTTLSec     = handshakeTimestampSkewSec*2 + 60
	maxHandshakeReplayEntries = 16384
)

var (
	helloReplayMu   sync.Mutex
	helloReplaySeen = make(map[string]int64)
)

func checkAndRecordClientHelloNonce(lookupID, nonceB64 string, nowSec int64) bool {
	key := lookupID + "|" + nonceB64
	helloReplayMu.Lock()
	defer helloReplayMu.Unlock()

	if exp, exists := helloReplaySeen[key]; exists && exp > nowSec {
		return false
	}
	if len(helloReplaySeen) >= maxHandshakeReplayEntries {
		for k, exp := range helloReplaySeen {
			if exp <= nowSec {
				delete(helloReplaySeen, k)
			}
		}
		// Hard bound fallback: evict one arbitrary entry if still at capacity
		if len(helloReplaySeen) >= maxHandshakeReplayEntries {
			for k := range helloReplaySeen {
				delete(helloReplaySeen, k)
				break
			}
		}
	}
	helloReplaySeen[key] = nowSec + handshakeReplayTTLSec
	return true
}

// JSONFrameConn abstracts *websocket.Conn so this E2EE handshake & transport lives purely in packages/go-pkg/crypto.
type JSONFrameConn interface {
	ReadJSON(v any) error
	WriteJSON(v any) error
}

type E2EEClientHello struct {
	LookupID  string `json:"lookup_id"`
	Ephemeral string `json:"ephemeral_pub"` // 32-byte X25519 public key (Base64)
	Nonce     string `json:"nonce"`         // 16-byte random nonce (Base64)
	Timestamp int64  `json:"ts"`            // UTC unix seconds
	MAC       string `json:"mac"`           // HMAC-SHA256 over transcript using authPSK
}

type E2EEServerHello struct {
	Ephemeral string `json:"ephemeral_pub"` // 32-byte X25519 public key (Base64)
	Nonce     string `json:"nonce"`         // 16-byte random nonce (Base64)
	MAC       string `json:"mac"`           // Mutual HMAC-SHA256 binding both client & server ephemerals
}

// EncryptedFrame wraps every post-handshake WebSocket message in directional AES-256-GCM with monotonic sequence anti-replay.
type EncryptedFrame struct {
	Seq        uint64 `json:"seq"`
	Ciphertext string `json:"ct"`
}

// SessionCipher provides forward-secret, replay-protected directional AEAD transport over untrusted CDNs/proxies.
type SessionCipher struct {
	sendMu   sync.Mutex
	sendAEAD cipher.AEAD
	sendSalt [4]byte
	sendSeq  uint64

	recvMu   sync.Mutex
	recvAEAD cipher.AEAD
	recvSalt [4]byte
	recvSeq  uint64
}

// Seal encrypts plaintext under the outbound directional key using the next monotonic 64-bit sequence counter.
func (sc *SessionCipher) Seal(plaintext []byte) (EncryptedFrame, error) {
	sc.sendMu.Lock()
	defer sc.sendMu.Unlock()

	if sc.sendSeq == math.MaxUint64 {
		return EncryptedFrame{}, errors.New("e2ee session sequence exhausted")
	}
	sc.sendSeq++
	seq := sc.sendSeq

	nonce, aad := buildFrameNonceAndAAD(sc.sendSalt, seq)
	sealed := sc.sendAEAD.Seal(nil, nonce[:], plaintext, aad[:])
	return EncryptedFrame{
		Seq:        seq,
		Ciphertext: base64.StdEncoding.EncodeToString(sealed),
	}, nil
}

// Open verifies exact sequence ordering (defeating replay, drop, and reordering attacks) and decrypts an inbound frame.
func (sc *SessionCipher) Open(frame EncryptedFrame) ([]byte, error) {
	sc.recvMu.Lock()
	defer sc.recvMu.Unlock()

	expected := sc.recvSeq + 1
	if frame.Seq != expected {
		return nil, fmt.Errorf("e2ee sequence mismatch: got %d, expected %d", frame.Seq, expected)
	}
	rawCT, err := base64.StdEncoding.DecodeString(frame.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode e2ee frame: %w", err)
	}

	nonce, aad := buildFrameNonceAndAAD(sc.recvSalt, expected)
	opened, err := sc.recvAEAD.Open(nil, nonce[:], rawCT, aad[:])
	if err != nil {
		return nil, fmt.Errorf("authenticate e2ee frame: %w", err)
	}
	sc.recvSeq = expected
	return opened, nil
}

// ClientPerformE2EEHandshake executes the initiator side of the mutual X25519 ECDH + PSK handshake.
func ClientPerformE2EEHandshake(conn JSONFrameConn, lookupID string, authPSK []byte) (*SessionCipher, error) {
	clientPriv, clientPub, err := generateEphemeralX25519()
	if err != nil {
		return nil, err
	}
	var clientNonce [16]byte
	if _, err := io.ReadFull(rand.Reader, clientNonce[:]); err != nil {
		return nil, err
	}

	pubB64 := base64.StdEncoding.EncodeToString(clientPub)
	nonceB64 := base64.StdEncoding.EncodeToString(clientNonce[:])
	ts := time.Now().UTC().Unix()

	hello := E2EEClientHello{
		LookupID:  lookupID,
		Ephemeral: pubB64,
		Nonce:     nonceB64,
		Timestamp: ts,
		MAC:       computeClientHelloMAC(authPSK, lookupID, pubB64, nonceB64, ts),
	}
	if err := conn.WriteJSON(hello); err != nil {
		return nil, fmt.Errorf("send e2ee client hello: %w", err)
	}

	var serverHello E2EEServerHello
	if err := conn.ReadJSON(&serverHello); err != nil {
		return nil, fmt.Errorf("read e2ee server hello: %w", err)
	}

	expectedServerMAC := computeServerHelloMAC(authPSK, pubB64, serverHello.Ephemeral, nonceB64, serverHello.Nonce)
	if subtle.ConstantTimeCompare([]byte(expectedServerMAC), []byte(serverHello.MAC)) != 1 {
		return nil, errors.New("mutual e2ee server authentication failed (invalid server MAC)")
	}

	serverPub, err := decodeFixedBytes(serverHello.Ephemeral, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid server ephemeral key: %w", err)
	}
	serverNonce, err := decodeFixedBytes(serverHello.Nonce, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid server nonce: %w", err)
	}

	sharedSecret, err := curve25519.X25519(clientPriv[:], serverPub)
	if err != nil {
		return nil, fmt.Errorf("compute x25519 shared secret: %w", err)
	}

	return buildSessionCipher(sharedSecret, authPSK, clientNonce[:], serverNonce, true)
}

// ServerAcceptE2EEHandshake executes the responder side of the mutual X25519 ECDH + PSK handshake.
func ServerAcceptE2EEHandshake(conn JSONFrameConn, expectedLookupID string, authPSK []byte) (*SessionCipher, error) {
	var clientHello E2EEClientHello
	if err := conn.ReadJSON(&clientHello); err != nil {
		return nil, fmt.Errorf("read e2ee client hello: %w", err)
	}
	if clientHello.LookupID != expectedLookupID {
		return nil, errors.New("e2ee lookup_id mismatch")
	}

	nowSec := time.Now().UTC().Unix()
	diff := nowSec - clientHello.Timestamp
	if diff < -handshakeTimestampSkewSec || diff > handshakeTimestampSkewSec {
		return nil, errors.New("e2ee client hello timestamp outside allowed 5-minute window (check NTP clock)")
	}

	expectedClientMAC := computeClientHelloMAC(authPSK, clientHello.LookupID, clientHello.Ephemeral, clientHello.Nonce, clientHello.Timestamp)
	if subtle.ConstantTimeCompare([]byte(expectedClientMAC), []byte(clientHello.MAC)) != 1 {
		return nil, errors.New("e2ee client authentication failed (invalid node token MAC)")
	}

	clientPub, err := decodeFixedBytes(clientHello.Ephemeral, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid client ephemeral key: %w", err)
	}
	clientNonce, err := decodeFixedBytes(clientHello.Nonce, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid client nonce: %w", err)
	}
	if !checkAndRecordClientHelloNonce(expectedLookupID, clientHello.Nonce, nowSec) {
		return nil, errors.New("e2ee client hello replay rejected")
	}

	serverPriv, serverPub, err := generateEphemeralX25519()
	if err != nil {
		return nil, err
	}
	var serverNonce [16]byte
	if _, err := io.ReadFull(rand.Reader, serverNonce[:]); err != nil {
		return nil, err
	}

	sharedSecret, err := curve25519.X25519(serverPriv[:], clientPub)
	if err != nil {
		return nil, fmt.Errorf("compute x25519 shared secret: %w", err)
	}

	serverPubB64 := base64.StdEncoding.EncodeToString(serverPub)
	serverNonceB64 := base64.StdEncoding.EncodeToString(serverNonce[:])
	reply := E2EEServerHello{
		Ephemeral: serverPubB64,
		Nonce:     serverNonceB64,
		MAC:       computeServerHelloMAC(authPSK, clientHello.Ephemeral, serverPubB64, clientHello.Nonce, serverNonceB64),
	}
	if err := conn.WriteJSON(reply); err != nil {
		return nil, fmt.Errorf("send e2ee server hello: %w", err)
	}

	return buildSessionCipher(sharedSecret, authPSK, clientNonce, serverNonce[:], false)
}

func generateEphemeralX25519() ([32]byte, []byte, error) {
	var priv [32]byte
	if _, err := io.ReadFull(rand.Reader, priv[:]); err != nil {
		return priv, nil, err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	return priv, pub, err
}

func buildSessionCipher(ecdhShared, authPSK, clientNonce, serverNonce []byte, isClient bool) (*SessionCipher, error) {
	ikm := make([]byte, 0, len(ecdhShared)+len(authPSK))
	ikm = append(ikm, ecdhShared...)
	ikm = append(ikm, authPSK...)

	transcriptSalt := make([]byte, 0, len(clientNonce)+len(serverNonce))
	transcriptSalt = append(transcriptSalt, clientNonce...)
	transcriptSalt = append(transcriptSalt, serverNonce...)

	c2sMaterial, err := deriveHKDFKey(ikm, transcriptSalt, "nexuswan:e2ee:c2s:aes256gcm:v1", 36)
	if err != nil {
		return nil, err
	}
	s2cMaterial, err := deriveHKDFKey(ikm, transcriptSalt, "nexuswan:e2ee:s2c:aes256gcm:v1", 36)
	if err != nil {
		return nil, err
	}

	c2sAEAD, err := newGCM(c2sMaterial[:32])
	if err != nil {
		return nil, err
	}
	s2cAEAD, err := newGCM(s2cMaterial[:32])
	if err != nil {
		return nil, err
	}

	sc := &SessionCipher{}
	if isClient {
		sc.sendAEAD = c2sAEAD
		copy(sc.sendSalt[:], c2sMaterial[32:36])
		sc.recvAEAD = s2cAEAD
		copy(sc.recvSalt[:], s2cMaterial[32:36])
	} else {
		sc.sendAEAD = s2cAEAD
		copy(sc.sendSalt[:], s2cMaterial[32:36])
		sc.recvAEAD = c2sAEAD
		copy(sc.recvSalt[:], c2sMaterial[32:36])
	}
	return sc, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func buildFrameNonceAndAAD(salt [4]byte, seq uint64) (nonce [12]byte, aad [8]byte) {
	copy(nonce[0:4], salt[:])
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	binary.BigEndian.PutUint64(aad[0:8], seq)
	return nonce, aad
}

func computeClientHelloMAC(psk []byte, lookupID, pubB64, nonceB64 string, ts int64) string {
	mac := hmac.New(sha256.New, psk)
	_, _ = mac.Write([]byte("nexuswan-e2ee-client-hello-v1|" + lookupID + "|" + pubB64 + "|" + nonceB64 + "|" + strconv.FormatInt(ts, 10)))
	return hex.EncodeToString(mac.Sum(nil))
}

func computeServerHelloMAC(psk []byte, clientPubB64, serverPubB64, clientNonceB64, serverNonceB64 string) string {
	mac := hmac.New(sha256.New, psk)
	_, _ = mac.Write([]byte("nexuswan-e2ee-server-hello-v1|" + clientPubB64 + "|" + serverPubB64 + "|" + clientNonceB64 + "|" + serverNonceB64))
	return hex.EncodeToString(mac.Sum(nil))
}

func decodeFixedBytes(b64 string, expectedLen int) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != expectedLen {
		return nil, errors.New("invalid base64 byte length")
	}
	return b, nil
}
