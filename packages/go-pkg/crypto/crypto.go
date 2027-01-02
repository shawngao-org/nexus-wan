package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	// User password hashing parameters (64 MiB, 3 iterations)
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 2
	argonKeyLen  uint32 = 32
	argonSaltLen        = 16

	// Vault master key stretching parameters (32 MiB, 2 iterations — runs once at startup)
	vaultArgonTime    uint32 = 2
	vaultArgonMemory  uint32 = 32 * 1024
	vaultArgonThreads uint8  = 2

	maxPasswordBytes = 128
	cipherPrefixV2   = "v2:"
)

var (
	vaultRootSalt = []byte("nexuswan-master-kdf-root-salt-v2")

	// dummyPasswordHash is verified against non-existent usernames to equalize login timing (~64 MiB Argon2id).
	dummyPasswordHashOnce sync.Once
	dummyPasswordHash     string
)

// HashPassword hashes a plaintext password using Argon2id in standard PHC format.
func HashPassword(password string) (string, error) {
	if len(password) == 0 {
		return "", errors.New("password cannot be empty")
	}
	if len(password) > maxPasswordBytes {
		return "", errors.New("password exceeds maximum length (128 bytes)")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// VerifyPassword verifies a plaintext password against an Argon2id PHC string in constant time.
func VerifyPassword(password, encodedHash string) (bool, error) {
	if len(password) > maxPasswordBytes {
		return false, nil
	}
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false, fmt.Errorf("parse argon2 version: %w", err)
	}

	var memory, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeCost, &threads); err != nil {
		return false, fmt.Errorf("parse argon2 params: %w", err)
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, fmt.Errorf("decode salt: %w", err)
	}

	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, fmt.Errorf("decode hash: %w", err)
	}

	computed := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1, nil
}

// DummyVerifyPassword performs a full Argon2id verification against an ephemeral startup hash
// so login attempts for unknown usernames take the same CPU/wall-clock time as valid usernames.
func DummyVerifyPassword(password string) {
	dummyPasswordHashOnce.Do(func() {
		var rnd [24]byte
		_, _ = io.ReadFull(rand.Reader, rnd[:])
		if h, err := HashPassword(hex.EncodeToString(rnd[:])); err == nil {
			dummyPasswordHash = h
		}
	})
	if dummyPasswordHash != "" {
		_, _ = VerifyPassword(password, dummyPasswordHash)
	}
}

// Vault provides Argon2id-stretched, HKDF-separated AES-256-GCM encryption (with context AAD binding)
// and HMAC-SHA256 server-peppered token hashing.
type Vault struct {
	aead      cipher.AEAD
	pepperKey [32]byte
}

func NewVault(masterKey string) (*Vault, error) {
	trimmed := strings.TrimSpace(masterKey)
	if len(trimmed) < 16 {
		return nil, errors.New("master key must be at least 16 characters")
	}

	// 1. Stretch masterKey with Argon2id to defeat offline GPU brute-force even on human-chosen passphrases
	stretchedRoot := argon2.IDKey([]byte(trimmed), vaultRootSalt, vaultArgonTime, vaultArgonMemory, vaultArgonThreads, 32)

	// 2. Derive purpose-isolated subkeys via RFC 5869 HKDF-SHA256
	aeadKey, err := deriveHKDFKey(stretchedRoot, nil, "nexuswan:vault:aes256gcm:v2", 32)
	if err != nil {
		return nil, err
	}
	pepperSlice, err := deriveHKDFKey(stretchedRoot, nil, "nexuswan:vault:token-pepper:v2", 32)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, fmt.Errorf("init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm: %w", err)
	}

	v := &Vault{aead: aead}
	copy(v.pepperKey[:], pepperSlice)
	return v, nil
}

// EncryptWithAAD seals plaintext using AES-256-GCM bound to aad (e.g. "network:<uuid>"), preventing cross-column/row swapping.
func (v *Vault) EncryptWithAAD(plaintext string, aad string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	var aadBytes []byte
	if aad != "" {
		aadBytes = []byte(aad)
	}
	sealed := v.aead.Seal(nonce, nonce, []byte(plaintext), aadBytes)
	return cipherPrefixV2 + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptWithAAD verifies authenticity (including matching aad) and decrypts a v2 AES-256-GCM ciphertext.
func (v *Vault) DecryptWithAAD(ciphertext string, aad string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	if !strings.HasPrefix(ciphertext, cipherPrefixV2) {
		return "", errors.New("unsupported ciphertext version prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, cipherPrefixV2))
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	nonceSize := v.aead.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("ciphertext shorter than nonce")
	}
	var aadBytes []byte
	if aad != "" {
		aadBytes = []byte(aad)
	}
	nonce, payload := raw[:nonceSize], raw[nonceSize:]
	opened, err := v.aead.Open(nil, nonce, payload, aadBytes)
	if err != nil {
		return "", fmt.Errorf("decrypt ciphertext (AAD mismatch or tampered data): %w", err)
	}
	return string(opened), nil
}

func (v *Vault) EncryptString(plaintext string) (string, error) {
	return v.EncryptWithAAD(plaintext, "")
}

func (v *Vault) DecryptString(ciphertext string) (string, error) {
	return v.DecryptWithAAD(ciphertext, "")
}

// HashToken computes an HMAC-SHA256 digest using the HKDF-isolated server pepperKey,
// ensuring database token/redeem-code hashes cannot be offline brute-forced if a DB backup leaks.
func (v *Vault) HashToken(rawToken string) string {
	mac := hmac.New(sha256.New, v.pepperKey[:])
	_, _ = mac.Write([]byte(rawToken))
	return hex.EncodeToString(mac.Sum(nil))
}

// DeriveNodeTokenKeys splits a single NEXUS_NODE_TOKEN via one-way HKDF-SHA256 into:
// 1. lookupID: safe non-secret identifier sent in HTTP Upgrade header for O(1) node routing;
// 2. authPSK: 32-byte secret key NEVER sent on the wire, used solely for mutual X25519 ECDH HMAC authentication.
func DeriveNodeTokenKeys(nodeToken string) (lookupID string, authPSK []byte, err error) {
	trimmed := strings.TrimSpace(nodeToken)
	if len(trimmed) < 16 {
		return "", nil, errors.New("node token too short")
	}
	prk := sha256.Sum256([]byte("nexuswan-nodetoken-prk-v1:" + trimmed))
	idBytes, err := deriveHKDFKey(prk[:], nil, "nexuswan:node:lookup-id:v1", 16)
	if err != nil {
		return "", nil, err
	}
	pskBytes, err := deriveHKDFKey(prk[:], nil, "nexuswan:node:ecdh-psk:v1", 32)
	if err != nil {
		return "", nil, err
	}
	return "nxwid_" + hex.EncodeToString(idBytes), pskBytes, nil
}

// GenerateWireGuardKeyPair creates an RFC 7748 clamped Curve25519 keypair encoded in standard 44-char WireGuard Base64.
func GenerateWireGuardKeyPair() (privateKeyB64 string, publicKeyB64 string, err error) {
	priv, pub, err := generateEphemeralX25519()
	if err != nil {
		return "", "", fmt.Errorf("generate curve25519 keypair: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

// GeneratePresharedKey creates a 256-bit WireGuard PresharedKey in standard Base64.
func GeneratePresharedKey() (string, error) {
	var psk [32]byte
	if _, err := io.ReadFull(rand.Reader, psk[:]); err != nil {
		return "", fmt.Errorf("generate preshared key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(psk[:]), nil
}

// ValidateWireGuardKey checks that keyB64 is a valid 32-byte non-zero Base64 WireGuard key.
func ValidateWireGuardKey(keyB64 string) error {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyB64))
	if err != nil || len(decoded) != 32 {
		return errors.New("WireGuard 密钥必须为有效的 32 字节 Base64 编码字符串")
	}
	allZero := true
	for _, b := range decoded {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return errors.New("WireGuard 密钥不能为全零字节")
	}
	return nil
}

// GeneratePlainRandomToken produces a cryptographically random hex-encoded prefixed token.
func GeneratePlainRandomToken(prefix string, randomBytes int) (string, error) {
	if randomBytes < 16 {
		randomBytes = 24
	}
	buf := make([]byte, randomBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("read random token bytes: %w", err)
	}
	return prefix + hex.EncodeToString(buf), nil
}

// GenerateHumanRedeemCode produces a readable redeem code like "NXW-A7K9-M4P2-X8R3".
func GenerateHumanRedeemCode() (string, error) {
	const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	buf := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("read random code bytes: %w", err)
	}
	chars := make([]byte, 12)
	for i, b := range buf {
		chars[i] = alphabet[int(b)%len(alphabet)]
	}
	return fmt.Sprintf("NXW-%s-%s-%s", string(chars[0:4]), string(chars[4:8]), string(chars[8:12])), nil
}

func NormalizeRedeemCode(code string) string {
	return strings.ToUpper(strings.TrimSpace(code))
}

func SignHMACSHA256(secret, payload string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyHMACSHA256(secret, payload, signatureHex string) bool {
	expected := SignHMACSHA256(secret, payload)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(strings.ToLower(strings.TrimSpace(signatureHex)))) == 1
}

func deriveHKDFKey(secret, salt []byte, info string, length int) ([]byte, error) {
	reader := hkdf.New(sha256.New, secret, salt, []byte(info))
	out := make([]byte, length)
	if _, err := io.ReadFull(reader, out); err != nil {
		return nil, fmt.Errorf("hkdf derive %q: %w", info, err)
	}
	return out, nil
}
