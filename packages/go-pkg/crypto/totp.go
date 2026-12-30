package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
	recoveryAlphabet  = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

var rawBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a 160-bit CSPRNG secret encoded in uppercase unpadded Base32 (RFC 4648).
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate totp secret: %w", err)
	}
	return rawBase32.EncodeToString(buf), nil
}

// BuildOTPAuthURI builds a standard `otpauth://totp/...` URI compatible with Google/Microsoft Authenticator,
// Apple Passwords, 1Password, Bitwarden, and Authy.
func BuildOTPAuthURI(issuer, accountName, secretBase32 string) string {
	cleanIssuer := strings.TrimSpace(issuer)
	if cleanIssuer == "" {
		cleanIssuer = "NexusWAN"
	}
	cleanAccount := strings.TrimSpace(accountName)
	label := url.PathEscape(cleanIssuer + ":" + cleanAccount)

	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(secretBase32)))
	q.Set("issuer", cleanIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")

	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// NormalizeOTPCode strips spaces and hyphens from user-typed TOTP codes.
func NormalizeOTPCode(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if r == ' ' || r == '-' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// VerifyTOTPCode validates a 6-digit RFC 6238 TOTP code within a ±1 time-step skew window (±30s).
// Returns the matched 30s step counter so callers can enforce monotonic replay protection.
func VerifyTOTPCode(secretBase32, rawCode string, now time.Time) (matchedStep int64, valid bool) {
	code := NormalizeOTPCode(rawCode)
	if len(code) != totpDigits {
		return 0, false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}

	key, err := decodeTOTPSecret(secretBase32)
	if err != nil {
		return 0, false
	}

	baseStep := now.UTC().Unix() / totpPeriodSeconds
	// Check current step first, then -1, then +1
	for _, delta := range []int64{0, -1, 1} {
		step := baseStep + delta
		if step < 0 {
			continue
		}
		expected := computeHOTP6(key, uint64(step))
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// GenerateTOTPCodeAt computes the 6-digit TOTP code for a given timestamp.
func GenerateTOTPCodeAt(secretBase32 string, at time.Time) (string, error) {
	key, err := decodeTOTPSecret(secretBase32)
	if err != nil {
		return "", err
	}
	step := at.UTC().Unix() / totpPeriodSeconds
	if step < 0 {
		step = 0
	}
	return computeHOTP6(key, uint64(step)), nil
}

func decodeTOTPSecret(secretBase32 string) ([]byte, error) {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secretBase32), " ", ""))
	normalized = strings.TrimRight(normalized, "=")
	if len(normalized) < 16 {
		return nil, fmt.Errorf("totp secret too short")
	}
	return rawBase32.DecodeString(normalized)
}

func computeHOTP6(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	otp := binCode % 1_000_000
	return fmt.Sprintf("%06d", otp)
}

// GenerateRecoveryCodes creates human-friendly `XXXX-XXXX` one-time backup codes (40 bits entropy each).
func GenerateRecoveryCodes(count int) ([]string, error) {
	if count <= 0 {
		count = 8
	}
	codes := make([]string, 0, count)
	seen := make(map[string]struct{}, count)
	buf := make([]byte, 8)

	for len(codes) < count {
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate recovery code: %w", err)
		}
		var sb strings.Builder
		sb.Grow(9)
		for i := 0; i < 8; i++ {
			if i == 4 {
				sb.WriteByte('-')
			}
			sb.WriteByte(recoveryAlphabet[int(buf[i])%len(recoveryAlphabet)])
		}
		formatted := sb.String()
		if _, dup := seen[formatted]; dup {
			continue
		}
		seen[formatted] = struct{}{}
		codes = append(codes, formatted)
	}
	return codes, nil
}

// NormalizeRecoveryCode canonicalizes user input (e.g. `abcd-efgh` -> `ABCDEFGH`) prior to token hashing.
func NormalizeRecoveryCode(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		if r == '-' || r == ' ' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
