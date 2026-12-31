package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	"go4.org/mem"
	"tailscale.com/types/key"
)

// GenerateSelfSignedDERPCert generates an ECDSA P-256 self-signed TLS certificate (valid 365 days
// for macOS/iOS NetworkExtension compliance) along with its raw DER SHA-256 hex digest for
// Tailscale DERPNode CertName ("sha256-raw:<hex>") pinning.
func GenerateSelfSignedDERPCert(hostOrEndpoint string) (certPEM string, keyPEM string, certSHA256Hex string, expiresAt time.Time, err error) {
	host := strings.TrimSpace(hostOrEndpoint)
	if h, _, splitErr := net.SplitHostPort(host); splitErr == nil && h != "" {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		host = "derp.nexuswan.internal"
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", time.Time{}, fmt.Errorf("generate derp ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", "", time.Time{}, fmt.Errorf("generate derp cert serial: %w", err)
	}

	now := time.Now().UTC()
	notBefore := now.Add(-1 * time.Hour)
	notAfter := now.AddDate(1, 0, 0) // 365 days (Apple TLS stacks reject >398 days)

	tmpl := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"NexusWAN Edge DERP"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", "", time.Time{}, fmt.Errorf("create derp x509 cert: %w", err)
	}

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", "", time.Time{}, fmt.Errorf("marshal derp ec key: %w", err)
	}

	certBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	sum := sha256.Sum256(derBytes)

	return string(certBlock), string(keyBlock), hex.EncodeToString(sum[:]), notAfter, nil
}

// ParseDERPCertInfo extracts the raw DER SHA-256 hex digest and NotAfter timestamp from a PEM certificate.
func ParseDERPCertInfo(certPEM string) (certSHA256Hex string, expiresAt time.Time, err error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if block == nil || len(block.Bytes) == 0 {
		return "", time.Time{}, errors.New("invalid PEM certificate")
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("parse x509 certificate: %w", err)
	}
	sum := sha256.Sum256(parsed.Raw)
	return hex.EncodeToString(sum[:]), parsed.NotAfter.UTC(), nil
}

// NodePublicToBase64 encodes a Tailscale 32-byte Curve25519 NodePublic key into standard 44-char WireGuard Base64.
func NodePublicToBase64(k key.NodePublic) string {
	if k.IsZero() {
		return ""
	}
	raw := k.Raw32()
	return base64.StdEncoding.EncodeToString(raw[:])
}

// NodePublicFromBase64 decodes a 44-char Base64 Curve25519 public key (or "nodekey:<hex>" fallback) into key.NodePublic.
func NodePublicFromBase64(s string) (key.NodePublic, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return key.NodePublic{}, errors.New("empty node public key")
	}
	if strings.HasPrefix(trimmed, "nodekey:") {
		var np key.NodePublic
		if err := np.UnmarshalText([]byte(trimmed)); err != nil {
			return key.NodePublic{}, err
		}
		return np, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(decoded) != 32 {
		return key.NodePublic{}, errors.New("invalid 32-byte base64 node public key")
	}
	return key.NodePublicFromRaw32(mem.B(decoded)), nil
}

// NodePrivateFromBase64 converts a 44-char Base64 Curve25519 private key into a Tailscale key.NodePrivate.
func NodePrivateFromBase64(s string) (key.NodePrivate, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(decoded) != 32 {
		return key.NodePrivate{}, errors.New("invalid 32-byte base64 node private key")
	}
	return key.NodePrivateFromRaw32(mem.B(decoded)), nil
}
