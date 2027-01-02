package crypto

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	COSEAlgES256 = -7   // ECDSA w/ SHA-256 on P-256
	COSEAlgEdDSA = -8   // Ed25519
	COSEAlgRS256 = -257 // RSASSA-PKCS1-v1_5 w/ SHA-256

	authFlagUserPresent    byte = 0x01
	authFlagUserVerified   byte = 0x04
	authFlagBackupEligible byte = 0x08
	authFlagBackupState    byte = 0x10
	authFlagAttestedCred   byte = 0x40

	maxCBORInputBytes = 65536
	maxCBORDepth      = 10
)

// EncodeBase64URL encodes raw bytes into unpadded URL-safe Base64 (WebAuthn standard binary representation).
func EncodeBase64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeBase64URL decodes both unpadded and padded URL-safe (or standard) Base64 strings sent by browser authenticators.
func DecodeBase64URL(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	trimmed = strings.TrimRight(trimmed, "=")
	trimmed = strings.NewReplacer("+", "-", "/", "_").Replace(trimmed)
	return base64.RawURLEncoding.DecodeString(trimmed)
}

// GenerateWebAuthnChallenge generates a 32-byte (256-bit) random WebAuthn challenge encoded as base64url.
func GenerateWebAuthnChallenge() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate webauthn challenge: %w", err)
	}
	return EncodeBase64URL(buf), nil
}

type webauthnClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// VerifyWebAuthnClientData validates WebAuthn `clientDataJSON` against expected ceremony type, challenge, and origin.
func VerifyWebAuthnClientData(rawClientData []byte, expectedType, expectedChallengeB64URL, expectedOrigin string) error {
	if len(rawClientData) == 0 || len(rawClientData) > 16384 {
		return errors.New("invalid clientDataJSON length")
	}
	var cd webauthnClientData
	if err := json.Unmarshal(rawClientData, &cd); err != nil {
		return fmt.Errorf("decode clientDataJSON: %w", err)
	}
	if cd.CrossOrigin {
		return errors.New("cross-origin webauthn ceremony is forbidden")
	}
	if cd.Type != expectedType {
		return fmt.Errorf("unexpected clientData type %q", cd.Type)
	}

	gotChallengeBytes, err := DecodeBase64URL(cd.Challenge)
	if err != nil {
		return errors.New("malformed challenge in clientDataJSON")
	}
	wantChallengeBytes, err := DecodeBase64URL(expectedChallengeB64URL)
	if err != nil {
		return errors.New("malformed expected challenge")
	}
	if subtle.ConstantTimeCompare(gotChallengeBytes, wantChallengeBytes) != 1 {
		return errors.New("webauthn challenge mismatch")
	}

	normGotOrigin := strings.TrimRight(strings.TrimSpace(cd.Origin), "/")
	normWantOrigin := strings.TrimRight(strings.TrimSpace(expectedOrigin), "/")
	if !strings.EqualFold(normGotOrigin, normWantOrigin) {
		return fmt.Errorf("webauthn origin mismatch: got %q, expected %q", normGotOrigin, normWantOrigin)
	}
	return nil
}

// ParsedRegistrationAttestation holds verified credential material extracted from a WebAuthn registration ceremony.
type ParsedRegistrationAttestation struct {
	CredentialIDB64URL string
	PublicKeyCOSEB64   string
	Algorithm          int
	SignCount          uint32
	UserVerified       bool
	BackupEligible     bool
	BackupState        bool
}

// VerifyRegistrationAttestation parses CBOR `attestationObject`, verifies `rpIdHash` and presence flags,
// and validates the attested COSE public key (`ES256`, `EdDSA`, or `RS256`).
func VerifyRegistrationAttestation(
	rawClientData []byte,
	rawAttestationObject []byte,
	expectedChallengeB64URL string,
	expectedOrigin string,
	expectedRPID string,
) (*ParsedRegistrationAttestation, error) {
	if err := VerifyWebAuthnClientData(rawClientData, "webauthn.create", expectedChallengeB64URL, expectedOrigin); err != nil {
		return nil, err
	}
	if len(rawAttestationObject) == 0 || len(rawAttestationObject) > maxCBORInputBytes {
		return nil, errors.New("invalid attestationObject size")
	}

	val, _, err := decodeCBOR(rawAttestationObject, 0)
	if err != nil {
		return nil, fmt.Errorf("parse attestationObject CBOR: %w", err)
	}
	attMap, ok := val.(map[any]any)
	if !ok {
		return nil, errors.New("attestationObject is not a CBOR map")
	}
	authData, ok := attMap["authData"].([]byte)
	if !ok || len(authData) < 55 {
		return nil, errors.New("attestationObject missing valid authData")
	}

	if err := verifyRPIDHashAndPresence(authData, expectedRPID); err != nil {
		return nil, err
	}

	flags := authData[32]
	if (flags & authFlagAttestedCred) == 0 {
		return nil, errors.New("authenticatorData missing attested credential flag")
	}
	signCount := binary.BigEndian.Uint32(authData[33:37])

	// Bytes 37..53 = AAGUID (16 bytes), Bytes 53..55 = credentialIdLength (uint16 BE)
	credIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credIDLen <= 0 || credIDLen > 1024 || len(authData) < 55+credIDLen+3 {
		return nil, errors.New("invalid credentialId length in authenticatorData")
	}
	credID := authData[55 : 55+credIDLen]
	coseTail := authData[55+credIDLen:]

	coseItem, consumed, err := decodeCBOR(coseTail, 0)
	if err != nil || consumed <= 0 {
		return nil, fmt.Errorf("decode attested COSE public key: %w", err)
	}
	coseKeyRaw := coseTail[:consumed]

	alg, _, err := parseCOSEPublicKey(coseItem)
	if err != nil {
		return nil, err
	}

	return &ParsedRegistrationAttestation{
		CredentialIDB64URL: EncodeBase64URL(credID),
		PublicKeyCOSEB64:   EncodeBase64URL(coseKeyRaw),
		Algorithm:          alg,
		SignCount:          signCount,
		UserVerified:       (flags & authFlagUserVerified) != 0,
		BackupEligible:     (flags & authFlagBackupEligible) != 0,
		BackupState:        (flags & authFlagBackupState) != 0,
	}, nil
}

// ParsedAssertionResult holds verified counter & flags from a WebAuthn login assertion.
type ParsedAssertionResult struct {
	SignCount      uint32
	UserVerified   bool
	BackupEligible bool
	BackupState    bool
}

// VerifyLoginAssertion verifies a WebAuthn `navigator.credentials.get` assertion signature against stored COSE public key.
func VerifyLoginAssertion(
	rawClientData []byte,
	rawAuthenticatorData []byte,
	rawSignature []byte,
	storedPublicKeyCOSEB64 string,
	expectedChallengeB64URL string,
	expectedOrigin string,
	expectedRPID string,
) (*ParsedAssertionResult, error) {
	if err := VerifyWebAuthnClientData(rawClientData, "webauthn.get", expectedChallengeB64URL, expectedOrigin); err != nil {
		return nil, err
	}
	if err := verifyRPIDHashAndPresence(rawAuthenticatorData, expectedRPID); err != nil {
		return nil, err
	}
	if len(rawSignature) == 0 || len(rawSignature) > 1024 {
		return nil, errors.New("invalid assertion signature size")
	}

	coseBytes, err := DecodeBase64URL(storedPublicKeyCOSEB64)
	if err != nil {
		return nil, fmt.Errorf("decode stored COSE key: %w", err)
	}
	coseItem, _, err := decodeCBOR(coseBytes, 0)
	if err != nil {
		return nil, fmt.Errorf("parse stored COSE key: %w", err)
	}
	alg, pubKey, err := parseCOSEPublicKey(coseItem)
	if err != nil {
		return nil, err
	}

	clientDataHash := sha256.Sum256(rawClientData)
	signedPayload := make([]byte, 0, len(rawAuthenticatorData)+len(clientDataHash))
	signedPayload = append(signedPayload, rawAuthenticatorData...)
	signedPayload = append(signedPayload, clientDataHash[:]...)

	switch alg {
	case COSEAlgES256:
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("internal COSE key type mismatch for ES256")
		}
		digest := sha256.Sum256(signedPayload)
		if !ecdsa.VerifyASN1(ecPub, digest[:], rawSignature) {
			return nil, errors.New("ES256 passkey signature verification failed")
		}

	case COSEAlgEdDSA:
		edPub, ok := pubKey.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("internal COSE key type mismatch for EdDSA")
		}
		if !ed25519.Verify(edPub, signedPayload, rawSignature) {
			return nil, errors.New("EdDSA passkey signature verification failed")
		}

	case COSEAlgRS256:
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("internal COSE key type mismatch for RS256")
		}
		digest := sha256.Sum256(signedPayload)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], rawSignature); err != nil {
			return nil, errors.New("RS256 passkey signature verification failed")
		}

	default:
		return nil, fmt.Errorf("unsupported COSE algorithm %d", alg)
	}

	flags := rawAuthenticatorData[32]
	signCount := binary.BigEndian.Uint32(rawAuthenticatorData[33:37])

	return &ParsedAssertionResult{
		SignCount:      signCount,
		UserVerified:   (flags & authFlagUserVerified) != 0,
		BackupEligible: (flags & authFlagBackupEligible) != 0,
		BackupState:    (flags & authFlagBackupState) != 0,
	}, nil
}

func verifyRPIDHashAndPresence(authData []byte, expectedRPID string) error {
	if len(authData) < 37 {
		return errors.New("authenticatorData shorter than 37 bytes")
	}
	wantHash := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(expectedRPID))))
	if subtle.ConstantTimeCompare(authData[:32], wantHash[:]) != 1 {
		return errors.New("authenticatorData rpIdHash mismatch")
	}
	flags := authData[32]
	if (flags & authFlagUserPresent) == 0 {
		return errors.New("authenticator user presence flag not asserted")
	}
	return nil
}

func parseCOSEPublicKey(item any) (int, any, error) {
	m, ok := item.(map[any]any)
	if !ok {
		return 0, nil, errors.New("COSE key is not a map")
	}
	kty, ok1 := coseIntField(m, 1)
	alg, ok2 := coseIntField(m, 3)
	if !ok1 || !ok2 {
		return 0, nil, errors.New("COSE key missing kty or alg")
	}

	switch alg {
	case COSEAlgES256:
		crv, _ := coseIntField(m, -1)
		xBytes, okX := coseBytesField(m, -2)
		yBytes, okY := coseBytesField(m, -3)
		if kty != 2 || crv != 1 || !okX || !okY || len(xBytes) != 32 || len(yBytes) != 32 {
			return 0, nil, errors.New("invalid P-256 COSE key parameters")
		}
		uncompressed := make([]byte, 65)
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], xBytes)
		copy(uncompressed[33:65], yBytes)
		// Validate point lies on NIST P-256 curve via stdlib crypto/ecdh
		if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
			return 0, nil, fmt.Errorf("invalid P-256 curve point: %w", err)
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
		return COSEAlgES256, pub, nil

	case COSEAlgEdDSA:
		crv, _ := coseIntField(m, -1)
		xBytes, okX := coseBytesField(m, -2)
		if kty != 1 || crv != 6 || !okX || len(xBytes) != ed25519.PublicKeySize {
			return 0, nil, errors.New("invalid Ed25519 COSE key parameters")
		}
		pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(pub, xBytes)
		return COSEAlgEdDSA, pub, nil

	case COSEAlgRS256:
		nBytes, okN := coseBytesField(m, -1)
		eBytes, okE := coseBytesField(m, -2)
		if kty != 3 || !okN || !okE || len(nBytes) < 256 || len(eBytes) == 0 || len(eBytes) > 8 {
			return 0, nil, errors.New("invalid RSA COSE key parameters (minimum 2048-bit modulus required)")
		}
		eBig := new(big.Int).SetBytes(eBytes)
		if !eBig.IsInt64() || eBig.Int64() < 3 || eBig.Bit(0) == 0 {
			return 0, nil, errors.New("invalid RSA public exponent")
		}
		pub := &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(eBig.Int64()),
		}
		return COSEAlgRS256, pub, nil

	default:
		return 0, nil, fmt.Errorf("unsupported COSE public key algorithm %d", alg)
	}
}

func coseIntField(m map[any]any, key int64) (int, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	iv, ok := v.(int64)
	if !ok {
		return 0, false
	}
	return int(iv), true
}

func coseBytesField(m map[any]any, key int64) ([]byte, bool) {
	v, ok := m[key]
	if !ok {
		return nil, false
	}
	bv, ok := v.([]byte)
	return bv, ok
}

// ============================================================================
// Bounds-Checked RFC 8949 CBOR Decoder (WebAuthn Attestation & COSE Subset)
// ============================================================================

func decodeCBOR(data []byte, depth int) (any, int, error) {
	if depth > maxCBORDepth {
		return nil, 0, errors.New("CBOR nesting depth exceeded")
	}
	if len(data) == 0 {
		return nil, 0, errors.New("unexpected end of CBOR input")
	}

	initial := data[0]
	major := initial >> 5
	addInfo := initial & 0x1f

	// Indefinite-length array or map support
	if addInfo == 31 {
		switch major {
		case 4:
			offset := 1
			var arr []any
			for {
				if offset >= len(data) {
					return nil, 0, errors.New("unterminated indefinite CBOR array")
				}
				if data[offset] == 0xff {
					return arr, offset + 1, nil
				}
				elem, n, err := decodeCBOR(data[offset:], depth+1)
				if err != nil {
					return nil, 0, err
				}
				arr = append(arr, elem)
				offset += n
			}
		case 5:
			offset := 1
			mp := make(map[any]any)
			for {
				if offset >= len(data) {
					return nil, 0, errors.New("unterminated indefinite CBOR map")
				}
				if data[offset] == 0xff {
					return mp, offset + 1, nil
				}
				k, nk, err := decodeCBOR(data[offset:], depth+1)
				if err != nil {
					return nil, 0, err
				}
				offset += nk
				v, nv, err := decodeCBOR(data[offset:], depth+1)
				if err != nil {
					return nil, 0, err
				}
				offset += nv
				if isComparableKey(k) {
					mp[k] = v
				}
			}
		default:
			return nil, 0, errors.New("unsupported indefinite CBOR major type")
		}
	}

	arg, hdrLen, err := readCBORArg(data, addInfo)
	if err != nil {
		return nil, 0, err
	}

	switch major {
	case 0: // Unsigned int
		if arg > 0x7fffffffffffffff {
			return nil, 0, errors.New("CBOR uint64 overflow")
		}
		return int64(arg), hdrLen, nil

	case 1: // Negative int (-1 - arg)
		if arg > 0x7fffffffffffffff {
			return nil, 0, errors.New("CBOR negative int overflow")
		}
		return -1 - int64(arg), hdrLen, nil

	case 2: // Byte string
		if arg > uint64(len(data)-hdrLen) {
			return nil, 0, errors.New("CBOR byte string truncated")
		}
		end := hdrLen + int(arg)
		out := make([]byte, int(arg))
		copy(out, data[hdrLen:end])
		return out, end, nil

	case 3: // Text string
		if arg > uint64(len(data)-hdrLen) {
			return nil, 0, errors.New("CBOR text string truncated")
		}
		end := hdrLen + int(arg)
		return string(data[hdrLen:end]), end, nil

	case 4: // Array
		rem := len(data) - hdrLen
		if arg > uint64(rem) {
			return nil, 0, errors.New("CBOR array count exceeds buffer")
		}
		count := int(arg)
		arr := make([]any, 0, count)
		offset := hdrLen
		for i := 0; i < count; i++ {
			elem, n, err := decodeCBOR(data[offset:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			arr = append(arr, elem)
			offset += n
		}
		return arr, offset, nil

	case 5: // Map
		rem := len(data) - hdrLen
		if arg > uint64(rem/2+1) {
			return nil, 0, errors.New("CBOR map count exceeds buffer")
		}
		count := int(arg)
		mp := make(map[any]any, count)
		offset := hdrLen
		for i := 0; i < count; i++ {
			k, nk, err := decodeCBOR(data[offset:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			offset += nk
			v, nv, err := decodeCBOR(data[offset:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			offset += nv
			if isComparableKey(k) {
				mp[k] = v
			}
		}
		return mp, offset, nil

	case 6: // Semantic tag: unwrap inner value
		inner, n, err := decodeCBOR(data[hdrLen:], depth+1)
		if err != nil {
			return nil, 0, err
		}
		return inner, hdrLen + n, nil

	case 7: // Booleans, null, floats
		switch addInfo {
		case 20:
			return false, 1, nil
		case 21:
			return true, 1, nil
		case 22, 23:
			return nil, 1, nil
		default:
			return nil, hdrLen, nil
		}

	default:
		return nil, 0, fmt.Errorf("unknown CBOR major type %d", major)
	}
}

func readCBORArg(data []byte, addInfo byte) (uint64, int, error) {
	switch {
	case addInfo < 24:
		return uint64(addInfo), 1, nil
	case addInfo == 24:
		if len(data) < 2 {
			return 0, 0, errors.New("truncated CBOR 1-byte argument")
		}
		return uint64(data[1]), 2, nil
	case addInfo == 25:
		if len(data) < 3 {
			return 0, 0, errors.New("truncated CBOR 2-byte argument")
		}
		return uint64(binary.BigEndian.Uint16(data[1:3])), 3, nil
	case addInfo == 26:
		if len(data) < 5 {
			return 0, 0, errors.New("truncated CBOR 4-byte argument")
		}
		return uint64(binary.BigEndian.Uint32(data[1:5])), 5, nil
	case addInfo == 27:
		if len(data) < 9 {
			return 0, 0, errors.New("truncated CBOR 8-byte argument")
		}
		return binary.BigEndian.Uint64(data[1:9]), 9, nil
	default:
		return 0, 0, fmt.Errorf("invalid CBOR additional info %d", addInfo)
	}
}

func isComparableKey(k any) bool {
	switch k.(type) {
	case int64, string, bool:
		return true
	default:
		return false
	}
}
