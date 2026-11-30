package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	aes256KeySize = 32
	totpPeriodSec = 30
	totpDigits    = 6
	totpSecretLen = 20
	shortIDMaxLen = 8
)

// DeriveKey derives a 32-byte AES-256 key from a non-empty master secret using SHA-256.
func DeriveKey(masterSecret string) ([]byte, error) {
	if masterSecret == "" {
		return nil, errors.New("crypto: master secret must not be empty")
	}
	sum := sha256.Sum256([]byte(masterSecret))
	key := make([]byte, aes256KeySize)
	copy(key, sum[:])
	return key, nil
}

// EncryptAESGCM encrypts plaintext using AES-256-GCM with a random 12-byte nonce
// prepended to the ciphertext and returns standard base64 encoding.
func EncryptAESGCM(key []byte, plaintext []byte) (string, error) {
	if len(key) != aes256KeySize {
		return "", fmt.Errorf("crypto: AES-256 key must be %d bytes, got %d", aes256KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("crypto: create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("crypto: create GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	buf := make([]byte, nonceSize, nonceSize+len(plaintext)+gcm.Overhead())
	if _, err := io.ReadFull(rand.Reader, buf[:nonceSize]); err != nil {
		return "", fmt.Errorf("crypto: generate nonce: %w", err)
	}
	sealed := gcm.Seal(buf, buf[:nonceSize], plaintext, nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptAESGCM decodes a base64-encoded nonce+ciphertext payload and decrypts it using AES-256-GCM.
func DecryptAESGCM(key []byte, ciphertextB64 string) ([]byte, error) {
	if len(key) != aes256KeySize {
		return nil, fmt.Errorf("crypto: AES-256 key must be %d bytes, got %d", aes256KeySize, len(key))
	}
	raw, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, fmt.Errorf("crypto: decode base64 ciphertext: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: create GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return nil, errors.New("crypto: ciphertext shorter than nonce")
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("crypto: decrypt AES-GCM: %w", err)
	}
	if plaintext == nil {
		plaintext = []byte{}
	}
	return plaintext, nil
}

// HashToken returns the lowercase 64-character hex SHA-256 digest of token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// RandomToken generates byteLen cryptographically random bytes and returns them as lowercase hex.
func RandomToken(byteLen int) (string, error) {
	if byteLen <= 0 {
		return "", fmt.Errorf("crypto: byteLen must be positive, got %d", byteLen)
	}
	buf := make([]byte, byteLen)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("crypto: read random bytes: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// HashPassword hashes a non-empty password (up to 72 bytes) using bcrypt.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("crypto: password must not be empty")
	}
	if len(password) > 72 {
		return "", errors.New("crypto: password exceeds 72-byte bcrypt limit")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("crypto: hash password: %w", err)
	}
	return string(hash), nil
}

// VerifyPassword verifies a plaintext password against a bcrypt hash.
func VerifyPassword(password, hash string) bool {
	if password == "" || len(password) > 72 || hash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// GenerateTOTPSecret generates a 20-byte random secret encoded as unpadded base32.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, totpSecretLen)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("crypto: generate TOTP secret: %w", err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

// BuildOTPAuthURI builds an otpauth://totp/ provisioning URI compatible with standard authenticator apps.
func BuildOTPAuthURI(issuer, account, secret string) string {
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprintf("%d", totpDigits))
	q.Set("period", fmt.Sprintf("%d", totpPeriodSec))

	return fmt.Sprintf("otpauth://totp/%s:%s?%s",
		url.PathEscape(issuer),
		url.PathEscape(account),
		q.Encode(),
	)
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	normalized := strings.ReplaceAll(strings.TrimSpace(secret), " ", "")
	normalized = strings.ToUpper(normalized)
	normalized = strings.TrimRight(normalized, "=")
	if normalized == "" {
		return nil, errors.New("crypto: empty TOTP secret")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalized)
	if err != nil {
		return nil, fmt.Errorf("crypto: decode base32 TOTP secret: %w", err)
	}
	if len(key) == 0 {
		return nil, errors.New("crypto: decoded TOTP secret is empty")
	}
	return key, nil
}

func hotpSHA1(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	return fmt.Sprintf("%06d", binCode%1_000_000)
}

// GenerateTOTPCode computes the 6-digit RFC 6238 HMAC-SHA1 TOTP code at the given timestamp.
func GenerateTOTPCode(secret string, now time.Time) (string, error) {
	unixSec := now.Unix()
	if unixSec < 0 {
		return "", errors.New("crypto: negative unix timestamp")
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	counter := uint64(unixSec) / totpPeriodSec
	return hotpSHA1(key, counter), nil
}

// ValidateTOTPCode validates a 6-digit RFC 6238 TOTP code against a base32 secret allowing ±1 step skew.
func ValidateTOTPCode(secret, code string, now time.Time) bool {
	_, ok := ValidateTOTPCodeAfter(secret, code, now, -1)
	return ok
}

// ValidateTOTPCodeAfter validates a 6-digit RFC 6238 TOTP code allowing ±1 step skew
// while rejecting any time step <= lastAcceptedStep (RFC 6238 §5.2 replay protection).
func ValidateTOTPCodeAfter(secret, code string, now time.Time, lastAcceptedStep int64) (int64, bool) {
	unixSec := now.Unix()
	if unixSec < 0 || len(code) != totpDigits {
		return 0, false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return 0, false
	}

	counter := uint64(unixSec) / totpPeriodSec
	matched := false
	var matchedStep int64
	for _, delta := range []int64{-1, 0, 1} {
		if counter == 0 && delta < 0 {
			continue
		}
		var stepCounter uint64
		if delta < 0 {
			stepCounter = counter - uint64(-delta)
		} else {
			stepCounter = counter + uint64(delta)
		}
		stepInt := int64(stepCounter)
		expected := hotpSHA1(key, stepCounter)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 && stepInt > lastAcceptedStep {
			matched = true
			matchedStep = stepInt
		}
	}
	return matchedStep, matched
}

// GenerateRealityKeypair generates an X25519 keypair encoded with base64.RawURLEncoding
// matching sing-box and s-ui Reality key formats.
func GenerateRealityKeypair() (privateKey, publicKey string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("crypto: generate X25519 keypair: %w", err)
	}
	privateKey = base64.RawURLEncoding.EncodeToString(priv.Bytes())
	publicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	return privateKey, publicKey, nil
}

// GenerateWireGuardKeypair generates an X25519 keypair encoded with standard Base64
// (32-byte keys) matching WireGuard and sing-box WireGuard endpoint formats.
func GenerateWireGuardKeypair() (privateKey, publicKey string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("crypto: generate WireGuard X25519 keypair: %w", err)
	}
	privateKey = base64.StdEncoding.EncodeToString(priv.Bytes())
	publicKey = base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	return privateKey, publicKey, nil
}

// ComputeHMACSHA256Hex returns the lowercase hex HMAC-SHA256 digest of msg keyed with secret.
func ComputeHMACSHA256Hex(secret, msg string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

// GenerateShortID generates an 8-byte (16 lowercase hex chars) Reality short ID.
func GenerateShortID() (string, error) {
	return GenerateShortIDWithLength(shortIDMaxLen)
}

// GenerateShortIDWithLength generates a Reality short ID of byteLen bytes (1..8) as lowercase hex.
func GenerateShortIDWithLength(byteLen int) (string, error) {
	if byteLen < 1 || byteLen > shortIDMaxLen {
		return "", fmt.Errorf("crypto: short ID byteLen must be between 1 and %d, got %d", shortIDMaxLen, byteLen)
	}
	return RandomToken(byteLen)
}
