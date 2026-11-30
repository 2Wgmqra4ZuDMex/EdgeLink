package crypto

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDeriveKeyAndAESGCMRoundtrip(t *testing.T) {
	key, err := DeriveKey("super-secret-master-key")
	if err != nil {
		t.Fatalf("DeriveKey failed: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("expected 32-byte key, got %d", len(key))
	}
	if _, err := DeriveKey(""); err == nil {
		t.Fatal("expected DeriveKey to reject empty master secret")
	}

	plaintext := []byte("cloudflare-api-token-123456")
	enc1, err := EncryptAESGCM(key, plaintext)
	if err != nil {
		t.Fatalf("EncryptAESGCM failed: %v", err)
	}
	enc2, err := EncryptAESGCM(key, plaintext)
	if err != nil {
		t.Fatalf("EncryptAESGCM second call failed: %v", err)
	}
	if enc1 == enc2 {
		t.Fatal("expected random nonce to produce distinct ciphertexts")
	}

	dec, err := DecryptAESGCM(key, enc1)
	if err != nil {
		t.Fatalf("DecryptAESGCM failed: %v", err)
	}
	if !bytes.Equal(dec, plaintext) {
		t.Fatalf("plaintext mismatch: got %q want %q", dec, plaintext)
	}

	// Empty plaintext roundtrip
	emptyEnc, err := EncryptAESGCM(key, []byte{})
	if err != nil {
		t.Fatalf("EncryptAESGCM empty failed: %v", err)
	}
	emptyDec, err := DecryptAESGCM(key, emptyEnc)
	if err != nil {
		t.Fatalf("DecryptAESGCM empty failed: %v", err)
	}
	if len(emptyDec) != 0 {
		t.Fatalf("expected empty plaintext, got %d bytes", len(emptyDec))
	}
}

func TestAESGCMErrors(t *testing.T) {
	validKey, err := DeriveKey("key-a")
	if err != nil {
		t.Fatalf("DeriveKey failed: %v", err)
	}
	wrongKey, err := DeriveKey("key-b")
	if err != nil {
		t.Fatalf("DeriveKey failed: %v", err)
	}

	if _, err := EncryptAESGCM([]byte("short"), []byte("hi")); err == nil {
		t.Fatal("expected error for short encryption key")
	}
	if _, err := DecryptAESGCM([]byte("short"), "AAAA"); err == nil {
		t.Fatal("expected error for short decryption key")
	}

	enc, err := EncryptAESGCM(validKey, []byte("sensitive"))
	if err != nil {
		t.Fatalf("EncryptAESGCM failed: %v", err)
	}

	// Wrong key
	if _, err := DecryptAESGCM(wrongKey, enc); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}

	// Tampered ciphertext
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	raw[len(raw)-1] ^= 0xff
	tampered := base64.StdEncoding.EncodeToString(raw)
	if _, err := DecryptAESGCM(validKey, tampered); err == nil {
		t.Fatal("expected decryption failure for tampered ciphertext")
	}

	// Truncated ciphertext (< nonceSize)
	truncated := base64.StdEncoding.EncodeToString(raw[:5])
	if _, err := DecryptAESGCM(validKey, truncated); err == nil {
		t.Fatal("expected error for truncated ciphertext")
	}

	// Invalid base64
	if _, err := DecryptAESGCM(validKey, "not!valid!base64!!!"); err == nil {
		t.Fatal("expected error for invalid base64")
	}
}

func TestHashTokenAndRandomToken(t *testing.T) {
	h1 := HashToken("machine-token-abc")
	h2 := HashToken("machine-token-abc")
	h3 := HashToken("machine-token-xyz")
	if len(h1) != 64 {
		t.Fatalf("expected 64 hex chars, got %d", len(h1))
	}
	if h1 != strings.ToLower(h1) {
		t.Fatalf("expected lowercase hex, got %s", h1)
	}
	if h1 != h2 {
		t.Fatal("HashToken is not deterministic")
	}
	if h1 == h3 {
		t.Fatal("distinct tokens collided")
	}

	if _, err := RandomToken(0); err == nil {
		t.Fatal("expected error for byteLen=0")
	}
	if _, err := RandomToken(-4); err == nil {
		t.Fatal("expected error for negative byteLen")
	}

	tok1, err := RandomToken(16)
	if err != nil {
		t.Fatalf("RandomToken failed: %v", err)
	}
	tok2, err := RandomToken(16)
	if err != nil {
		t.Fatalf("RandomToken failed: %v", err)
	}
	if len(tok1) != 32 {
		t.Fatalf("expected 32 hex chars, got %d", len(tok1))
	}
	if _, err := hex.DecodeString(tok1); err != nil {
		t.Fatalf("RandomToken produced invalid hex: %v", err)
	}
	if tok1 == tok2 {
		t.Fatal("RandomToken produced duplicate tokens")
	}
}

func TestPasswordHashing(t *testing.T) {
	if _, err := HashPassword(""); err == nil {
		t.Fatal("expected error for empty password")
	}
	if _, err := HashPassword(strings.Repeat("a", 73)); err == nil {
		t.Fatal("expected error for >72-byte password")
	}

	pw := "EdgeLink-Admin!2026"
	hash, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !VerifyPassword(pw, hash) {
		t.Fatal("expected VerifyPassword to succeed on matching password")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Fatal("expected VerifyPassword to reject wrong password")
	}
	if VerifyPassword("", hash) || VerifyPassword(pw, "") || VerifyPassword(pw, "not-a-bcrypt-hash") {
		t.Fatal("expected VerifyPassword to reject empty or malformed inputs")
	}

	pw72 := strings.Repeat("a", 72)
	hash72, err := HashPassword(pw72)
	if err != nil {
		t.Fatalf("HashPassword(72 bytes) failed: %v", err)
	}
	if !VerifyPassword(pw72, hash72) {
		t.Fatal("expected VerifyPassword to succeed on exact 72-byte password")
	}
	if VerifyPassword(strings.Repeat("a", 73), hash72) {
		t.Fatal("expected VerifyPassword to reject 73-byte password even when first 72 bytes match")
	}

	utf8_72 := strings.Repeat("中", 24) // 24 * 3 = 72 bytes
	if len(utf8_72) != 72 {
		t.Fatalf("expected 72 UTF-8 bytes, got %d", len(utf8_72))
	}
	hashUTF8_72, err := HashPassword(utf8_72)
	if err != nil {
		t.Fatalf("HashPassword(72-byte UTF-8) failed: %v", err)
	}
	if !VerifyPassword(utf8_72, hashUTF8_72) {
		t.Fatal("expected VerifyPassword to succeed on 72-byte UTF-8 password")
	}
	if VerifyPassword(utf8_72+"a", hashUTF8_72) {
		t.Fatal("expected VerifyPassword to reject 73-byte UTF-8 password")
	}
	if _, err := HashPassword(utf8_72 + "a"); err == nil {
		t.Fatal("expected HashPassword to reject 73-byte UTF-8 password")
	}
}

func TestTOTPVectorAndSkew(t *testing.T) {
	// RFC 6238 Appendix B SHA1 test secret: "12345678901234567890" (20 bytes)
	rawSecret := []byte("12345678901234567890")
	b32Secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawSecret)

	// RFC 6238 Table 1 SHA1 reference values:
	// T = 59s -> 94287082 (8 digits) -> last 6 digits = 287082
	// T = 1111111109s -> 07081804 -> last 6 digits = 081804
	code59, err := GenerateTOTPCode(b32Secret, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode failed: %v", err)
	}
	if code59 != "287082" {
		t.Fatalf("RFC 6238 vector mismatch at t=59: got %s want 287082", code59)
	}
	codeLater, err := GenerateTOTPCode(b32Secret, time.Unix(1111111109, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateTOTPCode failed: %v", err)
	}
	if codeLater != "081804" {
		t.Fatalf("RFC 6238 vector mismatch at t=1111111109: got %s want 081804", codeLater)
	}

	// Generated secret + URI
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if len(secret) != 32 {
		t.Fatalf("expected 32-char unpadded base32 secret, got %d (%s)", len(secret), secret)
	}
	uri := BuildOTPAuthURI("EdgeLink", "admin@example.com", secret)
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatalf("BuildOTPAuthURI invalid URL: %v", err)
	}
	if parsed.Scheme != "otpauth" || parsed.Host != "totp" {
		t.Fatalf("unexpected otpauth URI scheme/host: %s", uri)
	}
	if parsed.Query().Get("secret") != secret || parsed.Query().Get("issuer") != "EdgeLink" ||
		parsed.Query().Get("digits") != "6" || parsed.Query().Get("period") != "30" {
		t.Fatalf("unexpected otpauth URI query: %s", uri)
	}

	// Skew validation: -30s, 0, +30s pass; ±60s fail
	baseTime := time.Unix(1700000010, 0).UTC()
	codeNow, err := GenerateTOTPCode(secret, baseTime)
	if err != nil {
		t.Fatalf("GenerateTOTPCode failed: %v", err)
	}
	if !ValidateTOTPCode(secret, codeNow, baseTime) {
		t.Fatal("expected exact time step to validate")
	}
	if !ValidateTOTPCode(secret, codeNow, baseTime.Add(-30*time.Second)) {
		t.Fatal("expected -30s skew to validate")
	}
	if !ValidateTOTPCode(secret, codeNow, baseTime.Add(30*time.Second)) {
		t.Fatal("expected +30s skew to validate")
	}
	if ValidateTOTPCode(secret, codeNow, baseTime.Add(-60*time.Second)) {
		t.Fatal("expected -60s skew to fail")
	}
	if ValidateTOTPCode(secret, codeNow, baseTime.Add(60*time.Second)) {
		t.Fatal("expected +60s skew to fail")
	}

	// Lowercase + padded + spaced secret normalization
	padded := strings.ToLower(secret) + "===="
	if !ValidateTOTPCode(" "+padded+" ", codeNow, baseTime) {
		t.Fatal("expected normalized secret to validate")
	}

	// Underflow guard at counter == 0 (now < 30s)
	t0 := time.Unix(5, 0).UTC()
	codeT0, err := GenerateTOTPCode(secret, t0)
	if err != nil {
		t.Fatalf("GenerateTOTPCode at t=5 failed: %v", err)
	}
	if !ValidateTOTPCode(secret, codeT0, t0) {
		t.Fatal("expected t=5s validation to succeed without uint64 underflow")
	}

	// Negative timestamp and malformed codes
	if ValidateTOTPCode(secret, codeNow, time.Unix(-1, 0)) {
		t.Fatal("expected negative timestamp to fail")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "12345a"} {
		if ValidateTOTPCode(secret, bad, baseTime) {
			t.Fatalf("expected malformed code %q to fail", bad)
		}
	}
	if ValidateTOTPCode("!!!invalid-base32!!!", codeNow, baseTime) {
		t.Fatal("expected invalid base32 secret to fail")
	}

	// Step replay protection via ValidateTOTPCodeAfter
	step, ok := ValidateTOTPCodeAfter(secret, codeNow, baseTime, -1)
	if !ok || step != baseTime.Unix()/30 {
		t.Fatalf("expected step=%d ok=true, got step=%d ok=%v", baseTime.Unix()/30, step, ok)
	}
	if _, ok := ValidateTOTPCodeAfter(secret, codeNow, baseTime, step); ok {
		t.Fatal("expected replayed code at same step to be rejected")
	}
	if _, ok := ValidateTOTPCodeAfter(secret, codeNow, baseTime.Add(30*time.Second), step); ok {
		t.Fatal("expected replayed code within +30s skew window to be rejected when step <= lastAcceptedStep")
	}
	nextTime := baseTime.Add(30 * time.Second)
	codeNext, err := GenerateTOTPCode(secret, nextTime)
	if err != nil {
		t.Fatalf("GenerateTOTPCode next failed: %v", err)
	}
	if nextStep, ok := ValidateTOTPCodeAfter(secret, codeNext, nextTime, step); !ok || nextStep != step+1 {
		t.Fatalf("expected next step %d to succeed, got step=%d ok=%v", step+1, nextStep, ok)
	}
}

func TestGenerateRealityKeypairAndShortID(t *testing.T) {
	privB64, pubB64, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatalf("GenerateRealityKeypair failed: %v", err)
	}
	if len(privB64) != 43 || len(pubB64) != 43 {
		t.Fatalf("expected 43-char base64.RawURLEncoding keys, got priv=%d pub=%d", len(privB64), len(pubB64))
	}

	privBytes, err := base64.RawURLEncoding.DecodeString(privB64)
	if err != nil {
		t.Fatalf("decode private key failed: %v", err)
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(pubB64)
	if err != nil {
		t.Fatalf("decode public key failed: %v", err)
	}
	if len(privBytes) != 32 || len(pubBytes) != 32 {
		t.Fatalf("expected 32-byte X25519 keys, got priv=%d pub=%d", len(privBytes), len(pubBytes))
	}

	ecdhPriv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		t.Fatalf("ecdh.X25519().NewPrivateKey failed: %v", err)
	}
	if !bytes.Equal(ecdhPriv.PublicKey().Bytes(), pubBytes) {
		t.Fatal("derived public key does not match generated public key")
	}

	sid, err := GenerateShortID()
	if err != nil {
		t.Fatalf("GenerateShortID failed: %v", err)
	}
	if len(sid) != 16 || sid != strings.ToLower(sid) {
		t.Fatalf("expected 16 lowercase hex chars, got %q", sid)
	}
	if _, err := hex.DecodeString(sid); err != nil {
		t.Fatalf("short ID is not valid hex: %v", err)
	}

	sid4, err := GenerateShortIDWithLength(4)
	if err != nil {
		t.Fatalf("GenerateShortIDWithLength(4) failed: %v", err)
	}
	if len(sid4) != 8 {
		t.Fatalf("expected 8 hex chars, got %d", len(sid4))
	}
	if _, err := GenerateShortIDWithLength(0); err == nil {
		t.Fatal("expected error for byteLen=0")
	}
	if _, err := GenerateShortIDWithLength(9); err == nil {
		t.Fatal("expected error for byteLen=9")
	}
}

func TestGenerateWireGuardKeypairAndHMAC(t *testing.T) {
	privB64, pubB64, err := GenerateWireGuardKeypair()
	if err != nil {
		t.Fatalf("GenerateWireGuardKeypair failed: %v", err)
	}
	if len(privB64) != 44 || len(pubB64) != 44 {
		t.Fatalf("expected 44-char base64.StdEncoding keys, got priv=%d pub=%d", len(privB64), len(pubB64))
	}

	privBytes, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil {
		t.Fatalf("decode WireGuard private key failed: %v", err)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		t.Fatalf("decode WireGuard public key failed: %v", err)
	}
	if len(privBytes) != 32 || len(pubBytes) != 32 {
		t.Fatalf("expected 32-byte X25519 keys, got priv=%d pub=%d", len(privBytes), len(pubBytes))
	}
	ecdhPriv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		t.Fatalf("ecdh.X25519().NewPrivateKey failed: %v", err)
	}
	if !bytes.Equal(ecdhPriv.PublicKey().Bytes(), pubBytes) {
		t.Fatal("derived public key does not match generated WireGuard public key")
	}

	priv2, pub2, err := GenerateWireGuardKeypair()
	if err != nil {
		t.Fatalf("second GenerateWireGuardKeypair failed: %v", err)
	}
	if priv2 == privB64 || pub2 == pubB64 {
		t.Fatal("consecutive GenerateWireGuardKeypair calls produced identical keys")
	}

	// RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
	got := ComputeHMACSHA256Hex("Jefe", "what do ya want for nothing?")
	const wantRFC4231 = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
	if got != wantRFC4231 {
		t.Fatalf("ComputeHMACSHA256Hex RFC 4231 mismatch: got %q want %q", got, wantRFC4231)
	}
	if ComputeHMACSHA256Hex("other-key", "what do ya want for nothing?") == got {
		t.Fatal("HMAC must depend on secret")
	}
	if ComputeHMACSHA256Hex("Jefe", "other-msg") == got {
		t.Fatal("HMAC must depend on msg")
	}
}
