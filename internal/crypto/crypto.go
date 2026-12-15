// Package crypto holds the shared-secret helpers used between the goc2 server and
// its beacons. The listener password never travels on the wire: every beacon body
// is sealed with AES-256-GCM under a key derived from the password.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"

	"golang.org/x/crypto/pbkdf2"
)

// Sign returns the hex HMAC-SHA256 of body under secret.
func Sign(secret string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// Verify checks sig against the expected HMAC in constant time.
func Verify(secret string, body []byte, sig string) bool {
	want := Sign(secret, body)
	return hmac.Equal([]byte(want), []byte(sig))
}

// RandomID returns prefix + 16 random hex characters.
func RandomID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// RandomToken returns n random bytes as hex.
func RandomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func deriveKey(password string) []byte {
	return pbkdf2.Key([]byte(password), []byte("goc2-v1-channel"), 100000, 32, sha256.New)
}

// Encrypt seals plaintext under encoder (raw = base64 only, aes = AES-256-GCM).
// The wire form is base64(nonce || ciphertext) for aes, base64(plaintext) for raw.
func Encrypt(encoder, password string, plaintext []byte) ([]byte, error) {
	if encoder == "" || encoder == "raw" {
		out := make([]byte, base64.StdEncoding.EncodedLen(len(plaintext)))
		base64.StdEncoding.Encode(out, plaintext)
		return out, nil
	}
	if encoder != "aes" && encoder != "xor" {
		return nil, errors.New("unknown encoder: " + encoder)
	}
	key := deriveKey(password)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	raw := append(nonce, ct...)
	out := make([]byte, base64.StdEncoding.EncodedLen(len(raw)))
	base64.StdEncoding.Encode(out, raw)
	return out, nil
}

// Decrypt reverses Encrypt.
func Decrypt(encoder, password string, wire []byte) ([]byte, error) {
	trimmed := make([]byte, 0, len(wire))
	for _, c := range wire {
		if c == '\n' || c == '\r' || c == ' ' || c == '\t' {
			continue
		}
		trimmed = append(trimmed, c)
	}
	raw, err := base64.StdEncoding.DecodeString(string(trimmed))
	if err != nil {
		return nil, errors.New("bad base64 body")
	}
	if encoder == "" || encoder == "raw" {
		return raw, nil
	}
	if encoder != "aes" && encoder != "xor" {
		return nil, errors.New("unknown encoder: " + encoder)
	}
	key := deriveKey(password)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce := raw[:gcm.NonceSize()]
	ct := raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}
