package crypto

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	for _, enc := range []string{"raw", "aes", "xor"} {
		plain := []byte(`{"hello":"world"}`)
		wire, err := Encrypt(enc, "s3cret", plain)
		if err != nil {
			t.Fatalf("%s encrypt: %v", enc, err)
		}
		got, err := Decrypt(enc, "s3cret", wire)
		if err != nil {
			t.Fatalf("%s decrypt: %v", enc, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("%s roundtrip mismatch: got %q", enc, got)
		}
	}
}

func TestDecryptWrongPasswordFails(t *testing.T) {
	wire, err := Encrypt("aes", "right", []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt("aes", "wrong", wire); err == nil {
		t.Fatal("expected decryption failure with the wrong password")
	}
}

func TestRawRejectsGarbageBase64(t *testing.T) {
	if _, err := Decrypt("raw", "", []byte("!!!not-base64!!!")); err == nil {
		t.Fatal("expected base64 error")
	}
}

func TestVerify(t *testing.T) {
	sig := Sign("k", []byte("body"))
	if !Verify("k", []byte("body"), sig) {
		t.Fatal("valid signature rejected")
	}
	if Verify("k", []byte("other"), sig) {
		t.Fatal("signature verified for a different body")
	}
}
