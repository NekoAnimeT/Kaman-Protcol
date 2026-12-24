package main

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

var x25519 = ecdh.X25519()

func genKey() (*ecdh.PrivateKey, error) {
	return x25519.GenerateKey(rand.Reader)
}

func parsePriv(b64 string) (*ecdh.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("bad private key encoding: %w", err)
	}
	return x25519.NewPrivateKey(raw)
}

func parsePub(b64 string) (*ecdh.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("bad public key encoding: %w", err)
	}
	return x25519.NewPublicKey(raw)
}

func pubB64(k *ecdh.PublicKey) string {
	return base64.StdEncoding.EncodeToString(k.Bytes())
}

func privB64(k *ecdh.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.Bytes())
}

func dh(priv *ecdh.PrivateKey, pub *ecdh.PublicKey) ([]byte, error) {
	secret, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	// Reject all-zero shared secrets (small-order points).
	allZero := true
	for _, b := range secret {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return nil, errors.New("invalid shared secret")
	}
	return secret, nil
}

// derive runs HKDF-SHA256 with the Kaman domain-separation label.
func derive(secret, salt []byte, info string, n int) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, salt, "kaman/1 "+info, n)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// randPadLen returns a padding length for the given profile.
// light: 0..64 weighted small; full: 0..512. Deterministic per
// (padKey, counter) so sizes look unstructured to an observer but
// need no extra signalling.
func randPadLen(profile string, padKey []byte, counter uint64) int {
	if profile == "off" || profile == "" {
		return 0
	}
	h := sha256.New()
	h.Write(padKey)
	var c [8]byte
	for i := 0; i < 8; i++ {
		c[i] = byte(counter >> (56 - 8*i))
	}
	h.Write(c[:])
	sum := h.Sum(nil)
	v := int(sum[0])<<8 | int(sum[1])
	switch profile {
	case "full":
		return v % 513
	default: // light
		if v%4 == 0 {
			return v % 129
		}
		return v % 33
	}
}
