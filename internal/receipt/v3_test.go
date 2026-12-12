// Copyright 2026 High ArchyTech Solutions
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Archytan Lite's version 3 vectors verify here with both keys, and not
// with the Ed25519 key alone or under another ML-DSA key.
func TestVerifyForPQ_LitesV3Vectors(t *testing.T) {
	var file struct {
		PublicKeyHex string            `json:"public_key_hex"`
		PQKeyPEM     string            `json:"pq_public_key_pem"`
		Vectors      []json.RawMessage `json:"vectors_v3"`
	}
	data, err := os.ReadFile(filepath.Join("testdata", "intent_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	pubBytes, _ := hex.DecodeString(file.PublicKeyHex)
	pub := ed25519.PublicKey(pubBytes)
	block, _ := pem.Decode([]byte(file.PQKeyPEM))
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pq := k.(*mldsa.PublicKey)
	other, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	if len(file.Vectors) < 5 {
		t.Fatalf("%d v3 vectors", len(file.Vectors))
	}
	for _, raw := range file.Vectors {
		// Receipt has its own UnmarshalJSON, so the idempotency key, which
		// a receipt never carries, is read separately.
		var r Receipt
		var v struct {
			IdempotencyKey string `json:"idempotency_key"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		r.Version = Version3
		if r.CreatedAt.IsZero() || r.PQSignature == "" {
			t.Fatalf("vector read wrong: %+v", r)
		}
		if err := VerifyForPQ(r, pub, pq, v.IdempotencyKey); err != nil {
			t.Fatalf("Lite's v3 vector was refused: %v", err)
		}
		if err := VerifyFor(r, pub, v.IdempotencyKey); !errors.Is(err, ErrReceiptNeedsPQKey) {
			t.Fatalf("checked on Ed25519 alone: %v", err)
		}
		if err := VerifyForPQ(r, pub, other.PublicKey(), v.IdempotencyKey); !errors.Is(err, ErrReceiptSignature) {
			t.Fatalf("verified under another ML-DSA key: %v", err)
		}
		stripped := r
		stripped.Version, stripped.PQAlgorithm, stripped.PQSignature = Version2, "", ""
		if err := VerifyFor(stripped, pub, v.IdempotencyKey); err == nil {
			t.Fatal("a v3 receipt stripped to v2 passed")
		}
	}
}
