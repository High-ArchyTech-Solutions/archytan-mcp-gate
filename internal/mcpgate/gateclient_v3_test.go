// Copyright 2026 High ArchyTech Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpgate

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/high-archytech-solutions/archytan-mcp-gate/v2/internal/receipt"
)

// A gate minting version 3 receipts: the MCP gate accepts them only with
// the gate's ML-DSA key, and refuses them signed by any other.
func TestGateClient_V3Receipts(t *testing.T) {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeLite{decision: receipt.DecisionAllow, capability: true, v3: pq}
	c := newTestClient(t, f)
	if _, err := c.Authorize(context.Background(), "invoice.delete", "agent-invoices", "invoice", "inv_7"); err == nil {
		t.Fatal("a v3 receipt was accepted without the gate's ML-DSA key")
	}
	c.PQPublicKey = pq.PublicKey()
	if g, err := c.Authorize(context.Background(), "invoice.delete", "agent-invoices", "invoice", "inv_7"); err != nil || g.ReceiptID == "" {
		t.Fatalf("a genuine v3 receipt was refused: %v", err)
	}
	other, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	c.PQPublicKey = other.PublicKey()
	if _, err := c.Authorize(context.Background(), "invoice.delete", "agent-invoices", "invoice", "inv_7"); err == nil {
		t.Fatal("a v3 receipt verified under someone else's ML-DSA key")
	}
	c.PQPublicKey = pq.PublicKey()
	f.mutate = func(r *receipt.Receipt) { r.PQSignature = strings.Repeat("0", len(r.PQSignature)) }
	if _, err := c.Authorize(context.Background(), "invoice.delete", "agent-invoices", "invoice", "inv_7"); err == nil {
		t.Fatal("a v3 receipt with a forged ML-DSA signature was accepted")
	}
}

func TestLoadPQPublicKey(t *testing.T) {
	if k, err := LoadPQPublicKey(""); k != nil || err != nil {
		t.Fatal("an empty path must mean no key")
	}
	if k, err := LoadPQPublicKey("${user_config.pq_public_key_path}"); k != nil || err != nil {
		t.Fatal("an unfilled bundle placeholder must mean no key")
	}
	write := func(params mldsa.Parameters) string {
		k, _ := mldsa.GenerateKey(params)
		der, _ := x509.MarshalPKIXPublicKey(k.Public())
		p := filepath.Join(t.TempDir(), "pq.pem")
		_ = os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600)
		return p
	}
	if k, err := LoadPQPublicKey(write(mldsa.MLDSA87())); err != nil || k == nil {
		t.Fatalf("an ML-DSA-87 key: %v", err)
	}
	if _, err := LoadPQPublicKey(write(mldsa.MLDSA65())); err == nil {
		t.Fatal("an ML-DSA-65 key was accepted")
	}
	if _, err := LoadPQPublicKey(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("a missing file was accepted")
	}
}
