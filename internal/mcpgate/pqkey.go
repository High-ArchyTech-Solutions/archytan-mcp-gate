// Copyright 2026 High ArchyTech Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpgate

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// PQPublicKeyEnv names the file holding the gate's ML-DSA-87 public key
// (PEM "PUBLIC KEY", as Archytan Lite's keygen -public-of prints it). It is
// needed only when the gate mints version 3 receipts.
const PQPublicKeyEnv = "ARCHYTAN_MCP_GATE_PQ_PUBLIC_KEY_PATH"

// LoadPQPublicKey reads the gate's ML-DSA-87 public key from path. An empty
// path, or a bundle placeholder an MCP host left unfilled, means no key:
// version 3 receipts are then refused. Any key other than ML-DSA-87 is
// refused.
func LoadPQPublicKey(path string) (*mldsa.PublicKey, error) {
	path = strings.TrimSpace(path)
	if path == "" || strings.HasPrefix(path, "${") {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", PQPublicKeyEnv, err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf(`%s: want a PEM "PUBLIC KEY" block`, PQPublicKeyEnv)
	}
	if extra, _ := pem.Decode(rest); extra != nil {
		return nil, fmt.Errorf("%s: the file holds more than one PEM block", PQPublicKeyEnv)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", PQPublicKeyEnv, err)
	}
	k, ok := pub.(*mldsa.PublicKey)
	if !ok || k.Parameters() != mldsa.MLDSA87() {
		return nil, errors.New(PQPublicKeyEnv + ": not an ML-DSA-87 public key")
	}
	return k, nil
}
