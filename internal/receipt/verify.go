// Copyright 2026 High ArchyTech Solutions
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"errors"

	acrypto "github.com/high-archytech-solutions/archytan-mcp-gate/v2/internal/crypto"
)

// Errors returned by VerifyFor, distinguished so a caller can log precisely
// what failed while still treating every one of them as a deny.
var (
	ErrReceiptMalformed      = errors.New("receipt: malformed intent_hash, signature, or public key")
	ErrReceiptIntentMismatch = errors.New("receipt: fields do not hash to intent_hash")
	ErrReceiptSignature      = errors.New("receipt: signature does not verify")
	// ErrReceiptNeedsPQKey: a version 3 receipt was checked without the
	// gate's ML-DSA-87 public key. Checking only its Ed25519 signature
	// would prove no more than a v2 receipt does, so it is refused.
	ErrReceiptNeedsPQKey = errors.New("receipt: version 3 receipt needs the gate's ML-DSA-87 public key to verify")
)

// VerifyFor checks that r is a genuine receipt for exactly the fields it
// carries: those fields, plus the idempotency key the caller itself sent,
// must hash to r.IntentHash, and that hash must carry a valid signature
// from pub. Checking the signature alone is not enough, because the
// signature covers intent_hash and not the fields shown beside it; a
// genuine signature could otherwise be paired with rewritten fields.
//
// Callers still compare r's fields to the request they made. VerifyFor
// proves the receipt is internally consistent and signed, not that it
// answers this particular request.
func VerifyFor(r Receipt, pub ed25519.PublicKey, idempotencyKey string) error {
	return VerifyForPQ(r, pub, nil, idempotencyKey)
}

// VerifyForPQ is VerifyFor for a gate that also signs with ML-DSA-87:
// a version 3 receipt passes only when its Ed25519 signature verifies
// under pub and its ML-DSA signature under pqPub. pqPub may be nil for v1
// and v2 receipts; a v3 receipt checked without it is refused.
func VerifyForPQ(r Receipt, pub ed25519.PublicKey, pqPub *mldsa.PublicKey, idempotencyKey string) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrReceiptMalformed
	}
	claimed, err := hex.DecodeString(r.IntentHash)
	if err != nil || len(claimed) != 32 {
		return ErrReceiptMalformed
	}
	sig, err := hex.DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrReceiptMalformed
	}
	var recomputed []byte
	var tag string
	switch r.version() {
	case Version1:
		// A v1 signature covers none of the v2 fields, so a v1 receipt
		// carrying any of them has been added to.
		if r.hasV2Fields() || r.hasPQFields() {
			return ErrReceiptIntentMismatch
		}
		recomputed, err = IntentHash(r.Action, r.ResourceType, r.ResourceID, r.ActorUID, r.ActorRole, r.Decision, idempotencyKey)
		tag = acrypto.ReceiptTag
	case Version2:
		if r.hasPQFields() {
			return ErrReceiptIntentMismatch
		}
		recomputed, err = r.payloadV2(idempotencyKey).hash()
		tag = acrypto.ReceiptTagV2
	case Version3:
		if pqPub == nil {
			return ErrReceiptNeedsPQKey
		}
		if r.PQAlgorithm != PQAlgorithmMLDSA87 {
			return ErrReceiptMalformed
		}
		recomputed, err = r.payloadV3(idempotencyKey).hash()
		tag = acrypto.ReceiptTagV3
	default:
		return ErrReceiptMalformed
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(recomputed, claimed) {
		return ErrReceiptIntentMismatch
	}
	if !acrypto.Verify(pub, tag, recomputed, sig) {
		return ErrReceiptSignature
	}
	if r.version() == Version3 {
		pqSig, err := hex.DecodeString(r.PQSignature)
		if err != nil || len(pqSig) != mldsa.MLDSA87SignatureSize {
			return ErrReceiptMalformed
		}
		if !acrypto.VerifyMLDSA(pqPub, tag, recomputed, pqSig) {
			return ErrReceiptSignature
		}
	}
	return nil
}
