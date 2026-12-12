// Copyright 2026 High ArchyTech Solutions
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	acrypto "github.com/high-archytech-solutions/archytan-mcp-gate/v2/internal/crypto"
)

// Version3 is a hybrid receipt: the v2 payload, plus pq_algorithm, signed
// twice under ReceiptTagV3, once with the gate's Ed25519 key and once with
// its ML-DSA-87 key (FIPS 204). A verifier accepts it only when both
// signatures verify. See docs/receipts-v3.md.
const Version3 = 3

// PQAlgorithmMLDSA87 is the one post-quantum algorithm a v3 receipt names.
const PQAlgorithmMLDSA87 = "ml-dsa-87"

// intentPayloadV3 is exactly what both v3 signatures cover: the v2 payload
// field for field, with receipt_version 3, and pq_algorithm last. The Node
// and Python clients and tools/verify-receipt-chain repeat it.
type intentPayloadV3 struct {
	ReceiptVersion   int    `json:"receipt_version"`
	ReceiptID        string `json:"receipt_id"`
	OperatorURN      string `json:"operator_urn"`
	TraceID          string `json:"trace_id"`
	CreatedAt        string `json:"created_at"`
	Action           string `json:"action"`
	ResourceType     string `json:"resource_type"`
	ResourceID       string `json:"resource_id"`
	ResourceTenantID string `json:"resource_tenant_id"`
	ActorUID         string `json:"actor_uid"`
	ActorRole        string `json:"actor_role"`
	CallerID         string `json:"caller_id"`
	Decision         string `json:"decision"`
	Mode             string `json:"mode"`
	ObserveOverride  bool   `json:"observe_override"`
	PolicySHA256     string `json:"policy_sha256"`
	CallersSHA256    string `json:"callers_sha256"`
	IdempotencyKey   string `json:"idempotency_key"`
	OtelTraceID      string `json:"otel_trace_id"`
	PQAlgorithm      string `json:"pq_algorithm"`
}

func (p intentPayloadV3) hash() ([]byte, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshal v3 intent payload: %w", err)
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

func v3From(p intentPayloadV2, pqAlgorithm string) intentPayloadV3 {
	return intentPayloadV3{
		ReceiptVersion: Version3, ReceiptID: p.ReceiptID, OperatorURN: p.OperatorURN, TraceID: p.TraceID,
		CreatedAt: p.CreatedAt, Action: p.Action, ResourceType: p.ResourceType, ResourceID: p.ResourceID,
		ResourceTenantID: p.ResourceTenantID, ActorUID: p.ActorUID, ActorRole: p.ActorRole, CallerID: p.CallerID,
		Decision: p.Decision, Mode: p.Mode, ObserveOverride: p.ObserveOverride, PolicySHA256: p.PolicySHA256,
		CallersSHA256: p.CallersSHA256, IdempotencyKey: p.IdempotencyKey, OtelTraceID: p.OtelTraceID,
		PQAlgorithm: pqAlgorithm,
	}
}

func (r Receipt) payloadV3(idempotencyKey string) intentPayloadV3 {
	return v3From(r.payloadV2(idempotencyKey), r.PQAlgorithm)
}

// MintV3 mints a version 3 receipt: the fields a v2 receipt records, signed
// under ReceiptTagV3 by signer (Ed25519) and by pqSigner (ML-DSA-87). Both
// must sign, or nothing is minted: a receipt with one signature where two
// were promised must never reach the caller or the log.
func MintV3(signer, pqSigner crypto.Signer, f V2Fields) (Receipt, error) {
	if err := f.validate(); err != nil {
		return Receipt{}, err
	}
	if pqSigner == nil {
		return Receipt{}, fmt.Errorf("%w: a version 3 receipt needs an ML-DSA-87 signer", errV2Field)
	}
	id, err := randomHex("rcpt_", 16)
	if err != nil {
		return Receipt{}, err
	}
	r := Receipt{
		Version:          Version3,
		ReceiptID:        id,
		Action:           f.Action,
		ResourceType:     f.ResourceType,
		ResourceID:       f.ResourceID,
		ActorUID:         f.ActorUID,
		ActorRole:        f.ActorRole,
		Decision:         f.Decision,
		OperatorURN:      f.OperatorURN,
		IdempotencyKey:   f.IdempotencyKey,
		TraceID:          f.TraceID,
		CreatedAt:        time.Now().UTC(),
		CallerID:         f.CallerID,
		ResourceTenantID: f.ResourceTenantID,
		PolicySHA256:     f.PolicySHA256,
		CallersSHA256:    f.CallersSHA256,
		Mode:             f.Mode,
		ObserveOverride:  f.ObserveOverride,
		OtelTraceID:      f.OtelTraceID,
		PQAlgorithm:      PQAlgorithmMLDSA87,
	}
	sum, err := r.payloadV3(f.IdempotencyKey).hash()
	if err != nil {
		return Receipt{}, err
	}
	sig, err := acrypto.Sign(signer, acrypto.ReceiptTagV3, sum)
	if err != nil {
		return Receipt{}, err
	}
	pqSig, err := acrypto.SignMLDSA(pqSigner, acrypto.ReceiptTagV3, sum)
	if err != nil {
		return Receipt{}, err
	}
	r.IntentHash = hex.EncodeToString(sum)
	r.Signature = hex.EncodeToString(sig)
	r.PQSignature = hex.EncodeToString(pqSig)
	return r, nil
}

// hasPQFields reports whether a receipt carries a field only v3 signs. A v1
// or v2 receipt with one set was added to after it was minted.
func (r Receipt) hasPQFields() bool { return r.PQAlgorithm != "" || r.PQSignature != "" }

// receiptJSONV3 is a v3 receipt's JSON form: the v2 form with pq_algorithm
// after otel_trace_id, as signed, and pq_signature after signature.
type receiptJSONV3 struct {
	ReceiptVersion   int    `json:"receipt_version"`
	ReceiptID        string `json:"receipt_id"`
	OperatorURN      string `json:"operator_urn"`
	TraceID          string `json:"trace_id"`
	CreatedAt        string `json:"created_at"`
	Action           string `json:"action"`
	ResourceType     string `json:"resource_type"`
	ResourceID       string `json:"resource_id"`
	ResourceTenantID string `json:"resource_tenant_id"`
	ActorUID         string `json:"actor_uid"`
	ActorRole        string `json:"actor_role"`
	CallerID         string `json:"caller_id"`
	Decision         string `json:"decision"`
	Mode             string `json:"mode"`
	ObserveOverride  bool   `json:"observe_override"`
	PolicySHA256     string `json:"policy_sha256"`
	CallersSHA256    string `json:"callers_sha256"`
	OtelTraceID      string `json:"otel_trace_id"`
	PQAlgorithm      string `json:"pq_algorithm"`
	IntentHash       string `json:"intent_hash"`
	Signature        string `json:"signature"`
	PQSignature      string `json:"pq_signature"`
	Seq              int64  `json:"seq"`
	ChainHash        string `json:"chain_hash"`
}

func (r Receipt) marshalV3() ([]byte, error) {
	return json.Marshal(receiptJSONV3{
		ReceiptVersion: r.Version, ReceiptID: r.ReceiptID, OperatorURN: r.OperatorURN, TraceID: r.TraceID,
		CreatedAt: formatCreatedAt(r.CreatedAt), Action: r.Action, ResourceType: r.ResourceType,
		ResourceID: r.ResourceID, ResourceTenantID: r.ResourceTenantID, ActorUID: r.ActorUID,
		ActorRole: r.ActorRole, CallerID: r.CallerID, Decision: r.Decision, Mode: r.Mode,
		ObserveOverride: r.ObserveOverride, PolicySHA256: r.PolicySHA256, CallersSHA256: r.CallersSHA256,
		OtelTraceID: r.OtelTraceID, PQAlgorithm: r.PQAlgorithm, IntentHash: r.IntentHash, Signature: r.Signature,
		PQSignature: r.PQSignature, Seq: r.Seq, ChainHash: r.ChainHash,
	})
}
