// Copyright 2026 High ArchyTech Solutions
// SPDX-License-Identifier: Apache-2.0

package mcpgate_e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Version 3 receipts came with Archytan Lite 2.11, newer than the service
// these tests run against by default, so they run only when
// ARCHYTAN_LITE_RECEIPT_V3=1 says the service they're pointed at
// (ARCHYTAN_LITE_BIN or ARCHYTAN_LITE_IMAGE) can mint them.
func setupV3(t *testing.T) *env {
	t.Helper()
	if os.Getenv("ARCHYTAN_LITE_RECEIPT_V3") != "1" {
		t.Skip("set ARCHYTAN_LITE_RECEIPT_V3=1 with an Archytan Lite 2.11.0 or later service to run the version 3 receipt tests")
	}
	e := setupFull(t, "billing_agent", "", `{"version":1,"actions":[
		{"action":"invoice.delete","allowed_roles":["billing_agent"]}]}`,
		`{"version":1,"agent_uid":"agent-invoices","tools":{
		"delete_invoice":{"action":"invoice.delete","resource_type":"invoice","resource_id_arg":"invoice_id"}}}`,
		func(dir string) liteExtra {
			generatePQKey(t, dir, "pq.pem", "pq.pub.pem")
			return liteExtra{
				files: map[string]string{"ARCHYTAN_LITE_PQ_SIGNING_KEY_PATH": "pq.pem"},
				plain: []string{"ARCHYTAN_LITE_RECEIPT_VERSION=3"},
			}
		})
	return e
}

// generatePQKey writes a new ML-DSA-87 key to dir/name with the service's
// own keygen, and its public key, as PEM, to dir/pubName.
func generatePQKey(t *testing.T, dir, name, pubName string) {
	t.Helper()
	run := func(args ...string) []byte {
		var cmd *exec.Cmd
		if lite.bin != "" {
			for i, a := range args {
				args[i] = strings.ReplaceAll(a, "/cfg/", dir+string(filepath.Separator))
			}
			cmd = exec.Command(lite.keygenBin, args...)
		} else {
			d := append([]string{"run", "--rm"}, dockerUser()...)
			d = append(d, "--mount", "type=bind,source="+dir+",target=/cfg", "--entrypoint", "keygen", lite.image)
			cmd = exec.Command("docker", append(d, args...)...)
		}
		out, err := cmd.Output()
		if err != nil {
			stderr := ""
			if ee, ok := err.(*exec.ExitError); ok {
				stderr = string(ee.Stderr)
			}
			t.Fatalf("keygen %v: %v\n%s%s", args, err, out, stderr)
		}
		return out
	}
	run("-algorithm", "ml-dsa-87", "-out", "/cfg/"+name)
	pub := run("-public-of", "/cfg/"+name)
	if !strings.Contains(string(pub), "-----BEGIN PUBLIC KEY-----") {
		t.Fatalf("keygen -public-of printed no PEM public key:\n%s", pub)
	}
	write(t, filepath.Join(dir, pubName), string(pub))
}

// Given the service's ML-DSA key, the MCP gate checks both signatures of a
// version 3 receipt and the call runs, once.
func TestReceiptV3_BothSignaturesVerify(t *testing.T) {
	e := setupV3(t)
	s := e.startGate(t, e.liteURL, "ARCHYTAN_MCP_GATE_PQ_PUBLIC_KEY_PATH="+filepath.Join(e.dir, "pq.pub.pem"))
	if isErr, text := s.callTool("delete_invoice", map[string]any{"invoice_id": "inv_7"}); isErr || text != "executed delete_invoice" {
		t.Fatalf("a call with a version 3 receipt failed: %v %q", isErr, text)
	}
	if got := e.executedCalls(t); len(got) != 1 {
		t.Fatalf("the call executed %d times: %v", len(got), got)
	}
}

// Without the ML-DSA key the receipt can't be checked in full, so the call
// is refused instead of being checked on its Ed25519 signature alone.
func TestReceiptV3_WithoutPQKeyIsRefused(t *testing.T) {
	e := setupV3(t)
	s := e.startGate(t, e.liteURL)
	isErr, text := s.callTool("delete_invoice", map[string]any{"invoice_id": "inv_7"})
	if !isErr || !strings.Contains(text, "ML-DSA") {
		t.Fatalf("a version 3 receipt was not refused without the ML-DSA key: %v %q", isErr, text)
	}
	if got := e.executedCalls(t); len(got) != 0 {
		t.Fatalf("a call ran on a half-checked receipt: %v", got)
	}
}

// An ML-DSA key from another service doesn't verify this one's receipts,
// although the Ed25519 signature does.
func TestReceiptV3_WrongPQKeyIsRefused(t *testing.T) {
	e := setupV3(t)
	generatePQKey(t, e.dir, "other.pem", "other.pub.pem")
	s := e.startGate(t, e.liteURL, "ARCHYTAN_MCP_GATE_PQ_PUBLIC_KEY_PATH="+filepath.Join(e.dir, "other.pub.pem"))
	isErr, text := s.callTool("delete_invoice", map[string]any{"invoice_id": "inv_7"})
	if !isErr || !strings.Contains(text, "verification") {
		t.Fatalf("a receipt was accepted under another service's ML-DSA key: %v %q", isErr, text)
	}
	if got := e.executedCalls(t); len(got) != 0 {
		t.Fatalf("a call ran under the wrong ML-DSA key: %v", got)
	}
}
