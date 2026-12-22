// Copyright 2026 High ArchyTech Solutions
// SPDX-License-Identifier: Apache-2.0

package httpfront

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/high-archytech-solutions/archytan-mcp-gate/v2/internal/mcpgate"
)

// The muse-email example's files must load: the MCP gate's config as
// strictly as the gate reads it, and every write it maps held in the
// policy.
func TestMuseEmailExample(t *testing.T) {
	cfg, err := mcpgate.LoadConfig("../../examples/muse-email/mcp-gate.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../examples/muse-email/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var pol struct {
		Actions []struct {
			Action string `json:"action"`
			Hold   *struct {
				ApproverRoles []string `json:"approver_roles"`
			} `json:"hold"`
		} `json:"actions"`
	}
	if err := json.Unmarshal(raw, &pol); err != nil {
		t.Fatal(err)
	}
	held := map[string]bool{}
	known := map[string]bool{}
	for _, a := range pol.Actions {
		known[a.Action] = true
		held[a.Action] = a.Hold != nil && len(a.Hold.ApproverRoles) > 0
	}
	for name, m := range cfg.Tools {
		if !known[m.Action] {
			t.Errorf("tool %s maps to %s, which the policy doesn't name", name, m.Action)
		}
		if m.Action != "email.read" && !held[m.Action] {
			t.Errorf("tool %s writes (%s) but the policy doesn't hold it for approval", name, m.Action)
		}
	}
}
