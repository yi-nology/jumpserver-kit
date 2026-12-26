// Package integrations implements the client integration installer, the
// plugin/skill pack builders, and the runtime publish (timestamped copies plus
// the stable `current` pointer) shared by the management and execution planes.
//
// It needs nothing but the standard library and oekit's panic-safe goroutine
// helper: an operator (or an AI agent) can install this service into ZCode /
// MiniMax / CodeBuddy / Qoder / MiMo, build the plugin bundles, or publish the
// binary to its runtime directory from the released binary alone, with no
// Python runtime required.
package integrations

import (
	"encoding/json"
	"fmt"
	"os"
)

// Probe is the read-only tool call used by the Python interop verifier.
type Probe struct {
	Tool string         `json:"tool"`
	Args map[string]any `json:"args"`
}

// MimoIDs names the MiMo Desktop plugin and its MCP component.
type MimoIDs struct {
	PluginID string `json:"plugin_id"`
	McpID    string `json:"mcp_id"`
}

// Manifest is the per-service descriptor checked in at integrations/server.json.
// It carries the plane's names; the install/build logic itself is identical
// across planes and lives here once.
type Manifest struct {
	ServerName  string   `json:"server_name"`
	BinaryName  string   `json:"binary_name"`
	DisplayName string   `json:"display_name"`
	Description string   `json:"description"`
	Skills      []string `json:"skills"`
	TokenEnv    string   `json:"token_env"`
	TokenKey    string   `json:"token_key"`
	Probe       Probe    `json:"probe"`
	Mimo        MimoIDs  `json:"mimo"`
}

// LoadManifest reads and validates integrations/server.json.
func LoadManifest(path string) (*Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", path, err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	if m.ServerName == "" || m.BinaryName == "" || m.TokenEnv == "" || m.TokenKey == "" {
		return nil, fmt.Errorf("manifest %s is missing server_name / binary_name / token_env / token_key", path)
	}
	return &m, nil
}
