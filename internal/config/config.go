package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Supported BYOA agent CLI identifiers.
const (
	AgentClaude = "claude"
	AgentCodex  = "codex"
	AgentAgy    = "agy"
)

// Config holds persisted user settings for shed.
type Config struct {
	Agent string `json:"agent"`
	Model string `json:"model,omitempty"`
}

// AgentInfo describes a supported agent CLI and whether it is installed on PATH.
type AgentInfo struct {
	ID          string
	DisplayName string
	Binary      string
	InstallHint string
	Path        string
	Installed   bool
}

// SupportedAgents returns the ordered list of supported BYOA agent CLIs.
func SupportedAgents() []AgentInfo {
	return []AgentInfo{
		{
			ID:          AgentClaude,
			DisplayName: "Claude Code",
			Binary:      "claude",
			InstallHint: "npm install -g @anthropic-ai/claude-code",
		},
		{
			ID:          AgentCodex,
			DisplayName: "Codex",
			Binary:      "codex",
			InstallHint: "npm install -g @openai/codex",
		},
		{
			ID:          AgentAgy,
			DisplayName: "Antigravity",
			Binary:      "agy",
			InstallHint: "https://antigravity.google/docs/getting-started",
		},
	}
}

// IsValidAgent reports whether id is one of the supported agent identifiers.
func IsValidAgent(id string) bool {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case AgentClaude, AgentCodex, AgentAgy:
		return true
	default:
		return false
	}
}

// AgentDisplayName returns the human-readable name for a supported agent ID.
func AgentDisplayName(id string) string {
	for _, a := range SupportedAgents() {
		if a.ID == id {
			return a.DisplayName
		}
	}
	return id
}

// DetectAgents checks which supported agent CLIs are available via exec.LookPath.
func DetectAgents() []AgentInfo {
	return detectAgentsWith(exec.LookPath)
}

func detectAgentsWith(lookPath func(string) (string, error)) []AgentInfo {
	agents := SupportedAgents()
	for i := range agents {
		if p, err := lookPath(agents[i].Binary); err == nil && p != "" {
			agents[i].Path = p
			agents[i].Installed = true
		}
	}
	return agents
}

// DefaultPath returns ~/.config/shed/config.json (respecting XDG_CONFIG_HOME).
func DefaultPath() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "shed", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".config", "shed", "config.json"), nil
}

// Load reads config from the default path. A missing file returns zero Config and nil error.
func Load() (Config, error) {
	p, err := DefaultPath()
	if err != nil {
		return Config{}, err
	}
	return LoadFrom(p)
}

// LoadFrom reads config from an explicit path. A missing file returns zero Config and nil error.
func LoadFrom(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, nil
		}
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.Agent = strings.ToLower(strings.TrimSpace(cfg.Agent))
	cfg.Model = strings.TrimSpace(cfg.Model)
	return cfg, nil
}

// Save writes config to the default path.
func Save(cfg Config) error {
	p, err := DefaultPath()
	if err != nil {
		return err
	}
	return SaveTo(p, cfg)
}

// SaveTo writes config JSON atomically to an explicit path.
func SaveTo(path string, cfg Config) error {
	cfg.Agent = strings.ToLower(strings.TrimSpace(cfg.Agent))
	cfg.Model = strings.TrimSpace(cfg.Model)
	if cfg.Agent != "" && !IsValidAgent(cfg.Agent) {
		return fmt.Errorf("unsupported agent %q (expected claude, codex, or agy)", cfg.Agent)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename temp config: %w", err)
	}
	return nil
}
