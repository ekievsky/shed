package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestIsValidAgent(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"claude", true},
		{"CODEX", true},
		{" agy ", true},
		{"gemini", false},
		{"", false},
	}
	for _, tc := range tests {
		if got := IsValidAgent(tc.in); got != tc.want {
			t.Errorf("IsValidAgent(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestLoadSaveRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shed", "config.json")

	// Missing file returns zero Config with nil error.
	cfg, err := LoadFrom(path)
	if err != nil {
		t.Fatalf("LoadFrom missing file returned error: %v", err)
	}
	if cfg.Agent != "" || cfg.Model != "" {
		t.Fatalf("expected empty config, got %+v", cfg)
	}

	want := Config{Agent: "codex", Model: "gpt-5"}
	if err := SaveTo(path, Config{Agent: " CODEX ", Model: " gpt-5 "}); err != nil {
		t.Fatalf("SaveTo failed: %v", err)
	}

	got, err := LoadFrom(path)
	if err != nil {
		t.Fatalf("LoadFrom failed: %v", err)
	}
	if got != want {
		t.Fatalf("LoadFrom = %+v, want %+v", got, want)
	}

	if err := SaveTo(path, Config{Agent: "invalid"}); err == nil {
		t.Fatalf("expected SaveTo to reject invalid agent")
	}
}

func TestLoadInvalidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFrom(path); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestDefaultPathXDG(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/tmp/custom-xdg")
	p, err := DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	want := "/tmp/custom-xdg/shed/config.json"
	if p != want {
		t.Fatalf("DefaultPath() = %q, want %q", p, want)
	}
}

func TestDetectAgents(t *testing.T) {
	agents := detectAgentsWith(func(bin string) (string, error) {
		if bin == "claude" {
			return "/usr/local/bin/claude", nil
		}
		return "", errors.New("not found")
	})
	if len(agents) != 3 {
		t.Fatalf("expected 3 supported agents, got %d", len(agents))
	}
	if !agents[0].Installed || agents[0].Path != "/usr/local/bin/claude" {
		t.Fatalf("expected claude installed, got %+v", agents[0])
	}
	if agents[1].Installed || agents[2].Installed {
		t.Fatalf("expected codex and agy not installed, got %+v", agents)
	}
}
