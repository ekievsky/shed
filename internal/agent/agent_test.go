package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ekievsky/shed/internal/config"
	"github.com/ekievsky/shed/internal/types"
)

func TestAuditReportJSONSchemaIsStrictValidJSON(t *testing.T) {
	var schema map[string]any
	if err := json.Unmarshal([]byte(AuditReportJSONSchema), &schema); err != nil {
		t.Fatalf("AuditReportJSONSchema invalid JSON: %v", err)
	}
	// Verify every object node has additionalProperties: false and required matching properties.
	var check func(node map[string]any, path string)
	check = func(node map[string]any, path string) {
		if typ, _ := node["type"].(string); typ == "object" {
			if ap, ok := node["additionalProperties"].(bool); !ok || ap {
				t.Errorf("%s: object missing additionalProperties: false", path)
			}
			props, _ := node["properties"].(map[string]any)
			reqRaw, _ := node["required"].([]any)
			reqSet := make(map[string]bool)
			for _, r := range reqRaw {
				if s, ok := r.(string); ok {
					reqSet[s] = true
				}
			}
			for k, v := range props {
				if !reqSet[k] {
					t.Errorf("%s: property %q missing from required", path, k)
				}
				if sub, ok := v.(map[string]any); ok {
					check(sub, path+"."+k)
				}
			}
		}
		if items, ok := node["items"].(map[string]any); ok {
			check(items, path+"[]")
		}
	}
	check(schema, "$")
}

func TestParseAuditReportFormatsAndSanitization(t *testing.T) {
	sample := `{
  "headline": "879 GiB used / 926 GiB total — 10 GiB free",
  "low_space_warning": "Low space!",
  "total_reclaimable_bytes": 0,
  "tier1_bytes": 0,
  "tier2_bytes": 0,
  "tier3_bytes": 0,
  "snapshots_note": "com.apple.os.update-* are system-managed",
  "suggested_order": ["DerivedData"],
  "items": [
    {
      "id": "dd",
      "tier": 1,
      "title": "Xcode DerivedData",
      "size_bytes": 8000000000,
      "path": "/Users/alice/Library/Developer/Xcode/DerivedData",
      "reason": "Regenerable build cache",
      "caution": "",
      "action": {"kind": "trash_path", "path": "/Users/alice/Library/Developer/Xcode/DerivedData", "paths": [], "runtime_uuid": "", "display_cmd": "", "hint": ""}
    },
    {
      "id": "ssh",
      "tier": 1,
      "title": "Bad SSH",
      "size_bytes": 1000,
      "path": "/Users/alice/.ssh",
      "reason": "Should be downgraded",
      "caution": "",
      "action": {"kind": "trash_path", "path": "/Users/alice/.ssh", "paths": [], "runtime_uuid": "", "display_cmd": "", "hint": ""}
    }
  ]
}`

	cases := []struct {
		name string
		raw  string
	}{
		{"raw", sample},
		{"fenced", "Here is the report:\n```json\n" + sample + "\n```\n"},
		{"claude_envelope", func() string {
			b, _ := json.Marshal(map[string]any{"type": "result", "result": "```json\n" + sample + "\n```"})
			return string(b)
		}()},
		{"structured_output_envelope", func() string {
			var obj map[string]any
			_ = json.Unmarshal([]byte(sample), &obj)
			b, _ := json.Marshal(map[string]any{"structured_output": obj})
			return string(b)
		}()},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := ParseAuditReport([]byte(tc.raw), "/Users/alice")
			if err != nil {
				t.Fatalf("ParseAuditReport failed: %v", err)
			}
			if rep.Tier1Bytes != 8000001000 || rep.TotalReclaimableBytes != 8000001000 {
				t.Errorf("totals not recomputed properly: t1=%d total=%d", rep.Tier1Bytes, rep.TotalReclaimableBytes)
			}
			if rep.Items[0].Action.Kind != types.ActionTrashPath {
				t.Errorf("expected DerivedData trash_path, got %s", rep.Items[0].Action.Kind)
			}
			if rep.Items[1].Action.Kind != types.ActionManualHint {
				t.Errorf("expected .ssh downgraded to manual_hint, got %s", rep.Items[1].Action.Kind)
			}
		})
	}

	if _, err := ParseAuditReport([]byte(""), "/Users/alice"); err == nil {
		t.Error("expected error on empty output")
	}
	if _, err := ParseAuditReport([]byte("not json at all"), "/Users/alice"); err == nil {
		t.Error("expected error on non-json output")
	}

	// Regression: Claude exits 0 with is_error: true when unauthenticated.
	claudeErr := `{"type":"result","is_error":true,"result":"API Error: 401 · Please run /login"}`
	if _, err := ParseAuditReport([]byte(claudeErr), "/Users/alice"); err == nil || !strings.Contains(err.Error(), "Please run /login") {
		t.Errorf("expected actionable Claude login error, got: %v", err)
	}

	// Regression: Antigravity status != SUCCESS.
	agyErr := `{"status":"ERROR","response":"quota exceeded"}`
	if _, err := ParseAuditReport([]byte(agyErr), "/Users/alice"); err == nil || !strings.Contains(err.Error(), "quota exceeded") {
		t.Errorf("expected actionable agy error, got: %v", err)
	}

	// Regression: Antigravity exits 0 with status SUCCESS, empty response, and denied_actions.
	agyDenied := `{"status":"SUCCESS","response":"","denied_actions":[{"action":"command","display_name":"Bash"}]}`
	if _, err := ParseAuditReport([]byte(agyDenied), "/Users/alice"); err == nil || !strings.Contains(err.Error(), "Bash") {
		t.Errorf("expected actionable agy denied_actions error, got: %v", err)
	}

	// Regression: Antigravity stream-json result event wrapping structured_output.
	var obj map[string]any
	_ = json.Unmarshal([]byte(sample), &obj)
	streamOK, _ := json.Marshal(map[string]any{"event": "result", "result": map[string]any{"status": "SUCCESS", "structured_output": obj}})
	if rep, err := ParseAuditReport(streamOK, "/Users/alice"); err != nil || len(rep.Items) != 2 {
		t.Errorf("expected stream-json result parsed cleanly, got rep=%+v err=%v", rep, err)
	}

	// Regression: Antigravity stream-json result event wrapping denied_actions.
	streamDenied := `{"event":"result","result":{"status":"SUCCESS","response":"","denied_actions":[{"action":"command","display_name":"Bash"}]}}`
	if _, err := ParseAuditReport([]byte(streamDenied), "/Users/alice"); err == nil || !strings.Contains(err.Error(), "Bash") {
		t.Errorf("expected stream-json denied_actions error, got: %v", err)
	}
}

func TestBuildArgsAllAdapters(t *testing.T) {
	home := "/Users/alice"

	cr, _ := NewRunner(config.AgentClaude, "sonnet")
	bin, args, err := cr.(*CLIRunner).BuildArgs(home, "/tmp/s.json", "/tmp/o.json", "hello")
	if err != nil || bin != "claude" {
		t.Fatalf("claude BuildArgs = (%q, %v, %v)", bin, args, err)
	}
	for _, want := range []string{"-p", "--permission-mode", "plan", "--strict-mcp-config", "--mcp-config", "--disallowedTools", "Write", "--model", "sonnet", "--add-dir", home} {
		if !slices.Contains(args, want) {
			t.Errorf("claude args missing %q: %v", want, args)
		}
	}

	xr, _ := NewRunner(config.AgentCodex, "")
	bin, args, err = xr.(*CLIRunner).BuildArgs(home, "/tmp/s.json", "/tmp/o.json", "hello")
	if err != nil || bin != "codex" {
		t.Fatalf("codex BuildArgs = (%q, %v, %v)", bin, args, err)
	}
	for _, want := range []string{"exec", "--sandbox", "read-only", "--output-schema", "/tmp/s.json", "-o", "/tmp/o.json", "--ignore-user-config", "-"} {
		if !slices.Contains(args, want) {
			t.Errorf("codex args missing %q: %v", want, args)
		}
	}
	if slices.Contains(args, "-m") {
		t.Errorf("did not expect -m when model empty: %v", args)
	}

	ar, _ := NewRunner(config.AgentAgy, "gemini")
	bin, args, err = ar.(*CLIRunner).BuildArgs(home, "/tmp/s.json", "/tmp/o.json", "hello world")
	if err != nil || bin != "agy" {
		t.Fatalf("agy BuildArgs = (%q, %v, %v)", bin, args, err)
	}
	for _, want := range []string{"--mode", "plan", "--effort", "medium", "--settings", "stream-json", "--json-schema", "/tmp/s.json", "--model", "gemini", "--add-dir", home, "-p=hello world"} {
		if !slices.Contains(args, want) {
			t.Errorf("agy args missing %q: %v", want, args)
		}
	}
	if slices.Contains(args, "--sandbox") {
		t.Errorf("did not expect --sandbox for agy (blocks ~/Desktop and ~/Library/Application Support): %v", args)
	}
	if slices.Contains(args, "--disable-slash-commands") {
		t.Errorf("did not expect --disable-slash-commands (it disables --mode plan): %v", args)
	}
}

func TestBuildPromptAndFallbackReport(t *testing.T) {
	scan := &types.ScanReport{
		HomeDir: "/Users/alice",
		Disk: types.DiskInfo{
			TotalBytes:  1000 * 1024 * 1024 * 1024,
			UsedBytes:   990 * 1024 * 1024 * 1024,
			AvailBytes:  10 * 1024 * 1024 * 1024,
			CapacityPct: 99,
		},
		Snapshots: []types.SnapshotInfo{{Name: "com.apple.os.update-MSUPrepareUpdate", SystemManaged: true}},
		Hotspots: []types.Hotspot{
			{
				ID:            "h1",
				Title:         "DerivedData",
				Path:          "/Users/alice/Library/Developer/Xcode/DerivedData",
				SizeBytes:     8 * 1024 * 1024 * 1024,
				SuggestedTier: 1,
				Action:        types.Action{Kind: types.ActionTrashPath, Path: "/Users/alice/Library/Developer/Xcode/DerivedData"},
			},
		},
	}

	prompt, err := BuildPrompt(scan)
	if err != nil {
		t.Fatalf("BuildPrompt failed: %v", err)
	}
	if !strings.Contains(prompt, "IRON RULE") || !strings.Contains(prompt, "DerivedData") {
		t.Errorf("prompt missing expected content")
	}

	fb := BuildFallbackReport(scan)
	if fb.LowSpaceWarning == "" {
		t.Errorf("expected low space warning for 10 GiB free")
	}
	if fb.SnapshotsNote == "" {
		t.Errorf("expected snapshots note for com.apple.os.update-*")
	}
	if fb.Tier1Bytes != 8*1024*1024*1024 {
		t.Errorf("Tier1Bytes = %d, want 8 GiB", fb.Tier1Bytes)
	}
}

func TestFormatRunErrorAgyTimeoutHint(t *testing.T) {
	err := formatRunError(config.AgentAgy, "agy", errors.New("exit status 3"), `AGY_ERROR: {"status":"DEADLINE_EXCEEDED","reason":"print_timeout"}`)
	msg := err.Error()
	for _, want := range []string{"agy mcp list", "xcode", "[a]", "[f]"} {
		if !strings.Contains(msg, want) {
			t.Errorf("expected agy timeout hint to contain %q, got: %s", want, msg)
		}
	}
}

func TestDiagnoseMCPConfigFile(t *testing.T) {
	dir := t.TempDir()
	fastScript := filepath.Join(dir, "fast.py")
	py := `import sys, json
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":1,"result":{}}), flush=True)
    elif msg.get("method") == "tools/list":
        print(json.dumps({"jsonrpc":"2.0","id":2,"result":{"tools":[]}}), flush=True)
`
	if err := os.WriteFile(fastScript, []byte(py), 0o700); err != nil {
		t.Fatal(err)
	}

	cfg := map[string]any{
		"mcpServers": map[string]any{
			"fast":     map[string]any{"command": "python3", "args": []string{fastScript}},
			"hanging":  map[string]any{"command": "sleep", "args": []string{"30"}},
			"disabled": map[string]any{"command": "sleep", "args": []string{"30"}, "disabled": true},
		},
	}
	b, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(dir, "mcp_config.json")
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	hanging := diagnoseMCPConfigFile(t.Context(), cfgPath, 600*time.Millisecond)
	elapsed := time.Since(start)
	if len(hanging) != 1 || hanging[0] != "hanging" {
		t.Fatalf("expected [hanging], got %v", hanging)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("expected fast probe, took %s", elapsed)
	}
}
