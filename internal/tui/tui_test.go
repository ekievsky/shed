package tui

import (
	"context"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/ekievsky/shed/internal/config"
	"github.com/ekievsky/shed/internal/types"
)

func testReport() *types.AuditReport {
	r := &types.AuditReport{
		Headline:        "879 GiB used / 926 GiB total — 10 GiB free",
		LowSpaceWarning: "Only 10 GiB free!",
		SnapshotsNote:   "com.apple.os.update-* are system-managed.",
		Items: []types.AuditItem{
			{
				ID:        "dd",
				Tier:      1,
				Title:     "Xcode DerivedData",
				SizeBytes: 8 * 1024 * 1024 * 1024,
				Path:      "/Users/alice/Library/Developer/Xcode/DerivedData",
				Reason:    "Regenerable build cache",
				Action:    types.Action{Kind: types.ActionTrashPath, Path: "/Users/alice/Library/Developer/Xcode/DerivedData"},
			},
			{
				ID:        "ollama",
				Tier:      2,
				Title:     "Ollama Models",
				SizeBytes: 18 * 1024 * 1024 * 1024,
				Path:      "/Users/alice/.ollama/models",
				Reason:    "Remove via ollama rm",
				Action:    types.Action{Kind: types.ActionManualHint, Path: "/Users/alice/.ollama/models", Hint: "ollama rm qwen3-coder:30b"},
			},
		},
	}
	r.RecomputeTotals()
	return r
}

func TestPickerSavesAgentAndExitsInPickerOnlyMode(t *testing.T) {
	var saved config.Config
	m := NewModel(Options{
		PickerOnly: true,
		HomeDir:    "/Users/alice",
		Agents: []config.AgentInfo{
			{ID: "claude", DisplayName: "Claude Code", Binary: "claude", Installed: true},
			{ID: "codex", DisplayName: "Codex", Binary: "codex", Installed: true},
			{ID: "agy", DisplayName: "Antigravity", Binary: "agy", Installed: false},
		},
		SaveConfig: func(c config.Config) error {
			saved = c
			return nil
		},
	})

	// Verify prominent privacy & local-only disclaimer is shown in picker view.
	pickerView := strings.Join(strings.Fields(strings.ReplaceAll(m.View(), "│", " ")), " ")
	for _, want := range []string{"No data is ever sent to the tool creator", "handled locally", "selected agent CLI"} {
		if !strings.Contains(pickerView, want) {
			t.Errorf("picker view missing %q:\n%s", want, m.View())
		}
	}

	// Move down to codex and press enter.
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	updated, cmd := updated.(Model).Update(tea.KeyMsg{Type: tea.KeyEnter})
	got := updated.(Model)
	if saved.Agent != "codex" || got.SavedAgent != "codex" {
		t.Fatalf("expected codex saved, got cfg=%+v SavedAgent=%q", saved, got.SavedAgent)
	}
	if cmd == nil {
		t.Fatalf("expected tea.Quit cmd after PickerOnly selection")
	}
}

func TestReportSelectionConfirmAndDelete(t *testing.T) {
	var executed []types.Action
	m := NewModel(Options{
		HomeDir: "/Users/alice",
		Config:  config.Config{Agent: "claude"},
		ExecuteFn: func(_ context.Context, act types.Action) error {
			executed = append(executed, act)
			return nil
		},
		DiskInfoFn: func(_ context.Context) (types.DiskInfo, error) {
			return types.DiskInfo{TotalBytes: 1000, UsedBytes: 500, AvailBytes: 500, CapacityPct: 50}, nil
		},
	})

	// Verify scanning view includes full privacy disclaimer and spinner line is flush-left.
	rawScanView := m.View()
	scanView := strings.Join(strings.Fields(strings.ReplaceAll(rawScanView, "│", " ")), " ")
	for _, want := range []string{"No data is ever sent to the tool creator", "handled locally", "selected agent CLI"} {
		if !strings.Contains(scanView, want) {
			t.Errorf("scanning view missing %q:\n%s", want, rawScanView)
		}
	}
	for _, line := range strings.Split(rawScanView, "\n") {
		if strings.Contains(line, "Starting local read-only disk scan") {
			if strings.HasPrefix(line, " ") {
				t.Errorf("spinner line has unwanted leading whitespace: %q", line)
			}
			break
		}
	}

	// Transition scanDone -> verifyDone -> stateReport.
	u, _ := m.Update(scanDoneMsg{scan: &types.ScanReport{HomeDir: "/Users/alice", Disk: types.DiskInfo{TotalBytes: 1000, UsedBytes: 990, AvailBytes: 10, CapacityPct: 99}}})
	u, _ = u.(Model).Update(verifyDoneMsg{report: testReport()})
	repModel := u.(Model)
	if repModel.state != stateReport {
		t.Fatalf("expected stateReport, got %v", repModel.state)
	}

	// Render at 80x24 and 120x40 to confirm no panics and expected text.
	u, _ = repModel.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	if v := u.(Model).View(); !strings.Contains(v, "Xcode DerivedData") {
		t.Fatalf("expected report view to contain item title, got:\n%s", v)
	}
	u, _ = u.(Model).Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	_ = u.(Model).View()

	// Press '1' to select Tier 1 actionable items.
	u, _ = u.(Model).Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'1'}})
	repModel = u.(Model)
	if len(repModel.selectedItems()) != 1 || repModel.selectedItems()[0].ID != "dd" {
		t.Fatalf("expected only dd selected, got %+v", repModel.selectedItems())
	}

	// Move down to manual_hint item (ollama) and verify Space does NOT select it.
	u, _ = repModel.Update(tea.KeyMsg{Type: tea.KeyDown})
	u, _ = u.(Model).Update(tea.KeyMsg{Type: tea.KeySpace})
	if len(u.(Model).selectedItems()) != 1 {
		t.Fatalf("expected manual_hint item not selectable")
	}

	// Press 'd' -> confirm modal -> 'n' cancels without deleting.
	u, _ = u.(Model).Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	if u.(Model).state != stateConfirm {
		t.Fatalf("expected stateConfirm, got %v", u.(Model).state)
	}
	_ = u.(Model).View()
	u, _ = u.(Model).Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	if u.(Model).state != stateReport || len(executed) != 0 {
		t.Fatalf("expected cancel to return to stateReport with 0 executed actions")
	}

	// Press 'd' -> 'y' executes delete batch.
	u, _ = u.(Model).Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	u, cmd := u.(Model).Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	if u.(Model).state != stateDeleting || cmd == nil {
		t.Fatalf("expected stateDeleting after confirming")
	}
	// Run deleteResultMsg directly to simulate completion.
	u, _ = u.(Model).Update(deleteResultMsg{itemID: "dd", bytes: 8 * 1024 * 1024 * 1024})
	u, _ = u.(Model).Update(deleteBatchDoneMsg{disk: types.DiskInfo{TotalBytes: 1000, UsedBytes: 500, AvailBytes: 500, CapacityPct: 50}})
	final := u.(Model)
	if final.state != stateReport {
		t.Fatalf("expected return to stateReport after batch done, got %v", final.state)
	}
	if !final.completed["dd"] || final.reclaimedBytes != 8*1024*1024*1024 {
		t.Fatalf("expected dd completed with 8 GiB reclaimed, got completed=%v reclaimed=%d", final.completed, final.reclaimedBytes)
	}
}
