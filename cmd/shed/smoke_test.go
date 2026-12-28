//go:build smoke

package main

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/ekievsky/shed/internal/agent"
	"github.com/ekievsky/shed/internal/scanner"
	"github.com/ekievsky/shed/internal/tui"
	"github.com/ekievsky/shed/internal/types"
)

func TestSmokeRealScan(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	start := time.Now()
	rep, err := scanner.Scan(ctx, "", func(stage string) {
		t.Logf("[+%5.1fs] %s", time.Since(start).Seconds(), stage)
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("scanner.Scan failed: %v", err)
	}
	t.Logf("Scan completed in %s", elapsed.Round(time.Millisecond))
	t.Logf("Disk: %s used / %s total (%d%%) — %s free",
		tui.FormatBytes(rep.Disk.UsedBytes),
		tui.FormatBytes(rep.Disk.TotalBytes),
		rep.Disk.CapacityPct,
		tui.FormatBytes(rep.Disk.AvailBytes))
	t.Logf("Snapshots: %d", len(rep.Snapshots))
	for _, s := range rep.Snapshots {
		t.Logf("  snap: %s (system=%v)", s.Name, s.SystemManaged)
	}
	t.Logf("Hotspots: %d", len(rep.Hotspots))
	for _, h := range rep.Hotspots {
		t.Logf("  [T%d] %9s  %-20s  %s (%s)", h.SuggestedTier, tui.FormatBytes(h.SizeBytes), h.Category, h.Title, h.Action.Kind)
	}
	t.Logf("Anomalies: %d", len(rep.Anomalies))
	for i, a := range rep.Anomalies {
		if i >= 15 {
			t.Logf("  ... (%d more anomalies)", len(rep.Anomalies)-i)
			break
		}
		t.Logf("  [%-14s] %9s  %s — %s", a.Kind, tui.FormatBytes(a.SizeBytes), a.Path, a.Details)
	}
	if len(rep.Errors) > 0 {
		t.Logf("Errors (%d):", len(rep.Errors))
		for _, e := range rep.Errors {
			t.Logf("  err: %s", e)
		}
	}

	if outPath := os.Getenv("SHED_SCAN_OUT"); outPath != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(outPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("Saved ScanReport (%d bytes) to %s", len(b), outPath)
	}
}

func TestSmokeAgentVerify(t *testing.T) {
	agentID := os.Getenv("SHED_SMOKE_AGENT")
	if agentID == "" {
		t.Skip("set SHED_SMOKE_AGENT=claude|codex|agy to run live agent verification smoke test")
	}

	var scan *types.ScanReport
	if inPath := os.Getenv("SHED_SCAN_IN"); inPath != "" {
		b, err := os.ReadFile(inPath)
		if err != nil {
			t.Fatalf("read SHED_SCAN_IN: %v", err)
		}
		var s types.ScanReport
		if err := json.Unmarshal(b, &s); err != nil {
			t.Fatalf("unmarshal SHED_SCAN_IN: %v", err)
		}
		scan = &s
	} else {
		home, _ := os.UserHomeDir()
		scan = &types.ScanReport{
			ScannedAt: time.Now().UTC(),
			HomeDir:   home,
			Disk: types.DiskInfo{
				Filesystem:  "/dev/disk3s5",
				MountPoint:  "/System/Volumes/Data",
				TotalBytes:  926 * 1024 * 1024 * 1024,
				UsedBytes:   879 * 1024 * 1024 * 1024,
				AvailBytes:  10 * 1024 * 1024 * 1024,
				CapacityPct: 99,
			},
			Snapshots: []types.SnapshotInfo{{Name: "com.apple.os.update-MSUPrepareUpdate", SystemManaged: true}},
			Hotspots: []types.Hotspot{
				{
					ID:            "xcode-deriveddata",
					Category:      "Xcode",
					Title:         "Xcode DerivedData",
					Path:          home + "/Library/Developer/Xcode/DerivedData",
					SizeBytes:     8 * 1024 * 1024 * 1024,
					Details:       "Regenerable build cache.",
					SuggestedTier: 1,
					Action:        types.Action{Kind: types.ActionTrashPath, Path: home + "/Library/Developer/Xcode/DerivedData"},
				},
			},
		}
	}

	runner, err := agent.NewRunner(agentID, "")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	rep, err := runner.Verify(context.Background(), scan, func(stage string) {
		t.Logf("[+%5.1fs] %s", time.Since(start).Seconds(), stage)
	})
	if err != nil {
		t.Fatalf("agent %s Verify failed after %s: %v", agentID, time.Since(start).Round(time.Millisecond), err)
	}
	t.Logf("Agent %s succeeded in %s: %d items, total reclaimable %s",
		agentID, time.Since(start).Round(time.Millisecond), len(rep.Items), tui.FormatBytes(rep.TotalReclaimableBytes))
	t.Logf("Headline: %s", rep.Headline)
	if rep.LowSpaceWarning != "" {
		t.Logf("Warning: %s", rep.LowSpaceWarning)
	}
	if rep.SnapshotsNote != "" {
		t.Logf("SnapshotsNote: %s", rep.SnapshotsNote)
	}
	for _, it := range rep.Items {
		t.Logf("  [T%d] %9s  %-42s  action=%s", it.Tier, tui.FormatBytes(it.SizeBytes), it.Title, it.Action.Kind)
	}
}

func TestSmokeDiagnoseMCP(t *testing.T) {
	start := time.Now()
	hanging := agent.DiagnoseHangingMCP(context.Background(), "", 4*time.Second)
	t.Logf("DiagnoseHangingMCP completed in %s: hanging=%v", time.Since(start).Round(time.Millisecond), hanging)
}
