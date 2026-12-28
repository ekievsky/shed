package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ekievsky/shed/internal/types"
)

const (
	maxDirsPerSection = 12
	maxAnomalies      = 6
	maxHotspots       = 30
)

// BuildPrompt creates a compact verification prompt embedding the deterministic ScanReport.
func BuildPrompt(scan *types.ScanReport) (string, error) {
	compact := compactScan(scan)
	payload, err := json.MarshalIndent(compact, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal compact scan report: %w", err)
	}

	var b strings.Builder
	b.WriteString(`You are the read-only verification agent for "shed", a macOS disk-audit CLI.

IRON RULE: NEVER delete, move, rename, truncate, or modify any file. Only read-only inspection (du -h -d 1, ls -lhS, stat, head).

YOUR TASK:
1. Review the compact local ScanReport JSON below. The local scanner already measured known dev hotspots and flagged the top anomalies.
2. Double-check ONLY genuinely unexplained anomalies with AT MOST 4 fast single read-only commands total (` + "`du -h -d 1 <path>`" + ` or ` + "`ls -lhS <path>`" + `, no shell chains).
   - Do NOT inspect obvious apps/games/internals (Steam, Cursor, Safari, Chrome, Discord, Slack, Notes, Battle.net, Whisky, CrossOver, Blitz) — classify them directly as Tier 3 ` + "`manual_hint`" + `.
   - Do NOT scan ` + "`~/Library/Mobile Documents`" + ` or ` + "`~/Library/CloudStorage`" + ` (iCloud/FileProvider mounts stall).
   - Do NOT re-scan the whole home directory or any already-sized hotspot.
   - If any inspection command is denied or unavailable, immediately finish and return the complete AuditReport JSON from the provided ScanReport.
3. Produce a verified, deduplicated, tiered AuditReport JSON conforming strictly to the required schema:
   - Tier 1: safe, regenerable (caches, Go/Rust/Elixir/frontend/Xcode build artifacts, unavailable simulators, old iOS DeviceSupport, VS Code orphans, ShipIt/updater caches, Docker prune, pre-commit).
   - Tier 2: regenerable with re-download cost (old simulator runtimes, Android SDK images/AVDs, package caches like pnpm/yarn/bun/npm/uv/pip/cargo/gradle/maven/helm/terraform, Playwright/Cypress browsers, node_modules/Pods/venv/.terraform, Minikube, local LLM & ML weights like Ollama/LM Studio/HuggingFace/PyTorch).
   - Tier 3: user judgment (games, personal media, Photos Library, duplicate archives/folders, leftover installers, Xcode Archives, Colima/Lima VMs, app internals).

IMPORTANT RULES:
- Avoid double-counting mounted CoreSimulator DMGs vs AssetsV2 or overlapping parent/child paths.
- Keep the newest iOS DeviceSupport version (do not include it in the deletion action).
- Keep the newest installed iOS/watchOS simulator runtime in Tier 3 (usually keep), not Tier 1.
- Never recommend deleting com.apple.os.update-* snapshots; explain them in snapshots_note instead.
- Never use trash_path on app internals (Chrome/Safari profiles, Cursor globalStorage, ~/Library/Group Containers, Photos Library, ~/.ssh, ~/.gnupg, ~/.aws, ~/Library/Keychains). Use action.kind = "manual_hint" and explain the app's own UI/command instead.
- Use action.kind = "manual_hint" for ~/.Trash, ~/.ollama/models, ~/.lmstudio/models, Xcode Archives, and personal folders/games.
- Allowed action.kind values: trash_path, simctl_delete_unavailable, simctl_delete_runtime, simctl_erase_previews, brew_cleanup, docker_prune, manual_hint.
- For simctl_delete_runtime, set action.runtime_uuid to the exact UUID from the hotspot meta/action.
- For trash_path, set action.path (single path) and/or action.paths (multiple absolute paths). Leave unused fields as "" or [].
- Return ONLY valid JSON matching the schema — no prose outside the JSON.

SCAN REPORT JSON:
`)
	b.Write(payload)
	b.WriteByte('\n')
	return b.String(), nil
}

func compactScan(scan *types.ScanReport) *types.ScanReport {
	if scan == nil {
		return &types.ScanReport{}
	}
	c := &types.ScanReport{
		ScannedAt:       scan.ScannedAt,
		HomeDir:         scan.HomeDir,
		Disk:            scan.Disk,
		Snapshots:       scan.Snapshots,
		Hotspots:        capHotspots(scan.Hotspots, maxHotspots),
		TopDirs:         capDirs(scan.TopDirs, maxDirsPerSection),
		LibraryDirs:     capDirs(scan.LibraryDirs, maxDirsPerSection),
		AppSupportDirs:  capDirs(scan.AppSupportDirs, maxDirsPerSection),
		CacheDirs:       capDirs(scan.CacheDirs, maxDirsPerSection),
		ContainerDirs:   capDirs(scan.ContainerDirs, maxDirsPerSection),
		ApplicationDirs: capDirs(scan.ApplicationDirs, maxDirsPerSection),
		Anomalies:       capAnomalies(scan.Anomalies, maxAnomalies),
		Errors:          capStrings(scan.Errors, 10),
	}
	return c
}

func capHotspots(in []types.Hotspot, limit int) []types.Hotspot {
	if len(in) <= limit {
		return trimHotspotPaths(in)
	}
	return trimHotspotPaths(in[:limit])
}

func trimHotspotPaths(in []types.Hotspot) []types.Hotspot {
	out := make([]types.Hotspot, len(in))
	for i, h := range in {
		cp := h
		if len(h.Paths) > 25 {
			cp.Paths = h.Paths[:25]
			cp.Action.Paths = h.Paths[:25]
			cp.Details = fmt.Sprintf("%s (showing first 25 of %d paths in prompt)", h.Details, len(h.Paths))
		}
		out[i] = cp
	}
	return out
}

func capDirs(in []types.DirEntry, limit int) []types.DirEntry {
	if len(in) > limit {
		return in[:limit]
	}
	return in
}

func capAnomalies(in []types.Anomaly, limit int) []types.Anomaly {
	if len(in) > limit {
		return in[:limit]
	}
	return in
}

func capStrings(in []string, limit int) []string {
	if len(in) > limit {
		return in[:limit]
	}
	return in
}
