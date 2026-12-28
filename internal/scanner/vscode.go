package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/ekievsky/shed/internal/types"
)

type vscodeExtEntry struct {
	RelativeLocation string `json:"relativeLocation"`
}

// ParseVSCodeActiveExtensions extracts active relativeLocation folder names from extensions.json.
func ParseVSCodeActiveExtensions(data []byte) (map[string]struct{}, error) {
	var entries []vscodeExtEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("parse extensions.json: %w", err)
	}
	active := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		if e.RelativeLocation != "" {
			active[e.RelativeLocation] = struct{}{}
		}
	}
	return active, nil
}

// ScanVSCode detects unregistered/obsolete VS Code extension versions and CachedExtensionVSIXs.
func ScanVSCode(ctx context.Context, home string, cache *SizeCache) []types.Hotspot {
	var hotspots []types.Hotspot

	extDir := filepath.Join(home, ".vscode", "extensions")
	extJSONPath := filepath.Join(extDir, "extensions.json")
	if data, err := os.ReadFile(extJSONPath); err == nil {
		if active, pErr := ParseVSCodeActiveExtensions(data); pErr == nil {
			entries, err := os.ReadDir(extDir)
			if err == nil {
				var obsoletePaths []string
				var obsoleteBytes int64
				var totalBytes int64
				for _, ent := range entries {
					name := ent.Name()
					full := filepath.Join(extDir, name)
					sz, sErr := cache.Get(ctx, full)
					if sErr == nil {
						totalBytes += sz
					}
					if name == "extensions.json" || name == ".obsolete" || name == ".init-default-profile-extensions" {
						continue
					}
					if _, isActive := active[name]; isActive {
						continue
					}
					if sErr == nil {
						obsoleteBytes += sz
					}
					obsoletePaths = append(obsoletePaths, full)
				}
				cache.Set(extDir, totalBytes)
				sort.Strings(obsoletePaths)
				if obsoleteBytes >= defaultMinBytes && len(obsoletePaths) > 0 {
					hotspots = append(hotspots, types.Hotspot{
						ID:            "vscode-obsolete-extensions",
						Category:      "VS Code",
						Title:         fmt.Sprintf("VS Code Unregistered Extension Versions (%d old)", len(obsoletePaths)),
						Path:          extDir,
						Paths:         obsoletePaths,
						SizeBytes:     obsoleteBytes,
						Details:       fmt.Sprintf("%d directories not referenced by extensions.json; active extensions are kept untouched. Close VS Code before deleting.", len(obsoletePaths)),
						SuggestedTier: 1,
						Action: types.Action{
							Kind:  types.ActionTrashPath,
							Paths: obsoletePaths,
						},
					})
				}
			}
		}
	}

	vsixDir := filepath.Join(home, "Library", "Application Support", "Code", "CachedExtensionVSIXs")
	if sz, err := cache.Get(ctx, vsixDir); err == nil && sz >= defaultMinBytes {
		hotspots = append(hotspots, types.Hotspot{
			ID:            "vscode-cached-vsixs",
			Category:      "VS Code",
			Title:         "VS Code Cached Extension Installers (CachedExtensionVSIXs)",
			Path:          vsixDir,
			SizeBytes:     sz,
			Details:       "Downloaded .vsix installer packages kept after installation; VS Code re-downloads if needed.",
			SuggestedTier: 1,
			Action: types.Action{
				Kind: types.ActionTrashPath,
				Path: vsixDir,
			},
		})
	}

	return hotspots
}
