package types

import "time"

// DiskInfo represents real APFS volume capacity from df.
type DiskInfo struct {
	Filesystem  string `json:"filesystem"`
	MountPoint  string `json:"mount_point"`
	TotalBytes  int64  `json:"total_bytes"`
	UsedBytes   int64  `json:"used_bytes"`
	AvailBytes  int64  `json:"avail_bytes"`
	CapacityPct int    `json:"capacity_pct"`
}

// SnapshotInfo represents a local APFS snapshot from tmutil.
type SnapshotInfo struct {
	Name          string `json:"name"`
	SystemManaged bool   `json:"system_managed"`
}

// ActionKind enumerates the only executable actions shed supports.
type ActionKind string

const (
	ActionTrashPath               ActionKind = "trash_path"
	ActionSimctlDeleteUnavailable ActionKind = "simctl_delete_unavailable"
	ActionSimctlDeleteRuntime     ActionKind = "simctl_delete_runtime"
	ActionSimctlErasePreviews     ActionKind = "simctl_erase_previews"
	ActionBrewCleanup             ActionKind = "brew_cleanup"
	ActionDockerPrune             ActionKind = "docker_prune"
	ActionManualHint              ActionKind = "manual_hint"
)

// Action is a typed, auditable descriptor mapped to a hardcoded Go executor.
type Action struct {
	Kind        ActionKind `json:"kind"`
	Path        string     `json:"path,omitempty"`
	Paths       []string   `json:"paths,omitempty"`
	RuntimeUUID string     `json:"runtime_uuid,omitempty"`
	DisplayCmd  string     `json:"display_cmd,omitempty"`
	Hint        string     `json:"hint,omitempty"`
}

// AllPaths returns all filesystem paths associated with an Action, deduplicated.
func (a Action) AllPaths() []string {
	seen := make(map[string]struct{}, 1+len(a.Paths))
	var out []string
	if a.Path != "" {
		seen[a.Path] = struct{}{}
		out = append(out, a.Path)
	}
	for _, p := range a.Paths {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// Hotspot is a deterministic finding produced by internal/scanner.
type Hotspot struct {
	ID            string            `json:"id"`
	Category      string            `json:"category"`
	Title         string            `json:"title"`
	Path          string            `json:"path,omitempty"`
	Paths         []string          `json:"paths,omitempty"`
	SizeBytes     int64             `json:"size_bytes"`
	Details       string            `json:"details,omitempty"`
	SuggestedTier int               `json:"suggested_tier"`
	Action        Action            `json:"action"`
	Meta          map[string]string `json:"meta,omitempty"`
}

// DirEntry is a top-level directory or file measurement.
type DirEntry struct {
	Path      string    `json:"path"`
	SizeBytes int64     `json:"size_bytes"`
	ModTime   time.Time `json:"mod_time,omitempty"`
	IsDir     bool      `json:"is_dir"`
}

// Anomaly flags large unmatched directories, size mismatches, or duplicates for the agent to inspect.
type Anomaly struct {
	Kind      string `json:"kind"` // "unmatched_dir", "size_mismatch", "duplicate_pair", "large_file"
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	Details   string `json:"details"`
}

// ScanReport is the compact deterministic output handed to the AI agent.
type ScanReport struct {
	ScannedAt       time.Time      `json:"scanned_at"`
	HomeDir         string         `json:"home_dir"`
	Disk            DiskInfo       `json:"disk"`
	Snapshots       []SnapshotInfo `json:"snapshots,omitempty"`
	Hotspots        []Hotspot      `json:"hotspots,omitempty"`
	TopDirs         []DirEntry     `json:"top_dirs,omitempty"`
	LibraryDirs     []DirEntry     `json:"library_dirs,omitempty"`
	AppSupportDirs  []DirEntry     `json:"app_support_dirs,omitempty"`
	CacheDirs       []DirEntry     `json:"cache_dirs,omitempty"`
	ContainerDirs   []DirEntry     `json:"container_dirs,omitempty"`
	ApplicationDirs []DirEntry     `json:"application_dirs,omitempty"`
	Anomalies       []Anomaly      `json:"anomalies,omitempty"`
	Errors          []string       `json:"errors,omitempty"`
}

// AuditItem is a single verified cleanup recommendation shown in the TUI.
type AuditItem struct {
	ID        string `json:"id"`
	Tier      int    `json:"tier"` // 1 = safe/regenerable, 2 = re-download cost, 3 = user judgment
	Title     string `json:"title"`
	SizeBytes int64  `json:"size_bytes"`
	Path      string `json:"path"`
	Reason    string `json:"reason"`
	Caution   string `json:"caution"`
	Action    Action `json:"action"`
}

// AuditReport is the verified structured report returned by the AI agent (or fallback).
type AuditReport struct {
	Headline              string      `json:"headline"`
	LowSpaceWarning       string      `json:"low_space_warning"`
	TotalReclaimableBytes int64       `json:"total_reclaimable_bytes"`
	Tier1Bytes            int64       `json:"tier1_bytes"`
	Tier2Bytes            int64       `json:"tier2_bytes"`
	Tier3Bytes            int64       `json:"tier3_bytes"`
	Items                 []AuditItem `json:"items"`
	SnapshotsNote         string      `json:"snapshots_note"`
	SuggestedOrder        []string    `json:"suggested_order"`
}

// RecomputeTotals recalculates tier and total reclaimable byte counters from Items.
func (r *AuditReport) RecomputeTotals() {
	var t1, t2, t3 int64
	for _, it := range r.Items {
		if it.SizeBytes < 0 {
			continue
		}
		switch it.Tier {
		case 1:
			t1 += it.SizeBytes
		case 2:
			t2 += it.SizeBytes
		case 3:
			t3 += it.SizeBytes
		}
	}
	r.Tier1Bytes = t1
	r.Tier2Bytes = t2
	r.Tier3Bytes = t3
	r.TotalReclaimableBytes = t1 + t2 + t3
}
