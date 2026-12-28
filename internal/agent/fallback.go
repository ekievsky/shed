package agent

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ekievsky/shed/internal/safety"
	"github.com/ekievsky/shed/internal/types"
)

// BuildFallbackReport converts a local ScanReport into a valid AuditReport when the user
// chooses to view local results after an agent error or timeout.
func BuildFallbackReport(scan *types.ScanReport) *types.AuditReport {
	if scan == nil {
		return &types.AuditReport{Headline: "No scan data available"}
	}

	report := &types.AuditReport{
		Items:          make([]types.AuditItem, 0, len(scan.Hotspots)+len(scan.Anomalies)),
		SuggestedOrder: []string{},
	}

	const lowSpaceThreshold = 15 * 1024 * 1024 * 1024
	if scan.Disk.AvailBytes > 0 && scan.Disk.AvailBytes < lowSpaceThreshold {
		report.LowSpaceWarning = fmt.Sprintf("Critically low free space: %.1f GiB available (%d%% full).",
			float64(scan.Disk.AvailBytes)/(1024*1024*1024), scan.Disk.CapacityPct)
	}

	for _, h := range scan.Hotspots {
		tier := h.SuggestedTier
		if tier < 1 || tier > 3 {
			tier = 3
		}
		path := h.Path
		if path == "" && len(h.Paths) > 0 {
			path = h.Paths[0]
		}
		report.Items = append(report.Items, types.AuditItem{
			ID:        h.ID,
			Tier:      tier,
			Title:     h.Title,
			SizeBytes: h.SizeBytes,
			Path:      path,
			Reason:    h.Details,
			Caution:   "Local scan result (AI verification skipped).",
			Action:    h.Action,
		})
	}

	for i, a := range scan.Anomalies {
		report.Items = append(report.Items, types.AuditItem{
			ID:        fmt.Sprintf("anomaly-%d", i+1),
			Tier:      3,
			Title:     fmt.Sprintf("Review: %s (%s)", a.Kind, a.Path),
			SizeBytes: a.SizeBytes,
			Path:      a.Path,
			Reason:    a.Details,
			Caution:   "Unverified anomaly — inspect before deleting.",
			Action: types.Action{
				Kind: types.ActionManualHint,
				Path: a.Path,
				Hint: "Inspect in Finder or Terminal (press o to reveal).",
			},
		})
	}

	sort.Slice(report.Items, func(i, j int) bool {
		if report.Items[i].Tier != report.Items[j].Tier {
			return report.Items[i].Tier < report.Items[j].Tier
		}
		return report.Items[i].SizeBytes > report.Items[j].SizeBytes
	})

	var sysSnaps []string
	for _, s := range scan.Snapshots {
		if s.SystemManaged {
			sysSnaps = append(sysSnaps, s.Name)
		}
	}
	if len(sysSnaps) > 0 {
		report.SnapshotsNote = fmt.Sprintf("System-managed APFS snapshots detected (%d: %s). Do not run tmutil delete — macOS manages these automatically.",
			len(sysSnaps), strings.Join(sysSnaps, ", "))
	}

	safety.SanitizeReport(scan.HomeDir, report)
	report.RecomputeTotals()

	report.Headline = fmt.Sprintf("%.1f GiB used / %.1f GiB total (%d%%) — %.1f GiB free · ~%.1f GiB reclaimable (local scan only)",
		float64(scan.Disk.UsedBytes)/(1024*1024*1024),
		float64(scan.Disk.TotalBytes)/(1024*1024*1024),
		scan.Disk.CapacityPct,
		float64(scan.Disk.AvailBytes)/(1024*1024*1024),
		float64(report.TotalReclaimableBytes)/(1024*1024*1024))
	return report
}
