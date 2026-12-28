package scanner

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/ekievsky/shed/internal/types"
)

// ReadDiskInfo reads real APFS data-volume usage via df -k /System/Volumes/Data (fallback df -k /).
func ReadDiskInfo(ctx context.Context) (types.DiskInfo, error) {
	out, err := exec.CommandContext(ctx, "df", "-k", "/System/Volumes/Data").Output()
	if err != nil {
		out, err = exec.CommandContext(ctx, "df", "-k", "/").Output()
		if err != nil {
			return types.DiskInfo{}, fmt.Errorf("df failed: %w", err)
		}
	}
	return ParseDFOutput(string(out))
}

// ParseDFOutput parses `df -k` output into DiskInfo (converting 1 KiB blocks to bytes).
func ParseDFOutput(out string) (types.DiskInfo, error) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		return types.DiskInfo{}, fmt.Errorf("unexpected df output: %q", out)
	}
	fields := strings.Fields(lines[len(lines)-1])
	if len(fields) < 6 {
		return types.DiskInfo{}, fmt.Errorf("unexpected df line: %q", lines[len(lines)-1])
	}
	totalK, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return types.DiskInfo{}, fmt.Errorf("parse df total blocks: %w", err)
	}
	usedK, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil {
		return types.DiskInfo{}, fmt.Errorf("parse df used blocks: %w", err)
	}
	availK, err := strconv.ParseInt(fields[3], 10, 64)
	if err != nil {
		return types.DiskInfo{}, fmt.Errorf("parse df avail blocks: %w", err)
	}
	// On macOS df -k columns are: Filesystem 1024-blocks Used Available Capacity iused ifree %iused Mounted
	capStr := strings.TrimSuffix(fields[4], "%")
	capPct, _ := strconv.Atoi(capStr)
	mount := fields[len(fields)-1]

	return types.DiskInfo{
		Filesystem:  fields[0],
		MountPoint:  mount,
		TotalBytes:  totalK * 1024,
		UsedBytes:   usedK * 1024,
		AvailBytes:  availK * 1024,
		CapacityPct: capPct,
	}, nil
}

// ListSnapshots lists local APFS snapshots on /.
func ListSnapshots(ctx context.Context) ([]types.SnapshotInfo, error) {
	out, err := exec.CommandContext(ctx, "tmutil", "listlocalsnapshots", "/").Output()
	if err != nil {
		return nil, fmt.Errorf("tmutil listlocalsnapshots failed: %w", err)
	}
	return ParseSnapshotsOutput(string(out)), nil
}

// ParseSnapshotsOutput parses `tmutil listlocalsnapshots /` output.
func ParseSnapshotsOutput(out string) []types.SnapshotInfo {
	var snaps []types.SnapshotInfo
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Snapshots for ") {
			continue
		}
		snaps = append(snaps, types.SnapshotInfo{
			Name:          line,
			SystemManaged: strings.HasPrefix(line, "com.apple.os.update-"),
		})
	}
	return snaps
}
