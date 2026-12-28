package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ekievsky/shed/internal/types"
)

type simctlDevice struct {
	UDID        string `json:"udid"`
	Name        string `json:"name"`
	State       string `json:"state"`
	IsAvailable bool   `json:"isAvailable"`
}

type simctlDevicesJSON struct {
	Devices map[string][]simctlDevice `json:"devices"`
}

// SimRuntime holds parsed info from `xcrun simctl runtime list -v`.
type SimRuntime struct {
	Platform   string
	Version    string
	Build      string
	UUID       string
	SizeBytes  int64
	LastUsedAt string
	Deletable  bool
}

var (
	runtimeHeaderRe = regexp.MustCompile(`^(iOS|watchOS|tvOS|visionOS)\s+([0-9.]+)\s+\(([^)]+)\)\s+-\s+([0-9A-Fa-f-]{36})$`)
	sizeLineRe      = regexp.MustCompile(`^Size:\s+([0-9.]+)\s*([KMGTP])B?$`)
	lastUsedRe      = regexp.MustCompile(`^Last Used At:\s+(.+)$`)
	deletableRe     = regexp.MustCompile(`^Deletable:\s+(YES|NO)$`)
	runtimeKeyVerRe = regexp.MustCompile(`SimRuntime\.(iOS|watchOS|tvOS|visionOS)-([0-9]+)-([0-9]+)`)
)

// ParseSimctlDevicesJSON parses `xcrun simctl list devices -j` output.
// Returns udid -> runtimeKey and udid -> isAvailable.
func ParseSimctlDevicesJSON(data []byte) (map[string]string, map[string]bool, error) {
	var parsed simctlDevicesJSON
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, nil, fmt.Errorf("parse simctl devices json: %w", err)
	}
	udidRuntime := make(map[string]string)
	udidAvail := make(map[string]bool)
	for runtimeKey, devs := range parsed.Devices {
		for _, d := range devs {
			if d.UDID == "" {
				continue
			}
			udidRuntime[strings.ToUpper(d.UDID)] = runtimeKey
			udidAvail[strings.ToUpper(d.UDID)] = d.IsAvailable
		}
	}
	return udidRuntime, udidAvail, nil
}

// ParseSimctlRuntimes parses `xcrun simctl runtime list -v` output.
func ParseSimctlRuntimes(out string) []SimRuntime {
	var runtimes []SimRuntime
	var cur *SimRuntime
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "==") || strings.HasPrefix(line, "Total ") {
			continue
		}
		if strings.HasPrefix(line, "-- ") && strings.HasSuffix(line, " --") {
			continue
		}
		if m := runtimeHeaderRe.FindStringSubmatch(line); m != nil {
			runtimes = append(runtimes, SimRuntime{
				Platform: m[1],
				Version:  m[2],
				Build:    m[3],
				UUID:     m[4],
			})
			cur = &runtimes[len(runtimes)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if m := sizeLineRe.FindStringSubmatch(line); m != nil {
			cur.SizeBytes = parseHumanSizeToBytes(m[1], m[2])
		} else if m := lastUsedRe.FindStringSubmatch(line); m != nil {
			cur.LastUsedAt = strings.TrimSpace(m[1])
		} else if m := deletableRe.FindStringSubmatch(line); m != nil {
			cur.Deletable = m[1] == "YES"
		}
	}
	return runtimes
}

func parseHumanSizeToBytes(numStr, unit string) int64 {
	v, err := strconv.ParseFloat(numStr, 64)
	if err != nil {
		return 0
	}
	var mult float64
	switch strings.ToUpper(unit) {
	case "K":
		mult = 1024
	case "M":
		mult = 1024 * 1024
	case "G":
		mult = 1024 * 1024 * 1024
	case "T":
		mult = 1024 * 1024 * 1024 * 1024
	default:
		mult = 1
	}
	return int64(v * mult)
}

func compareVersions(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var va, vb int
		if i < len(pa) {
			va, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			vb, _ = strconv.Atoi(pb[i])
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func runtimeKeyLabel(key string) (platform, version string) {
	if m := runtimeKeyVerRe.FindStringSubmatch(key); m != nil {
		return m[1], m[2] + "." + m[3]
	}
	return "", key
}

// ScanCoreSimulator inspects simulator devices and runtimes without deleting anything.
func ScanCoreSimulator(ctx context.Context, home string, cache *SizeCache) ([]types.Hotspot, int64, []string) {
	var hotspots []types.Hotspot
	var errs []string

	devicesDir := filepath.Join(home, "Library", "Developer", "CoreSimulator", "Devices")
	devEntries, totalDevicesBytes, err := ListChildSizes(ctx, cache, devicesDir, 0, 6)
	if err != nil {
		errs = append(errs, fmt.Sprintf("scan CoreSimulator devices: %v", err))
		return nil, 0, errs
	}
	cache.Set(devicesDir, totalDevicesBytes)

	devJSON, devErr := exec.CommandContext(ctx, "xcrun", "simctl", "list", "devices", "-j").Output()
	if devErr != nil {
		errs = append(errs, fmt.Sprintf("simctl list devices: %v", devErr))
		if totalDevicesBytes >= defaultMinBytes {
			hotspots = append(hotspots, types.Hotspot{
				ID:            "coresim-devices-all",
				Category:      "CoreSimulator",
				Title:         "CoreSimulator Devices (simctl unavailable)",
				Path:          devicesDir,
				SizeBytes:     totalDevicesBytes,
				Details:       "Could not run xcrun simctl list devices; inspect in Xcode or Terminal.",
				SuggestedTier: 2,
				Action: types.Action{
					Kind: types.ActionManualHint,
					Path: devicesDir,
					Hint: "Run: xcrun simctl delete unavailable",
				},
			})
		}
		return hotspots, totalDevicesBytes, errs
	}

	udidRuntime, udidAvail, parseErr := ParseSimctlDevicesJSON(devJSON)
	if parseErr != nil {
		errs = append(errs, parseErr.Error())
		return hotspots, totalDevicesBytes, errs
	}

	var unavailBytes int64
	var unavailCount int
	runtimeDevBytes := make(map[string]int64)
	for _, ent := range devEntries {
		uid := strings.ToUpper(filepath.Base(ent.Path))
		avail, known := udidAvail[uid]
		if known && !avail {
			unavailBytes += ent.SizeBytes
			unavailCount++
			continue
		}
		if rk, ok := udidRuntime[uid]; ok {
			plat, ver := runtimeKeyLabel(rk)
			if plat != "" {
				runtimeDevBytes[plat+" "+ver] += ent.SizeBytes
			}
		}
	}

	if unavailBytes >= defaultMinBytes {
		hotspots = append(hotspots, types.Hotspot{
			ID:            "simctl-unavailable-devices",
			Category:      "CoreSimulator",
			Title:         fmt.Sprintf("Unavailable Simulator Devices (%d orphaned)", unavailCount),
			Path:          devicesDir,
			SizeBytes:     unavailBytes,
			Details:       "Orphaned devices whose OS runtimes are already uninstalled; Xcode cannot boot them.",
			SuggestedTier: 1,
			Action: types.Action{
				Kind: types.ActionSimctlDeleteUnavailable,
			},
		})
	}

	rtOut, rtErr := exec.CommandContext(ctx, "xcrun", "simctl", "runtime", "list", "-v").Output()
	if rtErr != nil {
		errs = append(errs, fmt.Sprintf("simctl runtime list: %v", rtErr))
		return hotspots, totalDevicesBytes, errs
	}

	runtimes := ParseSimctlRuntimes(string(rtOut))
	// Find newest version per platform so we keep the newest by default.
	newestByPlatform := make(map[string]string)
	for _, rt := range runtimes {
		cur, ok := newestByPlatform[rt.Platform]
		if !ok || compareVersions(rt.Version, cur) > 0 {
			newestByPlatform[rt.Platform] = rt.Version
		}
	}

	sort.Slice(runtimes, func(i, j int) bool {
		return runtimes[i].SizeBytes > runtimes[j].SizeBytes
	})
	for _, rt := range runtimes {
		if !rt.Deletable {
			continue
		}
		// Find matching paired device bytes (major.minor match e.g., "iOS 18.3.1" -> "iOS 18.3").
		var pairedDevBytes int64
		parts := strings.Split(rt.Version, ".")
		majorMinor := rt.Version
		if len(parts) >= 2 {
			majorMinor = parts[0] + "." + parts[1]
		}
		pairedDevBytes = runtimeDevBytes[rt.Platform+" "+majorMinor]

		isNewest := newestByPlatform[rt.Platform] == rt.Version
		tier := 2
		title := fmt.Sprintf("Simulator Runtime: %s %s", rt.Platform, rt.Version)
		details := fmt.Sprintf("Runtime disk image (%s) + ~%s paired device data.", humanBytesShort(rt.SizeBytes), humanBytesShort(pairedDevBytes))
		if rt.LastUsedAt != "" {
			details += " Last used: " + rt.LastUsedAt + "."
		}
		if isNewest {
			tier = 3
			title += " (newest installed)"
			details = "Newest installed runtime for " + rt.Platform + " — usually keep. " + details
		}
		hotspots = append(hotspots, types.Hotspot{
			ID:            "simctl-runtime-" + strings.ToLower(rt.UUID),
			Category:      "CoreSimulator",
			Title:         title,
			Path:          devicesDir,
			SizeBytes:     rt.SizeBytes + pairedDevBytes,
			Details:       details,
			SuggestedTier: tier,
			Action: types.Action{
				Kind:        types.ActionSimctlDeleteRuntime,
				RuntimeUUID: rt.UUID,
			},
			Meta: map[string]string{
				"platform":       rt.Platform,
				"version":        rt.Version,
				"is_newest":      strconv.FormatBool(isNewest),
				"image_bytes":    strconv.FormatInt(rt.SizeBytes, 10),
				"devices_bytes":  strconv.FormatInt(pairedDevBytes, 10),
				"last_used_at":   rt.LastUsedAt,
				"runtime_uuid":   rt.UUID,
			},
		})
	}
	return hotspots, totalDevicesBytes, errs
}

func humanBytesShort(b int64) string {
	const unit = 1024.0
	if b < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	val := float64(b)
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
		val /= unit
		if val < unit || u == "TiB" {
			return fmt.Sprintf("%.1f %s", val, u)
		}
	}
	return fmt.Sprintf("%d B", b)
}
