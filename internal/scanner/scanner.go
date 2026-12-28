package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"shed/internal/types"
)

// ProgressFunc receives short stage updates while scanning.
type ProgressFunc func(stage string)

// Scan runs all read-only macOS disk detectors in parallel and builds a compact ScanReport.
func Scan(ctx context.Context, homeDir string, progress ProgressFunc) (*types.ScanReport, error) {
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home dir: %w", err)
		}
	}
	emit := func(s string) {
		if progress != nil {
			progress(s)
		}
	}

	report := &types.ScanReport{
		ScannedAt: time.Now().UTC(),
		HomeDir:   homeDir,
	}

	cache := NewSizeCache()
	var mu sync.Mutex
	addHotspots := func(hs ...types.Hotspot) {
		mu.Lock()
		report.Hotspots = append(report.Hotspots, hs...)
		mu.Unlock()
	}
	addAnomalies := func(as ...types.Anomaly) {
		mu.Lock()
		report.Anomalies = append(report.Anomalies, as...)
		mu.Unlock()
	}
	addErr := func(msg string) {
		mu.Lock()
		report.Errors = append(report.Errors, msg)
		mu.Unlock()
	}

	// Phase 1: Disk info + snapshots immediately.
	emit("Reading volume usage & APFS snapshots...")
	if disk, err := ReadDiskInfo(ctx); err != nil {
		addErr(err.Error())
	} else {
		report.Disk = disk
	}
	if snaps, err := ListSnapshots(ctx); err != nil {
		addErr(err.Error())
	} else {
		report.Snapshots = snaps
	}

	// Phase 2: Parallel hotspot detectors (populate cache first for huge known trees).
	emit("Scanning CoreSimulator, Xcode, Docker, Android, VS Code & caches...")
	var wg sync.WaitGroup
	run := func(name string, fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}
			emit(name)
			fn()
		}()
	}

	run("Scanning CoreSimulator...", func() {
		hs, _, errs := ScanCoreSimulator(ctx, homeDir, cache)
		addHotspots(hs...)
		for _, e := range errs {
			addErr(e)
		}
	})
	run("Scanning Xcode...", func() {
		addHotspots(scanXcode(ctx, homeDir, cache)...)
	})
	run("Scanning VS Code...", func() {
		addHotspots(ScanVSCode(ctx, homeDir, cache)...)
	})
	run("Scanning Docker VM...", func() {
		addHotspots(scanDocker(ctx, homeDir, cache)...)
	})
	run("Scanning Android SDK & AVDs...", func() {
		addHotspots(scanAndroid(ctx, homeDir, cache)...)
	})
	run("Scanning caches & dotdirs...", func() {
		addHotspots(scanCachesAndDotdirs(ctx, homeDir, cache)...)
	})
	run("Scanning project build artifacts...", func() {
		roots := []string{
			filepath.Join(homeDir, "Desktop"),
			filepath.Join(homeDir, "Documents"),
		}
		addHotspots(FindProjectArtifacts(ctx, roots, 5, cache)...)
	})
	run("Checking duplicate archives & installers...", func() {
		dirs := []string{
			filepath.Join(homeDir, "Desktop"),
			filepath.Join(homeDir, "Downloads"),
		}
		as, hs := FindDuplicateArchivesAndInstallers(ctx, dirs, cache)
		addAnomalies(as...)
		addHotspots(hs...)
	})
	wg.Wait()

	// Phase 3: Glob-free top-level directory listings (reusing cached subtree sizes).
	emit("Mapping top-level directories & detecting anomalies...")
	type dirScan struct {
		path   string
		target *[]types.DirEntry
		parent string
	}
	var parentSums = make(map[string]int64)
	var parentTotals = make(map[string]int64)

	scans := []dirScan{
		{path: filepath.Join(homeDir, "Library", "Application Support"), target: &report.AppSupportDirs, parent: "Library/Application Support"},
		{path: filepath.Join(homeDir, "Library", "Caches"), target: &report.CacheDirs, parent: "Library/Caches"},
		{path: filepath.Join(homeDir, "Library", "Containers"), target: &report.ContainerDirs, parent: "Library/Containers"},
		{path: filepath.Join(homeDir, "Library"), target: &report.LibraryDirs, parent: "Library"},
		{path: "/Applications", target: &report.ApplicationDirs, parent: "/Applications"},
		{path: homeDir, target: &report.TopDirs, parent: "~"},
	}

	// Run leaf Library subdirs first so Library caches them, then Library, then ~.
	for _, s := range scans {
		if ctx.Err() != nil {
			break
		}
		entries, sum, err := ListChildSizes(ctx, cache, s.path, 100*1024*1024, 6)
		if err != nil {
			addErr(fmt.Sprintf("list %s: %v", s.path, err))
			continue
		}
		*s.target = entries
		parentSums[s.path] = sum
		if tot, tErr := cache.Get(ctx, s.path); tErr == nil {
			parentTotals[s.path] = tot
		}
	}

	// Also record Desktop & Downloads direct child sums to spot loose huge files like bellum.zip.
	for _, sub := range []string{filepath.Join(homeDir, "Desktop"), filepath.Join(homeDir, "Downloads")} {
		if ctx.Err() != nil {
			break
		}
		entries, sum, err := ListChildSizes(ctx, cache, sub, 250*1024*1024, 6)
		if err != nil {
			continue
		}
		parentSums[sub] = sum
		if tot, tErr := cache.Get(ctx, sub); tErr == nil {
			parentTotals[sub] = tot
		}
		for _, e := range entries {
			if !e.IsDir && e.SizeBytes >= anomalyMinBytes {
				addAnomalies(types.Anomaly{
					Kind:      "large_file",
					Path:      e.Path,
					SizeBytes: e.SizeBytes,
					Details:   "Large standalone file in " + filepath.Base(sub),
				})
			}
		}
	}

	// Build unmatched dir & mismatch anomalies.
	matchedPaths := collectMatchedPaths(report.Hotspots)
	candidateDirs := append([]types.DirEntry{}, report.AppSupportDirs...)
	candidateDirs = append(candidateDirs, report.CacheDirs...)
	candidateDirs = append(candidateDirs, report.ContainerDirs...)
	candidateDirs = append(candidateDirs, report.TopDirs...)
	candidateDirs = append(candidateDirs, report.ApplicationDirs...)

	seenAnomaly := make(map[string]bool)
	for _, a := range report.Anomalies {
		seenAnomaly[a.Path] = true
	}
	for _, d := range candidateDirs {
		if d.SizeBytes < anomalyMinBytes || !d.IsDir {
			continue
		}
		if isPathCoveredByHotspot(d.Path, matchedPaths) {
			continue
		}
		// Skip well-known container roots whose children are already enumerated.
		switch filepath.Clean(d.Path) {
		case filepath.Clean(filepath.Join(homeDir, "Library")),
			filepath.Clean(filepath.Join(homeDir, "Library", "Application Support")),
			filepath.Clean(filepath.Join(homeDir, "Library", "Caches")),
			filepath.Clean(filepath.Join(homeDir, "Library", "Containers")),
			filepath.Clean(filepath.Join(homeDir, "Library", "Developer")):
			continue
		}
		if seenAnomaly[d.Path] {
			continue
		}
		seenAnomaly[d.Path] = true
		addAnomalies(types.Anomaly{
			Kind:      "unmatched_dir",
			Path:      d.Path,
			SizeBytes: d.SizeBytes,
			Details:   "Large directory not matched by a built-in hotspot rule; inspect contents.",
		})
	}

	for parent, tot := range parentTotals {
		sum := parentSums[parent]
		if tot-sum >= anomalyMinBytes {
			addAnomalies(types.Anomaly{
				Kind:      "size_mismatch",
				Path:      parent,
				SizeBytes: tot - sum,
				Details:   fmt.Sprintf("Parent total (%s) exceeds scanned children sum (%s) by %s — check hidden dirs or loose files.", humanBytesShort(tot), humanBytesShort(sum), humanBytesShort(tot-sum)),
			})
		}
	}

	sort.Slice(report.Hotspots, func(i, j int) bool {
		return report.Hotspots[i].SizeBytes > report.Hotspots[j].SizeBytes
	})
	sort.Slice(report.Anomalies, func(i, j int) bool {
		return report.Anomalies[i].SizeBytes > report.Anomalies[j].SizeBytes
	})

	emit("Local scan complete")
	return report, nil
}

func collectMatchedPaths(hotspots []types.Hotspot) []string {
	var out []string
	for _, h := range hotspots {
		if h.Path != "" {
			out = append(out, filepath.Clean(h.Path))
		}
		for _, p := range h.Paths {
			out = append(out, filepath.Clean(p))
		}
	}
	return out
}

func isPathCoveredByHotspot(dir string, matched []string) bool {
	clean := filepath.Clean(dir)
	for _, m := range matched {
		if clean == m || strings.HasPrefix(clean, m+"/") || strings.HasPrefix(m, clean+"/") {
			return true
		}
	}
	return false
}
