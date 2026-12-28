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

	"github.com/ekievsky/shed/internal/types"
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
		roots := discoverProjectRoots(homeDir)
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
	}

	// Scan leaf Library subdirectories and Desktop/Downloads/Applications concurrently first,
	// caching each parent's total directly from its direct-children sum (avoiding double walks).
	leafScans := []dirScan{
		{path: filepath.Join(homeDir, "Library", "Application Support"), target: &report.AppSupportDirs},
		{path: filepath.Join(homeDir, "Library", "Caches"), target: &report.CacheDirs},
		{path: filepath.Join(homeDir, "Library", "Containers"), target: &report.ContainerDirs},
		{path: "/Applications", target: &report.ApplicationDirs},
	}
	var pwg sync.WaitGroup
	for _, s := range leafScans {
		pwg.Add(1)
		go func(sc dirScan) {
			defer pwg.Done()
			if ctx.Err() != nil {
				return
			}
			entries, sum, err := ListChildSizes(ctx, cache, sc.path, 100*1024*1024, 6)
			if err != nil {
				addErr(fmt.Sprintf("list %s: %v", sc.path, err))
				return
			}
			mu.Lock()
			*sc.target = entries
			mu.Unlock()
			cache.Set(sc.path, sum)
		}(s)
	}
	// Also inspect Desktop & Downloads direct children to spot loose huge files like bellum.zip.
	dupPaths := make(map[string]bool)
	for _, a := range report.Anomalies {
		dupPaths[a.Path] = true
	}
	for _, sub := range []string{filepath.Join(homeDir, "Desktop"), filepath.Join(homeDir, "Downloads")} {
		pwg.Add(1)
		go func(dir string) {
			defer pwg.Done()
			if ctx.Err() != nil {
				return
			}
			entries, sum, err := ListChildSizes(ctx, cache, dir, 250*1024*1024, 6)
			if err != nil {
				return
			}
			cache.Set(dir, sum)
			for _, e := range entries {
				if !e.IsDir && e.SizeBytes >= anomalyMinBytes && !dupPaths[e.Path] {
					addAnomalies(types.Anomaly{
						Kind:      "large_file",
						Path:      e.Path,
						SizeBytes: e.SizeBytes,
						Details:   "Large standalone file in " + filepath.Base(dir),
					})
				}
			}
		}(sub)
	}
	pwg.Wait()

	// Now Library and ~ reuse all cached leaf sizes cleanly without double-walking.
	parentScans := []dirScan{
		{path: filepath.Join(homeDir, "Library"), target: &report.LibraryDirs},
		{path: homeDir, target: &report.TopDirs},
	}
	for _, s := range parentScans {
		if ctx.Err() != nil {
			break
		}
		entries, sum, err := ListChildSizes(ctx, cache, s.path, 100*1024*1024, 6)
		if err != nil {
			addErr(fmt.Sprintf("list %s: %v", s.path, err))
			continue
		}
		*s.target = entries
		cache.Set(s.path, sum)
	}

	// Build unmatched dir & mismatch anomalies.
	matchedPaths := collectMatchedPaths(report.Hotspots)
	candidateDirs := append([]types.DirEntry{}, report.AppSupportDirs...)
	candidateDirs = append(candidateDirs, report.CacheDirs...)
	candidateDirs = append(candidateDirs, report.ContainerDirs...)
	candidateDirs = append(candidateDirs, report.TopDirs...)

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
		// Skip well-known container/user roots whose children or purpose are already known.
		switch filepath.Clean(d.Path) {
		case filepath.Clean(filepath.Join(homeDir, "Library")),
			filepath.Clean(filepath.Join(homeDir, "Library", "Application Support")),
			filepath.Clean(filepath.Join(homeDir, "Library", "Caches")),
			filepath.Clean(filepath.Join(homeDir, "Library", "Containers")),
			filepath.Clean(filepath.Join(homeDir, "Library", "Developer")),
			filepath.Clean(filepath.Join(homeDir, "Desktop")),
			filepath.Clean(filepath.Join(homeDir, "Documents")),
			filepath.Clean(filepath.Join(homeDir, "Downloads")),
			filepath.Clean(filepath.Join(homeDir, "Pictures")),
			filepath.Clean(filepath.Join(homeDir, "Movies")),
			filepath.Clean(filepath.Join(homeDir, "Music")),
			filepath.Clean(filepath.Join(homeDir, "Applications")):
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

func discoverProjectRoots(homeDir string) []string {
	candidates := []string{
		"Desktop",
		"Documents",
		"Projects",
		"Developer",
		"Code",
		"Workspace",
		"Workspaces",
		"src",
		"Repos",
		"dev",
		"work",
		"git",
	}
	seen := make(map[string]bool, len(candidates))
	var roots []string
	for _, name := range candidates {
		full := filepath.Join(homeDir, name)
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		fi, err := os.Stat(full)
		if err != nil || !fi.IsDir() {
			continue
		}
		seen[key] = true
		roots = append(roots, full)
	}
	return roots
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
