package scanner

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/ekievsky/shed/internal/types"
)

var deviceSupportVerRe = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)*)`)

// ExtractDeviceSupportVersion pulls the OS version string (e.g. "26.4") from a DeviceSupport folder name.
func ExtractDeviceSupportVersion(name string) string {
	// Folder format is typically "iPhone17,3 26.4 (23E246)" or "Watch7,2 26.1 (23S37)".
	parts := strings.Fields(name)
	if len(parts) >= 2 && deviceSupportVerRe.MatchString(parts[1]) {
		return deviceSupportVerRe.FindString(parts[1])
	}
	return deviceSupportVerRe.FindString(name)
}

func scanXcode(ctx context.Context, home string, cache *SizeCache) []types.Hotspot {
	var out []types.Hotspot
	xcodeDir := filepath.Join(home, "Library", "Developer", "Xcode")

	// iOS DeviceSupport: keep the newest OS version, suggest trashing older ones.
	iosDS := filepath.Join(xcodeDir, "iOS DeviceSupport")
	if entries, total, err := ListChildSizes(ctx, cache, iosDS, 0, 4); err == nil {
		cache.Set(iosDS, total)
		var newestIdx = -1
		var newestVer string
		for i, e := range entries {
			if !e.IsDir {
				continue
			}
			v := ExtractDeviceSupportVersion(filepath.Base(e.Path))
			if newestIdx == -1 || compareVersions(v, newestVer) > 0 {
				newestIdx = i
				newestVer = v
			}
		}
		var oldPaths []string
		var oldBytes int64
		for i, e := range entries {
			if !e.IsDir || i == newestIdx {
				continue
			}
			oldPaths = append(oldPaths, e.Path)
			oldBytes += e.SizeBytes
		}
		if oldBytes >= defaultMinBytes && len(oldPaths) > 0 {
			keepName := ""
			if newestIdx >= 0 {
				keepName = filepath.Base(entries[newestIdx].Path)
			}
			out = append(out, types.Hotspot{
				ID:            "xcode-old-ios-devicesupport",
				Category:      "Xcode",
				Title:         fmt.Sprintf("Old iOS DeviceSupport Symbols (%d versions)", len(oldPaths)),
				Path:          iosDS,
				Paths:         oldPaths,
				SizeBytes:     oldBytes,
				Details:       fmt.Sprintf("Keeping newest (%s). Older symbols re-extract automatically when connecting that OS.", keepName),
				SuggestedTier: 1,
				Action: types.Action{
					Kind:  types.ActionTrashPath,
					Paths: oldPaths,
				},
			})
		}
	}

	// watchOS DeviceSupport (mark tier 3 so user decides whether they debug on that Watch).
	watchDS := filepath.Join(xcodeDir, "watchOS DeviceSupport")
	if sz, err := cache.Get(ctx, watchDS); err == nil && sz >= defaultMinBytes {
		out = append(out, types.Hotspot{
			ID:            "xcode-watchos-devicesupport",
			Category:      "Xcode",
			Title:         "watchOS DeviceSupport Symbols",
			Path:          watchDS,
			SizeBytes:     sz,
			Details:       "Keep if you actively debug a physical Apple Watch on this OS version.",
			SuggestedTier: 3,
			Action: types.Action{
				Kind: types.ActionTrashPath,
				Path: watchDS,
			},
		})
	}

	simpleXcode := []struct {
		id      string
		title   string
		rel     string
		details string
		tier    int
		action  types.ActionKind
	}{
		{
			id:      "xcode-deriveddata",
			title:   "Xcode DerivedData",
			rel:     "DerivedData",
			details: "Build intermediates and indexes; Xcode rebuilds cleanly on next compile.",
			tier:    1,
			action:  types.ActionTrashPath,
		},
		{
			id:      "xcode-previews",
			title:   "Xcode SwiftUI Previews Cache",
			rel:     filepath.Join("UserData", "Previews"),
			details: "Disposable SwiftUI Preview simulator devices; regenerated on next Preview.",
			tier:    1,
			action:  types.ActionSimctlErasePreviews,
		},
		{
			id:      "xcode-ib-support",
			title:   "Xcode IB Support Cache",
			rel:     filepath.Join("UserData", "IB Support"),
			details: "Interface Builder rendering cache; regenerated automatically.",
			tier:    1,
			action:  types.ActionTrashPath,
		},
		{
			id:      "xcode-ib-support-enc",
			title:   "Xcode IB%20Support Cache",
			rel:     filepath.Join("UserData", "IB%20Support"),
			details: "Legacy URL-encoded Interface Builder cache; regenerated automatically.",
			tier:    1,
			action:  types.ActionTrashPath,
		},
		{
			id:      "xcode-doc-cache",
			title:   "Xcode DocumentationCache",
			rel:     "DocumentationCache",
			details: "Offline Xcode documentation cache; re-downloaded when browsing docs.",
			tier:    1,
			action:  types.ActionTrashPath,
		},
		{
			id:      "xcode-archives",
			title:   "Xcode Archives (review dSYMs)",
			rel:     "Archives",
			details: "Past app archive builds. Review in Xcode -> Window -> Organizer before removing.",
			tier:    3,
			action:  types.ActionManualHint,
		},
	}

	for _, item := range simpleXcode {
		p := filepath.Join(xcodeDir, item.rel)
		sz, err := cache.Get(ctx, p)
		if err != nil || sz < defaultMinBytes {
			continue
		}
		act := types.Action{Kind: item.action, Path: p}
		if item.action == types.ActionManualHint {
			act.Hint = "Review and prune old archives in Xcode -> Window -> Organizer"
		}
		out = append(out, types.Hotspot{
			ID:            item.id,
			Category:      "Xcode",
			Title:         item.title,
			Path:          p,
			SizeBytes:     sz,
			Details:       item.details,
			SuggestedTier: item.tier,
			Action:        act,
		})
	}
	return out
}

func scanDocker(ctx context.Context, home string, cache *SizeCache) []types.Hotspot {
	dockerRaw := filepath.Join(home, "Library", "Containers", "com.docker.docker", "Data", "vms", "0", "data", "Docker.raw")
	sz, err := cache.Get(ctx, dockerRaw)
	if err != nil || sz < defaultMinBytes {
		return nil
	}
	details := "Allocated size of Docker VM disk image (sparse file). Unused images, containers, and build cache can be pruned."
	if out, dErr := exec.CommandContext(ctx, "docker", "system", "df").Output(); dErr == nil && len(out) > 0 {
		summary := strings.ReplaceAll(strings.TrimSpace(string(out)), "\n", " | ")
		if len(summary) > 220 {
			summary = summary[:220] + "..."
		}
		details = "Docker running — " + summary
	} else {
		details += " Docker daemon is currently stopped; start Docker Desktop before pruning."
	}
	return []types.Hotspot{{
		ID:            "docker-vm-raw",
		Category:      "Docker",
		Title:         "Docker Desktop VM (Docker.raw)",
		Path:          dockerRaw,
		SizeBytes:     sz,
		Details:       details,
		SuggestedTier: 1,
		Action: types.Action{
			Kind: types.ActionDockerPrune,
			Path: dockerRaw,
		},
	}}
}

func scanAndroid(ctx context.Context, home string, cache *SizeCache) []types.Hotspot {
	var out []types.Hotspot

	avdDir := filepath.Join(home, ".android", "avd")
	if entries, total, err := ListChildSizes(ctx, cache, avdDir, defaultMinBytes, 4); err == nil {
		cache.Set(avdDir, total)
		for _, e := range entries {
			if !e.IsDir {
				continue
			}
			out = append(out, types.Hotspot{
				ID:            "android-avd-" + filepath.Base(e.Path),
				Category:      "Android",
				Title:         "Android Emulator AVD: " + filepath.Base(e.Path),
				Path:          e.Path,
				SizeBytes:     e.SizeBytes,
				Details:       "Android virtual device image; recreate or remove via Android Studio Device Manager.",
				SuggestedTier: 2,
				Action: types.Action{
					Kind: types.ActionTrashPath,
					Path: e.Path,
				},
			})
		}
	}

	sysImgs := filepath.Join(home, "Library", "Android", "sdk", "system-images")
	if entries, total, err := ListChildSizes(ctx, cache, sysImgs, defaultMinBytes, 4); err == nil {
		cache.Set(sysImgs, total)
		for _, e := range entries {
			if !e.IsDir {
				continue
			}
			out = append(out, types.Hotspot{
				ID:            "android-sysimg-" + filepath.Base(e.Path),
				Category:      "Android",
				Title:         "Android SDK System Image: " + filepath.Base(e.Path),
				Path:          e.Path,
				SizeBytes:     e.SizeBytes,
				Details:       "Re-downloadable emulator system image from Android SDK Manager.",
				SuggestedTier: 2,
				Action: types.Action{
					Kind: types.ActionTrashPath,
					Path: e.Path,
				},
			})
		}
	}

	ndkDir := filepath.Join(home, "Library", "Android", "sdk", "ndk")
	if sz, err := cache.Get(ctx, ndkDir); err == nil && sz >= defaultMinBytes {
		out = append(out, types.Hotspot{
			ID:            "android-ndk",
			Category:      "Android",
			Title:         "Android NDK",
			Path:          ndkDir,
			SizeBytes:     sz,
			Details:       "Re-downloadable native toolchain from Android SDK Manager.",
			SuggestedTier: 2,
			Action: types.Action{
				Kind: types.ActionTrashPath,
				Path: ndkDir,
			},
		})
	}
	return out
}

func scanCachesAndDotdirs(ctx context.Context, home string, cache *SizeCache) []types.Hotspot {
	var out []types.Hotspot

	// Homebrew cache (use typed brew_cleanup executor).
	brewCache := filepath.Join(home, "Library", "Caches", "Homebrew")
	if bOut, err := exec.CommandContext(ctx, "brew", "--cache").Output(); err == nil {
		if p := strings.TrimSpace(string(bOut)); p != "" {
			brewCache = p
		}
	}
	if sz, err := cache.Get(ctx, brewCache); err == nil && sz >= defaultMinBytes {
		out = append(out, types.Hotspot{
			ID:            "brew-cache",
			Category:      "Caches",
			Title:         "Homebrew Download Cache",
			Path:          brewCache,
			SizeBytes:     sz,
			Details:       "Cached Homebrew bottles and downloads; safe to prune.",
			SuggestedTier: 1,
			Action: types.Action{
				Kind: types.ActionBrewCleanup,
				Path: brewCache,
			},
		})
	}

	known := []struct {
		id       string
		category string
		title    string
		path     string
		tier     int
		details  string
		action   types.ActionKind
	}{
		// Mobile & IDE caches
		{"cache-periphery", "Caches", "Periphery DerivedData Cache", filepath.Join(home, "Library/Caches/com.github.peripheryapp"), 1, "Build cache from Periphery dead-code scans; regenerated automatically.", types.ActionTrashPath},
		{"cache-swiftlint", "Caches", "SwiftLint Cache", filepath.Join(home, "Library/Caches/SwiftLint"), 1, "Linter cache; regenerated automatically.", types.ActionTrashPath},
		{"cache-jetbrains", "Caches", "JetBrains Cache", filepath.Join(home, "Library/Caches/JetBrains"), 1, "IDE caches and indexes; regenerated on launch.", types.ActionTrashPath},
		{"cache-rpi", "Caches", "Raspberry Pi Imager Cache", filepath.Join(home, "Library/Caches/Raspberry Pi/Imager"), 1, "Cached OS images downloaded by Raspberry Pi Imager.", types.ActionTrashPath},
		{"cache-swiftpm", "Caches", "SwiftPM Package Cache", filepath.Join(home, "Library/Caches/org.swift.swiftpm"), 2, "Cached Swift Package Manager repositories and binary artifacts; re-downloads on build.", types.ActionTrashPath},
		{"cache-cocoapods-lib", "Caches", "CocoaPods Cache", filepath.Join(home, "Library/Caches/CocoaPods"), 2, "Downloaded CocoaPods specs and archives.", types.ActionTrashPath},
		{"dot-cocoapods", "Package Caches", "CocoaPods Repos (~/.cocoapods)", filepath.Join(home, ".cocoapods/repos"), 2, "Local CocoaPods spec repos; re-downloaded on pod install.", types.ActionTrashPath},
		{"dot-pub-cache", "Package Caches", "Dart/Flutter pub cache (~/.pub-cache)", filepath.Join(home, ".pub-cache"), 2, "Cached Dart/Flutter packages; re-downloaded on pub get.", types.ActionTrashPath},
		{"dot-konan", "Package Caches", "Kotlin/Native Toolchain (~/.konan)", filepath.Join(home, ".konan"), 2, "Cached Kotlin Multiplatform native compilers and dependencies.", types.ActionTrashPath},

		// Frontend / JS caches & browser binaries
		{"dot-npm", "Package Caches", "npm Cache (~/.npm)", filepath.Join(home, ".npm"), 2, "Cached npm tarballs; re-downloaded on install.", types.ActionTrashPath},
		{"pnpm-store-lib", "Package Caches", "pnpm Store (~/Library/pnpm/store)", filepath.Join(home, "Library/pnpm/store"), 2, "Content-addressable pnpm package store; re-downloaded on install.", types.ActionTrashPath},
		{"pnpm-store-local", "Package Caches", "pnpm Store (~/.local/share/pnpm/store)", filepath.Join(home, ".local/share/pnpm/store"), 2, "Content-addressable pnpm package store; re-downloaded on install.", types.ActionTrashPath},
		{"cache-yarn", "Package Caches", "Yarn Cache", filepath.Join(home, "Library/Caches/Yarn"), 2, "Cached Yarn packages; re-downloaded on install.", types.ActionTrashPath},
		{"bun-cache", "Package Caches", "Bun Install Cache (~/.bun/install/cache)", filepath.Join(home, ".bun/install/cache"), 2, "Cached Bun packages; re-downloaded on install.", types.ActionTrashPath},
		{"cache-playwright", "Caches", "Playwright Browsers", filepath.Join(home, "Library/Caches/ms-playwright"), 2, "Downloaded headless browser binaries; re-download via `npx playwright install`.", types.ActionTrashPath},
		{"cache-cypress", "Caches", "Cypress Binary Cache", filepath.Join(home, "Library/Caches/Cypress"), 2, "Downloaded Cypress test runner binaries; re-download via `npx cypress install`.", types.ActionTrashPath},

		// Backend caches (Go, Rust, Python, JVM)
		{"cache-go-build", "Caches", "Go Build Cache", filepath.Join(home, "Library/Caches/go-build"), 1, "Compiled Go build cache; regenerated automatically on build.", types.ActionTrashPath},
		{"go-mod-cache", "Package Caches", "Go Module Cache (~/go/pkg/mod)", filepath.Join(home, "go/pkg/mod"), 2, "Downloaded Go modules (read-only files). Remove cleanly with `go clean -modcache`.", types.ActionManualHint},
		{"cargo-reg-cache", "Package Caches", "Rust Cargo Registry Cache", filepath.Join(home, ".cargo/registry/cache"), 2, "Compressed crate tarballs; re-downloaded on cargo build.", types.ActionTrashPath},
		{"cargo-reg-src", "Package Caches", "Rust Cargo Registry Sources", filepath.Join(home, ".cargo/registry/src"), 2, "Extracted crate sources; re-extracted on cargo build.", types.ActionTrashPath},
		{"cache-pip", "Caches", "pip Wheel Cache", filepath.Join(home, "Library/Caches/pip"), 2, "Cached Python packages; re-downloads on install.", types.ActionTrashPath},
		{"cache-poetry", "Package Caches", "Poetry Cache", filepath.Join(home, "Library/Caches/pypoetry"), 2, "Cached Poetry packages and artifacts.", types.ActionTrashPath},
		{"conda-miniconda", "Package Caches", "Miniconda Package Cache", filepath.Join(home, "miniconda3/pkgs"), 2, "Cached Conda packages. Remove safely via `conda clean --all`.", types.ActionManualHint},
		{"conda-anaconda", "Package Caches", "Anaconda Package Cache", filepath.Join(home, "anaconda3/pkgs"), 2, "Cached Conda packages. Remove safely via `conda clean --all`.", types.ActionManualHint},
		{"conda-miniforge", "Package Caches", "Miniforge Package Cache", filepath.Join(home, "miniforge3/pkgs"), 2, "Cached Conda packages. Remove safely via `conda clean --all`.", types.ActionManualHint},
		{"dot-gradle", "Package Caches", "Gradle Caches (~/.gradle/caches)", filepath.Join(home, ".gradle/caches"), 2, "Cached Gradle dependencies and build artifacts.", types.ActionTrashPath},
		{"dot-m2", "Package Caches", "Maven Repository (~/.m2)", filepath.Join(home, ".m2"), 2, "Cached Maven artifacts.", types.ActionTrashPath},
		{"dot-ivy2", "Package Caches", "Ivy/sbt Cache (~/.ivy2/cache)", filepath.Join(home, ".ivy2/cache"), 2, "Cached sbt/Ivy JVM dependencies.", types.ActionTrashPath},

		// DevOps / Cloud / Containers
		{"dot-colima", "DevOps", "Colima VMs (~/.colima)", filepath.Join(home, ".colima"), 3, "Local container VM disks. Manage via `colima delete` or `docker system prune`.", types.ActionManualHint},
		{"dot-lima", "DevOps", "Lima VMs (~/.lima)", filepath.Join(home, ".lima"), 3, "Local Linux VM images. Manage via `limactl list` / `limactl delete`.", types.ActionManualHint},
		{"dot-minikube", "DevOps", "Minikube Clusters (~/.minikube)", filepath.Join(home, ".minikube"), 2, "Local Kubernetes cluster images & state. Remove via `minikube delete --all --purge`.", types.ActionManualHint},
		{"terraform-plugins", "DevOps", "Terraform Plugin Cache", filepath.Join(home, ".terraform.d/plugin-cache"), 2, "Cached Terraform provider plugins; re-downloaded on `terraform init`.", types.ActionTrashPath},
		{"cache-helm", "DevOps", "Helm Chart Cache", filepath.Join(home, "Library/Caches/helm"), 2, "Cached Helm chart repositories and archives.", types.ActionTrashPath},

		// AI / ML models & Trash
		{"dot-ollama", "AI Models", "Ollama Model Weights (~/.ollama/models)", filepath.Join(home, ".ollama/models"), 2, "Downloaded local LLM weights. Prefer removing individual models via `ollama rm <name:tag>`.", types.ActionManualHint},
		{"dot-lmstudio", "AI Models", "LM Studio Models (~/.lmstudio/models)", filepath.Join(home, ".lmstudio/models"), 2, "Downloaded local LLM weights. Prefer removing via LM Studio -> My Models.", types.ActionManualHint},
		{"trash", "Trash", "macOS Trash (~/.Trash)", filepath.Join(home, ".Trash"), 1, "Items already moved to Trash. Review in Finder before emptying.", types.ActionManualHint},
	}

	for _, k := range known {
		sz, err := cache.Get(ctx, k.path)
		if err != nil || sz < defaultMinBytes {
			continue
		}
		act := types.Action{Kind: k.action, Path: k.path}
		if k.action == types.ActionManualHint {
			act.Hint = k.details
		}
		out = append(out, types.Hotspot{
			ID:            k.id,
			Category:      k.category,
			Title:         k.title,
			Path:          k.path,
			SizeBytes:     sz,
			Details:       k.details,
			SuggestedTier: k.tier,
			Action:        act,
		})
	}

	// Inspect ~/.cache by subfolder to avoid coarse double-counting and surface ML/backend caches cleanly.
	out = append(out, scanXDGUserCache(ctx, home, cache)...)

	// Scan ~/Library/Caches for *.ShipIt and *-updater auto-update staging caches.
	cachesDir := filepath.Join(home, "Library", "Caches")
	if entries, err := os.ReadDir(cachesDir); err == nil {
		var shipItPaths []string
		var shipItBytes int64
		for _, ent := range entries {
			name := ent.Name()
			if strings.HasSuffix(name, ".ShipIt") || strings.HasSuffix(name, "-updater") {
				full := filepath.Join(cachesDir, name)
				if sz, sErr := cache.Get(ctx, full); sErr == nil && sz > 0 {
					shipItPaths = append(shipItPaths, full)
					shipItBytes += sz
				}
			}
		}
		if shipItBytes >= defaultMinBytes && len(shipItPaths) > 0 {
			sort.Strings(shipItPaths)
			out = append(out, types.Hotspot{
				ID:            "caches-shipit-updaters",
				Category:      "Caches",
				Title:         fmt.Sprintf("App Auto-Updater Staging Caches (%d apps)", len(shipItPaths)),
				Path:          cachesDir,
				Paths:         shipItPaths,
				SizeBytes:     shipItBytes,
				Details:       "Leftover Squirrel/electron-updater download bundles (*.ShipIt / *-updater).",
				SuggestedTier: 1,
				Action: types.Action{
					Kind:  types.ActionTrashPath,
					Paths: shipItPaths,
				},
			})
		}
	}

	// Android Studio caches under ~/Library/Caches/Google (never touch Chrome).
	googleCache := filepath.Join(home, "Library", "Caches", "Google")
	if entries, err := os.ReadDir(googleCache); err == nil {
		var asPaths []string
		var asBytes int64
		for _, ent := range entries {
			if strings.HasPrefix(ent.Name(), "AndroidStudio") {
				full := filepath.Join(googleCache, ent.Name())
				if sz, sErr := cache.Get(ctx, full); sErr == nil && sz > 0 {
					asPaths = append(asPaths, full)
					asBytes += sz
				}
			}
		}
		if asBytes >= defaultMinBytes && len(asPaths) > 0 {
			sort.Strings(asPaths)
			out = append(out, types.Hotspot{
				ID:            "caches-android-studio",
				Category:      "Caches",
				Title:         fmt.Sprintf("Android Studio Caches (%d versions)", len(asPaths)),
				Path:          googleCache,
				Paths:         asPaths,
				SizeBytes:     asBytes,
				Details:       "IDE caches (leaves Google Chrome untouched).",
				SuggestedTier: 1,
				Action: types.Action{
					Kind:  types.ActionTrashPath,
					Paths: asPaths,
				},
			})
		}
	}

	return out
}

func scanXDGUserCache(ctx context.Context, home string, cache *SizeCache) []types.Hotspot {
	xdgCache := filepath.Join(home, ".cache")
	entries, err := os.ReadDir(xdgCache)
	if err != nil {
		return nil
	}

	known := map[string]struct {
		id       string
		category string
		title    string
		tier     int
		details  string
		action   types.ActionKind
	}{
		"huggingface":    {"xdg-huggingface", "AI Models", "HuggingFace Cache (~/.cache/huggingface)", 2, "Downloaded ML model weights and datasets; re-downloads on load.", types.ActionTrashPath},
		"torch":          {"xdg-torch", "AI Models", "PyTorch Hub Cache (~/.cache/torch)", 2, "Downloaded PyTorch pretrained weights; re-downloads on load.", types.ActionTrashPath},
		"uv":             {"xdg-uv", "Package Caches", "uv Python Cache (~/.cache/uv)", 2, "Cached Python wheels and archives from uv; re-downloads on install.", types.ActionTrashPath},
		"whisper":        {"xdg-whisper", "AI Models", "Whisper Model Cache (~/.cache/whisper)", 2, "Downloaded Whisper audio transcription models.", types.ActionTrashPath},
		"pre-commit":     {"xdg-pre-commit", "Caches", "pre-commit Cache (~/.cache/pre-commit)", 1, "Cached pre-commit hook virtualenvs; regenerated automatically on commit.", types.ActionTrashPath},
		"ms-playwright":  {"xdg-playwright", "Caches", "Playwright Browsers (~/.cache/ms-playwright)", 2, "Downloaded headless browser binaries; re-download via `npx playwright install`.", types.ActionTrashPath},
		"pip":            {"xdg-pip", "Caches", "pip Cache (~/.cache/pip)", 2, "Cached Python packages; re-downloads on install.", types.ActionTrashPath},
		"codex-runtimes": {"xdg-codex-runtimes", "Caches", "Codex Runtimes (~/.cache/codex-runtimes)", 2, "Managed Codex runtime binaries; review before removing.", types.ActionManualHint},
	}

	var out []types.Hotspot
	for _, ent := range entries {
		name := ent.Name()
		full := filepath.Join(xdgCache, name)
		spec, isKnown := known[name]
		minSz := int64(defaultMinBytes)
		if !isKnown {
			minSz = 250 * 1024 * 1024
		}
		sz, sErr := cache.Get(ctx, full)
		if sErr != nil || sz < minSz {
			continue
		}
		if isKnown {
			act := types.Action{Kind: spec.action, Path: full}
			if spec.action == types.ActionManualHint {
				act.Hint = spec.details
			}
			out = append(out, types.Hotspot{
				ID:            spec.id,
				Category:      spec.category,
				Title:         spec.title,
				Path:          full,
				SizeBytes:     sz,
				Details:       spec.details,
				SuggestedTier: spec.tier,
				Action:        act,
			})
		} else {
			out = append(out, types.Hotspot{
				ID:            "xdg-other-" + strings.ToLower(name),
				Category:      "Caches",
				Title:         fmt.Sprintf("XDG Cache: ~/.cache/%s", name),
				Path:          full,
				SizeBytes:     sz,
				Details:       "Large ~/.cache subdirectory not matched by a built-in rule; review before removing.",
				SuggestedTier: 2,
				Action: types.Action{
					Kind: types.ActionTrashPath,
					Path: full,
				},
			})
		}
	}
	return out
}

// FindProjectArtifacts walks roots up to maxDepth looking for regenerable build/dependency dirs.
func FindProjectArtifacts(ctx context.Context, roots []string, maxDepth int, cache *SizeCache) []types.Hotspot {
	type found struct {
		path string
		kind string
		tier int
	}
	var hits []found

	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if ctx.Err() != nil || depth > maxDepth {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, ent := range entries {
			if !ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := ent.Name()
			if name == ".git" || name == ".Trash" {
				continue
			}
			full := filepath.Join(dir, name)
			lower := strings.ToLower(name)
			switch {
			case name == ".build" || name == "build":
				hits = append(hits, found{full, "build", 1})
			case name == "target" && hasSiblingFile(dir, "Cargo.toml"):
				hits = append(hits, found{full, "Rust target", 1})
			case name == "_build" && hasSiblingFile(dir, "mix.exs"):
				hits = append(hits, found{full, "Elixir _build", 1})
			case name == ".next" || name == ".nuxt" || name == ".turbo" || name == ".parcel-cache":
				hits = append(hits, found{full, "frontend build cache", 1})
			case name == ".terraform":
				hits = append(hits, found{full, "Terraform providers", 2})
			case strings.Contains(lower, "derived_data") || strings.Contains(lower, "deriveddata"):
				hits = append(hits, found{full, "derived_data", 1})
			case name == "node_modules":
				hits = append(hits, found{full, "node_modules", 2})
			case name == "Pods":
				hits = append(hits, found{full, "Pods", 2})
			case name == "venv" || name == ".venv":
				hits = append(hits, found{full, "venv", 2})
			case name == "Library" && isUnityProject(dir):
				hits = append(hits, found{full, "Unity Library cache", 1})
			default:
				walk(full, depth+1)
			}
		}
	}

	for _, r := range roots {
		walk(r, 0)
	}

	// Measure all matched project artifact dirs in parallel with bounded concurrency.
	hitSizes := make([]int64, len(hits))
	hitErrs := make([]error, len(hits))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, h := range hits {
		wg.Add(1)
		go func(idx int, p string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				hitErrs[idx] = ctx.Err()
				return
			}
			hitSizes[idx], hitErrs[idx] = cache.Get(ctx, p)
		}(i, h.path)
	}
	wg.Wait()

	// Group by (kind, tier) so the report stays crisp when there are 15+ .build or node_modules dirs.
	type group struct {
		kind  string
		tier  int
		paths []string
		bytes int64
	}
	groups := make(map[string]*group)
	for i, h := range hits {
		sz, err := hitSizes[i], hitErrs[i]
		if err != nil || sz < 25*1024*1024 {
			continue
		}
		g, ok := groups[h.kind]
		if !ok {
			g = &group{kind: h.kind, tier: h.tier}
			groups[h.kind] = g
		}
		g.paths = append(g.paths, h.path)
		g.bytes += sz
	}

	var out []types.Hotspot
	for _, g := range groups {
		if g.bytes < defaultMinBytes {
			continue
		}
		sort.Strings(g.paths)
		id := "proj-" + strings.ReplaceAll(strings.ToLower(g.kind), " ", "-")
		details := fmt.Sprintf("Found %d %s directories across scanned project roots.", len(g.paths), g.kind)
		if g.tier == 1 {
			details += " Regenerated automatically on build."
		} else {
			details += " Re-downloadable via package manager; review before removing active projects."
		}
		path := ""
		if len(g.paths) == 1 {
			path = g.paths[0]
		}
		out = append(out, types.Hotspot{
			ID:            id,
			Category:      "Project Artifacts",
			Title:         fmt.Sprintf("Project %s (%d dirs)", g.kind, len(g.paths)),
			Path:          path,
			Paths:         g.paths,
			SizeBytes:     g.bytes,
			Details:       details,
			SuggestedTier: g.tier,
			Action: types.Action{
				Kind:  types.ActionTrashPath,
				Paths: g.paths,
			},
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].SizeBytes > out[j].SizeBytes
	})
	return out
}

func hasSiblingFile(dir, name string) bool {
	fi, err := os.Stat(filepath.Join(dir, name))
	return err == nil && !fi.IsDir()
}

func isUnityProject(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "Assets")); err != nil {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, "ProjectSettings")); err != nil {
		return false
	}
	return true
}

// FindDuplicateArchivesAndInstallers inspects direct children of dirs for `foo.zip` + `foo/` pairs
// and leftover installers (.dmg, .pkg, .bin >= 50 MiB).
func FindDuplicateArchivesAndInstallers(ctx context.Context, dirs []string, cache *SizeCache) ([]types.Anomaly, []types.Hotspot) {
	var anomalies []types.Anomaly
	var hotspots []types.Hotspot

	var installerPaths []string
	var installerBytes int64

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		dirSet := make(map[string]bool)
		for _, e := range entries {
			if e.IsDir() {
				dirSet[e.Name()] = true
			}
		}
		for _, e := range entries {
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			full := filepath.Join(dir, name)
			lower := strings.ToLower(name)
			if strings.HasSuffix(lower, ".zip") {
				stem := name[:len(name)-4]
				if dirSet[stem] {
					sz, err := cache.Get(ctx, full)
					if err == nil && sz >= defaultMinBytes {
						anomalies = append(anomalies, types.Anomaly{
							Kind:      "duplicate_pair",
							Path:      full,
							SizeBytes: sz,
							Details:   fmt.Sprintf("Archive %s exists next to extracted folder %s/", name, stem),
						})
					}
				}
			}
			if strings.HasSuffix(lower, ".dmg") || strings.HasSuffix(lower, ".pkg") || strings.HasSuffix(lower, ".bin") {
				if sz, err := cache.Get(ctx, full); err == nil && sz >= defaultMinBytes {
					installerPaths = append(installerPaths, full)
					installerBytes += sz
				}
			}
		}
	}

	if installerBytes >= defaultMinBytes && len(installerPaths) > 0 {
		sort.Strings(installerPaths)
		hotspots = append(hotspots, types.Hotspot{
			ID:            "downloads-installers",
			Category:      "Installers",
			Title:         fmt.Sprintf("Leftover Installers (%d files)", len(installerPaths)),
			Paths:         installerPaths,
			SizeBytes:     installerBytes,
			Details:       "Large .dmg / .pkg / .bin installers in Desktop or Downloads. Verify apps are already installed before removing.",
			SuggestedTier: 3,
			Action: types.Action{
				Kind:  types.ActionTrashPath,
				Paths: installerPaths,
			},
		})
	}
	return anomalies, hotspots
}
