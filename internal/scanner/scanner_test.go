package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestParseDFOutput(t *testing.T) {
	sample := `Filesystem   1024-blocks      Used Available Capacity iused     ifree %iused  Mounted on
/dev/disk3s5   971350180 921700000  10485760    99% 9900000 106000000    9%   /System/Volumes/Data`
	got, err := ParseDFOutput(sample)
	if err != nil {
		t.Fatalf("ParseDFOutput failed: %v", err)
	}
	if got.MountPoint != "/System/Volumes/Data" {
		t.Errorf("MountPoint = %q, want /System/Volumes/Data", got.MountPoint)
	}
	if got.CapacityPct != 99 {
		t.Errorf("CapacityPct = %d, want 99", got.CapacityPct)
	}
	if got.AvailBytes != 10*1024*1024*1024 {
		t.Errorf("AvailBytes = %d, want %d", got.AvailBytes, int64(10*1024*1024*1024))
	}
}

func TestParseSnapshotsOutput(t *testing.T) {
	sample := `Snapshots for disk /:
com.apple.os.update-60587424F5399FC05D957DF05B4D2F65543462495C77AEF520F790FBB57CB212
com.apple.os.update-MSUPrepareUpdate
com.apple.TimeMachine.2026-12-28-100000.local`
	snaps := ParseSnapshotsOutput(sample)
	if len(snaps) != 3 {
		t.Fatalf("len(snaps) = %d, want 3", len(snaps))
	}
	if !snaps[0].SystemManaged || !snaps[1].SystemManaged {
		t.Errorf("expected os.update snapshots flagged SystemManaged")
	}
	if snaps[2].SystemManaged {
		t.Errorf("expected TimeMachine snapshot not flagged SystemManaged")
	}
}

func TestParseSimctlDevicesAndRuntimes(t *testing.T) {
	devJSON := `{
  "devices": {
    "com.apple.CoreSimulator.SimRuntime.iOS-17-0": [
      {"udid": "ACDB6218-B956-489E-8D5D-E4D2DA3C6B55", "name": "iPhone 15 Pro", "state": "Shutdown", "isAvailable": true}
    ],
    "com.apple.CoreSimulator.SimRuntime.iOS-16-0": [
      {"udid": "8B3F5A83-7E35-4020-9A43-705168B0BEC9", "name": "iPhone 14 Pro", "state": "Shutdown", "isAvailable": false}
    ]
  }
}`
	rtMap, availMap, err := ParseSimctlDevicesJSON([]byte(devJSON))
	if err != nil {
		t.Fatalf("ParseSimctlDevicesJSON failed: %v", err)
	}
	if !availMap["ACDB6218-B956-489E-8D5D-E4D2DA3C6B55"] {
		t.Errorf("expected iOS 17.0 device available")
	}
	if availMap["8B3F5A83-7E35-4020-9A43-705168B0BEC9"] {
		t.Errorf("expected iOS 16.0 device unavailable")
	}
	if rtMap["ACDB6218-B956-489E-8D5D-E4D2DA3C6B55"] != "com.apple.CoreSimulator.SimRuntime.iOS-17-0" {
		t.Errorf("unexpected runtime key mapping: %v", rtMap)
	}

	rtText := `== Disk Images ==
-- iOS --
iOS 17.5 (21F79) - F7E4533F-73DE-4D58-8634-D5C132C83801
    State: Ready
    Deletable: YES
    Last Used At: 2025-10-24 08:06:04 +0000
    Size: 6.8G
iOS 26.4 (23E244) - 6F29C32F-6756-45A6-A5A9-D213DA55B88E
    State: Ready
    Deletable: YES
    Last Used At: 2026-12-26 21:43:08 +0000
    Size: 7.9G
Total Disk Images: 2 (14.7G)`
	runtimes := ParseSimctlRuntimes(rtText)
	if len(runtimes) != 2 {
		t.Fatalf("len(runtimes) = %d, want 2", len(runtimes))
	}
	if runtimes[0].UUID != "F7E4533F-73DE-4D58-8634-D5C132C83801" || !runtimes[0].Deletable {
		t.Errorf("unexpected runtime[0]: %+v", runtimes[0])
	}
	if runtimes[1].Version != "26.4" || runtimes[1].SizeBytes <= 7*1024*1024*1024 {
		t.Errorf("unexpected runtime[1]: %+v", runtimes[1])
	}
}

func TestExtractDeviceSupportVersionAndCompare(t *testing.T) {
	vOld := ExtractDeviceSupportVersion("iPhone15,3 17.3.1 (21D61)")
	vMid := ExtractDeviceSupportVersion("iPhone17,3 26.0 (23A341)")
	vNew := ExtractDeviceSupportVersion("iPhone17,3 26.4 (23E246)")
	if vOld != "17.3.1" || vMid != "26.0" || vNew != "26.4" {
		t.Fatalf("unexpected extracted versions: %q %q %q", vOld, vMid, vNew)
	}
	if compareVersions(vNew, vMid) <= 0 || compareVersions(vMid, vOld) <= 0 {
		t.Fatalf("version ordering wrong: %s < %s < %s", vOld, vMid, vNew)
	}
}

func TestParseVSCodeActiveExtensions(t *testing.T) {
	sample := `[
  {"identifier":{"id":"openai.chatgpt"},"relativeLocation":"openai.chatgpt-26.1218.51550-darwin-arm64"},
  {"identifier":{"id":"anthropic.claude-code"},"relativeLocation":"anthropic.claude-code-2.1.358-darwin-arm64"}
]`
	active, err := ParseVSCodeActiveExtensions([]byte(sample))
	if err != nil {
		t.Fatalf("ParseVSCodeActiveExtensions failed: %v", err)
	}
	if _, ok := active["openai.chatgpt-26.1218.51550-darwin-arm64"]; !ok {
		t.Errorf("expected active chatgpt extension")
	}
	if _, ok := active["openai.chatgpt-old"]; ok {
		t.Errorf("did not expect old chatgpt extension active")
	}
}

func TestAllocatedSizeSparseHardlinkSymlink(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.bin")
	data := make([]byte, 64*1024)
	if err := os.WriteFile(realFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
	// Hardlink should not be double-counted.
	if err := os.Link(realFile, filepath.Join(dir, "hardlink.bin")); err != nil {
		t.Fatal(err)
	}
	// Symlink should be skipped.
	if err := os.Symlink(realFile, filepath.Join(dir, "symlink.bin")); err != nil {
		t.Fatal(err)
	}
	// Sparse file (logical size 100 MiB, allocated 0 blocks).
	sparseFile := filepath.Join(dir, "sparse.raw")
	f, err := os.Create(sparseFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(100 * 1024 * 1024); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	got, err := AllocatedSize(context.Background(), dir)
	if err != nil {
		t.Fatalf("AllocatedSize failed: %v", err)
	}
	// Must be far smaller than 100 MiB (sparse) and smaller than 128 KiB (no double-count).
	if got < 64*1024 {
		t.Errorf("AllocatedSize = %d, expected at least 64 KiB", got)
	}
	if got >= 1024*1024 {
		t.Errorf("AllocatedSize = %d, sparse file or hardlink appears overcounted", got)
	}
}

func TestFindDuplicateArchivesAndInstallers(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "trip"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Write a 51 MiB non-sparse zip matching trip/ folder.
	chunk := make([]byte, 1024*1024)
	zf, err := os.Create(filepath.Join(dir, "trip.zip"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 51; i++ {
		if _, err := zf.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	_ = zf.Close()

	cache := NewSizeCache()
	anomalies, _ := FindDuplicateArchivesAndInstallers(context.Background(), []string{dir}, cache)
	if len(anomalies) != 1 || anomalies[0].Kind != "duplicate_pair" {
		t.Fatalf("expected 1 duplicate_pair anomaly, got %+v", anomalies)
	}
}

func writeNonSparseMB(t *testing.T, path string, mb int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1024*1024)
	for i := 0; i < mb; i++ {
		if _, err := f.Write(chunk); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
	}
	_ = f.Close()
}

func TestFindCrossStackProjectArtifacts(t *testing.T) {
	root := t.TempDir()

	// Rust project WITH Cargo.toml -> target MUST match.
	rustDir := filepath.Join(root, "rust-app")
	if err := os.MkdirAll(rustDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rustDir, "Cargo.toml"), []byte("[package]\nname=\"x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeNonSparseMB(t, filepath.Join(rustDir, "target", "artifact.bin"), 52)

	// Plain folder named target WITHOUT Cargo.toml -> MUST NOT match.
	writeNonSparseMB(t, filepath.Join(root, "plain-app", "target", "artifact.bin"), 52)

	// Elixir project WITH mix.exs -> _build MUST match.
	elixirDir := filepath.Join(root, "elixir-app")
	if err := os.MkdirAll(elixirDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(elixirDir, "mix.exs"), []byte("defmodule X do end\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeNonSparseMB(t, filepath.Join(elixirDir, "_build", "dev.beam"), 52)

	// Plain folder named _build WITHOUT mix.exs -> MUST NOT match.
	writeNonSparseMB(t, filepath.Join(root, "other-app", "_build", "data.bin"), 52)

	// Frontend caches + Terraform providers.
	writeNonSparseMB(t, filepath.Join(root, "web-app", ".next", "cache.bin"), 52)
	writeNonSparseMB(t, filepath.Join(root, "mono-app", ".turbo", "cache.bin"), 52)
	writeNonSparseMB(t, filepath.Join(root, "infra", ".terraform", "provider.bin"), 52)

	cache := NewSizeCache()
	hotspots := FindProjectArtifacts(context.Background(), []string{root}, 4, cache)
	found := make(map[string]int)
	for _, h := range hotspots {
		found[h.ID] = len(h.Paths)
	}
	if found["proj-rust-target"] != 1 {
		t.Errorf("expected 1 Rust target match, got %d (hotspots=%+v)", found["proj-rust-target"], found)
	}
	if found["proj-elixir-_build"] != 1 {
		t.Errorf("expected 1 Elixir _build match, got %d (hotspots=%+v)", found["proj-elixir-_build"], found)
	}
	if found["proj-frontend-build-cache"] != 2 {
		t.Errorf("expected 2 frontend build cache matches (.next + .turbo), got %d (hotspots=%+v)", found["proj-frontend-build-cache"], found)
	}
	if found["proj-terraform-providers"] != 1 {
		t.Errorf("expected 1 Terraform providers match, got %d (hotspots=%+v)", found["proj-terraform-providers"], found)
	}
}

func TestDiscoverProjectRootsAndXDGCacheSplit(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"Projects", "Developer", "src"} {
		if err := os.MkdirAll(filepath.Join(home, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	roots := discoverProjectRoots(home)
	if len(roots) != 3 {
		t.Fatalf("expected 3 existing roots, got %v", roots)
	}

	// Verify ~/.cache splits huggingface, uv, pre-commit without a duplicate parent ~/.cache hotspot.
	writeNonSparseMB(t, filepath.Join(home, ".cache", "huggingface", "model.bin"), 52)
	writeNonSparseMB(t, filepath.Join(home, ".cache", "uv", "wheel.bin"), 52)
	writeNonSparseMB(t, filepath.Join(home, ".cache", "pre-commit", "env.bin"), 52)

	cache := NewSizeCache()
	hs := scanXDGUserCache(context.Background(), home, cache)
	ids := make(map[string]bool)
	for _, h := range hs {
		ids[h.ID] = true
	}
	for _, want := range []string{"xdg-huggingface", "xdg-uv", "xdg-pre-commit"} {
		if !ids[want] {
			t.Errorf("expected %q in scanXDGUserCache output, got %v", want, ids)
		}
	}
	if ids["dot-cache"] {
		t.Errorf("did not expect coarse dot-cache hotspot")
	}
}
