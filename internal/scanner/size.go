package scanner

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/ekievsky/shed/internal/types"
)

const (
	blockSize       = 512
	defaultMinBytes = 50 * 1024 * 1024 // 50 MiB
	anomalyMinBytes = 500 * 1024 * 1024
)

type inodeKey struct {
	dev int32
	ino uint64
}

// AllocatedSize returns the allocated disk bytes for a single file or directory tree.
// It stays on the starting filesystem device, skips symlinks, and deduplicates hardlinks.
func AllocatedSize(ctx context.Context, root string) (int64, error) {
	return allocatedSize(ctx, root, nil)
}

func allocatedSize(ctx context.Context, root string, lookupCached func(string) (int64, bool)) (int64, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return info.Size(), nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return 0, nil
	}
	if !info.IsDir() {
		return st.Blocks * blockSize, nil
	}

	rootDev := st.Dev
	seen := make(map[inodeKey]struct{}, 1024)
	var total int64
	stack := []string{root}

	for len(stack) > 0 {
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if dir != root && lookupCached != nil {
			if cached, ok := lookupCached(dir); ok {
				total += cached
				continue
			}
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			// Skip unreadable dirs (TCC / permission denied).
			continue
		}
		for _, ent := range entries {
			if ent.Type()&os.ModeSymlink != 0 {
				continue
			}
			full := filepath.Join(dir, ent.Name())
			fi, err := os.Lstat(full)
			if err != nil {
				continue
			}
			fst, ok := fi.Sys().(*syscall.Stat_t)
			if !ok {
				continue
			}
			if fst.Dev != rootDev {
				// Never cross mount points (e.g., mounted CoreSimulator DMGs).
				continue
			}
			if fi.IsDir() {
				stack = append(stack, full)
				continue
			}
			if fst.Nlink > 1 {
				k := inodeKey{dev: fst.Dev, ino: fst.Ino}
				if _, dup := seen[k]; dup {
					continue
				}
				seen[k] = struct{}{}
			}
			total += fst.Blocks * blockSize
		}
	}
	return total, nil
}

// SizeCache caches AllocatedSize results so large subtrees are not walked twice.
// Concurrent requests for the same path share a single in-flight walk.
type SizeCache struct {
	mu       sync.Mutex
	sizes    map[string]int64
	inflight map[string]chan struct{}
}

// NewSizeCache creates an empty SizeCache.
func NewSizeCache() *SizeCache {
	return &SizeCache{
		sizes:    make(map[string]int64),
		inflight: make(map[string]chan struct{}),
	}
}

// Get returns a cached size for path, computing it if absent.
func (c *SizeCache) Get(ctx context.Context, path string) (int64, error) {
	clean := filepath.Clean(path)
	for {
		c.mu.Lock()
		if sz, ok := c.sizes[clean]; ok {
			c.mu.Unlock()
			return sz, nil
		}
		if ch, busy := c.inflight[clean]; busy {
			c.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}
		ch := make(chan struct{})
		c.inflight[clean] = ch
		c.mu.Unlock()

		sz, err := allocatedSize(ctx, clean, func(sub string) (int64, bool) {
			c.mu.Lock()
			v, ok := c.sizes[filepath.Clean(sub)]
			c.mu.Unlock()
			return v, ok
		})

		c.mu.Lock()
		delete(c.inflight, clean)
		if err == nil {
			c.sizes[clean] = sz
		}
		close(ch)
		c.mu.Unlock()
		return sz, err
	}
}

// Set stores a precomputed size in the cache.
func (c *SizeCache) Set(path string, size int64) {
	clean := filepath.Clean(path)
	c.mu.Lock()
	c.sizes[clean] = size
	c.mu.Unlock()
}

// ListChildSizes measures every direct child of parent in parallel (bounded concurrency),
// returning entries sorted largest-first. It reuses cache entries when present.
func ListChildSizes(ctx context.Context, cache *SizeCache, parent string, minBytes int64, maxWorkers int) ([]types.DirEntry, int64, error) {
	if maxWorkers <= 0 {
		maxWorkers = 6
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		return nil, 0, err
	}

	type result struct {
		entry types.DirEntry
		ok    bool
	}
	results := make([]result, len(entries))
	sem := make(chan struct{}, maxWorkers)
	var wg sync.WaitGroup

	for i, ent := range entries {
		if ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		// Skip cloud-backed directories (iCloud Drive / FileProvider mounts) that stall ReadDir/lstat.
		if isCloudBackedDir(parent, ent.Name()) {
			continue
		}
		full := filepath.Join(parent, ent.Name())
		wg.Add(1)
		go func(idx int, p string, isDir bool) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			var sz int64
			var err error
			if cache != nil {
				sz, err = cache.Get(ctx, p)
			} else {
				sz, err = AllocatedSize(ctx, p)
			}
			if err != nil {
				return
			}
			var mod time.Time
			if fi, fiErr := os.Lstat(p); fiErr == nil {
				mod = fi.ModTime()
			}
			results[idx] = result{
				ok: true,
				entry: types.DirEntry{
					Path:      p,
					SizeBytes: sz,
					ModTime:   mod,
					IsDir:     isDir,
				},
			}
		}(i, full, ent.IsDir())
	}
	wg.Wait()

	var sum int64
	var out []types.DirEntry
	for _, r := range results {
		if !r.ok {
			continue
		}
		sum += r.entry.SizeBytes
		if r.entry.SizeBytes >= minBytes {
			out = append(out, r.entry)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].SizeBytes > out[j].SizeBytes
	})
	return out, sum, nil
}

func isCloudBackedDir(parent, name string) bool {
	if filepath.Base(parent) != "Library" {
		return false
	}
	return name == "Mobile Documents" || name == "CloudStorage"
}
