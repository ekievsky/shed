package scanner

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"shed/internal/types"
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
type SizeCache struct {
	mu    sync.RWMutex
	sizes map[string]int64
}

// NewSizeCache creates an empty SizeCache.
func NewSizeCache() *SizeCache {
	return &SizeCache{sizes: make(map[string]int64)}
}

// Get returns a cached size for path, computing it if absent.
func (c *SizeCache) Get(ctx context.Context, path string) (int64, error) {
	clean := filepath.Clean(path)
	c.mu.RLock()
	if sz, ok := c.sizes[clean]; ok {
		c.mu.RUnlock()
		return sz, nil
	}
	c.mu.RUnlock()

	sz, err := AllocatedSize(ctx, clean)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	c.sizes[clean] = sz
	c.mu.Unlock()
	return sz, nil
}

// Set stores a precomputed size in the cache.
func (c *SizeCache) Set(path string, size int64) {
	c.mu.Lock()
	c.sizes[filepath.Clean(path)] = size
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
