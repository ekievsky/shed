package safety

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ekievsky/shed/internal/types"
)

var (
	// ErrManualOnly is returned when attempting to execute a manual_hint action.
	ErrManualOnly = errors.New("action is manual-only and must be performed in the app UI")
	// ErrDeniedPath is returned when a path matches the hardcoded safety denylist.
	ErrDeniedPath = errors.New("path is protected by shed safety denylist")
	// ErrInvalidAction is returned when an action descriptor is malformed or unsupported.
	ErrInvalidAction = errors.New("invalid or unsupported action")
)

var uuidRe = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

// ExpandHome expands a leading ~ or ~/ using homeDir.
func ExpandHome(homeDir, p string) string {
	p = strings.TrimSpace(p)
	if homeDir == "" || p == "" {
		return p
	}
	if p == "~" {
		return filepath.Clean(homeDir)
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Clean(filepath.Join(homeDir, p[2:]))
	}
	return filepath.Clean(p)
}

// CheckPathAllowed enforces the hardcoded macOS safety denylist on raw and symlink-resolved paths.
func CheckPathAllowed(homeDir, targetPath string) error {
	raw := strings.TrimSpace(targetPath)
	if raw == "" {
		return fmt.Errorf("%w: empty path", ErrInvalidAction)
	}
	if strings.ContainsRune(raw, 0) {
		return fmt.Errorf("%w: path contains NUL byte", ErrInvalidAction)
	}
	home := filepath.Clean(homeDir)
	expanded := ExpandHome(home, raw)
	if !filepath.IsAbs(expanded) {
		return fmt.Errorf("%w: path must be absolute: %q", ErrDeniedPath, targetPath)
	}

	// Check raw expanded path first.
	if err := checkCandidate(home, expanded); err != nil {
		return err
	}

	// Resolve symlinks (walking up to nearest existing parent if leaf doesn't exist yet)
	// so symlinks inside allowed folders can't escape into protected locations.
	resolved := resolveBestEffort(expanded)
	resolvedHome := resolveBestEffort(home)
	if resolved != expanded || resolvedHome != home {
		if err := checkCandidate(resolvedHome, resolved); err != nil {
			return fmt.Errorf("%w (symlink target %s): %v", ErrDeniedPath, resolved, err)
		}
	}
	return nil
}

func resolveBestEffort(abs string) string {
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(r)
	}
	var tail []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{r}, tail...)
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

func checkCandidate(home, abs string) error {
	norm := strings.ToLower(filepath.Clean(abs))
	normHome := strings.ToLower(filepath.Clean(home))

	if strings.Contains(norm, "com.apple.os.update-") {
		return fmt.Errorf("%w: system-managed snapshot path %s", ErrDeniedPath, abs)
	}

	// Reject / and critical system prefixes entirely (exact or descendant).
	exactOnly := []string{
		"/",
		"/system",
		"/usr",
		"/bin",
		"/sbin",
		"/etc",
		"/var",
		"/private",
		"/library",
		"/applications",
		"/users",
	}
	for _, root := range exactOnly {
		if norm == root {
			return fmt.Errorf("%w: %s", ErrDeniedPath, abs)
		}
	}

	systemPrefixes := []string{
		"/system",
		"/usr/bin",
		"/usr/sbin",
		"/usr/lib",
		"/usr/libexec",
		"/usr/share",
		"/bin",
		"/sbin",
		"/etc",
		"/private/etc",
		"/private/var/db",
		"/private/var/vm",
		"/private/var/root",
	}
	for _, prefix := range systemPrefixes {
		if isSameOrDescendant(norm, prefix) {
			return fmt.Errorf("%w: %s", ErrDeniedPath, abs)
		}
	}

	if normHome != "" && normHome != "." && normHome != "/" {
		// Reject ~ itself and top-level user directories themselves (descendants may be allowed).
		userExactOnly := []string{
			normHome,
			filepath.Join(normHome, "library"),
			filepath.Join(normHome, "desktop"),
			filepath.Join(normHome, "documents"),
			filepath.Join(normHome, "downloads"),
			filepath.Join(normHome, "pictures"),
			filepath.Join(normHome, "movies"),
			filepath.Join(normHome, "music"),
			filepath.Join(normHome, "library", "application support"),
			filepath.Join(normHome, "library", "caches"),
			filepath.Join(normHome, "library", "containers"),
			filepath.Join(normHome, "library", "developer"),
			filepath.Join(normHome, "library", "developer", "xcode"),
			filepath.Join(normHome, "library", "developer", "coresimulator"),
		}
		for _, p := range userExactOnly {
			if norm == strings.ToLower(p) {
				return fmt.Errorf("%w: protected root %s", ErrDeniedPath, abs)
			}
		}

		// Reject these user directories and EVERYTHING inside them.
		userProtectedTrees := []string{
			filepath.Join(normHome, "library", "group containers"),
			filepath.Join(normHome, "library", "application support", "google", "chrome"),
			filepath.Join(normHome, "library", "caches", "google", "chrome"),
			filepath.Join(normHome, "library", "containers", "com.apple.safari"),
			filepath.Join(normHome, "library", "safari"),
			filepath.Join(normHome, "library", "application support", "code", "user"),
			filepath.Join(normHome, "library", "application support", "cursor", "user"),
			filepath.Join(normHome, "pictures", "photos library.photoslibrary"),
			filepath.Join(normHome, ".ssh"),
			filepath.Join(normHome, ".gnupg"),
			filepath.Join(normHome, ".aws"),
			filepath.Join(normHome, "library", "keychains"),
			filepath.Join(normHome, "library", "mail"),
			filepath.Join(normHome, "library", "messages"),
		}
		for _, tree := range userProtectedTrees {
			if isSameOrDescendant(norm, strings.ToLower(tree)) {
				return fmt.Errorf("%w: protected data %s", ErrDeniedPath, abs)
			}
		}
	}

	return nil
}

func isSameOrDescendant(path, prefix string) bool {
	path = filepath.Clean(path)
	prefix = filepath.Clean(prefix)
	if path == prefix {
		return true
	}
	if prefix == "/" {
		return strings.HasPrefix(path, "/")
	}
	return strings.HasPrefix(path, prefix+"/")
}

// ValidateAction checks that an Action is in the strict whitelist and passes denylist checks.
func ValidateAction(homeDir string, act types.Action) error {
	switch act.Kind {
	case types.ActionManualHint:
		return ErrManualOnly
	case types.ActionTrashPath:
		paths := act.AllPaths()
		if len(paths) == 0 {
			return fmt.Errorf("%w: trash_path requires at least one path", ErrInvalidAction)
		}
		for _, p := range paths {
			if err := CheckPathAllowed(homeDir, p); err != nil {
				return err
			}
		}
		return nil
	case types.ActionSimctlDeleteUnavailable:
		return nil
	case types.ActionSimctlDeleteRuntime:
		if !uuidRe.MatchString(strings.TrimSpace(act.RuntimeUUID)) {
			return fmt.Errorf("%w: invalid runtime UUID %q", ErrInvalidAction, act.RuntimeUUID)
		}
		return nil
	case types.ActionSimctlErasePreviews:
		return nil
	case types.ActionBrewCleanup:
		return nil
	case types.ActionDockerPrune:
		return nil
	default:
		return fmt.Errorf("%w: unknown action kind %q", ErrInvalidAction, act.Kind)
	}
}

// SanitizeReport downgrades any unsafe or malformed action to manual_hint so the TUI can never execute it.
func SanitizeReport(homeDir string, report *types.AuditReport) {
	if report == nil {
		return
	}
	for i := range report.Items {
		it := &report.Items[i]
		if it.Action.Kind == "" {
			it.Action.Kind = types.ActionManualHint
		}
		if it.Action.Kind == types.ActionManualHint {
			it.Action.DisplayCmd = ""
			continue
		}
		if err := ValidateAction(homeDir, it.Action); err != nil {
			note := fmt.Sprintf("Disabled delete action for safety: %v", err)
			if it.Caution == "" {
				it.Caution = note
			} else if !strings.Contains(it.Caution, note) {
				it.Caution = it.Caution + " | " + note
			}
			it.Action = types.Action{
				Kind: types.ActionManualHint,
				Path: it.Path,
				Hint: note,
			}
			continue
		}
		// Normalize DisplayCmd to our hardcoded trusted preview string.
		it.Action.DisplayCmd = DisplayCommand(homeDir, it.Action)
	}
}

// DisplayCommand returns the exact human-readable action preview shown in the confirmation modal.
func DisplayCommand(homeDir string, act types.Action) string {
	switch act.Kind {
	case types.ActionTrashPath:
		paths := act.AllPaths()
		if len(paths) == 1 {
			return "Move to Trash: " + ExpandHome(homeDir, paths[0])
		}
		return fmt.Sprintf("Move %d items to Trash", len(paths))
	case types.ActionSimctlDeleteUnavailable:
		return "xcrun simctl delete unavailable"
	case types.ActionSimctlDeleteRuntime:
		return "xcrun simctl runtime delete " + strings.TrimSpace(act.RuntimeUUID)
	case types.ActionSimctlErasePreviews:
		return "xcrun simctl --set previews delete all"
	case types.ActionBrewCleanup:
		return "brew cleanup --prune=all"
	case types.ActionDockerPrune:
		return "docker builder prune -a -f && docker system prune -a -f"
	case types.ActionManualHint:
		if act.Hint != "" {
			return act.Hint
		}
		return "Manual review / app UI only"
	default:
		return "(unsupported action)"
	}
}

// CmdRunner executes a command with explicit argv (never via a shell).
type CmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Executor runs validated, whitelisted cleanup actions.
type Executor struct {
	HomeDir   string
	TrashFn   func(ctx context.Context, absPath string) error
	CmdRunner CmdRunner
}

// NewExecutor returns an Executor wired to real macOS Trash and exec.CommandContext.
func NewExecutor(homeDir string) *Executor {
	e := &Executor{
		HomeDir: homeDir,
		CmdRunner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		},
	}
	e.TrashFn = e.defaultTrashPath
	return e
}

// Execute validates and performs a single typed Action.
func (e *Executor) Execute(ctx context.Context, act types.Action) error {
	if err := ValidateAction(e.HomeDir, act); err != nil {
		return err
	}
	switch act.Kind {
	case types.ActionTrashPath:
		for _, raw := range act.AllPaths() {
			abs := ExpandHome(e.HomeDir, raw)
			if _, err := os.Lstat(abs); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return fmt.Errorf("stat %s: %w", abs, err)
			}
			if err := e.TrashFn(ctx, abs); err != nil {
				return fmt.Errorf("move to Trash failed for %s: %w", abs, err)
			}
		}
		return nil

	case types.ActionSimctlDeleteUnavailable:
		out, err := e.CmdRunner(ctx, "xcrun", "simctl", "delete", "unavailable")
		if err != nil {
			return wrapCmdErr("xcrun simctl delete unavailable", out, err)
		}
		return nil

	case types.ActionSimctlDeleteRuntime:
		uuid := strings.TrimSpace(act.RuntimeUUID)
		out, err := e.CmdRunner(ctx, "xcrun", "simctl", "runtime", "delete", uuid)
		if err != nil {
			return wrapCmdErr("xcrun simctl runtime delete "+uuid, out, err)
		}
		return nil

	case types.ActionSimctlErasePreviews:
		out, err := e.CmdRunner(ctx, "xcrun", "simctl", "--set", "previews", "delete", "all")
		if err != nil {
			return wrapCmdErr("xcrun simctl --set previews delete all", out, err)
		}
		return nil

	case types.ActionBrewCleanup:
		out, err := e.CmdRunner(ctx, "brew", "cleanup", "--prune=all")
		if err != nil {
			return wrapCmdErr("brew cleanup --prune=all", out, err)
		}
		return nil

	case types.ActionDockerPrune:
		out, err := e.CmdRunner(ctx, "docker", "builder", "prune", "-a", "-f")
		if err != nil {
			msg := strings.ToLower(string(out))
			if strings.Contains(msg, "cannot connect to the docker daemon") || strings.Contains(msg, "is the docker daemon running") {
				return errors.New("Docker Desktop is not running — start Docker Desktop first, then retry")
			}
			return wrapCmdErr("docker builder prune -a -f", out, err)
		}
		out2, err := e.CmdRunner(ctx, "docker", "system", "prune", "-a", "-f")
		if err != nil {
			return wrapCmdErr("docker system prune -a -f", out2, err)
		}
		return nil

	default:
		return fmt.Errorf("%w: %q", ErrInvalidAction, act.Kind)
	}
}

func (e *Executor) defaultTrashPath(ctx context.Context, absPath string) error {
	// Primary: Finder AppleScript trash (integrates with macOS "Put Back").
	out, err := e.CmdRunner(ctx, "osascript",
		"-e", "on run argv",
		"-e", "tell application \"Finder\" to delete POSIX file (item 1 of argv)",
		"-e", "end run",
		"--", absPath,
	)
	if err == nil {
		return nil
	}

	// Fallback: reversible rename into ~/.Trash with timestamp suffix on collision. Never rm -rf.
	trashDir := filepath.Join(e.HomeDir, ".Trash")
	if mkErr := os.MkdirAll(trashDir, 0o700); mkErr != nil {
		return fmt.Errorf("finder trash failed (%v: %s) and ~/.Trash unavailable: %w", err, strings.TrimSpace(string(out)), mkErr)
	}
	base := filepath.Base(absPath)
	dest := filepath.Join(trashDir, base)
	if _, statErr := os.Lstat(dest); statErr == nil {
		dest = filepath.Join(trashDir, fmt.Sprintf("%s-%s", base, time.Now().Format("20060102-150405")))
	}
	if rnErr := os.Rename(absPath, dest); rnErr != nil {
		return fmt.Errorf("finder trash failed (%v: %s) and fallback move failed: %w", err, strings.TrimSpace(string(out)), rnErr)
	}
	return nil
}

func wrapCmdErr(label string, out []byte, err error) error {
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return fmt.Errorf("%s failed: %w", label, err)
	}
	if len(trimmed) > 300 {
		trimmed = trimmed[:300] + "..."
	}
	return fmt.Errorf("%s failed: %w (%s)", label, err, trimmed)
}
