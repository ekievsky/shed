package safety

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ekievsky/shed/internal/types"
)

func TestCheckPathAllowedDenylist(t *testing.T) {
	home := "/Users/alice"
	denied := []string{
		"/",
		"/System",
		"/System/Library/Caches",
		"/usr/bin/ls",
		"/Library",
		"/Applications",
		"/Users",
		"/Users/alice",
		"~",
		"~/Library",
		"~/Desktop",
		"~/Documents",
		"~/Downloads",
		"~/Library/Application Support",
		"~/Library/Caches",
		"~/Library/Containers",
		"~/Library/Group Containers",
		"~/Library/Group Containers/group.com.apple.notes",
		"~/Library/Application Support/Google/Chrome",
		"~/Library/Application Support/Google/Chrome/Default",
		"~/Library/Caches/Google/Chrome/Default",
		"~/Library/Containers/com.apple.Safari",
		"~/Library/Containers/com.apple.Safari/Data",
		"~/Library/Safari/History.db",
		"~/Library/Application Support/Code/User",
		"~/Library/Application Support/Code/User/settings.json",
		"~/Library/Application Support/Cursor/User/globalStorage",
		"~/Pictures/Photos Library.photoslibrary",
		"~/Pictures/Photos Library.photoslibrary/originals",
		"~/.ssh",
		"~/.ssh/id_ed25519",
		"~/.gnupg",
		"~/.aws/credentials",
		"~/Library/Keychains",
		"/Volumes/foo/com.apple.os.update-MSUPrepareUpdate",
		"relative/path",
		"",
		// Case-insensitive check for macOS APFS
		"~/library/group containers/foo",
		"~/PICTURES/photos library.photoslibrary/database",
	}

	for _, p := range denied {
		if err := CheckPathAllowed(home, p); err == nil {
			t.Errorf("CheckPathAllowed(%q) = nil, want error", p)
		}
	}

	allowed := []string{
		"~/Library/Developer/Xcode/DerivedData/MyApp",
		"~/Library/Caches/com.github.peripheryapp",
		"~/Library/Application Support/Code/CachedExtensionVSIXs",
		"~/.vscode/extensions/openai.chatgpt-old",
		"~/Desktop/project/.build",
		"~/Downloads/old-installer.dmg",
		"~/.gradle/caches",
	}
	for _, p := range allowed {
		if err := CheckPathAllowed(home, p); err != nil {
			t.Errorf("CheckPathAllowed(%q) unexpected error: %v", p, err)
		}
	}
}

func TestCheckPathAllowedSymlinkEscape(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(home, "Library", "Caches")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(cacheDir, "evil-link")
	if err := os.Symlink(sshDir, linkPath); err != nil {
		t.Fatal(err)
	}

	if err := CheckPathAllowed(home, linkPath); !errors.Is(err, ErrDeniedPath) {
		t.Fatalf("expected symlink to .ssh to be denied, got: %v", err)
	}
	// Non-existent descendant inside symlink should also be denied.
	if err := CheckPathAllowed(home, filepath.Join(linkPath, "id_rsa")); !errors.Is(err, ErrDeniedPath) {
		t.Fatalf("expected descendant of symlink to .ssh to be denied, got: %v", err)
	}
}

func TestValidateAction(t *testing.T) {
	home := "/Users/alice"

	if err := ValidateAction(home, types.Action{Kind: types.ActionManualHint}); !errors.Is(err, ErrManualOnly) {
		t.Fatalf("expected ErrManualOnly, got %v", err)
	}
	if err := ValidateAction(home, types.Action{Kind: types.ActionKind("rm_rf")}); !errors.Is(err, ErrInvalidAction) {
		t.Fatalf("expected ErrInvalidAction for unknown kind, got %v", err)
	}
	if err := ValidateAction(home, types.Action{
		Kind:        types.ActionSimctlDeleteRuntime,
		RuntimeUUID: "not-a-uuid; rm -rf /",
	}); !errors.Is(err, ErrInvalidAction) {
		t.Fatalf("expected ErrInvalidAction for bad UUID, got %v", err)
	}
	if err := ValidateAction(home, types.Action{
		Kind:        types.ActionSimctlDeleteRuntime,
		RuntimeUUID: "F0B0DB7A-2E88-4C8D-BA32-407F8D696760",
	}); err != nil {
		t.Fatalf("unexpected error for valid UUID: %v", err)
	}
}

func TestSanitizeReport(t *testing.T) {
	home := "/Users/alice"
	report := &types.AuditReport{
		Items: []types.AuditItem{
			{
				ID:    "bad-path",
				Tier:  1,
				Title: "Try deleting ssh",
				Path:  "~/.ssh",
				Action: types.Action{
					Kind: types.ActionTrashPath,
					Path: "~/.ssh",
				},
			},
			{
				ID:    "bad-kind",
				Tier:  1,
				Title: "Arbitrary shell",
				Action: types.Action{
					Kind:       types.ActionKind("exec_shell"),
					DisplayCmd: "rm -rf /",
				},
			},
			{
				ID:    "good",
				Tier:  1,
				Title: "DerivedData",
				Path:  "~/Library/Developer/Xcode/DerivedData",
				Action: types.Action{
					Kind:       types.ActionTrashPath,
					Path:       "~/Library/Developer/Xcode/DerivedData",
					DisplayCmd: "spoofed command",
				},
			},
		},
	}

	SanitizeReport(home, report)

	if report.Items[0].Action.Kind != types.ActionManualHint {
		t.Errorf("expected bad-path downgraded to manual_hint, got %s", report.Items[0].Action.Kind)
	}
	if report.Items[1].Action.Kind != types.ActionManualHint {
		t.Errorf("expected bad-kind downgraded to manual_hint, got %s", report.Items[1].Action.Kind)
	}
	if report.Items[2].Action.Kind != types.ActionTrashPath {
		t.Errorf("expected good item to stay trash_path, got %s", report.Items[2].Action.Kind)
	}
	if !strings.HasPrefix(report.Items[2].Action.DisplayCmd, "Move to Trash: ") {
		t.Errorf("expected DisplayCmd normalized, got %q", report.Items[2].Action.DisplayCmd)
	}
}

func TestExecutorWithMocks(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(home, "Library", "Caches", "mycache")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}

	var trashed []string
	var ran []string
	exec := &Executor{
		HomeDir: home,
		TrashFn: func(_ context.Context, absPath string) error {
			trashed = append(trashed, absPath)
			return nil
		},
		CmdRunner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			ran = append(ran, name+" "+strings.Join(args, " "))
			return nil, nil
		},
	}

	ctx := context.Background()
	if err := exec.Execute(ctx, types.Action{Kind: types.ActionTrashPath, Path: target}); err != nil {
		t.Fatalf("Execute trash failed: %v", err)
	}
	if len(trashed) != 1 || trashed[0] != target {
		t.Fatalf("trashed = %v, want [%s]", trashed, target)
	}

	if err := exec.Execute(ctx, types.Action{Kind: types.ActionSimctlDeleteUnavailable}); err != nil {
		t.Fatalf("Execute simctl failed: %v", err)
	}
	if err := exec.Execute(ctx, types.Action{Kind: types.ActionSimctlDeleteRuntime, RuntimeUUID: "F0B0DB7A-2E88-4C8D-BA32-407F8D696760"}); err != nil {
		t.Fatalf("Execute simctl runtime failed: %v", err)
	}
	if err := exec.Execute(ctx, types.Action{Kind: types.ActionBrewCleanup}); err != nil {
		t.Fatalf("Execute brew failed: %v", err)
	}
	if err := exec.Execute(ctx, types.Action{Kind: types.ActionDockerPrune}); err != nil {
		t.Fatalf("Execute docker failed: %v", err)
	}

	wantCmds := []string{
		"xcrun simctl delete unavailable",
		"xcrun simctl runtime delete F0B0DB7A-2E88-4C8D-BA32-407F8D696760",
		"brew cleanup --prune=all",
		"docker builder prune -a -f",
		"docker system prune -a -f",
	}
	if len(ran) != len(wantCmds) {
		t.Fatalf("ran %d cmds (%v), want %d (%v)", len(ran), ran, len(wantCmds), wantCmds)
	}
	for i := range wantCmds {
		if ran[i] != wantCmds[i] {
			t.Errorf("ran[%d] = %q, want %q", i, ran[i], wantCmds[i])
		}
	}

	// Docker stopped returns friendly error.
	exec.CmdRunner = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return []byte("Cannot connect to the Docker daemon. Is the docker daemon running?"), errors.New("exit 1")
	}
	if err := exec.Execute(ctx, types.Action{Kind: types.ActionDockerPrune}); err == nil || !strings.Contains(err.Error(), "Docker Desktop is not running") {
		t.Fatalf("expected friendly Docker error, got %v", err)
	}
}
