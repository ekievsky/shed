package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"shed/internal/config"
	"shed/internal/types"
)

const defaultAgentTimeout = 5 * time.Minute

// Runner invokes the user's selected headless AI agent CLI in read-only mode.
type Runner interface {
	AgentID() string
	Verify(ctx context.Context, scan *types.ScanReport) (*types.AuditReport, error)
}

// CLIRunner executes claude, codex, or agy as a subprocess.
type CLIRunner struct {
	Agent   string
	Model   string
	Timeout time.Duration
}

// NewRunner returns a CLIRunner for the given agent ID and optional model override.
func NewRunner(agentID, model string) (Runner, error) {
	id := strings.ToLower(strings.TrimSpace(agentID))
	if !config.IsValidAgent(id) {
		return nil, fmt.Errorf("unsupported agent %q (expected claude, codex, or agy)", agentID)
	}
	return &CLIRunner{
		Agent:   id,
		Model:   strings.TrimSpace(model),
		Timeout: defaultAgentTimeout,
	}, nil
}

// AgentID returns the configured agent identifier.
func (r *CLIRunner) AgentID() string { return r.Agent }

// BuildArgs returns the binary name and read-only headless argv for the configured agent.
// For agy, prompt is attached via -p=<prompt> because agy's -p flag takes a string value.
// For claude and codex, prompt is passed on stdin.
func (r *CLIRunner) BuildArgs(homeDir, schemaFile, outFile, prompt string) (string, []string, error) {
	switch r.Agent {
	case config.AgentClaude:
		args := []string{
			"-p",
			"--permission-mode", "plan",
			"--strict-mcp-config",
			"--mcp-config", `{"mcpServers":{}}`,
			"--disallowedTools", "Write", "Edit", "NotebookEdit",
			"--allowedTools", "Bash(du:*)", "Bash(ls:*)", "Bash(find:*)", "Bash(stat:*)", "Bash(head:*)", "Read", "Glob", "Grep",
			"--output-format", "json",
			"--add-dir", homeDir,
		}
		if r.Model != "" {
			args = append(args, "--model", r.Model)
		}
		return "claude", args, nil

	case config.AgentCodex:
		args := []string{
			"exec",
			"--sandbox", "read-only",
			"--skip-git-repo-check",
			"--ephemeral",
			"--output-schema", schemaFile,
			"-o", outFile,
			"-c", `sandbox_permissions=["disk-full-read-access"]`,
			"-c", `mcp_servers={}`,
		}
		if r.Model != "" {
			args = append(args, "-m", r.Model)
		}
		args = append(args, "-")
		return "codex", args, nil

	case config.AgentAgy:
		const agyReadOnlySettings = `{"permissions":{"allow":["command(du)","command(ls)","command(find)","command(stat)","command(head)","command(sort)","command(wc)","command(df)","command(regex:^(du|ls|find|stat|head|sort|wc|df)\\b[^;&]*$)"],"deny":["command(rm)","command(mv)","command(rmdir)","command(unlink)","command(truncate)","command(dd)"]}}`
		args := []string{
			"--mode", "plan",
			"--effort", "medium",
			"--settings", agyReadOnlySettings,
			"--output-format", "json",
			"--json-schema", schemaFile,
			"--add-dir", homeDir,
			"--print-timeout", "240s",
		}
		if r.Model != "" {
			args = append(args, "--model", r.Model)
		}
		args = append(args, "-p="+prompt)
		return "agy", args, nil

	default:
		return "", nil, fmt.Errorf("unsupported agent %q", r.Agent)
	}
}

// Verify runs the configured agent CLI in read-only headless mode and parses the AuditReport.
func (r *CLIRunner) Verify(ctx context.Context, scan *types.ScanReport) (*types.AuditReport, error) {
	if scan == nil {
		return nil, errors.New("scan report is nil")
	}
	homeDir := scan.HomeDir
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home dir: %w", err)
		}
	}

	prompt, err := BuildPrompt(scan)
	if err != nil {
		return nil, err
	}

	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultAgentTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Write strict JSON schema & output file (for codex -o) to temp files.
	schemaFile, err := os.CreateTemp("", "shed-schema-*.json")
	if err != nil {
		return nil, fmt.Errorf("create temp schema file: %w", err)
	}
	schemaPath := schemaFile.Name()
	defer os.Remove(schemaPath)
	if _, err := schemaFile.WriteString(AuditReportJSONSchema); err != nil {
		_ = schemaFile.Close()
		return nil, fmt.Errorf("write temp schema file: %w", err)
	}
	_ = schemaFile.Close()

	outFile, err := os.CreateTemp("", "shed-out-*.json")
	if err != nil {
		return nil, fmt.Errorf("create temp output file: %w", err)
	}
	outPath := outFile.Name()
	_ = outFile.Close()
	defer os.Remove(outPath)

	bin, args, err := r.BuildArgs(homeDir, schemaPath, outPath, prompt)
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(runCtx, bin, args...)
	if r.Agent != config.AgentAgy {
		cmd.Stdin = strings.NewReader(prompt)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%s timed out after %s", bin, timeout)
		}
		errDetail := strings.TrimSpace(stderr.String())
		if errDetail == "" {
			errDetail = strings.TrimSpace(stdout.String())
		}
		return nil, formatRunError(r.Agent, bin, err, errDetail)
	}

	var raw []byte
	if r.Agent == config.AgentCodex {
		raw, err = os.ReadFile(outPath)
		if err != nil || len(bytes.TrimSpace(raw)) == 0 {
			raw = stdout.Bytes()
		}
	} else {
		raw = stdout.Bytes()
	}

	report, err := ParseAuditReport(raw, homeDir)
	if err != nil {
		return nil, fmt.Errorf("%s output invalid: %w", bin, err)
	}
	return report, nil
}

func formatRunError(agentID, bin string, err error, errDetail string) error {
	if len(errDetail) > 400 {
		errDetail = errDetail[:400] + "..."
	}
	if agentID == config.AgentAgy && (strings.Contains(errDetail, "print_timeout") || strings.Contains(errDetail, "DEADLINE_EXCEEDED")) {
		return fmt.Errorf("%s timed out before finishing — a configured MCP server may be hanging on startup (check `agy mcp list`, e.g. `xcode` mcpbridge when Xcode is closed or awaiting permission). Press [a] to switch agent or [f] to view local scan results. (%s)", bin, errDetail)
	}
	if errDetail != "" {
		return fmt.Errorf("%s failed: %w (%s)", bin, err, errDetail)
	}
	return fmt.Errorf("%s failed: %w", bin, err)
}
