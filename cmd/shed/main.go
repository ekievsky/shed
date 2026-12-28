package main

import (
	"fmt"
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/ekievsky/shed/internal/config"
	"github.com/ekievsky/shed/internal/tui"
)

var version = "dev"

type cliOpts struct {
	showHelp    bool
	showVersion bool
	agentMode   bool
	agentArg    string
	model       string
}

func parseArgs(args []string) (cliOpts, error) {
	var opts cliOpts
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help" || arg == "help":
			opts.showHelp = true
		case arg == "-v" || arg == "--version" || arg == "version":
			opts.showVersion = true
		case arg == "-agent" || arg == "--agent":
			opts.agentMode = true
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				opts.agentArg = strings.ToLower(strings.TrimSpace(args[i]))
			}
		case strings.HasPrefix(arg, "--agent="):
			opts.agentMode = true
			opts.agentArg = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(arg, "--agent=")))
		case strings.HasPrefix(arg, "-agent="):
			opts.agentMode = true
			opts.agentArg = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(arg, "-agent=")))
		case arg == "-model" || arg == "--model":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return opts, fmt.Errorf("--model requires a value")
			}
			i++
			opts.model = strings.TrimSpace(args[i])
		case strings.HasPrefix(arg, "--model="):
			opts.model = strings.TrimSpace(strings.TrimPrefix(arg, "--model="))
		case strings.HasPrefix(arg, "-model="):
			opts.model = strings.TrimSpace(strings.TrimPrefix(arg, "-model="))
		default:
			return opts, fmt.Errorf("unknown flag: %s (run 'shed --help' for usage)", arg)
		}
	}
	return opts, nil
}

func helpText() string {
	return `shed — macOS hybrid disk-audit CLI (read-only agent verification + interactive TUI)

Usage:
  shed                  Scan disk, verify with your AI agent, and review results
  shed --agent [name]   Pick or switch AI agent (claude, codex, agy)
  shed --model <name>   Optional model override (defaults to agent's own default)
  shed --version        Print version
  shed --help           Show this help

Privacy:
  No data is ever sent to the tool creator (no backend, server, or telemetry).
  Scanning is handled locally on your Mac, and only a compact summary of
  directory sizes/paths is passed to your selected agent CLI under your own account.
`
}

func main() {
	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(2)
	}
	if opts.showHelp {
		fmt.Print(helpText())
		return
	}
	if opts.showVersion {
		fmt.Printf("shed %s\n", version)
		return
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Warning: could not read config:", err)
	}

	// Direct switch: `shed --agent claude`
	if opts.agentMode && opts.agentArg != "" {
		if !config.IsValidAgent(opts.agentArg) {
			fmt.Fprintf(os.Stderr, "Error: unsupported agent %q (expected claude, codex, or agy)\n", opts.agentArg)
			os.Exit(2)
		}
		cfg.Agent = opts.agentArg
		if opts.model != "" {
			cfg.Model = opts.model
		}
		if err := config.Save(cfg); err != nil {
			fmt.Fprintln(os.Stderr, "Error saving config:", err)
			os.Exit(1)
		}
		fmt.Printf("Default agent set to %s (%s)\n", config.AgentDisplayName(cfg.Agent), cfg.Agent)
		return
	}

	if opts.model != "" {
		cfg.Model = opts.model
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error resolving home dir:", err)
		os.Exit(1)
	}

	agents := config.DetectAgents()
	anyInstalled := false
	for _, a := range agents {
		if a.Installed {
			anyInstalled = true
			break
		}
	}
	if !anyInstalled {
		fmt.Fprintln(os.Stderr, "No supported AI agent CLI found on PATH (need one of: claude, codex, agy).")
		for _, a := range agents {
			fmt.Fprintf(os.Stderr, "  - %-12s %s\n", a.DisplayName+":", a.InstallHint)
		}
		os.Exit(1)
	}

	model := tui.NewModel(tui.Options{
		PickerOnly: opts.agentMode,
		Config:     cfg,
		Agents:     agents,
		HomeDir:    home,
		Version:    version,
	})

	prog := tea.NewProgram(model, tea.WithAltScreen())
	finalModel, err := prog.Run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error running TUI:", err)
		os.Exit(1)
	}

	if fm, ok := finalModel.(tui.Model); ok && opts.agentMode && fm.SavedAgent != "" {
		fmt.Printf("Default agent set to %s (%s)\n", config.AgentDisplayName(fm.SavedAgent), fm.SavedAgent)
	}
}
