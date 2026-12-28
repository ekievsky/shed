package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

var (
	colorAccent  = lipgloss.Color("#5EA8FF")
	colorSafe    = lipgloss.Color("#4ADE80")
	colorWarn    = lipgloss.Color("#FBBF24")
	colorDanger  = lipgloss.Color("#F87171")
	colorMuted   = lipgloss.Color("#8B949E")
	colorBorder  = lipgloss.Color("#30363D")
	colorSurface = lipgloss.Color("#1F2937")

	titleStyle   = lipgloss.NewStyle().Bold(true).Foreground(colorAccent)
	mutedStyle   = lipgloss.NewStyle().Foreground(colorMuted)
	safeStyle    = lipgloss.NewStyle().Bold(true).Foreground(colorSafe)
	warnStyle    = lipgloss.NewStyle().Bold(true).Foreground(colorWarn)
	dangerStyle  = lipgloss.NewStyle().Bold(true).Foreground(colorDanger)
	activeRow    = lipgloss.NewStyle().Bold(true).Background(colorSurface).Foreground(lipgloss.Color("#FFFFFF"))
	boxStyle        = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorBorder).Padding(0, 1)
	privacyBoxStyle = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorSafe).Padding(1, 2)
	confirmStyle    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(colorWarn).Padding(1, 2)
	footerStyle  = lipgloss.NewStyle().Foreground(colorMuted)
)

// FormatBytes formats bytes in IEC binary units (KiB, MiB, GiB, TiB).
func FormatBytes(b int64) string {
	if b < 0 {
		b = 0
	}
	if b < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	const unit = 1024.0
	val := float64(b)
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
		val /= unit
		if val < unit || u == "TiB" {
			if val >= 100 {
				return fmt.Sprintf("%.0f %s", val, u)
			}
			return fmt.Sprintf("%.1f %s", val, u)
		}
	}
	return fmt.Sprintf("%d B", b)
}

// CapacityBar renders a compact ASCII bar for volume utilization.
func CapacityBar(pct, width int) string {
	if width < 8 {
		width = 8
	}
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := (pct * width) / 100
	bar := strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
	switch {
	case pct >= 95:
		return dangerStyle.Render(bar)
	case pct >= 85:
		return warnStyle.Render(bar)
	default:
		return safeStyle.Render(bar)
	}
}

func truncate(s string, max int) string {
	if max <= 3 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

func tierLabel(tier int) string {
	switch tier {
	case 1:
		return safeStyle.Render("TIER 1 — Safe, regenerable")
	case 2:
		return warnStyle.Render("TIER 2 — Regenerable with re-download cost")
	default:
		return mutedStyle.Render("TIER 3 — User judgment (review carefully)")
	}
}
