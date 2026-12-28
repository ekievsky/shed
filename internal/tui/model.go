package tui

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/ekievsky/shed/internal/agent"
	"github.com/ekievsky/shed/internal/config"
	"github.com/ekievsky/shed/internal/safety"
	"github.com/ekievsky/shed/internal/scanner"
	"github.com/ekievsky/shed/internal/types"
)

type viewState int

const (
	statePicker viewState = iota
	stateScanning
	stateError
	stateReport
	stateConfirm
	stateDeleting
)

// Options wires the TUI to real or mocked config/scanner/agent/executor implementations.
type Options struct {
	PickerOnly bool
	Config     config.Config
	Agents     []config.AgentInfo
	HomeDir    string
	Version    string
	SaveConfig func(config.Config) error
	ScanFn     func(ctx context.Context, home string, progress scanner.ProgressFunc) (*types.ScanReport, error)
	VerifyFn   func(ctx context.Context, agentID, model string, scan *types.ScanReport, progress agent.ProgressFunc) (*types.AuditReport, error)
	DiskInfoFn func(ctx context.Context) (types.DiskInfo, error)
	ExecuteFn  func(ctx context.Context, act types.Action) error
	RevealFn   func(path string) error
}

type progressMsg string

type scanDoneMsg struct {
	scan *types.ScanReport
	err  error
}

type verifyDoneMsg struct {
	report *types.AuditReport
	err    error
}

type deleteResultMsg struct {
	itemID string
	bytes  int64
	err    error
}

type deleteBatchDoneMsg struct {
	disk types.DiskInfo
}

type rowEntry struct {
	isHeader bool
	tier     int
	itemIdx  int // index into report.Items when !isHeader
}

// Model is the unified Bubble Tea state machine for shed.
type Model struct {
	opts       Options
	state      viewState
	width      int
	height     int
	spinner    spinner.Model
	startedAt  time.Time
	stageText  string
	progressCh chan string

	// Picker state
	pickerIdx int
	pickerErr string

	// Scan / report state
	scan           *types.ScanReport
	report         *types.AuditReport
	verifyErr      string
	rows           []rowEntry
	cursor         int // index into rows
	scroll         int
	selected       map[string]bool
	completed      map[string]bool
	itemErrors     map[string]string
	reclaimedBytes int64
	statusBanner   string
	deletingLabel  string
	pendingQueue   []types.AuditItem

	// Result exposed to main after exit
	SavedAgent string
	Aborted    bool
}

// NewModel constructs a Bubble Tea Model with safe production defaults for unset hooks.
func NewModel(opts Options) Model {
	if len(opts.Agents) == 0 {
		opts.Agents = config.DetectAgents()
	}
	if opts.SaveConfig == nil {
		opts.SaveConfig = config.Save
	}
	if opts.ScanFn == nil {
		opts.ScanFn = scanner.Scan
	}
	if opts.VerifyFn == nil {
		opts.VerifyFn = func(ctx context.Context, agentID, model string, scan *types.ScanReport, progress agent.ProgressFunc) (*types.AuditReport, error) {
			r, err := agent.NewRunner(agentID, model)
			if err != nil {
				return nil, err
			}
			return r.Verify(ctx, scan, progress)
		}
	}
	if opts.DiskInfoFn == nil {
		opts.DiskInfoFn = scanner.ReadDiskInfo
	}
	if opts.ExecuteFn == nil {
		exec := safety.NewExecutor(opts.HomeDir)
		opts.ExecuteFn = exec.Execute
	}
	if opts.RevealFn == nil {
		opts.RevealFn = func(path string) error {
			abs := safety.ExpandHome(opts.HomeDir, path)
			return exec.Command("open", "-R", abs).Start()
		}
	}

	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = lipgloss.NewStyle().Foreground(colorAccent)

	m := Model{
		opts:       opts,
		width:      100,
		height:     30,
		spinner:    sp,
		selected:   make(map[string]bool),
		completed:  make(map[string]bool),
		itemErrors: make(map[string]string),
	}

	// Preselect the currently configured agent or first installed agent in picker.
	foundInstalled := false
	for i, a := range opts.Agents {
		if opts.Config.Agent != "" && a.ID == opts.Config.Agent {
			m.pickerIdx = i
			break
		}
		if !foundInstalled && a.Installed {
			m.pickerIdx = i
			foundInstalled = true
		}
	}

	if opts.PickerOnly || !config.IsValidAgent(opts.Config.Agent) {
		m.state = statePicker
	} else {
		m.state = stateScanning
		m.startedAt = time.Now()
		m.stageText = "Starting local read-only disk scan..."
		m.progressCh = make(chan string, 32)
	}
	return m
}

// Init kicks off the spinner and scan pipeline when not in picker mode.
func (m Model) Init() tea.Cmd {
	if m.state == stateScanning {
		return tea.Batch(m.spinner.Tick, m.runScanCmd(), waitProgressCmd(m.progressCh))
	}
	return nil
}

func waitProgressCmd(ch <-chan string) tea.Cmd {
	if ch == nil {
		return nil
	}
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return nil
		}
		return progressMsg(msg)
	}
}

func (m Model) runScanCmd() tea.Cmd {
	ch := m.progressCh
	home := m.opts.HomeDir
	scanFn := m.opts.ScanFn
	return func() tea.Msg {
		scan, err := scanFn(context.Background(), home, func(stage string) {
			if ch == nil {
				return
			}
			select {
			case ch <- stage:
			default:
			}
		})
		if ch != nil {
			close(ch)
		}
		return scanDoneMsg{scan: scan, err: err}
	}
}

func (m Model) runVerifyCmd() tea.Cmd {
	ch := m.progressCh
	agentID := m.opts.Config.Agent
	modelName := m.opts.Config.Model
	scan := m.scan
	verifyFn := m.opts.VerifyFn
	return func() tea.Msg {
		rep, err := verifyFn(context.Background(), agentID, modelName, scan, func(stage string) {
			if ch == nil {
				return
			}
			select {
			case ch <- stage:
			default:
			}
		})
		if ch != nil {
			close(ch)
		}
		return verifyDoneMsg{report: rep, err: err}
	}
}

func (m Model) runNextDeleteCmd() tea.Cmd {
	if len(m.pendingQueue) == 0 {
		diskFn := m.opts.DiskInfoFn
		return func() tea.Msg {
			disk, _ := diskFn(context.Background())
			return deleteBatchDoneMsg{disk: disk}
		}
	}
	item := m.pendingQueue[0]
	execFn := m.opts.ExecuteFn
	return func() tea.Msg {
		err := execFn(context.Background(), item.Action)
		return deleteResultMsg{itemID: item.ID, bytes: item.SizeBytes, err: err}
	}
}

// Update handles Bubble Tea messages.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		m.ensureVisible()
		return m, nil

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		if m.state == stateScanning || m.state == stateDeleting {
			return m, cmd
		}
		return m, nil

	case progressMsg:
		m.stageText = string(msg)
		return m, waitProgressCmd(m.progressCh)

	case scanDoneMsg:
		if msg.err != nil {
			m.verifyErr = "Local scan failed: " + msg.err.Error()
			m.state = stateError
			return m, nil
		}
		m.scan = msg.scan
		anomalies := len(msg.scan.Anomalies)
		m.stageText = fmt.Sprintf("Verifying with %s (%d anomalies to inspect)...", config.AgentDisplayName(m.opts.Config.Agent), anomalies)
		m.progressCh = make(chan string, 32)
		return m, tea.Batch(m.spinner.Tick, m.runVerifyCmd(), waitProgressCmd(m.progressCh))

	case verifyDoneMsg:
		if msg.err != nil {
			m.verifyErr = msg.err.Error()
			m.state = stateError
			return m, nil
		}
		m.report = msg.report
		m.rebuildRows()
		m.state = stateReport
		return m, nil

	case deleteResultMsg:
		if len(m.pendingQueue) > 0 {
			m.pendingQueue = m.pendingQueue[1:]
		}
		if msg.err != nil {
			m.itemErrors[msg.itemID] = msg.err.Error()
			m.statusBanner = "Error: " + msg.err.Error()
		} else {
			m.completed[msg.itemID] = true
			delete(m.selected, msg.itemID)
			delete(m.itemErrors, msg.itemID)
			m.reclaimedBytes += msg.bytes
		}
		if len(m.pendingQueue) > 0 {
			m.deletingLabel = m.pendingQueue[0].Title
		} else {
			m.deletingLabel = "Refreshing disk space..."
		}
		return m, m.runNextDeleteCmd()

	case deleteBatchDoneMsg:
		if m.scan != nil && msg.disk.TotalBytes > 0 {
			m.scan.Disk = msg.disk
		}
		if m.statusBanner == "" {
			m.statusBanner = fmt.Sprintf("Done — reclaimed ~%s.", FormatBytes(m.reclaimedBytes))
		}
		m.state = stateReport
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if key == "ctrl+c" {
		m.Aborted = true
		return m, tea.Quit
	}

	switch m.state {
	case statePicker:
		switch key {
		case "q", "esc":
			m.Aborted = true
			return m, tea.Quit
		case "up", "k":
			if m.pickerIdx > 0 {
				m.pickerIdx--
			}
		case "down", "j":
			if m.pickerIdx < len(m.opts.Agents)-1 {
				m.pickerIdx++
			}
		case "enter", " ":
			if m.pickerIdx < 0 || m.pickerIdx >= len(m.opts.Agents) {
				return m, nil
			}
			chosen := m.opts.Agents[m.pickerIdx]
			if !chosen.Installed {
				m.pickerErr = fmt.Sprintf("%s (%s) is not installed on PATH. Install: %s", chosen.DisplayName, chosen.Binary, chosen.InstallHint)
				return m, nil
			}
			m.opts.Config.Agent = chosen.ID
			if err := m.opts.SaveConfig(m.opts.Config); err != nil {
				m.pickerErr = "Failed to save config: " + err.Error()
				return m, nil
			}
			m.SavedAgent = chosen.ID
			m.pickerErr = ""
			if m.opts.PickerOnly {
				return m, tea.Quit
			}
			m.state = stateScanning
			m.startedAt = time.Now()
			m.stageText = "Starting local read-only disk scan..."
			m.progressCh = make(chan string, 32)
			return m, tea.Batch(m.spinner.Tick, m.runScanCmd(), waitProgressCmd(m.progressCh))
		}

	case stateScanning:
		if key == "q" {
			m.Aborted = true
			return m, tea.Quit
		}

	case stateError:
		switch key {
		case "q":
			m.Aborted = true
			return m, tea.Quit
		case "f":
			if m.scan != nil {
				m.report = agent.BuildFallbackReport(m.scan)
				m.rebuildRows()
				m.statusBanner = "Showing local scan results (AI verification skipped)."
				m.state = stateReport
			}
		case "a":
			m.opts.PickerOnly = false
			m.state = statePicker
			m.verifyErr = ""
		}

	case stateReport:
		switch key {
		case "q":
			return m, tea.Quit
		case "up", "k":
			m.moveCursor(-1)
		case "down", "j":
			m.moveCursor(1)
		case " ":
			if it := m.currentItem(); it != nil && m.isActionable(*it) {
				if m.selected[it.ID] {
					delete(m.selected, it.ID)
				} else {
					m.selected[it.ID] = true
				}
			}
		case "1":
			if m.report != nil {
				for _, it := range m.report.Items {
					if it.Tier == 1 && m.isActionable(it) {
						m.selected[it.ID] = true
					}
				}
				m.statusBanner = "Selected all Tier 1 actionable items."
			}
		case "c":
			m.selected = make(map[string]bool)
			m.statusBanner = "Cleared selection."
		case "o":
			if it := m.currentItem(); it != nil {
				target := it.Path
				if target == "" {
					paths := it.Action.AllPaths()
					if len(paths) > 0 {
						target = paths[0]
					}
				}
				if target != "" {
					if err := m.opts.RevealFn(target); err != nil {
						m.statusBanner = "Could not open Finder: " + err.Error()
					} else {
						m.statusBanner = "Revealed in Finder: " + filepath.Base(target)
					}
				}
			}
		case "d":
			if len(m.selectedItems()) > 0 {
				m.state = stateConfirm
				m.statusBanner = ""
			} else {
				m.statusBanner = "Select at least one actionable item with Space (or 1 for Tier 1)."
			}
		}

	case stateConfirm:
		switch key {
		case "n", "esc", "q":
			m.state = stateReport
			m.statusBanner = "Cancelled — nothing was deleted."
		case "y":
			queue := m.selectedItems()
			if len(queue) == 0 {
				m.state = stateReport
				return m, nil
			}
			m.pendingQueue = queue
			m.deletingLabel = queue[0].Title
			m.statusBanner = ""
			m.state = stateDeleting
			return m, tea.Batch(m.spinner.Tick, m.runNextDeleteCmd())
		}
	}
	return m, nil
}

func (m *Model) rebuildRows() {
	m.rows = nil
	if m.report == nil {
		return
	}
	for tier := 1; tier <= 3; tier++ {
		var tierIndices []int
		for i, it := range m.report.Items {
			if it.Tier == tier {
				tierIndices = append(tierIndices, i)
			}
		}
		if len(tierIndices) == 0 {
			continue
		}
		m.rows = append(m.rows, rowEntry{isHeader: true, tier: tier})
		for _, idx := range tierIndices {
			m.rows = append(m.rows, rowEntry{isHeader: false, tier: tier, itemIdx: idx})
		}
	}
	m.cursor = 0
	for i, r := range m.rows {
		if !r.isHeader {
			m.cursor = i
			break
		}
	}
	m.scroll = 0
}

func (m *Model) moveCursor(delta int) {
	if len(m.rows) == 0 {
		return
	}
	next := m.cursor + delta
	for next >= 0 && next < len(m.rows) && m.rows[next].isHeader {
		next += delta
	}
	if next >= 0 && next < len(m.rows) && !m.rows[next].isHeader {
		m.cursor = next
		m.ensureVisible()
	}
}

func (m *Model) listViewportHeight() int {
	// Reserve header (~5 lines), detail box (~7 lines), footer (~2 lines).
	h := m.height - 15
	if h < 5 {
		h = 5
	}
	return h
}

func (m *Model) ensureVisible() {
	vh := m.listViewportHeight()
	if m.cursor < m.scroll {
		m.scroll = m.cursor
	}
	if m.cursor >= m.scroll+vh {
		m.scroll = m.cursor - vh + 1
	}
	if m.scroll < 0 {
		m.scroll = 0
	}
}

func (m Model) currentItem() *types.AuditItem {
	if m.report == nil || m.cursor < 0 || m.cursor >= len(m.rows) {
		return nil
	}
	r := m.rows[m.cursor]
	if r.isHeader || r.itemIdx < 0 || r.itemIdx >= len(m.report.Items) {
		return nil
	}
	return &m.report.Items[r.itemIdx]
}

func (m Model) isActionable(it types.AuditItem) bool {
	if m.completed[it.ID] {
		return false
	}
	return it.Action.Kind != "" && it.Action.Kind != types.ActionManualHint
}

func (m Model) selectedItems() []types.AuditItem {
	if m.report == nil {
		return nil
	}
	var out []types.AuditItem
	for _, it := range m.report.Items {
		if m.selected[it.ID] && m.isActionable(it) {
			out = append(out, it)
		}
	}
	return out
}

func (m Model) selectedBytes() int64 {
	var total int64
	for _, it := range m.selectedItems() {
		total += it.SizeBytes
	}
	return total
}

// View renders the active TUI screen.
func (m Model) View() string {
	switch m.state {
	case statePicker:
		return m.viewPicker()
	case stateScanning:
		return m.viewScanning()
	case stateError:
		return m.viewError()
	case stateReport:
		return m.viewReport()
	case stateConfirm:
		return m.viewConfirm()
	case stateDeleting:
		return m.viewDeleting()
	default:
		return ""
	}
}

func (m Model) renderPrivacyBox() string {
	privacy := strings.Join([]string{
		safeStyle.Render("PRIVACY & SAFETY"),
		"",
		"• " + lipgloss.NewStyle().Bold(true).Render("No data is ever sent to the tool creator") + " — shed has no backend, server, or telemetry.",
		"• Everything is handled locally on your Mac.",
		"• Only a compact summary of directory sizes/paths is passed to your selected agent CLI (claude, codex, or agy) under your own account.",
		"• Nothing is ever deleted automatically — you review and confirm every action.",
	}, "\n")
	return privacyBoxStyle.Width(min(m.width-4, 88)).Render(privacy)
}

func (m Model) viewPicker() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("shed"))
	b.WriteString(mutedStyle.Render(" — macOS Disk Audit"))
	b.WriteString("\n\n")
	b.WriteString(m.renderPrivacyBox())
	b.WriteString("\n\nSelect your AI agent for read-only verification (saved to ~/.config/shed/config.json):\n\n")
	for i, a := range m.opts.Agents {
		prefix := "  "
		radio := "○"
		if i == m.pickerIdx {
			prefix = "▸ "
			radio = "●"
		}
		status := mutedStyle.Render("not found")
		if a.Installed {
			status = safeStyle.Render("detected")
		}
		line := fmt.Sprintf("%s%s %-13s (%s) — %s", prefix, radio, a.DisplayName, a.Binary, status)
		if i == m.pickerIdx {
			b.WriteString(activeRow.Render(line))
		} else {
			b.WriteString(line)
		}
		b.WriteByte('\n')
	}
	if m.pickerErr != "" {
		b.WriteString("\n" + dangerStyle.Render(m.pickerErr) + "\n")
	}
	b.WriteString("\n" + footerStyle.Render("↑/↓ move · Enter select · q quit"))
	return b.String()
}

func (m Model) viewScanning() string {
	elapsed := time.Since(m.startedAt).Round(time.Second)
	var b strings.Builder
	b.WriteString(titleStyle.Render("shed"))
	b.WriteString(mutedStyle.Render(fmt.Sprintf(" · agent: %s", m.opts.Config.Agent)))
	b.WriteString("\n\n")
	b.WriteString(fmt.Sprintf("%s %s\n\n", m.spinner.View(), m.stageText))
	b.WriteString(mutedStyle.Render(fmt.Sprintf("Elapsed: %s · strictly read-only", elapsed)))
	b.WriteString("\n\n")
	b.WriteString(m.renderPrivacyBox())
	b.WriteString("\n\n")
	b.WriteString(footerStyle.Render("q quit"))
	return b.String()
}

func (m Model) viewError() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("shed") + " — " + dangerStyle.Render("Verification Failed") + "\n\n")
	b.WriteString(boxStyle.Width(min(m.width-4, 96)).Render(m.verifyErr) + "\n\n")
	if m.scan != nil {
		b.WriteString(footerStyle.Render("f view local scan results · a switch agent · q quit"))
	} else {
		b.WriteString(footerStyle.Render("a switch agent · q quit"))
	}
	return b.String()
}

func (m Model) viewReport() string {
	var b strings.Builder
	w := m.width
	if w < 60 {
		w = 60
	}

	// Header
	b.WriteString(titleStyle.Render("shed"))
	if m.scan != nil && m.scan.Disk.TotalBytes > 0 {
		d := m.scan.Disk
		b.WriteString(fmt.Sprintf("  %s  %s / %s (%d%%) · %s free",
			CapacityBar(d.CapacityPct, 20),
			FormatBytes(d.UsedBytes),
			FormatBytes(d.TotalBytes),
			d.CapacityPct,
			FormatBytes(d.AvailBytes),
		))
	}
	if m.reclaimedBytes > 0 {
		b.WriteString("  " + safeStyle.Render("Reclaimed: "+FormatBytes(m.reclaimedBytes)))
	}
	b.WriteByte('\n')

	if m.report != nil {
		if m.report.LowSpaceWarning != "" {
			b.WriteString(dangerStyle.Render("⚠ "+truncate(m.report.LowSpaceWarning, w-4)) + "\n")
		} else if m.report.Headline != "" {
			b.WriteString(mutedStyle.Render(truncate(m.report.Headline, w-2)) + "\n")
		}
		b.WriteString(mutedStyle.Render(fmt.Sprintf("Reclaimable: Tier 1 %s · Tier 2 %s · Tier 3 %s",
			FormatBytes(m.report.Tier1Bytes), FormatBytes(m.report.Tier2Bytes), FormatBytes(m.report.Tier3Bytes))))
		if selBytes := m.selectedBytes(); selBytes > 0 {
			b.WriteString(" · " + warnStyle.Render(fmt.Sprintf("Selected: %d (%s)", len(m.selectedItems()), FormatBytes(selBytes))))
		}
		b.WriteByte('\n')
	}
	b.WriteByte('\n')

	// Scrollable tiered list
	vh := m.listViewportHeight()
	end := m.scroll + vh
	if end > len(m.rows) {
		end = len(m.rows)
	}
	for i := m.scroll; i < end; i++ {
		r := m.rows[i]
		if r.isHeader {
			b.WriteString(tierLabel(r.tier) + "\n")
			continue
		}
		it := m.report.Items[r.itemIdx]
		box := "[ ]"
		if m.completed[it.ID] {
			box = "[✓]"
		} else if !m.isActionable(it) {
			box = "[·]"
		} else if m.selected[it.ID] {
			box = "[x]"
		}
		sizeCol := fmt.Sprintf("%9s", FormatBytes(it.SizeBytes))
		titleMax := w - 20
		line := fmt.Sprintf(" %s %s  %s", box, sizeCol, truncate(it.Title, titleMax))
		if i == m.cursor {
			b.WriteString(activeRow.Width(w - 1).Render(line))
		} else if m.completed[it.ID] {
			b.WriteString(mutedStyle.Render(line))
		} else {
			b.WriteString(line)
		}
		b.WriteByte('\n')
	}
	if len(m.rows) == 0 {
		b.WriteString(mutedStyle.Render("No reclaimable items found.") + "\n")
	}

	// Detail box for highlighted item
	var detail strings.Builder
	if it := m.currentItem(); it != nil {
		detail.WriteString(lipgloss.NewStyle().Bold(true).Render(it.Title))
		detail.WriteString(mutedStyle.Render("  ("+FormatBytes(it.SizeBytes)+")") + "\n")
		if it.Path != "" {
			detail.WriteString("Path:   " + truncate(it.Path, w-14) + "\n")
		}
		if it.Reason != "" {
			detail.WriteString("Why:    " + truncate(it.Reason, w-14) + "\n")
		}
		if it.Caution != "" {
			detail.WriteString(warnStyle.Render("Note:   "+truncate(it.Caution, w-14)) + "\n")
		}
		detail.WriteString("Action: " + mutedStyle.Render(truncate(safety.DisplayCommand(m.opts.HomeDir, it.Action), w-14)))
		if errMsg, hasErr := m.itemErrors[it.ID]; hasErr {
			detail.WriteString("\n" + dangerStyle.Render("Error:  "+truncate(errMsg, w-14)))
		}
	} else if m.report != nil && m.report.SnapshotsNote != "" {
		detail.WriteString(mutedStyle.Render(m.report.SnapshotsNote))
	}
	b.WriteByte('\n')
	b.WriteString(boxStyle.Width(w - 2).Render(detail.String()))
	b.WriteByte('\n')

	if m.statusBanner != "" {
		b.WriteString(warnStyle.Render(truncate(m.statusBanner, w-2)) + "\n")
	}
	b.WriteString(footerStyle.Render("↑/↓ move · Space select · 1 Tier 1 · c clear · o reveal in Finder · d delete · q quit"))
	return b.String()
}

func (m Model) viewConfirm() string {
	items := m.selectedItems()
	var inner strings.Builder
	inner.WriteString(warnStyle.Render(fmt.Sprintf("Confirm cleanup of %d item(s) (~%s)", len(items), FormatBytes(m.selectedBytes()))) + "\n\n")
	limit := len(items)
	if limit > 10 {
		limit = 10
	}
	for i := 0; i < limit; i++ {
		it := items[i]
		inner.WriteString(fmt.Sprintf("• %s (%s)\n", truncate(it.Title, 60), FormatBytes(it.SizeBytes)))
		inner.WriteString(mutedStyle.Render("  "+truncate(safety.DisplayCommand(m.opts.HomeDir, it.Action), 72)) + "\n")
	}
	if len(items) > limit {
		inner.WriteString(mutedStyle.Render(fmt.Sprintf("…and %d more item(s)", len(items)-limit)) + "\n")
	}
	inner.WriteString("\nFiles are moved to macOS Trash where possible. CLI actions run directly.\n\n")
	inner.WriteString(dangerStyle.Render("[y] Confirm delete") + "    " + safeStyle.Render("[n / Esc] Cancel"))
	return confirmStyle.Width(min(m.width-4, 84)).Render(inner.String())
}

func (m Model) viewDeleting() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("shed") + " — Cleaning selected items\n\n")
	b.WriteString(fmt.Sprintf("%s %s\n\n", m.spinner.View(), m.deletingLabel))
	b.WriteString(mutedStyle.Render(fmt.Sprintf("Remaining: %d · Reclaimed so far: %s", len(m.pendingQueue), FormatBytes(m.reclaimedBytes))))
	b.WriteByte('\n')
	return b.String()
}
