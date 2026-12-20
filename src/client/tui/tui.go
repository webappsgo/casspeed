package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/terminal"
	"github.com/casapps/casspeed/src/common/theme"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Action describes one command available from the interactive client menu.
// Prompt actions collect one argument before calling the configured handler.
type Action struct {
	Name        string
	Label       string
	Description string
	Key         string
	Prompt      string
	Secret      bool
}

// ActionHandler executes a selected CLI action. The argument is empty for
// actions without a prompt and is never rendered for secret prompts.
type ActionHandler func(context.Context, string, string, func(string)) (string, error)

type Draft struct {
	Action   string `json:"action"`
	Argument string `json:"argument"`
}

type DraftStore interface {
	Load() (Draft, error)
	Save(Draft) error
	Clear() error
}

var ErrTokenInvalid = errors.New("interactive session token rejected")

type viewMode uint8

const (
	menuView viewMode = iota
	inputView
	resultView
	searchView
	helpView
	authView
)

type actionResultMsg struct {
	output string
	err    error
}

type spinnerTickMsg time.Time

type LayoutConfig struct {
	ShowBorders    bool
	ShowHeader     bool
	ShowFooter     bool
	ShowSidebar    bool
	SidebarWidth   int
	MaxColumns     int
	TruncateAt     int
	UseAbbrev      bool
	VerticalScroll bool
	MultiPane      bool
	TileLayout     bool
}

func GetLayoutConfig(mode terminal.SizeMode) LayoutConfig {
	configs := map[terminal.SizeMode]LayoutConfig{
		terminal.SizeModeMicro:     {MaxColumns: 2, TruncateAt: 30, UseAbbrev: true, VerticalScroll: true},
		terminal.SizeModeMinimal:   {ShowHeader: true, ShowFooter: true, MaxColumns: 3, TruncateAt: 40, UseAbbrev: true, VerticalScroll: true},
		terminal.SizeModeCompact:   {ShowBorders: true, ShowHeader: true, ShowFooter: true, MaxColumns: 4, TruncateAt: 60, VerticalScroll: true},
		terminal.SizeModeStandard:  {ShowBorders: true, ShowHeader: true, ShowFooter: true, MaxColumns: 6, TruncateAt: 80, VerticalScroll: true},
		terminal.SizeModeWide:      {ShowBorders: true, ShowHeader: true, ShowFooter: true, ShowSidebar: true, SidebarWidth: 30, MaxColumns: 8, TruncateAt: 120, VerticalScroll: true},
		terminal.SizeModeUltrawide: {ShowBorders: true, ShowHeader: true, ShowFooter: true, ShowSidebar: true, SidebarWidth: 40, MaxColumns: 12, MultiPane: true},
		terminal.SizeModeMassive:   {ShowBorders: true, ShowHeader: true, ShowFooter: true, ShowSidebar: true, SidebarWidth: 50, MaxColumns: 20, MultiPane: true, TileLayout: true},
	}
	if config, ok := configs[mode]; ok {
		return config
	}
	return configs[terminal.SizeModeStandard]
}

// Model is the Bubble Tea model for the CasSpeed interactive client.
type Model struct {
	serverURL   string
	width       int
	height      int
	sizeMode    terminal.SizeMode
	color       bool
	theme       string
	mouse       bool
	unicode     bool
	actions     []Action
	handler     ActionHandler
	selected    int
	mode        viewMode
	prompt      string
	input       []rune
	secret      bool
	output      string
	status      string
	statusErr   bool
	busy        bool
	spinner     int
	search      string
	progress    chan string
	draft       string
	draftAction string
	draftStore  DraftStore
	relogin     bool
}

// New returns a model configured for the public CLI dashboard.
func New(serverURL string) Model {
	size := terminal.GetTerminalSize()
	return Model{serverURL: serverURL, width: size.Cols, height: size.Rows, sizeMode: size.Mode, theme: "dark", color: os.Getenv("NO_COLOR") == "", unicode: true, progress: make(chan string, 1)}
}

// NewInteractive returns a menu model backed by the supplied server actions.
func NewInteractive(serverURL string, actions []Action, handler ActionHandler) Model {
	return NewInteractiveWithDraftStore(serverURL, actions, handler, nil)
}

func NewInteractiveWithDraftStore(serverURL string, actions []Action, handler ActionHandler, store DraftStore) Model {
	model := New(serverURL)
	model.actions = append([]Action(nil), actions...)
	model.handler = handler
	model.draftStore = store
	if store != nil {
		if draft, err := store.Load(); err == nil && draft.Action != "" {
			model.restoreDraft(draft)
		}
	}
	return model
}

func (m Model) Init() tea.Cmd { return nil }

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch message := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = message.Width, message.Height
		m.sizeMode = terminal.SizeFor(message.Width, message.Height).Mode
	case spinnerTickMsg:
		if m.busy {
			m.spinner = (m.spinner + 1) % 4
			select {
			case status := <-m.progress:
				m.status = status
			default:
			}
			return m, spinnerTick()
		}
	case actionResultMsg:
		m.busy = false
		if errors.Is(message.err, ErrTokenInvalid) {
			m.persistDraft()
			m.mode = authView
			m.status = "Your session is no longer valid. Please log in again."
			m.statusErr = true
			return m, nil
		}
		if message.err == nil {
			if m.relogin {
				m.relogin = false
				if m.draftStore != nil {
					if draft, err := m.draftStore.Load(); err == nil && draft.Action != "" {
						m.restoreDraft(draft)
						return m, nil
					}
				}
			}
			if m.draftStore != nil {
				_ = m.draftStore.Clear()
			}
		}
		m.mode = resultView
		m.output = strings.TrimSpace(message.output)
		m.statusErr = message.err != nil
		if message.err != nil {
			m.status = message.err.Error()
		} else {
			m.status = "Action completed. Press Enter to return to the menu."
		}
	case tea.KeyMsg:
		return m.updateKey(message)
	}
	return m, nil
}

func (m Model) updateKey(message tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := message.String()
	if m.busy {
		if key == "q" || key == "ctrl+c" || key == "esc" {
			return m, tea.Quit
		}
		return m, nil
	}
	if m.mode == authView {
		switch key {
		case "r":
			m.search = ""
			for index, action := range m.actions {
				if action.Name == "login" {
					m.selected = index
					m.prompt = action.Prompt
					m.secret = action.Secret
					m.input = nil
					m.mode = inputView
					m.relogin = true
					m.status = "Enter your API token to re-authenticate."
					return m, nil
				}
			}
			m.status = "Login action is unavailable. Press q to quit."
			return m, nil
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		default:
			return m, nil
		}
	}
	if key == "ctrl+c" || m.mode == menuView && (key == "q" || key == "esc") {
		return m, tea.Quit
	}
	if m.mode == helpView {
		if key == "?" || key == "esc" || key == "q" {
			m.mode = menuView
		}
		return m, nil
	}
	switch m.mode {
	case searchView:
		switch message.Type {
		case tea.KeyEsc:
			m.mode = menuView
			m.search = ""
			m.selected = 0
		case tea.KeyEnter:
			m.mode = menuView
		case tea.KeyBackspace, tea.KeyDelete:
			if len(m.search) > 0 {
				m.search = string([]rune(m.search)[:len([]rune(m.search))-1])
			}
			m.selected = 0
		case tea.KeyRunes:
			m.search += string(message.Runes)
			m.selected = 0
		}
	case inputView:
		switch message.Type {
		case tea.KeyEsc:
			m.mode = menuView
			m.input = nil
			if m.draftStore != nil {
				_ = m.draftStore.Clear()
			}
			m.status = "Action cancelled."
			m.statusErr = false
		case tea.KeyEnter:
			return m.runSelected()
		case tea.KeyBackspace, tea.KeyDelete:
			if len(m.input) > 0 {
				m.input = m.input[:len(m.input)-1]
			}
		case tea.KeyRunes:
			m.input = append(m.input, message.Runes...)
		}
	case resultView:
		if key == "enter" || key == "backspace" || key == "esc" {
			m.mode = menuView
			m.output = ""
			m.status = ""
			m.statusErr = false
		}
	case menuView:
		if key == "?" {
			m.mode = helpView
			return m, nil
		}
		if key == "/" {
			m.mode = searchView
			m.search = ""
			m.selected = 0
			return m, nil
		}
		switch key {
		case "up", "k", "shift+tab":
			if m.selected > 0 {
				m.selected--
			}
		case "down", "j", "tab":
			if m.selected+1 < len(m.filteredActionIndexes()) {
				m.selected++
			}
		case "enter", " ":
			return m.activateSelected()
		default:
			for index, action := range m.filteredActions() {
				if strings.EqualFold(action.Key, key) {
					m.selected = index
					return m.activateSelected()
				}
			}
		}
	}
	return m, nil
}

func (m Model) activateSelected() (tea.Model, tea.Cmd) {
	if len(m.filteredActionIndexes()) == 0 {
		m.status = "No interactive actions are available. Run a CLI command such as `casspeed-cli test`."
		m.statusErr = false
		return m, nil
	}
	if m.selected < 0 || m.selected >= len(m.filteredActionIndexes()) {
		m.selected = 0
	}
	action := m.selectedAction()
	if action.Prompt != "" {
		m.prompt = action.Prompt
		m.secret = action.Secret
		m.input = nil
		m.mode = inputView
		m.status = "Enter submits; Escape returns to the menu."
		m.statusErr = false
		return m, nil
	}
	return m.runSelected()
}

func (m Model) runSelected() (tea.Model, tea.Cmd) {
	if len(m.filteredActionIndexes()) == 0 || m.handler == nil {
		m.mode = menuView
		m.status = "This action is unavailable because no command handler is configured."
		m.statusErr = true
		return m, nil
	}
	if m.selected < 0 || m.selected >= len(m.filteredActionIndexes()) {
		m.selected = 0
	}
	action := m.selectedAction()
	argument := string(m.input)
	if action.Name != "login" {
		m.draft = argument
		m.draftAction = action.Name
	}
	m.input = nil
	m.mode = menuView
	m.busy = true
	m.status = "Working…"
	m.statusErr = false
	command := func() tea.Msg {
		output, err := m.handler(context.Background(), action.Name, argument, func(status string) {
			select {
			case m.progress <- status:
			default:
			}
		})
		return actionResultMsg{output: output, err: err}
	}
	return m, tea.Batch(command, spinnerTick())
}

func (m *Model) persistDraft() {
	if m.draftStore == nil || m.draftAction == "" || m.draft == "" {
		return
	}
	_ = m.draftStore.Save(Draft{Action: m.draftAction, Argument: m.draft})
}

func (m *Model) restoreDraft(draft Draft) {
	for index, action := range m.actions {
		if action.Name != draft.Action || action.Prompt == "" {
			continue
		}
		m.selected = index
		m.prompt = action.Prompt
		m.secret = action.Secret
		m.input = []rune(draft.Argument)
		m.draft = draft.Argument
		m.draftAction = draft.Action
		m.mode = inputView
		m.status = "Recovered an unsaved request. Review it before submitting."
		m.statusErr = false
		return
	}
}

func spinnerTick() tea.Cmd {
	return tea.Tick(120*time.Millisecond, func(now time.Time) tea.Msg { return spinnerTickMsg(now) })
}

func (m Model) View() string {
	width := m.width
	if width <= 0 {
		width = 80
	}
	if width < 1 {
		width = 1
	}
	innerWidth := width
	if innerWidth > 1 {
		innerWidth--
	}
	title, primary, muted, errorStyle := m.styles()
	bullet := "*"
	arrow := ">"
	if m.unicode && m.sizeMode != terminal.SizeModeMicro {
		bullet, arrow = "•", "›"
	}
	var content strings.Builder
	layout := GetLayoutConfig(m.sizeMode)
	if layout.ShowHeader {
		content.WriteString(title.Render(bullet + " CasSpeed · Speed Testing"))
		content.WriteString("\n")
		content.WriteString(muted.Render("Server: " + m.serverURL))
		content.WriteString("\n\n")
	}

	switch m.mode {
	case authView:
		content.WriteString(primary.Render("Your session is no longer valid. Please log in again."))
		content.WriteString("\n\n")
		content.WriteString("r  Re-login\nq  Quit")
	case helpView:
		content.WriteString(primary.Render("Keyboard help"))
		content.WriteString("\n")
		content.WriteString("↑/↓ or j/k  Move through actions\n")
		content.WriteString("Enter or Space  Select the highlighted action\n")
		content.WriteString("/  Search actions\n")
		content.WriteString("?  Close this help\n")
		content.WriteString("q, Escape, or Ctrl+C  Quit\n")
	case searchView:
		content.WriteString(primary.Render("Search actions"))
		content.WriteString("\n")
		content.WriteString("/" + m.search + "▏\n")
		fmt.Fprintf(&content, "%d matching actions\n", len(m.filteredActionIndexes()))
		content.WriteString(muted.Render("Type to filter · Enter choose · Escape clear"))
	case inputView:
		content.WriteString(primary.Render(m.prompt))
		content.WriteString("\n")
		value := string(m.input)
		if m.secret {
			value = strings.Repeat("•", len(m.input))
		}
		content.WriteString("[" + value + "▏]\n\n")
		content.WriteString(muted.Render("Enter submit · Escape cancel"))
	case resultView:
		if m.statusErr {
			content.WriteString(errorStyle.Render("Action failed"))
			content.WriteString("\n")
		}
		if m.output == "" {
			content.WriteString(m.status)
		} else {
			content.WriteString(lipgloss.NewStyle().Width(innerWidth).Render(m.output))
		}
		content.WriteString("\n\n")
		content.WriteString(muted.Render(m.status + " · Enter returns to menu"))
	default:
		if m.sizeMode != terminal.SizeModeMicro {
			content.WriteString(primary.Render("Choose an action"))
			content.WriteString("\n")
		}
		indexes := m.filteredActionIndexes()
		visibleStart, visibleEnd := m.visibleActionRange()
		columns := actionColumnCount(layout)
		content.WriteString(m.renderActions(indexes, visibleStart, visibleEnd, columns, innerWidth, arrow, primary))
		if len(indexes) == 0 {
			content.WriteString("No matching actions. Press / to search.\n")
		}
		if m.sizeMode != terminal.SizeModeMicro {
			content.WriteString("\n")
		}
		if m.busy {
			glyphs := []string{"|", "/", "-", "\\"}
			if m.unicode && m.sizeMode != terminal.SizeModeMicro {
				glyphs = []string{"⠋", "⠙", "⠹", "⠸"}
			}
			content.WriteString(primary.Render(glyphs[m.spinner] + " Working…"))
			content.WriteString("\n")
		} else if m.status != "" {
			if m.statusErr {
				content.WriteString(errorStyle.Render(truncateCells(m.status, innerWidth)))
			} else {
				content.WriteString(muted.Render(truncateCells(m.status, innerWidth)))
			}
			content.WriteString("\n")
		}
	}

	helpLine := "↑/↓ move · Enter select · / search · ? help · q quit"
	if m.sizeMode == terminal.SizeModeMicro || m.sizeMode == terminal.SizeModeMinimal {
		helpLine = "↑↓ move · / search · ? help · q quit"
	}
	if m.mode != helpView && layout.ShowFooter {
		content.WriteString("\n")
		content.WriteString(muted.Render(helpLine))
	}
	return lipgloss.NewStyle().Width(innerWidth).Render(strings.TrimRight(content.String(), "\n")) + "\n"
}

func (m Model) filteredActionIndexes() []int {
	indexes := make([]int, 0, len(m.actions))
	query := strings.ToLower(strings.TrimSpace(m.search))
	for index, action := range m.actions {
		if query == "" || strings.Contains(strings.ToLower(action.Label+" "+action.Description+" "+action.Name), query) {
			indexes = append(indexes, index)
		}
	}
	return indexes
}

func (m Model) filteredActions() []Action {
	indexes := m.filteredActionIndexes()
	actions := make([]Action, 0, len(indexes))
	for _, index := range indexes {
		actions = append(actions, m.actions[index])
	}
	return actions
}

func (m Model) selectedAction() Action {
	indexes := m.filteredActionIndexes()
	if len(indexes) == 0 {
		return Action{}
	}
	if m.selected < 0 || m.selected >= len(indexes) {
		return m.actions[indexes[0]]
	}
	return m.actions[indexes[m.selected]]
}

func (m Model) visibleActionRange() (int, int) {
	count := len(m.filteredActionIndexes())
	if count == 0 {
		return 0, 0
	}
	columns := actionColumnCount(GetLayoutConfig(m.sizeMode))
	available := count
	if m.height > 0 {
		reserved := 6
		if m.sizeMode == terminal.SizeModeMicro {
			reserved = 2
		}
		available = m.height - reserved
	}
	if available < 1 {
		available = 1
	}
	if available > count {
		available = count
	}
	if columns > 1 {
		row := m.selected / columns
		startRow := row - available + 1
		if startRow < 0 {
			startRow = 0
		}
		start := startRow * columns
		end := (startRow + available) * columns
		if end > count {
			end = count
		}
		return start, end
	}
	start := m.selected - available + 1
	if start < 0 {
		start = 0
	}
	end := start + available
	if end > count {
		end = count
	}
	return start, end
}

func actionColumnCount(layout LayoutConfig) int {
	if layout.TileLayout {
		return 4
	}
	if layout.MultiPane {
		return 3
	}
	if layout.ShowSidebar {
		return 2
	}
	return 1
}

func (m Model) renderActions(indexes []int, start, end, columns, width int, arrow string, selectedStyle lipgloss.Style) string {
	if columns < 1 {
		columns = 1
	}
	if columns > 1 && width/columns < 12 {
		columns = 1
	}
	if columns == 1 {
		var lines strings.Builder
		for position := start; position < end; position++ {
			line := m.actionLabel(indexes[position], position, arrow)
			if position == m.selected {
				lines.WriteString(selectedStyle.Bold(true).Render(line))
			} else {
				lines.WriteString(line)
			}
			lines.WriteByte('\n')
		}
		return lines.String()
	}
	columnWidth := (width - (columns-1)*2) / columns
	firstRow, lastRow := start/columns, (end+columns-1)/columns
	var output strings.Builder
	for row := firstRow; row < lastRow; row++ {
		cells := make([]string, 0, columns)
		for column := 0; column < columns; column++ {
			position := row*columns + column
			if position >= end || position >= len(indexes) {
				break
			}
			line := truncateCells(m.actionLabel(indexes[position], position, arrow), columnWidth)
			if position == m.selected {
				line = selectedStyle.Bold(true).Render(line)
			}
			cells = append(cells, lipgloss.NewStyle().Width(columnWidth).Render(line))
		}
		output.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, cells...))
		output.WriteByte('\n')
	}
	return output.String()
}

func (m Model) actionLabel(actionIndex, position int, arrow string) string {
	action := m.actions[actionIndex]
	key := strings.TrimSpace(action.Key)
	if key == "" {
		key = strconv.Itoa(actionIndex + 1)
	}
	label := strings.TrimSpace(fmt.Sprintf("%s  %s", key, action.Label))
	if m.sizeMode >= terminal.SizeModeStandard && action.Description != "" {
		label += " — " + action.Description
	}
	if position == m.selected {
		return arrow + " " + strings.TrimLeft(label, " ")
	}
	return label
}

func truncateCells(value string, width int) string {
	if width <= 0 || lipgloss.Width(value) <= width {
		return value
	}
	if width == 1 {
		return "…"
	}
	var clipped strings.Builder
	used := 0
	for _, character := range value {
		cellWidth := lipgloss.Width(string(character))
		if used+cellWidth > width-1 {
			break
		}
		clipped.WriteRune(character)
		used += cellWidth
	}
	return clipped.String() + "…"
}

func (m Model) styles() (lipgloss.Style, lipgloss.Style, lipgloss.Style, lipgloss.Style) {
	title := lipgloss.NewStyle().Bold(true)
	primary := lipgloss.NewStyle().Bold(true)
	muted := lipgloss.NewStyle()
	errorStyle := lipgloss.NewStyle().Bold(true)
	if !m.color {
		return title, primary, muted, errorStyle
	}
	palette := theme.GetTerminalPalette(resolveTheme(m.theme, os.Getenv("COLORFGBG")))
	title = title.Foreground(lipgloss.Color(palette.Primary))
	primary = primary.Foreground(lipgloss.Color(palette.Primary))
	muted = muted.Foreground(lipgloss.Color(palette.Muted))
	errorStyle = errorStyle.Foreground(lipgloss.Color(palette.Error))
	return title, primary, muted, errorStyle
}

func Run(serverURL string) error { return RunWithColor(serverURL, true) }

func RunWithColor(serverURL string, color bool) error {
	return RunWithPreferences(serverURL, color, "dark", true, true)
}

func RunWithPreferences(serverURL string, color bool, theme string, mouse, unicode bool) error {
	model := New(serverURL)
	model.color, model.theme, model.mouse, model.unicode = color && os.Getenv("NO_COLOR") == "", theme, mouse, unicode
	options := []tea.ProgramOption{tea.WithAltScreen()}
	if mouse {
		options = append(options, tea.WithMouseCellMotion())
	}
	_, err := tea.NewProgram(model, options...).Run()
	return err
}

// RunWithActions runs the interactive command menu and dispatches selected
// actions through handler. Each action runs asynchronously and reports its
// output or error in the result view.
func RunWithActions(serverURL string, color bool, theme string, mouse, unicode bool, actions []Action, handler ActionHandler) error {
	return RunWithModel(NewInteractive(serverURL, actions, handler), color, theme, mouse, unicode)
}

func RunWithModel(model Model, color bool, theme string, mouse, unicode bool) error {
	model.color, model.theme, model.mouse, model.unicode = color && os.Getenv("NO_COLOR") == "", theme, mouse, unicode
	options := []tea.ProgramOption{tea.WithAltScreen()}
	if mouse {
		options = append(options, tea.WithMouseCellMotion())
	}
	_, err := tea.NewProgram(model, options...).Run()
	return err
}

func resolveTheme(preference, colorfgbg string) string {
	switch strings.ToLower(strings.TrimSpace(preference)) {
	case "light":
		return "light"
	case "system", "auto":
		parts := strings.Split(colorfgbg, ";")
		if len(parts) == 2 {
			background, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err == nil && background >= 7 {
				return "light"
			}
		}
	}
	return "dark"
}
