package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"himeko/client/internal/app"
	hcrypto "himeko/client/internal/crypto"
	"himeko/client/internal/store"
)

// Options configures initial TUI defaults.
type Options struct {
	DefaultServer   string
	DefaultUsername string
}

type screenMode int

const (
	screenOnboarding screenMode = iota
	screenMain
)

type focusPane int

const (
	focusSidebar focusPane = iota
	focusComposer
)

type modalKind int

const (
	modalNone modalKind = iota
	modalAdd
	modalVerify
	modalHelp
	modalKeyMismatch
)

type appEventMsg struct {
	ev app.Event
	ok bool
}

type actionResultMsg struct {
	notice string
	err    error
}

type onboardingDoneMsg struct {
	err error
}

type verifyResultMsg struct {
	peer       string
	pinned     string
	unverified string
	mismatch   bool
	err        error
}

// Model is the Bubble Tea model for the Himeko terminal client.
type Model struct {
	client *app.Client
	opts   Options

	width  int
	height int

	screen screenMode
	focus  focusPane
	modal  modalKind

	// Onboarding state
	onboardServer   textinput.Model
	onboardUser     textinput.Model
	onboardField    int // 0 = server, 1 = username
	onboardBusy     bool
	onboardError    string

	// Main UI state
	snapshot        app.ClientSnapshot
	selectedContact string
	selectedIdx     int
	history         []store.Message
	viewport        viewport.Model
	composer        textinput.Model
	typingActive    bool

	// Modal state
	addInput          textinput.Model
	verifyPeer        string
	verifyPinned      string
	verifyUnverified  string
	verifyMismatch    bool
	mismatchPeer      string
	mismatchPinnedSN  string
	mismatchNewSN     string

	notice string
	errMsg string
}

// NewModel constructs a Bubble Tea Model wired to client.
func NewModel(client *app.Client, opts Options) Model {
	defaultSrv := opts.DefaultServer
	if defaultSrv == "" {
		defaultSrv = "http://127.0.0.1:8000"
	}

	srvIn := textinput.New()
	srvIn.Placeholder = "https://dir.example.com or http://127.0.0.1:8000"
	srvIn.SetValue(defaultSrv)
	srvIn.CharLimit = 256
	srvIn.Width = 48

	userIn := textinput.New()
	userIn.Placeholder = "alice (3-32 chars: a-z, 0-9, . _ -)"
	userIn.SetValue(opts.DefaultUsername)
	userIn.CharLimit = 32
	userIn.Width = 48

	comp := textinput.New()
	comp.Placeholder = "Type a message or /help ..."
	comp.CharLimit = 4096
	comp.Width = 60

	addIn := textinput.New()
	addIn.Placeholder = "username"
	addIn.CharLimit = 32
	addIn.Width = 32

	vp := viewport.New(60, 16)

	m := Model{
		client:        client,
		opts:          opts,
		width:         100,
		height:        30,
		onboardServer: srvIn,
		onboardUser:   userIn,
		composer:      comp,
		addInput:      addIn,
		viewport:      vp,
	}

	if client.NeedsOnboarding() {
		m.screen = screenOnboarding
		if opts.DefaultServer != "" && opts.DefaultUsername == "" {
			m.onboardField = 1
			m.onboardUser.Focus()
		} else {
			m.onboardField = 0
			m.onboardServer.Focus()
		}
	} else {
		m.screen = screenMain
		m.focus = focusComposer
		m.composer.Focus()
		m.refreshSnapshot()
		m.resizeLayout()
	}
	return m
}

func (m Model) Init() tea.Cmd {
	return tea.Batch(textinput.Blink, waitAppEvent(m.client.Events()))
}

func waitAppEvent(ch <-chan app.Event) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-ch
		return appEventMsg{ev: ev, ok: ok}
	}
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.resizeLayout()
		return m, nil

	case appEventMsg:
		if !msg.ok {
			return m, nil
		}
		cmds = append(cmds, waitAppEvent(m.client.Events()))
		m.handleAppEvent(msg.ev)
		return m, tea.Batch(cmds...)

	case onboardingDoneMsg:
		m.onboardBusy = false
		if msg.err != nil {
			m.onboardError = msg.err.Error()
			return m, nil
		}
		m.onboardError = ""
		m.screen = screenMain
		m.focus = focusComposer
		m.composer.Focus()
		m.refreshSnapshot()
		m.resizeLayout()
		return m, nil

	case actionResultMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			m.notice = ""
		} else {
			m.errMsg = ""
			if msg.notice != "" {
				m.notice = msg.notice
			}
		}
		m.refreshSnapshot()
		return m, nil

	case verifyResultMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.verifyPeer = msg.peer
		m.verifyPinned = msg.pinned
		m.verifyUnverified = msg.unverified
		m.verifyMismatch = msg.mismatch
		m.modal = modalVerify
		m.errMsg = ""
		return m, nil
	}

	if key, ok := msg.(tea.KeyMsg); ok && key.Type == tea.KeyCtrlC {
		return m, tea.Quit
	}

	if m.screen == screenOnboarding {
		return m.updateOnboarding(msg)
	}
	return m.updateMain(msg)
}

func (m Model) updateOnboarding(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.onboardBusy {
		return m, nil
	}
	if key, ok := msg.(tea.KeyMsg); ok {
		switch key.Type {
		case tea.KeyTab, tea.KeyShiftTab, tea.KeyUp, tea.KeyDown:
			if m.onboardField == 0 {
				m.onboardField = 1
				m.onboardServer.Blur()
				m.onboardUser.Focus()
			} else {
				m.onboardField = 0
				m.onboardUser.Blur()
				m.onboardServer.Focus()
			}
			return m, nil
		case tea.KeyEnter:
			if m.onboardField == 0 && strings.TrimSpace(m.onboardUser.Value()) == "" {
				m.onboardField = 1
				m.onboardServer.Blur()
				m.onboardUser.Focus()
				return m, nil
			}
			srv := strings.TrimSpace(m.onboardServer.Value())
			user := strings.TrimSpace(m.onboardUser.Value())
			if srv == "" || user == "" {
				m.onboardError = "directory URL and username are required"
				return m, nil
			}
			m.onboardBusy = true
			m.onboardError = ""
			return m, func() tea.Msg {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				err := m.client.RegisterAndStart(ctx, srv, user)
				return onboardingDoneMsg{err: err}
			}
		}
	}

	var cmd tea.Cmd
	if m.onboardField == 0 {
		m.onboardServer, cmd = m.onboardServer.Update(msg)
	} else {
		m.onboardUser, cmd = m.onboardUser.Update(msg)
	}
	return m, cmd
}

func (m Model) updateMain(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.modal != modalNone {
		return m.updateModal(msg)
	}

	if key, ok := msg.(tea.KeyMsg); ok {
		switch key.Type {
		case tea.KeyTab:
			if m.focus == focusSidebar {
				m.focus = focusComposer
				m.composer.Focus()
				m.markSelectedRead()
			} else {
				m.focus = focusSidebar
				m.composer.Blur()
				m.stopTyping()
			}
			return m, nil
		case tea.KeyEsc:
			if m.focus == focusComposer {
				m.focus = focusSidebar
				m.composer.Blur()
				m.stopTyping()
			}
			return m, nil
		case tea.KeyPgUp:
			m.viewport.PageUp()
			return m, nil
		case tea.KeyPgDown:
			m.viewport.PageDown()
			return m, nil
		}

		if m.focus == focusSidebar {
			switch key.String() {
			case "up", "k":
				m.moveSelection(-1)
				return m, nil
			case "down", "j":
				m.moveSelection(1)
				return m, nil
			case "enter":
				m.focus = focusComposer
				m.composer.Focus()
				m.markSelectedRead()
				return m, nil
			case "a":
				m.modal = modalAdd
				m.addInput.SetValue("")
				m.addInput.Focus()
				return m, nil
			case "v":
				if m.selectedContact == "" {
					m.errMsg = "select a contact first to verify safety number"
					return m, nil
				}
				return m, m.openVerifyCmd(m.selectedContact)
			case "?":
				m.modal = modalHelp
				return m, nil
			}
		}

		if m.focus == focusComposer {
			if key.Type == tea.KeyEnter {
				raw := strings.TrimSpace(m.composer.Value())
				if raw == "" {
					return m, nil
				}
				m.composer.SetValue("")
				m.stopTyping()
				if strings.HasPrefix(raw, "/") {
					return m.handleCommand(raw)
				}
				if m.selectedContact == "" {
					m.errMsg = "select a contact first (Tab -> Up/Down) or use /add <user>"
					return m, nil
				}
				peer := m.selectedContact
				return m, func() tea.Msg {
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					_, err := m.client.SendMessage(ctx, peer, raw)
					return actionResultMsg{err: err}
				}
			}
		}
	}

	var cmds []tea.Cmd
	if m.focus == focusComposer {
		prev := m.composer.Value()
		var cmd tea.Cmd
		m.composer, cmd = m.composer.Update(msg)
		cmds = append(cmds, cmd)
		cur := m.composer.Value()
		if cur != prev && m.selectedContact != "" && !strings.HasPrefix(cur, "/") {
			if cur != "" && !m.typingActive {
				m.typingActive = true
				_ = m.client.SendTyping(m.selectedContact, true)
			} else if cur == "" && m.typingActive {
				m.stopTyping()
			}
		}
	}
	var vpCmd tea.Cmd
	m.viewport, vpCmd = m.viewport.Update(msg)
	cmds = append(cmds, vpCmd)
	return m, tea.Batch(cmds...)
}

func (m Model) updateModal(msg tea.Msg) (tea.Model, tea.Cmd) {
	if key, ok := msg.(tea.KeyMsg); ok {
		switch key.Type {
		case tea.KeyEsc:
			m.modal = modalNone
			m.addInput.Blur()
			if m.focus == focusComposer {
				m.composer.Focus()
			}
			return m, nil
		case tea.KeyEnter:
			if m.modal == modalAdd {
				target := strings.TrimSpace(m.addInput.Value())
				m.modal = modalNone
				m.addInput.Blur()
				if m.focus == focusComposer {
					m.composer.Focus()
				}
				if target == "" {
					return m, nil
				}
				return m, m.addContactCmd(target)
			}
			m.modal = modalNone
			return m, nil
		}
	}

	if m.modal == modalAdd {
		var cmd tea.Cmd
		m.addInput, cmd = m.addInput.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m Model) handleCommand(raw string) (tea.Model, tea.Cmd) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return m, nil
	}
	cmdName := strings.ToLower(fields[0])
	arg := ""
	if len(fields) > 1 {
		arg = fields[1]
	}

	switch cmdName {
	case "/quit", "/exit":
		return m, tea.Quit
	case "/help":
		m.modal = modalHelp
		return m, nil
	case "/add":
		if arg == "" {
			m.errMsg = "usage: /add <user>"
			return m, nil
		}
		return m, m.addContactCmd(arg)
	case "/accept":
		if arg == "" {
			if len(m.snapshot.PendingRequests) == 1 {
				arg = m.snapshot.PendingRequests[0].Peer
			} else {
				m.errMsg = "usage: /accept <user>"
				return m, nil
			}
		}
		peer := arg
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := m.client.AcceptContactRequest(ctx, peer)
			return actionResultMsg{notice: "accepted contact " + peer, err: err}
		}
	case "/reject":
		if arg == "" {
			m.errMsg = "usage: /reject <user>"
			return m, nil
		}
		peer := arg
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := m.client.RejectContactRequest(ctx, peer)
			return actionResultMsg{notice: "rejected contact request from " + peer, err: err}
		}
	case "/verify":
		target := arg
		if target == "" {
			target = m.selectedContact
		}
		if target == "" {
			m.errMsg = "usage: /verify <user> (or select a contact)"
			return m, nil
		}
		return m, m.openVerifyCmd(target)
	case "/rotate":
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			err := m.client.RotateKey(ctx)
			return actionResultMsg{notice: "identity key rotated", err: err}
		}
	case "/approve-key":
		target := arg
		if target == "" {
			target = m.selectedContact
		}
		if target == "" {
			m.errMsg = "usage: /approve-key <user>"
			return m, nil
		}
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := m.client.ApproveKeyChange(ctx, target)
			return actionResultMsg{notice: "approved new key for " + target, err: err}
		}
	case "/remove":
		target := arg
		if target == "" {
			target = m.selectedContact
		}
		if target == "" {
			m.errMsg = "usage: /remove <user>"
			return m, nil
		}
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := m.client.RemoveContact(ctx, target)
			return actionResultMsg{notice: "removed contact " + target, err: err}
		}
	case "/connect":
		target := arg
		if target == "" {
			target = m.selectedContact
		}
		if target == "" {
			m.errMsg = "usage: /connect <user>"
			return m, nil
		}
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			err := m.client.ConnectPeer(ctx, target)
			return actionResultMsg{notice: "connecting to " + target + "...", err: err}
		}
	default:
		m.errMsg = "unknown command: " + cmdName + " (type /help)"
		return m, nil
	}
}

func (m Model) addContactCmd(username string) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := m.client.SendContactRequest(ctx, username)
		return actionResultMsg{notice: "contact request sent to " + username, err: err}
	}
}

func (m Model) openVerifyCmd(username string) tea.Cmd {
	return func() tea.Msg {
		sn, err := m.client.SafetyNumber(username)
		if err != nil {
			return verifyResultMsg{err: err}
		}
		unv, unvErr := m.client.UnverifiedSafetyNumber(username)
		return verifyResultMsg{
			peer:       username,
			pinned:     sn,
			unverified: unv,
			mismatch:   unvErr == nil && unv != "",
		}
	}
}

func (m *Model) handleAppEvent(ev app.Event) {
	switch v := ev.(type) {
	case app.KeyMismatchEvent:
		m.mismatchPeer = v.Username
		if snap := m.client.Snapshot(); len(snap.PublicKey) == 32 {
			m.mismatchPinnedSN = hcrypto.SafetyNumber(snap.PublicKey, v.PinnedKey)
			m.mismatchNewSN = hcrypto.SafetyNumber(snap.PublicKey, v.UnverifiedKey)
		}
		m.modal = modalKeyMismatch
		m.errMsg = fmt.Sprintf("KEY MISMATCH for %s! Automatic P2P blocked.", v.Username)
	case app.MessageReceivedEvent:
		if v.Username == m.selectedContact {
			m.markSelectedRead()
		}
	case app.ContactRequestReceivedEvent:
		m.notice = fmt.Sprintf("Contact request from %s (/accept %s or /reject %s)", v.Request.Peer, v.Request.Peer, v.Request.Peer)
	case app.PeerKeyRotatedEvent:
		m.notice = fmt.Sprintf("%s rotated their identity key (verified)", v.Username)
	case app.IdentityRotatedEvent:
		m.notice = "Identity key rotated"
	case app.ErrorEvent:
		m.errMsg = v.Message
	}
	m.refreshSnapshot()
}

func (m *Model) refreshSnapshot() {
	m.snapshot = m.client.Snapshot()
	if len(m.snapshot.Contacts) == 0 {
		m.selectedContact = ""
		m.selectedIdx = 0
		m.history = nil
		m.renderHistory()
		return
	}

	foundIdx := -1
	for i, c := range m.snapshot.Contacts {
		if c.Contact.Username == m.selectedContact {
			foundIdx = i
			break
		}
	}
	if foundIdx == -1 {
		if m.selectedIdx >= len(m.snapshot.Contacts) {
			m.selectedIdx = len(m.snapshot.Contacts) - 1
		}
		if m.selectedIdx < 0 {
			m.selectedIdx = 0
		}
		m.selectedContact = m.snapshot.Contacts[m.selectedIdx].Contact.Username
	} else {
		m.selectedIdx = foundIdx
	}

	m.history = m.client.MessageHistory(m.selectedContact)
	m.renderHistory()
}

func (m *Model) moveSelection(delta int) {
	if len(m.snapshot.Contacts) == 0 {
		return
	}
	m.stopTyping()
	m.selectedIdx = (m.selectedIdx + delta + len(m.snapshot.Contacts)) % len(m.snapshot.Contacts)
	m.selectedContact = m.snapshot.Contacts[m.selectedIdx].Contact.Username
	m.markSelectedRead()
	m.refreshSnapshot()
}

func (m *Model) markSelectedRead() {
	if m.selectedContact != "" {
		_ = m.client.MarkChatRead(m.selectedContact)
	}
}

func (m *Model) stopTyping() {
	if m.typingActive && m.selectedContact != "" {
		_ = m.client.SendTyping(m.selectedContact, false)
	}
	m.typingActive = false
}

func (m *Model) resizeLayout() {
	if m.width < 40 {
		m.width = 40
	}
	if m.height < 12 {
		m.height = 12
	}
	sidebarW := m.sidebarWidth()
	chatInnerW := m.width - sidebarW - 6
	if chatInnerW < 20 {
		chatInnerW = 20
	}
	// Reserve header (1), status/banner (up to 4), composer (3), footer (1), borders (2).
	vpH := m.height - 10
	if c, ok := m.selectedContactSnap(); ok && c.Contact.KeyMismatch {
		vpH -= 3
	}
	if vpH < 4 {
		vpH = 4
	}
	m.viewport.Width = chatInnerW
	m.viewport.Height = vpH
	m.composer.Width = chatInnerW - 2
	m.renderHistory()
}

func (m Model) sidebarWidth() int {
	w := m.width / 3
	if w < 24 {
		w = 24
	}
	if w > 34 {
		w = 34
	}
	return w
}

func (m Model) selectedContactSnap() (app.ContactSnapshot, bool) {
	for _, c := range m.snapshot.Contacts {
		if c.Contact.Username == m.selectedContact {
			return c, true
		}
	}
	return app.ContactSnapshot{}, false
}

func (m *Model) renderHistory() {
	if m.selectedContact == "" {
		m.viewport.SetContent(statusMutedStyle.Render("No contact selected.\nUse /add <username> or press 'a' in the sidebar to add a contact."))
		return
	}
	if len(m.history) == 0 {
		m.viewport.SetContent(statusMutedStyle.Render(fmt.Sprintf("No messages with %s yet.\nType below to send an end-to-end encrypted P2P message.", m.selectedContact)))
		return
	}

	var b strings.Builder
	for _, msg := range m.history {
		ts := time.UnixMilli(msg.Timestamp).Format("15:04")
		if msg.Timestamp == 0 {
			ts = "--:--"
		}
		if msg.Direction == store.DirectionOutbound {
			mark := deliveryMark(msg.Status)
			b.WriteString(fmt.Sprintf("%s %s %s %s\n",
				timeStyle.Render(ts),
				selfMsgStyle.Render("you:"),
				msg.Body,
				statusMutedStyle.Render(mark),
			))
		} else {
			b.WriteString(fmt.Sprintf("%s %s %s\n",
				timeStyle.Render(ts),
				peerMsgStyle.Render(m.selectedContact+":"),
				msg.Body,
			))
		}
	}
	atBottom := m.viewport.AtBottom()
	wrapped := lipgloss.NewStyle().Width(maxInt(20, m.viewport.Width)).Render(strings.TrimRight(b.String(), "\n"))
	m.viewport.SetContent(wrapped)
	if atBottom || m.viewport.TotalLineCount() <= m.viewport.Height {
		m.viewport.GotoBottom()
	}
}

func deliveryMark(status store.MessageStatus) string {
	switch status {
	case store.StatusRead:
		return "✓✓"
	case store.StatusDelivered:
		return "✓"
	default:
		return "◷"
	}
}

func (m Model) View() string {
	if m.screen == screenOnboarding {
		return m.viewOnboarding()
	}
	if m.modal != modalNone {
		return m.viewWithModal()
	}
	return m.viewMain()
}

func (m Model) viewOnboarding() string {
	var b strings.Builder
	b.WriteString(sectionTitleStyle.Render("Himeko v0.1 — First-Run Identity Setup"))
	b.WriteString("\n\n")
	b.WriteString("No local Ed25519 identity found in this profile.\n")
	b.WriteString("Register a username on a Himeko directory server:\n\n")
	b.WriteString("Directory URL:\n")
	b.WriteString(m.onboardServer.View() + "\n\n")
	b.WriteString("Username:\n")
	b.WriteString(m.onboardUser.View() + "\n\n")

	if m.onboardBusy {
		b.WriteString(statusOnlineStyle.Render("Generating Ed25519 keypair and registering..."))
		b.WriteString("\n")
	} else {
		b.WriteString(statusMutedStyle.Render("Tab/Up/Down: switch field  •  Enter: register  •  Ctrl+C: quit"))
		b.WriteString("\n")
	}
	if m.onboardError != "" {
		b.WriteString("\n" + statusDangerStyle.Render("Error: "+m.onboardError))
	}

	box := modalBoxStyle.Width(64).Render(b.String())
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

func (m Model) viewMain() string {
	header := m.renderHeader()
	sidebar := m.renderSidebar()
	chatPane := m.renderChatPane()
	body := lipgloss.JoinHorizontal(lipgloss.Top, sidebar, chatPane)
	footer := m.renderFooter()
	return lipgloss.JoinVertical(lipgloss.Left, header, body, footer)
}

func (m Model) renderHeader() string {
	wssBadge := statusDangerStyle.Render("disconnected")
	switch m.snapshot.WSSStatus {
	case app.WSSOnline:
		wssBadge = statusOnlineStyle.Render("online")
	case app.WSSConnecting:
		wssBadge = statusWarnStyle.Render("connecting")
	}
	line := fmt.Sprintf("Himeko  •  @%s  •  dir: %s  •  wss: %s  •  udp:%d",
		m.snapshot.Username,
		m.snapshot.DirectoryOrigin,
		wssBadge,
		m.snapshot.UDPPort,
	)
	return headerStyle.Width(m.width).Render(line)
}

func (m Model) renderSidebar() string {
	w := m.sidebarWidth()
	innerH := m.height - 4
	if innerH < 6 {
		innerH = 6
	}

	var b strings.Builder
	b.WriteString(sectionTitleStyle.Render("Contacts") + "\n")
	if len(m.snapshot.Contacts) == 0 {
		b.WriteString(statusMutedStyle.Render("  (none yet)\n"))
	} else {
		for i, c := range m.snapshot.Contacts {
			line := formatContactRow(c, w-4)
			if i == m.selectedIdx && c.Contact.Username == m.selectedContact {
				b.WriteString(selectedContactStyle.Width(w-2).Render(line) + "\n")
			} else {
				b.WriteString(" " + line + "\n")
			}
		}
	}

	inbound := inboundRequests(m.snapshot.PendingRequests)
	if len(inbound) > 0 {
		b.WriteString("\n" + sectionTitleStyle.Render(fmt.Sprintf("Requests (%d)", len(inbound))) + "\n")
		for _, req := range inbound {
			b.WriteString(fmt.Sprintf(" ? %s\n", req.Peer))
		}
		b.WriteString(statusMutedStyle.Render(" /accept <u> /reject <u>\n"))
	}

	border := paneBorderStyle
	if m.focus == focusSidebar {
		border = focusedPaneBorderStyle
	}
	return border.Width(w).Height(innerH).Render(strings.TrimRight(b.String(), "\n"))
}

func formatContactRow(c app.ContactSnapshot, maxW int) string {
	badge := statusBadge(c.Status)
	extra := ""
	if c.UnreadCount > 0 {
		extra += fmt.Sprintf(" [%d]", c.UnreadCount)
	}
	if c.PendingOutbox > 0 {
		extra += fmt.Sprintf(" (◷%d)", c.PendingOutbox)
	}
	if c.Status == app.ConnKeyMismatch {
		extra += " KEY MISMATCH"
	} else if c.Status == app.ConnNoViablePath {
		extra += " no_viable_path"
	}
	row := fmt.Sprintf("%s %s%s", badge, c.Contact.Username, extra)
	if maxW > 4 && len(row) > maxW {
		return row[:maxW-1] + "…"
	}
	return row
}

func statusBadge(st app.PeerConnStatus) string {
	switch st {
	case app.ConnConnected:
		return statusOnlineStyle.Render("●")
	case app.ConnOnline:
		return statusOnlineStyle.Render("○")
	case app.ConnConnecting:
		return statusWarnStyle.Render("◌")
	case app.ConnNoViablePath:
		return statusWarnStyle.Render("!")
	case app.ConnKeyMismatch:
		return statusDangerStyle.Render("✖")
	default:
		return statusMutedStyle.Render("·")
	}
}

func inboundRequests(all []store.PendingContactRequest) []store.PendingContactRequest {
	var out []store.PendingContactRequest
	for _, r := range all {
		if r.Direction == "inbound" {
			out = append(out, r)
		}
	}
	return out
}

func (m Model) renderChatPane() string {
	sidebarW := m.sidebarWidth()
	w := m.width - sidebarW - 4
	if w < 24 {
		w = 24
	}
	innerH := m.height - 4
	if innerH < 6 {
		innerH = 6
	}

	var parts []string
	sel, hasSel := m.selectedContactSnap()
	if hasSel {
		statusText := string(sel.Status)
		if sel.Typing {
			statusText += " • typing..."
		}
		parts = append(parts, sectionTitleStyle.Render("@"+sel.Contact.Username)+"  "+statusMutedStyle.Render("["+statusText+"]"))
		if sel.Contact.KeyMismatch {
			banner := mismatchBannerStyle.Width(w - 4).Render(
				fmt.Sprintf("WARNING: KEY MISMATCH for %s! Automatic P2P blocked. Run /verify then /approve-key %s if verified.",
					sel.Contact.Username, sel.Contact.Username),
			)
			parts = append(parts, banner)
		}
	} else {
		parts = append(parts, sectionTitleStyle.Render("Chat"))
	}

	parts = append(parts, strings.Repeat("─", maxInt(10, w-2)))
	parts = append(parts, m.viewport.View())
	parts = append(parts, strings.Repeat("─", maxInt(10, w-2)))
	parts = append(parts, "> "+m.composer.View())

	border := paneBorderStyle
	if m.focus == focusComposer {
		border = focusedPaneBorderStyle
	}
	return border.Width(w).Height(innerH).Render(strings.Join(parts, "\n"))
}

func (m Model) renderFooter() string {
	if m.errMsg != "" {
		return footerStyle.Width(m.width).Render(statusDangerStyle.Render("Error: "+m.errMsg) + "  •  /help  •  Tab: switch pane")
	}
	if m.notice != "" {
		return footerStyle.Width(m.width).Render(statusOnlineStyle.Render(m.notice) + "  •  /help  •  Tab: switch pane")
	}
	return footerStyle.Width(m.width).Render("Tab: focus  •  Up/Down: contact  •  PgUp/PgDn: scroll  •  a: add  •  v: verify  •  ?: help  •  Ctrl+C: quit")
}

func (m Model) viewWithModal() string {
	var title, body string
	boxStyle := modalBoxStyle

	switch m.modal {
	case modalAdd:
		title = "Add Contact"
		body = "Enter username to send a signed contact request:\n\n" + m.addInput.View() + "\n\nEnter: send  •  Esc: cancel"
	case modalVerify:
		title = "Safety Number — @" + m.verifyPeer
		body = fmt.Sprintf("Compare this 60-digit Safety Number with %s out-of-band:\n\n%s",
			m.verifyPeer, formatSafetyNumberBlock(m.verifyPinned))
		if m.verifyMismatch {
			boxStyle = mismatchModalBoxStyle
			body += fmt.Sprintf("\n\nUNVERIFIED REPLACEMENT KEY Safety Number:\n\n%s\n\nRun /approve-key %s ONLY if this matches!",
				formatSafetyNumberBlock(m.verifyUnverified), m.verifyPeer)
		}
		body += "\n\nEnter / Esc: close"
	case modalKeyMismatch:
		boxStyle = mismatchModalBoxStyle
		title = "SECURITY WARNING: KEY MISMATCH"
		body = fmt.Sprintf(
			"The directory returned an unverified key for @%s!\nAutomatic P2P connections are BLOCKED.\n\nPinned Safety Number:\n%s\n\nNew Unverified Safety Number:\n%s\n\nVerify out-of-band, then run:\n  /approve-key %s\n\nEnter / Esc: dismiss",
			m.mismatchPeer,
			formatSafetyNumberBlock(m.mismatchPinnedSN),
			formatSafetyNumberBlock(m.mismatchNewSN),
			m.mismatchPeer,
		)
	case modalHelp:
		title = "Himeko Commands & Shortcuts"
		body = strings.Join([]string{
			"Commands:",
			"  /add <user>          Send contact request",
			"  /accept <user>       Accept pending request",
			"  /reject <user>       Reject pending request",
			"  /verify [user]       Show 60-digit Safety Number",
			"  /rotate              Rotate your Ed25519 identity key",
			"  /approve-key <user>  Approve unverified replacement key",
			"  /remove <user>       Remove & block contact",
			"  /connect [user]      Trigger ICE P2P connection",
			"  /help                Show this help",
			"  /quit                Exit Himeko",
			"",
			"Shortcuts (Sidebar focused):",
			"  Tab                  Switch focus (Sidebar <-> Composer)",
			"  Up/Down (j/k)        Select contact",
			"  PgUp/PgDn            Scroll chat history",
			"  a / v / ?            Add contact / Verify / Help",
			"",
			"Enter / Esc: close",
		}, "\n")
	}

	content := sectionTitleStyle.Render(title) + "\n\n" + body
	box := boxStyle.Width(minInt(74, maxInt(42, m.width-8))).Render(content)
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, box)
}

func formatSafetyNumberBlock(sn string) string {
	groups := strings.Fields(sn)
	if len(groups) != 12 {
		return sn
	}
	return strings.Join(groups[0:4], "  ") + "\n" +
		strings.Join(groups[4:8], "  ") + "\n" +
		strings.Join(groups[8:12], "  ")
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
