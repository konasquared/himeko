package tui

import "github.com/charmbracelet/lipgloss"

var (
	colorPrimary = lipgloss.Color("69")  // soft indigo/blue
	colorAccent  = lipgloss.Color("42")  // emerald green
	colorWarn    = lipgloss.Color("214") // amber
	colorDanger  = lipgloss.Color("196") // red
	colorMuted   = lipgloss.Color("244") // slate gray
	colorSubtle  = lipgloss.Color("238") // border gray
	colorText    = lipgloss.Color("252") // light text
	colorBright  = lipgloss.Color("255") // white

	headerStyle = lipgloss.NewStyle().
			Background(lipgloss.Color("236")).
			Foreground(colorBright).
			Padding(0, 1).
			Bold(true)

	statusOnlineStyle = lipgloss.NewStyle().Foreground(colorAccent).Bold(true)
	statusWarnStyle   = lipgloss.NewStyle().Foreground(colorWarn).Bold(true)
	statusDangerStyle = lipgloss.NewStyle().Foreground(colorDanger).Bold(true)
	statusMutedStyle  = lipgloss.NewStyle().Foreground(colorMuted)

	paneBorderStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorSubtle)

	focusedPaneBorderStyle = lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(colorPrimary)

	sectionTitleStyle = lipgloss.NewStyle().
				Foreground(colorPrimary).
				Bold(true)

	selectedContactStyle = lipgloss.NewStyle().
				Background(lipgloss.Color("237")).
				Foreground(colorBright).
				Bold(true)

	mismatchBannerStyle = lipgloss.NewStyle().
				Background(lipgloss.Color("52")).
				Foreground(colorBright).
				Border(lipgloss.NormalBorder()).
				BorderForeground(colorDanger).
				Padding(0, 1).
				Bold(true)

	modalBoxStyle = lipgloss.NewStyle().
			Border(lipgloss.DoubleBorder()).
			BorderForeground(colorPrimary).
			Padding(1, 2).
			Background(lipgloss.Color("235")).
			Foreground(colorText)

	mismatchModalBoxStyle = lipgloss.NewStyle().
				Border(lipgloss.DoubleBorder()).
				BorderForeground(colorDanger).
				Padding(1, 2).
				Background(lipgloss.Color("235")).
				Foreground(colorText)

	footerStyle = lipgloss.NewStyle().
			Foreground(colorMuted).
			Padding(0, 1)

	selfMsgStyle = lipgloss.NewStyle().Foreground(colorPrimary).Bold(true)
	peerMsgStyle = lipgloss.NewStyle().Foreground(colorAccent).Bold(true)
	timeStyle    = lipgloss.NewStyle().Foreground(colorMuted)
)
