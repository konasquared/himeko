package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"himeko/client/internal/app"
	"himeko/client/internal/tui"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

func defaultDataDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".himeko")
	}
	return ".himeko"
}

func main() {
	var (
		dataDir            = flag.String("data-dir", defaultDataDir(), "Base directory for local profile storage")
		profile            = flag.String("profile", "", "Optional profile name under <data-dir>/profiles/<profile>")
		server             = flag.String("server", "", "Directory server origin URL (e.g. http://127.0.0.1:8000)")
		omitHostCandidates = flag.Bool("omit-host-candidates", false, "Omit local host ICE candidates for LAN IP privacy")
		insecureTLS        = flag.Bool("insecure-tls", false, "Skip TLS verification for local self-signed HTTPS directory servers")
		username           = flag.String("username", "", "Username for first-run registration")
		noMapped           = flag.Bool("no-mapped", false, "Disable NAT-PMP / PCP port mapping")
		stunServers        stringSliceFlag
	)
	flag.Var(&stunServers, "stun", "STUN server host:port (repeatable or comma-separated)")
	flag.Parse()

	cfg := app.Config{
		DataDir:            *dataDir,
		Profile:            *profile,
		ServerURL:          *server,
		STUNServers:        []string(stunServers),
		OmitHostCandidates: *omitHostCandidates,
		InsecureTLS:        *insecureTLS,
		DisablePortMapping: *noMapped,
	}

	client, err := app.New(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "himeko: failed to initialize client: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		_ = client.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	if !client.NeedsOnboarding() {
		if err := client.Start(ctx); err != nil {
			cancel()
			fmt.Fprintf(os.Stderr, "himeko: failed to start client: %v\n", err)
			os.Exit(1)
		}
	} else if *server != "" && *username != "" {
		if err := client.RegisterAndStart(ctx, *server, *username); err != nil {
			cancel()
			fmt.Fprintf(os.Stderr, "himeko: registration failed: %v\n", err)
			os.Exit(1)
		}
	}
	cancel()

	model := tui.NewModel(client, tui.Options{
		DefaultServer:   *server,
		DefaultUsername: *username,
	})
	prog := tea.NewProgram(model, tea.WithAltScreen())
	if _, err := prog.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "himeko: UI error: %v\n", err)
		os.Exit(1)
	}
}
