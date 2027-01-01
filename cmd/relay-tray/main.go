package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"chatgpt-relay/internal/client/config"
	"chatgpt-relay/internal/protocol/wire"
)

func main() {
	os.Exit(runMain(os.Args[1:]))
}

func runMain(args []string) int {
	fs := flag.NewFlagSet("relay-tray", flag.ContinueOnError)
	serverURL := fs.String("server", strings.TrimSpace(os.Getenv("RELAY_SERVER_URL")), "Central server URL (used if not yet enrolled)")
	clientBin := fs.String("client-bin", "", "Optional path to relay-client binary")
	helperBin := fs.String("helper-bin", "", "Optional path to relay-net-helper binary")
	showStatus := fs.Bool("status", false, "Print current tray status and exit")
	showVersion := fs.Bool("version", false, "Print version and exit")
	silentIfRunning := fs.Bool("silent-if-running", false, "Exit quietly without opening UI if another tray instance is already running")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Printf("relay-tray %s (%s/%s)\n", wire.Version, runtime.GOOS, runtime.GOARCH)
		return 0
	}

	paths, err := config.DefaultPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "relay-tray: resolve home path: %v\n", err)
		return 1
	}

	ctrl := NewTrayController(paths, *serverURL, *clientBin, *helperBin)
	if *showStatus {
		st := ctrl.RefreshStatus()
		fmt.Printf("State          : %s\n", st.State)
		fmt.Printf("Enrolled       : %v\n", st.Enrolled)
		if st.EmployeeEmail != "" {
			fmt.Printf("Employee       : %s\n", st.EmployeeEmail)
		}
		if st.ServerURL != "" {
			fmt.Printf("Server         : %s\n", st.ServerURL)
		}
		fmt.Printf("Daemon Running : %v\n", st.DaemonRunning)
		fmt.Printf("NetHelper On   : %v\n", st.HelperActive)
		fmt.Printf("Summary        : %s\n", st.Summary)
		return 0
	}

	if err := runTray(ctrl, *silentIfRunning); err != nil {
		fmt.Fprintf(os.Stderr, "relay-tray: %v\n", err)
		return 1
	}
	return 0
}
