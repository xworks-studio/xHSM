//go:build windows

package main

import (
	"fmt"
	"os"
	"strings"
)

const appVersion = "1.0.0"

func printRootUsage() {
	fmt.Printf(`xhsm v%s — Share a host USB smart card (eToken 5110+ FIPS) to subnet VMs without RDP.

Usage:
  xhsm <command> [subcommand] [flags]

Host Commands (run on the host holding the physical USB token):
  xhsm host install    Install & start XHSMHost (Session 0 service; optional PIN auto-fill setup)
  xhsm host uninstall  Stop & remove XHSMHost service and firewall rules
  xhsm host start      Start the XHSMHost service
  xhsm host stop       Stop the XHSMHost service
  xhsm host restart    Restart the XHSMHost service
  xhsm host set-pin    Save or update encrypted Token PIN for client auto-fill
  xhsm host clear-pin  Disable Token PIN distribution and remove saved PIN
  xhsm host status     Show service status, Session ID, Auto-PIN state, readers, recent logs
  xhsm host logs       Show recent host logs
  xhsm host run        Run broker in foreground (debug mode)

Client Commands (run on each client / VM):
  xhsm client install      Deploy embedded WinSCard proxy DLLs & install XHSMClient autofill service
  xhsm client uninstall    Remove XHSMClient autofill service & restore original WinSCard.dll
  xhsm client enable       Enable xhsm proxy
  xhsm client disable      Temporarily disable proxy (pass through to original DLL)
  xhsm client status       Check proxy DLL integrity, config, XHSMClient/SAC/CertPropSvc status
  xhsm client test         Run live end-to-end verification (discovery + Auto-PIN + WinSCard + ATR)
  xhsm client autofill     Run Token Logon PIN auto-fill agent in foreground
  xhsm client logs         Show recent client proxy logs (--autofill for autofill logs)

Utilities:
  xhsm discover        Scan the local subnet for active xhsm hosts
  xhsm version         Print CLI version and embedded DLL checksums
`, appVersion)
}

func main() {
	if len(os.Args) < 2 {
		printRootUsage()
		return
	}

	var err error
	switch strings.ToLower(os.Args[1]) {
	case "host":
		err = runHostCommand(os.Args[2:])
	case "client":
		err = runClientCommand(os.Args[2:])
	case "discover":
		err = runDiscoverCommand(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("xhsm v%s\n", appVersion)
		fmt.Printf("  embedded x64 WinSCard.dll: %d bytes (sha256: %s)\n", len(embeddedWinSCardX64), bytesSHA256(embeddedWinSCardX64)[:16])
		fmt.Printf("  embedded x86 WinSCard.dll: %d bytes (sha256: %s)\n", len(embeddedWinSCardX86), bytesSHA256(embeddedWinSCardX86)[:16])
	case "-h", "--help", "help":
		printRootUsage()
	default:
		printRootUsage()
		err = fmt.Errorf("unknown command: %s", os.Args[1])
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
