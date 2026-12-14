//go:build windows

package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func printHostUsage() {
	fmt.Println(`Usage: xhsm host <command> [flags]

Commands:
  install     Install and start XHSMHost as a Session 0 Windows Service
  uninstall   Stop and remove the XHSMHost Windows Service
  start       Start the XHSMHost service
  stop        Stop the XHSMHost service
  restart     Restart the XHSMHost service (also resets FIPS PIN circuit breaker)
  set-pin     Save or update Token PIN (DPAPI encrypted) for client auto-fill
  clear-pin   Disable Token PIN distribution and delete saved PIN
  status      Show service state, Session ID, auto-PIN state, readers, and recent logs
  logs        Print recent host service logs
  run         Run host broker in foreground (or --service when launched by SCM)`)
}

func runHostCommand(args []string) error {
	if len(args) == 0 {
		printHostUsage()
		return nil
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "install":
		return hostInstall(rest)
	case "uninstall":
		return hostUninstall(rest)
	case "start":
		if err := requireAdmin(); err != nil {
			return err
		}
		if err := startServiceWait(defaultServiceName, 10*time.Second); err != nil {
			return err
		}
		fmt.Printf("[OK] Service %s started.\n", defaultServiceName)
		return nil
	case "stop":
		if err := requireAdmin(); err != nil {
			return err
		}
		if err := stopServiceWait(defaultServiceName, 10*time.Second); err != nil {
			return err
		}
		fmt.Printf("[OK] Service %s stopped.\n", defaultServiceName)
		return nil
	case "restart":
		if err := requireAdmin(); err != nil {
			return err
		}
		_ = stopServiceWait(defaultServiceName, 10*time.Second)
		if err := startServiceWait(defaultServiceName, 10*time.Second); err != nil {
			return err
		}
		fmt.Printf("[OK] Service %s restarted.\n", defaultServiceName)
		return nil
	case "set-pin":
		return hostSetPin(rest)
	case "clear-pin":
		return hostClearPin(rest)
	case "status":
		return hostStatus(rest)
	case "logs":
		return hostLogs(rest)
	case "run":
		return hostRun(rest)
	case "-h", "--help", "help":
		printHostUsage()
		return nil
	default:
		printHostUsage()
		return fmt.Errorf("unknown host subcommand: %s", sub)
	}
}

func hostInstall(args []string) error {
	fs := flag.NewFlagSet("host install", flag.ContinueOnError)
	listen := fs.String("listen", defaultListenAddr, "TCP listen address")
	discPort := fs.Int("discovery-port", defaultDiscPort, "UDP auto-discovery port (0 to disable)")
	token := fs.String("token", defaultToken, "Shared subnet auth token")
	minPin := fs.Int("min-pin-retries", 2, "Trip FIPS PIN circuit breaker when remaining retries <= N (0 to disable)")
	serviceName := fs.String("service-name", defaultServiceName, "Windows Service name")
	installDir := fs.String("install-dir", defaultHostDir, "Installation directory")
	logFile := fs.String("log-file", defaultHostLogFile, "Service log file path")
	pinFile := fs.String("pin-file", defaultHostPinFile, "Encrypted PIN file path")
	pinFlag := fs.String("pin", "", "Token PIN to distribute to clients (non-interactive)")
	noPin := fs.Bool("no-pin", false, "Skip Token PIN prompt and disable PIN distribution")
	verbose := fs.Bool("verbose", false, "Enable verbose logging")
	skipFW := fs.Bool("skip-firewall", false, "Skip configuring Windows Firewall")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireAdmin(); err != nil {
		return err
	}

	// Interactive or flag-based Token PIN distribution setup
	if *pinFlag != "" {
		if err := saveHostPin(*pinFile, *pinFlag); err != nil {
			return fmt.Errorf("save host PIN: %w", err)
		}
		fmt.Printf("[OK] Token PIN encrypted (DPAPI) and saved to %s.\n", *pinFile)
	} else if *noPin {
		_ = clearHostPin(*pinFile)
		fmt.Println("[INFO] Token PIN distribution disabled (--no-pin).")
	} else {
		fmt.Print("Enable automatic Token PIN distribution to clients? [y/N]: ")
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		ans = strings.ToLower(strings.TrimSpace(ans))
		if ans == "y" || ans == "yes" {
			pin, err := promptConfirmPin()
			if err != nil {
				return err
			}
			if err := saveHostPin(*pinFile, pin); err != nil {
				return fmt.Errorf("save host PIN: %w", err)
			}
			fmt.Printf("[OK] Token PIN encrypted (DPAPI) and saved to %s.\n", *pinFile)
		} else {
			if _, exists, _ := loadHostPin(*pinFile); exists {
				fmt.Printf("[INFO] Keeping existing encrypted PIN at %s (run 'xhsm host clear-pin' to remove).\n", *pinFile)
			} else {
				fmt.Println("[INFO] Token PIN distribution disabled (clients will prompt manually).")
			}
		}
	}

	fmt.Println("[1/5] Configuring Windows Smart Card base services (SCardSvr / ScDeviceEnum)...")
	for _, s := range []string{"SCardSvr", "ScDeviceEnum"} {
		setServiceAutoStart(s)
		_ = startServiceWait(s, 5*time.Second)
	}

	fmt.Printf("[2/5] Installing xhsm.exe to %s ...\n", *installDir)
	_ = stopServiceWait(*serviceName, 8*time.Second)
	selfExe, err := os.Executable()
	if err != nil {
		return err
	}
	targetExe := filepath.Join(*installDir, "xhsm.exe")
	if !strings.EqualFold(filepath.Clean(selfExe), filepath.Clean(targetExe)) {
		if err := copyFile(selfExe, targetExe); err != nil {
			return fmt.Errorf("copy binary to %s: %w", targetExe, err)
		}
	}
	_ = os.MkdirAll(filepath.Dir(*logFile), 0755)

	tcpPort := 19876
	if _, portStr, err := net.SplitHostPort(*listen); err == nil {
		if p, err2 := strconv.Atoi(portStr); err2 == nil {
			tcpPort = p
		}
	}
	if !*skipFW {
		fmt.Printf("[3/5] Opening Windows Firewall (TCP %d / UDP %d)...\n", tcpPort, *discPort)
		configureFirewall(tcpPort, *discPort)
	} else {
		fmt.Println("[3/5] Skipping firewall configuration (--skip-firewall)")
	}

	fmt.Printf("[4/5] Registering Windows Service %s (Session 0)...\n", *serviceName)
	binArgs := []string{
		fmt.Sprintf(`"%s"`, targetExe),
		"host", "run",
		"--service",
		fmt.Sprintf(`--service-name "%s"`, *serviceName),
		fmt.Sprintf(`--listen "%s"`, *listen),
		fmt.Sprintf(`--discovery-port %d`, *discPort),
		fmt.Sprintf(`--token "%s"`, *token),
		fmt.Sprintf(`--min-pin-retries %d`, *minPin),
		fmt.Sprintf(`--pin-file "%s"`, *pinFile),
		fmt.Sprintf(`--log-file "%s"`, *logFile),
	}
	if *verbose {
		binArgs = append(binArgs, "--verbose")
	}
	binPath := strings.Join(binArgs, " ")

	if err := createOrReplaceService(
		*serviceName,
		"XHSM Host Service",
		"Distributes host physical PC/SC smart card (eToken 5110+ FIPS) to subnet VMs from Session 0.",
		binPath,
		[]string{"SCardSvr", "Tcpip"},
	); err != nil {
		return err
	}

	fmt.Printf("[5/5] Starting service %s ...\n", *serviceName)
	if err := startServiceWait(*serviceName, 10*time.Second); err != nil {
		return err
	}
	time.Sleep(1200 * time.Millisecond)

	info, _ := queryService(*serviceName)
	fmt.Printf("[OK] Service %s = %s (PID=%d, Session=%d)\n", *serviceName, info.StateName, info.PID, info.SessionID)
	fmt.Println("--- Recent host log ---")
	_ = tailFile(*logFile, 10)
	return nil
}

func hostUninstall(args []string) error {
	fs := flag.NewFlagSet("host uninstall", flag.ContinueOnError)
	serviceName := fs.String("service-name", defaultServiceName, "Windows Service name")
	installDir := fs.String("install-dir", defaultHostDir, "Installation directory")
	purge := fs.Bool("purge", false, "Also remove logs under C:\\ProgramData\\xhsm")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireAdmin(); err != nil {
		return err
	}

	fmt.Printf("Removing service %s ...\n", *serviceName)
	if err := deleteService(*serviceName); err != nil {
		return err
	}
	removeFirewall()

	selfExe, _ := os.Executable()
	if !strings.HasPrefix(strings.ToLower(filepath.Clean(selfExe)), strings.ToLower(filepath.Clean(*installDir))) {
		_ = os.RemoveAll(*installDir)
	} else {
		fmt.Printf("[NOTE] Running from %s; delete the directory manually after exit if needed.\n", *installDir)
	}
	if *purge {
		_ = os.RemoveAll(`C:\ProgramData\xhsm`)
	}
	fmt.Printf("[OK] Service %s uninstalled.\n", *serviceName)
	return nil
}

func hostSetPin(args []string) error {
	fs := flag.NewFlagSet("host set-pin", flag.ContinueOnError)
	pinFile := fs.String("pin-file", defaultHostPinFile, "Encrypted PIN file path")
	pinFlag := fs.String("pin", "", "Token PIN (if omitted, prompts interactively with masked input)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireAdmin(); err != nil {
		return err
	}
	pin := *pinFlag
	if pin == "" {
		var err error
		pin, err = promptConfirmPin()
		if err != nil {
			return err
		}
	}
	if err := saveHostPin(*pinFile, pin); err != nil {
		return err
	}
	fmt.Printf("[OK] Token PIN encrypted (DPAPI) and saved to %s (effective immediately).\n", *pinFile)
	return nil
}

func hostClearPin(args []string) error {
	fs := flag.NewFlagSet("host clear-pin", flag.ContinueOnError)
	pinFile := fs.String("pin-file", defaultHostPinFile, "Encrypted PIN file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireAdmin(); err != nil {
		return err
	}
	if err := clearHostPin(*pinFile); err != nil {
		return err
	}
	fmt.Printf("[OK] Token PIN distribution disabled (%s removed).\n", *pinFile)
	return nil
}

func hostStatus(args []string) error {
	fs := flag.NewFlagSet("host status", flag.ContinueOnError)
	serviceName := fs.String("service-name", defaultServiceName, "Windows Service name")
	logFile := fs.String("log-file", defaultHostLogFile, "Host log file path")
	pinFile := fs.String("pin-file", defaultHostPinFile, "Encrypted PIN file path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	info, err := queryService(*serviceName)
	if err != nil {
		return err
	}
	fmt.Printf("Service   : %s -> %s", *serviceName, info.StateName)
	if info.PID > 0 {
		fmt.Printf(" (PID=%d, Session=%d)", info.PID, info.SessionID)
	}
	fmt.Println()

	scInfo, _ := queryService("SCardSvr")
	fmt.Printf("SCardSvr  : %s\n", scInfo.StateName)

	if _, ok, err := loadHostPin(*pinFile); err != nil {
		fmt.Printf("Auto-PIN  : ERROR (%v)\n", err)
	} else if ok {
		fmt.Printf("Auto-PIN  : Enabled (encrypted at %s)\n", *pinFile)
	} else {
		fmt.Println("Auto-PIN  : Disabled")
	}

	// Check visible readers in current session (note RDP caveat if not Session 0)
	if ctx, rc := scEstablishContext(2); rc == SCARD_S_SUCCESS {
		readers, rrc := scListReaders(ctx, nil, false)
		if rrc == SCARD_S_SUCCESS && len(readers) > 0 {
			fmt.Printf("Readers   : %d detected in current session:\n", len(readers))
			for i, r := range readers {
				fmt.Printf("  [%d] %s\n", i, r)
			}
		} else {
			fmt.Printf("Readers   : none in current session (rc=0x%x)\n", uint32(rrc))
		}
		scReleaseContext(ctx)
	} else {
		fmt.Printf("Readers   : unavailable in this session (rc=0x%x; normal if viewing from RDP while service runs in Session 0)\n", uint32(rc))
	}

	fmt.Printf("Log File  : %s\n", *logFile)
	if _, err := os.Stat(*logFile); err == nil {
		fmt.Println("--- Last 10 log lines ---")
		_ = tailFile(*logFile, 10)
	}
	return nil
}

func hostLogs(args []string) error {
	fs := flag.NewFlagSet("host logs", flag.ContinueOnError)
	lines := fs.Int("n", 30, "Number of lines to display")
	logFile := fs.String("log-file", defaultHostLogFile, "Host log file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return tailFile(*logFile, *lines)
}

func hostRun(args []string) error {
	fs := flag.NewFlagSet("host run", flag.ContinueOnError)
	var cfg BrokerConfig
	var runService bool
	var serviceName string
	var logFile string

	fs.StringVar(&cfg.ListenAddr, "listen", defaultListenAddr, "TCP listen address")
	fs.IntVar(&cfg.DiscoveryPort, "discovery-port", defaultDiscPort, "UDP discovery port (0 to disable)")
	fs.StringVar(&cfg.Token, "token", defaultToken, "Shared auth token")
	fs.StringVar(&cfg.PinFile, "pin-file", defaultHostPinFile, "Encrypted PIN file path")
	fs.BoolVar(&cfg.DowngradeExclusive, "downgrade-exclusive", true, "Downgrade EXCLUSIVE to SHARED")
	fs.BoolVar(&cfg.SafeReset, "safe-reset", true, "Downgrade RESET to LEAVE when other VMs hold handles")
	fs.IntVar(&cfg.MinPinRetries, "min-pin-retries", 2, "FIPS PIN circuit breaker threshold (0 to disable)")
	fs.BoolVar(&cfg.Verbose, "verbose", false, "Verbose logging")
	fs.BoolVar(&runService, "service", false, "Run under Windows Service Control Manager (Session 0)")
	fs.StringVar(&serviceName, "service-name", defaultServiceName, "Windows Service name")
	fs.StringVar(&logFile, "log-file", "", "Log file path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	if closer := setupLogOutput(logFile, runService); closer != nil {
		defer closer.Close()
	}

	if runService {
		log.Printf("Starting %s in Windows Service (Session 0) mode...", serviceName)
		return runAsWindowsService(serviceName, func(stopCh <-chan struct{}) error {
			return runBroker(cfg, stopCh)
		})
	}

	stopCh := make(chan struct{})
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		close(stopCh)
	}()
	return runBroker(cfg, stopCh)
}
