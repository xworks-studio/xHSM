//go:build windows

package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func printClientUsage() {
	fmt.Println(`Usage: xhsm client <command> [flags]

Commands:
  install     Deploy embedded WinSCard proxy DLLs (x64 & x86), configure client, and install XHSMClient autofill service
  uninstall   Stop XHSMClient autofill service and restore original Microsoft WinSCard.dll
  enable      Enable xhsm proxy in client.ini and restart SAC / CertPropSvc
  disable     Temporarily pass through to original WinSCard_orig.dll without uninstalling
  status      Check proxy DLL integrity, config, XHSMClient/SAC/CertPropSvc state
  test        Run live end-to-end verification (discovery -> Auto-PIN -> WinSCard -> ATR)
  autofill    Run Token Logon PIN auto-fill agent in foreground (interactive session)
  logs        Print recent client proxy logs (use --autofill for autofill logs)`)
}

func runClientCommand(args []string) error {
	if len(args) == 0 {
		printClientUsage()
		return nil
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "install":
		return clientInstall(rest)
	case "uninstall":
		return clientUninstall(rest)
	case "enable":
		return clientToggle(true)
	case "disable":
		return clientToggle(false)
	case "status":
		return clientStatus()
	case "test":
		return clientTest(rest)
	case "autofill":
		return clientAutofill(rest)
	case "service":
		return clientServiceRun(rest)
	case "logs":
		return clientLogs(rest)
	case "-h", "--help", "help":
		printClientUsage()
		return nil
	default:
		printClientUsage()
		return fmt.Errorf("unknown client subcommand: %s", sub)
	}
}

func writeClientConfig(enabled int, host string, port, discPort int, token string, logLevel int) error {
	if err := os.MkdirAll(filepath.Dir(defaultClientConfig), 0755); err != nil {
		return err
	}
	content := fmt.Sprintf(`[xhsm]
enabled=%d
host=%s
port=%d
discovery_port=%d
discovery_timeout_ms=1200
token=%s
connect_timeout_ms=3000
log_level=%d
log_file=%s
`, enabled, host, port, discPort, token, logLevel, defaultClientLogFile)
	return os.WriteFile(defaultClientConfig, []byte(content), 0644)
}

func deployEmbeddedDll(sysDir string, dllBytes []byte) error {
	dst := filepath.Join(sysDir, "WinSCard.dll")
	orig := filepath.Join(sysDir, "WinSCard_orig.dll")

	if _, err := os.Stat(orig); os.IsNotExist(err) {
		fmt.Printf("  Backing up original %s -> WinSCard_orig.dll\n", dst)
		if err := takeOwnershipAndGrantAdmin(dst); err != nil {
			return err
		}
		if err := os.Rename(dst, orig); err != nil {
			return fmt.Errorf("rename %s -> %s: %w", dst, orig, err)
		}
	} else {
		fmt.Printf("  Preserving existing backup %s\n", orig)
		if _, err := os.Stat(dst); err == nil {
			if err := os.Remove(dst); err != nil {
				moved := filepath.Join(sysDir, fmt.Sprintf("WinSCard_old_%d.dll", time.Now().Unix()))
				fmt.Printf("  %s is in use; moving aside to %s (safe to delete after reboot)\n", dst, moved)
				if rerr := os.Rename(dst, moved); rerr != nil {
					return fmt.Errorf("cannot replace %s: %w", dst, rerr)
				}
			}
		}
	}

	if err := os.WriteFile(dst, dllBytes, 0644); err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	fmt.Printf("  [OK] Deployed %s (%d bytes)\n", dst, len(dllBytes))
	return nil
}

func restoreOriginalDll(sysDir string) error {
	dst := filepath.Join(sysDir, "WinSCard.dll")
	orig := filepath.Join(sysDir, "WinSCard_orig.dll")
	if _, err := os.Stat(orig); os.IsNotExist(err) {
		fmt.Printf("  Backup %s not found; skipping %s\n", orig, sysDir)
		return nil
	}
	if _, err := os.Stat(dst); err == nil {
		if err := os.Remove(dst); err != nil {
			moved := filepath.Join(sysDir, fmt.Sprintf("WinSCard_removed_%d.dll", time.Now().Unix()))
			fmt.Printf("  %s is in use; moving aside to %s (safe to delete after reboot)\n", dst, moved)
			if rerr := os.Rename(dst, moved); rerr != nil {
				return fmt.Errorf("cannot move %s: %w", dst, rerr)
			}
		}
	}
	if err := os.Rename(orig, dst); err != nil {
		return fmt.Errorf("restore %s -> %s: %w", orig, dst, err)
	}
	fmt.Printf("  [OK] Restored original %s\n", dst)
	return nil
}

func clientInstall(args []string) error {
	fs := flag.NewFlagSet("client install", flag.ContinueOnError)
	hostAddr := fs.String("host", "auto", "Host IP or 'auto' for subnet UDP discovery")
	port := fs.Int("port", 19876, "Host TCP port (used when --host is a fixed IP)")
	discPort := fs.Int("discovery-port", defaultDiscPort, "UDP discovery port")
	token := fs.String("token", defaultToken, "Shared auth token (must match host)")
	logLevel := fs.Int("log-level", 1, "Log level (0=off, 1=normal, 2=verbose)")
	noAutofill := fs.Bool("no-autofill", false, "Do not install XHSMClient PIN auto-fill service")
	skipTest := fs.Bool("skip-test", false, "Skip post-install verification")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireAdmin(); err != nil {
		return err
	}

	fmt.Printf("[1/5] Writing config %s ...\n", defaultClientConfig)
	if err := writeClientConfig(1, *hostAddr, *port, *discPort, *token, *logLevel); err != nil {
		return err
	}

	fmt.Println("[2/5] Stopping SAC, CertPropSvc, and existing XHSMClient...")
	_ = stopServiceWait(defaultClientServiceName, 8*time.Second)
	_ = stopServiceWait("SACSrv", 8*time.Second)
	_ = stopServiceWait("CertPropSvc", 8*time.Second)
	killProcessByName("SACMonitor.exe")
	killProcessByName("SACTools.exe")
	time.Sleep(500 * time.Millisecond)

	fmt.Println("[3/5] Deploying embedded WinSCard proxy DLLs (System32 x64 & SysWOW64 x86)...")
	if err := deployEmbeddedDll(`C:\Windows\System32`, embeddedWinSCardX64); err != nil {
		return err
	}
	if _, err := os.Stat(`C:\Windows\SysWOW64`); err == nil {
		if err := deployEmbeddedDll(`C:\Windows\SysWOW64`, embeddedWinSCardX86); err != nil {
			return err
		}
	}
	_ = os.Remove(`C:\Program Files\SafeNet\Authentication\SAC\x64\WinSCard.dll`)
	_ = os.Remove(`C:\Program Files\SafeNet\Authentication\SAC\x32\WinSCard.dll`)

	if !*noAutofill {
		fmt.Printf("[4/5] Installing %s Session 0 PIN auto-fill service...\n", defaultClientServiceName)
		selfExe, err := os.Executable()
		if err != nil {
			return err
		}
		targetExe := filepath.Join(defaultHostDir, "xhsm.exe")
		if !strings.EqualFold(filepath.Clean(selfExe), filepath.Clean(targetExe)) {
			if err := copyFile(selfExe, targetExe); err != nil {
				return fmt.Errorf("copy binary to %s: %w", targetExe, err)
			}
		}
		binPath := fmt.Sprintf(`"%s" client service --log-file "%s"`, targetExe, defaultAutofillLogFile)
		if err := createOrReplaceService(
			defaultClientServiceName,
			"XHSM Client Autofill Service",
			"Monitors active desktop sessions and auto-fills SafeNet Token Logon dialogs using PIN from xhsm host.",
			binPath,
			nil,
		); err != nil {
			return err
		}
		if err := startServiceWait(defaultClientServiceName, 10*time.Second); err != nil {
			return err
		}
		fmt.Printf("  [OK] Service %s started (Session 0)\n", defaultClientServiceName)
	} else {
		fmt.Println("[4/5] Skipping XHSMClient autofill service (--no-autofill)")
	}

	fmt.Println("[5/5] Starting CertPropSvc and SACSrv...")
	_ = startServiceWait("CertPropSvc", 8*time.Second)
	_ = startServiceWait("SACSrv", 8*time.Second)
	time.Sleep(2 * time.Second)

	fmt.Println("[OK] xhsm client proxy installed.")
	if !*skipTest {
		fmt.Println("\n--- Post-install quick check ---")
		_ = clientTest(nil)
	}
	return nil
}

func clientUninstall(args []string) error {
	fs := flag.NewFlagSet("client uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "Also remove C:\\ProgramData\\xhsm config and logs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireAdmin(); err != nil {
		return err
	}

	fmt.Println("Stopping XHSMClient, SAC, and CertPropSvc...")
	_ = deleteService(defaultClientServiceName)
	_ = stopServiceWait("SACSrv", 8*time.Second)
	_ = stopServiceWait("CertPropSvc", 8*time.Second)
	killProcessByName("SACMonitor.exe")
	killProcessByName("SACTools.exe")
	time.Sleep(500 * time.Millisecond)

	if err := restoreOriginalDll(`C:\Windows\System32`); err != nil {
		return err
	}
	if _, err := os.Stat(`C:\Windows\SysWOW64`); err == nil {
		if err := restoreOriginalDll(`C:\Windows\SysWOW64`); err != nil {
			return err
		}
	}
	if *purge {
		_ = os.RemoveAll(`C:\ProgramData\xhsm`)
	}

	_ = startServiceWait("CertPropSvc", 8*time.Second)
	_ = startServiceWait("SACSrv", 8*time.Second)
	fmt.Println("[OK] Restored original WinSCard.dll. Reboot recommended for all running processes.")
	return nil
}

func clientToggle(enable bool) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	cfg := parseSimpleINI(defaultClientConfig)
	host := cfg["host"]
	if host == "" {
		host = "auto"
	}
	port, _ := strconv.Atoi(cfg["port"])
	if port == 0 {
		port = 19876
	}
	discPort, _ := strconv.Atoi(cfg["discovery_port"])
	if discPort == 0 {
		discPort = defaultDiscPort
	}
	token := cfg["token"]
	if token == "" {
		token = defaultToken
	}
	logLevel, _ := strconv.Atoi(cfg["log_level"])
	if logLevel == 0 {
		logLevel = 1
	}

	val := 0
	label := "DISABLED (passing through to WinSCard_orig.dll)"
	if enable {
		val = 1
		label = "ENABLED"
	}
	if err := writeClientConfig(val, host, port, discPort, token, logLevel); err != nil {
		return err
	}
	_ = stopServiceWait("SACSrv", 8*time.Second)
	_ = stopServiceWait("CertPropSvc", 8*time.Second)
	_ = startServiceWait("CertPropSvc", 8*time.Second)
	_ = startServiceWait("SACSrv", 8*time.Second)
	fmt.Printf("[OK] xhsm client proxy %s.\n", label)
	return nil
}

func checkDllInstallState(sysDir string, embedded []byte) string {
	dst := filepath.Join(sysDir, "WinSCard.dll")
	orig := filepath.Join(sysDir, "WinSCard_orig.dll")
	wantHash := bytesSHA256(embedded)
	gotHash, err := fileSHA256(dst)
	if err != nil {
		return fmt.Sprintf("MISSING (%v)", err)
	}
	if gotHash == wantHash {
		return "INSTALLED (matches embedded proxy)"
	}
	if _, err := os.Stat(orig); err == nil {
		return "MISMATCH / OVERWRITTEN (run 'xhsm client install' to update or repair)"
	}
	return "NOT INSTALLED (original Windows DLL)"
}

func clientStatus() error {
	fmt.Printf("System32\\WinSCard.dll : %s\n", checkDllInstallState(`C:\Windows\System32`, embeddedWinSCardX64))
	if _, err := os.Stat(`C:\Windows\SysWOW64`); err == nil {
		fmt.Printf("SysWOW64\\WinSCard.dll : %s\n", checkDllInstallState(`C:\Windows\SysWOW64`, embeddedWinSCardX86))
	}

	cfg := parseSimpleINI(defaultClientConfig)
	if len(cfg) == 0 {
		fmt.Printf("Config                : %s (not found)\n", defaultClientConfig)
	} else {
		fmt.Printf("Config                : %s (enabled=%s, host=%s, discovery_port=%s)\n",
			defaultClientConfig, cfg["enabled"], cfg["host"], cfg["discovery_port"])
	}

	for _, s := range []string{defaultClientServiceName, "SACSrv", "CertPropSvc"} {
		info, _ := queryService(s)
		if info.PID > 0 && s == defaultClientServiceName {
			fmt.Printf("%-21s : %s (PID=%d, Session=%d)\n", s, info.StateName, info.PID, info.SessionID)
		} else {
			fmt.Printf("%-21s : %s\n", s, info.StateName)
		}
	}
	return nil
}

func clientTest(args []string) error {
	fs := flag.NewFlagSet("client test", flag.ContinueOnError)
	fullCertutil := fs.Bool("certutil", false, "Also run full 'certutil -scinfo -silent'")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := parseSimpleINI(defaultClientConfig)
	token := cfg["token"]
	if token == "" {
		token = defaultToken
	}
	discPort, _ := strconv.Atoi(cfg["discovery_port"])
	if discPort == 0 {
		discPort = defaultDiscPort
	}
	host := cfg["host"]
	if host == "" {
		host = "auto"
	}

	st64 := checkDllInstallState(`C:\Windows\System32`, embeddedWinSCardX64)
	fmt.Printf("[1/4] System32\\WinSCard.dll : %s\n", st64)

	if strings.EqualFold(host, "auto") {
		fmt.Printf("[2/4] Probing subnet UDP:%d for xhsm host...\n", discPort)
		hosts, err := discoverSubnetHosts(discPort, token, 1200*time.Millisecond)
		if err != nil {
			fmt.Printf("  [FAIL] Discovery error: %v\n", err)
		} else if len(hosts) == 0 {
			fmt.Printf("  [FAIL] No xhsm host found (check firewall UDP %d or --token match)\n", discPort)
		} else {
			for _, h := range hosts {
				fmt.Printf("  [OK] Found host %q at %s:%d (rtt=%v)\n", h.HostName, h.IP, h.TCPPort, h.RTT.Round(time.Millisecond))
			}
		}
	} else {
		fmt.Printf("[2/4] Fixed host mode: %s:%s\n", host, cfg["port"])
	}

	fmt.Println("[3/4] Checking Host Auto-PIN distribution...")
	if pin, avail, err := fetchRemotePin(); err != nil {
		fmt.Printf("  [WARN] Auto-PIN check failed: %v\n", err)
	} else if avail {
		fmt.Printf("  [OK] Host Auto-PIN enabled (PIN received, length=%d)\n", len(pin))
	} else {
		fmt.Println("  [INFO] Host Auto-PIN disabled (manual Token Logon prompt)")
	}

	fmt.Println("[4/4] Testing live WinSCard API (EstablishContext -> ListReaders -> Connect -> Status)...")
	ctx, rc := scEstablishContext(2)
	if rc != SCARD_S_SUCCESS {
		return fmt.Errorf("SCardEstablishContext failed: 0x%08x", uint32(rc))
	}
	defer scReleaseContext(ctx)

	readers, rrc := scListReaders(ctx, nil, false)
	if rrc != SCARD_S_SUCCESS {
		return fmt.Errorf("SCardListReaders failed: 0x%08x", uint32(rrc))
	}
	fmt.Printf("  [OK] Detected %d reader(s): %q\n", len(readers), readers)

	if len(readers) > 0 {
		card, proto, crc := scConnect(ctx, readers[0], SCARD_SHARE_SHARED, 3)
		if crc != SCARD_S_SUCCESS {
			fmt.Printf("  [WARN] SCardConnect(%q) returned 0x%08x (reader may be empty)\n", readers[0], uint32(crc))
		} else {
			_, state, activeProto, atr, src := scStatus(card)
			if src == SCARD_S_SUCCESS {
				fmt.Printf("  [OK] Connected (proto=%d, state=%d, ATR=%X)\n", activeProto, state, atr)
			}
			_ = proto
			if brc := scBeginTransaction(card); brc == SCARD_S_SUCCESS {
				_ = scEndTransaction(card, SCARD_LEAVE_CARD)
				fmt.Println("  [OK] Transaction lock/unlock OK")
			}
			scDisconnect(card, SCARD_LEAVE_CARD)
		}
	}

	if *fullCertutil {
		fmt.Println("\n--- certutil -scinfo -silent ---")
		cmd := exec.Command("certutil.exe", "-scinfo", "-silent")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		_ = cmd.Run()
	}
	return nil
}

func clientAutofill(args []string) error {
	fs := flag.NewFlagSet("client autofill", flag.ContinueOnError)
	logFile := fs.String("log-file", "", "Optional log file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	if *logFile != "" {
		if closer := setupLogOutput(*logFile, true); closer != nil {
			defer closer.Close()
		}
	}

	stopCh := make(chan struct{})
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		close(stopCh)
	}()
	return runAutofillAgent(stopCh)
}

func clientServiceRun(args []string) error {
	fs := flag.NewFlagSet("client service", flag.ContinueOnError)
	logFile := fs.String("log-file", defaultAutofillLogFile, "Guardian & autofill log file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	if closer := setupLogOutput(*logFile, true); closer != nil {
		defer closer.Close()
	}
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	return runAsWindowsService(defaultClientServiceName, func(stopCh <-chan struct{}) error {
		return runClientGuardianService(exePath, *logFile, stopCh)
	})
}

func clientLogs(args []string) error {
	fs := flag.NewFlagSet("client logs", flag.ContinueOnError)
	lines := fs.Int("n", 30, "Number of lines to display")
	autofill := fs.Bool("autofill", false, "Show autofill service/agent log instead of WinSCard proxy log")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *autofill {
		return tailFile(defaultAutofillLogFile, *lines)
	}
	return tailFile(defaultClientLogFile, *lines)
}
