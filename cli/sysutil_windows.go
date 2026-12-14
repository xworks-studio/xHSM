//go:build windows

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	scManagerAllAccess    = 0xF003F
	scManagerConnect      = 0x0001
	serviceAllAccess      = 0xF01FF
	serviceQueryStatus    = 0x0004
	serviceStartRight     = 0x0010
	serviceStopRight      = 0x0020
	serviceAutoStart      = 0x00000002
	serviceErrorNormal    = 0x00000001
	serviceConfigDesc     = 1
	scStatusProcessInfo   = 0
	serviceNoChange       = 0xFFFFFFFF
)

var (
	modShell32              = syscall.NewLazyDLL("shell32.dll")
	procIsUserAnAdmin       = modShell32.NewProc("IsUserAnAdmin")
	modKernel32             = syscall.NewLazyDLL("kernel32.dll")
	procProcessIdToSession  = modKernel32.NewProc("ProcessIdToSessionId")
	procOpenSCManagerW      = modAdvapi32.NewProc("OpenSCManagerW")
	procCloseServiceHandle  = modAdvapi32.NewProc("CloseServiceHandle")
	procOpenServiceW        = modAdvapi32.NewProc("OpenServiceW")
	procCreateServiceW      = modAdvapi32.NewProc("CreateServiceW")
	procDeleteService       = modAdvapi32.NewProc("DeleteService")
	procStartServiceW       = modAdvapi32.NewProc("StartServiceW")
	procControlService      = modAdvapi32.NewProc("ControlService")
	procQueryServiceStatusE = modAdvapi32.NewProc("QueryServiceStatusEx")
	procChangeServiceConfig = modAdvapi32.NewProc("ChangeServiceConfigW")
	procChangeServiceCfg2   = modAdvapi32.NewProc("ChangeServiceConfig2W")
)

type serviceStatusProcess struct {
	dwServiceType             uint32
	dwCurrentState            uint32
	dwControlsAccepted        uint32
	dwWin32ExitCode           uint32
	dwServiceSpecificExitCode uint32
	dwCheckPoint              uint32
	dwWaitHint                uint32
	dwProcessId               uint32
	dwServiceFlags            uint32
}

type serviceDescriptionW struct {
	lpDescription *uint16
}

func isAdmin() bool {
	r1, _, _ := procIsUserAnAdmin.Call()
	return r1 != 0
}

func requireAdmin() error {
	if !isAdmin() {
		return fmt.Errorf("administrator privileges required (please open PowerShell/CMD as Administrator)")
	}
	return nil
}

func processSessionID(pid uint32) (uint32, bool) {
	if pid == 0 {
		return 0, false
	}
	var sid uint32
	r1, _, _ := procProcessIdToSession.Call(uintptr(pid), uintptr(unsafe.Pointer(&sid)))
	return sid, r1 != 0
}

func stateString(st uint32) string {
	switch st {
	case 1:
		return "Stopped"
	case 2:
		return "StartPending"
	case 3:
		return "StopPending"
	case 4:
		return "Running"
	case 5:
		return "ContinuePending"
	case 6:
		return "PausePending"
	case 7:
		return "Paused"
	default:
		return fmt.Sprintf("Unknown(%d)", st)
	}
}

func openSCM(access uint32) (uintptr, error) {
	h, _, err := procOpenSCManagerW.Call(0, 0, uintptr(access))
	if h == 0 {
		return 0, fmt.Errorf("OpenSCManagerW: %v", err)
	}
	return h, nil
}

func closeSvcHandle(h uintptr) {
	if h != 0 {
		_, _, _ = procCloseServiceHandle.Call(h)
	}
}

type SvcInfo struct {
	Exists    bool
	State     uint32
	StateName string
	PID       uint32
	SessionID uint32
	HasSess   bool
}

func queryService(name string) (SvcInfo, error) {
	scm, err := openSCM(scManagerConnect)
	if err != nil {
		return SvcInfo{}, err
	}
	defer closeSvcHandle(scm)

	pName, _ := syscall.UTF16PtrFromString(name)
	svc, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(pName)), uintptr(serviceQueryStatus))
	if svc == 0 {
		return SvcInfo{Exists: false, StateName: "NotInstalled"}, nil
	}
	defer closeSvcHandle(svc)

	var ssp serviceStatusProcess
	var needed uint32
	r1, _, qerr := procQueryServiceStatusE.Call(
		svc, scStatusProcessInfo,
		uintptr(unsafe.Pointer(&ssp)), uintptr(unsafe.Sizeof(ssp)),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		return SvcInfo{Exists: true}, fmt.Errorf("QueryServiceStatusEx: %v", qerr)
	}
	sid, ok := processSessionID(ssp.dwProcessId)
	return SvcInfo{
		Exists:    true,
		State:     ssp.dwCurrentState,
		StateName: stateString(ssp.dwCurrentState),
		PID:       ssp.dwProcessId,
		SessionID: sid,
		HasSess:   ok,
	}, nil
}

func stopServiceWait(name string, timeout time.Duration) error {
	scm, err := openSCM(scManagerConnect)
	if err != nil {
		return err
	}
	defer closeSvcHandle(scm)

	pName, _ := syscall.UTF16PtrFromString(name)
	svc, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(pName)), uintptr(serviceStopRight|serviceQueryStatus))
	if svc == 0 {
		return nil // not installed
	}
	defer closeSvcHandle(svc)

	var st serviceStatus
	_, _, _ = procControlService.Call(svc, serviceControlStop, uintptr(unsafe.Pointer(&st)))

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var ssp serviceStatusProcess
		var needed uint32
		r1, _, _ := procQueryServiceStatusE.Call(svc, scStatusProcessInfo, uintptr(unsafe.Pointer(&ssp)), uintptr(unsafe.Sizeof(ssp)), uintptr(unsafe.Pointer(&needed)))
		if r1 != 0 && ssp.dwCurrentState == serviceStopped {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for service %s to stop", name)
}

func startServiceWait(name string, timeout time.Duration) error {
	scm, err := openSCM(scManagerConnect)
	if err != nil {
		return err
	}
	defer closeSvcHandle(scm)

	pName, _ := syscall.UTF16PtrFromString(name)
	svc, _, oerr := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(pName)), uintptr(serviceStartRight|serviceQueryStatus))
	if svc == 0 {
		return fmt.Errorf("service %s not found (%v)", name, oerr)
	}
	defer closeSvcHandle(svc)

	r1, _, serr := procStartServiceW.Call(svc, 0, 0)
	if r1 == 0 {
		// ERROR_SERVICE_ALREADY_RUNNING = 1056
		if errno, ok := serr.(syscall.Errno); !ok || errno != 1056 {
			return fmt.Errorf("StartServiceW(%s): %v", name, serr)
		}
	}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var ssp serviceStatusProcess
		var needed uint32
		r1, _, _ := procQueryServiceStatusE.Call(svc, scStatusProcessInfo, uintptr(unsafe.Pointer(&ssp)), uintptr(unsafe.Sizeof(ssp)), uintptr(unsafe.Pointer(&needed)))
		if r1 != 0 && ssp.dwCurrentState == serviceRunning {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for service %s to reach Running", name)
}

func setServiceAutoStart(name string) {
	scm, err := openSCM(scManagerAllAccess)
	if err != nil {
		return
	}
	defer closeSvcHandle(scm)
	pName, _ := syscall.UTF16PtrFromString(name)
	svc, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(pName)), uintptr(serviceAllAccess))
	if svc == 0 {
		return
	}
	defer closeSvcHandle(svc)
	_, _, _ = procChangeServiceConfig.Call(
		svc, serviceNoChange, serviceAutoStart, serviceNoChange,
		0, 0, 0, 0, 0, 0, 0,
	)
}

func deleteService(name string) error {
	_ = stopServiceWait(name, 8*time.Second)
	scm, err := openSCM(scManagerAllAccess)
	if err != nil {
		return err
	}
	defer closeSvcHandle(scm)
	pName, _ := syscall.UTF16PtrFromString(name)
	svc, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(pName)), uintptr(serviceAllAccess))
	if svc == 0 {
		return nil
	}
	defer closeSvcHandle(svc)
	r1, _, derr := procDeleteService.Call(svc)
	if r1 == 0 {
		return fmt.Errorf("DeleteService(%s): %v", name, derr)
	}
	return nil
}

func createOrReplaceService(name, displayName, description, binPath string, deps []string) error {
	_ = deleteService(name)
	// Wait briefly for SCM deletion to complete
	for i := 0; i < 15; i++ {
		info, _ := queryService(name)
		if !info.Exists {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}

	scm, err := openSCM(scManagerAllAccess)
	if err != nil {
		return err
	}
	defer closeSvcHandle(scm)

	pName, _ := syscall.UTF16PtrFromString(name)
	pDisp, _ := syscall.UTF16PtrFromString(displayName)
	pBin, _ := syscall.UTF16PtrFromString(binPath)

	var pDeps uintptr
	var depBuf []uint16
	if len(deps) > 0 {
		depBuf = encodeMultiSzW(deps)
		pDeps = uintptr(unsafe.Pointer(&depBuf[0]))
	}

	svc, _, cerr := procCreateServiceW.Call(
		scm,
		uintptr(unsafe.Pointer(pName)),
		uintptr(unsafe.Pointer(pDisp)),
		serviceAllAccess,
		serviceWin32OwnProcess,
		serviceAutoStart,
		serviceErrorNormal,
		uintptr(unsafe.Pointer(pBin)),
		0, 0,
		pDeps,
		0, 0,
	)
	if svc == 0 {
		return fmt.Errorf("CreateServiceW(%s): %v", name, cerr)
	}
	defer closeSvcHandle(svc)

	if description != "" {
		pDesc, _ := syscall.UTF16PtrFromString(description)
		sd := serviceDescriptionW{lpDescription: pDesc}
		_, _, _ = procChangeServiceCfg2.Call(svc, serviceConfigDesc, uintptr(unsafe.Pointer(&sd)))
	}

	// Configure automatic recovery on failure (sc.exe has no inner quotes here)
	_ = exec.Command("sc.exe", "failure", name, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/30000").Run()
	return nil
}

func configureFirewall(tcpPort, udpPort int) {
	removeFirewall()
	_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
		"name=XHSM-TCP", "dir=in", "action=allow", "protocol=TCP",
		fmt.Sprintf("localport=%d", tcpPort)).Run()
	if udpPort > 0 {
		_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
			"name=XHSM-UDP", "dir=in", "action=allow", "protocol=UDP",
			fmt.Sprintf("localport=%d", udpPort)).Run()
	}
}

func removeFirewall() {
	_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=XHSM-TCP").Run()
	_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=XHSM-UDP").Run()
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func takeOwnershipAndGrantAdmin(path string) error {
	if out, err := exec.Command("takeown.exe", "/f", path).CombinedOutput(); err != nil {
		return fmt.Errorf("takeown %s failed: %v (%s)", path, err, strings.TrimSpace(string(out)))
	}
	// *S-1-5-32-544 is the language-independent Administrators SID
	if out, err := exec.Command("icacls.exe", path, "/grant", "*S-1-5-32-544:F").CombinedOutput(); err != nil {
		return fmt.Errorf("icacls %s failed: %v (%s)", path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func killProcessByName(exeName string) {
	_ = exec.Command("taskkill.exe", "/F", "/IM", exeName).Run()
}

func tailFile(path string, lines int) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var all []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		all = append(all, sc.Text())
	}
	if len(all) == 0 {
		fmt.Println("(log file is empty)")
		return nil
	}
	start := 0
	if lines > 0 && len(all) > lines {
		start = len(all) - lines
	}
	for _, l := range all[start:] {
		fmt.Println(l)
	}
	return nil
}

func parseSimpleINI(path string) map[string]string {
	m := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		if idx := strings.IndexByte(line, '='); idx > 0 {
			k := strings.ToLower(strings.TrimSpace(line[:idx]))
			v := strings.TrimSpace(line[idx+1:])
			m[k] = v
		}
	}
	return m
}
