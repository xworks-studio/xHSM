//go:build windows

package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	defaultClientServiceName = "XHSMClient"
	defaultAutofillLogFile   = `C:\ProgramData\xhsm\autofill.log`

	dialogClassName  = "#32770"
	passwordEditID   = 0x3ea
	wmSetText        = 0x000C
	wmKeyDown        = 0x0100
	wmKeyUp          = 0x0101
	vkReturn         = 0x0D
	gwlStyle         = -16
	wsVisible        = 0x10000000
	esPassword       = 0x0020

	wtsCurrentServerHandle = 0
	wtsActive              = 0
	tokenAllAccess         = 0x000F01FF
	tokenLinkedTokenClass  = 19
	secIdentification      = 1
	tokenPrimary           = 1
	createUnicodeEnv       = 0x00000400
	createNoWindow         = 0x08000000
)

var (
	modUser32                     = syscall.NewLazyDLL("user32.dll")
	procEnumWindows               = modUser32.NewProc("EnumWindows")
	procEnumChildWindows          = modUser32.NewProc("EnumChildWindows")
	procIsWindow                  = modUser32.NewProc("IsWindow")
	procIsWindowVisible           = modUser32.NewProc("IsWindowVisible")
	procGetWindowTextW            = modUser32.NewProc("GetWindowTextW")
	procGetClassNameW             = modUser32.NewProc("GetClassNameW")
	procGetDlgItem                = modUser32.NewProc("GetDlgItem")
	procSendMessageW              = modUser32.NewProc("SendMessageW")
	procPostMessageW              = modUser32.NewProc("PostMessageW")
	procGetWindowLongW            = modUser32.NewProc("GetWindowLongW")

	modWtsapi32                   = syscall.NewLazyDLL("wtsapi32.dll")
	procWTSEnumerateSessionsW     = modWtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSFreeMemory             = modWtsapi32.NewProc("WTSFreeMemory")
	procWTSQueryUserToken         = modWtsapi32.NewProc("WTSQueryUserToken")

	modUserenv                    = syscall.NewLazyDLL("userenv.dll")
	procCreateEnvironmentBlock    = modUserenv.NewProc("CreateEnvironmentBlock")
	procDestroyEnvironmentBlock   = modUserenv.NewProc("DestroyEnvironmentBlock")

	procWTSGetActiveConsoleSessId = modKernel32.NewProc("WTSGetActiveConsoleSessionId")
	procDuplicateTokenEx          = modAdvapi32.NewProc("DuplicateTokenEx")
	procGetTokenInformation       = modAdvapi32.NewProc("GetTokenInformation")
	procCreateProcessAsUserW      = modAdvapi32.NewProc("CreateProcessAsUserW")
)

type wtsSessionInfoW struct {
	SessionID      uint32
	_              uint32
	WinStationName *uint16
	State          uint32
	_              uint32
}

// ============================================================================
// Remote PIN fetcher (reads client.ini, discovers host, calls OP_AUTH + OP_GET_PIN)
// ============================================================================
type pinClientCache struct {
	mu   sync.Mutex
	host string
	port int
}

var globalPinCache pinClientCache

func fetchRemotePin() (string, bool, error) {
	cfg := parseSimpleINI(defaultClientConfig)
	if cfg["enabled"] == "0" {
		return "", false, nil
	}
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

	resolve := func(force bool) (string, int, error) {
		if !strings.EqualFold(host, "auto") {
			return host, port, nil
		}
		globalPinCache.mu.Lock()
		if !force && globalPinCache.host != "" && globalPinCache.port > 0 {
			h, p := globalPinCache.host, globalPinCache.port
			globalPinCache.mu.Unlock()
			return h, p, nil
		}
		globalPinCache.mu.Unlock()

		hosts, err := discoverSubnetHosts(discPort, token, 1200*time.Millisecond)
		if err != nil {
			return "", 0, err
		}
		if len(hosts) == 0 {
			return "", 0, fmt.Errorf("no xhsm host discovered on UDP:%d", discPort)
		}
		globalPinCache.mu.Lock()
		globalPinCache.host = hosts[0].IP
		globalPinCache.port = int(hosts[0].TCPPort)
		globalPinCache.mu.Unlock()
		return hosts[0].IP, int(hosts[0].TCPPort), nil
	}

	dial := func(h string, p int) (net.Conn, error) {
		return net.DialTimeout("tcp", fmt.Sprintf("%s:%d", h, p), 3*time.Second)
	}

	h, p, err := resolve(false)
	if err != nil {
		return "", false, err
	}
	conn, err := dial(h, p)
	if err != nil && strings.EqualFold(host, "auto") {
		h, p, err = resolve(true)
		if err != nil {
			return "", false, err
		}
		conn, err = dial(h, p)
	}
	if err != nil {
		return "", false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	vmName, _ := os.Hostname()
	var authW Writer
	authW.WriteString(token)
	authW.WriteString(vmName)
	authW.WriteU32(uint32(os.Getpid()))
	if err := writeFrame(conn, OpAuth, authW.Bytes()); err != nil {
		return "", false, err
	}
	_, authResp, err := readFrame(conn)
	if err != nil {
		return "", false, err
	}
	ar := NewReader(authResp)
	authRC, err := ar.ReadU32()
	if err != nil || int32(authRC) != SCARD_S_SUCCESS {
		return "", false, fmt.Errorf("OP_AUTH rejected: 0x%08x", authRC)
	}

	if err := writeFrame(conn, OpGetPin, nil); err != nil {
		return "", false, err
	}
	_, pinResp, err := readFrame(conn)
	if err != nil {
		return "", false, err
	}
	pr := NewReader(pinResp)
	rcU, err := pr.ReadU32()
	if err != nil {
		return "", false, err
	}
	pin, err := pr.ReadString()
	if err != nil {
		return "", false, err
	}
	if int32(rcU) != SCARD_S_SUCCESS || pin == "" {
		return "", false, nil
	}
	return pin, true, nil
}

// ============================================================================
// Desktop Autofill Agent (runs in interactive user session, scans Token Logon)
// ============================================================================
func getWindowText(hwnd uintptr) string {
	var buf [256]uint16
	n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return string(utf16.Decode(buf[:n]))
}

func getClassName(hwnd uintptr) string {
	var buf [256]uint16
	n, _, _ := procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return string(utf16.Decode(buf[:n]))
}

func isTokenLogonCaption(title string) bool {
	return title == "Token Logon" || title == "令牌登录"
}

func findPasswordEditControl(dlgHwnd uintptr) uintptr {
	// 1. SafeNet SAC standard control ID (same as AutoSign: 0x3ea)
	ed, _, _ := procGetDlgItem.Call(dlgHwnd, passwordEditID)
	if ed != 0 {
		return ed
	}
	// 2. Fallback: find first visible Edit control with ES_PASSWORD style
	var found uintptr
	cb := syscall.NewCallback(func(child uintptr, lparam uintptr) uintptr {
		cls := getClassName(child)
		if strings.EqualFold(cls, "Edit") {
			idx := int32(gwlStyle)
			style, _, _ := procGetWindowLongW.Call(child, uintptr(idx))
			if (style&wsVisible) != 0 && (style&esPassword) != 0 {
				found = child
				return 0 // stop enumerating
			}
		}
		return 1
	})
	_, _, _ = procEnumChildWindows.Call(dlgHwnd, cb, 0)
	return found
}

func runAutofillAgent(stopCh <-chan struct{}) error {
	log.Printf("xhsm autofill agent started (pid=%d).", os.Getpid())

	filledAt := make(map[uintptr]time.Time)
	lastDisabledLog := time.Time{}

	var candidateHwnds []uintptr
	enumCb := syscall.NewCallback(func(hwnd uintptr, lparam uintptr) uintptr {
		vis, _, _ := procIsWindowVisible.Call(hwnd)
		if vis == 0 {
			return 1
		}
		cls := getClassName(hwnd)
		if cls != dialogClassName {
			return 1
		}
		title := getWindowText(hwnd)
		if isTokenLogonCaption(title) {
			candidateHwnds = append(candidateHwnds, hwnd)
		}
		return 1
	})

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			log.Printf("xhsm autofill agent stopping.")
			return nil
		case <-ticker.C:
			// Prune closed windows from cooldown map
			for h := range filledAt {
				ok, _, _ := procIsWindow.Call(h)
				if ok == 0 {
					delete(filledAt, h)
				}
			}

			candidateHwnds = candidateHwnds[:0]
			_, _, _ = procEnumWindows.Call(enumCb, 0)

			for _, hwnd := range candidateHwnds {
				if prev, ok := filledAt[hwnd]; ok && time.Since(prev) < 8*time.Second {
					continue
				}
				edHwnd := findPasswordEditControl(hwnd)
				if edHwnd == 0 {
					continue
				}

				pin, available, err := fetchRemotePin()
				if err != nil {
					log.Printf("[autofill] Token Logon detected (hwnd=0x%x), failed to fetch PIN from host: %v", hwnd, err)
					filledAt[hwnd] = time.Now()
					continue
				}
				if !available {
					if time.Since(lastDisabledLog) > 30*time.Second {
						log.Printf("[autofill] Token Logon detected (hwnd=0x%x), host PIN distribution is disabled.", hwnd)
						lastDisabledLog = time.Now()
					}
					filledAt[hwnd] = time.Now()
					continue
				}

				pinPtr, pinBuf := utf16Ptr(pin)
				_, _, _ = procSendMessageW.Call(edHwnd, wmSetText, 0, uintptr(unsafe.Pointer(pinPtr)))
				runtime.KeepAlive(pinBuf)
				_, _, _ = procPostMessageW.Call(edHwnd, wmKeyDown, vkReturn, 0)
				_, _, _ = procPostMessageW.Call(edHwnd, wmKeyUp, vkReturn, 0)

				filledAt[hwnd] = time.Now()
				log.Printf("[autofill] Token Logon dialog (hwnd=0x%x) auto-filled and submitted.", hwnd)
			}
		}
	}
}

// ============================================================================
// Client Session 0 Guardian Service (XHSMClient)
// Keeps a silent autofill agent running in every active interactive desktop session
// ============================================================================
type spawnedAgent struct {
	sessionID uint32
	pid       uint32
	hProcess  syscall.Handle
}

func enumerateActiveInteractiveSessions() []uint32 {
	var pInfo uintptr
	var count uint32
	r1, _, _ := procWTSEnumerateSessionsW.Call(
		wtsCurrentServerHandle, 0, 1,
		uintptr(unsafe.Pointer(&pInfo)),
		uintptr(unsafe.Pointer(&count)),
	)
	var sessions []uint32
	seen := map[uint32]bool{}
	if r1 != 0 && pInfo != 0 {
		defer procWTSFreeMemory.Call(pInfo)
		slice := unsafe.Slice((*wtsSessionInfoW)(unsafe.Pointer(pInfo)), count)
		for _, s := range slice {
			if s.SessionID > 0 && s.State == wtsActive && !seen[s.SessionID] {
				seen[s.SessionID] = true
				sessions = append(sessions, s.SessionID)
			}
		}
	}
	// Fallback to active console session ID if WTSEnumerateSessions returned none
	if len(sessions) == 0 {
		cid, _, _ := procWTSGetActiveConsoleSessId.Call()
		if uint32(cid) != 0xFFFFFFFF && uint32(cid) > 0 {
			sessions = append(sessions, uint32(cid))
		}
	}
	return sessions
}

func launchAutofillInSession(exePath string, sessionID uint32, logFile string) (*spawnedAgent, error) {
	var userToken syscall.Handle
	r1, _, err := procWTSQueryUserToken.Call(uintptr(sessionID), uintptr(unsafe.Pointer(&userToken)))
	if r1 == 0 {
		return nil, fmt.Errorf("WTSQueryUserToken(session=%d): %v", sessionID, err)
	}
	defer syscall.CloseHandle(userToken)

	// Prefer linked elevated token for UAC Admins so UIPI never blocks elevated SignTool dialogs
	srcToken := userToken
	var linkedToken syscall.Handle
	var retLen uint32
	if r2, _, _ := procGetTokenInformation.Call(
		uintptr(userToken),
		tokenLinkedTokenClass,
		uintptr(unsafe.Pointer(&linkedToken)),
		uintptr(unsafe.Sizeof(linkedToken)),
		uintptr(unsafe.Pointer(&retLen)),
	); r2 != 0 && linkedToken != 0 {
		defer syscall.CloseHandle(linkedToken)
		srcToken = linkedToken
	}

	var dupToken syscall.Handle
	r1, _, err = procDuplicateTokenEx.Call(
		uintptr(srcToken),
		tokenAllAccess,
		0,
		secIdentification,
		tokenPrimary,
		uintptr(unsafe.Pointer(&dupToken)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("DuplicateTokenEx(session=%d): %v", sessionID, err)
	}
	defer syscall.CloseHandle(dupToken)

	var envBlock uintptr
	r1, _, err = procCreateEnvironmentBlock.Call(uintptr(unsafe.Pointer(&envBlock)), uintptr(dupToken), 0)
	if r1 == 0 {
		return nil, fmt.Errorf("CreateEnvironmentBlock(session=%d): %v", sessionID, err)
	}
	defer procDestroyEnvironmentBlock.Call(envBlock)

	desktopPtr, _ := syscall.UTF16PtrFromString(`winsta0\default`)
	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Desktop = desktopPtr

	var pi syscall.ProcessInformation
	cmdLine := fmt.Sprintf(`"%s" client autofill --log-file "%s"`, exePath, logFile)
	cmdPtr, cmdBuf := utf16Ptr(cmdLine)

	r1, _, err = procCreateProcessAsUserW.Call(
		uintptr(dupToken),
		0,
		uintptr(unsafe.Pointer(cmdPtr)),
		0, 0,
		0,
		createUnicodeEnv|createNoWindow,
		envBlock,
		0,
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	runtime.KeepAlive(cmdBuf)
	runtime.KeepAlive(desktopPtr)
	if r1 == 0 {
		return nil, fmt.Errorf("CreateProcessAsUserW(session=%d): %v", sessionID, err)
	}
	_ = syscall.CloseHandle(pi.Thread)

	return &spawnedAgent{
		sessionID: sessionID,
		pid:       pi.ProcessId,
		hProcess:  pi.Process,
	}, nil
}

func runClientGuardianService(exePath, logFile string, stopCh <-chan struct{}) error {
	log.Printf("XHSMClient Session 0 guardian started (exe=%s).", exePath)
	agents := make(map[uint32]*spawnedAgent)

	cleanupAll := func() {
		for sid, ag := range agents {
			_ = syscall.TerminateProcess(ag.hProcess, 0)
			_ = syscall.CloseHandle(ag.hProcess)
			log.Printf("Terminated autofill agent in session %d (pid=%d).", sid, ag.pid)
		}
		agents = make(map[uint32]*spawnedAgent)
	}
	defer cleanupAll()

	syncAgents := func() {
		// Reap exited processes
		for sid, ag := range agents {
			ev, _ := syscall.WaitForSingleObject(ag.hProcess, 0)
			if ev == syscall.WAIT_OBJECT_0 {
				_ = syscall.CloseHandle(ag.hProcess)
				delete(agents, sid)
				log.Printf("Autofill agent in session %d (pid=%d) exited.", sid, ag.pid)
			}
		}

		active := enumerateActiveInteractiveSessions()
		for _, sid := range active {
			if _, running := agents[sid]; running {
				continue
			}
			ag, err := launchAutofillInSession(exePath, sid, logFile)
			if err != nil {
				log.Printf("Failed to launch autofill agent in session %d: %v", sid, err)
				continue
			}
			agents[sid] = ag
			log.Printf("Launched autofill agent in session %d (pid=%d).", sid, ag.pid)
		}
	}

	syncAgents()
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			log.Printf("XHSMClient guardian stopping...")
			return nil
		case <-ticker.C:
			syncAgents()
		}
	}
}
