//go:build windows

package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"
)

const (
	serviceWin32OwnProcess = 0x00000010
	serviceStopped         = 0x00000001
	serviceStartPending    = 0x00000002
	serviceStopPending     = 0x00000003
	serviceRunning         = 0x00000004
	serviceAcceptStop      = 0x00000001
	serviceAcceptShutdown  = 0x00000004
	serviceControlStop     = 0x00000001
	serviceControlInterr   = 0x00000004
	serviceControlShutdown = 0x00000005
	errCallNotImplemented  = 120

	defaultServiceName   = "XHSMHost"
	defaultHostLogFile   = `C:\ProgramData\xhsm\host.log`
	defaultClientConfig  = `C:\ProgramData\xhsm\client.ini`
	defaultClientLogFile = `C:\ProgramData\xhsm\client.log`
	defaultHostDir       = `C:\Program Files\xhsm`
	defaultToken       = "xhsm-subnet-default"
	defaultListenAddr  = "0.0.0.0:19876"
	defaultDiscPort    = 19877
	maxLogFileSize     = 10 * 1024 * 1024
)

var (
	modAdvapi32                       = syscall.NewLazyDLL("advapi32.dll")
	procStartServiceCtrlDispatcherW   = modAdvapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW = modAdvapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = modAdvapi32.NewProc("SetServiceStatus")
)

type serviceTableEntryW struct {
	lpServiceName *uint16
	lpServiceProc uintptr
}

type serviceStatus struct {
	dwServiceType             uint32
	dwCurrentState            uint32
	dwControlsAccepted        uint32
	dwWin32ExitCode           uint32
	dwServiceSpecificExitCode uint32
	dwCheckPoint              uint32
	dwWaitHint                uint32
}

type rotatingLogWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	f        *os.File
	size     int64
}

func newRotatingLogWriter(path string, maxBytes int64) (*rotatingLogWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	w := &rotatingLogWriter{path: path, maxBytes: maxBytes}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingLogWriter) openLocked() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	if info, err := f.Stat(); err == nil {
		w.size = info.Size()
	}
	w.f = f
	return nil
}

func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	if w.maxBytes > 0 && w.size+int64(len(p)) > w.maxBytes {
		_ = w.f.Close()
		w.f = nil
		bak := w.path + ".1"
		_ = os.Remove(bak)
		_ = os.Rename(w.path, bak)
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil {
		err := w.f.Close()
		w.f = nil
		return err
	}
	return nil
}

func setupLogOutput(logFile string, isService bool) io.Closer {
	if logFile == "" && isService {
		logFile = defaultHostLogFile
	}
	if logFile == "" {
		return nil
	}
	rw, err := newRotatingLogWriter(logFile, maxLogFileSize)
	if err != nil {
		log.Printf("WARNING: failed to open log file %s: %v", logFile, err)
		return nil
	}
	if isService {
		log.SetOutput(rw)
	} else {
		log.SetOutput(io.MultiWriter(os.Stderr, rw))
	}
	return rw
}

type serviceRunner struct {
	name      string
	runFunc   func(stopCh <-chan struct{}) error
	statusHdl uintptr
	stopCh    chan struct{}
	stopOnce  sync.Once
}

var activeService *serviceRunner

func setSvcStatus(hdl uintptr, state, accepted, exitCode, checkPoint, waitHint uint32) {
	st := serviceStatus{
		dwServiceType:      serviceWin32OwnProcess,
		dwCurrentState:     state,
		dwControlsAccepted: accepted,
		dwWin32ExitCode:    exitCode,
		dwCheckPoint:       checkPoint,
		dwWaitHint:         waitHint,
	}
	_, _, _ = procSetServiceStatus.Call(hdl, uintptr(unsafe.Pointer(&st)))
}

func svcCtrlHandler(dwControl, dwEventType uint32, lpEventData, lpContext uintptr) uintptr {
	s := activeService
	switch dwControl {
	case serviceControlStop, serviceControlShutdown:
		setSvcStatus(s.statusHdl, serviceStopPending, 0, 0, 1, 5000)
		s.stopOnce.Do(func() { close(s.stopCh) })
		return 0
	case serviceControlInterr:
		return 0
	default:
		return errCallNotImplemented
	}
}

func svcMain(argc uint32, argv **uint16) uintptr {
	s := activeService
	namePtr, _ := syscall.UTF16PtrFromString(s.name)
	cb := syscall.NewCallback(svcCtrlHandler)
	hdl, _, _ := procRegisterServiceCtrlHandlerExW.Call(uintptr(unsafe.Pointer(namePtr)), cb, 0)
	if hdl == 0 {
		return 0
	}
	s.statusHdl = hdl
	setSvcStatus(hdl, serviceStartPending, 0, 0, 1, 5000)

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.runFunc(s.stopCh)
	}()

	setSvcStatus(hdl, serviceRunning, serviceAcceptStop|serviceAcceptShutdown, 0, 0, 0)

	err := <-errCh
	var exitCode uint32
	if err != nil {
		log.Printf("Service stopped with error: %v", err)
		exitCode = 1
	}
	setSvcStatus(hdl, serviceStopped, 0, exitCode, 0, 0)
	return 0
}

func runAsWindowsService(name string, runFunc func(stopCh <-chan struct{}) error) error {
	if name == "" {
		name = defaultServiceName
	}
	activeService = &serviceRunner{
		name:    name,
		runFunc: runFunc,
		stopCh:  make(chan struct{}),
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	table := [2]serviceTableEntryW{
		{lpServiceName: namePtr, lpServiceProc: syscall.NewCallback(svcMain)},
		{lpServiceName: nil, lpServiceProc: 0},
	}
	r1, _, callErr := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r1 == 0 {
		return fmt.Errorf("StartServiceCtrlDispatcherW failed: %v", callErr)
	}
	return nil
}
