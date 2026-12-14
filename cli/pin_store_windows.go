//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	defaultHostPinFile       = `C:\ProgramData\xhsm\pin.dat`
	cryptProtectLocalMachine = 0x04
	cryptProtectUiForbidden  = 0x01
)

var (
	modCrypt32            = syscall.NewLazyDLL("crypt32.dll")
	procCryptProtectData  = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectDat = modCrypt32.NewProc("CryptUnprotectData")
	procLocalFree         = modKernel32.NewProc("LocalFree")
	procGetConsoleMode    = modKernel32.NewProc("GetConsoleMode")
	procSetConsoleMode    = modKernel32.NewProc("SetConsoleMode")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func dpapiEncryptMachine(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, fmt.Errorf("empty PIN")
	}
	in := dataBlob{cbData: uint32(len(plain)), pbData: &plain[0]}
	var out dataBlob
	r1, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, 0, 0, 0,
		uintptr(cryptProtectLocalMachine|cryptProtectUiForbidden),
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %v", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	res := make([]byte, out.cbData)
	copy(res, unsafe.Slice(out.pbData, out.cbData))
	return res, nil
}

func dpapiDecryptMachine(cipher []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, fmt.Errorf("empty encrypted PIN")
	}
	in := dataBlob{cbData: uint32(len(cipher)), pbData: &cipher[0]}
	var out dataBlob
	r1, _, err := procCryptUnprotectDat.Call(
		uintptr(unsafe.Pointer(&in)),
		0, 0, 0, 0,
		uintptr(cryptProtectUiForbidden),
		uintptr(unsafe.Pointer(&out)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %v", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	res := make([]byte, out.cbData)
	copy(res, unsafe.Slice(out.pbData, out.cbData))
	return res, nil
}

func saveHostPin(pinFile, pin string) error {
	if pinFile == "" {
		pinFile = defaultHostPinFile
	}
	enc, err := dpapiEncryptMachine([]byte(pin))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(pinFile), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(pinFile, enc, 0600); err != nil {
		return err
	}
	// Restrict ACL to SYSTEM (*S-1-5-18) and Administrators (*S-1-5-32-544)
	_ = exec.Command("icacls.exe", pinFile, "/inheritance:r", "/grant", "*S-1-5-18:F", "/grant", "*S-1-5-32-544:F").Run()
	return nil
}

func loadHostPin(pinFile string) (string, bool, error) {
	if pinFile == "" {
		pinFile = defaultHostPinFile
	}
	data, err := os.ReadFile(pinFile)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	plain, err := dpapiDecryptMachine(data)
	if err != nil {
		return "", false, err
	}
	pin := strings.TrimSpace(string(plain))
	if pin == "" {
		return "", false, nil
	}
	return pin, true, nil
}

func clearHostPin(pinFile string) error {
	if pinFile == "" {
		pinFile = defaultHostPinFile
	}
	err := os.Remove(pinFile)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func readMaskedLine(prompt string) (string, error) {
	fmt.Print(prompt)
	hStdin := syscall.Handle(os.Stdin.Fd())
	var oldMode uint32
	isConsole := false
	if r1, _, _ := procGetConsoleMode.Call(uintptr(hStdin), uintptr(unsafe.Pointer(&oldMode))); r1 != 0 {
		isConsole = true
		const enableEchoInput = 0x0004
		_, _, _ = procSetConsoleMode.Call(uintptr(hStdin), uintptr(oldMode&^enableEchoInput))
		defer procSetConsoleMode.Call(uintptr(hStdin), uintptr(oldMode))
	}

	var buf []byte
	var b [1]byte
	for {
		n, err := os.Stdin.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				break
			}
			if b[0] != '\r' {
				buf = append(buf, b[0])
			}
		}
		if err != nil {
			break
		}
	}
	if isConsole {
		fmt.Println()
	}
	return strings.TrimSpace(string(buf)), nil
}

func promptConfirmPin() (string, error) {
	p1, err := readMaskedLine("Enter Token PIN: ")
	if err != nil {
		return "", err
	}
	if p1 == "" {
		return "", fmt.Errorf("PIN cannot be empty")
	}
	p2, err := readMaskedLine("Confirm Token PIN: ")
	if err != nil {
		return "", err
	}
	if p1 != p2 {
		return "", fmt.Errorf("PINs do not match")
	}
	return p1, nil
}
