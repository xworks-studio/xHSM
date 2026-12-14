//go:build windows

package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
)

//go:embed assets/x64/WinSCard.dll
var embeddedWinSCardX64 []byte

//go:embed assets/x86/WinSCard.dll
var embeddedWinSCardX86 []byte

func bytesSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
