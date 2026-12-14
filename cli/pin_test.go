//go:build windows

package main

import (
	"bytes"
	"net"
	"path/filepath"
	"testing"
)

func TestDPAPIRoundTrip(t *testing.T) {
	tmpPin := filepath.Join(t.TempDir(), "pin.dat")
	secret := "MySuperSecretPIN!123"
	if err := saveHostPin(tmpPin, secret); err != nil {
		t.Fatalf("saveHostPin failed: %v", err)
	}
	got, ok, err := loadHostPin(tmpPin)
	if err != nil || !ok {
		t.Fatalf("loadHostPin failed: ok=%v err=%v", ok, err)
	}
	if got != secret {
		t.Fatalf("PIN mismatch: got %q want %q", got, secret)
	}
	if err := clearHostPin(tmpPin); err != nil {
		t.Fatalf("clearHostPin failed: %v", err)
	}
	_, ok, err = loadHostPin(tmpPin)
	if err != nil || ok {
		t.Fatalf("expected cleared PIN to return ok=false, got ok=%v err=%v", ok, err)
	}
}

func TestOpGetPinProtocolAndCircuitBreaker(t *testing.T) {
	tmpPin := filepath.Join(t.TempDir(), "pin.dat")
	if err := saveHostPin(tmpPin, "98765432"); err != nil {
		t.Fatalf("saveHostPin: %v", err)
	}

	b := NewBroker(BrokerConfig{
		Token:         "tok123",
		PinFile:       tmpPin,
		MinPinRetries: 2,
	})

	callGetPin := func() (int32, string) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		go b.ServeConn(c2)

		var aw Writer
		aw.WriteString("tok123")
		aw.WriteString("test-vm")
		aw.WriteU32(1234)
		if err := writeFrame(c1, OpAuth, aw.Bytes()); err != nil {
			t.Fatalf("write auth: %v", err)
		}
		_, ar, err := readFrame(c1)
		if err != nil {
			t.Fatalf("read auth: %v", err)
		}
		if rc, _ := NewReader(ar).ReadU32(); int32(rc) != SCARD_S_SUCCESS {
			t.Fatalf("auth failed: 0x%08x", rc)
		}

		if err := writeFrame(c1, OpGetPin, nil); err != nil {
			t.Fatalf("write OpGetPin: %v", err)
		}
		_, pr, err := readFrame(c1)
		if err != nil {
			t.Fatalf("read OpGetPin: %v", err)
		}
		rd := NewReader(pr)
		rcU, _ := rd.ReadU32()
		pin, _ := rd.ReadString()
		return int32(rcU), pin
	}

	// 1. Enabled -> returns PIN
	rc, pin := callGetPin()
	if rc != SCARD_S_SUCCESS || pin != "98765432" {
		t.Fatalf("expected (0, 98765432), got (0x%08x, %q)", uint32(rc), pin)
	}

	// 2. Circuit breaker tripped -> blocks PIN distribution
	b.pinGuardTripped.Store(true)
	rc, pin = callGetPin()
	if rc != SCARD_E_NO_ACCESS || pin != "" {
		t.Fatalf("expected circuit breaker block, got (0x%08x, %q)", uint32(rc), pin)
	}

	// 3. Reset breaker, clear PIN -> disabled
	b.pinGuardTripped.Store(false)
	_ = clearHostPin(tmpPin)
	rc, pin = callGetPin()
	if rc != SCARD_E_NO_ACCESS || pin != "" {
		t.Fatalf("expected disabled after clear, got (0x%08x, %q)", uint32(rc), pin)
	}

	// 4. Verify encrypted file bytes never contain plaintext
	_ = saveHostPin(tmpPin, "98765432")
	raw, _ := dpapiEncryptMachine([]byte("98765432"))
	if bytes.Contains(raw, []byte("98765432")) {
		t.Fatalf("DPAPI ciphertext unexpectedly contains plaintext PIN")
	}
}
