//go:build !darwin

package keychain

import (
	"errors"
	"testing"
)

func TestSecureEnclaveUnsupported(t *testing.T) {
	if _, err := NewSecureEnclaveKey(); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("New: %v", err)
	}
	if _, err := LoadSecureEnclaveKey([]byte{1}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Load: %v", err)
	}
	var k SecureEnclaveKey
	if _, err := k.Sign([]byte{1}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Sign: %v", err)
	}
	k.Close()
	_ = k.Blob()
	_ = k.PublicKey()
}
